package netx

import (
	"context"
	"io"
	"sync/atomic"
)

// relayDirection copies src to dst for Relay and Copy, through f when it is
// active, recording the data that passes in idle, if not nil, which Relay
// has already put into an active f.
func relayDirection(ctx context.Context, dst io.Writer, src io.Reader, f *RelayFlow, idle *relayIdle) (int64, error) {
	dst, src = unwrapRelayEnds(dst, src)
	if c, ok := src.(*ChainReader); ok && c != nil {
		return copyChain(ctx, dst, c, f, idle)
	}
	e := newRelayEnds(dst, src)
	s, d := &e.src, &e.dst
	if !f.active() {
		return relayCopy(ctx, d, s, idle)
	}
	var prefix int64
	if f.First != nil && !s.readsDatagrams() {
		// A stream's first read goes through the buffer, for First, which
		// the copy of the rest, however it goes, then never sees.
		n, over, err := copyFirstPiece(ctx, d.w, s, f)
		if over {
			return n, err
		}
		prefix = n
		rest := *f
		rest.First = nil
		f = &rest
	}
	if canSplice(d, s) {
		n, ok, err := spliceCopy(ctx, d, s, f)
		if ok {
			return prefix + n, err
		}
		prefix += n
	}
	if s.readsDatagrams() {
		n, err := copyDatagrams(ctx, d.w, s, f, largeBufs)
		return prefix + n, err
	}
	n, err := copyStream(ctx, d.w, s, f)
	return prefix + n, err
}

// unwrapRelayEnds returns the writer and reader of RelayEnds, which are
// copied as their reader and writer are.
func unwrapRelayEnds(dst io.Writer, src io.Reader) (io.Writer, io.Reader) {
	for {
		e, ok := dst.(*RelayEnd)
		if !ok || e == nil {
			break
		}
		dst = e.Writer
	}
	for {
		e, ok := src.(*RelayEnd)
		if !ok || e == nil {
			break
		}
		src = e.Reader
	}
	return dst, src
}

// relayPath, set by tests, is told which way relayCopy copies.
var relayPath atomic.Pointer[func(path string)]

func tellPath(path string) {
	if f := relayPath.Load(); f != nil {
		(*f)(path)
	}
}

// relayCopy copies s to d without a flow, recording the data that passes in
// idle, if not nil, around the fast paths, which it keeps: splice, in
// pieces that idle sees, the source's WriteTo, through a writer that tells
// idle of each write, and the destination's ReadFrom, through a reader that
// tells it of each read.
func relayCopy(ctx context.Context, d *relaySink, s *relaySource, idle *relayIdle) (int64, error) {
	var f *RelayFlow // reports to idle; not active, so it adds no buffer
	if idle != nil {
		f = &RelayFlow{Done: idle.done}
	}
	if canSplice(d, s) {
		tellPath("splice")
		n, ok, err := spliceCopy(ctx, d, s, f)
		if !ok {
			var m int64
			m, err = io.Copy(idle.writer(d.w), s.r)
			n += m
		}
		return n, err
	}
	if wt, ok := s.ownWriterTo(); ok {
		tellPath("writeto")
		return wt.WriteTo(idle.writer(d.w))
	}
	// Before the writing end's ReadFrom, which would copy datagrams through
	// a buffer of its own, perhaps cutting them, and drop empty ones.
	if s.readsDatagrams() {
		tellPath("datagrams")
		return copyDatagrams(ctx, d.w, s, f, largeBufs)
	}
	if rf, ok := d.w.(io.ReaderFrom); ok && !isStdConn(d.w) {
		tellPath("readfrom")
		if sock, ok := s.socket().(readyReaderFrom); ok {
			return sock.readFromReady(ctx, rf, idle)
		}
		return rf.ReadFrom(idle.reader(s.r))
	}
	tellPath("stream")
	return copyStream(ctx, d.w, s, f)
}

// relaySocket is a source that Relay can wait on without a buffer; see
// socketSource.
type relaySocket interface {
	// wait waits until the source has data, an end or an error, reports
	// an end, and returns the error of a failed wait as a read would.
	wait(ctx context.Context) (end bool, err error)
	// readNow reads what the source holds without waiting, or reports
	// blocked.
	readNow(b []byte) (n int, blocked bool, err error)
}

// readyReaderFrom is a relaySocket that can feed a destination's ReadFrom
// only while it has data; see streamSocket.readFromReady.
type readyReaderFrom interface {
	readFromReady(ctx context.Context, rf io.ReaderFrom, idle *relayIdle) (int64, error)
}

// eofNil returns err, or nil for io.EOF, which ends a copy without an error.
func eofNil(err error) error {
	if err == io.EOF {
		return nil
	}
	return err
}

// copyOnce reads src once, for at most n bytes of a pooled buffer, gives
// what it read to first, if not nil, and writes it to dst. It reports
// whether the copy is over: at the end of src, with a nil error, or on an
// error.
func copyOnce(dst io.Writer, src io.Reader, n int64, f *RelayFlow, first func([]byte)) (int64, bool, error) {
	pool := poolFor(int(min(n, relayBufSize)))
	bp := pool.Get()
	defer pool.Put(bp)
	r, rerr := src.Read((*bp)[:min(n, relayBufSize)])
	var written int64
	if r > 0 {
		if first != nil {
			first((*bp)[:r])
		}
		var err error
		if written, err = f.write(dst, (*bp)[:r]); err != nil {
			return written, true, err
		}
	}
	return written, rerr != nil, eofNil(rerr)
}

// copyFirstPiece copies the first non-empty read of src to dst through
// Relay's buffer, giving it to f.First first, and reports whether the copy
// is over.
func copyFirstPiece(ctx context.Context, dst io.Writer, s *relaySource, f *RelayFlow) (int64, bool, error) {
	sock := s.socket()
	for {
		end := false
		if sock != nil {
			var err error
			if end, err = sock.wait(ctx); err != nil {
				return 0, true, err
			}
		}
		n := int64(relayBufSize)
		if !end {
			var err error
			if n, err = f.wait(ctx, relayBufSize); err != nil {
				return 0, true, err
			}
		}
		if written, over, err := copyOnce(dst, s.r, n, f, f.First); over || written > 0 {
			return written, over, err
		}
	}
}

// copyStream copies s to dst through a pooled buffer. A source read
// straight from a socket is waited on until it is readable without the
// buffer; without Wait, a read after one that filled the buffer takes only
// what is already there instead, waiting only when there is nothing. A
// blocked Wait holds no buffer either. Other sources keep the buffer, as
// their reads hold it anyway.
func copyStream(ctx context.Context, dst io.Writer, s *relaySource, f *RelayFlow) (int64, error) {
	sock := s.socket()
	paced := f != nil && f.Wait != nil
	var (
		written int64
		bp      *[]byte
		full    bool
	)
	release := func() {
		if bp != nil {
			relayBufs.Put(bp)
			bp = nil
		}
	}
	defer release()
	for {
		end := false
		// With Wait, always: Wait then paces what is there, and the end
		// passes without it.
		if sock != nil && (!full || paced) {
			release()
			var err error
			if end, err = sock.wait(ctx); err != nil {
				return written, err
			}
		}
		n := int64(relayBufSize)
		if !end {
			// At the end there is nothing for Wait to pace.
			if paced {
				release()
			}
			var err error
			if n, err = f.wait(ctx, relayBufSize); err != nil {
				return written, err
			}
		}
		if bp == nil {
			bp = relayBufs.Get()
		}
		buf := (*bp)[:n]
		var (
			r    int
			rerr error
		)
		if sock != nil && full && !paced {
			var blocked bool
			if r, blocked, rerr = sock.readNow(buf); blocked {
				full = false // wait for it without the buffer
				continue
			}
		} else {
			r, rerr = s.r.Read(buf)
		}
		full = r == len(buf)
		if r > 0 {
			m, err := f.write(dst, buf[:r])
			written += m
			if err != nil {
				return written, err
			}
		}
		if rerr != nil {
			return written, eofNil(rerr)
		}
	}
}

type copyPool interface {
	Get() *[]byte
	Put(bp *[]byte)
}

// A datagramBuffer stays borrowed across a burst, but never across a
// readiness wait or a limiter wait.
type datagramBuffer struct {
	pool copyPool
	bp   *[]byte
}

func (b *datagramBuffer) get() []byte {
	if b.bp == nil {
		b.bp = b.pool.Get()
	}
	return *b.bp
}

func (b *datagramBuffer) release() {
	if b.bp != nil {
		b.pool.Put(b.bp)
		b.bp = nil
	}
}

// copyDatagrams copies one whole datagram per write, including empty ones.
func copyDatagrams(ctx context.Context, dst io.Writer, s *relaySource, f *RelayFlow, pool copyPool) (int64, error) {
	first := f.firstHook()
	if s.datagrams != nil && !s.prefixPending() && s.limit == nil {
		return copySourceDatagrams(ctx, dst, s.datagrams, s.timeouts, f, first)
	}
	buf := &datagramBuffer{pool: pool}
	defer buf.release()
	udp := udpReader(s, buf)
	notify := notifierSource(s)
	paced := f != nil && f.Wait != nil
	var written int64
	for {
		if s.datagrams != nil && !s.prefixPending() && s.limit == nil {
			buf.release()
			n, err := copySourceDatagrams(ctx, dst, s.datagrams, s.timeouts, f, first)
			return written + n, err
		}
		if paced {
			buf.release()
		}
		if notify != nil && buf.bp == nil {
			if _, err := notify.wait(ctx); err != nil {
				return written, err
			}
		}
		if _, err := f.wait(ctx, datagramWaitSize); err != nil {
			return written, err
		}
		var n int
		var err error
		switch {
		case udp != nil && !s.prefixPending():
			n, err = udp()
		case notify != nil:
			var blocked bool
			n, blocked, err = notify.readNow(buf.get())
			if blocked {
				buf.release()
				continue
			}
		default:
			n, err = s.r.Read(buf.get())
		}
		if n > 0 || err == nil {
			packet := (*buf.bp)[:n]
			if first != nil {
				first(packet)
				first = nil
			}
			m, werr := f.write(dst, packet)
			written += m
			if werr != nil {
				return written, werr
			}
		}
		if err != nil {
			return written, eofNil(err)
		}
	}
}

// copySourceDatagrams copies the datagrams of src to dst with one Write
// each, in the buffers that src hands over, refreshing the deadlines of the
// TimeoutConns ts around src before each.
func copySourceDatagrams(ctx context.Context, dst io.Writer, src datagramSource, ts relayTimeouts, f *RelayFlow, first func([]byte)) (int64, error) {
	var written int64
	for {
		if _, err := f.wait(ctx, datagramWaitSize); err != nil {
			return written, err
		}
		if err := ts.refresh(); err != nil {
			return written, err
		}
		bp, err := src.nextDatagram()
		if err != nil {
			return written, eofNil(err)
		}
		if first != nil {
			first(*bp)
			first = nil
		}
		m, err := f.write(dst, *bp)
		putBuf(bp)
		written += m
		if err != nil {
			return written, err
		}
	}
}
