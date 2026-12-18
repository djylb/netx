package memnet

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/netx/deadline"
	"github.com/djylb/netx/internal/bufpool"
	"github.com/djylb/netx/internal/clock"
	"github.com/djylb/netx/internal/netutil"
	"github.com/djylb/timeshim"
)

// Net is an in-process network for tests. Stream connections are pairs of
// bounded byte queues, one per direction, buffered like a socket so that
// both ends may write at once (such as two TLS ends sending close_notify),
// with CloseWrite ending only the sending direction as on TCP; packet
// connections deliver whole datagrams through bounded queues and drop them
// when full, as UDP does. Addresses are host:port strings, and port 0 picks
// a free port. Resolve answers from SetHost, else parses the host as an
// address.
//
// SetLink injects faults per address and direction. A delay or rate sets
// when bytes and datagrams arrive, not how long a write takes: reads wait
// for the arrival, in order on streams, and writes return once queued, as
// on a socket. A stream write blocks only while the bytes in flight and
// unread fill the 256 KiB window of its direction, like a send window,
// never for the delay itself; datagram writes never block. A FIN or an RST
// (Close after SetLinger(0)) arrives behind the bytes before it; the end
// that sends an RST fails at once. Clock and Rand, when set before the Net is used, drive the
// delays and losses; deadlines are wall-clock times, as on sockets. All
// methods are safe for concurrent use.
type Net struct {
	// Clock runs link delays and rates; nil is the system clock.
	Clock timeshim.Clock
	// Rand draws datagram losses; nil draws from math/rand/v2's global
	// source. It is used under a lock of the Net.
	Rand   *rand.Rand
	faults faults

	mu        sync.Mutex
	listeners map[string]*listener
	dialPorts map[string]bool // reserved by live DialFrom clients
	packets   map[string]*packetConn
	hosts     map[string][]netip.Addr
	next      int
}

// New returns an empty network.
func New() *Net {
	return new(Net)
}

// SetHost makes Resolve answer name with addrs; no addrs removes name.
func (n *Net) SetHost(name string, addrs ...netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(addrs) == 0 {
		delete(n.hosts, name)
		return
	}
	if n.hosts == nil {
		n.hosts = make(map[string][]netip.Addr)
	}
	n.hosts[name] = slices.Clone(addrs)
}

const network = "tcp"

// errReset is a connection reset by the peer, as the OS reports it.
var errReset error = &net.OpError{Op: "read", Net: network, Err: os.NewSyscallError("read", errCodeReset)}

// errRefused is a connect to nothing listening, as the OS reports it.
var errRefused error = &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", errCodeRefused)}

func (n *Net) bindLocked(addr string, used func(string) bool) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if port == "0" {
		for range 65535 {
			n.advancePort()
			a := net.JoinHostPort(host, strconv.Itoa(n.next))
			if !used(a) {
				return a, nil
			}
		}
		return "", errors.New("memnet: no free port")
	}
	if used(addr) {
		return "", errors.New("memnet: address in use")
	}
	return addr, nil
}

func (n *Net) advancePort() {
	if n.next == 0 {
		n.next = 40000
	}
	n.next = n.next%65535 + 1
}

func (n *Net) streamAddressUsed(addr string) bool {
	return n.listeners[addr] != nil || n.dialPorts[addr]
}

// Listen opens a stream listener at addr; the network is ignored.
func (n *Net) Listen(_ context.Context, _, addr string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	a, err := n.bindLocked(addr, n.streamAddressUsed)
	if err != nil {
		return nil, err
	}
	l := &listener{n: n, addr: memAddr{network, a}, ch: make(chan net.Conn), done: make(chan struct{})}
	if n.listeners == nil {
		n.listeners = make(map[string]*listener)
	}
	n.listeners[a] = l
	return l, nil
}

// Listening reports a stream listener at addr.
func (n *Net) Listening(addr string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.listeners[addr] != nil
}

// Dial connects to the stream listener at addr; both ends have no address
// ("pipe"). A dial to no listener, or over a link that is Off, is refused
// with ECONNREFUSED, as the system reports it.
func (n *Net) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	return n.dial(ctx, netip.Addr{}, addr)
}

// DialFrom is Dial from host src: the dialer's LocalAddr and the accepted
// end's RemoteAddr are src with an ephemeral port, so a listener sees
// distinct client sources (per-source limits). The network is ignored.
// From(src) dials this way.
func (n *Net) DialFrom(ctx context.Context, _ string, src netip.Addr, addr string) (net.Conn, error) {
	return n.dial(ctx, src, addr)
}

// From returns n as seen from host src: its Dial is DialFrom(src), and
// everything else is n's.
func (n *Net) From(src netip.Addr) *Host { return &Host{n, src} }

// Host is a Net as one host sees it; From returns it.
type Host struct {
	*Net
	src netip.Addr
}

// Dial connects from the host to a listener, as DialFrom does.
func (h *Host) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	return h.dial(ctx, h.src, addr)
}

func (n *Net) dial(ctx context.Context, src netip.Addr, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n.LinkOf(addr).To.Off {
		return nil, errRefused
	}
	n.mu.Lock()
	l := n.listeners[addr]
	if l == nil {
		n.mu.Unlock()
		return nil, errRefused
	}
	var local, remote net.Addr
	var port string
	if src.IsValid() {
		var err error
		port, err = n.bindLocked(net.JoinHostPort(src.String(), "0"), n.streamAddressUsed)
		if err != nil {
			n.mu.Unlock()
			return nil, err
		}
		if n.dialPorts == nil {
			n.dialPorts = make(map[string]bool)
		}
		n.dialPorts[port] = true
		local, remote = memAddr{network, port}, l.addr
	}
	n.mu.Unlock()
	c0, s0 := halfPipe()
	c := n.track(c0, addr, true, local, remote, port)
	s := n.track(s0, addr, false, remote, local, "")
	var err error
	select {
	case l.ch <- s:
		return c, nil
	case <-l.done:
		err = errRefused
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = c.Close()
	_ = s.Close()
	return nil, err
}

// ListenPacket opens a packet endpoint at addr; the network is ignored.
// Datagrams to an address where nothing listens are dropped.
func (n *Net) ListenPacket(_ context.Context, _, addr string) (net.PacketConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	a, err := n.bindLocked(addr, func(s string) bool { _, ok := n.packets[s]; return ok })
	if err != nil {
		return nil, err
	}
	p := &packetConn{n: n, addr: memAddr{"udp", a}, done: make(chan struct{})}
	if n.packets == nil {
		n.packets = make(map[string]*packetConn)
	}
	n.packets[a] = p
	return p, nil
}

// Resolve returns the addresses of host: those SetHost gave, or host
// itself if it is an IP address, or else a *net.DNSError that IsNotFound.
func (n *Net) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	a, ok := n.hosts[host]
	n.mu.Unlock()
	if ok {
		return slices.Clone(a), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{ip}, nil
}

type memAddr struct{ net, s string }

func (a memAddr) Network() string { return a.net }
func (a memAddr) String() string  { return a.s }

type listener struct {
	n    *Net
	addr memAddr
	ch   chan net.Conn
	once sync.Once
	done chan struct{}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.n.mu.Lock()
		delete(l.n.listeners, l.addr.s)
		l.n.mu.Unlock()
	})
	return nil
}

func (l *listener) Addr() net.Addr { return l.addr }

// packetQueue is the most datagrams that have arrived at an endpoint and
// wait to be read; more are dropped on arrival, as a full socket buffer
// drops them. Datagrams in flight take no room.
const packetQueue = 256

type datagram struct {
	at   time.Time // when it arrives
	b    []byte
	from net.Addr
}

type packetConn struct {
	n    *Net
	addr memAddr
	once sync.Once
	done chan struct{} // closed under mu

	mu      sync.Mutex
	in      []datagram // arrived, then in flight, by arrival time; under mu
	arrived int        // the first datagrams of in that have arrived; under mu
	changed notify     // under mu

	rdl, wdl deadline.Deadline
}

// admitLocked takes the datagrams that have arrived by now into the
// receive queue, in arrival order, dropping those that find it full.
func (p *packetConn) admitLocked(now time.Time) {
	j := p.arrived
	for j < len(p.in) && !now.Before(p.in[j].at) {
		j++
	}
	keep := min(j, packetQueue)
	p.in = slices.Delete(p.in, keep, j)
	p.arrived = keep
}

// dropInFlight drops the datagrams in flight whose links are cut: those to
// it if to, those from the address from if not empty.
func (p *packetConn) dropInFlight(now time.Time, to bool, from string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.admitLocked(now)
	kept := p.in[:p.arrived]
	for _, d := range p.in[p.arrived:] {
		if !to && (from == "" || d.from.String() != from) {
			kept = append(kept, d)
		}
	}
	clear(p.in[len(kept):])
	p.in = kept
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	clk := timeshim.Or(p.n.Clock)
	for {
		p.mu.Lock()
		if clock.IsClosed(p.done) {
			p.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		expired := p.rdl.Done()
		if clock.IsClosed(expired) {
			p.mu.Unlock()
			return 0, nil, os.ErrDeadlineExceeded
		}
		var next time.Time
		p.admitLocked(clk.Now())
		if p.arrived > 0 {
			d := p.in[0]
			p.in[0] = datagram{}
			p.in = p.in[1:]
			p.arrived--
			p.mu.Unlock()
			return copy(b, d.b), d.from, nil
		}
		if len(p.in) > 0 {
			next = p.in[0].at
		}
		changed := p.changed.wait()
		p.mu.Unlock()
		if err := waitArrival(clk, next, changed, expired); err != nil {
			return 0, nil, err
		}
	}
}

// WriteTo queues the datagram at the destination to arrive after the
// delays and the serialization of the links; it never waits for them.
func (p *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if clock.IsClosed(p.done) {
		return 0, net.ErrClosed
	}
	if p.wdl.Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	if len(b) > bufpool.MaxDatagram {
		return 0, errors.New("memnet: datagram too large")
	}
	if addr == nil || netutil.IsNilPointer(addr) {
		return 0, errors.New("memnet: nil destination")
	}
	name := addr.String()
	p.n.mu.Lock()
	dst := p.n.packets[name]
	p.n.mu.Unlock()
	if dst == nil {
		return len(b), nil
	}
	// the link of the destination (towards it) and of the source (out of it)
	to, from := p.n.LinkOf(name).To, p.n.LinkOf(p.addr.s).From
	if to.Off || from.Off || p.n.lose(max(to.Loss, from.Loss)) {
		return len(b), nil
	}
	dst.mu.Lock()
	defer dst.mu.Unlock()
	if clock.IsClosed(dst.done) {
		return len(b), nil
	}
	now := timeshim.Or(p.n.Clock).Now()
	dst.admitLocked(now)
	tx := p.n.serialize(linkDir{name, true}, now, len(b), to.Rate)
	out := p.n.serialize(linkDir{p.addr.s, false}, now, len(b), from.Rate)
	d := datagram{at: now.Add(addDelay(max(tx, out), addDelay(to.Delay, from.Delay))), b: slices.Clone(b), from: p.addr}
	// A datagram overtakes those that arrive later, as on a network; at
	// the same time they keep the order they were sent in.
	i := len(dst.in)
	for i > 0 && d.at.Before(dst.in[i-1].at) {
		i--
	}
	dst.in = slices.Insert(dst.in, i, d)
	dst.admitLocked(now) // undelayed: it may find the queue full
	dst.changed.signal()
	return len(b), nil
}

// reserveLink queues size bytes on a link of the given rate that is busy
// until *next, and returns how long from now until they are serialized.
func reserveLink(now time.Time, next *time.Time, size int, rate int64) time.Duration {
	if rate <= 0 {
		return 0
	}
	start := now
	if next.After(now) {
		start = *next
	}
	*next = start.Add(transmission(size, rate))
	return next.Sub(now)
}

func (p *packetConn) Close() error {
	p.once.Do(func() {
		p.mu.Lock()
		close(p.done)
		p.in, p.arrived = nil, 0
		p.changed.signal()
		p.mu.Unlock()
		p.rdl.Stop()
		p.wdl.Stop()
		p.n.mu.Lock()
		delete(p.n.packets, p.addr.s)
		p.n.mu.Unlock()
	})
	return nil
}

func (p *packetConn) LocalAddr() net.Addr { return p.addr }

func (p *packetConn) SetDeadline(t time.Time) error { p.wdl.Set(t); return p.SetReadDeadline(t) }

func (p *packetConn) SetReadDeadline(t time.Time) error {
	p.rdl.Set(t)
	return nil
}

func (p *packetConn) SetWriteDeadline(t time.Time) error { p.wdl.Set(t); return nil }

// notify wakes the waiters of a state change; its owner's lock guards it.
type notify struct{ ch chan struct{} }

// wait returns a channel that the next signal closes.
func (n *notify) wait() <-chan struct{} {
	if n.ch == nil {
		n.ch = make(chan struct{})
	}
	return n.ch
}

// signal wakes every waiter.
func (n *notify) signal() {
	if n.ch != nil {
		close(n.ch)
		n.ch = nil
	}
}

// waitArrival blocks until changed is closed or clk reaches at (no time if
// at is zero), or fails once expired is closed.
func waitArrival(clk timeshim.Clock, at time.Time, changed, expired <-chan struct{}) error {
	var due <-chan time.Time
	if !at.IsZero() {
		t := timeshim.NewTimerAt(clk, at)
		defer t.Stop()
		due = t.C
	}
	select {
	case <-changed:
	case <-due:
	case <-expired:
		return os.ErrDeadlineExceeded
	}
	return nil
}

// halfConn is one end of a stream connection: r carries the peer's bytes,
// w ours, so CloseWrite is a FIN (the peer reads EOF and may still write)
// and Close ends both directions.
type halfConn struct {
	r, w    *streamDir
	linger0 atomic.Bool // Close resets (SetLinger(0)): the peer gets ECONNRESET; atomic as net.TCPConn allows SetLinger beside Close
}

// Pipe returns the two ends of an in-memory stream connection buffered like
// a socket, 256 KiB in each direction, unlike net.Pipe, whose unbuffered
// writes block two ends that write at once until one reads. CloseWrite ends
// the writing direction alone, and after SetLinger(0) Close resets the
// connection: the peer's reads and writes fail with ECONNRESET.
func Pipe() (net.Conn, net.Conn) {
	// The caller owns both ends and closes them independently.
	//goland:noinspection GoResourceLeak
	return halfPipe()
}

// halfPipe is Pipe with the concrete ends.
func halfPipe() (*halfConn, *halfConn) {
	ab, ba := new(streamDir), new(streamDir)
	return &halfConn{r: ba, w: ab}, &halfConn{r: ab, w: ba}
}

func (c *halfConn) Read(p []byte) (int, error)  { return c.r.read(p) }
func (c *halfConn) Write(p []byte) (int, error) { return c.w.write(p) }
func (c *halfConn) CloseWrite() error           { c.w.closeWrite(); return nil }

// Unsent reports the bytes written that the link has not yet serialized at
// the rate of its address and direction, as SIOCOUTQNSD reports a
// socket's: those queued behind the rate, not those in flight or unread.
// It is always known (ok true) and 0 without a rate.
func (c *halfConn) Unsent() (n uint64, ok bool) { return c.w.unsent(), true }
func (c *halfConn) Close() error {
	if c.linger0.Load() {
		// The RST goes out behind the bytes in flight; the peer's
		// writes fail once it arrives.
		c.r.resetAt(c.w.reset())
	}
	c.w.closeWrite()
	c.r.closeRead()
	return nil
}

// SetLinger is net.TCPConn's: 0 makes Close a reset (RST), anything else
// an orderly close.
func (c *halfConn) SetLinger(sec int) error            { c.linger0.Store(sec == 0); return nil }
func (c *halfConn) LocalAddr() net.Addr                { return pipeAddr{} }
func (c *halfConn) RemoteAddr() net.Addr               { return pipeAddr{} }
func (c *halfConn) SetReadDeadline(t time.Time) error  { c.r.rdl.Set(t); return nil }
func (c *halfConn) SetWriteDeadline(t time.Time) error { c.w.wdl.Set(t); return nil }
func (c *halfConn) SetDeadline(t time.Time) error {
	c.r.rdl.Set(t)
	c.w.wdl.Set(t)
	return nil
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// streamBuf is the bytes one direction holds, in flight and arrived,
// before a write blocks, of the order of a socket buffer.
const streamBuf = 256 << 10

// streamDir is one direction of a stream connection: a bounded byte queue
// whose bytes arrive, in order, at the times their link stamps on them.
type streamDir struct {
	mu       sync.Mutex
	buf      []byte    // in flight and arrived, in order
	segs     []segment // the runs of buf by arrival time, covering it
	last     time.Time // the latest arrival of the bytes queued so far
	fin      time.Time // when the FIN arrives, once wclosed
	rstAt    time.Time // when the RST arrives, once rst
	wclosed  bool      // FIN: the reader gets EOF once drained
	rst      bool      // RST: once it arrives, reads fail when drained and writes at once
	rclosed  bool      // the reader closed: writes fail
	changed  notify
	rdl, wdl deadline.Deadline

	// The connection of a Net whose link the bytes cross and its clock,
	// set before use; nil on a Pipe, whose bytes arrive at once.
	via *faultConn
	clk timeshim.Clock
}

// segment is a run of n queued bytes that arrive at the time at; the zero
// time is at once. A link with a rate serializes them one after another,
// the last at the time sent (the zero time: at once).
type segment struct {
	at, sent time.Time
	rate     int64
	n        int
}

// arrivalLocked returns the segment of size bytes sent now (a FIN for 0):
// they arrive after the link serializes them behind the earlier bytes at
// its rate, and its delay.
func (d *streamDir) arrivalLocked(size int) segment {
	s := segment{n: size}
	if d.via == nil {
		return s
	}
	l := d.via.link()
	if l.Delay <= 0 && l.Rate <= 0 {
		return s
	}
	now := d.clk.Now()
	tx := d.via.n.serialize(linkDir{d.via.addr, d.via.to}, now, size, l.Rate)
	if l.Rate > 0 {
		s.sent, s.rate = now.Add(tx), l.Rate
	}
	s.at = now.Add(addDelay(tx, l.Delay))
	return s
}

// stampLocked returns when an event sent now behind the queued bytes
// arrives: a FIN or RST, which never overtakes them.
func (d *streamDir) stampLocked() time.Time {
	if at := d.arrivalLocked(0).at; at.After(d.last) {
		return at
	}
	return d.last
}

// unsent returns how many queued bytes the link has not yet serialized.
func (d *streamDir) unsent() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	var n uint64
	var now time.Time
	read := false
	for _, s := range d.segs {
		if s.sent.IsZero() {
			continue
		}
		if !read {
			now, read = d.clk.Now(), true
		}
		if left := s.sent.Sub(now); left > 0 {
			n += min(uint64(s.n), serialized(left, s.rate))
		}
	}
	return n
}

// reachedLocked reports whether the arrival time at has come; the zero
// time always has.
func (d *streamDir) reachedLocked(at time.Time) bool {
	return at.IsZero() || !d.clk.Now().Before(at)
}

// arrivedLocked returns how many of the first limit queued bytes have
// arrived and, if that is fewer, when the next of them arrive.
func (d *streamDir) arrivedLocked(limit int) (int, time.Time) {
	var now time.Time
	read := false
	k := 0
	for _, s := range d.segs {
		if k >= limit {
			break
		}
		if !s.at.IsZero() {
			if !read {
				now, read = d.clk.Now(), true
			}
			if now.Before(s.at) {
				return k, s.at
			}
		}
		k += s.n
	}
	return min(k, limit), time.Time{}
}

// consumeLocked drops the first n queued bytes.
func (d *streamDir) consumeLocked(n int) {
	d.buf = d.buf[n:]
	for n > 0 {
		if s := &d.segs[0]; s.n > n {
			s.n -= n
			return
		}
		n -= d.segs[0].n
		d.segs[0] = segment{}
		d.segs = d.segs[1:]
	}
}

func (d *streamDir) read(p []byte) (int, error) {
	for {
		d.mu.Lock()
		var next time.Time
		switch {
		case d.rclosed && d.rst:
			d.mu.Unlock()
			return 0, errReset
		case d.rclosed:
			d.mu.Unlock()
			return 0, io.ErrClosedPipe
		case d.rst && len(d.buf) == 0 && d.reachedLocked(d.rstAt):
			d.mu.Unlock()
			return 0, errReset
		case d.rdl.Err() != nil:
			d.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		case len(d.buf) > 0:
			if len(p) == 0 {
				d.mu.Unlock()
				return 0, nil
			}
			var n int
			if n, next = d.arrivedLocked(len(p)); n > 0 {
				copy(p, d.buf[:n])
				d.consumeLocked(n)
				d.changed.signal()
				d.mu.Unlock()
				return n, nil
			}
		case d.wclosed && d.reachedLocked(d.fin):
			d.mu.Unlock()
			return 0, io.EOF
		case d.wclosed && d.rst:
			next = d.fin
			if d.rstAt.Before(next) {
				next = d.rstAt
			}
		case d.wclosed:
			next = d.fin
		case d.rst:
			next = d.rstAt
		}
		ch := d.changed.wait()
		d.mu.Unlock()
		if err := waitArrival(d.clk, next, ch, d.rdl.Done()); err != nil {
			return 0, err
		}
	}
}

// write queues p to arrive at the times its link stamps on it; it blocks
// only while the queue is full.
func (d *streamDir) write(p []byte) (int, error) {
	n := 0
	for {
		d.mu.Lock()
		switch {
		case n > 0 && n == len(p):
			// Every byte is queued: the write is done, as on TCP, even
			// if the reader has drained them and closed since.
			d.mu.Unlock()
			return n, nil
		case d.rst && d.reachedLocked(d.rstAt):
			d.mu.Unlock()
			return n, errReset
		case d.wclosed:
			d.mu.Unlock()
			return n, io.ErrClosedPipe
		case d.rclosed:
			d.mu.Unlock()
			return n, io.ErrClosedPipe
		case d.wdl.Err() != nil:
			d.mu.Unlock()
			return n, os.ErrDeadlineExceeded
		case n == len(p):
			d.mu.Unlock()
			return n, nil
		}
		if free := streamBuf - len(d.buf); free > 0 {
			k := min(free, len(p)-n)
			s := d.arrivalLocked(k)
			if s.at.After(d.last) {
				d.last = s.at
			}
			d.buf = append(d.buf, p[n:n+k]...)
			// Bytes serialized at once merge with the run before that
			// arrives with them; serialized bytes keep their own times.
			if last := len(d.segs) - 1; last >= 0 && s.sent.IsZero() && d.segs[last].sent.IsZero() && d.segs[last].at.Equal(s.at) {
				d.segs[last].n += k
			} else {
				d.segs = append(d.segs, s)
			}
			n += k
			d.changed.signal()
			d.mu.Unlock()
			continue
		}
		ch := d.changed.wait()
		d.mu.Unlock()
		select {
		case <-ch:
		case <-d.wdl.Done():
			return n, os.ErrDeadlineExceeded
		}
	}
}

// closeWrite sends a FIN, which arrives after the queued bytes.
func (d *streamDir) closeWrite() {
	d.mu.Lock()
	if !d.wclosed {
		d.wclosed = true
		d.fin = d.stampLocked()
		d.wdl.Stop()
		d.changed.signal()
	}
	d.mu.Unlock()
}

// reset sends an RST behind the queued bytes and returns when it arrives.
func (d *streamDir) reset() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.rst {
		d.resetLocked(d.stampLocked())
	}
	return d.rstAt
}

// resetAt marks an RST that arrives at the time at (the zero time: at
// once): from then writes fail with errReset, and reads too once drained.
func (d *streamDir) resetAt(at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.rst {
		d.resetLocked(at)
	}
}

func (d *streamDir) resetLocked(at time.Time) {
	d.rst, d.rstAt = true, at
	d.changed.signal()
}

func (d *streamDir) closeRead() {
	d.mu.Lock()
	if !d.rclosed {
		d.rclosed = true
		d.rdl.Stop()
		d.buf, d.segs = nil, nil
		d.changed.signal()
	}
	d.mu.Unlock()
}
