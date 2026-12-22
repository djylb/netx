package netx

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

type notifiedDatagrams struct{ *fakeStream }

func (*notifiedDatagrams) LocalAddr() net.Addr { return &net.UDPAddr{} }

type countedPool struct {
	held, gets int
	stream     bool
}

func (p *countedPool) Get() *[]byte {
	p.held++
	p.gets++
	if p.stream {
		return relayBufs.Get()
	}
	return largeBufs.Get()
}
func (p *countedPool) Put(bp *[]byte) {
	p.held--
	if p.stream {
		relayBufs.Put(bp)
	} else {
		largeBufs.Put(bp)
	}
}

func TestIdleDatagramBuffers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &notifiedDatagrams{newFakeStream(false)}
		listener, peer := packetPair(t)
		queue, err := listener.Dial(peer.LocalAddr())
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		framed := NewFramedConn(b, WithFramedDatagrams())
		defer func() { _ = framed.Close() }()
		var pool [3]countedPool
		done := make(chan error, 3)
		for i, src := range []io.Reader{c, queue, framed} {
			go func() {
				n, err := copyDatagrams(t.Context(), io.Discard, newRelaySource(src), nil, &pool[i])
				if n != 40000 {
					t.Errorf("source %d copied %d bytes", i, n)
				}
				done <- err
			}()
		}
		synctest.Wait()
		if !c.pending() || pool != [3]countedPool{} {
			t.Errorf("initial idle pools %+v", pool)
		}
		msg := make([]byte, 40000)
		c.feed(msg)
		send(t, listener, peer, string(msg))
		if err := NewFramedConn(a).WriteFrame(msg); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !c.pending() || pool != [3]countedPool{{gets: 1}, {}, {}} {
			t.Errorf("idle after transfer %+v", pool)
		}
		c.finish(io.EOF)
		_ = queue.Close()
		_ = a.Close()
		for range 3 {
			if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		}
	})
}

type datagramEnd struct{ *blockingEnd }

func (datagramEnd) LocalAddr() net.Addr { return &net.UDPAddr{} }

func TestRelaySingleExchange(t *testing.T) {
	for _, traffic := range []string{"a", "aa", "ab", "ba", "aba", "abb", "aab"} {
		t.Run(traffic, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clk := timeshim.NewFake(time.Time{})
				a, b := datagramEnd{newBlockingEnd()}, datagramEnd{newBlockingEnd()}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				normal := NewRelayIdleTimeout(time.Minute)
				done := startRelayWithIdleOptions(ctx, a, b, WithRelayIdle(normal), WithRelaySingleExchangeTimeout(time.Second), WithRelayClock(clk))
				synctest.Wait()
				for i, side := range traffic {
					end := a
					if side == 'b' {
						end = b
					}
					// Empty datagrams count as traffic too.
					end.feed <- make([]byte, i)
					synctest.Wait()
				}
				normal.Set(30 * time.Second)
				clk.Advance(time.Second)
				if traffic != "ab" && traffic != "ba" {
					relayStillRunning(t, done)
					clk.Advance(29 * time.Second)
				}
				relayExpired(t, done)
			})
		})
	}
}

func TestIdleStreamBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newFakeStream(false)
		done := make(chan error, 1)
		c := newNotifyCopy(t.Context(), io.Discard, src, nil, nil, func(_ int64, err error) { done <- err })
		pool := &countedPool{stream: true}
		src.feed([]byte("ready"))
		c.run(pool)
		if !src.pending() || pool.gets != 1 || pool.held != 0 {
			t.Errorf("idle stream pool %+v", pool)
		}
		src.finish(io.EOF)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestBusyDatagramBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &notifiedDatagrams{newFakeStream(false)}
		pool := new(countedPool)
		done := make(chan error, 1)
		count := 0
		sink := writerFunc(func(p []byte) (int, error) {
			count++
			if count < 10 {
				src.feed([]byte("again"))
			}
			return len(p), nil
		})
		go func() { _, err := copyDatagrams(t.Context(), sink, newRelaySource(src), nil, pool); done <- err }()
		synctest.Wait()
		src.feed([]byte("start"))
		synctest.Wait()
		_, reads, regs := src.counts()
		if count != 10 || reads != 0 || regs != 2 || pool.gets != 1 || pool.held != 0 {
			t.Errorf("writes=%d reads=%d registrations=%d pool=%+v", count, reads, regs, pool)
		}
		src.finish(io.EOF)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}
