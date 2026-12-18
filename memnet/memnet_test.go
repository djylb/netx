package memnet

import (
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/lifecycle/rt"
	"github.com/djylb/timeshim"
)

func pair(t *testing.T, n *Net, from netip.Addr) (net.Conn, net.Conn, string) {
	t.Helper()
	ctx := context.Background()
	l, err := n.Listen(ctx, "tcp", "10.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	acc := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); acc <- c }()
	var c net.Conn
	if from.IsValid() {
		c, err = n.From(from).Dial(ctx, "tcp", l.Addr().String())
	} else {
		c, err = n.Dial(ctx, "tcp", l.Addr().String())
	}
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	t.Cleanup(func() { _, _ = c.Close(), s.Close() })
	return c, s, l.Addr().String()
}

func waitTimer(t *testing.T, c *timeshim.Fake) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.WaitPending(ctx, 1); err != nil {
		t.Fatal(err)
	}
}

// A delay holds the bytes, not the write, until it passes, in its
// direction only.
func TestLinkDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Delay: time.Second}})
		start := time.Now()
		if _, err := c.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("the write took %v", d)
		}
		b := make([]byte, 2)
		if _, err := io.ReadFull(s, b); err != nil || string(b) != "hi" {
			t.Fatalf("%q %v", b, err)
		}
		if d := time.Since(start); d != time.Second {
			t.Errorf("arrived after %v", d)
		}
		start = time.Now()
		if _, err := s.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "ok" {
			t.Errorf("%q %v", b, err)
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("the undelayed direction took %v", d)
		}
	})
}

// A delay runs on Net.Clock: the bytes arrive when it is advanced.
func TestLinkDelayClock(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(0, 0))
	n := New()
	n.Clock = clk
	c, s, addr := pair(t, n, netip.Addr{})
	n.SetLink(addr, LinkPair{To: Link{Delay: time.Second}})
	got := make(chan []byte, 1)
	go func() { b := make([]byte, 2); _, _ = io.ReadFull(s, b); got <- b }()
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	waitTimer(t, clk)
	clk.Advance(time.Second - time.Nanosecond)
	select {
	case <-got:
		t.Fatal("delivered before the delay")
	default:
	}
	clk.Advance(time.Nanosecond)
	if b := <-got; string(b) != "hi" {
		t.Errorf("%q", b)
	}
}

// A delayed write returns at once, so a caller may write under a lock that
// another goroutine waits for: in a synctest bubble the reader's wait still
// lets time advance. Holding the writer for the delay hung here.
func TestDelayedWriteUnderLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Delay: time.Second}})
		start := time.Now()
		var mu sync.Mutex
		var wrote bool // under mu
		locked := make(chan struct{})
		go func() {
			mu.Lock()
			defer mu.Unlock()
			close(locked)
			_, err := c.Write([]byte("x"))
			wrote = err == nil
		}()
		<-locked
		mu.Lock()
		ok := wrote
		mu.Unlock()
		if !ok {
			t.Fatal("the write failed")
		}
		if _, err := io.ReadFull(s, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d != time.Second {
			t.Errorf("arrived after %v", d)
		}
	})
}

// A rate serializes the bytes behind each other; the writes do not wait.
func TestLinkRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Rate: 1000}})
		start := time.Now()
		if _, err := c.Write(make([]byte, 2000)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("the writes took %v", d)
		}
		buf := make([]byte, 3000)
		for _, want := range []struct {
			n  int
			at time.Duration
		}{{2000, 2 * time.Second}, {1000, 3 * time.Second}} {
			k, err := s.Read(buf)
			if k != want.n || err != nil || time.Since(start) != want.at {
				t.Fatalf("read %d, %v after %v; want %d after %v", k, err, time.Since(start), want.n, want.at)
			}
		}
	})
}

// Unsent counts the bytes queued behind the rate of the link, shared by its
// streams, as SIOCOUTQNSD does: not those serialized and in flight or
// unread.
func TestUnsent(t *testing.T) {
	type unsentReporter interface{ Unsent() (uint64, bool) }
	synctest.Test(t, func(t *testing.T) {
		n := New()
		l, err := n.Listen(t.Context(), "tcp", "10.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		addr := l.Addr().String()
		n.SetLink(addr, LinkPair{To: Link{Rate: 1000, Delay: 5 * time.Second}})
		var conns [2]net.Conn
		for i, size := range []int{2000, 1000} {
			acc := make(chan net.Conn, 1)
			go func() { s, _ := l.Accept(); acc <- s }()
			c, err := n.Dial(t.Context(), "tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			s := <-acc
			t.Cleanup(func() { _, _ = c.Close(), s.Close() })
			if _, err := c.Write(make([]byte, size)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Write(make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
			if u, ok := s.(unsentReporter).Unsent(); u != 0 || !ok {
				t.Errorf("unsent %d, %v without a rate; want 0, true", u, ok)
			}
			conns[i] = c
		}
		start := time.Now()
		for _, want := range []struct {
			at     time.Duration
			c0, c1 uint64
		}{
			{0, 2000, 1000},
			{500 * time.Millisecond, 1500, 1000},
			{2500 * time.Millisecond, 0, 500},   // c1 waits behind c0 on the link
			{2500*time.Millisecond + 1, 0, 500}, // a partial byte is unsent
			{3 * time.Second, 0, 0},             // serialized, still in flight
			{9 * time.Second, 0, 0},             // arrived, unread
		} {
			time.Sleep(want.at - time.Since(start))
			for i, w := range []uint64{want.c0, want.c1} {
				if u, ok := conns[i].(unsentReporter).Unsent(); u != w || !ok {
					t.Errorf("conn %d after %v: unsent %d, %v; want %d, true", i, want.at, u, ok, w)
				}
			}
		}
	})
	a, _ := Pipe()
	defer func() { _ = a.Close() }()
	_, _ = a.Write([]byte("x"))
	if u, ok := a.(unsentReporter).Unsent(); u != 0 || !ok {
		t.Errorf("pipe unsent %d, %v; want 0, true", u, ok)
	}
}

// serialized rounds up without wrapping at the largest count.
func TestSerializedMax(t *testing.T) {
	// d·rate = 5^9·(2^73-1) = (2^64-1)·1s + a remainder.
	if n := serialized(1953125*439*2298041, 9361973132609); n != math.MaxUint64 {
		t.Errorf("serialized %d; want MaxUint64", n)
	}
	if n := serialized(time.Second+1, 1000); n != 1001 {
		t.Errorf("serialized %d; want 1001", n)
	}
}

// Bytes arrive in the order they were written, a byte at a time if read so,
// even when a later write has a shorter delay.
func TestDelayKeepsOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Delay: 2 * time.Second}})
		start := time.Now()
		_, _ = c.Write([]byte("ab"))
		time.Sleep(time.Second)
		_, _ = c.Write([]byte("cd"))
		n.SetLink(addr, LinkPair{})
		_, _ = c.Write([]byte("ef"))
		two, three := 2*time.Second, 3*time.Second
		for i, want := range []struct {
			b  byte
			at time.Duration
		}{{'a', two}, {'b', two}, {'c', three}, {'d', three}, {'e', three}, {'f', three}} {
			b := make([]byte, 1)
			if _, err := s.Read(b); err != nil || b[0] != want.b || time.Since(start) != want.at {
				t.Fatalf("byte %d: %q %v after %v; want %q after %v", i, b, err, time.Since(start), want.b, want.at)
			}
		}
	})
}

// CloseWrite sends a FIN that arrives after the bytes before it, and no
// earlier than the delay when there are none.
func TestDelayedCloseWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Delay: time.Second}, From: Link{Delay: time.Second}})
		start := time.Now()
		_, _ = c.Write([]byte("data"))
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
		_ = s.(interface{ CloseWrite() error }).CloseWrite()
		b, err := io.ReadAll(s)
		if err != nil || string(b) != "data" || time.Since(start) != time.Second {
			t.Fatalf("%q %v after %v", b, err, time.Since(start))
		}
		if k, err := c.Read(make([]byte, 1)); k != 0 || err != io.EOF || time.Since(start) != time.Second {
			t.Fatalf("FIN alone: %d %v after %v", k, err, time.Since(start))
		}
	})
}

// Deadlines end reads that wait for delayed bytes and writes that wait for
// room in a buffer full of them.
func TestDelayDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Delay: time.Second}})
		start := time.Now()
		_, _ = c.Write([]byte("x"))
		_ = s.SetReadDeadline(start.Add(time.Second / 2))
		if _, err := s.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != time.Second/2 {
			t.Fatalf("read: %v after %v", err, time.Since(start))
		}
		_ = s.SetReadDeadline(time.Time{})
		if _, err := s.Read(make([]byte, 1)); err != nil || time.Since(start) != time.Second {
			t.Fatalf("read: %v after %v", err, time.Since(start))
		}
		start = time.Now()
		_ = c.SetWriteDeadline(start.Add(time.Second / 4))
		if k, err := c.Write(make([]byte, streamBuf+1)); k != streamBuf || !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != time.Second/4 {
			t.Fatalf("write: %d %v after %v", k, err, time.Since(start))
		}
	})
}

// Datagrams arrive at their time: those sent together in order, a later
// one with a shorter delay first. Those that find the receive queue full on
// arrival are dropped, and Close ends a read that waits for one.
func TestPacketDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		a, b, dst := packetPair(t, n)
		n.SetLink(dst.String(), LinkPair{To: Link{Delay: 2 * time.Second}})
		start := time.Now()
		_, _ = a.WriteTo([]byte("slow"), dst)
		n.SetLink(dst.String(), LinkPair{To: Link{Delay: time.Second}})
		for i := range 3 {
			_, _ = a.WriteTo([]byte{byte(i)}, dst)
		}
		buf := make([]byte, 8)
		for i := range 3 {
			k, _, err := b.ReadFrom(buf)
			if err != nil || k != 1 || buf[0] != byte(i) || time.Since(start) != time.Second {
				t.Fatalf("datagram %d: %q %v after %v", i, buf[:k], err, time.Since(start))
			}
		}
		k, _, err := b.ReadFrom(buf)
		if err != nil || string(buf[:k]) != "slow" || time.Since(start) != 2*time.Second {
			t.Fatalf("%q %v after %v", buf[:k], err, time.Since(start))
		}
		for i := range packetQueue + 1 {
			_, _ = a.WriteTo([]byte{byte(i)}, dst)
		}
		time.Sleep(2 * time.Second)
		for i := range packetQueue {
			if k, _, err := b.ReadFrom(buf); err != nil || k != 1 || buf[0] != byte(i) {
				t.Fatalf("queued datagram %d: %q %v", i, buf[:k], err)
			}
		}
		_ = b.SetReadDeadline(time.Now().Add(time.Hour))
		if _, _, err := b.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a datagram that found the queue full was kept: %v", err)
		}
		_ = b.SetReadDeadline(time.Time{})
		_, _ = a.WriteTo([]byte("late"), dst)
		done := make(chan error, 1)
		go func() { _, _, err := b.ReadFrom(buf); done <- err }()
		synctest.Wait()
		_ = b.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after Close: %v", err)
		}
	})
}

// packetPair opens two packet endpoints, a sending to b at dst; b is closed
// by the caller or at the end of the test.
func packetPair(t *testing.T, n *Net) (net.PacketConn, net.PacketConn, net.Addr) {
	t.Helper()
	a, err := n.ListenPacket(t.Context(), "udp", "10.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := n.ListenPacket(t.Context(), "udp", "10.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = a.Close(), b.Close() })
	return a, b, b.LocalAddr()
}

// Datagrams in flight take no room in the receive queue: a long delay
// with a steady sender and a prompt reader drops nothing.
func TestPacketDelayInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		a, b, dst := packetPair(t, n)
		n.SetLink(dst.String(), LinkPair{To: Link{Delay: 10 * time.Second}})
		const count = 3000 // 1000 in flight at once, four queues' worth
		go func() {
			for i := range count {
				_, _ = a.WriteTo([]byte{byte(i >> 8), byte(i)}, dst)
				time.Sleep(10 * time.Millisecond)
			}
		}()
		buf := make([]byte, 2)
		for i := range count {
			if k, _, err := b.ReadFrom(buf); err != nil || k != 2 || int(buf[0])<<8|int(buf[1]) != i {
				t.Fatalf("datagram %d: %x %v", i, buf[:k], err)
			}
		}
	})
}

// Turning a link Off drops the datagrams in flight on it; those that have
// arrived stay to be read.
func TestPacketOffDropsInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		a, b, dst := packetPair(t, n)
		n.SetLink(dst.String(), LinkPair{To: Link{Delay: time.Second}})
		_, _ = a.WriteTo([]byte("kept"), dst)
		time.Sleep(time.Second)
		_, _ = a.WriteTo([]byte("lost"), dst)
		time.Sleep(time.Second / 2)
		n.SetLink(dst.String(), LinkPair{To: Link{Off: true}})
		n.SetLink(dst.String(), LinkPair{})
		buf := make([]byte, 8)
		if k, _, err := b.ReadFrom(buf); err != nil || string(buf[:k]) != "kept" {
			t.Fatalf("%q %v", buf[:k], err)
		}
		_ = b.SetReadDeadline(time.Now().Add(time.Hour))
		if k, _, err := b.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a datagram in flight over a cut link arrived: %q %v", buf[:k], err)
		}
	})
}

// An RST goes out behind the bytes in flight: the peer reads them, then
// fails with ECONNRESET once it arrives, reading and writing; the end that
// reset fails at once.
func TestDelayedReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		c, s, addr := pair(t, n, netip.Addr{})
		n.SetLink(addr, LinkPair{To: Link{Delay: time.Second}})
		start := time.Now()
		_, _ = c.Write([]byte("data"))
		_ = c.(interface{ SetLinger(sec int) error }).SetLinger(0)
		_ = c.Close()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, errCodeReset) || time.Since(start) != 0 {
			t.Fatalf("local read after the reset: %v after %v", err, time.Since(start))
		}
		b := make([]byte, 8)
		if k, err := s.Read(b); err != nil || string(b[:k]) != "data" || time.Since(start) != time.Second {
			t.Fatalf("%q %v after %v", b[:k], err, time.Since(start))
		}
		if _, err := s.Read(b); !errors.Is(err, errCodeReset) || time.Since(start) != time.Second {
			t.Fatalf("read after the data: %v after %v", err, time.Since(start))
		}
		if _, err := s.Write([]byte("x")); !errors.Is(err, errCodeReset) {
			t.Fatalf("write after the reset arrived: %v", err)
		}
	})
}

// A rate is shared by the streams that cross the link in one direction.
func TestLinkRateShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := New()
		l, err := n.Listen(t.Context(), "tcp", "10.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		addr := l.Addr().String()
		n.SetLink(addr, LinkPair{To: Link{Rate: 1000}})
		start := time.Now()
		arrived := make(chan time.Duration, 2)
		for range 2 {
			go func() {
				s, err := l.Accept()
				if err != nil {
					arrived <- -1
					return
				}
				defer func() { _ = s.Close() }()
				if _, err := io.ReadFull(s, make([]byte, 1000)); err != nil {
					arrived <- -1
					return
				}
				arrived <- time.Since(start)
			}()
			c, err := n.Dial(t.Context(), "tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			if _, err := c.Write(make([]byte, 1000)); err != nil {
				t.Fatal(err)
			}
		}
		first, second := <-arrived, <-arrived
		if first != time.Second || second != 2*time.Second {
			t.Errorf("arrived after %v and %v; want 1s and 2s", first, second)
		}
	})
}

// Turning a link off closes its connections and refuses dials; clearing it
// restores them.
func TestLinkOff(t *testing.T) {
	n := New()
	c, _, addr := pair(t, n, netip.Addr{})
	n.SetLink(addr, LinkPair{To: Link{Off: true}})
	if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("write on a cut link: %v", err)
	}
	if _, err := n.Dial(context.Background(), "tcp", addr); !errors.Is(err, errCodeRefused) {
		t.Errorf("dial over a cut link: %v", err)
	}
	n.SetLink(addr, LinkPair{})
	if n.LinkOf(addr) != (LinkPair{}) {
		t.Error("link not cleared")
	}
}

// A loss of 1 drops every datagram; 0 delivers them.
func TestLinkLoss(t *testing.T) {
	n := New()
	n.Rand = rand.New(rand.NewPCG(1, 2))
	ctx := context.Background()
	a, _ := n.ListenPacket(ctx, "udp", "10.0.0.1:0")
	b, _ := n.ListenPacket(ctx, "udp", "10.0.0.2:0")
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	n.SetLink(b.LocalAddr().String(), LinkPair{To: Link{Loss: 1}})
	_, _ = a.WriteTo([]byte("lost"), b.LocalAddr())
	n.SetLink(b.LocalAddr().String(), LinkPair{})
	_, _ = a.WriteTo([]byte("kept"), b.LocalAddr())
	buf := make([]byte, 16)
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	k, from, err := b.ReadFrom(buf)
	if err != nil || string(buf[:k]) != "kept" || from.String() != a.LocalAddr().String() {
		t.Errorf("%q %v %v", buf[:k], from, err)
	}
}

// Both ends write before either reads: the bytes are buffered.
func TestPipeBuffersCrossWrites(t *testing.T) {
	a, b := Pipe()
	if _, err := a.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	_, _ = a.Close(), b.Close()
}

// CloseWrite ends one direction: the peer reads EOF and can still write.
func TestHalfClose(t *testing.T) {
	a, b := Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	if err := a.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after CloseWrite: %v", err)
	}
	if _, err := b.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(a, buf); err != nil || buf[0] != 'x' {
		t.Fatalf("%q %v", buf, err)
	}
}

// After SetLinger(0), Close resets: the peer fails with ECONNRESET.
func TestLingerZeroResets(t *testing.T) {
	a, b := Pipe()
	defer func() { _ = b.Close() }()
	_ = a.(interface{ SetLinger(sec int) error }).SetLinger(0)
	_ = a.Close()
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, errCodeReset) {
		t.Fatalf("read after a reset: %v", err)
	}
}

// SetLinger and Close may run at once, as on a *net.TCPConn.
func TestSetLingerBesideClose(t *testing.T) {
	a, b := Pipe()
	defer func() { _ = b.Close() }()
	var wg sync.WaitGroup
	wg.Go(func() { _ = a.(interface{ SetLinger(sec int) error }).SetLinger(0) })
	wg.Go(func() { _ = a.Close() })
	wg.Wait()
}

// A deadline set while a read blocks ends it.
func TestDeadlines(t *testing.T) {
	a, b := Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	done := make(chan error, 1)
	go func() { _, err := a.Read(make([]byte, 1)); done <- err }()
	_ = a.SetReadDeadline(time.Now())
	if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	p, err := New().ListenPacket(context.Background(), "udp", "10.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	go func() { _, _, err := p.ReadFrom(make([]byte, 1)); done <- err }()
	_ = p.SetReadDeadline(time.Now())
	if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("packet read: %v", err)
	}
}

var (
	_ rt.DialerFrom = (*Net)(nil)
	_ rt.DialerFrom = (*Host)(nil)
)

// DialFrom gives both ends the source host; Dial leaves them "pipe".
func TestDialFrom(t *testing.T) {
	n := New()
	src := netip.MustParseAddr("192.0.2.7")
	c, s, addr := pair(t, n, src)
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil || ap.Addr() != src || s.RemoteAddr().String() != c.LocalAddr().String() || c.RemoteAddr().String() != addr {
		t.Errorf("addresses %v %v %v", c.LocalAddr(), s.RemoteAddr(), c.RemoteAddr())
	}
	c2, _, _ := pair(t, n, netip.Addr{})
	if c2.LocalAddr().String() != "pipe" {
		t.Errorf("Dial local %v", c2.LocalAddr())
	}
}

// Resolve answers from SetHost, then from IP literals.
func TestResolve(t *testing.T) {
	n := New()
	a := netip.MustParseAddr("10.1.2.3")
	n.SetHost("svc.test", a)
	if got, err := n.Resolve(context.Background(), "svc.test"); err != nil || len(got) != 1 || got[0] != a {
		t.Errorf("%v %v", got, err)
	}
	if got, err := n.Resolve(context.Background(), "::1"); err != nil || got[0] != netip.IPv6Loopback() {
		t.Errorf("%v %v", got, err)
	}
	n.SetHost("svc.test")
	var de *net.DNSError
	if _, err := n.Resolve(context.Background(), "svc.test"); !errors.As(err, &de) || !de.IsNotFound {
		t.Errorf("removed host: %v", err)
	}
}

// A dial to nothing is refused; a closed listener frees its address.
func TestListenerLifecycle(t *testing.T) {
	n := New()
	ctx := context.Background()
	if _, err := n.Dial(ctx, "tcp", "10.0.0.9:1"); !errors.Is(err, errCodeRefused) {
		t.Errorf("dial to nothing: %v", err)
	}
	l, err := n.Listen(ctx, "tcp", "10.0.0.9:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Listen(ctx, "tcp", "10.0.0.9:1"); err == nil {
		t.Error("address listened twice")
	}
	if !n.Listening("10.0.0.9:1") {
		t.Error("not listening")
	}
	_ = l.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("accept after close: %v", err)
	}
	l, err = n.Listen(ctx, "tcp", "10.0.0.9:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

func TestLoopbackUDP(t *testing.T) {
	c, err := LoopbackUDP()
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = c.Close() }()
	if a := c.LocalAddr().(*net.UDPAddr); !a.IP.Equal(net.IPv4(127, 0, 0, 1)) || a.Port == 0 {
		t.Fatalf("bound %v", a)
	}
}

func TestDialCancellationReleasesEndpoints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var n Net
		l, err := n.Listen(t.Context(), "tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := n.DialFrom(ctx, "tcp", netip.IPv6Loopback(), l.Addr().String()); done <- err }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if len(n.faults.conns) != 0 || len(n.dialPorts) != 0 {
			t.Fatal("canceled dial retained endpoints")
		}
	})
}

func TestLongTransmission(t *testing.T) {
	size := int64(1) << 34
	if int64(int(size)) == size {
		if d := transmission(int(size), size); d != time.Second {
			t.Errorf("transmission = %v", d)
		}
		if d := transmission(int(size), 1); d != time.Duration(1<<63-1) {
			t.Errorf("slow transmission = %v", d)
		}
	}
	n := New()
	clk := timeshim.NewFake(time.Now())
	n.Clock = clk
	p, err := n.ListenPacket(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	link := Link{Delay: time.Duration(1 << 62)}
	n.SetLink(p.LocalAddr().String(), LinkPair{To: link, From: link})
	if _, err = p.WriteTo([]byte("x"), p.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	pc := p.(*packetConn)
	pc.mu.Lock()
	in := slices.Clone(pc.in)
	pc.mu.Unlock()
	if len(in) != 1 || !in[0].at.After(clk.Now()) {
		t.Error("overflowed delay delivered datagram immediately")
	}
}

type packetStepClock struct {
	*timeshim.Fake
	step time.Duration
}

func (c *packetStepClock) Now() time.Time {
	now := c.Fake.Now()
	if step := c.step; step > 0 {
		c.step = 0
		c.Advance(step)
	}
	return now
}

func TestPacketDeliveryUsesReservationTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := &packetStepClock{Fake: timeshim.NewFake(time.Time{})}
		n := New()
		n.Clock = clk
		a, err := n.ListenPacket(t.Context(), "udp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Close() }()
		b, err := n.ListenPacket(t.Context(), "udp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = b.Close() }()
		n.SetLink(b.LocalAddr().String(), LinkPair{To: Link{Delay: time.Second}})
		target := clk.Fake.Now().Add(time.Second)
		clk.step = 300 * time.Millisecond
		if _, writeErr := a.WriteTo([]byte("packet"), b.LocalAddr()); writeErr != nil {
			t.Fatal(writeErr)
		}
		got := make(chan string, 1)
		go func() {
			buf := make([]byte, 16)
			k, _, _ := b.ReadFrom(buf)
			got <- string(buf[:k])
		}()
		clk.AdvanceTo(target.Add(-time.Nanosecond))
		synctest.Wait()
		select {
		case <-got:
			t.Fatal("packet arrived early")
		default:
		}
		clk.AdvanceTo(target)
		synctest.Wait()
		select {
		case payload := <-got:
			if payload != "packet" {
				t.Fatalf("packet = %q", payload)
			}
		default:
			t.Fatal("packet missed the delivery time")
		}
	})
}

// A write whose bytes are all queued has succeeded, even when the reader
// drains them and closes before the writer returns (as on TCP).
func TestWriteDoneBeforeReaderClose(t *testing.T) {
	p := make([]byte, streamBuf+1)
	for range 300 {
		a, b := Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.ReadFull(b, make([]byte, len(p)))
			_ = b.Close()
		}()
		if n, err := a.Write(p); n != len(p) || err != nil {
			t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(p))
		}
		<-done
		_ = a.Close()
	}
}
