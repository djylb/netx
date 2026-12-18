package memnet

import (
	"math"
	"math/bits"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

// Link describes the properties of traffic in one direction to or from an
// address of a Net.
type Link struct {
	Delay time.Duration // time bytes and datagrams take to arrive; writes do not wait for it
	Loss  float64       // datagram drop probability in [0, 1]; streams stay reliable
	Rate  int64         // bytes per second the link serializes, shared by all traffic in its direction; 0 = unlimited
	Off   bool          // disconnected: dials refused, open connections closed, datagrams dropped (in flight too)
}

func (l Link) zero() bool { return l == Link{} }

// LinkPair describes traffic in both directions for one address: To towards
// it (the dialer's writes), From out of it (the listener's writes).
type LinkPair struct {
	To, From Link
}

type faults struct {
	mu    sync.Mutex
	links map[string]LinkPair
	conns map[string]map[*faultConn]struct{}
	busy  map[linkDir]time.Time // a link with a rate serializes until then
}

// linkDir is one direction of the link of an address: to is towards it.
type linkDir struct {
	addr string
	to   bool
}

// serialize queues size bytes sent at now on the link dir of the given
// rate, behind the bytes that every stream and datagram sent on it before,
// and returns how long from now until they are serialized.
func (n *Net) serialize(dir linkDir, now time.Time, size int, rate int64) time.Duration {
	if rate <= 0 {
		return 0
	}
	f := &n.faults
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy == nil {
		f.busy = map[linkDir]time.Time{}
	}
	next := f.busy[dir]
	d := reserveLink(now, &next, size, rate)
	f.busy[dir] = next
	return d
}

// SetLink sets the link properties of addr (a listener or packet
// endpoint); a zero pair clears them. Turning a direction Off closes the
// open connections to addr. A delay, rate or loss applies to the bytes and
// datagrams sent after the change. Off cuts what is in flight: it closes
// both ends of the stream connections to addr, which drops their bytes in
// flight and unread, and drops the datagrams in flight in the direction it
// cuts, while those that have arrived stay to be read. A rate counts all the
// streams and datagrams of its direction together. Delays and rates run on
// n.Clock (a fake clock moves them only when it advances) and losses draw
// from n.Rand.
func (n *Net) SetLink(addr string, p LinkPair) {
	f := &n.faults
	f.mu.Lock()
	if f.links == nil {
		f.links = map[string]LinkPair{}
	}
	if p.To.zero() && p.From.zero() {
		delete(f.links, addr)
	} else {
		f.links[addr] = p
	}
	if p.To.Rate <= 0 {
		delete(f.busy, linkDir{addr, true})
	}
	if p.From.Rate <= 0 {
		delete(f.busy, linkDir{addr, false})
	}
	var cut []*faultConn
	if p.To.Off || p.From.Off {
		for c := range f.conns[addr] {
			cut = append(cut, c)
		}
	}
	f.mu.Unlock()
	for _, c := range cut {
		_ = c.Close()
	}
	if p.To.Off || p.From.Off {
		n.dropInFlight(addr, p.To.Off, p.From.Off)
	}
}

// dropInFlight drops the datagrams in flight to addr if to, and from it
// if from.
func (n *Net) dropInFlight(addr string, to, from bool) {
	n.mu.Lock()
	conns := make([]*packetConn, 0, len(n.packets))
	for _, p := range n.packets {
		conns = append(conns, p)
	}
	n.mu.Unlock()
	src := ""
	if from {
		src = addr
	}
	now := timeshim.Or(n.Clock).Now()
	for _, p := range conns {
		p.dropInFlight(now, to && p.addr.s == addr, src)
	}
}

// LinkOf returns the link properties of addr.
func (n *Net) LinkOf(addr string) LinkPair {
	n.faults.mu.Lock()
	defer n.faults.mu.Unlock()
	return n.faults.links[addr]
}

// lose draws a datagram loss.
func (n *Net) lose(p float64) bool {
	if p <= 0 {
		return false
	}
	if p >= 1 {
		return true
	}
	if n.Rand == nil {
		return rand.Float64() < p //nolint:gosec // simulated loss, not a secret: a seeded Net.Rand replaces it
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Rand.Float64() < p
}

// transmission is the time taken to serialize size bytes.
func transmission(size int, rate int64) time.Duration {
	if rate <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(size), uint64(time.Second))
	if hi >= uint64(rate) {
		return math.MaxInt64
	}
	ns, _ := bits.Div64(hi, lo, uint64(rate))
	return time.Duration(min(ns, math.MaxInt64))
}

// serialized is the number of bytes, rounded up, that a link of the given
// rate serializes in d.
func serialized(d time.Duration, rate int64) uint64 {
	hi, lo := bits.Mul64(uint64(d), uint64(rate))
	if hi >= uint64(time.Second) {
		return math.MaxUint64
	}
	q, r := bits.Div64(hi, lo, uint64(time.Second))
	if r != 0 {
		q++ // q < MaxUint64: q*1s ≤ hi:lo < 2^128
	}
	return q
}

// addDelay combines nonnegative link waits, saturating at the longest timer.
func addDelay(a, b time.Duration) time.Duration {
	a, b = max(0, a), max(0, b)
	return a + min(b, math.MaxInt64-a)
}

// faultConn is one end of a stream connection to addr; to is true for
// the dialer's end (its writes go towards addr).
type faultConn struct {
	*halfConn
	n    *Net
	addr string
	to   bool
	once sync.Once
	// local and remote are the addresses of a DialFrom connection (nil:
	// the halfConn's "pipe").
	local, remote net.Addr
	port          string // local DialFrom port owned until Close
}

func (c *faultConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.halfConn.LocalAddr()
}

func (c *faultConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.halfConn.RemoteAddr()
}

func (n *Net) track(c *halfConn, addr string, to bool, local, remote net.Addr, port string) *faultConn {
	fc := &faultConn{halfConn: c, n: n, addr: addr, to: to, local: local, remote: remote, port: port}
	// The bytes this end writes cross its link.
	c.w.via, c.w.clk = fc, timeshim.Or(n.Clock)
	f := &n.faults
	f.mu.Lock()
	if f.conns == nil {
		f.conns = map[string]map[*faultConn]struct{}{}
	}
	if f.conns[addr] == nil {
		f.conns[addr] = map[*faultConn]struct{}{}
	}
	f.conns[addr][fc] = struct{}{}
	f.mu.Unlock()
	return fc
}

func (c *faultConn) link() Link {
	p := c.n.LinkOf(c.addr)
	if c.to {
		return p.To
	}
	return p.From
}

// Write queues b to arrive after the link's delay and serialization, as
// a socket does: it waits only while the connection's buffer is full.
func (c *faultConn) Write(b []byte) (int, error) {
	if c.link().Off {
		return 0, net.ErrClosed
	}
	return c.halfConn.Write(b)
}

func (c *faultConn) Close() error {
	c.once.Do(func() {
		if c.port != "" {
			c.n.mu.Lock()
			delete(c.n.dialPorts, c.port)
			c.n.mu.Unlock()
		}
		f := &c.n.faults
		f.mu.Lock()
		delete(f.conns[c.addr], c)
		if len(f.conns[c.addr]) == 0 {
			delete(f.conns, c.addr)
		}
		f.mu.Unlock()
	})
	return c.halfConn.Close()
}
