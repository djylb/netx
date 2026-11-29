package socks5_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/netx"
	"github.com/djylb/netx/internal/nettest"
	"github.com/djylb/netx/socks5"

	"github.com/djylb/timeshim"
)

// serve runs s on a loopback listener and returns its address.
func serve(t *testing.T, s *socks5.Server) string {
	t.Helper()
	return nettest.Serve(t, s, socks5.ErrServerClosed)
}

// echoTCP starts a TCP echo server.
func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return nettest.ServeEcho(t, ln)
}

func assertEcho(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo = %q, %v; want %q", buf, err, msg)
	}
}

func TestServerConnect(t *testing.T) {
	target := echoTCP(t)
	addr := serve(t, &socks5.Server{})
	c, err := (&socks5.Dialer{ProxyAddr: addr}).Dial("tcp", target)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer func() { _ = c.Close() }()
	assertEcho(t, c, "ping")
}

func TestServerUserPassAuth(t *testing.T) {
	target := echoTCP(t)
	var gotUser string
	var mu sync.Mutex
	addr := serve(t, &socks5.Server{
		Auth: []socks5.Authenticator{socks5.Credentials(map[string]string{"alice": "pw"})},
		Allow: func(_ context.Context, req *socks5.Request) error {
			mu.Lock()
			gotUser = req.User
			mu.Unlock()
			return nil
		},
	})
	c, err := (&socks5.Dialer{ProxyAddr: addr, Username: "alice", Password: "pw"}).Dial("tcp", target)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	assertEcho(t, c, "auth")
	_ = c.Close()
	mu.Lock()
	if gotUser != "alice" {
		t.Fatalf("Request.User = %q, want alice", gotUser)
	}
	mu.Unlock()

	if _, err := (&socks5.Dialer{ProxyAddr: addr, Username: "alice", Password: "bad"}).Dial("tcp", target); !errors.Is(err, socks5.ErrAuthFailed) {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, err := (&socks5.Dialer{ProxyAddr: addr}).Dial("tcp", target); !errors.Is(err, socks5.ErrNoAcceptableMethod) {
		t.Fatalf("anonymous error = %v", err)
	}
}

func TestServerReplies(t *testing.T) {
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	refused := closed.Addr().String()
	_ = closed.Close()
	addr := serve(t, &socks5.Server{
		Allow: func(_ context.Context, req *socks5.Request) error {
			switch req.Dst.Name {
			case "denied.example":
				return errors.New("policy")
			case "unreachable.example":
				return &socks5.ReplyError{Reply: socks5.ReplyHostUnreachable}
			}
			return nil
		},
	})
	d := &socks5.Dialer{ProxyAddr: addr}
	for target, want := range map[string]socks5.Reply{
		"denied.example:80":      socks5.ReplyNotAllowed,
		"unreachable.example:80": socks5.ReplyHostUnreachable,
		refused:                  socks5.ReplyConnectionRefused,
	} {
		_, err := d.Dial("tcp", target)
		var replyErr *socks5.ReplyError
		if !errors.As(err, &replyErr) || replyErr.Reply != want {
			t.Errorf("Dial(%s) error = %v, want %v", target, err, want)
		}
	}

	// BIND and, without a UDP socket, UDP ASSOCIATE are not supported.
	for _, cmd := range []socks5.Command{socks5.CmdBind, socks5.CmdUDPAssociate} {
		c := handshake(t, addr)
		if err := socks5.WriteRequest(c, cmd, netx.Addr{}); err != nil {
			t.Fatal(err)
		}
		_, err := socks5.ReadReply(c)
		var replyErr *socks5.ReplyError
		if !errors.As(err, &replyErr) || replyErr.Reply != socks5.ReplyCommandNotSupported {
			t.Errorf("%v reply = %v", cmd, err)
		}
	}
}

func TestServerHooks(t *testing.T) {
	type call struct {
		user string
		dst  netx.Addr
	}
	calls := make(chan call, 1)
	addr := serve(t, &socks5.Server{
		// The reply carries the bound address that the target reports.
		Dial: func(_ context.Context, req *socks5.Request) (net.Conn, error) {
			calls <- call{dst: req.Dst, user: req.User}
			client, server := net.Pipe()
			go func() {
				defer func() { _ = server.Close() }()
				_, _ = io.Copy(server, server)
			}()
			bound := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
			return netx.NewAddrOverrideConn(client, bound, nil), nil
		},
	})
	c := handshake(t, addr)
	if err := socks5.WriteRequest(c, socks5.CmdConnect, netx.Addr{Name: "virtual.example", Port: 9}); err != nil {
		t.Fatal(err)
	}
	bound, err := socks5.ReadReply(c)
	if err != nil || bound.String() != "192.0.2.1:1234" {
		t.Fatalf("ReadReply() = %v, %v", bound, err)
	}
	if got := <-calls; got.dst.String() != "virtual.example:9" || got.user != "" {
		t.Fatalf("Dial request = %+v", got)
	}
	assertEcho(t, c, "hooked")
}

// handshake connects to a SOCKS5 server without authentication.
func handshake(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	// Bounded, so that a dial that reached another socket fails the test
	// rather than hanging it.
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := socks5.WriteMethods(c, socks5.MethodNoAuth); err != nil {
		t.Fatal(err)
	}
	if m, err := socks5.ReadMethod(c); err != nil || m != socks5.MethodNoAuth {
		t.Fatalf("ReadMethod() = %v, %v", m, err)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func TestServerSOCKS4(t *testing.T) {
	target := echoTCP(t)
	tAddr := netip.MustParseAddrPort(target)
	request4 := func(addr string, ip [4]byte, port uint16, name string) (net.Conn, byte) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		msg := []byte{4, 1, byte(port >> 8), byte(port)}
		msg = append(msg, ip[:]...)
		msg = append(msg, "user\x00"...)
		if name != "" {
			msg = append(msg, name+"\x00"...)
		}
		_, _ = c.Write(msg)
		reply := make([]byte, 8)
		if _, err := io.ReadFull(c, reply); err != nil {
			return c, 0
		}
		return c, reply[1]
	}

	var dialed []string
	var mu sync.Mutex
	addr := serve(t, &socks5.Server{
		SOCKS4: true,
		Dial: func(ctx context.Context, req *socks5.Request) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, req.Dst.String())
			mu.Unlock()
			if req.Version != 4 {
				t.Errorf("Request.Version = %d", req.Version)
			}
			var d net.Dialer
			if req.Dst.Name == "echo.example" {
				return d.DialContext(ctx, "tcp", target)
			}
			return d.DialContext(ctx, "tcp", req.Dst.String())
		},
	})
	c, code := request4(addr, tAddr.Addr().As4(), tAddr.Port(), "")
	if code != 90 {
		t.Fatalf("SOCKS4 reply = %d, want 90", code)
	}
	assertEcho(t, c, "v4")
	c, code = request4(addr, [4]byte{0, 0, 0, 1}, tAddr.Port(), "echo.example")
	if code != 90 {
		t.Fatalf("SOCKS4a reply = %d, want 90", code)
	}
	assertEcho(t, c, "v4a")
	mu.Lock()
	if len(dialed) != 2 || dialed[1] != "echo.example:"+tAddrPort(tAddr) {
		t.Fatalf("dialed = %v", dialed)
	}
	mu.Unlock()

	// Refused while authentication is required, and when disabled.
	authAddr := serve(t, &socks5.Server{SOCKS4: true, Auth: []socks5.Authenticator{socks5.UserPassAuth{}}})
	if _, code := request4(authAddr, tAddr.Addr().As4(), tAddr.Port(), ""); code != 91 {
		t.Fatalf("SOCKS4 with auth reply = %d, want 91", code)
	}
	if _, code := request4(serve(t, &socks5.Server{}), tAddr.Addr().As4(), tAddr.Port(), ""); code != 0 {
		t.Fatalf("SOCKS4 disabled reply = %d, want a closed connection", code)
	}
}

func tAddrPort(ap netip.AddrPort) string {
	return strings.TrimPrefix(ap.String(), ap.Addr().String()+":")
}

// udpEcho starts a UDP echo server.
func udpEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// associate announces the client address in a UDP association request and
// returns the control connection and relay address.
func associate(t *testing.T, addr string, announced netx.Addr) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c := handshake(t, addr)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := socks5.WriteRequest(c, socks5.CmdUDPAssociate, announced); err != nil {
		t.Fatal(err)
	}
	bound, err := socks5.ReadReply(c)
	if err != nil {
		t.Fatalf("UDP ASSOCIATE reply error = %v", err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, net.UDPAddrFromAddrPort(netip.AddrPortFrom(bound.IP, bound.Port))
}

// exchange sends payload to dst through relay from client and returns the
// reply, or "" on timeout.
func exchange(t *testing.T, client *net.UDPConn, relay *net.UDPAddr, dst *net.UDPAddr, payload string) (string, netx.Addr) {
	t.Helper()
	packet, _ := socks5.AppendDatagram(nil, netx.AddrFromNetAddr(dst), []byte(payload))
	if _, err := client.WriteToUDP(packet, relay); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		return "", netx.Addr{}
	}
	src, h, err := socks5.DecodeDatagram(buf[:n])
	if err != nil {
		t.Fatalf("reply datagram error = %v", err)
	}
	return string(buf[h:n]), src
}

// eventuallyNoReply sends payload until the relay stops replying, as an
// association ends shortly after the event that ends it, and fails if it
// still replies after a few seconds.
func eventuallyNoReply(t *testing.T, client *net.UDPConn, relay *net.UDPAddr, dst *net.UDPAddr, payload string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; {
		got, _ := exchange(t, client, relay, dst, payload)
		if got == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("reply %q, want the association ended", got)
		}
	}
}

func newUDPClient(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestServerUDPSharedSocket(t *testing.T) {
	echo := udpEcho(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, &socks5.Server{UDPSocket: pc})

	ctl, relay := associate(t, addr, netx.Addr{})
	if relay.String() != pc.LocalAddr().String() {
		t.Fatalf("relay address = %v, want the shared socket %v", relay, pc.LocalAddr())
	}
	client := newUDPClient(t)
	got, src := exchange(t, client, relay, echo, "one")
	if got != "echo:one" || src.String() != echo.String() {
		t.Fatalf("reply = %q from %v", got, src)
	}

	// Two associations of the same IP that announced their sources.
	a, b := newUDPClient(t), newUDPClient(t)
	_, relayA := associate(t, addr, netx.AddrFromNetAddr(a.LocalAddr()))
	_, relayB := associate(t, addr, netx.AddrFromNetAddr(b.LocalAddr()))
	if got, _ := exchange(t, b, relayB, echo, "b"); got != "echo:b" {
		t.Fatalf("announced b reply = %q", got)
	}
	if got, _ := exchange(t, a, relayA, echo, "a"); got != "echo:a" {
		t.Fatalf("announced a reply = %q", got)
	}

	// Two unannounced associations of one IP are ambiguous for a new source.
	associate(t, addr, netx.Addr{})
	associate(t, addr, netx.Addr{})
	if got, _ := exchange(t, newUDPClient(t), relay, echo, "ambiguous"); got != "" {
		t.Fatalf("ambiguous source got reply %q", got)
	}

	// Closing the control connection ends the association.
	_ = ctl.Close()
	eventuallyNoReply(t, client, relay, echo, "after close")
}

// closeNotifyPacketConn reports when it is closed.
type closeNotifyPacketConn struct {
	net.PacketConn
	closed chan struct{}
	once   sync.Once
}

func (c *closeNotifyPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

func TestServerUDPPerAssociationSocket(t *testing.T) {
	echo := udpEcho(t)
	sockets := make(chan *closeNotifyPacketConn, 1)
	addr := serve(t, &socks5.Server{
		ListenUDP: func(context.Context, *socks5.Request) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			c := &closeNotifyPacketConn{PacketConn: pc, closed: make(chan struct{})}
			sockets <- c
			return c, nil
		},
	})
	ctl, relay := associate(t, addr, netx.Addr{})
	pc := <-sockets
	if relay.String() != pc.LocalAddr().String() {
		t.Fatalf("relay = %v, want the association socket %v", relay, pc.LocalAddr())
	}
	if got, _ := exchange(t, newUDPClient(t), relay, echo, "own"); got != "echo:own" {
		t.Fatalf("reply = %q", got)
	}
	_ = ctl.Close()
	select {
	case <-pc.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("association socket still open after the control connection closed")
	}
}

func TestServerUDPIdleTimeout(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	const idle = time.Minute
	fake := timeshim.NewFake(time.Now())
	addr := serve(t, &socks5.Server{UDPSocket: pc, UDPIdleTimeout: idle, Clock: fake})
	ctl, _ := associate(t, addr, netx.Addr{})
	// The association's timer for its first datagram, and the sweep of the
	// relay's listener.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := fake.WaitPending(ctx, 2); err != nil {
		t.Fatalf("%d timers, want 2: %v", fake.Pending(), err)
	}
	fake.Advance(idle - time.Nanosecond)
	_ = ctl.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := ctl.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("control Read() error = %v before the idle timeout, want a timeout", err)
	}
	fake.Advance(time.Nanosecond)
	_ = ctl.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := ctl.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("control Read() error = %v, want EOF after the idle timeout", err)
	}
}

// memPacketConn answers every datagram from a made-up source.
type memPacketConn struct {
	replies chan []byte
	closed  chan struct{}
	once    sync.Once
}

func (m *memPacketConn) WriteTo(p []byte, dst netx.Addr) (int, error) {
	select {
	case m.replies <- append([]byte(dst.String()+"|"), p...):
	default:
	}
	return len(p), nil
}

func (m *memPacketConn) ReadFrom(p []byte) (int, netx.Addr, error) {
	select {
	case r := <-m.replies:
		return copy(p, r), netx.Addr{Name: "tunnel.example", Port: 7}, nil
	case <-m.closed:
		return 0, netx.Addr{}, net.ErrClosed
	}
}

func (m *memPacketConn) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func TestServerUDPCustomEgress(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := serve(t, &socks5.Server{
		UDPSocket: pc,
		DialPacket: func(context.Context, *socks5.Request) (socks5.PacketConn, error) {
			return &memPacketConn{replies: make(chan []byte, 8), closed: make(chan struct{})}, nil
		},
		AllowPacket: func(_ *socks5.Request, dst netx.Addr) bool { return dst.Name != "blocked.example" },
		UDPAddr: func(_ *socks5.Request, socket net.Addr) netx.Addr {
			return netx.AddrFromNetAddr(socket)
		},
	})
	_, relay := associate(t, addr, netx.Addr{})
	client := newUDPClient(t)
	send := func(dst netx.Addr, payload string, wait time.Duration) (string, netx.Addr) {
		packet, _ := socks5.AppendDatagram(nil, dst, []byte(payload))
		_, _ = client.WriteToUDP(packet, relay)
		buf := make([]byte, 2048)
		_ = client.SetReadDeadline(time.Now().Add(wait))
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			return "", netx.Addr{}
		}
		src, h, _ := socks5.DecodeDatagram(buf[:n])
		return string(buf[h:n]), src
	}
	// Domain names reach the custom egress unresolved. A loopback datagram
	// can be lost on a busy host, so it is sent again until answered.
	var got string
	var src netx.Addr
	for range 5 {
		if got, src = send(netx.Addr{Name: "dns.example", Port: 53}, "q", time.Second); got != "" {
			break
		}
	}
	if got != "dns.example:53|q" || src.String() != "tunnel.example:7" {
		t.Fatalf("reply = %q from %v", got, src)
	}
	if got, _ := send(netx.Addr{Name: "blocked.example", Port: 53}, "q", 300*time.Millisecond); got != "" {
		t.Fatalf("blocked destination got reply %q", got)
	}
}

func TestServerCloseEndsConnections(t *testing.T) {
	s := &socks5.Server{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	time.Sleep(20 * time.Millisecond) // let ServeConn start
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-done; !errors.Is(err, socks5.ErrServerClosed) {
		t.Fatalf("Serve() = %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Read() after Close error = %v, want the connection closed", err)
	}
	if err := s.Serve(ln); !errors.Is(err, socks5.ErrServerClosed) {
		t.Fatalf("Serve() after Close = %v", err)
	}
	if err := s.ServeConn(context.Background(), nopConn{}); !errors.Is(err, socks5.ErrServerClosed) {
		t.Fatalf("ServeConn() after Close = %v", err)
	}
}

type nopConn struct{ net.Conn }

func (nopConn) Close() error { return nil }

// slowCloseConn blocks in Close until release is closed, as a *tls.Conn does
// while it sends close_notify to a peer that does not read.
type slowCloseConn struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *slowCloseConn) Close() error {
	c.once.Do(func() {
		close(c.closing)
		<-c.release
	})
	return c.Conn.Close()
}

// A connection that is slow to close must not stall the rest of the server
// while Close runs.
func TestServerCloseDoesNotHoldLockWhileClosing(t *testing.T) {
	s := &socks5.Server{}
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	slow := &slowCloseConn{Conn: server, closing: make(chan struct{}), release: make(chan struct{})}
	served := make(chan error, 1)
	go func() { served <- s.ServeConn(context.Background(), slow) }()
	// The pipe is synchronous: once the server has read this byte, it tracks
	// the connection.
	if _, err := client.Write([]byte{socks5.Version5}); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	<-slow.closing

	other := make(chan error, 1)
	go func() { other <- s.ServeConn(context.Background(), nopConn{}) }()
	select {
	case err := <-other:
		if !errors.Is(err, socks5.ErrServerClosed) {
			t.Fatalf("ServeConn() during Close = %v, want ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn() blocked while Close was closing a connection")
	}
	close(slow.release)
	if err := <-closed; err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-served; !connEnded(err) {
		t.Errorf("ServeConn() = %v, want the end of the context or connection", err)
	}
}

// Clients that do not follow the method negotiation are still served when the
// server does not require authentication.
func TestServerLenientNegotiation(t *testing.T) {
	target := echoTCP(t)
	addr := serve(t, &socks5.Server{})
	dst, _ := netx.ParseAddr(target)
	connect := func(methods []byte, auth bool) net.Conn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_, _ = c.Write(append([]byte{5, byte(len(methods))}, methods...))
		method, err := socks5.ReadMethod(c)
		if err != nil {
			t.Fatalf("methods %v: ReadMethod() error = %v", methods, err)
		}
		if auth != (method == socks5.MethodUserPass) {
			t.Fatalf("methods %v: selected %v", methods, method)
		}
		if auth {
			_ = socks5.WriteUserPass(c, "anyone", "anything")
			if err := socks5.ReadUserPassStatus(c); err != nil {
				t.Fatalf("credentials refused: %v", err)
			}
		}
		// A non-zero reserved byte in the request.
		req, _ := socks5.AppendAddr([]byte{5, byte(socks5.CmdConnect), 0x7f}, dst)
		_, _ = c.Write(req)
		if _, err := socks5.ReadReply(c); err != nil {
			t.Fatalf("methods %v: reply error = %v", methods, err)
		}
		return c
	}
	assertEcho(t, connect(nil, false), "empty list")
	assertEcho(t, connect([]byte{byte(socks5.MethodGSSAPI)}, false), "gssapi only")
	assertEcho(t, connect([]byte{byte(socks5.MethodUserPass)}, true), "userpass only")
}

func TestServerUDPOutlivesControl(t *testing.T) {
	echo := udpEcho(t)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	const idle = time.Second
	addr := serve(t, &socks5.Server{UDPSocket: pc, UDPOutlivesControl: true, UDPIdleTimeout: idle})
	ctl, relay := associate(t, addr, netx.Addr{})
	client := newUDPClient(t)
	_ = ctl.(*net.TCPConn).CloseWrite()
	_ = ctl.Close()
	if got, _ := exchange(t, client, relay, echo, "still here"); got != "echo:still here" {
		t.Fatalf("reply after the control connection closed = %q", got)
	}
	// Traffic would keep the association, so probe once past the timeout.
	time.Sleep(2 * idle)
	if got, _ := exchange(t, client, relay, echo, "gone"); got != "" {
		t.Fatalf("reply %q after the idle timeout", got)
	}
}

// Negative timeouts mean none: they do not end the exchange at once.
func TestServerNegativeTimeouts(t *testing.T) {
	target := echoTCP(t)
	addr := serve(t, &socks5.Server{HandshakeTimeout: -1, DialTimeout: -1, UDPIdleTimeout: -1})
	c, err := (&socks5.Dialer{ProxyAddr: addr}).Dial("tcp", target)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer func() { _ = c.Close() }()
	assertEcho(t, c, "ping")
}

func TestServerUDPIdleTimeoutReload(t *testing.T) {
	for _, name := range []string{"shared", "independent"} {
		t.Run(name, func(t *testing.T) {
			clock := timeshim.NewFake(time.Time{})
			server := &socks5.Server{Clock: clock, UDPIdleTimeout: 20 * time.Second}
			listen := func(ctx context.Context, _ *socks5.Request) (net.PacketConn, error) {
				var lc net.ListenConfig
				return lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
			}
			if name == "shared" {
				pc, err := listen(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				server.UDPSocket = pc
			} else {
				server.ListenUDP = listen
			}
			addr := serve(t, server)
			client := newUDPClient(t)
			echo := udpEcho(t)
			active, relay := associate(t, addr, netx.AddrFromNetAddr(client.LocalAddr()))
			pending, _ := associate(t, addr, netx.Addr{})
			if got, _ := exchange(t, client, relay, echo, "first"); got != "echo:first" {
				t.Fatalf("first reply = %q", got)
			}
			clock.Advance(5 * time.Second)
			server.SetUDPIdleTimeout(40 * time.Second)
			clock.Advance(20 * time.Second)
			newPending, _ := associate(t, addr, netx.Addr{})
			if got, _ := exchange(t, client, relay, echo, "extended"); got != "echo:extended" {
				t.Fatalf("extended reply = %q", got)
			}
			// The existing pending association started 25 seconds ago,
			// while the active and new ones have just seen activity.
			server.SetUDPIdleTimeout(8 * time.Second)
			clock.Advance(0)
			assertClosed := func(c net.Conn) {
				t.Helper()
				if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("control read = %v, want EOF", err)
				}
			}
			assertClosed(pending)
			clock.Advance(10 * time.Second)
			assertClosed(active)
			assertClosed(newPending)

			// An update concurrent with traffic keeps the relay usable.
			another := newUDPClient(t)
			_, otherRelay := associate(t, addr, netx.AddrFromNetAddr(another.LocalAddr()))
			updated := make(chan struct{})
			go func() {
				defer close(updated)
				for range 8 {
					server.SetUDPIdleTimeout(-1)
					server.SetUDPIdleTimeout(8 * time.Second)
				}
			}()
			if got, _ := exchange(t, another, otherRelay, echo, "concurrent"); got != "echo:concurrent" {
				t.Errorf("concurrent reply = %q", got)
			}
			<-updated
		})
	}
}
