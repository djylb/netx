package netx_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/netx"
	"github.com/djylb/netx/proxydial"
	"github.com/djylb/netx/safedial"
	"github.com/djylb/netx/socks5"
	"github.com/djylb/netx/tlsconn"
	"github.com/djylb/netx/wsconn"
)

type auditDialFunc func(context.Context, string, string) (net.Conn, error)

func (f auditDialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

type auditDialConn struct{ closed atomic.Int32 }

func (*auditDialConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (*auditDialConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c *auditDialConn) Close() error                   { c.closed.Add(1); return nil }
func (*auditDialConn) LocalAddr() net.Addr              { return nil }
func (*auditDialConn) RemoteAddr() net.Addr             { return nil }
func (*auditDialConn) SetDeadline(time.Time) error      { return nil }
func (*auditDialConn) SetReadDeadline(time.Time) error  { return nil }
func (*auditDialConn) SetWriteDeadline(time.Time) error { return nil }

// Every case stops at the injected dial result: no socket, handshake or
// remote service is used. A wrapper must not discard a live connection
// returned together with an error, or accept a nil connection as success.
func TestAuditDialResultOwnership(t *testing.T) {
	cases := []struct {
		name string
		dial func(context.Context, netx.ContextDialer) (net.Conn, error)
	}{
		{"race", func(ctx context.Context, f netx.ContextDialer) (net.Conn, error) {
			return (&netx.RaceDialer{Dialers: []netx.ContextDialer{f}}).DialContext(ctx, "tcp", "target.test:80")
		}},
		{"http", func(ctx context.Context, f netx.ContextDialer) (net.Conn, error) {
			return (&proxydial.HTTPDialer{Forward: f, ProxyAddr: "proxy.test:80"}).DialContext(ctx, "tcp", "target.test:80")
		}},
		{"socks", func(ctx context.Context, f netx.ContextDialer) (net.Conn, error) {
			return (&socks5.Dialer{Forward: f, ProxyAddr: "proxy.test:1080"}).DialContext(ctx, "tcp", "target.test:80")
		}},
		{"tls_transport", func(ctx context.Context, f netx.ContextDialer) (net.Conn, error) {
			return (&tlsconn.Dialer{Forward: f}).DialContext(ctx, "tcp", "target.test:443")
		}},
		{"websocket", func(ctx context.Context, f netx.ContextDialer) (net.Conn, error) {
			c, _, err := (&wsconn.Dialer{Forward: f}).Dial(ctx, "ws://target.test/")
			if c == nil {
				return nil, err
			}
			return wsconn.NewStreamConn(c), err
		}},
		{"policy_dialer", func(ctx context.Context, f netx.ContextDialer) (net.Conn, error) {
			d := &safedial.Dialer{Forward: f, Policy: safedial.PolicyFunc(func(safedial.Target) error { return nil })}
			return d.DialContext(ctx, "tcp", "192.0.2.1:80")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("connection_with_error", func(t *testing.T) {
				raw := new(auditDialConn)
				want := errors.New("local dial setup failed")
				f := auditDialFunc(func(context.Context, string, string) (net.Conn, error) { return raw, want })
				c, err := tc.dial(t.Context(), f)
				if c != nil || !errors.Is(err, want) {
					t.Errorf("dial = (%T, %v), want nil and original error", c, err)
				}
				if got := raw.closed.Load(); got != 1 {
					t.Errorf("connection closed %d times, want exactly once", got)
				}
			})
			for _, typed := range []bool{false, true} {
				name := "nil_result"
				if typed {
					name = "typed_nil_result"
				}
				t.Run(name, func(t *testing.T) {
					defer func() {
						if p := recover(); p != nil {
							t.Errorf("nil dial result panicked: %v", p)
						}
					}()
					f := auditDialFunc(func(context.Context, string, string) (net.Conn, error) {
						if typed {
							var c *auditDialConn
							return c, nil
						}
						return nil, nil
					})
					c, err := tc.dial(t.Context(), f)
					if c != nil || err == nil {
						t.Errorf("dial = (%T, %v), want nil and error", c, err)
					}
				})
			}
		})
	}
}

// Measure the successful extension-point path without sockets or handshakes.
func BenchmarkAuditDirectPolicyDial(b *testing.B) {
	raw := new(auditDialConn)
	forward := auditDialFunc(func(context.Context, string, string) (net.Conn, error) { return raw, nil })
	d := &safedial.Dialer{Forward: forward, Policy: safedial.PolicyFunc(func(safedial.Target) error { return nil })}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		c, err := d.DialContext(ctx, "tcp", "192.0.2.1:80")
		if err != nil {
			b.Fatal(err)
		}
		_ = c.Close()
	}
}
