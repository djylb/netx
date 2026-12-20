package httpproxy

import (
	"context"
	"errors"
	"net"
	"testing"
)

type auditServerDialConn struct {
	net.Conn
	closes int
}

func (c *auditServerDialConn) Close() error { c.closes++; return nil }

func TestAuditServerDialResult(t *testing.T) {
	want := errors.New("local setup failed")
	for _, kind := range []string{"connection_with_error", "nil_result", "typed_nil_result"} {
		t.Run(kind, func(t *testing.T) {
			var raw *auditServerDialConn
			var dialErr error
			if kind == "connection_with_error" {
				raw = new(auditServerDialConn)
				dialErr = want
			}
			s := &Server{Dial: func(context.Context, *Request) (net.Conn, error) {
				if kind == "nil_result" {
					return nil, nil
				}
				return raw, dialErr
			}}
			sc := &serverConn{s: s}
			c, err := sc.dial(t.Context(), &Request{})
			if c != nil || err == nil {
				t.Errorf("dial = (%T, %v), want nil and error", c, err)
			}
			if dialErr != nil && (!errors.Is(err, want) || raw.closes != 1) {
				t.Errorf("error %v, closes %d; want original error and one close", err, raw.closes)
			}
		})
	}
}
