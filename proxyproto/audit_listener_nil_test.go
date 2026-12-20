package proxyproto

import (
	"errors"
	"net"
	"testing"
)

func TestAuditListenerNilSafety(t *testing.T) {
	var typed *net.TCPListener
	cases := []struct {
		name     string
		listener *Listener
	}{
		{"nil_receiver", nil},
		{"zero", &Listener{}},
		{"typed_nil_underlying", &Listener{Listener: typed}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{"Accept", "Close", "Addr"} {
				t.Run(method, func(t *testing.T) {
					defer func() {
						if p := recover(); p != nil {
							t.Errorf("panicked: %v", p)
						}
					}()
					switch method {
					case "Accept":
						c, err := tc.listener.Accept()
						if c != nil || !errors.Is(err, net.ErrClosed) {
							t.Errorf("Accept = %v, %v", c, err)
						}
					case "Close":
						if err := tc.listener.Close(); !errors.Is(err, net.ErrClosed) {
							t.Errorf("Close = %v", err)
						}
					case "Addr":
						if addr := tc.listener.Addr(); addr != nil {
							t.Errorf("Addr = %v, want nil", addr)
						}
					}
				})
			}
		})
	}
}
