package netx

import (
	"context"
	"net"
	"syscall"

	"github.com/djylb/netx/internal/netutil"
)

type udpSocket struct {
	src *relaySource
	raw syscall.RawConn
}

func socketSource(s *relaySource) relaySocket {
	c, ok := s.base.(*net.UDPConn)
	if !ok || c == nil {
		return nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	return &udpSocket{src: s, raw: raw}
}

// On Windows RawConn.Read waits with a zero-byte peek for datagrams.
// Return false once to request that wait, then read through the connection.
func (s *udpSocket) wait(context.Context) (bool, error) {
	if s.src.exhausted() {
		return true, nil
	}
	if s.src.prefixPending() {
		return false, nil
	}
	if err := s.src.timeouts.refresh(); err != nil {
		return false, err
	}
	waited := false
	if err := s.raw.Read(func(uintptr) bool {
		if waited {
			return true
		}
		waited = true
		return false
	}); err != nil {
		return false, netutil.RawOpError(err, "read")
	}
	return false, nil
}

func (s *udpSocket) readNow(b []byte) (int, bool, error) {
	n, err := s.src.r.Read(b)
	return n, false, err
}
