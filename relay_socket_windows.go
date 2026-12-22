package netx

import (
	"io"
	"net"
	"syscall"

	"github.com/djylb/netx/internal/netutil"
)

func socketSource(*relaySource) relaySocket { return nil }

// A synchronous receive can block on an overlapped socket. Probe for
// queued bytes between packets without changing the socket's mode.
// RawConn.Read waits with a zero-byte peek when the count is zero,
// which also handles an empty datagram at the head of the queue.
func udpReader(s *relaySource, b *datagramBuffer) func() (int, error) {
	c, ok := s.base.(*net.UDPConn)
	if !ok || c == nil {
		return nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	var count [4]byte
	var size uint32
	var waited bool
	ready := func(fd uintptr) bool {
		if waited {
			return true
		}
		const fionread = 0x4004667f
		if b.bp != nil && syscall.WSAIoctl(syscall.Handle(fd), fionread, nil, 0, &count[0], 4, &size, nil, 0) == nil && count != [4]byte{} {
			return true
		}
		b.release()
		waited = true
		return false
	}
	return func() (int, error) {
		if s.exhausted() {
			return 0, io.EOF
		}
		if err := s.timeouts.refresh(); err != nil {
			return 0, err
		}
		waited = false
		if err := raw.Read(ready); err != nil {
			return 0, netutil.RawOpError(err, "read")
		}
		return s.r.Read(b.get())
	}
}
