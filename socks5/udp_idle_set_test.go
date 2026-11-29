package socks5

import (
	"sync"

	"github.com/djylb/netx/internal/netutil"
	"testing"
	"time"
)

func TestSetUDPIdleTimeout(t *testing.T) {
	s := &Server{UDPIdleTimeout: 5 * time.Second}
	if got := s.udpIdleTimeout(); got != 5*time.Second {
		t.Fatalf("field: got %v", got)
	}
	s.SetUDPIdleTimeout(0)
	if got := s.udpIdleTimeout(); got != DefaultUDPIdleTimeout {
		t.Fatalf("zero: got %v, want default", got)
	}
	s.SetUDPIdleTimeout(-1)
	if got := s.udpIdleTimeout(); got != netutil.NoTimeout {
		t.Fatalf("negative: got %v, want no timeout", got)
	}
	s.SetUDPIdleTimeout(time.Second)
	if got := s.udpIdleTimeout(); got != time.Second {
		t.Fatalf("set: got %v", got)
	}
}

func TestSetUDPIdleTimeoutConcurrent(t *testing.T) {
	s := &Server{}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			s.SetUDPIdleTimeout(time.Duration(i+1) * time.Second)
			_ = s.udpIdleTimeout()
		})
	}
	wg.Wait()
}
