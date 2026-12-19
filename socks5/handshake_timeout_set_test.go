package socks5_test

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/netx/socks5"
)

// heldFor returns how long s serves a client that sends nothing, up to an
// hour. Call it in a synctest bubble.
func heldFor(t *testing.T, s *socks5.Server) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
	defer cancel()
	c, srv := net.Pipe()
	defer func() { _ = c.Close() }()
	start := time.Now()
	if err := s.ServeConn(ctx, srv); ctx.Err() == nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ServeConn() = %v, want a deadline error", err)
	}
	return time.Since(start)
}

// SetHandshakeTimeout replaces the field for the connections that follow,
// with the field's zero and negative values.
func TestSetHandshakeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &socks5.Server{HandshakeTimeout: 5 * time.Second}
		defer func() { _ = s.Close() }()
		if got := heldFor(t, s); got != 5*time.Second {
			t.Fatalf("with the field: held for %v", got)
		}
		for _, tc := range []struct{ set, want time.Duration }{
			{20 * time.Second, 20 * time.Second},
			{time.Second, time.Second},
			{0, socks5.DefaultHandshakeTimeout},
			{-1, time.Hour},
		} {
			s.SetHandshakeTimeout(tc.set)
			if got := heldFor(t, s); got != tc.want {
				t.Fatalf("after SetHandshakeTimeout(%v): held for %v, want %v", tc.set, got, tc.want)
			}
		}
	})
}

// A handshake in progress keeps the bound it started with.
func TestSetHandshakeTimeoutInProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &socks5.Server{HandshakeTimeout: 5 * time.Second}
		defer func() { _ = s.Close() }()
		time.AfterFunc(time.Second, func() { s.SetHandshakeTimeout(time.Minute) })
		if got := heldFor(t, s); got != 5*time.Second {
			t.Fatalf("held for %v", got)
		}
	})
}

// SetHandshakeTimeout may be called while connections are served.
func TestSetHandshakeTimeoutConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := new(socks5.Server)
		defer func() { _ = s.Close() }()
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() { s.SetHandshakeTimeout(time.Duration(i+1) * time.Second) })
			wg.Go(func() {
				if got := heldFor(t, s); got < time.Second || got > socks5.DefaultHandshakeTimeout {
					t.Errorf("held for %v", got)
				}
			})
		}
		wg.Wait()
	})
}
