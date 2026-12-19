package httpproxy_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/netx/httpproxy"
)

// heldFor returns how long s serves a client that sends nothing, up to an
// hour. Call it in a synctest bubble.
func heldFor(t *testing.T, s *httpproxy.Server) time.Duration {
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
		s := &httpproxy.Server{HandshakeTimeout: 5 * time.Second}
		defer func() { _ = s.Close() }()
		if got := heldFor(t, s); got != 5*time.Second {
			t.Fatalf("with the field: held for %v", got)
		}
		for _, tc := range []struct{ set, want time.Duration }{
			{20 * time.Second, 20 * time.Second},
			{time.Second, time.Second},
			{0, httpproxy.DefaultHandshakeTimeout},
			{-1, time.Hour},
		} {
			s.SetHandshakeTimeout(tc.set)
			if got := heldFor(t, s); got != tc.want {
				t.Fatalf("after SetHandshakeTimeout(%v): held for %v, want %v", tc.set, got, tc.want)
			}
		}
	})
}

// A connection being served keeps its bound, also for its later requests.
func TestSetHandshakeTimeoutKeptAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &httpproxy.Server{HandshakeTimeout: 5 * time.Second}
		defer func() { _ = s.Close() }()
		c, srv := net.Pipe()
		defer func() { _ = c.Close() }()
		served := make(chan error, 1)
		go func() { served <- s.ServeConn(t.Context(), srv) }()

		if _, err := io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		s.SetHandshakeTimeout(time.Minute)
		if _, err := io.WriteString(c, "OPTIONS * HTTP/1.1\r\n"); err != nil { // never ends
			t.Fatal(err)
		}
		start := time.Now()
		if err := <-served; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ServeConn() = %v, want a deadline error", err)
		}
		if got := time.Since(start); got != 5*time.Second {
			t.Fatalf("held for %v", got)
		}
	})
}

// SetHandshakeTimeout may be called while connections are served.
func TestSetHandshakeTimeoutConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := new(httpproxy.Server)
		defer func() { _ = s.Close() }()
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() { s.SetHandshakeTimeout(time.Duration(i+1) * time.Second) })
			wg.Go(func() {
				if got := heldFor(t, s); got < time.Second || got > httpproxy.DefaultHandshakeTimeout {
					t.Errorf("held for %v", got)
				}
			})
		}
		wg.Wait()
	})
}
