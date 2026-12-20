package netx

import (
	"net"
	"sync/atomic"
	"testing"
)

type auditLateConn struct {
	net.Conn
	closed atomic.Int32
}

func (c *auditLateConn) Close() error { c.closed.Add(1); return nil }

func TestAuditLateDialResults(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("late dial cleanup panicked: %v", p)
		}
	}()
	results := make(chan dialResult, 2)
	results <- dialResult{conn: (*auditLateConn)(nil)}
	live := new(auditLateConn)
	results <- dialResult{conn: live}
	closeLate(results, 2)
	if got := live.closed.Load(); got != 1 {
		t.Fatalf("live late connection closed %d times, want once", got)
	}
}
