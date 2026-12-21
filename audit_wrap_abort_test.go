package netx

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type auditAbortEndpoint struct {
	aborted atomic.Int32
	closed  atomic.Int32
	cause   error
}

func (*auditAbortEndpoint) Read([]byte) (int, error)         { return 0, io.EOF }
func (*auditAbortEndpoint) Write(p []byte) (int, error)      { return len(p), nil }
func (c *auditAbortEndpoint) Close() error                   { c.closed.Add(1); return nil }
func (c *auditAbortEndpoint) Abort(cause error)              { c.cause = cause; c.aborted.Add(1); _ = c.Close() }
func (*auditAbortEndpoint) LocalAddr() net.Addr              { return nil }
func (*auditAbortEndpoint) RemoteAddr() net.Addr             { return nil }
func (*auditAbortEndpoint) SetDeadline(time.Time) error      { return nil }
func (*auditAbortEndpoint) SetReadDeadline(time.Time) error  { return nil }
func (*auditAbortEndpoint) SetWriteDeadline(time.Time) error { return nil }

// An outer wrapper can honor ownership through Abort without importing
// netx's ownership descriptor or treating NetConn as an ownership link.
func TestAuditWrapAbortOwnership(t *testing.T) {
	for _, ownParent := range []bool{false, true} {
		name := "borrowed_parent"
		if ownParent {
			name = "owned_parent"
		}
		t.Run(name, func(t *testing.T) {
			child, parent := new(auditAbortEndpoint), new(auditAbortEndpoint)
			var opts []WrapOption
			if ownParent {
				opts = append(opts, WithWrapParentClose())
			}
			c := WrapConn(child, parent, opts...)
			a, ok := c.(interface{ Abort(err error) })
			if !ok {
				t.Fatal("WrapConn does not expose its owned abort boundary")
			}
			a.Abort(io.ErrClosedPipe)
			if child.aborted.Load() != 1 || child.closed.Load() == 0 || !errors.Is(child.cause, io.ErrClosedPipe) {
				t.Errorf("child abort/close = %d/%d", child.aborted.Load(), child.closed.Load())
			}
			want := int32(0)
			if ownParent {
				want = 1
			}
			if parent.aborted.Load() != 0 || parent.closed.Load() != want {
				t.Errorf("parent abort/close = %d/%d, want 0/%d", parent.aborted.Load(), parent.closed.Load(), want)
			}
			if parent.cause != nil {
				t.Errorf("parent cause = %v; the first owned aborter is the child", parent.cause)
			}
		})
	}
}

func TestAuditWrapAbortDoesNotRepeatOwnedParent(t *testing.T) {
	parent := new(auditAbortEndpoint)
	child := WrapConn(parent, nil)
	c := WrapConn(child, parent, WithWrapParentClose())
	c.(interface{ Abort(err error) }).Abort(io.ErrClosedPipe)
	if parent.aborted.Load() != 1 || parent.closed.Load() == 0 {
		t.Fatalf("parent abort/close = %d/%d, want one abort and a closed endpoint", parent.aborted.Load(), parent.closed.Load())
	}
}
