package netx_test

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/djylb/netx"
)

var errAuditOwnedWalkLimit = errors.New("bounded audit guard: ownership traversal restarted too often")

// The finite guard catches a restarted traversal before it can recurse
// indefinitely. The nodes have no sockets or goroutines, and Close marks a
// node before closing its child, so cleanup also handles the explicit cycle.
type auditOwnedWalkState struct {
	visits int
	nodes  []*auditOwnedWalkNode
}

func (s *auditOwnedWalkState) node(grow bool) *auditOwnedWalkNode {
	n := &auditOwnedWalkNode{state: s, grow: grow}
	s.nodes = append(s.nodes, n)
	return n
}

type auditOwnedWalkNode struct {
	state  *auditOwnedWalkState
	next   net.Conn
	grow   bool
	closed bool
}

func (*auditOwnedWalkNode) Read([]byte) (int, error)         { return 0, io.EOF }
func (*auditOwnedWalkNode) Write(p []byte) (int, error)      { return len(p), nil }
func (*auditOwnedWalkNode) LocalAddr() net.Addr              { return nil }
func (*auditOwnedWalkNode) RemoteAddr() net.Addr             { return nil }
func (*auditOwnedWalkNode) SetDeadline(time.Time) error      { return nil }
func (*auditOwnedWalkNode) SetReadDeadline(time.Time) error  { return nil }
func (*auditOwnedWalkNode) SetWriteDeadline(time.Time) error { return nil }

func (n *auditOwnedWalkNode) Close() error {
	if n.closed {
		return nil
	}
	n.closed = true
	if n.next != nil {
		return n.next.Close()
	}
	return nil
}

func (n *auditOwnedWalkNode) NetxOwned() netx.OwnedLayers {
	n.state.visits++
	if n.state.visits > 64 {
		panic(errAuditOwnedWalkLimit)
	}
	if n.grow {
		// Every advertised child is also closed by this node. A fresh
		// wrapper at each level prevents identity-based cycle detection,
		// leaving the traversal's external-depth bound to stop expansion.
		n.next = netx.WrapConn(n.state.node(true), nil)
	}
	return netx.OwnedLayers{Self: n, First: n.next}
}

func TestAuditWrapAbortOwnedTraversal(t *testing.T) {
	for _, tc := range []struct {
		name string
		grow bool
	}{
		{name: "owned_cycle"},
		{name: "fresh_wrappers", grow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := new(auditOwnedWalkState)
			child := state.node(tc.grow)
			outer := netx.WrapConn(child, nil)
			if !tc.grow {
				child.next = outer
			}
			t.Cleanup(func() { _ = outer.Close() })
			var recovered any
			finished := false
			func() {
				defer func() { recovered = recover() }()
				netx.Abort(outer, io.ErrClosedPipe)
				finished = true
			}()
			closed := 0
			for _, node := range state.nodes {
				if node.closed {
					closed++
				}
			}
			t.Logf("owned visits=%d, nodes=%d, closed=%d, completed=%v", state.visits, len(state.nodes), closed, finished)
			if !finished {
				t.Fatalf("Abort did not preserve a bounded ownership walk: %v", recovered)
			}
			if closed != len(state.nodes) {
				t.Fatalf("closed %d/%d owned nodes", closed, len(state.nodes))
			}
		})
	}
}
