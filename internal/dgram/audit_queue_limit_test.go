package dgram

import (
	"net"
	"testing"
)

// A large configured count must not wrap the byte budget. Only two tiny
// datagrams are allocated, regardless of the configured limit.
func TestAuditQueueLargeLimit(t *testing.T) {
	var q Queue
	q.Init(int(^uint(0)>>1), nil)
	defer q.Close(net.ErrClosed)
	for i := range 2 {
		if !q.Enqueue([]byte("x")) {
			t.Fatalf("datagram %d rejected with count limit %d and byte budget %d", i+1, q.limit, q.budget)
		}
	}
	if q.Len() != 2 {
		t.Fatalf("Len = %d, want 2", q.Len())
	}
}

func BenchmarkAuditQueueRoundTrip(b *testing.B) {
	var q Queue
	q.Init(128, nil)
	defer q.Close(net.ErrClosed)
	data := make([]byte, 128)
	buf := make([]byte, len(data))
	b.ReportAllocs()
	for b.Loop() {
		if !q.Enqueue(data) {
			b.Fatal("enqueue")
		}
		if n, err := q.Read(buf); err != nil || n != len(data) {
			b.Fatalf("Read = %d, %v", n, err)
		}
	}
}
