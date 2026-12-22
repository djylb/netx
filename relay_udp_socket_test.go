//go:build unix || windows

package netx

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// The consumer signals when it relinquishes its buffer after a write.
// All counters are touched only on the copying goroutine.
type socketPool struct {
	countedPool
	idle             chan int
	writes, reported int
}

func (p *socketPool) Put(bp *[]byte) {
	p.countedPool.Put(bp)
	if p.reported != p.writes {
		p.reported = p.writes
		p.idle <- p.held
	}
}

func TestUDPSocketIdle(t *testing.T) {
	for _, action := range []string{"deadline", "close"} {
		t.Run(action, func(t *testing.T) {
			rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rx.Close() }()
			tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Close() }()
			pool := &socketPool{idle: make(chan int, 1)}
			done := make(chan error, 1)
			delivered := make(chan string, 1)
			sink := writerFunc(func(b []byte) (int, error) {
				pool.writes++
				delivered <- string(b)
				return len(b), nil
			})
			go func() { _, err := copyDatagrams(t.Context(), sink, newRelaySource(rx), nil, pool); done <- err }()
			for _, msg := range []string{"first", "", "last"} {
				if _, err := tx.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-delivered:
					if got != msg {
						t.Fatalf("read %q, want %q", got, msg)
					}
				case err := <-done:
					t.Fatalf("early exit: %v", err)
				}
				if held := <-pool.idle; held != 0 {
					t.Fatalf("idle with %d buffers", held)
				}
			}
			want := net.ErrClosed
			if action == "deadline" {
				want = os.ErrDeadlineExceeded
				if err := rx.SetReadDeadline(time.Unix(1, 0)); err != nil {
					t.Fatal(err)
				}
			} else if err := rx.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, want) || pool.held != 0 {
				t.Errorf("exit: %v, held=%d", err, pool.held)
			}
		})
	}
}
