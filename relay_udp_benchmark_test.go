package netx

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type benchDatagrams struct{ *fakeStream }

func (*benchDatagrams) LocalAddr() net.Addr { return &net.UDPAddr{} }

// BenchmarkUDPRelay measures one direction, including the producer. In
// busy mode each write replenishes the source synchronously. In single
// mode a separate producer waits for each write before sending the next
// packet. Both modes transfer exactly one 256-byte datagram per operation.
func BenchmarkUDPRelay(b *testing.B) {
	for _, source := range []string{"Socket", "Notifier"} {
		for _, load := range []string{"Busy", "Single"} {
			b.Run(source+"/"+load, func(b *testing.B) {
				msg := make([]byte, 256)
				var src io.Reader
				var send func() error
				if source == "Socket" {
					rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						b.Fatal(err)
					}
					defer func() { _ = rx.Close() }()
					tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
					if err != nil {
						b.Fatal(err)
					}
					defer func() { _ = tx.Close() }()
					_ = rx.SetReadDeadline(time.Now().Add(20 * time.Second))
					src = rx
					send = func() error { _, err := tx.Write(msg); return err }
				} else {
					d := &benchDatagrams{newFakeStream(false)}
					src = d
					send = func() error {
						d.mu.Lock()
						d.buf = msg
						d.mu.Unlock()
						d.fire()
						return nil
					}
				}
				next := send
				if load == "Single" {
					ack := make(chan struct{}, 1)
					stopped := make(chan struct{})
					defer func() { close(ack); <-stopped }()
					go func() {
						defer close(stopped)
						for range ack {
							if err := send(); err != nil {
								b.Error(err)
								return
							}
						}
					}()
					next = func() error { ack <- struct{}{}; return nil }
				}
				left := b.N
				sink := writerFunc(func(p []byte) (int, error) {
					if len(p) != len(msg) {
						return 0, io.ErrShortBuffer
					}
					left--
					if left == 0 {
						return len(p), io.EOF
					}
					return len(p), next()
				})
				b.ReportAllocs()
				b.ResetTimer()
				if err := next(); err != nil {
					b.Fatal(err)
				}
				n, err := Copy(b.Context(), sink, src, nil)
				b.StopTimer()
				if !errors.Is(err, io.EOF) || left != 0 || n != int64(b.N)*int64(len(msg)) {
					b.Fatalf("copied %d, remaining %d, err %v", n, left, err)
				}
			})
		}
	}
}
