package wsconn

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// A peer that sends a ping but never reads cannot hold the reader past
// its read deadline. net.Pipe blocks on the very first pong.
func TestPongHonorsReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sc, peer := net.Pipe()
		defer func() { _ = sc.Close(); _ = peer.Close() }()
		srv := newTestConn(sc, nil, false, nil)
		deadline := time.Now().Add(time.Second)
		if err := srv.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = peer.Write(frame(finBit|opPing, true, []byte("x"))) }()
		if _, _, err := srv.ReadMessage(); !errors.Is(err, os.ErrDeadlineExceeded) || !time.Now().Equal(deadline) {
			t.Fatalf("ReadMessage = %v at %v, want timeout at %v", err, time.Now(), deadline)
		}
	})
}

// stallConn is a memConn whose writes block until release is closed.
type stallConn struct {
	memConn
	writing chan struct{}
	release chan struct{}
}

func (c *stallConn) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	<-c.release
	return c.memConn.Write(p)
}

// The reader answers the peer's close frame without waiting for frameMu:
// with a close write stalled on a peer that does not read, it still ends
// the connection, and the stalled write sends no second close frame.
func TestPeerCloseWhileCloseWriteStalls(t *testing.T) {
	sc := &stallConn{memConn: memConn{r: bytes.NewReader(frame(finBit|opClose, true, []byte{0x03, 0xe8}))},
		writing: make(chan struct{}, 1), release: make(chan struct{})}
	c := newTestConn(sc, nil, false, &Options{CloseTimeout: time.Hour})
	cw := make(chan error, 1)
	go func() { cw <- c.CloseWrite() }()
	<-sc.writing
	read := make(chan error, 1)
	go func() { _, _, err := c.ReadMessage(); read <- err }()
	var ce *CloseError
	select {
	case err := <-read:
		if !errors.As(err, &ce) || ce.Code != StatusNormalClosure {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(10 * time.Second): // a failure bound, not a timing assumption
		t.Fatal("the reader waits for the stalled close write")
	}
	sc.mu.Lock()
	closed := sc.closed
	sc.mu.Unlock()
	if closed != 1 {
		t.Fatalf("connection closed %d times", closed)
	}
	close(sc.release)
	if err := <-cw; err != nil {
		t.Fatal(err)
	}
	if fs := parseFrames(t, sc.written()); len(fs) != 1 || fs[0].first != finBit|opClose {
		t.Fatalf("frames written: %v", fs)
	}
}

// A data write that stalls does not hold the reader either: the reader's
// close frame is queued for the writer, which sends it when it lets go.
func TestPeerCloseWhileDataWriteStalls(t *testing.T) {
	sc := &stallConn{memConn: memConn{r: bytes.NewReader(frame(finBit|opClose, true, []byte{0x03, 0xe8}))},
		writing: make(chan struct{}, 1), release: make(chan struct{})}
	c := newTestConn(sc, nil, false, &Options{CloseTimeout: time.Hour})
	wr := make(chan error, 1)
	go func() { wr <- c.WriteMessage(Binary, []byte("data")) }()
	<-sc.writing
	read := make(chan error, 1)
	go func() { _, _, err := c.ReadMessage(); read <- err }()
	select {
	case err := <-read:
		if _, ok := errors.AsType[*CloseError](err); !ok {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(10 * time.Second): // a failure bound, not a timing assumption
		t.Fatal("the reader waits for the stalled data write")
	}
	close(sc.release)
	if err := <-wr; err != nil {
		t.Fatal(err)
	}
	if lastClose(t, &sc.memConn) != StatusNormalClosure {
		t.Fatal("the queued close frame was not sent")
	}
}
