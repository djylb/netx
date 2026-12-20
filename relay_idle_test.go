package netx

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

func startRelayWithIdleOptions(ctx context.Context, a, b io.ReadWriteCloser, opts ...RelayOption) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, _, err := Relay(ctx, a, b, opts...)
		done <- err
	}()
	return done
}

func relayStillRunning(t *testing.T, done <-chan error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		t.Fatalf("Relay ended early: %v", err)
	default:
	}
}

func relayExpired(t *testing.T, done <-chan error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRelayIdle) {
			t.Fatalf("Relay ended with %v, want ErrRelayIdle", err)
		}
	default:
		t.Fatal("Relay did not expire")
	}
}

func TestRelayIdleTimeoutSet(t *testing.T) {
	const sec = time.Second
	for _, tc := range []struct {
		name     string
		initial  time.Duration
		next     time.Duration
		deadline time.Duration // absolute, relative to the start of the relay
	}{
		{"shorten", 8 * sec, 3 * sec, 6 * sec}, // already idle for 4s
		{"lengthen", 8 * sec, 10 * sec, 12 * sec},
		{"disable", 8 * sec, -1, 0},
		{"enable", 0, 5 * sec, 7 * sec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c := timeshim.NewFake(time.Time{})
				a, b := newBlockingEnd(), newBlockingEnd()
				setting := NewRelayIdleTimeout(tc.initial)
				done := startRelayWithIdleOptions(ctx, a, b, WithRelayIdle(setting), WithRelayClock(c))
				synctest.Wait()

				c.Advance(2 * sec)
				a.feed <- []byte("ping")
				synctest.Wait()
				if n := b.written.Load(); n != 4 {
					t.Fatalf("copied %d bytes, want 4", n)
				}
				c.Advance(4 * sec)
				setting.Set(tc.next)

				if tc.deadline == 0 {
					if n := c.Pending(); n != 0 {
						t.Fatalf("disabled but %d timers are pending", n)
					}
					c.Advance(time.Hour)
					relayStillRunning(t, done)
					setting.Set(sec)
				} else if tc.deadline > 6*sec {
					c.AdvanceTo(time.Time{}.Add(tc.deadline - time.Nanosecond))
					relayStillRunning(t, done)
					c.Advance(time.Nanosecond)
				}
				c.Advance(0)
				relayExpired(t, done)
			})
		})
	}
}

func TestRelayIdleTimeoutSetWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := timeshim.NewFake(time.Time{})
		release := make(chan struct{})
		flow := RelayFlow{Wait: func(ctx context.Context, n int64) (int64, error) {
			select {
			case <-release:
				return n, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}}
		setting := NewRelayIdleTimeout(time.Minute)
		a, b := newBlockingEnd(), newBlockingEnd()
		done := startRelayWithIdleOptions(ctx, a, b, WithRelayFlows(&flow, nil), WithRelayIdle(setting), WithRelayClock(c))
		synctest.Wait()
		c.Advance(30 * time.Second)
		setting.Set(time.Second)
		c.Advance(10 * time.Second)
		relayStillRunning(t, done)
		close(release)
		synctest.Wait()
		c.Advance(time.Second - time.Nanosecond)
		relayStillRunning(t, done)
		c.Advance(time.Nanosecond)
		relayExpired(t, done)
	})
}

func TestRelayIdleTimeoutShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := timeshim.NewFake(time.Time{})
		var setting RelayIdleTimeout
		var done [16]<-chan error
		option := WithRelayIdle(&setting)
		for i := range done {
			done[i] = startRelayWithIdleOptions(ctx, newBlockingEnd(), newBlockingEnd(), option, WithRelayClock(c))
		}
		synctest.Wait()
		c.Advance(time.Minute)
		setting.Set(time.Second)
		if n := c.Pending(); n != len(done) {
			t.Fatalf("%d timers pending, want %d", n, len(done))
		}
		c.Advance(0)
		for _, d := range done {
			relayExpired(t, d)
		}
		if len(setting.relays) != 0 || c.Pending() != 0 {
			t.Fatal("finished relays left registrations or timers")
		}
	})
}

func TestRelayIdleTimeoutConcurrentEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := timeshim.NewFake(time.Time{})
		setting := NewRelayIdleTimeout(time.Second)
		var ends [16]*blockingEnd
		var done [len(ends)]<-chan error
		for i := range ends {
			ends[i] = newBlockingEnd()
			done[i] = startRelayWithIdleOptions(t.Context(), ends[i], newBlockingEnd(), WithRelayIdle(setting), WithRelayClock(c))
		}
		synctest.Wait()

		var wg sync.WaitGroup
		for i, a := range ends {
			wg.Go(func() { setting.Set(time.Duration(i%3) * time.Second) })
			wg.Go(func() { _ = a.Close() })
		}
		wg.Go(func() { c.Advance(time.Second) })
		wg.Wait()
		synctest.Wait()
		for _, d := range done {
			select {
			case err := <-d:
				if err != nil && !errors.Is(err, ErrRelayIdle) {
					t.Errorf("Relay ended with %v", err)
				}
			default:
				t.Error("Relay did not end")
			}
		}
		setting.Set(time.Minute)
		if len(setting.relays) != 0 || c.Pending() != 0 {
			t.Fatal("Set found finished relays")
		}
	})
}
