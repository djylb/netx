// Package clock provides clocks, timers and timing helpers for network I/O.
package clock

import (
	"sync/atomic"
	"time"

	"github.com/djylb/lifecycle/backoff"
	"github.com/djylb/timeshim"
)

// Epoch tells the time of a clock as nanoseconds since the clock's time when
// the Epoch was made, for activity tracking in atomics. Each component takes
// the epoch of the clock it is given, so that a clock of any time, such as a
// fake one at the zero time, counts right, and a step of the system's wall
// clock neither stretches nor cuts an idle period.
type Epoch struct {
	clock timeshim.Clock
	base  time.Time
}

// NewEpoch returns the epoch of c, or of the system clock when c is nil, at
// its time now.
func NewEpoch(c timeshim.Clock) *Epoch {
	c = timeshim.Or(c)
	return &Epoch{clock: c, base: c.Now()}
}

// RealEpoch is the epoch of the system clock that components without a
// clock of their own share; it is the one time base of activity tracking
// on the system clock.
var RealEpoch = NewEpoch(nil)

// Clock returns the clock of e.
func (e *Epoch) Clock() timeshim.Clock { return e.clock }

// Now returns the clock's time as nanoseconds since the epoch.
func (e *Epoch) Now() int64 { return e.At(e.clock.Now()) }

// Touch advances last to the current epoch time.
func (e *Epoch) Touch(last *atomic.Int64) {
	now := e.Now()
	for prev := last.Load(); now > prev; prev = last.Load() {
		if last.CompareAndSwap(prev, now) {
			return
		}
	}
}

// At returns t, a time of the clock, as nanoseconds since the epoch.
func (e *Epoch) At(t time.Time) int64 { return int64(t.Sub(e.base)) }

// Past is a deadline long passed, which interrupts blocked I/O.
var Past = time.Unix(1, 0)

// IsClosed reports whether c is closed.
func IsClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// NewIOBackoff starts the delayed part of a listener's retry sequence.
func NewIOBackoff() *backoff.Backoff {
	return backoff.New(backoff.Config{Initial: time.Millisecond, Max: time.Second, Factor: 2}, nil)
}

// WaitRetry waits for the next retry or the end of the loop.
func WaitRetry(done <-chan struct{}, c timeshim.Clock, delay time.Duration) bool {
	if IsClosed(done) {
		return false
	}
	t := timeshim.NewTimer(timeshim.Or(c), delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-done:
		return false
	}
}
