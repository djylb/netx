// Package deadline provides resettable deadlines for I/O and other waits.
package deadline

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

var errExceeded = fmt.Errorf("deadline: %w", os.ErrDeadlineExceeded)

// Config configures a Deadline.
type Config struct {
	// Clock supplies the current time and timers. Nil uses the system clock.
	Clock timeshim.Clock
}

// Deadline is a resettable deadline whose expiry closes a channel, as in
// net.Pipe. Its zero value has no expiry. A Deadline is safe for concurrent
// use and must be kept at the same address after first use.
type Deadline struct {
	clock   timeshim.Clock
	timer   timeshim.Timer // under mu
	cancel  chan struct{}  // lazily initialized; closed when the deadline expires
	mu      sync.Mutex
	stopped bool // set by Stop: no more timers; under mu
}

// New returns a deadline with no expiry.
func New(c Config) *Deadline { return &Deadline{clock: c.Clock} }

// Set makes the deadline expire at t, or never for the zero t. A wait on the
// channel of an earlier Done that has not expired follows the new deadline.
// After expiry, call Done again to observe a reset.
func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired: wait until it closed the channel
	}
	d.timer = nil
	if d.stopped {
		return
	}
	closed := isClosed(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	clock := timeshim.Or(d.clock)
	if dur := t.Sub(clock.Now()); dur > 0 {
		if closed || d.cancel == nil {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = clock.AfterFunc(dur, func() { close(cancel) })
		return
	}
	if !closed {
		if d.cancel == nil {
			d.cancel = make(chan struct{})
		}
		close(d.cancel)
	}
}

// Stop releases the pending timer, if any, without changing whether the
// deadline has expired, and keeps later calls of Set from starting another.
func (d *Deadline) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired: wait until it closed the channel
	}
	d.timer = nil
	d.stopped = true
}

// Done returns a channel that is closed once the deadline has expired.
func (d *Deadline) Done() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel == nil {
		d.cancel = make(chan struct{})
	}
	return d.cancel
}

// Err returns an error matching [os.ErrDeadlineExceeded] after the current
// deadline expires and nil while it is pending or unset.
func (d *Deadline) Err() error {
	if isClosed(d.Done()) {
		return errExceeded
	}
	return nil
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
