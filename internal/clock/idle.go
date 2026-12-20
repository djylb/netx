package clock

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
)

// Idle runs a callback once activity has stopped for a given duration.
// After Init, its other methods are safe to call concurrently.
type Idle struct {
	epoch    Epoch
	activity atomic.Int64

	mu      sync.Mutex
	waiting atomic.Int32
	used    bool           // protected by mu
	timer   timeshim.Timer // reused across changes until End or expiry
	timeout time.Duration
	expire  func()
}

// Init sets up a zero Idle with timeout d. A non-positive d disables expiry.
// Call Start to arm it.
func (i *Idle) Init(d time.Duration, c timeshim.Clock) {
	i.epoch = *NewEpoch(c)
	i.timeout = d
}

// Touch records activity.
func (i *Idle) Touch() { i.epoch.Touch(&i.activity) }

// BeginWait begins an operation during which the timer must not expire.
func (i *Idle) BeginWait() { i.waiting.Add(1) }

// EndWait ends one operation started by BeginWait and records activity.
func (i *Idle) EndWait() {
	i.Touch()
	i.waiting.Add(-1)
}

// Start arms the timer on its first call. Later calls and calls after End
// have no effect. On expiry it calls expire outside the lock.
func (i *Idle) Start(expire func()) {
	i.mu.Lock()
	if !i.used {
		i.used = true
		i.expire = expire
		i.schedule()
	}
	i.mu.Unlock()
}

// SetTimeout reschedules expiry from the last activity. A non-positive d
// disarms the timer. End and expiry are final.
func (i *Idle) SetTimeout(d time.Duration) {
	i.mu.Lock()
	if i.timeout != d {
		i.timeout = d
		i.schedule()
	}
	i.mu.Unlock()
}

// deadlineAt needs mu. While a wait is in progress, check again in one
// interval. EndWait records activity at or after this check.
func (i *Idle) deadlineAt(now time.Time) time.Time {
	// Load waiting first so that if the final EndWait just decremented
	// it to zero, the activity load also sees that wait's Touch.
	if i.waiting.Load() != 0 {
		return now.Add(i.timeout)
	}
	return i.epoch.base.Add(time.Duration(i.activity.Load())).Add(i.timeout)
}

// schedule needs mu.
func (i *Idle) schedule() {
	if i.expire == nil {
		return
	}
	if i.timeout <= 0 {
		if i.timer != nil {
			i.timer.Stop()
		}
		return
	}
	c := i.epoch.Clock()
	at := i.deadlineAt(c.Now())
	if i.timer == nil {
		i.timer = timeshim.AfterFuncAt(c, at, i.check)
	} else {
		timeshim.ResetAt(c, i.timer, at)
	}
}

func (i *Idle) check() {
	i.mu.Lock()
	if i.expire == nil || i.timeout <= 0 {
		i.mu.Unlock()
		return
	}
	c := i.epoch.Clock()
	now := c.Now()
	if at := i.deadlineAt(now); at.After(now) {
		timeshim.ResetAt(c, i.timer, at)
		i.mu.Unlock()
		return
	}
	expire := i.expire
	i.disarm()
	i.mu.Unlock()
	expire()
}

// End disarms the timer and prevents Start from arming it again. A callback
// that has already expired may still run.
func (i *Idle) End() {
	i.mu.Lock()
	i.used = true
	i.disarm()
	i.mu.Unlock()
}

// disarm needs mu and releases references to the timer and callback.
func (i *Idle) disarm() {
	i.expire = nil
	if i.timer != nil {
		i.timer.Stop()
		i.timer = nil
	}
}
