package netx

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
)

// RelayIdleTimeout controls the idle timeout of relays using WithRelayIdle.
// Its zero value disables expiry. It is safe for concurrent use and must
// not be copied after first use.
type RelayIdleTimeout struct {
	mu      sync.Mutex
	timeout time.Duration
	relays  map[*relayIdle]struct{}
}

// NewRelayIdleTimeout returns a shared idle timeout initially set to d.
// A non-positive d disables expiry until Set enables it.
func NewRelayIdleTimeout(d time.Duration) *RelayIdleTimeout {
	return &RelayIdleTimeout{timeout: max(d, 0)}
}

// WithRelayIdle makes a relay use timeout, including changes made while it
// runs. It measures idleness in both directions and keeps the copy paths
// described in WithRelayIdleTimeout. A nil timeout removes the option.
func WithRelayIdle(timeout *RelayIdleTimeout) RelayOption {
	return func(o *relayOptions) {
		o.idle = timeout
	}
}

// Set changes the idle timeout for all current and future relays using it.
// Each relay's timer is rescheduled from its last activity, including data
// copied while expiry was disabled. Until data passes, idleness counts from
// the start of the relay. Relays already idle for d are due to expire
// immediately. A non-positive d disables expiry. A relay in
// RelayFlow.Wait is spared and starts a fresh idle interval when the wait
// ends.
func (s *RelayIdleTimeout) Set(d time.Duration) {
	d = max(d, 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timeout == d {
		return
	}
	s.timeout = d
	for idle := range s.relays {
		idle.SetTimeout(idle.interval(d))
	}
}

func (s *RelayIdleTimeout) start(i *relayIdle, c timeshim.Clock, expire func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i.Init(s.timeout, c)
	if s.relays == nil {
		s.relays = make(map[*relayIdle]struct{})
	}
	s.relays[i] = struct{}{}
	i.Start(expire)
}

func (s *RelayIdleTimeout) end(i *relayIdle) {
	s.mu.Lock()
	delete(s.relays, i)
	if len(s.relays) == 0 {
		s.relays = nil
	}
	s.mu.Unlock()
	i.End()
}

// WithRelaySingleExchangeTimeout shortens the idle interval to d once a
// datagram relay has copied exactly one datagram each way, including empty
// datagrams. Any further datagram restores the normal interval. With no
// normal timeout only single exchanges expire. A non-positive d disables
// this option. Stream relays are unaffected.
func WithRelaySingleExchangeTimeout(d time.Duration) RelayOption {
	return func(o *relayOptions) { o.singleExchange = d }
}

// The owner's lock serializes the first packets with changes to the
// shared timeout. Continued traffic needs only the atomic check.
type exchangeTimeout struct {
	owner     *RelayIdleTimeout
	timeout   time.Duration
	continued atomic.Bool
	seen      [2]bool
}

func (e *exchangeTimeout) record(i *relayIdle, dir int) {
	if e.continued.Load() {
		return
	}
	e.owner.mu.Lock()
	defer e.owner.mu.Unlock()
	if e.seen[dir] {
		e.continued.Store(true)
	}
	e.seen[dir] = true
	i.SetTimeout(i.interval(e.owner.timeout))
}

// interval is called under the timeout owner's lock.
func (i *relayIdle) interval(normal time.Duration) time.Duration {
	e := i.exchange
	if e != nil && e.seen[0] && e.seen[1] && !e.continued.Load() && (normal <= 0 || e.timeout < normal) {
		return e.timeout
	}
	return normal
}
