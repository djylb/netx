package netx

import (
	"sync"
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
		idle.SetTimeout(d)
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
