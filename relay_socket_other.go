//go:build !unix && !windows

package netx

// socketSource returns nil: waiting for a socket to become readable without
// reading it needs a supported poller.
func socketSource(*relaySource) relaySocket { return nil }

func udpReader(*relaySource, *datagramBuffer) func() (int, error) { return nil }
