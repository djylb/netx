// Package addrclass classifies IP addresses and exposes common prefix sets
// for local networks and routing. Its functions and classes are safe for
// concurrent use.
package addrclass

import (
	"net/netip"
	"slices"
)

// Class is a predefined address set. The zero value and unknown values
// describe an empty set.
type Class uint8

const (
	// Loopback covers IPv4 and IPv6 loopback.
	Loopback Class = iota + 1
	// PrivateLAN covers RFC 1918, carrier-grade NAT, IPv6 unique local
	// addresses, loopback and link-local.
	PrivateLAN
	// PrivateRouting covers PrivateLAN plus IPv4's "this network" and
	// reserved high ranges (including limited broadcast), and IPv4 and
	// IPv6 multicast. It is suitable for a private routing category.
	PrivateRouting
)

var classPrefixes = func() (sets [PrivateRouting + 1][]netip.Prefix) {
	add := func(prefix string, scope Scope) {
		if scope == ScopeLoopback {
			sets[Loopback] = append(sets[Loopback], netip.MustParsePrefix(prefix))
		}
		switch {
		case scope == ScopeLoopback, scope == ScopeLinkLocal, scope == ScopeShared,
			scope == ScopePrivate && prefix != localNAT64:
			p := netip.MustParsePrefix(prefix)
			sets[PrivateLAN] = append(sets[PrivateLAN], p)
			sets[PrivateRouting] = append(sets[PrivateRouting], p)
		case scope == ScopeMulticast, prefix == thisNetwork, prefix == reservedIPv4:
			sets[PrivateRouting] = append(sets[PrivateRouting], netip.MustParsePrefix(prefix))
		}
	}
	for _, e := range scopeTable4 {
		add(e.prefix, e.scope)
	}
	for _, e := range scopeTable6 {
		add(e.prefix, e.scope)
	}
	return sets
}()

// Contains reports whether c includes a. An IPv4-mapped address is treated
// as IPv4, and an IPv6 zone is ignored.
func (c Class) Contains(a netip.Addr) bool {
	// The class prefixes are canonical already.
	a = CanonicalAddr(a)
	return slices.ContainsFunc(c.prefixes(), func(p netip.Prefix) bool { return p.Contains(a) })
}

// Prefixes returns an independent copy of the prefixes in c. The caller
// may append to or modify the copy. Prefix order is unspecified.
func (c Class) Prefixes() []netip.Prefix { return slices.Clone(c.prefixes()) }

func (c Class) prefixes() []netip.Prefix {
	if c <= PrivateRouting {
		return classPrefixes[c]
	}
	return nil
}

// Contains reports whether a is in one of prefixes, both taken in their
// canonical form, as CanonicalAddr and CanonicalPrefix give them.
func Contains(prefixes []netip.Prefix, a netip.Addr) bool {
	a = CanonicalAddr(a)
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return CanonicalPrefix(p).Contains(a) })
}

// CanonicalAddr returns a in the one form in which address policies match
// it: an IPv4-mapped IPv6 address (::ffff:a.b.c.d) as IPv4, and without a
// zone.
func CanonicalAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// CanonicalPrefix returns p in the one form in which address policies match
// it: masked, and an IPv4-mapped IPv6 prefix of at least 96 bits as the IPv4
// prefix it maps, so that ::ffff:10.0.0.0/104 is 10.0.0.0/8 and
// ::ffff:0:0/96 is 0.0.0.0/0. Every other IPv6 prefix, such as ::/0 or
// ::ffff:0:0/80, holds native IPv6 addresses alone: since CanonicalAddr
// gives IPv4 addresses as IPv4, no IPv6 prefix holds them. An invalid p
// gives the zero Prefix.
func CanonicalPrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p
}
