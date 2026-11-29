// Package safedial dials, and sends datagrams to, only the destinations
// that a policy allows, for a program that connects on behalf of a party it
// trusts less: a tunnel client that a server tells where to connect, a
// proxy, or a sender of webhooks to URLs that users give.
//
// The check binds to the address actually dialed. Dialer parses the
// destination, treating every form of an IP address, also the legacy IPv4
// forms such as "127.1", "2130706433" or "0x7f.0.0.1" that system resolvers
// read as addresses, as that address; checks a host name by name before
// resolving it; resolves it once; checks every address it resolves to,
// unmapped; and dials only the allowed ones, as IP literals, racing them as
// Happy Eyeballs does. A name therefore cannot reach a refused address by
// resolving differently later, as in DNS rebinding, and CNAME chains do
// not matter, as the addresses they end in are checked. An HTTP client that
// follows redirects dials each new host through the Dialer, so redirects
// are covered; an upstream proxy that resolves names itself is not, so an
// http.Transport that dials with a Dialer must have no Proxy.
//
// A Policy returns nil to allow a Target or the reason to refuse it, which
// comes back in a *DeniedError that matches ErrDenied. DefaultPolicy,
// which a Dialer without a policy uses, allows only globally reachable
// unicast addresses, as addrclass.ScopeOf classifies them. AllowScopes,
// DenyScopes, AllowPrefixes, DenyPrefixes, AllowPorts, DenyPorts,
// AllowPortRange, DenyPortRange, AllowNames and DenyNames build others,
// All and Any combine them, and WithEmbeddedIPv4 makes a range policy
// judge translation addresses also by the IPv4 address they embed.
//
// A Dialer can use an injected Network for both resolution and dialing.
// LocalAddr selects a source address. An injected Network must implement
// [rt.DialerFrom] to use LocalAddr. Clock controls the stagger between dial
// attempts.
//
// For relays that send datagrams to many destinations, such as SOCKS5 UDP
// associations, WrapPacketConn and WrapAddrPacketConn check the destination
// of every datagram, resolving host names themselves with a bounded cache,
// and deliver replies from any source; Dialer.Check checks one address.
// Checking an IP address does not allocate.
//
// Settings: the zero value of a field selects its default, stated in the
// field's documentation; for timeouts and limits it is a safe bound unless
// the field says otherwise. A negative timeout means no timeout, as for
// http.Server.IdleTimeout. Other negative values are an error unless the
// field gives them a meaning.
//
// [rt.DialerFrom]: https://pkg.go.dev/github.com/djylb/lifecycle/rt#DialerFrom
package safedial
