package egress

import "net/netip"

// DivertAllow returns the allow rule that a deny default needs so the guest
// reaches the host of a diverted route: a host rule for a name, and a /32 (or
// /128) for an address. Exactly one of name and cidr is set. A name the
// policy refused would never resolve for the guest, which would leave nothing
// to divert.
//
// A link-local address gets none, and ok is false. Its divert names the
// address and learns nothing from DNS, and an allow would cover every port of
// it, in the range the cloud metadata service lives in.
//
// wrap adds these rules to the policy a sandbox boots with. This is the one
// derivation of them.
func DivertAllow(host string) (name string, cidr netip.Prefix, ok bool) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host, netip.Prefix{}, true
	}
	if a.IsLinkLocalUnicast() {
		return "", netip.Prefix{}, false
	}
	return "", netip.PrefixFrom(a, a.BitLen()), true
}
