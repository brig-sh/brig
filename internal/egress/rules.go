// Package egress holds what brig must read the same way as the enforcer of
// a sandbox's egress policy, which is hull's network gateway (internal/netgw
// in brig-sh/hull).
//
// The gateway enforces the policy. brig checks a policy before a run against
// the names it routes (MatchHost), adds the allow rules its diverts need
// (DivertAllow), and hands the gateway a swap of the rules while the sandbox
// runs (Swap). Each of these must mean what it means on the gateway, so they
// live here, in one place.
//
// A host rule is a path.Match glob on the name the guest asks for. Deny beats
// allow, and allow beats the default.
package egress

import (
	"path"
	"strings"
)

// normalizeName returns a name or a glob in lower case with no trailing dot.
func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// MatchHost reports whether the host rule glob covers name, as hull's gateway
// reads it. brig checks a policy against a route's upstream before the run
// with it, so the check and the enforcer cannot disagree.
func MatchHost(glob, name string) bool {
	ok, err := path.Match(normalizeName(glob), normalizeName(name))
	return err == nil && ok
}
