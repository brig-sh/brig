package egress

import "testing"

// MatchHost reads a host glob as hull's gateway does, so a check brig makes
// before a run agrees with the enforcer. Case and a trailing dot do not
// matter, a * spans dots, and a glob does not cover its apex.
func TestMatchHost(t *testing.T) {
	for _, tc := range []struct {
		glob, name string
		want       bool
	}{
		{"api.anthropic.com", "api.anthropic.com", true},
		{"api.anthropic.com", "API.Anthropic.com.", true},
		{"API.Anthropic.com.", "api.anthropic.com", true},
		{"api.anthropic.com", "anthropic.com", false},
		{"*.github.com", "codeload.github.com", true},
		// path.Match's * spans dots, as on hull's gateway.
		{"*.github.com", "a.b.github.com", true},
		// A glob does not cover the apex.
		{"*.github.com", "github.com", false},
		{"*", "example.com", true},
		// A malformed glob matches nothing.
		{"[a", "a", false},
	} {
		if got := MatchHost(tc.glob, tc.name); got != tc.want {
			t.Errorf("MatchHost(%q, %q) = %v, want %v", tc.glob, tc.name, got, tc.want)
		}
	}
}
