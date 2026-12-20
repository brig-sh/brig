// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import "testing"

// The two halves of a sandbox_ref follow the two rules brig has for them: a
// profile may end in a dash or a dot and hold two dashes, a label may not, and
// a label may start with an underscore, which a profile may not.
func TestSandboxRefNames(t *testing.T) {
	for _, tc := range []struct {
		s              string
		profile, label bool
	}{
		{"ubuntu", true, true},
		{"a.b_c-1", true, true},
		{"2ci", true, true},
		{"dev-", true, false},
		{"agent.", true, false},
		{"my--agent", true, false},
		{"_x", false, true},
		{"x_", true, true},
		{"", false, false},
		{".", false, false},
		{"..", false, false},
		{".hidden", false, false},
		{"-x", false, false},
		{"a@b", false, false},
		{"a/b", false, false},
		{"../x", false, false},
		{"a\x00", false, false},
		{"Abc", false, false},
		{"\u00fcni", false, false},
	} {
		if got := isProfileName(tc.s); got != tc.profile {
			t.Errorf("isProfileName(%q) = %v", tc.s, got)
		}
		if got := isSlug(tc.s); got != tc.label {
			t.Errorf("isSlug(%q) = %v", tc.s, got)
		}
	}
}
