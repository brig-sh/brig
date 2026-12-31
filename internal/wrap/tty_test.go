package wrap

import "testing"

// The pty decision for every combination of brig's stdin and stdout being a
// terminal, with and without a command, under each mode. A guest terminal
// turns "\n" into "\r\n" and folds stderr into stdout, so a wrong answer in
// the piped rows corrupts what a script reads.
func TestGuestTTY(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       TTYMode
		loginShell bool
		stdin      bool
		stdout     bool
		want       bool
	}{
		{"command at a terminal", TTYAuto, false, true, true, true},
		{"command with stdout redirected", TTYAuto, false, true, false, false},
		{"command with stdin piped", TTYAuto, false, false, true, false},
		{"command driven by a script", TTYAuto, false, false, false, false},

		{"login shell at a terminal", TTYAuto, true, true, true, true},
		{"login shell with stdout redirected", TTYAuto, true, true, false, true},
		{"login shell with stdin piped", TTYAuto, true, false, true, false},
		{"login shell driven by a script", TTYAuto, true, false, false, false},

		{"--tty on a command driven by a script", TTYAlways, false, false, false, true},
		{"--tty on a command with stdout redirected", TTYAlways, false, true, false, true},
		{"--tty on a command at a terminal", TTYAlways, false, true, true, true},
		{"--tty on a login shell driven by a script", TTYAlways, true, false, false, true},

		{"--no-tty on a command at a terminal", TTYNever, false, true, true, false},
		{"--no-tty on a command driven by a script", TTYNever, false, false, false, false},
		{"--no-tty on a login shell at a terminal", TTYNever, true, true, true, false},
		{"--no-tty on a login shell driven by a script", TTYNever, true, false, false, false},
	} {
		if got := GuestTTY(tc.mode, tc.loginShell, tc.stdin, tc.stdout); got != tc.want {
			t.Errorf("%s: GuestTTY = %v, want %v", tc.name, got, tc.want)
		}
	}
}
