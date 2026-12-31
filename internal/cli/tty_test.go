package cli

import (
	"errors"
	"slices"
	"testing"

	"github.com/brig-sh/brig/internal/wrap"
)

// --tty and --no-tty are brig's own flags on the run line of every verb that
// runs something in the guest. A flag the parser did not own would be the
// first word of the guest command: `brig sh x --no-tty cat f` would look for
// a command named --no-tty and exit 127.
func TestParseTTYFlags(t *testing.T) {
	for _, tc := range []struct {
		verb string
		args []string
		want wrap.TTYMode
		tail []string
	}{
		{"sh", []string{"claude", "cat", "f"}, wrap.TTYAuto, []string{"cat", "f"}},
		{"sh", []string{"--no-tty", "claude", "cat", "f"}, wrap.TTYNever, []string{"cat", "f"}},
		{"sh", []string{"--tty", "claude", "cat", "f"}, wrap.TTYAlways, []string{"cat", "f"}},
		{"sh", []string{"--tty", "claude"}, wrap.TTYAlways, nil},
		{"run", []string{"--tty", "claude", "-p", "hi"}, wrap.TTYAlways, []string{"-p", "hi"}},
		{"run", []string{"--no-tty", "claude", "-p", "hi"}, wrap.TTYNever, []string{"-p", "hi"}},
	} {
		o, profileName, tail, err := parse(tc.verb, tc.args)
		if err != nil {
			t.Errorf("brig %s %v: %v", tc.verb, tc.args, err)
			continue
		}
		if profileName != "claude" {
			t.Errorf("brig %s %v: profile = %q, want claude", tc.verb, tc.args, profileName)
		}
		if o.ttyMode != tc.want {
			t.Errorf("brig %s %v: tty mode = %v, want %v", tc.verb, tc.args, o.ttyMode, tc.want)
		}
		if !slices.Equal(tail, tc.tail) {
			t.Errorf("brig %s %v: tail = %q, want %q", tc.verb, tc.args, tail, tc.tail)
		}
	}
}

// The two together have no reading, and the last one winning would hand a
// script whichever flag its wrapper appended. A usage error, in either order.
func TestParseRefusesTTYWithNoTTY(t *testing.T) {
	for _, args := range [][]string{
		{"--tty", "--no-tty", "claude", "ls"},
		{"--no-tty", "--tty", "claude", "ls"},
	} {
		_, _, _, err := parse("sh", args)
		var usage *usageError
		if !errors.As(err, &usage) {
			t.Errorf("brig sh %v: err = %v, want a usage error", args, err)
		}
	}
}

// A flag after the ref is the guest command's, not brig's: `brig sh x ls
// --tty` passes --tty to ls. The flags are read only where brig reads its own.
func TestTTYFlagAfterTheRefIsTheCommands(t *testing.T) {
	o, _, tail, err := parse("sh", []string{"claude", "ls", "--tty"})
	if err != nil {
		t.Fatal(err)
	}
	if o.ttyMode != wrap.TTYAuto {
		t.Errorf("tty mode = %v, want auto", o.ttyMode)
	}
	if want := []string{"ls", "--tty"}; !slices.Equal(tail, want) {
		t.Errorf("tail = %q, want %q", tail, want)
	}
}

// `brig exec` reads the two flags as every run line does, so it obeys them.
// Without one it keeps its own rule, stdin alone, which a test cannot pin
// because the test's stdin is whatever ran it.
func TestExecObeysTheTTYFlags(t *testing.T) {
	if !execTTY(&wrap.Config{TTY: wrap.TTYAlways}) {
		t.Error("brig exec --tty ran without a guest terminal")
	}
	if execTTY(&wrap.Config{TTY: wrap.TTYNever}) {
		t.Error("brig exec --no-tty ran on a guest terminal")
	}
}

// A run of a target takes the flags too, in front of --target.
func TestParseTTYFlagOnATargetLine(t *testing.T) {
	o, _, _, err := parse("run", []string{"--tty", "--target", "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if o.ttyMode != wrap.TTYAlways || o.target != "dev" {
		t.Errorf("tty mode = %v, target = %q, want --tty and dev", o.ttyMode, o.target)
	}
}
