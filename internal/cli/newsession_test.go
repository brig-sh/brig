package cli

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/wrap"
)

// --new is brig's on both sides of the ref, as every run-line flag is, and
// the agent's after its own first argument or --.
func TestParseNew(t *testing.T) {
	for _, args := range [][]string{{"--new", "claude"}, {"claude", "--new"}} {
		o, _, tail, err := parse("run", args)
		if err != nil || !o.fresh || len(tail) != 0 {
			t.Errorf("brig run %v: fresh %v, tail %q, err %v", args, o.fresh, tail, err)
		}
	}
	o, _, tail, err := parse("run", []string{"claude", "--", "--new"})
	if err != nil || o.fresh || !slices.Equal(tail, []string{"--new"}) {
		t.Errorf("after --: fresh %v, tail %q, err %v", o.fresh, tail, err)
	}
}

// A verb that read --new and did nothing with it would use, stop or remove a
// session the line said must not exist.
func TestNewBelongsToRun(t *testing.T) {
	for _, args := range [][]string{
		{"sh", "--new", "faker", "true"},
		{"exec", "--new", "faker", "true"},
		{"stop", "--new", "faker"},
		{"rm", "--new", "faker"},
		{"info", "--new", "faker"},
		{"plan", "--new", "faker"},
		{"stop", "--new", "--target", "dev"},
		{"sh", "--new", "--target", "dev", "--", "true"},
		{"run", "--new", "--recreate", "--target", "dev"},
	} {
		rt := &removeRuntime{}
		removeHost(t, rt)
		_, _, err := runQuiet(t, args...)
		var usage *usageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "--new") {
			t.Errorf("brig %s: %v, want a usage error that names --new", strings.Join(args, " "), err)
		}
		if len(rt.removed) != 0 {
			t.Errorf("brig %s removed %v", strings.Join(args, " "), rt.removed)
		}
	}
}

// The first run boots the session. The second is refused with 9, boots and
// runs nothing, and says so in the Run object too.
func TestRunNewStartsASessionOnce(t *testing.T) {
	rt := &targetRuntime{have: map[string]bool{}}
	jsonRunHost(t, rt)
	if _, stderr, err := runQuiet(t, "run", "--new", "-d", "faker"); err != nil {
		t.Fatalf("the first run: %v\n%s", err, stderr)
	}
	_, _, err := runQuiet(t, "run", "--new", "faker")
	exitOf(t, err, 9)
	if len(rt.runs) != 1 || len(rt.execs) != 0 || rt.replaced != 0 {
		t.Errorf("booted %d times, handed over %d; want one boot and no agent", len(rt.runs), rt.replaced)
	}
	// Without the flag the session is used, as before.
	if _, stderr, err := runQuiet(t, "run", "-d", "faker"); err != nil {
		t.Errorf("a run without --new: %v\n%s", err, stderr)
	}
}

// BuildEnv writes to the guest home before the sandbox lock, and the look at
// the project's .git is recorded. A refused run gets to neither.
func TestARefusedRunNewWritesNothing(t *testing.T) {
	rt := &targetRuntime{have: map[string]bool{"brig-faker": true}}
	jsonRunHost(t, rt)
	home := t.TempDir()
	t.Setenv("BRIG_WORKSPACE", home)
	t.Setenv("BRIG_GIT_CONFIG", "1")
	_, _, err := runQuiet(t, "run", "--new", "faker", t.TempDir())
	exitOf(t, err, 9)
	left, err := os.ReadDir(home)
	if err != nil || len(left) != 0 {
		t.Errorf("the guest home holds %v (%v)", left, err)
	}
	state, err := os.ReadDir(os.Getenv("BRIG_STATE_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range state {
		if e.Name() != "locks" {
			t.Errorf("the refused run left %s in the state directory", e.Name())
		}
	}
}

// A run that stops after its claim and before the boot gives the session up.
func TestARunNewThatFailedDoesNotKeepTheSession(t *testing.T) {
	rt := runHost(t, nil)
	_, _, err := runQuiet(t, "run", "--target", "dev", "--new", "-d")
	exitOf(t, err, 8)
	if len(rt.runs) != 0 {
		t.Fatalf("booted %d times", len(rt.runs))
	}
	answer(t, strings.NewReader("y\n"))
	if _, stderr, err := runQuiet(t, "run", "--target", "dev", "--new", "-d"); err != nil {
		t.Fatalf("the next run: %v\n%s", err, stderr)
	}
	// Refused before the approval: an answer is there, and nobody is asked.
	writeProjectFile(t, ".brig/egress.yaml", egressPolicy("api.example.org"))
	asked := answer(t, strings.NewReader("y\n"))
	_, _, err = runQuiet(t, "run", "--target", "dev", "--new", "-d")
	exitOf(t, err, 9)
	if *asked != 0 || len(rt.runs) != 1 {
		t.Errorf("asked %d times, booted %d; want no question and one boot", *asked, len(rt.runs))
	}
}

func TestExitCodeOfAPrecondition(t *testing.T) {
	if got := exitCode(&wrap.PreconditionError{Err: errors.New("it exists")}); got != 9 {
		t.Errorf("exitCode = %d, want 9", got)
	}
}
