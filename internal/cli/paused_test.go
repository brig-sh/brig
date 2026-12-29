package cli

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/wrap"
)

// pausedProjectRuntime is a projectRuntime whose sandboxes in the state paused
// are up and paused.
type pausedProjectRuntime struct{ *projectRuntime }

func (r pausedProjectRuntime) Paused(name string) (bool, error) {
	return r.have[name] == "paused", nil
}

func (r pausedProjectRuntime) Running(name string) (bool, error) {
	return r.have[name] == "running" || r.have[name] == "paused", nil
}

func pausedTarget(t *testing.T) (*projectRuntime, wrap.ProjectSession) {
	t.Helper()
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, pausedProjectRuntime{rt})
	dev := seedTargetSession(t, rt, root, "dev", "")
	rt.have[dev.Sandbox] = "paused"
	return rt, dev
}

func TestShAndExecRefuseAPausedTarget(t *testing.T) {
	rt, _ := pausedTarget(t)
	for _, verb := range []string{"sh", "exec"} {
		_, _, err := runQuiet(t, verb, "--target", "dev", "--", "true")
		if !errors.Is(err, wrap.ErrSandboxPaused) || exitCode(err) == 0 {
			t.Errorf("%s: err = %v, want the paused refusal", verb, err)
		}
	}
	if len(rt.execs) != 0 || len(rt.stopped) != 0 || len(rt.removed) != 0 {
		t.Errorf("execs %v, stopped %v, removed %v, want none", rt.execs, rt.stopped, rt.removed)
	}
}

// containsRow reports whether the line of out that holds key also has word.
func containsRow(out, key, word string) bool {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); slices.Contains(f, key) && slices.Contains(f, word) {
			return true
		}
	}
	return false
}

func TestInfoAndLsSayPaused(t *testing.T) {
	rt, dev := pausedTarget(t)
	out, _, err := runQuiet(t, "info", "--target", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if !containsRow(out, "STATE", "paused") {
		t.Errorf("info does not say paused:\n%s", out)
	}

	// ls detects its runtime itself, so its two halves are driven here.
	list, err := rt.List()
	if err != nil {
		t.Fatal(err)
	}
	var ls bytes.Buffer
	printListing(&ls, io.Discard, sandboxRows(list, pausedProjectRuntime{rt}))
	if !containsRow(ls.String(), dev.Sandbox, "paused") {
		t.Errorf("ls does not say paused:\n%s", ls.String())
	}
}

func TestStopAndRmStillWorkOnAPausedTarget(t *testing.T) {
	for _, verb := range []string{"stop", "rm"} {
		t.Run(verb, func(t *testing.T) {
			rt, dev := pausedTarget(t)
			if _, _, err := runQuiet(t, verb, "--target", "dev"); err != nil {
				t.Fatalf("%s: %v", verb, err)
			}
			if len(rt.stopped) == 0 || rt.stopped[0] != dev.Sandbox {
				t.Errorf("stopped %v, want %s", rt.stopped, dev.Sandbox)
			}
		})
	}
}

// A paused sandbox's ports and their record stay as they are.
func TestNetworkUnpublishRefusesAPausedSandbox(t *testing.T) {
	cfg := &wrap.Config{VMName: "brig-a",
		Runtime: pausedProjectRuntime{&projectRuntime{have: map[string]string{"brig-a": "paused"}}}}
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	err := unpublishPorts(cfg, "a", nil, true, false)
	if !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("unpublish: err = %v, want the paused refusal", err)
	}
}
