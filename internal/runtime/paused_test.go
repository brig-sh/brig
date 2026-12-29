package runtime

import (
	"strings"
	"testing"
)

// A paused sandbox is up and paused. Read as down, it would be removed and
// booted again.
func TestHullAPausedSandboxIsUpAndPaused(t *testing.T) {
	// Plain `ps`, with no -a, lists a paused instance with the state "paused".
	h := &hull{bin: stubBin(t, "#!/bin/sh\n[ \"$*\" = ps ] || exit 64\ncat <<'EOF'\nNAME STATE\n"+
		"brig-paused paused\nbrig-up running\nbrig-stopped stopped\nEOF\n")}

	for _, tc := range []struct {
		name       string
		up, paused bool
	}{
		{"brig-paused", true, true},
		{"brig-up", true, false},
		{"brig-stopped", false, false},
		{"brig-absent", false, false},
	} {
		up, err := h.Running(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		paused, err := h.Paused(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if up != tc.up || paused != tc.paused {
			t.Errorf("%s: running %v paused %v, want %v %v", tc.name, up, paused, tc.up, tc.paused)
		}
	}
}

// nerdctlStub lists as nerdctl does: a paused container is in `ps -a` and not
// in `ps`.
func nerdctlStub(t *testing.T, status string) *nerdctl {
	t.Helper()
	return &nerdctl{bin: stubBin(t, "#!/bin/sh\n[ \"$2\" = -a ] && printf 'brig-a\\t"+status+"\\n'\nexit 0\n")}
}

func TestNerdctlAPausedSandboxIsUpAndPaused(t *testing.T) {
	for _, tc := range []struct {
		status     string
		up, paused bool
	}{
		{"Paused", true, true},
		{"Pausing", true, true},
		{"Up 3 minutes (Paused)", true, true},
		{"Exited (137) 2 minutes ago", false, false},
		{"Created", false, false},
	} {
		n := nerdctlStub(t, tc.status)
		up, err := n.Running("brig-a")
		if err != nil {
			t.Fatal(err)
		}
		paused, err := n.Paused("brig-a")
		if err != nil {
			t.Fatal(err)
		}
		if up != tc.up || paused != tc.paused {
			t.Errorf("%q: running %v paused %v, want %v %v", tc.status, up, paused, tc.up, tc.paused)
		}
		list, err := n.List()
		if err != nil {
			t.Fatal(err)
		}
		if got := list[0].State == "paused"; got != tc.paused {
			t.Errorf("%q: listed as %q", tc.status, list[0].State)
		}
	}
}

func TestAPauseReadThatFailsIsAnError(t *testing.T) {
	for _, r := range []PauseReader{&hull{bin: brokenBin(t)}, &nerdctl{bin: brokenBin(t)}} {
		if _, err := r.Paused("brig-a"); err == nil || !strings.Contains(err.Error(), "cannot connect to the daemon") {
			t.Errorf("%T: err = %v, want the runtime's explanation", r, err)
		}
	}
}

// A container resumed between the two reads is in neither a paused state nor
// the earlier plain `ps`, and is up.
func TestNerdctlASandboxResumedBetweenTheReadsIsUp(t *testing.T) {
	for _, status := range []string{"Up", "Up 3 minutes"} {
		up, err := nerdctlStub(t, status).Running("brig-a")
		if err != nil || !up {
			t.Errorf("%q: running %v (%v), want up", status, up, err)
		}
	}
}
