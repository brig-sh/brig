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

func TestAPauseReadThatFailsIsAnError(t *testing.T) {
	h := &hull{bin: brokenBin(t)}
	if _, err := h.Paused("brig-a"); err == nil || !strings.Contains(err.Error(), "cannot connect to the daemon") {
		t.Errorf("err = %v, want the runtime's explanation", err)
	}
}

// psStub is a hull whose plain `ps` lists rows.
func psStub(t *testing.T, rows string) *hull {
	t.Helper()
	return &hull{bin: stubBin(t, "#!/bin/sh\n[ \"$*\" = ps ] || exit 64\ncat <<'EOF'\nNAME STATE\n"+rows+"EOF\n")}
}

// A sandbox caught mid-pause is up. Read as down, it would be removed and
// booted again.
func TestHullAPausingSandboxIsUp(t *testing.T) {
	up, err := psStub(t, "brig-a pausing\n").Running("brig-a")
	if err != nil || !up {
		t.Errorf("running %v, err %v, want true", up, err)
	}
}

func TestHullAPausingSandboxIsPaused(t *testing.T) {
	paused, err := psStub(t, "brig-a pausing\n").Paused("brig-a")
	if err != nil || !paused {
		t.Errorf("paused %v, err %v, want true", paused, err)
	}
}

// hull can list one name twice. The row that is up wins, in either order.
func TestHullReadsEveryRowOfADuplicateName(t *testing.T) {
	for _, tc := range []struct {
		first, second string
		paused        bool
	}{
		{"stopped", "running", false},
		{"stopped", "paused", true},
		{"stopped", "pausing", true},
		{"running", "paused", true},
		{"running", "pausing", true},
	} {
		for _, rows := range [][2]string{{tc.first, tc.second}, {tc.second, tc.first}} {
			h := psStub(t, "brig-a "+rows[0]+"\nbrig-a "+rows[1]+"\n")
			up, err := h.Running("brig-a")
			if err != nil {
				t.Fatal(err)
			}
			paused, err := h.Paused("brig-a")
			if err != nil {
				t.Fatal(err)
			}
			if !up || paused != tc.paused {
				t.Errorf("%v: running %v paused %v, want true %v", rows, up, paused, tc.paused)
			}
		}
	}
}
