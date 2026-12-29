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
