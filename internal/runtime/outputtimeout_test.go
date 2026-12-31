package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A command that does work outlasts hull's bound on a question to the guest,
// and Timeout is what lets it. Without it an install was killed at 5 seconds.
func TestOutputWaitsForAsLongAsTheSpecSays(t *testing.T) {
	old := agentCallTimeout
	agentCallTimeout = 100 * time.Millisecond
	t.Cleanup(func() { agentCallTimeout = old })
	bin := filepath.Join(t.TempDir(), "hull")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec 2>&1\nsleep 1\necho done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: bin}
	spec := ExecSpec{Name: "x", Cmd: []string{"true"}}
	if _, err := h.Output(spec); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("with no Timeout, err = %v, want the runtime's own bound", err)
	}
	spec.Timeout = time.Minute
	if out, err := h.Output(spec); err != nil || strings.TrimSpace(out) != "done" {
		t.Errorf("with a Timeout, Output = %q, %v", out, err)
	}
	for name, rt := range map[string]Runtime{"hull": h, "hull on Linux": &hull{bin: bin, linux: true}} {
		spec.Timeout = 50 * time.Millisecond
		if _, err := rt.Output(spec); err == nil {
			t.Errorf("%s: Output outlasted its Timeout", name)
		}
	}
}
