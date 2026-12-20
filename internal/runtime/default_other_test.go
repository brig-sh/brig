//go:build linux

package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hull is the runtime on Linux whether the host carries one or not. A host
// without it is refused with ErrNoRuntime, and the nerdctl or docker beside
// it on PATH is neither taken in its place nor started to ask.
func TestDefaultKindOnLinuxFollowsHull(t *testing.T) {
	dir := t.TempDir()
	called := filepath.Join(dir, "called")
	for _, name := range []string{"nerdctl", "docker"} {
		script := "#!/bin/sh\necho " + name + " >> " + called + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("BRIG_RUNTIME", "")
	t.Setenv("BRIG_RUNTIME_BIN", "")

	rt, err := DetectFor(Preference{})
	if !errors.Is(err, ErrNoRuntime) {
		t.Fatalf("without hull: %v, %v; want ErrNoRuntime", rt, err)
	}
	for _, want := range []string{"hull", "runtime bundle", "BRIG_RUNTIME_BIN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if out, err := os.ReadFile(called); err == nil {
		t.Errorf("a runtime that is not hull was started: %s", out)
	}

	executableFile(t, dir, "hull")
	rt, err = DetectFor(Preference{})
	if err != nil {
		t.Fatalf("with hull on PATH: %v", err)
	}
	if rt.Kind() != "hull" {
		t.Errorf("with hull on PATH the kind is %q, want hull", rt.Kind())
	}
}
