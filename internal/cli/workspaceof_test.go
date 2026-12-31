package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// The column is the directory of the files brig keeps for a sandbox, which is
// named after the sandbox alone. A sandbox whose name is a profile's and one
// whose name carries a session both get their own, and a sandbox with none on
// disk reports nothing: a path that is not there would send the reader to
// look for files brig never kept.
func TestWorkspaceOfUnnamedSandbox(t *testing.T) {
	state := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", state)
	for _, vm := range []string{"brig-claude-code", "brig-claude-code-skilltest", "brig-ubuntu"} {
		if got := workspaceOf(vm, nil); got != "" {
			t.Errorf("%s -> %q before anything is kept, want nothing", vm, got)
		}
		want := filepath.Join(state, "persist", vm)
		if err := os.MkdirAll(want, 0o755); err != nil {
			t.Fatal(err)
		}
		got := workspaceOf(vm, nil)
		if resolved, err := filepath.EvalSymlinks(got); err != nil || resolved != realDir(want) {
			t.Errorf("%s -> %s, want %s", vm, got, want)
		}
	}
}
