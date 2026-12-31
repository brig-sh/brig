package wrap

import "testing"

// RefsBySandbox answers for every sandbox what RefOfSandbox answers for one.
func TestRefsBySandboxAgreesWithRefOfSandbox(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	if err := writeSessionIndex(map[string]sessionEntry{
		"claude-code":                   {Sandbox: "brig-claude-code"},
		"claude-code@fix":               {Sandbox: "brig-claude-code-fix"},
		projectKeyPrefix + "0123/build": {Sandbox: "brig-p-0123-build"},
	}); err != nil {
		t.Fatal(err)
	}
	refs := RefsBySandbox()
	for _, sandbox := range []string{"brig-claude-code", "brig-claude-code-fix", "brig-p-0123-build", "brig-absent"} {
		if got, want := refs[sandbox], RefOfSandbox(sandbox); got != want {
			t.Errorf("RefsBySandbox()[%q] = %q, RefOfSandbox = %q", sandbox, got, want)
		}
	}
	if got := refs["brig-claude-code-fix"]; got != "claude-code@fix" {
		t.Errorf("ref of brig-claude-code-fix = %q, want claude-code@fix", got)
	}
	if _, ok := refs["brig-p-0123-build"]; ok {
		t.Error("the sandbox of a Brigfile target has an entry, and its key is not a ref")
	}
}

// Two refs that name one sandbox give the same answer on every read.
func TestRefsBySandboxIsStableWhenTwoRefsNameOneSandbox(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	if err := writeSessionIndex(map[string]sessionEntry{
		"claude-code@b": {Sandbox: "brig-shared"},
		"claude-code@a": {Sandbox: "brig-shared"},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if got := RefsBySandbox()["brig-shared"]; got != "claude-code@a" {
			t.Fatalf("read %d: ref of brig-shared = %q, want claude-code@a", i, got)
		}
	}
}

// A sandbox that the key of a Brigfile target names has no ref, also when a
// ref names it too, and both lookups say so on every read.
func TestASandboxOfATargetHasNoRefWhenARefNamesItToo(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	if err := writeSessionIndex(map[string]sessionEntry{
		projectKeyPrefix + "0123/build": {Sandbox: "brig-p-0123-build"},
		"claude-code@x":                 {Sandbox: "brig-p-0123-build"},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if got, ok := RefsBySandbox()["brig-p-0123-build"]; ok {
			t.Fatalf("read %d: RefsBySandbox has %q for the sandbox of a target", i, got)
		}
		if got := RefOfSandbox("brig-p-0123-build"); got != "" {
			t.Fatalf("read %d: RefOfSandbox = %q for the sandbox of a target", i, got)
		}
	}
}

// The ref and the workspace of a sandbox that two refs name come from one
// entry, the first in sort order, on every read.
func TestRefAndWorkspaceAgreeWhenTwoRefsNameOneSandbox(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	if err := writeSessionIndex(map[string]sessionEntry{
		"claude-code@b": {Sandbox: "brig-shared", Home: "/y"},
		"claude-code@a": {Sandbox: "brig-shared", Home: "/x"},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if got := RefOfSandbox("brig-shared"); got != "claude-code@a" {
			t.Fatalf("read %d: RefOfSandbox = %q, want claude-code@a", i, got)
		}
		if got := WorkspaceOfSandbox("brig-shared"); got != "/x" {
			t.Fatalf("read %d: WorkspaceOfSandbox = %q, want /x", i, got)
		}
	}
}
