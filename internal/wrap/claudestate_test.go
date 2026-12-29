package wrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// claudeStateFile is where Claude Code keeps its global state with
// CLAUDE_CONFIG_DIR set.
const claudeStateFile = ".claude/.claude.json"

// stateProfile keeps its onboarding file inside the config directory and
// hostmounts it, the way claude-code does with CLAUDE_CONFIG_DIR set. The
// hostmount is what puts the file on the host: one the profile does not keep
// is seeded in the guest.
const stateProfile = `
volumes:
  - kind: tmpfs
    path: .claude
  - kind: hostmount
    path: .claude/.claude.json
    file: true
onboarding:
  file: .claude/.claude.json
  seed:
    hasCompletedOnboarding: true
  trustKey: [projects, hasTrustDialogAccepted]
`

func stateConfig(t *testing.T) (*Config, string) {
	t.Helper()
	ws := t.TempDir()
	return testConfig(t, ws, ws, testProfile(t, stateProfile)), ws
}

func writeWorkspaceFile(t *testing.T, ws, rel, body string) {
	t.Helper()
	p := filepath.Join(ws, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A fresh workspace has no .claude until something makes it, and the seed
// still has to land, with real JSON, before the volume targets are prepared:
// a target made first would be an empty file the seed then leaves alone.
func TestPrepareWorkspaceSeedsStateInsideTheConfigDir(t *testing.T) {
	c, ws := stateConfig(t)
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(ws, ".claude", ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "hasCompletedOnboarding") ||
		!strings.Contains(string(got), "hasTrustDialogAccepted") {
		t.Errorf("seed = %s", got)
	}
}

// The guest holds a hostmounted state file through a bind. Trusting the
// directory must keep the file's inode: a virtio-fs server that tracks files
// by handle would leave the bind on the old file after a rename.
func TestTrustKeepsAHostmountedStateFileInPlace(t *testing.T) {
	ws := t.TempDir()
	c := testConfig(t, ws, ws)
	if c.Profile.Onboarding == nil || c.Profile.Onboarding.File != claudeStateFile ||
		!c.fileHostMount(claudeStateFile) {
		t.Fatalf("claude-code no longer hostmounts %s as its state file", claudeStateFile)
	}
	writeWorkspaceFile(t, ws, claudeStateFile, `{"numStartups":5}`)
	before, err := os.Stat(filepath.Join(ws, filepath.FromSlash(claudeStateFile)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.trustGuestCwd(mustRoot(t, c)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(ws, filepath.FromSlash(claudeStateFile))
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Errorf("%s was replaced, so a guest bound to it keeps the old file", claudeStateFile)
	}
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "hasTrustDialogAccepted") || !strings.Contains(string(got), `"numStartups":5`) {
		t.Errorf("state after trust = %s", got)
	}
}
