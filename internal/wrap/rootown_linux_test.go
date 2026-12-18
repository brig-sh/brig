package wrap

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// sudoUID is the user the cases below give the workspace to, as SUDO_UID
// names it.
const sudoUID = 4242

// ownedWorkspace is a Linux process run under sudo, as root, whose workspace
// brig gives to sudoUID, with an outside directory of root's on the same
// filesystem for a case to link from. It skips unless the case runs as root.
func ownedWorkspace(t *testing.T) (c *Config, outside string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("giving the workspace to the sudo user needs root")
	}
	isolateHome(t)
	t.Setenv("SUDO_UID", "4242")
	t.Setenv("SUDO_GID", "4242")
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	outside = filepath.Join(base, "outside")
	for _, d := range []string{ws, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c = mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess, Workspace: ws}, rt)
	if c.workspaceOwner() == nil {
		t.Fatal("no owner for a Linux process run as root under sudo")
	}
	return c, outside
}

// uidOf is the uid of p itself, a link as the link.
func uidOf(t *testing.T, p string) uint32 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Uid
}

// writeRoot writes p as root, 0600.
func writeRoot(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// onSeam runs swap at the seam between brig reading an entry and its chown,
// once, for the entry at rel.
func onSeam(t *testing.T, rel string, swap func()) {
	t.Helper()
	prev := betweenOpenAndChown
	done := false
	betweenOpenAndChown = func(at string) {
		if at == rel && !done {
			done = true
			swap()
		}
	}
	t.Cleanup(func() { betweenOpenAndChown = prev })
}

// What an earlier microVM run left root's in the workspace, .claude and its
// .claude.json here, is given to the sudo user before the boot, so the agent
// can write its own HOME. A file with a second name, and a fifo, stay root's
// and are named; a directory of a third user is not walked into.
func TestALinuxProcessRunGivesRootLeftoversToTheSudoUser(t *testing.T) {
	c, outside := ownedWorkspace(t)
	ws := c.Workspace
	if err := os.Mkdir(filepath.Join(ws, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeRoot(t, filepath.Join(ws, ".claude", ".claude.json"))
	if err := os.Symlink(".claude/.claude.json", filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	writeRoot(t, filepath.Join(outside, "shadow"))
	if err := os.Link(filepath.Join(outside, "shadow"), filepath.Join(ws, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(ws, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(ws, "theirs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeRoot(t, filepath.Join(ws, "theirs", "f"))
	if err := os.Chown(filepath.Join(ws, "theirs"), 2000, 2000); err != nil {
		t.Fatal(err)
	}
	r, err := c.openWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	for _, p := range []string{".", ".claude", ".claude/.claude.json", "link"} {
		if got := uidOf(t, filepath.Join(ws, p)); got != sudoUID {
			t.Errorf("%s is uid %d, want %d", p, got, sudoUID)
		}
	}
	for _, p := range []string{"linked", "fifo", "theirs/f"} {
		if got := uidOf(t, filepath.Join(ws, p)); got != 0 {
			t.Errorf("%s is uid %d, want root's", p, got)
		}
	}
	if got := uidOf(t, filepath.Join(outside, "shadow")); got != 0 {
		t.Errorf("the file outside linked in is uid %d", got)
	}
	said := c.Err.(*bytes.Buffer).String()
	for _, want := range []string{"linked", "fifo", "uid 4242", "second name"} {
		if !strings.Contains(said, want) {
			t.Errorf("the warning does not name %q: %s", want, said)
		}
	}
	if strings.Contains(said, "theirs") {
		t.Errorf("the warning names a third user's directory: %s", said)
	}
}

// The agent swaps the entry brig is about to chown, between brig reading it
// and the chown, for a hard link or a symlink to a file of root's outside its
// workspace. brig chowns what it read, the entry it opened, and the file
// outside stays root's.
func TestASwapBetweenTheLookAndTheChownGivesNothingAway(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(target, at string) error
	}{
		{"a hard link", os.Link},
		{"a symlink", os.Symlink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, outside := ownedWorkspace(t)
			ws := c.Workspace
			writeRoot(t, filepath.Join(ws, "state"))
			secret := filepath.Join(outside, "secret")
			writeRoot(t, secret)
			onSeam(t, "state", func() {
				if err := os.Rename(filepath.Join(ws, "state"), filepath.Join(ws, "moved")); err != nil {
					t.Error(err)
				}
				if err := tc.plant(secret, filepath.Join(ws, "state")); err != nil {
					t.Error(err)
				}
			})
			r, err := c.openWorkspace()
			if err != nil {
				t.Fatal(err)
			}
			_ = r.Close()
			if got := uidOf(t, secret); got != 0 {
				t.Errorf("the file outside is uid %d after the swap", got)
			}
			if got := uidOf(t, filepath.Join(ws, "moved")); got != sudoUID {
				t.Errorf("the entry brig read is uid %d, want %d", got, sudoUID)
			}
		})
	}
}

// The same for a path brig creates: a directory swapped for a symlink to a
// directory of root's outside, between the look and the chown, leaves that
// directory root's.
func TestASwapOfADirectoryBrigCreatedGivesNothingAway(t *testing.T) {
	c, outside := ownedWorkspace(t)
	ws := c.Workspace
	r, err := c.openWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	onSeam(t, "a/b", func() {
		if err := os.Rename(filepath.Join(ws, "a", "b"), filepath.Join(ws, "a", "moved")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(outside, filepath.Join(ws, "a", "b")); err != nil {
			t.Error(err)
		}
	})
	if err := r.mkdirAll("a/b", 0o700); err != nil {
		t.Fatal(err)
	}
	if got := uidOf(t, outside); got != 0 {
		t.Errorf("the directory outside is uid %d after the swap", got)
	}
	for _, p := range []string{"a", "a/moved"} {
		if got := uidOf(t, filepath.Join(ws, p)); got != sudoUID {
			t.Errorf("%s is uid %d, want %d", p, got, sudoUID)
		}
	}
}
