package wrap

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeliveryCreatesTheGuestProject(t *testing.T) {
	g := newGuestFake()
	c := deliveryConfig(t, g)
	c.ProjectOnGuest = true
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatalf("deliverSecretFiles: %v", err)
	}
	if _, ok := g.files["/work"]; !ok {
		t.Errorf("delivery did not create /work:\n%s", strings.Join(g.log, "\n"))
	}
}

// The agent runs as the image's user, and /work is where it clones.
func TestDeliveryHandsTheGuestProjectToTheGuestUser(t *testing.T) {
	g := newGuestFake()
	c := deliveryConfig(t, g)
	c.ProjectOnGuest = true
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatalf("deliverSecretFiles: %v", err)
	}
	if got := ownerOf(g.files["/work"]); got != testGuestOwner {
		t.Errorf("/work is owned by %s, want the guest user %s", got, testGuestOwner)
	}
}

func TestDeliveryLeavesWorkAloneWithoutAGuestProject(t *testing.T) {
	g := newGuestFake()
	c := deliveryConfig(t, g)
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatalf("deliverSecretFiles: %v", err)
	}
	for _, line := range g.log {
		if strings.Contains(line, "/work") {
			t.Errorf("a run with no guest project touched /work: %s", line)
		}
	}
}

// Delivery runs again on every command for a running sandbox, so creating
// /work must hold the second time too.
func TestDeliveryCreatesTheGuestProjectOnTheRunningPath(t *testing.T) {
	g := newGuestFake()
	c := deliveryConfig(t, g)
	c.ProjectOnGuest = true
	for i := 0; i < 2; i++ {
		// Delivery clears the resolved values on its way out, as a real
		// run does; the second command resolves them again.
		c.secrets = deliveryConfig(t, newGuestFake()).secrets
		if err := c.deliverSecretFiles(); err != nil {
			t.Fatalf("delivery %d: %v", i+1, err)
		}
	}
	runs := 0
	for _, line := range g.log {
		if strings.Contains(line, `chown -h -- "$2" "$1" sh /work`) {
			runs++
		}
	}
	if runs != 2 {
		t.Errorf("the /work script ran %d times over two deliveries, want 2", runs)
	}
}

// runGuestProjectScript runs the script as the guest would, against a path
// in a temporary directory instead of /work.
func runGuestProjectScript(t *testing.T, path string) error {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return exec.Command("sh", "-c", guestProjectScript, "sh", path, me.Username).Run()
}

// guestProjectScriptOutput runs the script and returns its stdout, which is
// all hull hands back.
func guestProjectScriptOutput(t *testing.T, path string) (string, error) {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-c", guestProjectScript, "sh", path, me.Username).Output()
	return string(out), err
}

func TestGuestProjectScriptMakesTheDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work")
	if err := runGuestProjectScript(t, path); err != nil {
		t.Fatalf("the script failed: %v", err)
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		t.Errorf("the script left %s as %v, %v; want a directory", path, info, err)
	}
	if err := runGuestProjectScript(t, path); err != nil {
		t.Errorf("a second run refused the directory the first made: %v", err)
	}
}

// A root guest can replace /work between two commands. A link there is
// refused, and left as it is, so the agent never starts in, and the envelope
// never names, a directory brig did not make. The reason is printed where
// the runtime captures it: hull keeps stdout and drops stderr.
func TestGuestProjectScriptRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "work")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}

	out, err := guestProjectScriptOutput(t, path)
	if err == nil {
		t.Fatal("the script accepted a link at /work")
	}
	if !strings.Contains(out, "is a link or not a directory") {
		t.Errorf("the script's stdout does not say why: %q", out)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the planted link was replaced: %v, %v", info, err)
	}
}

// The refusal reaches the user with the reason the script printed and the
// way past it.
func TestDeliveryNamesTheWayPastARefusedWork(t *testing.T) {
	g := newGuestFake()
	c := deliveryConfig(t, g)
	c.ProjectOnGuest = true
	g.fail["chown -h"] = errors.New("exit status 1")

	err := c.deliverSecretFiles()
	if err == nil {
		t.Fatal("delivery went on past a refused /work")
	}
	if !strings.Contains(err.Error(), "--recreate") {
		t.Errorf("the error names no way past: %v", err)
	}
}

func TestGuestProjectScriptRefusesAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runGuestProjectScript(t, path); err == nil {
		t.Error("the script accepted a file at /work")
	}
}
