package wrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// quickGuestOwner takes the pause out of the asks of guestOwner.
func quickGuestOwner(t *testing.T) {
	t.Helper()
	saved := guestOwnerBackoff
	guestOwnerBackoff = 0
	t.Cleanup(func() { guestOwnerBackoff = saved })
}

// ownerConfig is a run with everything delivery hands over but the gcloud
// token, which TestTheGCPTokenFileHoldsTheSessionToken covers: /work, a tmpfs
// and a credential in it, under the guest home given.
func ownerConfig(t *testing.T, g *guestFake, home string) *Config {
	t.Helper()
	c := deliveryConfig(t, g)
	c.ProjectOnGuest = true
	c.Profile.GuestHome = home
	for path, f := range g.files {
		if rel, ok := strings.CutPrefix(path, "/home/x/"); ok {
			delete(g.files, path)
			g.files[home+"/"+rel] = f
		}
	}
	return c
}

// The guest home says nothing about who the agent runs as. Everything goes to
// the image's user, whether the last element of the home names that user,
// another one or none.
func TestDeliveryHandsEverythingToTheImageUser(t *testing.T) {
	for _, tc := range []struct{ name, home, owner string }{
		{"a root image", "/root", "0:0"},
		{"a root image, and a home that names no account", "/root/work", "0:0"},
		{"a non-root image, and root's home", "/root", "1001:1002"},
		{"a non-root image, and a home that names no account", "/root/work", "1001:1002"},
		{"a non-root image, and its own home", "/home/claude", "1001:1002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuestFake()
			g.owner = tc.owner + "\n"
			c := ownerConfig(t, g, tc.home)
			if err := c.deliverSecretFiles(); err != nil {
				t.Fatalf("deliverSecretFiles: %v", err)
			}
			for _, path := range []string{"/work", tc.home + "/.claude", tc.home + "/.claude/.credentials.json"} {
				if got := ownerOf(g.files[path]); got != tc.owner {
					t.Errorf("%s is owned by %s, want %s", path, got, tc.owner)
				}
			}
		})
	}
}

// --user changes the user of one command. What delivery hands over is the
// agent's, so the fake, which refuses the question from any named user, is
// asked as the image's own. It is asked once for a delivery, and again for the
// next, which can be of a sandbox booted from another image.
func TestTheGuestOwnerIsTheImageUserAskedOncePerDelivery(t *testing.T) {
	g := newGuestFake()
	c := ownerConfig(t, g, "/root")
	c.ExecUser = "65534:65534"
	for i, owner := range []string{"1000:1000", "0:0"} {
		g.owner = owner + "\n"
		c.secrets = creds.Resolution{Values: map[string]string{"cred": testCredential}}
		if err := c.deliverSecretFiles(); err != nil {
			t.Fatalf("delivery %d: %v", i+1, err)
		}
		if g.asked != i+1 {
			t.Errorf("after delivery %d the guest was asked %d times", i+1, g.asked)
		}
		if got := ownerOf(g.files["/work"]); got != owner {
			t.Errorf("after delivery %d /work is owned by %s, want %s", i+1, got, owner)
		}
	}
}

// The image of a gui profile starts its own session, and claude-desktop's
// starts as root and drops to claude. The image's user would take the login
// from the app, so the account of the home gets it, as numbers.
func TestAGUIProfileHandsOverToTheAccountOfItsHome(t *testing.T) {
	quickGuestOwner(t)
	g := newGuestFake()
	g.owner = "0:0\n"
	g.accounts = map[string]string{"claude": "501:501"}
	c := ownerConfig(t, g, "/home/claude")
	c.Profile.Kind = profile.KindGUI
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatalf("deliverSecretFiles: %v", err)
	}
	for _, path := range []string{"/work", "/home/claude/.claude", "/home/claude/.claude/.credentials.json"} {
		if got := ownerOf(g.files[path]); got != "501:501" {
			t.Errorf("%s is owned by %s, want 501:501", path, got)
		}
	}

	// And an image without that account stops the run.
	g = newGuestFake()
	c = ownerConfig(t, g, "/home/claude")
	c.Profile.Kind = profile.KindGUI
	if err := c.deliverSecretFiles(); err == nil || len(g.fed) != 0 {
		t.Errorf("deliverSecretFiles = %v with %d credentials written, want a refusal", err, len(g.fed))
	}
}

// A trailing slash in the guest home still names the account, and a home that
// names none is refused. Neither falls through to the image's user, which is
// root here.
func TestAGUIHomeIsNeverReadAsTheImageUser(t *testing.T) {
	quickGuestOwner(t)
	g := newGuestFake()
	g.owner = "0:0\n"
	g.accounts = map[string]string{"claude": "501:501"}
	c := &Config{Runtime: g, VMName: "vm", Profile: profile.Profile{Kind: profile.KindGUI, GuestHome: "/home/claude/"}}
	if got, err := c.guestOwner(); got != "501:501" {
		t.Errorf("guestOwner = %q, %v; want 501:501", got, err)
	}
	c = &Config{Runtime: g, VMName: "vm", Profile: profile.Profile{Kind: profile.KindGUI, GuestHome: "/"}}
	if got, err := c.guestOwner(); err == nil {
		t.Errorf("guestOwner = %q for a home that names no account, want an error", got)
	}
}

// The agent owns the directories between two deliveries. A link it leaves in
// place of one is not followed: what it points at keeps its owner, here seen
// by its change time, which any chown moves.
func TestHandingOverADirectoryDoesNotFollowALink(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("the guest is Linux, and the test uses GNU stat")
	}
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "x")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	ctime := func(path string) string {
		out, err := exec.Command("stat", "-c", "%z", path).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	beforeTarget, beforeLink := ctime(outside), ctime(link)
	time.Sleep(20 * time.Millisecond)
	c := &Config{Runtime: hostGuest{}, VMName: "vm"}
	if err := c.chownGuest([]string{link}, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())); err != nil {
		t.Fatal(err)
	}
	if ctime(outside) != beforeTarget {
		t.Error("the chown went through the link")
	}
	if ctime(link) == beforeLink {
		t.Error("the chown did not run, so the test shows nothing")
	}
}

// hostGuest runs the guest's commands on this machine.
type hostGuest struct{ runtime.Runtime }

func (hostGuest) Output(spec runtime.ExecSpec) (string, error) {
	out, err := exec.Command(spec.Cmd[0], spec.Cmd[1:]...).Output()
	return string(out), err
}

// Every shipped gui profile must name its account in its home, since that is
// who the login goes to.
func TestAShippedGUIProfileHasAnAccountHome(t *testing.T) {
	p, ok := profile.Lookup("claude-desktop")
	if !ok || !p.IsGUI() {
		t.Fatalf("claude-desktop = %v, gui %v", ok, p.IsGUI())
	}
	if got := p.GuestUser(); got != "claude" {
		t.Errorf("claude-desktop hands its login to %q, want claude", got)
	}
}

// The question costs an exec, so a run with nothing to hand over skips it.
func TestARunWithNothingToHandOverDoesNotAsk(t *testing.T) {
	g := newGuestFake()
	c := bindingConfig(t, "")
	c.Runtime = g
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatalf("deliverSecretFiles: %v\n%s", err, strings.Join(g.log, "\n"))
	}
	if g.asked != 0 {
		t.Errorf("the guest was asked %d times", g.asked)
	}
}

// An answer that is not a uid and a gid stops the run. It is not read as root,
// it reaches no chown, and no credential is written. "1000:10" is 1000:1000
// cut short.
func TestAnAnswerThatIsNoOwnerIsRefused(t *testing.T) {
	quickGuestOwner(t)
	for _, answer := range []string{
		"", "\n", ":\n", "1000\n", "1000:10", "root:root\n", "-1:0\n", "0:0\n0:0\n",
		"--reference=/etc/shadow\n", "4294967296:0\n", "0:4294967296\n", " 0:0\n",
	} {
		t.Run(fmt.Sprintf("%q", answer), func(t *testing.T) {
			g := newGuestFake()
			g.owner = answer
			c := ownerConfig(t, g, "/root")
			err := c.deliverSecretFiles()
			if err == nil || !strings.Contains(err.Error(), "which user the agent runs as") {
				t.Fatalf("deliverSecretFiles = %v, want the answer refused", err)
			}
			if g.asked != guestOwnerAttempts {
				t.Errorf("asked %d times, want %d", g.asked, guestOwnerAttempts)
			}
			for _, line := range g.log {
				if strings.Contains(line, "chown") {
					t.Errorf("went on to %q", line)
				}
			}
			if len(g.fed) != 0 {
				t.Error("a credential was written")
			}
		})
	}
}

// The guest wrote the answer and the error goes to a terminal, so it is quoted
// and kept short.
func TestARefusedOwnerIsPrintedSafely(t *testing.T) {
	quickGuestOwner(t)
	g := newGuestFake()
	g.owner = "\x1b]0;title\x07" + strings.Repeat("A", 5000)
	err := ownerConfig(t, g, "/root").deliverSecretFiles()
	if err == nil {
		t.Fatal("the answer was taken")
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07") || len(err.Error()) > 300 {
		t.Errorf("the error carries the guest's text: %q", err)
	}
}

// losingGuest loses the first answers to the question, as a dropped agent
// connection does, or an exec that reports success with no output.
type losingGuest struct {
	*guestFake
	lose int
	err  error
}

func (l *losingGuest) Output(spec runtime.ExecSpec) (string, error) {
	out, err := l.guestFake.Output(spec)
	if spec.Cmd[len(spec.Cmd)-1] == guestOwnerScript && l.asked <= l.lose {
		return "", l.err
	}
	return out, err
}

func TestALostOwnerAnswerIsAskedForAgain(t *testing.T) {
	quickGuestOwner(t)
	for name, lost := range map[string]error{
		"no output":            nil,
		"a dropped connection": errors.New("exit status 1"),
	} {
		t.Run(name, func(t *testing.T) {
			g := newGuestFake()
			c := ownerConfig(t, g, "/root")
			c.Runtime = &losingGuest{guestFake: g, lose: guestOwnerAttempts - 1, err: lost}
			if err := c.deliverSecretFiles(); err != nil {
				t.Fatalf("deliverSecretFiles: %v", err)
			}
			if got := ownerOf(g.files["/work"]); got != testGuestOwner {
				t.Errorf("/work is owned by %s, want %s", got, testGuestOwner)
			}
		})
	}
}

// A guest that stopped answering is not waited on a second time.
func TestAGuestThatStoppedAnsweringIsAskedForItsOwnerOnce(t *testing.T) {
	g := newGuestFake()
	g.fail[guestOwnerScript] = fmt.Errorf("the guest did not answer: %w", context.DeadlineExceeded)
	err := ownerConfig(t, g, "/root").deliverSecretFiles()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deliverSecretFiles = %v, want the deadline", err)
	}
	if g.asked != 1 {
		t.Errorf("asked %d times, want 1", g.asked)
	}
}

// The script itself, run by this machine's sh. Its answer parses, and a guest
// with no id fails it rather than answering ":".
func TestTheGuestOwnerScriptAnswersInNumbers(t *testing.T) {
	out, err := exec.Command("sh", "-c", guestOwnerScript).Output()
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%d:%d\n", os.Getuid(), os.Getgid()); string(out) != want {
		t.Errorf("the script answered %q, want %q", out, want)
	}
	if !guestOwnerAnswer.Match(out) {
		t.Errorf("%q is not taken as an answer", out)
	}
	// An account by name, which a gui profile asks for. One that does not
	// exist, or that reads as an option, fails and prints nothing.
	out, err = exec.Command("sh", "-c", guestOwnerScript, "sh", "root").Output()
	if err != nil || string(out) != "0:0\n" {
		t.Errorf("root is %q, %v; want 0:0", out, err)
	}
	for _, name := range []string{"no-such-brig-account", "--help", "root daemon"} {
		if out, err := exec.Command("sh", "-c", guestOwnerScript, "sh", name).Output(); err == nil || len(out) != 0 {
			t.Errorf("account %q is %q, %v; want it to fail", name, out, err)
		}
	}

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-c", guestOwnerScript)
	cmd.Env = []string{"PATH=" + t.TempDir()}
	if out, err := cmd.Output(); err == nil || len(out) != 0 {
		t.Errorf("with no id the script answered %q, %v; want it to fail", out, err)
	}
}

// guestProjectScript takes the answer in the form guestOwner gives it.
func TestGuestProjectScriptTakesNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work")
	owner := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if out, err := exec.Command("sh", "-c", guestProjectScript, "sh", path, owner).CombinedOutput(); err != nil {
		t.Fatalf("the script failed: %v %s", err, out)
	}
}
