package wrap

import (
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/verify"
)

const gcpSessionToken = "gcp-session-token-value"

func gcpTokenConfig(g *caGuest, home string) *Config {
	if g.owner == "" {
		g.owner = testGuestOwner
	}
	return &Config{Runtime: g, VMName: "brig-a", Profile: profile.Profile{GuestHome: home}, gcpToken: gcpSessionToken}
}

// gcloud reads its access token from a file alone, so brig writes the gcp
// route's session token to /brig/gcp/token, owned by the guest user and
// readable by no one else. Nothing else is written, and the token is not
// held once it is.
func TestTheGCPTokenFileHoldsTheSessionToken(t *testing.T) {
	for _, c := range []struct{ home, owner string }{
		{"/home/agent", "1000:1000"},
		// An image that runs as another user than the home suggests, both
		// ways, and a home whose last element is no account.
		{"/home/agent", "0:0"},
		{"/root", "1000:1000"},
		{"/root", "0:0"},
		{"/root/work", "0:0"},
		{"", "0:0"},
	} {
		g := &caGuest{files: map[string]string{}, owner: c.owner}
		cfg := gcpTokenConfig(g, c.home)
		if err := cfg.deliverSecretFiles(); err != nil {
			t.Fatal(err)
		}
		if got := g.files[injector.GuestGCPTokenPath]; got != gcpSessionToken {
			t.Errorf("home %q: %s holds %q, want the session token", c.home, injector.GuestGCPTokenPath, got)
		}
		if got, want := g.owners[injector.GuestGCPTokenPath], c.owner+"|600"; got != want {
			t.Errorf("home %q: %s is %q, want %q", c.home, injector.GuestGCPTokenPath, got, want)
		}
		if len(g.files) != 1 {
			t.Errorf("home %q: delivery wrote %v", c.home, g.files)
		}
		if cfg.gcpToken != "" {
			t.Errorf("home %q: the token is still held after delivery", c.home)
		}
	}
}

// Promise 2: the token goes in on stdin. A command line is logged by the
// guest agent, and on some backends that log is a host file.
func TestTheGCPTokenNeverGoesOnACommandLine(t *testing.T) {
	g := &caGuest{files: map[string]string{}}
	if err := gcpTokenConfig(g, "/home/agent").deliverGCPToken(); err != nil {
		t.Fatal(err)
	}
	if len(g.feeds) == 0 {
		t.Fatal("the token was not fed")
	}
	for _, a := range g.argv {
		if strings.Contains(a, gcpSessionToken) {
			t.Errorf("the token was on a command line: %q", a)
		}
	}
	for _, f := range g.feeds {
		for _, a := range f.Cmd {
			if strings.Contains(a, gcpSessionToken) {
				t.Errorf("the token was on the command line of a feed: %q", f.Cmd)
			}
		}
	}
}

// Every exec writes a new token while gcloud may be reading the file, so it
// is replaced whole: written under a name of its own beside it and renamed
// into place, never emptied or fed where gcloud reads it.
func TestTheGCPTokenFileIsReplacedWhole(t *testing.T) {
	g := &caGuest{files: map[string]string{}}
	var temps []string
	for i := range 2 {
		token := gcpSessionToken + string(rune('a'+i))
		cfg := gcpTokenConfig(g, "/home/agent")
		cfg.gcpToken = token
		g.feeds = nil
		if err := cfg.deliverGCPToken(); err != nil {
			t.Fatal(err)
		}
		for _, f := range g.feeds {
			target := f.Cmd[len(f.Cmd)-1]
			if target == injector.GuestGCPTokenPath {
				t.Fatalf("the token was fed in place at %s", target)
			}
			temps = append(temps, target)
		}
		if len(g.files) != 1 || g.files[injector.GuestGCPTokenPath] != token {
			t.Fatalf("after delivery %d the guest holds %v, want the new token alone and whole", i, g.files)
		}
		if got := g.owners[injector.GuestGCPTokenPath]; got != testGuestOwner+"|600" {
			t.Errorf("after delivery %d %s is %q, want %s|600", i, injector.GuestGCPTokenPath, got, testGuestOwner)
		}
	}
	if len(temps) < 2 || temps[0] == temps[len(temps)-1] {
		t.Errorf("two deliveries wrote under %v, want a name of their own each", temps)
	}
}

// A token that did not arrive whole is not put where gcloud reads it, and
// the file it was fed into is removed.
func TestAGCPTokenThatDidNotArriveIsNotPutInPlace(t *testing.T) {
	g := &caGuest{files: map[string]string{}, dropFeeds: true}
	err := gcpTokenConfig(g, "/home/agent").deliverGCPToken()
	if err == nil || !strings.Contains(err.Error(), "does not hold the") {
		t.Fatalf("deliverGCPToken = %v, want the short file refused", err)
	}
	if len(g.files) != 0 {
		t.Errorf("a failed delivery left %v", g.files)
	}
}

// A run without a gcp route writes nothing under /brig/gcp.
func TestNoGCPTokenFileWithoutAGCPRoute(t *testing.T) {
	g := &caGuest{files: map[string]string{}}
	c := &Config{Runtime: g, VMName: "brig-a", Profile: profile.Profile{GuestHome: "/root"}}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	if len(g.argv)+len(g.feeds) != 0 {
		t.Errorf("a run with no gcp route ran %q and fed %d", g.argv, len(g.feeds))
	}
}

// A run with a gcp route points gcloud at the token file and keeps the token
// of this exec for it, beside BRIG_GCP_TOKEN, which tools that read the token
// themselves still get. A run with another route gets neither.
func TestAGCPRunPointsGCloudAtTheTokenFile(t *testing.T) {
	for _, c := range []struct {
		name, doc string
		gcp       bool
	}{
		{"gcp", gcpEndpoint, true},
		{"claude", claudeEndpoint, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", "hvi")
			shortStateDir(t)
			cfg := routedConfig(t, c.doc, &hullRecorder{})
			shortStateDir(t)
			cfg.Verify = verify.Off
			cfg.broker = &fakeBroker{}
			set, err := cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.EnsureRunning(set); err == nil || !strings.Contains(err.Error(), "not booting") {
				t.Fatalf("the run did not reach the runtime: %v", err)
			}
			env := envOf(cfg.execSpec(set, []string{"claude"}, false).Env)
			file, ok := env["CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"]
			if !c.gcp {
				if ok || cfg.gcpToken != "" {
					t.Errorf("a run without a gcp route got %+v and holds %q", file, cfg.gcpToken)
				}
				return
			}
			if file.Value != injector.GuestGCPTokenPath || file.Secret {
				t.Errorf("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE = %+v, want %s, not secret", file, injector.GuestGCPTokenPath)
			}
			want := "session-token-" + cfg.VMName + "-gcp"
			if v := env["BRIG_GCP_TOKEN"]; v.Value != want || !v.Secret {
				t.Errorf("BRIG_GCP_TOKEN = %+v, want the session token, marked Secret", v)
			}
			if cfg.gcpToken != want {
				t.Errorf("the token held for the file is %q, want %q", cfg.gcpToken, want)
			}
		})
	}
}

// The create script is run as root in a user namespace, so it can chown, and
// with the guest's sh. The file it leaves is 0600 and empty, owned by the
// uid:gid named. An owner it cannot give the file to stops it, so the token
// never goes into a file that is another account's. A link planted at
// the directory is refused and nothing is made where it points, and a link
// planted at the file is replaced, never written through. It is skipped where
// an unprivileged user namespace is not allowed.
func TestTheGCPTokenCreateScriptLeavesTheFileToItsOwner(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("the guest is Linux, and the script uses GNU stat")
	}
	if err := exec.Command("unshare", "-r", "true").Run(); err != nil {
		t.Skipf("no unprivileged user namespace: %v", err)
	}
	run := func(dir, file, owner string) (string, error) {
		out, err := exec.Command("unshare", "-r", "sh", "-c", gcpTokenCreateScript, "sh", dir, file, owner).CombinedOutput()
		return string(out), err
	}
	look := func(p string) string {
		out, err := exec.Command("unshare", "-r", "stat", "-c", "%u:%g|%a|%s", p).CombinedOutput()
		if err != nil {
			t.Fatalf("stat %s: %v %s", p, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	base := t.TempDir()
	dir := filepath.Join(base, "gcp")
	file := filepath.Join(dir, "token.x.new")
	if out, err := run(dir, file, "0:0"); err != nil {
		t.Fatalf("script = %v %q", err, out)
	}
	if got := look(file); got != "0:0|600|0" {
		t.Errorf("the file is %q, want 0:0|600|0", got)
	}
	if got := look(dir); !strings.HasPrefix(got, "0:0|755|") {
		t.Errorf("the directory is %q, want 0:0|755", got)
	}
	// The namespace maps no uid but 0, so this chown fails.
	if out, err := run(dir, file, "1000:1000"); err == nil {
		t.Errorf("the script went on past an owner it could not set: %q", out)
	}

	base = t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(base, "gcp")
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if out, err := run(dir, filepath.Join(dir, "token.x.new"), "0:0"); err == nil || !strings.Contains(out, "is a link") {
		t.Errorf("a linked directory: script = %v %q, want it refused", err, out)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Errorf("the script made %v where the link points", ents)
	}

	base = t.TempDir()
	dir = filepath.Join(base, "gcp")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(dir, "token.x.new")
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if out, err := run(dir, file, "0:0"); err != nil {
		t.Fatalf("a linked file: script = %v %q", err, out)
	}
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the file is %v %v, want a regular file in place of the link", fi, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "untouched" {
		t.Errorf("the file the link pointed at holds %q", b)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Errorf("the file the link pointed at is %v", fi.Mode())
	}
}
