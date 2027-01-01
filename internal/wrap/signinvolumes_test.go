package wrap

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/verify"
)

// claudeMounts are the volumes of an ordinary run of claude-code, written out:
// a change to them is a change to what a person keeps between two runs.
var claudeMounts = []string{
	"tmpfs .claude /brig/claude",
	"hostmount .claude/.claude.json ",
	"hostmount .claude/settings.json ",
	"hostmount .claude/CLAUDE.md ",
	"hostmount .claude/sessions ",
	"hostmount .claude/projects ",
	"hostmount .claude/plugins ",
	"hostmount .claude/skills ",
	"hostmount .claude/history.jsonl ",
}

func volumeLines(volumes []profile.Volume) []string {
	var out []string
	for _, v := range volumes {
		out = append(out, v.Kind+" "+v.Path+" "+v.At)
	}
	return out
}

// claudeHost loads claude-code for a guest that does not exist yet, on a home
// of its own.
func claudeHost(t *testing.T) (*sourceGuest, string, func(Options) *Config) {
	t.Helper()
	isolateState(t)
	t.Setenv("HOME", t.TempDir())
	for _, name := range []string{"GH_TOKEN", "BRIG_FORWARD_ENV", "BRIG_SKILLS"} {
		t.Setenv(name, "")
	}
	t.Setenv("BRIG_GIT_IDENTITY", "0")
	home := t.TempDir()
	g := &sourceGuest{livenessRuntime: &livenessRuntime{workspace: home}}
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	p.GenericBoot = false
	return g, home, func(o Options) *Config {
		t.Helper()
		o.Workspace = home
		c, err := Load(p, o, g)
		if err != nil {
			t.Fatal(err)
		}
		c.Verify, c.Out, c.Err, c.Progress = verify.Off, &bytes.Buffer{}, &bytes.Buffer{}, &bytes.Buffer{}
		c.OpenStore = func() (creds.SecretReader, error) { return fakeSecretStore{}, nil }
		return c
	}
}

// A run that asks for nothing special keeps every mount of its profile, and
// so does a run of each other profile that was asked to hold no credential.
func TestOrdinaryRunsKeepTheMountsOfTheirProfile(t *testing.T) {
	_, _, load := claudeHost(t)
	if got := volumeLines(load(Options{}).Profile.Volumes); !slices.Equal(got, claudeMounts) {
		t.Errorf("an ordinary run of claude-code mounts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(claudeMounts, "\n"))
	}
	mounts := 0
	for _, p := range profile.All() {
		if p.Name == signInProfile {
			continue
		}
		mounts += len(p.HostMounts())
		if got, want := volumeLines(withoutHostCredentials(p).Volumes), volumeLines(p.Volumes); !slices.Equal(got, want) {
			t.Errorf("%s without host credentials mounts %q, want %q", p.Name, got, want)
		}
	}
	if mounts == 0 {
		t.Error("no other profile has a hostmount, so this shows nothing")
	}
}

// The guest of an ordinary claude-code sandbox gets its hostmounts, which is
// what makes the second half mean something: one with no credential of the
// host gets none, at the boot or from a person's later run.
func TestAClaudeSandboxWithoutHostCredentialsBindsNothingOfItsHome(t *testing.T) {
	const kept = "/brig/claude/projects"
	g, _, load := claudeHost(t)
	for _, v := range load(Options{}).Profile.HostMounts() {
		g.inHome = append(g.inHome, "/root/"+v.Path)
	}
	if _, err := bringUp(load(Options{})); err != nil {
		t.Fatal(err)
	}
	if !g.guest.mounts[kept] {
		t.Fatalf("an ordinary sandbox has no mount at %s: %v", kept, g.guest.mounts)
	}

	g, home, load := claudeHost(t)
	if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for point := range g.guest.mounts {
			if strings.HasPrefix(point, "/brig/claude/") {
				t.Errorf("%s: %s is mounted from the host", when, point)
			}
		}
		for _, point := range []string{"/brig/claude", "/root/.config/anthropic", "/root/.brig-plugins"} {
			if g.guest.fstype[point] != "tmpfs" {
				t.Errorf("%s: %s is on %q, want tmpfs", when, point, g.guest.fstype[point])
			}
		}
		if f := g.guest.files["/brig/claude/.claude.json"]; f == nil || f.body != "copy of /root/.claude/.claude.json" {
			t.Errorf("%s: the program starts from the state %+v, want the seed", when, f)
		}
	}
	check("at the boot")
	for _, line := range g.guest.log {
		if strings.Contains(line, "--bind") {
			t.Errorf("the boot binds a path: %s", line)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "projects")); !os.IsNotExist(err) {
		t.Errorf("the home has a directory for the projects: %v", err)
	}
	if _, err := bringUp(load(Options{})); err != nil {
		t.Fatal(err)
	}
	check("after a person's run")
	if g.boots != 1 {
		t.Errorf("booted %d times, want 1", g.boots)
	}
}

// The seed never replaces the state the program has, and a guest that took the
// first one away does not fail the next command.
func TestTheStateSeedReplacesNothing(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	user := strconv.Itoa(os.Getuid())
	run := func() {
		t.Helper()
		if out, err := exec.Command("sh", "-c", seedStateScript, "sh", from, to, user).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run()
	if _, err := os.Lstat(to); !os.IsNotExist(err) {
		t.Fatalf("a missing seed left %v", err)
	}
	for _, body := range []string{"seed", "another"} {
		if err := os.WriteFile(from, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		run()
		if got, err := os.ReadFile(to); err != nil || string(got) != "seed" {
			t.Errorf("the state is %q, %v; want the first seed", got, err)
		}
	}
	if fi, err := os.Stat(to); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the state has mode %v, %v", fi.Mode(), err)
	}
}
