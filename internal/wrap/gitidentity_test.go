package wrap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/profile"
)

// hostGit gives a test a git config of its own and counts the git processes
// the code under test starts. It returns the path of the global config and a
// function that reads the count.
func hostGit(t *testing.T, config string) (global string, runs func() int) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this machine")
	}
	dir := t.TempDir()
	global = filepath.Join(dir, "gitconfig")
	if err := os.WriteFile(global, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(dir, "none"))
	// gh's record is the fallback for github.user. Nothing is recorded here.
	t.Setenv("GH_CONFIG_DIR", t.TempDir())

	log := filepath.Join(dir, "git.log")
	shim := filepath.Join(dir, "bin", "git")
	if err := os.MkdirAll(filepath.Dir(shim), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(shim)+string(os.PathListSeparator)+os.Getenv("PATH"))
	return global, func() int {
		data, err := os.ReadFile(log)
		if err != nil {
			return 0
		}
		return strings.Count(string(data), "\n")
	}
}

// identityConfig is a Config with the fields resolveGitIdentity reads. The
// settings are the ones given, and the environment of the test is not read.
func identityConfig(t *testing.T, identity, guestGit bool, settings map[string]string) *Config {
	t.Helper()
	return &Config{
		Cwd:         t.TempDir(),
		GitIdentity: identity,
		GitConfig:   guestGit,
		env: NewEnv("", func(k string) (string, bool) {
			v, ok := settings[k]
			return v, ok
		}),
	}
}

const someIdentity = "[user]\n\tname = A Person\n\temail = a@example.com\n[github]\n\tuser = octocat\n"

func TestGitIdentityIsReadWithOneGitProcess(t *testing.T) {
	_, runs := hostGit(t, someIdentity)
	c := identityConfig(t, true, true, nil)

	if err := c.resolveGitIdentity(); err != nil {
		t.Fatal(err)
	}
	if c.GitName != "A Person" || c.GitEmail != "a@example.com" || c.GitUser != "octocat" || !c.GitUserFromHost {
		t.Errorf("read name %q, email %q, user %q (from host: %v)", c.GitName, c.GitEmail, c.GitUser, c.GitUserFromHost)
	}
	if n := runs(); n != 1 {
		t.Errorf("started git %d times, want 1", n)
	}
}

// A run that forwards no identity, or whose identity the settings give, has
// nothing to ask git, and the username is used only by guest git over HTTPS.
func TestGitIdentityStartsNoGitForAnAnswerItWillNotUse(t *testing.T) {
	given := map[string]string{"BRIG_GIT_NAME": "Set By Hand", "BRIG_GIT_EMAIL": "hand@example.com"}
	for name, c := range map[string]*Config{
		"identity off":      identityConfig(t, false, false, nil),
		"identity given":    identityConfig(t, true, false, given),
		"given and off too": identityConfig(t, false, false, given),
	} {
		t.Run(name, func(t *testing.T) {
			_, runs := hostGit(t, someIdentity)
			if err := c.resolveGitIdentity(); err != nil {
				t.Fatal(err)
			}
			if n := runs(); n != 0 {
				t.Errorf("started git %d times, want 0", n)
			}
			if strings.Contains(c.GitName+c.GitEmail+c.GitUser, "A Person") ||
				strings.Contains(c.GitName+c.GitEmail+c.GitUser, "a@example.com") ||
				c.GitUser == "octocat" || c.GitUserFromHost {
				t.Errorf("the host's config was read anyway: name %q, email %q, user %q",
					c.GitName, c.GitEmail, c.GitUser)
			}
			if c.GitUser != "x-access-token" {
				t.Errorf("GitUser = %q, want the fallback", c.GitUser)
			}
		})
	}
	c := identityConfig(t, true, false, given)
	hostGit(t, someIdentity)
	if err := c.resolveGitIdentity(); err != nil {
		t.Fatal(err)
	}
	if c.GitName != "Set By Hand" || c.GitEmail != "hand@example.com" {
		t.Errorf("the settings were not used: name %q, email %q", c.GitName, c.GitEmail)
	}
}

// A setting for one half of the identity leaves the other half to the host.
func TestGitIdentityReadsTheHalfNoSettingGives(t *testing.T) {
	_, runs := hostGit(t, someIdentity)
	c := identityConfig(t, true, false, map[string]string{"BRIG_GIT_NAME": "Set By Hand"})

	if err := c.resolveGitIdentity(); err != nil {
		t.Fatal(err)
	}
	if c.GitName != "Set By Hand" || c.GitEmail != "a@example.com" {
		t.Errorf("name %q, email %q", c.GitName, c.GitEmail)
	}
	if n := runs(); n != 1 {
		t.Errorf("started git %d times, want 1", n)
	}
}

// With guest git off the username is not used, so gh's hosts.yml is not
// opened. A FIFO there is refused only by a run that would read it.
func TestLoadDoesNotOpenHostsYmlWithGuestGitOff(t *testing.T) {
	hostGit(t, "")
	dir := t.TempDir()
	mkfifo(t, filepath.Join(dir, "hosts.yml"))
	t.Setenv("GH_CONFIG_DIR", dir)
	t.Setenv("BRIG_GIT_CONFIG", "")

	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	var (
		c   *Config
		err error
	)
	if !within(t, 10*time.Second, func() { c, err = Load(p, Options{}, nil) }) {
		t.Fatal("Load blocked on a FIFO at hosts.yml")
	}
	if err != nil {
		t.Fatalf("Load read hosts.yml with guest git off: %v", err)
	}
	if c.GitUserFromHost || c.GitUser != "x-access-token" {
		t.Errorf("GitUser = %q (from host: %v), want the fallback", c.GitUser, c.GitUserFromHost)
	}
}

// The identity is the one git gives in the invoking directory, so an
// includeIf for a repository applies to a command run inside it and to no
// other.
func TestGitIdentityFollowsTheInvokingDirectory(t *testing.T) {
	global, _ := hostGit(t, "")
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	work := filepath.Join(filepath.Dir(global), "work.gitconfig")
	if err := os.WriteFile(work, []byte("[user]\n\temail = work@example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	config := "[user]\n\tname = A Person\n\temail = home@example.com\n" +
		"[includeIf \"gitdir:" + repo + "/\"]\n\tpath = " + work + "\n"
	if err := os.WriteFile(global, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	inside := identityConfig(t, true, false, nil)
	inside.Cwd = repo
	outside := identityConfig(t, true, false, nil)
	for _, c := range []*Config{inside, outside} {
		if err := c.resolveGitIdentity(); err != nil {
			t.Fatal(err)
		}
	}
	if inside.GitEmail != "work@example.com" {
		t.Errorf("inside the repository the email is %q, want the included one", inside.GitEmail)
	}
	if outside.GitEmail != "home@example.com" {
		t.Errorf("outside the repository the email is %q; the include leaked", outside.GitEmail)
	}
}

// Each key is matched whole. A key set twice has its last value, as with
// `git config --get`, and a value keeps its spaces and its equals signs.
func TestHostGitConfigReadsOnlyTheKeysAsked(t *testing.T) {
	hostGit(t, "[user]\n\tname = First\n\tnameplate = wrong\n\temail = a@example.com\n"+
		"[xuser]\n\tname = wrong\n[github]\n\tusername = wrong\n"+
		"[user]\n\tname = A = B  Person\n")
	c := identityConfig(t, true, true, nil)

	got := c.hostGitConfig("user.name", "github.user")

	if len(got) != 1 || got["user.name"] != "A = B  Person" {
		t.Errorf("hostGitConfig = %q, want only user.name with its last value", got)
	}
	if got := c.hostGitConfig("user.name"); got["user.name"] != "A = B  Person" {
		t.Errorf("one key alone = %q", got)
	}
	if got := c.hostGitConfig("core.nothere"); len(got) != 0 {
		t.Errorf("an unset key came back: %q", got)
	}
}
