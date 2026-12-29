package wrap

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

func gitConfig(t *testing.T, ws string) *Config {
	t.Helper()
	c := testConfig(t, ws, ws)
	c.GitConfig = true
	c.GitUser = "octocat"
	c.GitUserFromHost = true
	return c
}

// gitGuest is a guest whose home is a directory on this machine. It runs the
// script that writes the git files for real, with git from PATH and no
// configuration but the home's, so what the tests read is what a guest gets.
type gitGuest struct {
	runtime.Runtime
	// specs is every exec the guest was handed.
	specs []runtime.ExecSpec
}

func (g *gitGuest) Kind() string { return "hull" }

func (g *gitGuest) Output(spec runtime.ExecSpec) (string, error) {
	g.specs = append(g.specs, spec)
	cmd := exec.Command(spec.Cmd[0], spec.Cmd[1:]...)
	// No HOME and no git configuration of the host's: the script sets the
	// home itself, as it has to in a guest whose exec carries none.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%w: %s", err, out)
	}
	return string(out), nil
}

// gitGuestConfig is gitConfig with the guest home at a directory on this
// machine, apart from the persist directory on the host.
func gitGuestConfig(t *testing.T) (c *Config, g *gitGuest, home string) {
	t.Helper()
	c = gitConfig(t, t.TempDir())
	home = t.TempDir()
	c.Profile.GuestHome = home
	g = &gitGuest{}
	c.Runtime = g
	return c, g, home
}

// SetupGit runs before any sandbox is up and writes nothing: the home is in
// the guest. The two files reach it with one exec, as the image's user, and
// neither holds the token, on the host, in the guest or in argv.
func TestSetupGitWritesManagedFilesWithoutASecret(t *testing.T) {
	c, g, home := gitGuestConfig(t)
	var set creds.Set
	set.Add("GH_TOKEN", "ghp_secret", "")
	if err := c.SetupGit(&set); err != nil {
		t.Fatal(err)
	}
	// The username travels as environment, so changing it needs no rewrite.
	if !set.Has("BRIG_GIT_USER") {
		t.Error("the git username is not forwarded")
	}
	if len(g.specs) != 0 {
		t.Errorf("SetupGit reached the guest before it was up: %v", g.specs)
	}
	for _, name := range []string{credentialHelper, managedGitconfig, ".gitconfig"} {
		if _, err := os.Lstat(filepath.Join(c.Workspace, name)); !os.IsNotExist(err) {
			t.Errorf("%s was written on the host, where no guest reads it: %v", name, err)
		}
	}

	if err := c.deliverGitFiles(); err != nil {
		t.Fatal(err)
	}
	if len(g.specs) != 1 {
		t.Fatalf("the git files took %d execs, want one", len(g.specs))
	}
	// As the image's own user, so the files are the agent's.
	if g.specs[0].User != "" {
		t.Errorf("the git files were written as %q, want the image's user", g.specs[0].User)
	}
	if argv := strings.Join(g.specs[0].Cmd, " "); strings.Contains(argv, "ghp_secret") {
		t.Errorf("the token reached argv: %s", argv)
	}

	helper, err := os.ReadFile(filepath.Join(home, credentialHelper))
	if err != nil {
		t.Fatal(err)
	}
	// Putting these files in the home is only acceptable because neither
	// holds a credential: the helper reads the token from the environment.
	if bytes.Contains(helper, []byte("ghp_secret")) {
		t.Errorf("the credential helper holds a token: %s", helper)
	}
	if string(helper) != credentialHelperScript {
		t.Errorf("the helper in the guest is not the one brig ships:\n%s", helper)
	}
	st, err := os.Stat(filepath.Join(home, credentialHelper))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&0o111 == 0 {
		t.Errorf("the credential helper is not executable: %v", st.Mode())
	}

	managed, err := os.ReadFile(filepath.Join(home, managedGitconfig))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(managed, []byte("ghp_secret")) {
		t.Errorf("the managed gitconfig holds a token: %s", managed)
	}
	// git treats the scp-style and ssh:// spellings as distinct strings and
	// does not derive one from the other, so both need their own insteadOf.
	for _, want := range []string{"insteadOf = git@github.com:", "insteadOf = ssh://git@github.com/",
		"helper = " + home + "/" + credentialHelper} {
		if !bytes.Contains(managed, []byte(want)) {
			t.Errorf("managed gitconfig is missing %q: %s", want, managed)
		}
	}
	// Nothing is left beside them from the write.
	if left, _ := filepath.Glob(filepath.Join(home, "*.brig-new")); len(left) != 0 {
		t.Errorf("the write left %v behind", left)
	}
}

// Every command delivers the files again, and the include goes into the
// guest's own .gitconfig once.
func TestSetupGitWiresTheIncludeOnce(t *testing.T) {
	c, _, home := gitGuestConfig(t)
	for i := 0; i < 3; i++ {
		if err := c.deliverGitFiles(); err != nil {
			t.Fatal(err)
		}
	}
	blob, err := os.ReadFile(filepath.Join(home, ".gitconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(blob), includePath); n != 1 {
		t.Errorf("the include was added %d times:\n%s", n, blob)
	}
	if !includeIsLive(t, filepath.Join(home, ".gitconfig")) {
		t.Errorf("git does not see the include:\n%s", blob)
	}
}

// A .gitconfig whose last line carries no newline is the agent's own file in
// an ordinary state. An include glued onto that line reads as a `path` key of
// the section before it: the string is present, and the include never loads.
// git adds it here, so it lands on a line of its own and what was there
// stays.
func TestSetupGitSurvivesAMissingTrailingNewline(t *testing.T) {
	c, _, home := gitGuestConfig(t)
	target := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(target, []byte("[user]\n\tname = someone"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.deliverGitFiles(); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(target)
	if !strings.Contains(string(blob), "name = someone\n") {
		t.Errorf("the include did not get a line of its own:\n%s", blob)
	}
	// And git actually loads it, which is the thing a grep cannot tell you.
	if !includeIsLive(t, target) {
		t.Errorf("git does not see the include:\n%s", blob)
	}
}

// A run with guest git off delivers nothing, and a guest that fails the
// write stops the run with the home named.
func TestDeliverGitFilesIsOnlyForGuestGit(t *testing.T) {
	c, g, home := gitGuestConfig(t)
	c.GitConfig = false
	if err := c.deliverGitFiles(); err != nil {
		t.Fatal(err)
	}
	if len(g.specs) != 0 {
		t.Errorf("a run with guest git off reached the guest: %v", g.specs)
	}
	c.GitConfig = true
	c.Profile.GuestHome = filepath.Join(home, "gone")
	err := c.deliverGitFiles()
	if err == nil || !strings.Contains(err.Error(), c.Profile.GuestHome) {
		t.Errorf("err = %v, want a failure that names the home", err)
	}
}

// includeIsLive asks git whether the include actually loads, which is the
// question a grep for the path cannot answer.
func includeIsLive(t *testing.T, target string) bool {
	t.Helper()
	var out bytes.Buffer
	cmd := exec.Command("git", "config", "-f", target, "--get-all", "include.path")
	cmd.Stdout = &out
	_ = cmd.Run()
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.TrimSpace(line) == includePath {
			return true
		}
	}
	return false
}

// hosts.yml maps a host to indented keys, so an unanchored search returns
// whichever host comes first -- an Enterprise login paired with a github.com
// token, which is exactly the "Invalid username or token" this prevents.
func TestGhHostsUserReadsTheRightStanza(t *testing.T) {
	dir := t.TempDir()
	hosts := `github.enterprise.example:
    user: enterprise-login
    oauth_token: xxx
github.com:
    user: octocat
    oauth_token: yyy
`
	if err := os.WriteFile(filepath.Join(dir, "hosts.yml"), []byte(hosts), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GH_CONFIG_DIR", dir)

	for _, tc := range []struct{ host, want string }{
		{"github.com", "octocat"},
		{"github.enterprise.example", "enterprise-login"},
		{"github.absent.example", ""},
	} {
		got, err := ghHostsUser(tc.host)
		if err != nil {
			t.Fatalf("ghHostsUser(%s): %v", tc.host, err)
		}
		if got != tc.want {
			t.Errorf("ghHostsUser(%s) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestSetupGitIsOffByDefault(t *testing.T) {
	ws := t.TempDir()
	c := testConfig(t, ws, ws) // GitConfig stays false
	var set creds.Set
	if err := c.SetupGit(&set); err != nil {
		t.Fatal(err)
	}
	// Opting in is what creates files in your workspace; credential
	// forwarding alone needs no opt-in and writes nothing.
	if _, err := os.Stat(filepath.Join(ws, managedGitconfig)); !os.IsNotExist(err) {
		t.Error("the managed gitconfig was written without the opt-in")
	}
}
