package wrap

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/notice"
)

// The two managed files brig writes into the guest home when guest git is
// enabled. Neither holds a secret: the token travels as environment and the
// helper reads it there. See deliverGitFiles for how they get there.
const (
	credentialHelper = ".brig-git-credential"
	managedGitconfig = ".gitconfig.brig"
	includePath      = "~/" + managedGitconfig
)

// resolveGitIdentity works out who the guest commits as, and which username
// pairs with the forwarded token.
//
// Identity is read from the host's git config *as seen from the invoking
// directory*, so per-directory includeIf rules carry into the guest. It is
// forwarded as environment rather than written into the managed gitconfig:
// that file is global to the guest, identity varies per invocation, and env
// takes precedence over config.
//
// Signing config is deliberately not forwarded. A host gpg.ssh.program or
// gpg-agent points at a signer that exists only on the host and that the
// guest can neither execute nor reach, so forwarding commit.gpgsign would
// make every guest commit fail rather than degrade. Guest commits are
// unsigned.
func (c *Config) resolveGitIdentity() error {
	// Only the keys this run will use are read, and git is not run for none.
	// A name or an email that a setting gives, or that is not forwarded, needs
	// no lookup. The username is used only with guest git over HTTPS.
	c.GitName = c.env.String("GIT_NAME", "")
	c.GitEmail = c.env.String("GIT_EMAIL", "")
	var keys []string
	if c.GitIdentity && c.GitName == "" {
		keys = append(keys, "user.name")
	}
	if c.GitIdentity && c.GitEmail == "" {
		keys = append(keys, "user.email")
	}
	if c.GitConfig {
		keys = append(keys, "github.user")
	}
	host := c.hostGitConfig(keys...)
	if c.GitName == "" {
		c.GitName = host["user.name"]
	}
	if c.GitEmail == "" {
		c.GitEmail = host["user.email"]
	}

	// GitHub requires exactly x-access-token for a GitHub App installation
	// token and generally ignores the username for a PAT, so that is the
	// fallback -- but it is not universal, which is why setup_git reports it
	// rather than letting a later "Invalid username or token" look like a
	// broken sandbox.
	c.GitUser = c.env.String("GIT_USER", "x-access-token")
	if !c.GitConfig {
		return nil
	}
	user, ok, err := c.hostGitUser(host["github.user"])
	if err != nil {
		return err
	}
	if ok {
		c.GitUserFromHost = true
		c.GitUser = c.env.String("GIT_USER", user)
	}
	return nil
}

// hostGitConfig reads keys from the host's git config, as seen from the
// invoking directory. A key that is not set is absent from the result.
//
// It runs git once for all the keys, and not at all for none. Every command
// that loads a profile passes here.
//
// The keys are given as git prints them, with the section and the variable
// in lower case. Each one is matched whole, so a longer key that starts or
// ends with one is not read. A key set more than once has the value git
// uses, which is the last.
func (c *Config) hostGitConfig(keys ...string) map[string]string {
	values := map[string]string{}
	if len(keys) == 0 {
		return values
	}
	quoted := make([]string, len(keys))
	for i, key := range keys {
		quoted[i] = regexp.QuoteMeta(key)
	}
	// -z ends a value with a NUL and parts it from its key with a newline,
	// so a value is read as it was written whatever it holds.
	cmd := exec.Command("git", "config", "-z", "--get-regexp", "^("+strings.Join(quoted, "|")+")$")
	cmd.Dir = c.Cwd
	var out bytes.Buffer
	cmd.Stdout = &out
	// git exits 1 when no key matched, and that is an empty answer too.
	_ = cmd.Run()
	for _, record := range strings.Split(out.String(), "\x00") {
		if key, value, _ := strings.Cut(record, "\n"); key != "" {
			values[key] = strings.TrimSpace(value)
		}
	}
	return values
}

// hostGitUser finds the GitHub login to pair with the token: u, the host's
// github.user, first, then the gh CLI's own record.
func (c *Config) hostGitUser(u string) (string, bool, error) {
	if u == "" {
		var err error
		if u, err = ghHostsUser(c.primaryGitHost()); err != nil {
			return "", false, err
		}
	}
	// A GitHub login never contains whitespace; ignore anything that does.
	// user.name is a display name, and is the usual thing to get wrong here.
	if u == "" || strings.ContainsAny(u, " \t") {
		return "", false, nil
	}
	return u, true, nil
}

func (c *Config) primaryGitHost() string {
	if len(c.GitHosts) == 0 {
		return "github.com"
	}
	return c.GitHosts[0]
}

// ghHostsUser reads the login gh recorded for one host.
//
// hosts.yml maps a host to indented keys, so an unanchored search returns
// whichever host comes first -- an Enterprise login paired with a github.com
// token, which is exactly the "Invalid username or token" this exists to
// prevent. Only the stanza for the host being configured is read.
func ghHostsUser(host string) (string, error) {
	dir := os.Getenv("GH_CONFIG_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", nil
		}
		dir = filepath.Join(home, ".config", "gh")
	}
	f, err := openHostFile(filepath.Join(dir, "hosts.yml"))
	if err != nil {
		if errors.Is(err, errNotRegularFile) {
			return "", err
		}
		// Anything else -- no file, no permission -- is the ordinary case of
		// gh not being set up, and the caller falls back to a default
		// username rather than failing the run.
		return "", nil
	}
	defer f.Close()

	inHost := false
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := scan.Text()
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") &&
			!strings.HasPrefix(strings.TrimSpace(line), "#") {
			inHost = strings.TrimSpace(line) == host+":"
			continue
		}
		if !inHost {
			continue
		}
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "user" {
			return strings.TrimSpace(v), nil
		}
	}
	return "", nil
}

// errNotRegularFile marks the refusal below, so a caller that treats every
// other open failure as "gh is not set up" can tell this one apart.
var errNotRegularFile = errors.New("not a regular file")

// openHostFile opens one of the host's own configuration files and refuses
// anything that is not a regular file, deciding from the OPEN DESCRIPTOR
// rather than from a prior stat.
//
// This is the rule from openRegular, applied to a path outside any directory
// the guest can write. os.Root does not reach here -- hosts.yml is the host's
// file -- so nothing checked what was at the path, and a plain
// os.Open of a FIFO waits for a writer that never comes. The read happens at
// the end of Load, so one `mkfifo ~/.config/gh/hosts.yml` hung every verb that
// loads a profile, with no output and nothing to diagnose. A directory or a
// device did not hang but failed further along, in a kernel error that named
// neither the file nor what was wrong with it.
//
// O_NONBLOCK is what makes the FIFO case return rather than park: Go opens
// non-blocking and registers the descriptor with the poller anyway, so the
// flag is belt and braces here, and it costs nothing on a regular file.
// The fstat afterwards is what decides, and it cannot be raced: it asks about
// the descriptor already held rather than about the path.
func openHostFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("refusing to read %s: it is a %s, not a regular file, and "+
			"brig would block on it or fail later with a kernel error. Point GH_CONFIG_DIR "+
			"at a directory holding a real hosts.yml, or remove what is there: %w",
			path, describeType(fi.Mode()), errNotRegularFile)
	}
	return f, nil
}

// SetupGit adds the plumbing variables that make the managed git files work,
// and says so when the username paired with the token is a guess.
//
// It writes nothing. The files go into the guest home, which is in the guest,
// so they are written with an exec once the sandbox is up. See
// deliverGitFiles.
func (c *Config) SetupGit(set *creds.Set) error {
	if !c.GitConfig {
		return nil
	}
	if !c.GitUserFromHost {
		if _, overridden := c.env.Get("GIT_USER"); !overridden {
			c.warnf("%s", notice.Newf("github.user is not set, falling back to %q", c.GitUser).
				Note("if git in the sandbox reports \"Invalid username or token\" while "+
					"your token is valid, set it once on the host").
				Do("to set it", "git config --global github.user <your-github-login>"))
		}
	}

	// The username travels as environment, not baked into the helper, so
	// changing it takes effect without regenerating anything. URUNC_GIT_USER
	// goes too, for a guest still carrying the Homebrew wrapper's helper.
	set.AddPlumbing("BRIG_GIT_USER", c.GitUser)
	set.AddPlumbing("URUNC_GIT_USER", c.GitUser)
	return nil
}

// credentialHelperScript answers git's credential query from GH_TOKEN in the
// guest environment, so no token is ever written to disk. A silent no-op when
// GH_TOKEN is absent, which lets git report its own error rather than failing
// on an empty password.
const credentialHelperScript = `#!/bin/sh
# Managed by brig -- regenerated every run, local edits are lost.
[ "$1" = get ] || exit 0
[ -n "${GH_TOKEN:-}" ] || exit 0
printf 'username=%s\n' "${BRIG_GIT_USER:-${URUNC_GIT_USER:-x-access-token}}"
printf 'password=%s\n' "$GH_TOKEN"
`

func (c *Config) managedGitconfig() string {
	var b strings.Builder
	b.WriteString("# Managed by brig -- regenerated every run, local edits are lost.\n")
	b.WriteString("# Sends SSH GitHub remotes over HTTPS instead, authenticated by GH_TOKEN.\n")
	for _, host := range c.GitHosts {
		// Both SSH spellings need their own insteadOf: git treats the
		// scp-style `git@host:` and the `ssh://git@host/` form as distinct
		// strings and does not derive one from the other.
		fmt.Fprintf(&b, "\n[url \"https://%s/\"]\n\tinsteadOf = git@%s:\n\tinsteadOf = ssh://git@%s/\n",
			host, host, host)
		fmt.Fprintf(&b, "[credential \"https://%s\"]\n\thelper = %s/%s\n",
			host, c.Profile.GuestHome, credentialHelper)
	}
	return b.String()
}
