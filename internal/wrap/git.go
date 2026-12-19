package wrap

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/notice"
)

// The two managed files brig writes into the workspace when guest git is
// enabled. Neither holds a secret: the token travels as environment and the
// helper reads it there. That is what makes putting them in the workspace
// acceptable at all.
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
// This is the workspace rule from openRegular, applied to a path outside the
// workspace. os.Root does not reach here -- hosts.yml is the host's file, not
// the guest's home -- so nothing checked what was at the path, and a plain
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

// SetupGit writes the managed git files into the workspace and adds the
// plumbing variables that make them work.
//
// The workspace is a host directory mounted as the guest home, so this is
// written host-side. Both files are regenerated on every run so an upgrade
// takes effect, and are wired in by an [include] appended once to .gitconfig
// -- your own .gitconfig is never rewritten.
func (c *Config) SetupGit(set *creds.Set) error {
	if !c.GitConfig {
		return nil
	}
	r, err := c.openWorkspace()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()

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
	// goes too, for a workspace still carrying the Homebrew wrapper's helper.
	set.AddPlumbing("BRIG_GIT_USER", c.GitUser)
	set.AddPlumbing("URUNC_GIT_USER", c.GitUser)

	// Both of these are written into the guest's own home, so both go through
	// the root: an executable script is the last file to write through a
	// symlink a sandbox chose, since mode 0755 at a path the guest names is a
	// program the host may later run.
	if err := r.writeIfChanged(credentialHelper, credentialHelperScript, 0o755); err != nil {
		return err
	}
	if err := r.writeIfChanged(managedGitconfig, c.managedGitconfig(), 0o644); err != nil {
		return err
	}
	return c.wireInclude(r)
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

// wireInclude appends the [include] to the workspace .gitconfig, once.
//
// It asks git whether the include is in effect rather than grepping for the
// path. A .gitconfig whose last line carries no newline gets the appended
// section glued onto it, and git then reads the result as a `path` key of the
// preceding section: the string is present, so a grep concludes "already
// wired" while the include never loads. Silently, and for good.
//
// This is a file the agent owns and appends to, in a directory the sandbox can
// write, so the append goes through the root -- otherwise a .gitconfig
// replaced by a symlink turns "add one section" into appending to any file the
// host user can write. The read comes first, before git is handed the path,
// for the same reason: `git config -f` resolves symlinks itself and would read
// out of the workspace on brig's behalf.

// includeIsWired reports whether a gitconfig already names brig's include file.
//
// Deliberately literal: it looks for an include.path assignment whose value is
// exactly includePath, inside an [include] section. Anything it fails to
// understand reads as "not wired", which appends a duplicate -- harmless,
// because git takes the last value of a repeated key.
func includeIsWired(blob []byte) bool {
	inInclude := false
	for _, raw := range strings.Split(string(blob), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			// Section header. Only a bare [include] carries include.path;
			// [includeIf "..."] is conditional and is not ours.
			inInclude = strings.EqualFold(strings.TrimSpace(strings.Trim(line, "[]")), "include")
			continue
		}
		if !inInclude {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(key), "path") {
			continue
		}
		if strings.TrimSpace(value) == includePath {
			return true
		}
	}
	return false
}

func (c *Config) wireInclude(r *workspaceRoot) error {
	const gitconfig = ".gitconfig"
	target := r.path(gitconfig)

	existing, err := r.readFile(gitconfig)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	// Read the include out of the bytes we already hold, rather than handing
	// the path to git.
	//
	// `git config -f <path>` resolves the path itself, from scratch, in another
	// process. Reading first did not make that safe -- ordering is not
	// atomicity, and the window is a whole fork/exec: a guest that swapped a
	// FIFO in after the read parked a `git` child on it that blocked forever
	// AND outlived brig. Two such orphans, nine hours old, were still running on
	// a developer machine when this was found.
	//
	// git's own parser is more permissive than this one (line continuations,
	// [include "..."] subsections), so the cost of getting it wrong is a
	// duplicate include stanza, not a missing one. That is the safe direction:
	// git takes the last value, and appending a second identical include.path
	// changes nothing.
	if includeIsWired(existing) {
		return nil
	}

	if bytes.Contains(existing, []byte(managedGitconfig)) {
		c.warnf("%s", notice.Newf("%s names %s, but git does not load it", target, managedGitconfig).
			Note("an earlier append landed on a line with no trailing newline").
			Note("brig adds it again on a line of its own").
			Do("look at the line above it for a stray '[include]'", ""))
	}

	f, err := r.openFile(gitconfig, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	// Give the appended section a line of its own, whatever came before.
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		if _, err := f.WriteString("\n"); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(f, "[include]\n\tpath = %s\n", includePath)
	return err
}
