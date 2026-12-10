package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/clirun"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/mcpproxy"
)

// A preset server whose credential the build supplies takes its token from
// a helper, the brig installed beside the broker, which the broker runs and
// does not link: the broker carries none of the code that makes the token.
const (
	// helperName is the helper's file name, in the directory of the broker's
	// own executable. A build that supplies credentials ships brig beside
	// brig-broker.
	helperName = "brig"
	// helperVerb is the helper's subcommand. It, the source's Args and its
	// URL are the only arguments.
	helperVerb = "mcp-credential"
	// helperCopyDir is the directory, in the broker's own, of the private
	// copies of the helper the broker runs.
	helperCopyDir = "helpers"
	// helperTimeout bounds one run of the helper.
	helperTimeout = 30 * time.Second
	// tokenRenewBefore is how long before its expiry a cached token is
	// renewed, so a call does not reach the server with a token that lapses
	// on the way.
	tokenRenewBefore = 120 * time.Second
)

// helperTokens is the mcpproxy.SourceTokens of the broker. The helper keeps no
// cache, so no MCP token is stored at rest; the broker, which is long-lived,
// keeps each in memory until shortly before it expires.
type helperTokens struct {
	// helper returns the path of the helper, checked, or why there is none
	// the broker may run. It is asked at each registration with a source.
	helper func() (string, error)
	// dir holds the private copies of the helper (see copyHelper).
	dir string
	// checkCopy checks a private copy before each run. A test replaces it.
	checkCopy func(path string) error
	// run runs the helper and returns its stdout. A test replaces it.
	run func(ctx context.Context, helper string, args ...string) ([]byte, error)
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*helperToken
	// pins holds, by sourceKey, the private copy of the helper that the
	// registration of the source verified. A run of the helper runs that
	// copy and never the helper's own path.
	pins map[string]string
	// pending counts the copies a registration made and has yet to pin or
	// drop, so prune leaves them.
	pending map[string]int
}

// helperToken is the cached answer of one source. lock is held across a run
// of the helper, so calls that arrive together run it once; it is a channel
// so a call waiting on it can give up with its context.
type helperToken struct {
	lock  chan struct{}
	token []byte
	// fresh is when the cached token stops being handed out.
	fresh time.Time
	// action is the helper's last action answer, handed out until
	// actionUntil, so a guest that calls while the person has yet to act
	// does not start a helper per message.
	action      string
	actionUntil time.Time
	// forcedAt is the last run a rejected token forced. A server that keeps
	// refusing tokens gets at most one such run per forcedRefreshEvery.
	forcedAt time.Time
}

const (
	// actionCacheFor is how long an action answer is handed out again
	// before the helper is asked anew.
	actionCacheFor = 5 * time.Second
	// forcedRefreshEvery bounds the helper runs that rejected tokens force,
	// per source, since the guest sets the call rate.
	forcedRefreshEvery = 10 * time.Second
)

// newHelperTokens returns a helperTokens with the real runner, whose private
// copies of the helper go in dir. helper nil is findHelper, and now nil is
// time.Now.
func newHelperTokens(helper func() (string, error), now func() time.Time, dir string) *helperTokens {
	if helper == nil {
		helper = findHelper
	}
	if now == nil {
		now = time.Now
	}
	return &helperTokens{helper: helper, dir: dir, checkCopy: checkHelperCopy, run: runHelper, now: now,
		entries: map[string]*helperToken{}, pins: map[string]string{}, pending: map[string]int{}}
}

// copyHelper checks the helper and copies it into the private directory, for
// a registration with a source, which comes from the host. It returns the
// copy's path; the caller pins it with pin, or drops it with release.
//
// A run of the helper, which the guest can trigger, runs the copy. The checks
// of checkHelper pass a file the guest wrote as the person, such as bin/brig
// in a checkout mounted read-write that the person ran brig from, and a file
// checked and then run by its path can be swapped between the two. The copy
// is named by the SHA-256 of the bytes written, which are the bytes hashed,
// and lives in a directory only the broker's user can enter.
func (h *helperTokens) copyHelper() (string, error) {
	path, err := h.helper()
	if err != nil {
		return "", err
	}
	if err := privateDir(h.dir); err != nil {
		return "", fmt.Errorf("credential helper %s: %w", path, err)
	}
	src, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("credential helper %s: %w", path, err)
	}
	defer src.Close()
	if fi, err := src.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("credential helper %s is not a regular file", path)
	}
	tmp, err := os.CreateTemp(h.dir, ".copy-*")
	if err != nil {
		return "", fmt.Errorf("credential helper %s: %w", path, err)
	}
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, sum), src)
	if err == nil {
		err = tmp.Chmod(helperCopyMode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	dst := filepath.Join(h.dir, hex.EncodeToString(sum.Sum(nil)))
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("credential helper %s: cannot copy it: %w", path, err)
	}
	h.pending[dst]++
	return dst, nil
}

// helperCopyMode is the mode of a private copy of the helper.
const helperCopyMode = 0o500

// privateDir creates dir, 0700, unless it exists, and refuses it unless it is
// a directory, not a link, that only the broker's user can enter.
func privateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return injector.CheckDir(dir)
}

// checkHelperCopy refuses a private copy that is not a regular file of the
// broker's user with mode helperCopyMode, in a directory privateDir accepts.
func checkHelperCopy(path string) error {
	if err := injector.CheckDir(filepath.Dir(path)); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return errors.New("is not a regular file")
	case !ok || int(st.Uid) != os.Getuid():
		return errors.New("is not owned by the broker's user")
	case fi.Mode().Perm() != helperCopyMode:
		return fmt.Errorf("has mode %v, not %v", fi.Mode().Perm(), os.FileMode(helperCopyMode))
	}
	return nil
}

// pin makes helperCopy the helper of src, for a registration that succeeded. A
// new registration from the host pins a new copy, so an upgraded helper is
// run after the next brig run.
func (h *helperTokens) pin(src mcpproxy.Source, helperCopy string) {
	h.mu.Lock()
	h.pins[sourceKey(src)] = helperCopy
	h.mu.Unlock()
}

// release drops the claim of a registration on the copies it made, once it
// pinned them or failed, and removes those nothing uses.
func (h *helperTokens) release(copies []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range copies {
		if h.pending[c]--; h.pending[c] <= 0 {
			delete(h.pending, c)
		}
	}
	h.pruneLocked()
}

// unpin drops the helper of src, which no registration uses any more, and
// removes the copies nothing uses.
func (h *helperTokens) unpin(src mcpproxy.Source) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.pins, sourceKey(src))
	h.pruneLocked()
}

// pruneLocked removes each copy in dir that no source pins and no
// registration is about to pin. It is best effort: a copy it leaves is
// removed by a later prune. h.mu is held.
func (h *helperTokens) pruneLocked() {
	ents, err := os.ReadDir(h.dir)
	if err != nil {
		return
	}
	used := map[string]bool{}
	for _, c := range h.pins {
		used[c] = true
	}
	for c := range h.pending {
		used[c] = true
	}
	for _, e := range ents {
		p := filepath.Join(h.dir, e.Name())
		if !used[p] && !strings.HasPrefix(e.Name(), ".") {
			_ = os.Remove(p)
		}
	}
}

// helperArgs is the helper's argv after its path: the verb, the source's Args
// and its URL, in that order and nothing else.
func helperArgs(src mcpproxy.Source) []string {
	return append(append([]string{helperVerb}, src.Args...), src.URL)
}

// sourceKey is the cache key of src: the same argv is the same token.
func sourceKey(src mcpproxy.Source) string {
	return strings.Join(helperArgs(src), "\x00")
}

// forget drops the cached answer of src, so the next call asks the helper.
// A run in flight finishes into the dropped entry, which nothing reads.
func (h *helperTokens) forget(src mcpproxy.Source) {
	h.mu.Lock()
	delete(h.entries, sourceKey(src))
	h.mu.Unlock()
}

// Token returns the token of src, from the cache while it is fresh.
// rejected is the token the server refused, or nil. A rejected token forces
// a run of the helper, unless the cache already holds another token, which a
// concurrent refresh fetched, or a forced run happened within
// forcedRefreshEvery. An action answer is a *mcpproxy.ActionError.
func (h *helperTokens) Token(ctx context.Context, src mcpproxy.Source, rejected []byte) ([]byte, error) {
	key := sourceKey(src)
	h.mu.Lock()
	e, ok := h.entries[key]
	if !ok {
		e = &helperToken{lock: make(chan struct{}, 1)}
		h.entries[key] = e
	}
	h.mu.Unlock()

	select {
	case e.lock <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-e.lock }()
	now := h.now()
	if now.Before(e.actionUntil) {
		return nil, &mcpproxy.ActionError{Message: e.action}
	}
	cached := e.token != nil && now.Before(e.fresh)
	if rejected == nil && cached {
		return bytes.Clone(e.token), nil
	}
	if rejected != nil {
		// net/http trims a header value, so the rejected token is compared
		// trimmed.
		if cached && !bytes.Equal(bytes.TrimSpace(e.token), bytes.TrimSpace(rejected)) {
			return bytes.Clone(e.token), nil
		}
		if !e.forcedAt.IsZero() && now.Before(e.forcedAt.Add(forcedRefreshEvery)) {
			return nil, fmt.Errorf("the server refused the supplied token again within %v of a refresh; "+
				"the helper is not run again yet", forcedRefreshEvery)
		}
		e.forcedAt = now
	}
	e.token, e.fresh = nil, time.Time{}
	h.mu.Lock()
	helper, ok := h.pins[key]
	h.mu.Unlock()
	if !ok {
		return nil, errors.New("no registration has verified a credential helper for this source")
	}
	if err := h.checkCopy(helper); err != nil {
		return nil, fmt.Errorf("credential helper %s: %w; start the run again from the host", helper, err)
	}
	// The helper is told the URL, so a helper can refuse to make a token for
	// a URL it does not know.
	out, err := h.run(ctx, helper, helperArgs(src)...)
	if err != nil {
		return nil, fmt.Errorf("credential helper %s: %w", helper, err)
	}
	var ans struct {
		Token     string `json:"token"`
		ExpiresIn int64  `json:"expiresIn"`
		Action    string `json:"action"`
	}
	// The decode error is not wrapped: it can quote the output, which may
	// hold the token.
	if json.Unmarshal(bytes.TrimSpace(out), &ans) != nil {
		return nil, fmt.Errorf("credential helper %s printed output that is not JSON", helper)
	}
	if ans.Action != "" {
		e.action, e.actionUntil = ans.Action, h.now().Add(actionCacheFor)
		return nil, &mcpproxy.ActionError{Message: ans.Action}
	}
	if ans.Token == "" {
		return nil, fmt.Errorf("credential helper %s printed no token", helper)
	}
	// A token with no lifetime would be fetched again for every message,
	// and one past what a Duration holds would wrap negative.
	if ans.ExpiresIn <= 0 || ans.ExpiresIn > maxExpiresIn {
		return nil, fmt.Errorf("credential helper %s printed a token with no expiresIn from 1 to %d seconds",
			helper, maxExpiresIn)
	}
	e.token = []byte(ans.Token)
	e.fresh = h.now().Add(freshFor(time.Duration(ans.ExpiresIn) * time.Second))
	return bytes.Clone(e.token), nil
}

// maxExpiresIn is the longest lifetime, in seconds, a helper may give a
// token: a year, far below what a Duration holds.
const maxExpiresIn = 365 * 24 * 60 * 60

// freshFor is how long a token with lifetime d is handed out from the cache:
// until tokenRenewBefore before it expires, or for half its lifetime when
// that leaves less than tokenRenewBefore of use, so a short-lived token is
// still reused.
func freshFor(d time.Duration) time.Duration {
	if d <= 2*tokenRenewBefore {
		return d / 2
	}
	return d - tokenRenewBefore
}

// helperEnv is the helper's environment: the variables brig hands the
// broker under their own names (injector.BrokerEnvNames) that lookup has,
// and the proxy and trust-store ones brig hands it under
// injector.HelperEnvPrefix, under their own names again, and no other. The
// first find the person's own credential, and the others let the helper
// reach the network as brig itself does. The broker never sets the others
// under their own names for itself.
func helperEnv(lookup func(string) (string, bool)) []string {
	var env []string
	for _, k := range injector.BrokerEnvNames() {
		if v, ok := lookup(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for _, k := range injector.HelperEnvNames() {
		if v, ok := lookup(injector.HelperEnvPrefix + k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// runHelper runs the helper with helperEnv. The error carries a clip of
// stderr for the broker log, and never stdout.
func runHelper(ctx context.Context, helper string, args ...string) ([]byte, error) {
	stdout, stderr, err := clirun.Output(ctx, nil, helper, args, helperEnv(os.LookupEnv), helperTimeout)
	if errors.Is(err, clirun.ErrTimedOut) {
		return nil, fmt.Errorf("timed out after %v", helperTimeout)
	}
	if err != nil {
		if helperLacksVerb(stderr) {
			return nil, fmt.Errorf("the brig installed beside brig-broker does not supply MCP credentials; "+
				"install brig-broker with the brig build that does: %s", clirun.Clip(stderr))
		}
		return nil, fmt.Errorf("%v: %s", err, clirun.Clip(stderr))
	}
	return stdout, nil
}

// helperLacksVerb reports whether a failed run is a brig with no
// mcp-credential verb, which calls the verb unknown. The exit status alone
// does not tell: a usage error of the verb itself exits 2 too.
func helperLacksVerb(stderr []byte) bool {
	return bytes.Contains(stderr, []byte(`unknown command "`+helperVerb+`"`))
}

// findHelper returns the brig in the directory of the broker's own
// executable, once checkHelper accepts it. The broker finds the helper
// itself: a registration must not choose what the broker runs, and anything
// that could rewrite the helper or its directory could choose it too.
func findHelper() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("credential helper: the broker cannot find its own executable: %w", err)
	}
	path := filepath.Join(filepath.Dir(exe), helperName)
	if err := checkHelper(path, os.Getuid()); err != nil {
		return "", err
	}
	return path, nil
}

// helperFix is how to install a helper checkHelper accepts.
const helperFix = "move brig and brig-broker to a directory that only you or root can write, " +
	"such as ~/.local/bin"

// checkHelper refuses a helper at path that someone other than uid or root
// could have written or replaced: it must be a regular executable file, not
// a link, and it, its directory and every directory above it up to / must
// pass trustedEntry, and on macOS carry no ACL that grants a write. The
// directory is resolved first; findHelper passes a resolved path already.
func checkHelper(path string, uid int) error {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("credential helper %s: %w", path, err)
	}
	file := filepath.Join(dir, filepath.Base(path))
	fi, err := os.Lstat(file)
	if err != nil {
		return fmt.Errorf("credential helper %s: %w; a build that supplies MCP credentials installs brig beside brig-broker", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("credential helper %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("credential helper %s is not executable", path)
	}
	chain := []string{file}
	for d := dir; ; d = filepath.Dir(d) {
		chain = append(chain, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	for _, p := range chain {
		pi := fi
		if p != file {
			if pi, err = os.Lstat(p); err != nil {
				return fmt.Errorf("credential helper %s: %w", path, err)
			}
			if !pi.Mode().IsDir() {
				return fmt.Errorf("credential helper %s: %s is not a directory", path, p)
			}
		}
		if err := trustedEntry(pi, uid); err != nil {
			return fmt.Errorf("credential helper %s: %s %v; %s", path, p, err, helperFix)
		}
	}
	if runtime.GOOS == "darwin" {
		out, err := listACLs(chain)
		if err != nil {
			return fmt.Errorf("credential helper %s: its ACLs cannot be read: %w", path, err)
		}
		if p, entry := aclGrantsWrite(out, chain); p != "" {
			return fmt.Errorf("credential helper %s: %s has an ACL entry that grants a write (%s); %s",
				path, p, entry, helperFix)
		}
	}
	return nil
}

// trustedEntry refuses fi unless it is owned by uid or root and no one else
// can write it: not writable by other, unless it is a sticky directory root
// owns, such as /tmp, where no one can replace another's entry; and not
// writable by its group, unless the group is one whose members can become
// root anyway (trustedGroup).
func trustedEntry(fi os.FileInfo, uid int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("has no owner the broker can read")
	}
	if int(st.Uid) != uid && st.Uid != 0 {
		return fmt.Errorf("is owned by uid %d, not by uid %d or root", st.Uid, uid)
	}
	mode := fi.Mode()
	if mode.Perm()&0o002 != 0 && !(mode.IsDir() && mode&os.ModeSticky != 0 && st.Uid == 0) {
		return fmt.Errorf("is writable by other (mode %v)", mode)
	}
	if mode.Perm()&0o020 != 0 && !trustedGroup(uint32(st.Gid)) {
		return fmt.Errorf("is writable by its group, gid %d (mode %v)", st.Gid, mode)
	}
	return nil
}

// trustedGroup reports whether members of gid can become root already, so
// a write it grants gives them nothing new: root's group, and admin on
// macOS, whose members are sudoers.
func trustedGroup(gid uint32) bool {
	return gid == 0 || (runtime.GOOS == "darwin" && gid == 80)
}

// listACLs is the output of /bin/ls -lde for paths, which on macOS lists
// each one's ACL entries under it. A variable so a test can feed fixtures.
var listACLs = func(paths []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ls", append([]string{"-lde"}, paths...)...).Output()
	return string(out), err
}

// aclWriteRights are the macOS ACL rights that let their holder change a
// file, or add, remove or replace a directory's entries.
var aclWriteRights = map[string]bool{
	"write": true, "append": true, "add_file": true, "add_subdirectory": true, "delete": true,
	"delete_child": true, "writeattr": true, "writeextattr": true, "writesecurity": true, "chown": true,
}

// aclGrantsWrite reads the output of ls -lde for paths and returns the first
// path with an allow entry that grants one of aclWriteRights, and that
// entry. A deny entry grants nothing. ls prints each path as it was given,
// at the end of its line, and its entries below it, as " 0: group:x allow
// write,append".
func aclGrantsWrite(out string, paths []string) (path, entry string) {
	current := ""
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if n, rest, ok := strings.Cut(trimmed, ": "); ok && n != "" && strings.Trim(n, "0123456789") == "" &&
			strings.HasPrefix(line, " ") {
			fields := strings.Fields(rest)
			for i, f := range fields {
				if f != "allow" || i+1 >= len(fields) {
					continue
				}
				for _, r := range strings.Split(fields[i+1], ",") {
					if !aclWriteRights[r] {
						continue
					}
					// An entry under a line that names none of paths is
					// still refused.
					if current == "" {
						current = "a path above it"
					}
					return current, trimmed
				}
			}
			continue
		}
		current = ""
		for _, p := range paths {
			if strings.HasSuffix(trimmed, " "+p) && len(p) > len(current) {
				current = p
			}
		}
	}
	return "", ""
}

// checkMCPSource refuses a credential source the broker must not use: on a
// server that is not a preset, whose token would then go to a URL the policy
// wrote; with a URL an MCP endpoint may not have; or with no helper the
// broker may run (see findHelper). copyHelper checks the helper and returns
// the private copy the broker runs (see helperTokens.copyHelper).
func checkMCPSource(s v1alpha1.MCPServer, src *injector.MCPSource, copyHelper func() (string, error)) (string, error) {
	if s.Preset == "" {
		return "", fmt.Errorf("mcp %s: a credential source is for a preset server alone", s.Name)
	}
	if err := v1alpha1.CheckMCPURL(src.URL); err != nil {
		return "", fmt.Errorf("mcp %s: credential source %w", s.Name, err)
	}
	helperCopy, err := copyHelper()
	if err != nil {
		return "", fmt.Errorf("mcp %s: %w", s.Name, err)
	}
	return helperCopy, nil
}
