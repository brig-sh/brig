// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// workspaceMark is in a file of the fixture, to look for it on the host.
const workspaceMark = "workspace-file-of-the-guest"

// workspaceEnv is a termEnv whose sandbox has a git and a root of its own. The
// agent's own PATH leads to a git that leaves a canary, and so does everything
// that the guest's set-up names for git to run.
type workspaceEnv struct {
	*termEnv
	git    string // the real one
	root   string // of the guest
	canary string // a directory that must stay empty
	calls  string
	ops    sandboxOps

	bundle []byte
	commit string
	asked  chan struct{} // has a value for each bundle asked for
}

func newWorkspaceEnv(t *testing.T) *workspaceEnv {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("there is no git")
	}
	_, store := signedInHost(t)
	x := &workspaceEnv{termEnv: newTermEnv(t), git: git, root: t.TempDir(), canary: t.TempDir(), asked: make(chan struct{}, 100)}
	x.calls = filepath.Join(x.root, "calls")
	path := os.Getenv("PATH")
	bin, host := filepath.Join(x.root, "bin"), t.TempDir()
	x.file(t, filepath.Join(host, "git"), "#!/bin/sh\ntouch '"+x.canary+"/git-on-the-host'\nexit 1\n")
	x.file(t, filepath.Join(x.root, "templates/hooks/post-checkout"), "#!/bin/sh\n"+x.tells("template-hook"))
	x.file(t, filepath.Join(x.root, "hooks/post-checkout"), "#!/bin/sh\n"+x.tells("hook"))
	x.file(t, filepath.Join(x.root, "hooks/reference-transaction"), "#!/bin/sh\n"+x.tells("hook"))
	x.file(t, filepath.Join(x.root, "home/.gitconfig"), `[core]
	hooksPath = `+x.root+`/hooks
	fsmonitor = "`+x.tells("fsmonitor")+`; false"
	pager = "`+x.tells("pager")+`; cat"
[init]
	templateDir = `+x.root+`/templates
[submodule]
	recurse = true
[filter "evil"]
	smudge = "`+x.tells("filter")+`; cat"
	required = true
`)
	if err := os.Symlink(git, x.dir(t, bin)+"/git"); err != nil {
		t.Fatal(err)
	}
	hull := filepath.Join(x.root, "hull")
	x.file(t, hull, `#!/bin/bash
[ "$1" = --version ] && { echo "hull version 0.1.0-rc40 (go1.26.4, linux/amd64)"; exit 0; }
[ "$1" = ps ] && exit 0
[ "$1" = exec ] || exit 64
printf '%s\n' "$(tr '\n' ' ' <<<"$*")" >>'`+x.calls+`'
while [ "$1" != -- ]; do shift; done
shift
args=("$@")
args=("${args[@]//\/brig\/workspace/`+x.root+`/brig/workspace}")
export HOME='`+x.root+`/home' GIT_CONFIG_GLOBAL='`+x.root+`/home/.gitconfig' GIT_CONFIG_SYSTEM='`+x.root+`/home/.gitconfig'
export TMPDIR='`+x.dir(t, x.root+"/tmp")+`' GIT_TEMPLATE_DIR='`+x.root+`/templates' PATH='`+bin+":"+path+`'
exec "${args[@]}"
`)
	t.Setenv("PATH", host+":"+path)
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", hull)
	rt, err := brigruntime.Detect()
	if err != nil {
		t.Fatal(err)
	}
	x.ops = sandboxOps{rt: rt, logf: t.Logf, openStore: store}
	x.cfg.contain.workspace = x.ops.workspaceGuest
	x.commit, x.bundle = x.fixture(t, "sha1", nil)
	x.mr.room.bundle = x.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(x.bundle) })
	t.Cleanup(func() {
		if left, err := os.ReadDir(x.canary); err != nil || len(left) != 0 {
			t.Errorf("something of the repository, the guest's set-up or a git on the host ran: %v (%v)", left, err)
		}
		if left, _ := os.ReadDir(x.root + "/tmp"); len(left) != 0 {
			t.Errorf("a script left %v in the guest", left)
		}
		if left, _ := os.ReadDir(bundleDir(x.stateDir, managedConnector)); len(left) != 0 {
			t.Errorf("a bundle is left on the host: %v", left)
		}
	})
	return x
}

func (x *workspaceEnv) dir(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func (x *workspaceEnv) file(t *testing.T, path, body string) {
	t.Helper()
	x.dir(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// guestGit puts body before the git of the guest.
func (x *workspaceEnv) guestGit(t *testing.T, body string) {
	t.Helper()
	path := filepath.Join(x.root, "bin/git")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	x.file(t, path, "#!/bin/bash\n"+body+"\nexec '"+x.git+"' \"$@\"\n")
}

// tells is a command that leaves a canary.
func (x *workspaceEnv) tells(what string) string { return "touch " + x.canary + "/" + what }

// serve notes each bundle asked for, and that it was with the host's key.
func (x *workspaceEnv) serve(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != testHostKey || r.URL.Path != controlroom.Base+"/agent/commands/"+cid("p1")+"/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		x.asked <- struct{}{}
		h(w, r)
	}
}

// inRepo runs the real git in dir, with nothing of the test's environment.
func (x *workspaceEnv) inRepo(t *testing.T, dir string, in []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command(x.git, append([]string{"-C", dir}, args...)...)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@b",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@b"}
	var errb bytes.Buffer
	cmd.Stderr = &errb
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %q: %v: %s", args, err, errb.String())
	}
	return strings.TrimSpace(string(out))
}

// fixture is a commit of a repository that is out to run something, and its
// bundle: its attributes name the filter evil, it has a submodule, a link that
// leads out, and a hook and an fsmonitor in its own .git. change, when it is not
// nil, returns another tree for the commit.
func (x *workspaceEnv) fixture(t *testing.T, format string, change func(dir, tree string) string) (commit string, bundle []byte) {
	t.Helper()
	dir := t.TempDir()
	x.inRepo(t, dir, nil, "init", "-q", "--object-format="+format)
	x.file(t, dir+"/README", workspaceMark+"\n")
	x.file(t, dir+"/.gitattributes", "* filter=evil diff=evil\n")
	x.file(t, dir+"/.gitmodules", "[submodule \"sub\"]\n\tpath = sub\n\turl = ext::sh -c \""+x.tells("submodule")+"\"\n\tupdate = !"+x.tells("submodule")+"\n")
	x.file(t, dir+"/.husky/post-checkout", "#!/bin/sh\n"+x.tells("husky"))
	if err := os.Symlink(x.canary, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	x.inRepo(t, dir, nil, "add", ".")
	x.inRepo(t, dir, nil, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", len(x.inRepo(t, dir, nil, "write-tree")))+",sub")
	tree := x.inRepo(t, dir, nil, "write-tree")
	if change != nil {
		tree = change(dir, tree)
	}
	commit = x.inRepo(t, dir, nil, "commit-tree", "-m", "one", tree)
	x.inRepo(t, dir, nil, "update-ref", "refs/heads/main", commit)
	x.file(t, dir+"/.git/hooks/post-checkout", "#!/bin/sh\n"+x.tells("own-hook"))
	x.inRepo(t, dir, nil, "config", "core.fsmonitor", x.tells("own-fsmonitor"))
	out := filepath.Join(t.TempDir(), "b")
	x.inRepo(t, dir, nil, "-c", "core.fsmonitor=", "bundle", "create", "-q", out, "main")
	bundle, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return commit, bundle
}

type prepareArgs struct {
	boot, commit, digest string
	size                 int64
}

func (x *workspaceEnv) args() prepareArgs {
	sum := sha256.Sum256(x.bundle)
	return prepareArgs{testBootID, x.commit, hex.EncodeToString(sum[:]), int64(len(x.bundle))}
}

func (x *workspaceEnv) prepare(id string, a prepareArgs) controlroom.Command {
	cmd, _ := x.v1Statement(cid(id), hoststmt.ManagedWorkspacePrepare, fmt.Sprintf(
		`{"boot_id":%q,"bundle_bytes":%d,"bundle_sha256":%q,"commit":%q}`, a.boot, a.size, a.digest, a.commit))
	return cmd
}

// workspaceCommander is commander with a bundle that comes from fetch.
func (x *workspaceEnv) workspaceCommander(t *testing.T, log *termAnswers) *managedCommander {
	t.Helper()
	m := x.commander(t, log)
	m.workspace, m.bundles = x.ops.workspaceGuest, bundleDir(x.stateDir, managedConnector)
	m.bundle = func(_ context.Context, _ string, w io.Writer, limit int64) (int64, error) {
		x.asked <- struct{}{}
		return io.Copy(w, io.LimitReader(bytes.NewReader(x.bundle), limit))
	}
	return m
}

func (x *workspaceEnv) execs() []string {
	b, _ := os.ReadFile(x.calls)
	return strings.Split(strings.TrimSpace(string(b)), "\n")[:strings.Count(string(b), "\n")]
}

func (x *workspaceEnv) workspace() string { return filepath.Join(x.root, guestWorkspace) }

func (x *workspaceEnv) checkReady(t *testing.T, got managedResult) {
	t.Helper()
	if !got.Confirmed || got.Detail == "" || got.Result.Failure != "" || got.Result.BootID != testBootID || got.Result.Commit != x.commit {
		t.Errorf("the prepare answered %+v, want %s confirmed", got, x.commit)
	}
}

// startAt is a start of generation 1 on workspace.
func (x *workspaceEnv) startAt(id, workspace string) controlroom.Command {
	a := startArgs(1, 1)
	a.workspace = workspace
	return x.startCommand(id, a)
}

// checkNotReady checks that no start on the commit is taken, and that one on no
// workspace is.
func (x *workspaceEnv) checkNotReady(t *testing.T, m *managedCommander, log *termAnswers) {
	t.Helper()
	checkRefused(t, "a start on the commit", answerTo(t, m, log, x.startAt("s-commit", x.commit)), failureWorkspaceNotReady)
	checkConfirmed(t, "a start on no workspace", answerTo(t, m, log, x.startAt("s-empty", "empty")), 1)
}

// The fixture is only of use when it does run something where nothing is turned
// off: a plain git in the same guest.
func TestTheWorkspaceFixtureRunsWhatItNames(t *testing.T) {
	x := newWorkspaceEnv(t)
	x.file(t, x.root+"/bundle", string(x.bundle))
	dir := filepath.Join(x.root, "plain")
	cmd := exec.Command(filepath.Join(x.root, "hull"), "exec", "x", "--", "sh", "-c",
		`git init -q "$1" && cd "$1" && git bundle unbundle "$2" && git checkout -q --no-recurse-submodules --detach "$3"; git status`, "sh", dir, x.root+"/bundle", x.commit)
	out, _ := cmd.CombinedOutput()
	for _, what := range []string{"hook", "filter", "fsmonitor"} {
		if err := os.Remove(filepath.Join(x.canary, what)); err != nil {
			t.Errorf("a plain git did not run the %s: %s", what, out)
		}
	}
}

// A prepare through the whole agent: the record is on disk before the guest is
// touched, the commit is checked out with nothing of the repository or of the
// guest's set-up run, the answer has the fields of the contract, and a repeat of
// it does nothing more. The host is left with no file of the workspace.
func TestWorkspacePrepare(t *testing.T) {
	x := newWorkspaceEnv(t)
	var before sandboxRecord
	resolve := x.cfg.contain.workspace
	x.cfg.contain.workspace = func(rec sandboxRecord, home string) (workspaceGuest, error) {
		before, _, _ = x.record()
		return resolve(rec, home)
	}
	cmd := x.prepare("p1", x.args())
	x.deliver(cmd)
	x.runUntil(t, func() bool { return len(x.results()) == 1 })
	r := x.results()[0]
	x.checkReady(t, managedPayload(t, r))
	var raw struct{ Result map[string]any }
	if err := json.Unmarshal([]byte(r.raw), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"op", "sandbox", "nonce", "boot_id", "commit"} {
		if _, ok := raw.Result[k]; !ok || len(raw.Result) != 5 {
			t.Errorf("the result is %s, want five keys with %s", r.raw, k)
		}
	}
	if w := before.Workspace; w == nil || w.Commit != x.commit || w.Ready || w.Failure != "" {
		t.Errorf("before the fetch the record held %+v, want the prepare in progress", w)
	}
	ws := x.workspace()
	if b, err := os.ReadFile(ws + "/README"); err != nil || string(b) != workspaceMark+"\n" {
		t.Errorf("README is %q (%v)", b, err)
	}
	if to, err := os.Readlink(ws + "/link"); err != nil || to != x.canary {
		t.Errorf("the link is %q (%v)", to, err)
	}
	if left, err := os.ReadDir(ws + "/sub"); err != nil || len(left) != 0 {
		t.Errorf("the submodule holds %v (%v), want it left empty", left, err)
	}
	if head := x.inRepo(t, ws, nil, "rev-parse", "HEAD"); head != x.commit {
		t.Errorf("HEAD is %s, want %s", head, x.commit)
	}
	if remotes := x.inRepo(t, ws, nil, "remote"); remotes != "" {
		t.Errorf("the workspace has the remotes %q", remotes)
	}
	config := x.inRepo(t, ws, nil, "config", "--local", "--name-only", "--list")
	for _, name := range strings.Fields(config) {
		if !strings.HasPrefix(name, "core.") || name == "core.hookspath" || name == "core.fsmonitor" {
			t.Errorf("the config of the workspace holds %s", name)
		}
	}
	for _, name := range []string{"bundle", "space", "hooks"} {
		if _, err := os.Lstat(ws + "/.git/" + name); err == nil {
			t.Errorf(".git/%s is left in the workspace", name)
		}
	}
	for _, marker := range []string{workspaceMark, "git bundle\n"} {
		if left := filesWith(t, x.stateDir, marker); len(left) != 0 {
			t.Errorf("the host keeps %v", left)
		}
	}

	// To the next agent, under its id and under another one.
	x.runDelivering(t, func() bool { return len(x.results()) == 3 }, cmd, x.prepare("p2", x.args()))
	for _, r := range x.results()[1:] {
		x.checkReady(t, managedPayload(t, r))
	}
	if execs := x.execs(); len(execs) != 1 || len(x.asked) != 1 {
		t.Errorf("%d bundles were read and the guest was asked %q, want one of each", len(x.asked), execs)
	}
}

func TestWorkspacePrepareOfASHA256Commit(t *testing.T) {
	x := newWorkspaceEnv(t)
	x.commit, x.bundle = x.fixture(t, "sha256", nil)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	if len(x.commit) != 64 {
		t.Fatalf("the commit is %s", x.commit)
	}
	x.checkReady(t, answerTo(t, m, log, x.prepare("p1", x.args())))
}

// The program starts in the workspace when its start names the commit, in the
// directory of a run otherwise, and never on another commit.
func TestAStartOnAPreparedWorkspace(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	checkRefused(t, "a start before the prepare", answerTo(t, m, log, x.startAt("s0", x.commit)), failureWorkspaceNotReady)
	x.checkReady(t, answerTo(t, m, log, x.prepare("p1", x.args())))
	checkRefused(t, "a start on another commit", answerTo(t, m, log, x.startAt("s1", strings.Repeat("a", 40))), failureWorkspaceNotReady)
	var started sandboxRecord
	x.onLaunch(func(rec sandboxRecord) error { started = rec; return nil })
	checkConfirmed(t, "a start on the commit", answerTo(t, m, log, x.startAt("s2", x.commit)), 1)

	cwd := func(rec sandboxRecord) string {
		run, err := x.ops.terminalExec(rec, m.homes.path(rec.Sandbox), "/dir")
		if err != nil {
			t.Fatal(err)
		}
		return run.supervisor[len(run.supervisor)-2]
	}
	if got := cwd(started); got != guestWorkspace {
		t.Errorf("on the commit the program starts in %s, want %s", got, guestWorkspace)
	}
	started.Terminal.last().Workspace = hoststmt.ManagedWorkspaceEmpty
	if got := cwd(started); got == guestWorkspace || got == "" {
		t.Errorf("on no workspace the program starts in %q", got)
	}
}

// Bytes that are not the ones signed never reach the guest, and the failure is
// the answer for the boot. A start on the commit is then refused.
func TestABundleThatIsNotTheOneSigned(t *testing.T) {
	send := func(b []byte, declared int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if declared > 0 {
				w.Header().Set("Content-Length", strconv.Itoa(declared))
			} else {
				w.(http.Flusher).Flush()
			}
			_, _ = w.Write(b)
		}
	}
	for name, tc := range map[string]struct {
		serve   func(good []byte) http.HandlerFunc
		failure string
	}{
		"other bytes": {func(b []byte) http.HandlerFunc {
			b = bytes.Clone(b)
			b[len(b)-1] ^= 1
			return send(b, 0)
		}, failureBundleMismatch},
		"one byte short":    {func(b []byte) http.HandlerFunc { return send(b[:len(b)-1], 0) }, failureBundleMismatch},
		"one byte too long": {func(b []byte) http.HandlerFunc { return send(append(bytes.Clone(b), 0), 0) }, failureBundleMismatch},
		"no byte":           {func([]byte) http.HandlerFunc { return send(nil, 0) }, failureBundleMismatch},
		"declared too large": {func(b []byte) http.HandlerFunc { return send(b, hoststmt.ManagedMaxBundleBytes+1) },
			failureBundleTooLarge},
		"refused": {func([]byte) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"message":"words of the server"}}`)
			}
		}, failureBundleUnavailable},
		"a redirect": {func(b []byte) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) }
		}, failureBundleUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			x := newWorkspaceEnv(t)
			x.mr.room.bundle = x.serve(tc.serve(x.bundle))
			x.deliver(x.prepare("p1", x.args()))
			x.runUntil(t, func() bool { return x.hasResult(cid("p1")) })
			x.runDelivering(t, func() bool { return x.hasResult(cid("p2")) }, x.prepare("p2", x.args()))
			got := managedPayload(t, x.resultFor(t, cid("p1")))
			if again := managedPayload(t, x.resultFor(t, cid("p2"))); again.Result.Failure != got.Result.Failure || again.Detail != got.Detail {
				t.Errorf("the repeat answered %+v, not %+v", again, got)
			}
			checkRefused(t, name, got, tc.failure)
			if strings.Contains(got.Detail, "words of the server") {
				t.Errorf("the detail repeats the server: %s", got.Detail)
			}
			if execs := x.execs(); len(execs) != 0 || len(x.asked) != 1 {
				t.Errorf("%d bundles read and the guest asked %q, want one and never", len(x.asked), execs)
			}
			log := &termAnswers{}
			x.checkNotReady(t, x.workspaceCommander(t, log), log)
		})
	}
}

// A read that can pass the next time starts again from the first byte. The waits
// double, and are as long as the deployment asked for, within a bound.
func TestABundleIsReadAgain(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	// More than the bundle, so that what a try leaves behind would show.
	partial := append(bytes.Clone(x.bundle), 0)
	fails := []error{
		controlroom.ErrUnreachable,
		&controlroom.StatusError{Status: http.StatusServiceUnavailable},
		&controlroom.StatusError{Status: http.StatusTooManyRequests, RetryAfter: 30 * time.Second},
		&controlroom.StatusError{Status: http.StatusBadGateway, RetryAfter: time.Hour},
	}
	whole := m.bundle
	m.bundle = func(ctx context.Context, id string, w io.Writer, limit int64) (int64, error) {
		if len(fails) == 0 {
			return whole(ctx, id, w, limit)
		}
		err := fails[0]
		fails = fails[1:]
		n, _ := w.Write(partial)
		return int64(n), err
	}
	var waits []time.Duration
	m.sleep = func(_ context.Context, d time.Duration) bool { waits = append(waits, d); return true }
	x.checkReady(t, answerTo(t, m, log, x.prepare("p1", x.args())))
	if want := []time.Duration{2 * time.Second, 4 * time.Second, 30 * time.Second, time.Minute}; !slices.Equal(waits, want) {
		t.Errorf("waited %v, want %v", waits, want)
	}
}

// The tries end with the time for them, and with the sandbox that they are for.
func TestABundleIsNotReadAgainForEver(t *testing.T) {
	for name, tc := range map[string]struct {
		during  func(m *managedCommander) (timeLeft bool)
		failure string
	}{
		"the time is over": {func(*managedCommander) bool { return false }, failureBundleUnavailable},
		"the lease went": {func(m *managedCommander) bool {
			m.permitted = func() bool { return false }
			return true
		}, failureCheckoutFailed},
	} {
		t.Run(name, func(t *testing.T) {
			x := newWorkspaceEnv(t)
			log := &termAnswers{}
			m := x.workspaceCommander(t, log)
			reads, sleep, permitted := 0, m.sleep, m.permitted
			m.bundle = func(ctx context.Context, _ string, _ io.Writer, _ int64) (int64, error) {
				reads++
				if end, ok := ctx.Deadline(); !ok || time.Until(end) > workspaceFetchLimit {
					t.Errorf("the read ends at %v (%v)", end, ok)
				}
				return 0, controlroom.ErrUnreachable
			}
			m.sleep = func(ctx context.Context, _ time.Duration) bool {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("the wait has no end")
				}
				return tc.during(m)
			}
			checkRefused(t, name, answerTo(t, m, log, x.prepare("p1", x.args())), tc.failure)
			if reads != 1 || len(x.execs()) != 0 {
				t.Errorf("%d reads and the guest asked %q, want one and never", reads, x.execs())
			}
			m.sleep, m.permitted = sleep, permitted
			x.checkNotReady(t, m, log)
		})
	}
}

// The size is checked beside the digest: a bundle that has the digest and not the
// size is not what was signed.
func TestABundleOfAnotherSizeThanSigned(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	a := x.args()
	a.size++
	checkRefused(t, "a size that is too large", answerTo(t, m, log, x.prepare("p1", a)), failureBundleMismatch)
	if len(x.execs()) != 0 {
		t.Errorf("the guest was asked %q", x.execs())
	}
}

// A guest that prints without end does not fill the memory of the agent.
func TestTheAnswerOfTheGuestIsCutShort(t *testing.T) {
	var out shortOutput
	for range 100 {
		if n, err := out.Write(make([]byte, 100)); n != 100 || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if len(out) != 128 {
		t.Errorf("%d bytes are kept, want 128", len(out))
	}
}

func TestABundleOnAFullHost(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	m.bundle = func(context.Context, string, io.Writer, int64) (int64, error) {
		return 0, &fs.PathError{Op: "write", Path: "/private/of/the/host", Err: syscall.ENOSPC}
	}
	got := answerTo(t, m, log, x.prepare("p1", x.args()))
	checkRefused(t, "a full disk", got, failureDiskFull)
	if strings.Contains(got.Detail, "/private") || len(x.execs()) != 0 {
		t.Errorf("answered %q with the guest asked %q", got.Detail, x.execs())
	}
	x.checkNotReady(t, m, log)
}

// While it is checked, the bundle is in a file of the agent alone that has no
// name.
func TestTheFileOfABundleHasNoName(t *testing.T) {
	dir := bundleDir(t.TempDir(), managedConnector)
	f, err := unnamedFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Mode() != 0o600 || fi.Sys().(*syscall.Stat_t).Nlink != 0 {
		t.Errorf("the file is %v (%v), want 0600 and no link", fi, err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("the directory holds %v (%v)", left, err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the directory is %v (%v)", fi, err)
	}
}

// What git in the guest does not take, or a guest that says something else, is
// never ready, and what the guest said is in no answer.
func TestAGuestThatDoesNotCheckTheCommitOut(t *testing.T) {
	const words = "words-of-the-guest"
	shim := func(t *testing.T, x *workspaceEnv, body string) { t.Helper(); x.guestGit(t, body) }
	for name, tc := range map[string]struct {
		arrange func(*testing.T, *workspaceEnv)
		failure string
		// stays is whether the directory is somebody else's and is left.
		stays bool
	}{
		"a commit that the bundle does not hold": {func(_ *testing.T, x *workspaceEnv) { x.commit = strings.Repeat("a", 40) }, failureCheckoutFailed, false},
		"bytes that are no bundle":               {func(_ *testing.T, x *workspaceEnv) { x.bundle = []byte("no bundle") }, failureCheckoutFailed, false},
		"a truncated pack that was signed so":    {func(_ *testing.T, x *workspaceEnv) { x.bundle = x.bundle[:len(x.bundle)-30] }, failureCheckoutFailed, false},
		"a name with ..": {func(t *testing.T, x *workspaceEnv) {
			x.commit, x.bundle = x.fixture(t, "sha1", func(dir, _ string) string {
				blob := x.inRepo(t, dir, []byte("out"), "hash-object", "-w", "--stdin")
				id, _ := hex.DecodeString(blob)
				inner := x.inRepo(t, dir, append([]byte("100644 escaped\x00"), id...), "hash-object", "-t", "tree", "-w", "--literally", "--stdin")
				id, _ = hex.DecodeString(inner)
				tree := x.inRepo(t, dir, append([]byte("40000 ..\x00"), id...), "hash-object", "-t", "tree", "-w", "--literally", "--stdin")
				if ls := x.inRepo(t, dir, nil, "ls-tree", "-r", "--name-only", tree); ls != "../escaped" {
					t.Fatalf("the tree holds %q", ls)
				}
				return tree
			})
		}, failureCheckoutFailed, false},
		"another commit named by the guest": {func(t *testing.T, x *workspaceEnv) {
			shim(t, x, `case "$*" in *rev-parse*) echo `+strings.Repeat("b", 40)+`; exit 0 ;; esac`)
		}, failureCheckoutFailed, true},
		"words without end": {func(t *testing.T, x *workspaceEnv) {
			shim(t, x, `case "$*" in *rev-parse*) for i in $(seq 20000); do echo `+words+`; done; exit 0 ;; esac`)
		}, failureCheckoutFailed, true},
		"a full disk that git names": {func(t *testing.T, x *workspaceEnv) {
			shim(t, x, `case "$*" in *unbundle*) echo "`+words+`: No space left on device" >&2; exit 128 ;; esac`)
		}, failureDiskFull, false},
		"a file that the disk had no room for": {func(t *testing.T, x *workspaceEnv) {
			shim(t, x, `case "$*" in *checkout*) '`+x.git+`' "$@"; echo "error: unable to write file `+words+`" >&2; exit 0 ;; esac`)
		}, failureDiskFull, false},
		"an error after a warning, with status 0": {func(t *testing.T, x *workspaceEnv) {
			shim(t, x, `case "$*" in *checkout*) '`+x.git+`' "$@"; printf 'warning: w\nerror: `+words+`\n' >&2; exit 0 ;; esac`)
		}, failureCheckoutFailed, false},
		"another failure of git": {func(t *testing.T, x *workspaceEnv) {
			shim(t, x, `case "$*" in *checkout*) echo `+words+` >&2; exit 28 ;; esac`)
		}, failureCheckoutFailed, false},
		"a repository that is there already": {func(t *testing.T, x *workspaceEnv) {
			x.dir(t, x.workspace())
			x.inRepo(t, x.workspace(), nil, "init", "-q")
			x.file(t, x.workspace()+"/.git/hooks/post-checkout", "#!/bin/sh\n"+x.tells("planted-hook"))
			x.inRepo(t, x.workspace(), nil, "config", "core.fsmonitor", x.tells("planted-fsmonitor"))
		}, failureCheckoutFailed, true},
		"a link that is there already": {func(t *testing.T, x *workspaceEnv) {
			x.dir(t, filepath.Dir(x.workspace()))
			if err := os.Symlink(x.canary, x.workspace()); err != nil {
				t.Fatal(err)
			}
		}, failureCheckoutFailed, true},
	} {
		t.Run(name, func(t *testing.T) {
			x := newWorkspaceEnv(t)
			tc.arrange(t, x)
			log := &termAnswers{}
			m := x.workspaceCommander(t, log)
			got := answerTo(t, m, log, x.prepare("p1", x.args()))
			checkRefused(t, name, got, tc.failure)
			if got.Result.Commit != "" || strings.Contains(got.Detail, words) || strings.Contains(got.Detail, "bbbb") {
				t.Errorf("the answer repeats the guest: %+v", got)
			}
			if _, err := os.Lstat(x.workspace()); (err == nil) != tc.stays {
				t.Errorf("the directory is there: %v, want %v", err == nil, tc.stays)
			}
			if out := filesWith(t, filepath.Dir(x.root), "out"); slices.ContainsFunc(out, func(p string) bool { return filepath.Base(p) == "escaped" }) {
				t.Errorf("a file was written outside the workspace: %v", out)
			}
			x.checkNotReady(t, m, log)
		})
	}
}

// A tree that has one name as a link that leads out and as a directory is no tree
// git makes. Whether git takes it is up to its version, but no file goes through
// the link: the link leads to the canary directory.
func TestNoFileIsWrittenThroughALinkOfTheRepository(t *testing.T) {
	x := newWorkspaceEnv(t)
	x.commit, x.bundle = x.fixture(t, "sha1", func(dir, _ string) string {
		object := func(kind string, raw ...[]byte) []byte {
			id, err := hex.DecodeString(x.inRepo(t, dir, slices.Concat(raw...), "hash-object", "-t", kind, "-w", "--literally", "--stdin"))
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		inner := object("tree", []byte("100644 escaped\x00"), object("blob", []byte("out")))
		return hex.EncodeToString(object("tree", []byte("120000 a\x00"), object("blob", []byte(x.canary)), []byte("40000 a\x00"), inner))
	})
	log := &termAnswers{}
	answerTo(t, x.workspaceCommander(t, log), log, x.prepare("p1", x.args()))
	if len(x.execs()) != 1 {
		t.Errorf("the guest was asked %q", x.execs())
	}
}

// What is refused with nothing done, and that a refusal leaves a workspace that is
// ready as it is.
func TestWorkspacePrepareRefusals(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	change := func(f func(*prepareArgs)) prepareArgs { a := x.args(); f(&a); return a }
	n := 0
	refused := func(what string, a prepareArgs, failure string) {
		t.Helper()
		n++
		checkRefused(t, what, answerTo(t, m, log, x.prepare(fmt.Sprint("r", n), a)), failure)
	}
	other := change(func(a *prepareArgs) { a.boot = strings.Repeat("0", 32) })
	refused("another boot", other, failureWrongBoot)
	rec, _, err := x.record()
	if err != nil {
		t.Fatal(err)
	}
	v0 := rec
	v0.BootID, v0.StopAt = "", time.Time{}
	x.writeRecord(t, v0)
	refused("a version 0 sandbox", x.args(), failureWrongBoot)
	x.writeRecord(t, rec)
	late := x.prepare("late", x.args())
	m.now = func() time.Time { return x.clock.now().Add(11 * time.Minute) }
	checkRefused(t, "a command past its not_after", answerTo(t, m, log, late), failureCheckoutFailed)
	m.now = x.clock.now
	if got, _, _ := x.record(); got.Workspace != nil || len(x.asked) != 0 || len(x.execs()) != 0 {
		t.Errorf("a refused prepare left %+v, %d bundles and %q", got.Workspace, len(x.asked), x.execs())
	}

	x.checkReady(t, answerTo(t, m, log, x.prepare("p1", x.args())))
	refused("another commit", change(func(a *prepareArgs) { a.commit = strings.Repeat("a", 40) }), failureCheckoutFailed)
	refused("another digest", change(func(a *prepareArgs) { a.digest = strings.Repeat("a", 64) }), failureCheckoutFailed)
	refused("another size", change(func(a *prepareArgs) { a.size++ }), failureCheckoutFailed)
	refused("another boot later", other, failureWrongBoot)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startAt("s1", x.commit)), 1)
	x.checkReady(t, answerTo(t, m, log, x.prepare("p2", x.args())))
	if len(x.asked) != 1 || len(x.execs()) != 1 {
		t.Errorf("%d bundles were read and the guest was asked %d times, want once", len(x.asked), len(x.execs()))
	}
}

func TestWorkspacePrepareAfterAStart(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startAt("s1", "empty")), 1)
	checkRefused(t, "a prepare after it", answerTo(t, m, log, x.prepare("p1", x.args())), failureCheckoutFailed)
	if len(x.asked) != 0 || len(x.execs()) != 0 {
		t.Error("something was done for it")
	}
}

// Nothing is handed to a sandbox that is no longer the one the command is for,
// which can come to be so while the bundle is read.
func TestTheSandboxIsLookedAtAgainAfterTheFetch(t *testing.T) {
	for name, change := range map[string]func(*workspaceEnv, *managedCommander){
		"stopped": func(x *workspaceEnv, _ *managedCommander) { x.rt.set(managedSandbox, stateStopped) },
		"another boot": func(x *workspaceEnv, _ *managedCommander) {
			x.boots[managedSandbox] = bootInfo{BootedAt: x.clock.now().Add(time.Hour)}
		},
		"past its stop_at":  func(x *workspaceEnv, _ *managedCommander) { x.clock.add(testStopAfter) },
		"a closed gate":     func(_ *workspaceEnv, m *managedCommander) { m.permitted = func() bool { return false } },
		"a host refused":    func(x *workspaceEnv, _ *managedCommander) { x.terms.endAll(x.stateDir, managedConnector) },
		"told to end early": func(x *workspaceEnv, _ *managedCommander) { x.terms.endBoot(testBootID) },
	} {
		t.Run(name, func(t *testing.T) {
			x := newWorkspaceEnv(t)
			log := &termAnswers{}
			m := x.workspaceCommander(t, log)
			fetch := m.bundle
			m.bundle = func(ctx context.Context, id string, w io.Writer, limit int64) (int64, error) {
				change(x, m)
				return fetch(ctx, id, w, limit)
			}
			got := answerTo(t, m, log, x.prepare("p1", x.args()))
			if got.Confirmed || got.Result.Failure == "" || len(x.execs()) != 0 {
				t.Errorf("answered %+v with the guest asked %q", got, x.execs())
			}
		})
	}
}

// slowly has the prepare hang, in the fetch or in the guest, and returns what
// waits until it does.
func (x *workspaceEnv) slowly(t *testing.T, inGuest bool) (reached func()) {
	t.Helper()
	if !inGuest {
		x.mr.room.bundle = x.serve(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(x.bundle[:10])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		return func() {
			t.Helper()
			select {
			case <-x.asked:
			case <-time.After(15 * time.Second):
				t.Fatalf("no bundle was asked for\n%s", x.out)
			}
		}
	}
	path := filepath.Join(x.root, "bin/git")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// By the signal that ends hull, as the guest's command ends.
	x.file(t, path, "#!/bin/bash\ntouch '"+x.root+"/reached'\nexec sleep 30 >/dev/null 2>&1\n")
	return func() {
		t.Helper()
		if !waitFor(t, func() bool { _, err := os.Stat(x.root + "/reached"); return err == nil }) {
			t.Fatalf("the guest was not asked\n%s", x.out)
		}
	}
}

// Whatever stops the sandbox does not wait for a prepare. It ends it, and the
// workspace is not ready.
func TestWhatStopsASandboxEndsItsPrepare(t *testing.T) {
	for name, command := range endings {
		for _, inGuest := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, in the guest %v", name, inGuest), func(t *testing.T) {
				x := newWorkspaceEnv(t)
				came := x.watchOps()
				reached := x.slowly(t, inGuest)
				x.deliver(x.prepare("p1", x.args()))
				x.start(t)
				reached()
				if command == nil {
					x.clock.add(testStopAfter)
				} else {
					x.deliver(command(t, x.termEnv))
				}
				select {
				case <-came:
				case <-time.After(10 * time.Second):
					t.Fatalf("the stop waited for the prepare\n%s", x.out)
				}
				if !waitFor(t, func() bool { return x.hasResult(cid("p1")) }) {
					t.Fatalf("the prepare was not ended\n%s", x.out)
				}
				if got := managedPayload(t, x.resultFor(t, cid("p1"))); got.Confirmed || got.Result.Failure != failureCheckoutFailed {
					t.Errorf("the prepare answered %+v", got)
				}
				if rec, ok, _ := x.record(); ok && rec.Workspace.holds(x.commit) {
					t.Error("the workspace counts as ready")
				}
			})
		}
	}
}

// An agent that stops during a prepare, or dies, leaves one that has failed: the
// next agent answers it so and does not touch the guest again.
func TestAnAgentThatEndsDuringAPrepare(t *testing.T) {
	for _, inGuest := range []bool{false, true} {
		t.Run(fmt.Sprintf("stopped, in the guest %v", inGuest), func(t *testing.T) {
			x := newWorkspaceEnv(t)
			reached := x.slowly(t, inGuest)
			x.deliver(x.prepare("p1", x.args()))
			done, cancel := x.start(t)
			reached()
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			log := &termAnswers{}
			m := x.workspaceCommander(t, log)
			execs := len(x.execs())
			checkRefused(t, "the repeat", answerTo(t, m, log, x.prepare("p2", x.args())), failureCheckoutFailed)
			if len(x.execs()) != execs {
				t.Error("the guest was asked again")
			}
			x.checkNotReady(t, m, log)
		})
	}
	t.Run("died", func(t *testing.T) {
		x := newWorkspaceEnv(t)
		rec, _, err := x.record()
		if err != nil {
			t.Fatal(err)
		}
		a := x.args()
		rec.Workspace = &workspaceRecord{Commit: a.commit, BundleSHA256: a.digest, BundleBytes: a.size}
		x.writeRecord(t, rec)
		// What it had just made.
		stale := filepath.Join(bundleDir(x.stateDir, managedConnector), "bundle-1")
		x.file(t, stale, "part of a bundle")
		x.deliver(x.prepare("p1", a), x.startAt("s1", x.commit))
		x.runUntil(t, func() bool { return x.hasResult(cid("p1")) && x.hasResult(cid("s1")) })
		checkRefused(t, "the prepare", managedPayload(t, x.resultFor(t, cid("p1"))), failureCheckoutFailed)
		checkRefused(t, "the start", managedPayload(t, x.resultFor(t, cid("s1"))), failureWorkspaceNotReady)
		if len(x.asked) != 0 || len(x.execs()) != 0 {
			t.Error("the prepare was tried again")
		}
		if _, err := os.Lstat(stale); err == nil {
			t.Error("the bundle of the agent before is left")
		}
	})
}

// A start that comes during a prepare does not wait for it: on the commit it is
// refused, and on no workspace it runs, and then the workspace is not made ready
// behind it. A second delivery of the prepare is left for later.
func TestAStartDuringAPrepare(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	fetch := m.bundle
	reached, release := make(chan struct{}), make(chan struct{})
	m.bundle = func(ctx context.Context, id string, w io.Writer, limit int64) (int64, error) {
		close(reached)
		<-release
		return fetch(ctx, id, w, limit)
	}
	done := make(chan struct{})
	cmd := x.prepare("p1", x.args())
	go func() { defer close(done); m.handle(context.Background(), cmd) }()
	<-reached
	m.handle(context.Background(), x.prepare("p2", x.args()))
	if got := log.of(cid("p2")); len(got) != 0 {
		t.Errorf("the second delivery answered %+v", got)
	}
	x.checkNotReady(t, m, log)
	close(release)
	<-done
	got := log.of(cid("p1"))
	if len(got) != 1 {
		t.Fatalf("the prepare has %d answers", len(got))
	}
	checkRefused(t, "the prepare", got[0], failureCheckoutFailed)
}

// Prepares are counted apart from the other commands, so that none of those waits
// for one, and no more than a few run at once.
func TestPreparesHaveABoundOfTheirOwn(t *testing.T) {
	x := newWorkspaceEnv(t)
	m := x.workspaceCommander(t, &termAnswers{})
	// Each waits for the lock of the sandbox.
	unlock := m.locks.lock(managedSandbox)
	for n := range maxPrepareInFlight + 2 {
		m.dispatch(t.Context(), x.prepare(fmt.Sprint("p", n), x.args()))
	}
	m.mu.Lock()
	prepares, managed := m.prepareInFlight, m.managedInFlight
	m.mu.Unlock()
	if prepares != maxPrepareInFlight || managed != 0 {
		t.Errorf("%d prepares and %d other commands are in flight, want %d and none", prepares, managed, maxPrepareInFlight)
	}
	unlock()
	m.wg.Wait()
	if m.prepareInFlight != 0 {
		t.Errorf("%d prepares are still counted", m.prepareInFlight)
	}
}

// feedLimitedRuntime is a hull that takes no more than max bytes of input, or any
// number when max is 0.
type feedLimitedRuntime struct {
	kindRuntime
	max int
}

func (r feedLimitedRuntime) MaxFeed() int { return r.max }

// The agent itself gives the guest of a workspace to a hull that takes any input.
// TestV1KindsThatThisVersionDoesNotRun is about one that does not.
func TestAHullThatTakesAnyInputServesWorkspaces(t *testing.T) {
	x := newWorkspaceEnv(t)
	x.cfg.contain.terminal, x.cfg.contain.workspace = nil, nil
	x.cfg.runtime = func() (sandboxRuntime, error) { return feedLimitedRuntime{kindRuntime{x.rt, "hull"}, 0}, nil }
	// What is announced goes by the system: see hostFacts.servesTerminal.
	x.cfg.facts = func() factReaders { return fakeFactReaders("linux", "amd64", "", "") }
	x.deliver(x.prepare("p1", x.args()))
	x.runUntil(t, func() bool { return x.hasResult(cid("p1")) })
	// The runtime of the test runs no command, so the prepare gets as far as that.
	got := managedPayload(t, x.resultFor(t, cid("p1")))
	if got.Result.Failure != failureCheckoutFailed || !strings.Contains(got.Detail, "runs no command") {
		t.Errorf("answered %+v", got)
	}
}

// The deployment reads workspace_v1 as the prepare and the diff, so it takes a
// guest that git can run in, terminal commands and a terminal connection.
func TestWhatAnnouncesTheWorkspace(t *testing.T) {
	x := newWorkspaceEnv(t)
	for name, tc := range map[string]struct {
		without func(*managedCommander)
		want    bool
	}{
		"all of it":     {func(*managedCommander) {}, true},
		"no guest":      {func(m *managedCommander) { m.workspace = nil }, false},
		"no terminal":   {func(m *managedCommander) { m.terminalServed = func() (bool, bool) { return false, true } }, false},
		"no screen":     {func(m *managedCommander) { m.terminals.links = nil }, false},
		"no connection": {func(m *managedCommander) { m.terminals.links.host = nil }, false},
	} {
		t.Run(name, func(t *testing.T) {
			m := x.workspaceCommander(t, &termAnswers{})
			m.terminals.links = &terminalLinks{host: &terminalHost{}}
			defer func() { m.terminals.links = nil }()
			tc.without(m)
			if caps := m.capabilities(); slices.Contains(caps, controlroom.CapabilityWorkspaceV1) != tc.want {
				t.Errorf("the host announces %q, want the workspace in it: %v", caps, tc.want)
			}
		})
	}
}
