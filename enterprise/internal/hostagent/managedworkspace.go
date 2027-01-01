// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// A workspace_prepare puts a repository at one commit in a sandbox, before its
// program starts. The repository comes as a git bundle. This host checks the size
// and the digest of the bundle, hands the bytes to the guest and never looks into
// them: Git runs the programs that a repository and its config name, so it runs in
// the guest alone.

// The failures of a workspace_prepare, beside failureWrongBoot. The contract has
// no word for one that comes too late, or for a second one with other args. No
// commit was checked out for those either, so they are failureCheckoutFailed.
const (
	failureBundleUnavailable = "bundle_unavailable"
	failureBundleMismatch    = "bundle_mismatch"
	failureBundleTooLarge    = "bundle_too_large"
	failureCheckoutFailed    = "checkout_failed"
	failureDiskFull          = "disk_full"
)

const (
	// guestWorkspace is the workspace in the guest: in the root filesystem of
	// the sandbox, which goes with it, and below no directory of the host.
	guestWorkspace = "/brig/workspace"
	// workspaceFetchLimit and workspaceGuestLimit bound the two long steps.
	workspaceFetchLimit = 10 * time.Minute
	workspaceGuestLimit = 10 * time.Minute
	// guestDiskFull is the status of workspaceScript for a full disk.
	guestDiskFull = 28
)

// errPrepareEnded is why a prepare ended that a stop, a remove, a kill, a
// credential revoke, the stop time or a refusal of the host ended.
var errPrepareEnded = errors.New("the sandbox was told to stop, which ended the prepare")

// workspaceRecord is the workspace_prepare that a boot accepted, in its
// sandboxRecord. It is on disk before anything is done. One that is neither Ready
// nor has a Failure is in progress, or its agent died.
type workspaceRecord struct {
	Commit       string `json:"commit"`
	BundleSHA256 string `json:"bundle_sha256"`
	BundleBytes  int64  `json:"bundle_bytes"`
	Ready        bool   `json:"ready,omitempty"`
	Failure      string `json:"failure,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// holds reports whether commit was made ready.
func (w *workspaceRecord) holds(commit string) bool { return w != nil && w.Ready && w.Commit == commit }

// settle puts the outcome in w: ready when refusal is nil.
func (w *workspaceRecord) settle(refusal *terminalRefusal) {
	if refusal == nil {
		w.Ready, w.Detail = true, "the commit is checked out in the sandbox"
		return
	}
	w.Failure, w.Detail = refusal.failure, refusal.detail
}

func (w *workspaceRecord) answer(boot string, record managedRecord) managedResult {
	if !w.Ready {
		return (&terminalRefusal{w.Failure, w.Detail}).answer(record)
	}
	// The commit that the deployment signed, never what the guest said.
	record.BootID, record.Commit = boot, w.Commit
	return managedResult{Confirmed: true, Detail: w.Detail, Result: record}
}

func notPrepared(why string) *terminalRefusal { return &terminalRefusal{failureCheckoutFailed, why} }

// prepareWorkspace answers a workspace_prepare. The caller holds the sandbox's
// lock, and prepareWorkspace calls unlock once the command is accepted and on
// disk, so that a stop or a kill does not wait: it ends the prepare, see
// terminals.endBoot. answered is false when the command is left for its next
// delivery.
//
// As for a start, it is the record that makes it happen once for a boot. An agent
// that died during one leaves it in progress there. That is answered failed and
// not tried again: git may still run in the guest, and nothing shows how far it
// got.
func (m *managedCommander) prepareWorkspace(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, unlock func()) (res managedResult, answered bool) {
	a := cmd.WorkspacePrepare
	rec, refusal, err := m.terminalBoot(cmd, a.BootID)
	if err != nil {
		return m.leaveTerminal(cmd, "the sandbox record could not be read", err)
	}
	if refusal != nil {
		// As for an end, there is no word for a sandbox that is not interactive.
		refusal.failure = failureWrongBoot
		return refusal.answer(record), true
	}
	if w := rec.Workspace; w != nil {
		switch {
		case w.Commit != a.Commit || w.BundleSHA256 != a.BundleSHA256 || w.BundleBytes != a.BundleBytes:
			return notPrepared("the boot was given another workspace; nothing was done").answer(record), true
		case w.Ready || w.Failure != "":
		case m.terminals.prepares(rec.BootID):
			return m.leaveTerminal(cmd, "another delivery of it is in progress", nil)
		default:
			w.settle(notPrepared("the agent stopped while it prepared the workspace"))
			if err := m.records.write(rec); err != nil {
				return m.leaveTerminal(cmd, "the sandbox record could not be written", err)
			}
		}
		return w.answer(rec.BootID, record), true
	}
	switch {
	case rec.Terminal != nil:
		return notPrepared("a program was started in this boot before; nothing was done").answer(record), true
	case cmd.Expired(m.now()):
		return notPrepared("the command is past its not_after; nothing was done").answer(record), true
	case m.signalled() || ctx.Err() != nil:
		return m.leaveTerminal(cmd, "the agent is stopping", nil)
	}

	// Noted before the lock is released, so that whatever stops the sandbox from
	// then on finds it.
	pctx, done := m.terminals.prepare(ctx, rec.BootID)
	defer done()
	rec.Workspace = &workspaceRecord{Commit: a.Commit, BundleSHA256: a.BundleSHA256, BundleBytes: a.BundleBytes}
	if err := m.records.write(rec); err != nil {
		return m.leaveTerminal(cmd, "the sandbox record could not be written", err)
	}
	unlock()
	refusal = m.fillWorkspace(pctx, cmd, rec)
	return m.settleWorkspace(pctx, cmd, record, refusal)
}

// settleWorkspace writes the outcome of an accepted prepare to the record as it is
// now, and answers it. A remove can have deleted the record since, and a program
// can have been started on no workspace.
func (m *managedCommander) settleWorkspace(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, refusal *terminalRefusal) (managedResult, bool) {
	defer m.locks.lock(cmd.Sandbox)()
	rec, gone, err := m.terminalBoot(cmd, cmd.WorkspacePrepare.BootID)
	switch {
	case err != nil:
		return m.leaveTerminal(cmd, "the sandbox record could not be read", err)
	case gone != nil && errors.Is(context.Cause(ctx), errPrepareEnded):
		// A remove ended it, and then took the record.
		return prepareEnded(ctx).answer(record), true
	case gone != nil:
		// There is no record of the boot to write to.
		gone.failure = failureWrongBoot
		return gone.answer(record), true
	case refusal != nil:
	case ctx.Err() != nil:
		refusal = prepareEnded(ctx)
	case rec.Terminal != nil:
		refusal = notPrepared("a program was started before the workspace was ready")
	}
	rec.Workspace.settle(refusal)
	if err := m.records.write(rec); err != nil {
		// The next delivery finds it in progress, and fails it.
		return m.leaveTerminal(cmd, "the sandbox record could not be written", err)
	}
	return rec.Workspace.answer(rec.BootID, record), true
}

// prepareEnded is the failure of a prepare whose ctx is over.
func prepareEnded(ctx context.Context) *terminalRefusal {
	if errors.Is(context.Cause(ctx), errPrepareEnded) {
		return notPrepared(errPrepareEnded.Error())
	}
	return notPrepared("the agent stopped while it prepared the workspace")
}

// fillWorkspace fetches the bundle, checks it and has the guest check the commit
// out. It returns why the workspace is not ready, or nil. It holds no lock, and
// ends when ctx does.
func (m *managedCommander) fillWorkspace(ctx context.Context, cmd hoststmt.ManagedCommand, rec sandboxRecord) *terminalRefusal {
	if refusal := m.workspaceBlocked(ctx, rec); refusal != nil {
		return refusal
	}
	guest, err := m.workspace(rec, m.homes.path(rec.Sandbox))
	if err != nil {
		return notPrepared("the sandbox could not be resolved: " + cleanReason(err))
	}
	bundle, refusal := m.fetchBundle(ctx, cmd, rec)
	if refusal != nil {
		return refusal
	}
	defer bundle.Close()
	// The fetch takes a while. The sandbox under the name can be another one since.
	if refusal := m.workspaceBlocked(ctx, rec); refusal != nil {
		return refusal
	}
	limited, cancel := context.WithTimeout(ctx, workspaceGuestLimit)
	defer cancel()
	var said shortOutput
	status, err := guest(limited, bundle, &said, workspaceScript, rec.Workspace.Commit)
	switch {
	case ctx.Err() != nil:
		return prepareEnded(ctx)
	case limited.Err() != nil:
		return notPrepared("the sandbox did not check the commit out in time")
	case err != nil:
		return notPrepared("the runtime could not run git in the sandbox: " + cleanReason(err))
	case status == guestDiskFull:
		return &terminalRefusal{failureDiskFull, "the disk of the sandbox is full"}
	case status != 0:
		return notPrepared("git did not check the commit out in the sandbox")
	case string(said) != "head "+rec.Workspace.Commit+"\n":
		// What it said instead is the guest's word, so it is not repeated.
		return notPrepared("the sandbox did not answer with the commit that was signed")
	}
	return nil
}

// workspaceBlocked is why nothing may be done for the workspace of rec now, or
// nil.
func (m *managedCommander) workspaceBlocked(ctx context.Context, rec sandboxRecord) *terminalRefusal {
	present, state, err := m.sandboxState(rec.Sandbox)
	switch {
	case ctx.Err() != nil:
		return prepareEnded(ctx)
	case !m.now().Before(rec.StopAt):
		return notPrepared("the stop_at of the sandbox has passed")
	case !m.permitted():
		return notPrepared("the managed lease no longer allows it")
	case err != nil:
		return notPrepared("the sandbox list could not be read: " + cleanReason(err))
	case !present || state != stateRunning:
		return notPrepared("the sandbox reads back as " + state + ", not running")
	case !m.bootedBy(rec):
		return notPrepared("the sandbox under the name is not the boot this agent created")
	}
	return nil
}

// bundleDir holds the bundles that a connector's agent is checking. It is beside
// the guest homes and in none of them, so no guest sees it.
func bundleDir(stateDir, connector string) string {
	return filepath.Join(stateDir, hostlease.HostDirName, "managed-"+connector, "bundles")
}

// fetchBundle reads the bundle of cmd from the deployment, and returns it only
// once all of it is here and has the size and the digest that were signed. The
// file has no name from the moment it is made, so whatever ends this agent, the
// system frees it. An agent that dies between the two leaves an empty file, which
// the next one deletes: see Config.managedCommander.
func (m *managedCommander) fetchBundle(ctx context.Context, cmd hoststmt.ManagedCommand, rec sandboxRecord) (f *os.File, refusal *terminalRefusal) {
	a := cmd.WorkspacePrepare
	f, err := unnamedFile(m.bundles)
	if err != nil {
		return nil, hostDisk(err)
	}
	defer func() {
		if refusal != nil {
			f.Close()
			f = nil
		}
	}()
	sum := sha256.New()
	n, refusal, err := m.readBundle(ctx, cmd, rec, f, sum)
	switch {
	case refusal != nil:
		return f, refusal
	case ctx.Err() != nil:
		return f, prepareEnded(ctx)
	case isDiskFull(err):
		return f, hostDisk(err)
	case err != nil:
		return f, &terminalRefusal{failureBundleUnavailable, "the bundle could not be read from the deployment: " + cleanReason(err)}
	case n > hoststmt.ManagedMaxBundleBytes:
		return f, &terminalRefusal{failureBundleTooLarge, fmt.Sprintf("the bundle is larger than %d bytes", hoststmt.ManagedMaxBundleBytes)}
	case n != a.BundleBytes:
		return f, &terminalRefusal{failureBundleMismatch, "the bundle does not have the size that was signed"}
	case hex.EncodeToString(sum.Sum(nil)) != a.BundleSHA256:
		return f, &terminalRefusal{failureBundleMismatch, "the bundle does not have the digest that was signed"}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return f, hostDisk(err)
	}
	return f, nil
}

// readBundle reads the bundle of cmd into f and sum, and returns its size. A read
// that can pass the next time starts again from the first byte, until
// workspaceFetchLimit is over or nothing may be done for rec any more.
func (m *managedCommander) readBundle(ctx context.Context, cmd hoststmt.ManagedCommand, rec sandboxRecord, f *os.File, sum hash.Hash) (int64, *terminalRefusal, error) {
	limited, cancel := context.WithTimeout(ctx, workspaceFetchLimit)
	defer cancel()
	backoff := pollRetryMin
	for {
		n, err := m.bundle(limited, cmd.Command, io.MultiWriter(f, sum), cmd.WorkspacePrepare.BundleBytes+1)
		again, asked := passing(err)
		if !again {
			return n, nil, err
		}
		wait := max(backoff, min(asked, pollRetryMax))
		m.logf("could not read the bundle of %s: %s; trying again in %s", cmd.Command, cleanReason(err), wait)
		if !m.sleep(limited, wait) {
			return n, nil, err
		}
		if refusal := m.workspaceBlocked(ctx, rec); refusal != nil {
			return n, refusal, nil
		}
		backoff = min(2*backoff, pollRetryMax)
		sum.Reset()
		if err := f.Truncate(0); err != nil {
			return 0, hostDisk(err), nil
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, hostDisk(err), nil
		}
	}
}

// passing is whether a read of a bundle that failed with err can pass the next
// time, and the wait that the deployment asked for, or 0.
func passing(err error) (bool, time.Duration) {
	var status *controlroom.StatusError
	if errors.As(err, &status) {
		return status.Status == http.StatusTooManyRequests || status.Status >= 500, status.RetryAfter
	}
	return errors.Is(err, controlroom.ErrUnreachable), 0
}

// unnamedFile makes a file in dir that only its descriptor reaches.
func unnamedFile(dir string) (*os.File, error) {
	if err := hoststmt.EnsureDir(dir); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "bundle-")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// hostDisk is the failure for an error of this host's own disk.
func hostDisk(err error) *terminalRefusal {
	if isDiskFull(err) {
		return &terminalRefusal{failureDiskFull, "the disk of this host is full"}
	}
	return &terminalRefusal{failureBundleUnavailable, "the bundle could not be kept on this host: " + cleanReason(err)}
}

// workspaceGuest runs script in the guest of one sandbox, with in on its standard
// input and its standard output on out. The script gets guestWorkspace, commit and
// the object format of commit. What it prints and status, how it ended, are the
// guest's word. An error is of this host, or of out.
type workspaceGuest func(ctx context.Context, in io.Reader, out io.Writer, script, commit string) (status int, err error)

// workspaceGuest resolves the guest of rec, whose guest home on the host is home.
// It is for a hull that takes input of any size alone: see Config.report.
func (o sandboxOps) workspaceGuest(rec sandboxRecord, home string) (workspaceGuest, error) {
	rt, ok := o.rt.(brigruntime.Runtime)
	if !ok {
		return nil, errors.New("the runtime runs no command in a sandbox")
	}
	// With the user of the program, so that the files are the program's.
	spec, err := o.terminalSpec(rec, home)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, in io.Reader, out io.Writer, script, commit string) (int, error) {
		format := "sha1"
		if len(commit) == 64 {
			format = "sha256"
		}
		s := brigruntime.ExecSpec{Name: spec.Name, User: spec.User, Cwd: "/",
			Cmd: []string{"sh", "-c", script, "sh", guestWorkspace, commit, format}}
		s.Relay = func(argv, env []string) (int, error) { return feedGuest(ctx, argv, env, in, out) }
		return rt.Attach(s)
	}, nil
}

// feedGuest runs argv, a hull exec, with env, in on its standard input and its
// standard output on out, and returns its status. What it writes to standard error
// is dropped. ctx ends it as runInto does.
func feedGuest(ctx context.Context, argv, env []string, in io.Reader, out io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout = env, in, out
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = execEndDelay
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		err = nil
	}
	if err != nil {
		return 0, err
	}
	return cmd.ProcessState.ExitCode(), nil
}

// shortOutput keeps the first bytes written to it, more than a right answer has,
// and drops the rest: a guest can print without end.
type shortOutput []byte

func (o *shortOutput) Write(p []byte) (int, error) {
	*o = append(*o, p[:min(len(p), 128-len(*o))]...)
	return len(p), nil
}

// workspaceScript runs in the guest. It takes the bundle on standard input, unpacks
// it in a new repository at $1 and checks $2 out there. It prints the commit it
// ended on, or ends with guestDiskFull or another status.
//
// The new repository starts from no template, and git is given no variable and no
// config but what is here. So no hook, no fsmonitor, no filter or credential helper
// can run that the image or somebody in the guest set up, and none that the
// repository names: a bundle carries neither config nor hooks, and an attribute
// alone names no program. No submodule is fetched, and no transport is allowed.
// Git itself refuses a name with .. or .git in it, and does not write through a
// link of the checkout.
//
// mkdir fails on whatever is there already, a link too, so git never runs in a
// repository that somebody else made. Git says of some failed writes only that they
// failed, so a full disk is looked for once more. A checkout that cannot write a
// file says so, leaves it short, goes on and exits 0, so an error line counts as a
// failure whatever the status.
const workspaceScript = `dir=$1 commit=$2 format=$3
git() {
	env -i PATH="$PATH" LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
		git --no-pager -C "$dir" -c core.hooksPath=/dev/null -c core.fsmonitor= -c credential.helper= \
		-c submodule.recurse=false -c protocol.allow=never "$@"
}
take() { cat >"$dir/.git/bundle"; }
step() {
	why=$("$@" 2>&1 >/dev/null) && case "
$why" in *"
error: "*) ;; *) return ;; esac
	status=1
	case $why in *'No space left on device'*|*'Disk quota exceeded'*|*'unable to write file'*) status=28 ;; esac
	[ ! -d "$dir/.git" ] || head -c 1048576 /dev/zero 2>/dev/null >"$dir/.git/space" || status=28
	rm -rf "$dir"
	exit $status
}
mkdir -p "${dir%/*}" && mkdir "$dir" || exit 1
step git init -q --template= --object-format="$format"
step take
step git bundle unbundle "$dir/.git/bundle"
step rm "$dir/.git/bundle"
step git checkout -q --detach --no-recurse-submodules "$commit" --
printf 'head %s\n' "$(git rev-parse --verify HEAD)"`
