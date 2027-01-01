// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"

	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

// A person who may type in a terminal can ask for the diff of its workspace. Git
// makes it in the guest, against the commit that the deployment signed. To this
// host it is bytes of the guest: they are counted, held in memory and sent to the
// browser that asked, and are in no file, log line or report.

// maxDiffBytes is the most that a diff may have.
const maxDiffBytes = 5 << 20

var errDiffTooLarge = errors.New("the diff is too large")

// linkDiff is the one diff that a session makes or sends. It is the session's
// until the guest's command is over and the last part is sent or dropped, also
// when its browser is gone. So a session never has more than one command in the
// guest for it, nor holds more than one diff.
type linkDiff struct {
	v   *terminalView
	end context.CancelFunc
	// made is set once parts, of count parts at first, or failure is there.
	made    bool
	parts   [][]byte
	count   int
	failure uint8
}

// requestDiffLocked has the diff made for v, or refused when there is one
// already. While the managed gate is closed the request waits, as input does, and
// has the session's place. It ends with v, so no longer than the last grant of v.
func (l *terminalLink) requestDiffLocked(v *terminalView) {
	if l.diff != nil {
		v.busy++
		return
	}
	ctx, end := context.WithCancel(l.ctx)
	d := &linkDiff{v: v, end: end}
	l.diff = d
	l.wg.Go(func() {
		defer end()
		for !l.host.open() && sleepCtx(ctx, l.pace.tick) {
		}
		if ctx.Err() != nil {
			// Nobody waits for it any more, so the runtime is asked nothing.
			l.mu.Lock()
			defer l.mu.Unlock()
			l.diff = nil
			return
		}
		// The time that git gets starts here.
		ctx, stop := context.WithTimeout(ctx, l.pace.diff)
		defer stop()
		parts, failure := l.host.diff(ctx, l.sandbox, l.boot)
		l.mu.Lock()
		defer l.mu.Unlock()
		if v.over {
			l.diff = nil
			return
		}
		d.made, d.parts, d.count, d.failure = true, parts, len(parts), failure
		l.wakeWriterLocked()
	})
}

// dropDiffLocked ends the diff of v, which is over. While it is being made, the
// goroutine that waits for the guest gives its place free.
func (l *terminalLink) dropDiffLocked(v *terminalView) {
	if l.diff == nil || l.diff.v != v {
		return
	}
	l.diff.end()
	if l.diff.made {
		l.diff = nil
	}
}

// nextDiffLocked is the next frame of the diff, or false when it has none now.
func (l *terminalLink) nextDiffLocked() (viewFrame, bool) {
	d := l.diff
	if d == nil || !d.made {
		return viewFrame{}, false
	}
	f := viewFrame{v: d.v, gen: d.v.gen}
	if d.failure != 0 {
		l.diff = nil
		f.payload = termwire.DiffFailed{Reason: d.failure}
		return f, true
	}
	f.payload = termwire.Diff{Index: uint16(d.count - len(d.parts)), Count: uint16(d.count), Data: d.parts[0]}
	d.parts[0] = nil
	if d.parts = d.parts[1:]; len(d.parts) == 0 {
		l.diff = nil
	}
	return f, true
}

// workspaceDiff is terminalHost.diff. It takes the commit from this host's record
// of the boot. A sandbox that is not that boot any more is asked nothing.
func (m *managedCommander) workspaceDiff(ctx context.Context, sandbox, boot string) ([][]byte, uint8) {
	failed := func(why string) ([][]byte, uint8) {
		if ctx.Err() != context.Canceled {
			m.logf("no diff of the workspace of %s: %s", sandbox, why)
		}
		return nil, termwire.DiffGitFailed
	}
	rec, ok, err := m.records.read(sandbox)
	switch {
	case err != nil:
		return failed("the sandbox record could not be read: " + cleanReason(err))
	case !ok || rec.BootID != boot || rec.Workspace == nil || !rec.Workspace.Ready:
		return nil, termwire.DiffNoRepository
	case m.workspace == nil:
		return failed("this host runs no git in a sandbox")
	}
	if refusal := m.workspaceBlocked(ctx, rec); refusal != nil {
		return failed(refusal.detail)
	}
	guest, err := m.workspace(rec, m.homes.path(sandbox))
	if err != nil {
		return failed("the sandbox could not be resolved: " + cleanReason(err))
	}
	// A diff that is too large ends the command, which would otherwise wait for
	// somebody to read the rest.
	gctx, stop := context.WithCancel(ctx)
	defer stop()
	out := diffOutput{stop: stop}
	status, err := guest(gctx, nil, &out, diffScript, rec.Workspace.Commit)
	switch {
	case out.over:
		return nil, termwire.DiffTooLarge
	case ctx.Err() != nil:
		return failed("git in the sandbox did not end in time")
	case err != nil:
		return failed("the runtime could not run git in the sandbox: " + cleanReason(err))
	case status != 0:
		return failed("git failed in the sandbox")
	case len(out.parts) == 0:
		// No change is one empty part.
		return [][]byte{nil}, 0
	}
	return out.parts, 0
}

// diffOutput keeps what is written to it in parts of viewPart, up to maxDiffBytes.
// What goes past that ends the command and drops the whole.
type diffOutput struct {
	parts [][]byte
	size  int
	over  bool
	stop  func()
}

func (o *diffOutput) Write(p []byte) (int, error) {
	if o.over || len(p) > maxDiffBytes-o.size {
		o.over, o.parts = true, nil
		o.stop()
		return 0, errDiffTooLarge
	}
	o.size += len(p)
	for rest := p; len(rest) > 0; {
		last := len(o.parts) - 1
		if last < 0 || len(o.parts[last]) == viewPart {
			o.parts = append(o.parts, make([]byte, 0, viewPart))
			continue
		}
		n := min(len(rest), viewPart-len(o.parts[last]))
		o.parts[last] = append(o.parts[last], rest[:n]...)
		rest = rest[n:]
	}
	return len(p), nil
}

// diffScript runs in the guest. It prints the difference between the commit $2 and
// the files that are in $1 now, and changes nothing below $1.
//
// The program has had the repository in $1 since the prepare, so its config, hooks,
// attributes in .git, HEAD, index, grafts and replace refs can be anything. Git
// therefore gets a repository of its own, made here from no template, and takes the
// objects of $1 alone. What it writes goes to its own: an index with the files of
// the commit, and those that are new and not ignored. With no config that somebody
// else wrote, an attribute names no filter, textconv or diff
// program that exists. A repository inside of $1 is not looked into, as git would
// run in it with its config.
//
// A new file goes into the index as an empty one, so the diff reads it from $1. It
// is not given to git add: a recent one reads .gitmodules, which can hold a line
// that ends it, and takes a repository without a commit, which then ends the diff.
// Only the new repositories are, which ls-files prints with a slash at the end. add
// ends with 1 when it leaves one out, as it does without a commit, and with more
// when it fails. ls-files quotes a path with a newline, and what reads it here
// takes the quotes. The signal that ends the script ends the git that runs, and the
// directory goes with it.
//
// This does not hold against the guest itself. Its root can replace git, sh and
// the objects, and run or print what it likes. All of that stays in the guest, and
// this host takes the output for nothing but bytes.
const diffScript = `dir=$1 commit=$2 format=$3 tmp= pid= in=/dev/null
git() {
	exec env -i PATH="$PATH" LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_LITERAL_PATHSPECS=1 \
		GIT_DIR="$tmp/git" GIT_WORK_TREE="$dir" \
		GIT_OBJECT_DIRECTORY="$tmp/git/objects" GIT_ALTERNATE_OBJECT_DIRECTORIES="$dir/.git/objects" \
		git --no-pager -C "$dir" -c core.hooksPath=/dev/null -c core.fsmonitor= -c protocol.allow=never "$@"
}
run() {
	git "$@" <"$in" &
	pid=$!
	wait $pid
}
trap 'rm -rf "$tmp"' EXIT
trap 'kill $pid; exit 1' HUP INT TERM
tmp=$(mktemp -d "${TMPDIR:-/tmp}/brig-diff.XXXXXX") || exit 1
run init -q --template= --object-format="$format" >/dev/null || exit 1
run read-tree "$commit" || exit 1
run hash-object --stdin >"$tmp/empty" || exit 1
read -r empty <"$tmp/empty" || exit 1
run ls-files --others --exclude-standard >"$tmp/new" || exit 1
sed -e '/\/"\{0,1\}$/d' -e "s/^/100644 $empty 0	/" "$tmp/new" >"$tmp/files" || exit 1
sed -n '/\/"\{0,1\}$/p' "$tmp/new" >"$tmp/repositories" || exit 1
in=$tmp/files
run update-index --index-info || exit 1
in=/dev/null
if [ -s "$tmp/repositories" ]; then
	run add --ignore-errors --pathspec-from-file="$tmp/repositories"
	[ $? -le 1 ] || exit 1
fi
run diff --no-ext-diff --no-textconv --no-color --ignore-submodules=dirty --find-renames --full-index "$commit" --`
