// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/termwire"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// diffEnv is a workspaceEnv whose agent has a relay, so that a browser can ask for
// the diff.
type diffEnv struct {
	*workspaceEnv
	link *linkEnv
}

func newDiffEnv(t *testing.T) *diffEnv {
	t.Helper()
	w := newWorkspaceEnv(t)
	x := &diffEnv{workspaceEnv: w, link: linkEnvOn(t, w.termEnv)}
	x.mr.room.pollWant = `{"wait_s":25,"capabilities":["sandbox_policy","terminal_v1","terminal_transport_v1","workspace_v1"]}`
	return x
}

// attached is an agent whose workspace is ready and whose program runs, with a
// writer.
func (x *diffEnv) attached(t *testing.T) (b *browser, conn *hostConn, stop func()) {
	t.Helper()
	stop = x.link.runAgent(t)
	b, conn = x.attachedTo(t)
	return b, conn, stop
}

// attachedTo is attached for an agent that runs.
func (x *diffEnv) attachedTo(t *testing.T) (b *browser, conn *hostConn) {
	t.Helper()
	x.deliver(x.prepare("p1", x.args()))
	if !waitFor(t, func() bool { return x.hasResult(cid("p1")) }) {
		t.Fatalf("the prepare was not answered\n%s", x.out)
	}
	x.checkReady(t, managedPayload(t, x.resultFor(t, cid("p1"))))
	x.deliver(x.startAt("s1", x.commit))
	conn = x.link.relay.conn(t, 1)
	b = x.link.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	return b, conn
}

// answers are the diffs that b got so far, each whole, and the failures.
func (b *browser) answers() (diffs []string, failures []uint8) {
	b.t.Helper()
	b.look()
	var parts []byte
	next := 0
	for _, f := range b.seen {
		switch p := f.payload.(type) {
		case termwire.Diff:
			if int(p.Index) != next || f.Position != 0 {
				b.t.Fatalf("part %d of %d at %d came, want part %d", p.Index, p.Count, f.Position, next)
			}
			parts, next = append(parts, p.Data...), next+1
			if p.Index+1 == p.Count {
				diffs, parts, next = append(diffs, string(parts)), nil, 0
			}
		case termwire.DiffFailed:
			failures = append(failures, p.Reason)
		}
	}
	return diffs, failures
}

// diff asks for a diff, and returns it or why there is none.
func (b *browser) diff() (string, uint8) {
	b.t.Helper()
	diffs, failures := b.answers()
	b.send(1, 0, termwire.DiffRequest{})
	var d []string
	var f []uint8
	if !waitFor(b.t, func() bool { d, f = b.answers(); return len(d)+len(f) > len(diffs)+len(failures) }) {
		b.t.Fatalf("the diff was not answered; closed %v\n%s", b.conn.told("closed", b.id), b.x.out)
	}
	if len(d) > len(diffs) {
		return d[len(diffs)], 0
	}
	return "", f[len(failures)]
}

// hangs has the git of the guest hang, and returns what waits until it does and
// gives its process.
func (x *diffEnv) hangs(t *testing.T) (reached func() int) {
	t.Helper()
	at := x.root + "/reached"
	x.guestGit(t, `echo $$ >'`+at+`.new'; mv '`+at+`.new' '`+at+`'; exec sleep 60`)
	return func() (pid int) {
		t.Helper()
		if !waitFor(t, func() bool {
			b, _ := os.ReadFile(at)
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			return pid > 0
		}) {
			t.Fatalf("the guest was not asked\n%s", x.out)
		}
		return pid
	}
}

func gone(t *testing.T, pid int) bool {
	t.Helper()
	return waitFor(t, func() bool { return syscall.Kill(pid, 0) != nil })
}

// The diff is what git says between the signed commit and the files that are there,
// also where the program made a commit of its own since. It has the new files and
// leaves the ignored ones out, and the repository of the person stays as it was.
func TestWorkspaceDiff(t *testing.T) {
	x := newDiffEnv(t)
	b, _, stop := x.attached(t)
	if got, why := b.diff(); got != "" || why != 0 {
		t.Errorf("without a change the diff is %q (%d)", got, why)
	}
	if f := b.seen[b.place(termwire.TypeDiff)].payload.(termwire.Diff); f.Count != 1 {
		t.Errorf("without a change it has %d parts, want one", f.Count)
	}

	ws := x.workspace()
	x.file(t, ws+"/README", "changed by the program\n")
	x.inRepo(t, ws, nil, "commit", "-qam", "two")
	x.file(t, ws+"/.gitignore", "*.log\n")
	x.file(t, ws+"/build.log", "ignored\n")
	x.file(t, ws+"/dir/new", "a new file")
	x.file(t, ws+"/binary", "\x00\x01")
	x.inRepo(t, ws, nil, "add", "dir")
	if err := os.Remove(ws + "/.husky/post-checkout"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ws+"/README", 0o600); err != nil {
		t.Fatal(err)
	}
	x.dir(t, ws+"/unborn")
	x.inRepo(t, ws+"/unborn", nil, "init", "-q")
	hook := "#!/bin/sh\n" + x.tells("husky")
	id := func(content string) string { return x.inRepo(t, ws, []byte(content), "hash-object", "--stdin") }
	none := strings.Repeat("0", 40)
	want := "diff --git a/.gitignore b/.gitignore\nnew file mode 100755\nindex " + none + ".." + id("*.log\n") +
		"\n--- /dev/null\n+++ b/.gitignore\n@@ -0,0 +1 @@\n+*.log\n" +
		"diff --git a/.husky/post-checkout b/.husky/post-checkout\ndeleted file mode 100755\nindex " + id(hook) + ".." + none +
		"\n--- a/.husky/post-checkout\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-#!/bin/sh\n-" + x.tells("husky") + "\n\\ No newline at end of file\n" +
		"diff --git a/README b/README\nold mode 100755\nnew mode 100644\nindex " + id(workspaceMark+"\n") + ".." + id("changed by the program\n") +
		"\n--- a/README\n+++ b/README\n@@ -1 +1 @@\n-" + workspaceMark + "\n+changed by the program\n" +
		"diff --git a/binary b/binary\nnew file mode 100755\nindex " + none + ".." + id("\x00\x01") + "\nBinary files /dev/null and b/binary differ\n" +
		"diff --git a/dir/new b/dir/new\nnew file mode 100755\nindex " + none + ".." + id("a new file") +
		"\n--- /dev/null\n+++ b/dir/new\n@@ -0,0 +1 @@\n+a new file\n\\ No newline at end of file\n"
	before := repositoryFiles(t, ws+"/.git")
	if got, why := b.diff(); got != want {
		t.Errorf("the diff is (%d)\n%s\nwant\n%s", why, got, want)
	}
	if after := repositoryFiles(t, ws+"/.git"); !slices.Equal(after, before) {
		t.Errorf("the diff changed the repository from\n%q\nto\n%q", before, after)
	}

	// One of several parts.
	x.file(t, ws+"/binary", strings.Repeat("m4rk-of-the-file\n", 10_000))
	big, why := b.diff()
	if want := "\n+" + strings.Repeat("m4rk-of-the-file\n+", 9_999) + "m4rk-of-the-file\ndiff --git a/dir/new"; why != 0 || !strings.Contains(big, want) {
		t.Errorf("a diff of %d bytes (%d) does not hold the new file whole", len(big), why)
	}
	stop()
	for _, mark := range []string{workspaceMark, "changed by the program", "m4rk-of-the-file"} {
		if left := filesWith(t, x.stateDir, mark); len(left) != 0 || strings.Contains(x.out.String(), mark) {
			t.Errorf("the host keeps %q in %v or in its log", mark, left)
		}
	}
}

// repositoryFiles are the files below dir, each with its size and time.
func repositoryFiles(t *testing.T, dir string) (files []string) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err == nil {
			files = append(files, fmt.Sprint(path, fi.Mode(), fi.Size(), fi.ModTime()))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// The program names whatever git runs, in the repository and in one inside of it,
// after the prepare. A plain diff runs it and the one of the host does not, in the
// guest either.
func TestWorkspaceDiffRunsNothingOfTheRepository(t *testing.T) {
	x := newDiffEnv(t)
	b, _, _ := x.attached(t)
	ws := x.workspace()
	configure := func(dir, as string) {
		for name, value := range map[string]string{
			"core.fsmonitor":       x.tells(as+"-fsmonitor") + "; false",
			"core.pager":           x.tells(as+"-pager") + "; cat",
			"pager.diff":           x.tells(as+"-pager") + "; cat",
			"diff.external":        x.tells(as + "-external"),
			"diff.evil.command":    x.tells(as + "-command"),
			"diff.evil.textconv":   x.tells(as+"-textconv") + "; cat",
			"filter.evil.clean":    x.tells(as+"-clean") + "; cat",
			"filter.evil.smudge":   x.tells(as+"-smudge") + "; cat",
			"filter.evil.required": "true",
			"core.hooksPath":       x.root + "/hooks",
		} {
			x.inRepo(t, dir, nil, "config", name, value)
		}
	}
	x.file(t, ws+"/README", "changed by the program\n")
	// The submodule of the commit, and one that is new.
	for _, dir := range []string{ws + "/sub", ws + "/other"} {
		x.dir(t, dir)
		x.inRepo(t, dir, nil, "init", "-q")
		x.file(t, dir+"/file", "one\n")
		x.inRepo(t, dir, nil, "add", ".")
		x.inRepo(t, dir, nil, "commit", "-qm", "one")
		x.file(t, dir+"/file", "two\n")
		x.file(t, dir+"/.gitattributes", "* filter=evil diff=evil\n")
		configure(dir, "inner")
	}
	// Each of these would make the diff another one.
	other := x.inRepo(t, ws, nil, "commit-tree", "-m", "other", x.inRepo(t, ws, []byte{}, "hash-object", "-t", "tree", "-w", "--stdin"))
	x.inRepo(t, ws, nil, "replace", x.commit, other)
	x.inRepo(t, ws, nil, "-c", "core.fsmonitor=", "update-index", "--assume-unchanged", "README")
	x.inRepo(t, ws, nil, "update-ref", "HEAD", other)
	x.file(t, ws+"/.git/info/attributes", "* -diff\n")

	configure(ws, "own")

	got, why := b.diff()
	if why != 0 || !strings.Contains(got, "-"+workspaceMark+"\n+changed by the program\n") || strings.Contains(got, "+two") ||
		strings.Count(got, "\n+Subproject commit ") != 2 {
		t.Errorf("the diff is (%d)\n%s", why, got)
	}
	left, err := os.ReadDir(x.canary)
	if err != nil || len(left) != 0 {
		t.Errorf("the diff ran %v (%v)", left, err)
	}

	// All of it does run for a git that nobody stops, but the pager, which takes a
	// terminal.
	x.inRepo(t, ws, nil, "replace", "-d", x.commit)
	if err := os.Remove(ws + "/.git/info/attributes"); err != nil {
		t.Fatal(err)
	}
	x.inRepo(t, ws, nil, "-c", "core.fsmonitor=", "update-index", "--no-assume-unchanged", "README")
	// Without the update command in it, for which git refuses the file.
	x.file(t, ws+"/.gitmodules", "")
	for _, without := range []string{"", "diff.evil.command", "diff.external"} {
		if without != "" {
			x.inRepo(t, ws, nil, "config", "--unset", without)
		}
		cmd := exec.Command(x.git, "-C", ws, "diff", x.commit)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("a plain diff without %q: %v: %s", without, err, out)
		}
	}
	for _, what := range []string{"own-fsmonitor", "own-external", "own-command", "own-textconv", "own-clean", "own-smudge", "inner-fsmonitor"} {
		if err := os.Remove(filepath.Join(x.canary, what)); err != nil {
			t.Errorf("a plain git did not run %s", what)
		}
	}
	if err := os.RemoveAll(x.canary); err != nil {
		t.Fatal(err)
	}
	x.dir(t, x.canary)
}

// Why there is no diff, in the words of the format. The terminal goes on, and the
// next diff can be asked for.
func TestWorkspaceDiffFailures(t *testing.T) {
	const words = "words-of-the-guest"
	for name, tc := range map[string]struct {
		arrange func(*testing.T, *diffEnv)
		want    uint8
		log     string
	}{
		"too large": {func(t *testing.T, x *diffEnv) {
			x.file(t, x.workspace()+"/big", strings.Repeat(strings.Repeat("x", 1023)+"\n", 5<<10))
		}, termwire.DiffTooLarge, ""},
		"output without end": {func(t *testing.T, x *diffEnv) { x.guestGit(t, `case "$*" in *' diff '*) exec yes `+words+` ;; esac`) }, termwire.DiffTooLarge, ""},
		"git fails": {func(t *testing.T, x *diffEnv) {
			x.guestGit(t, `case "$*" in *' diff '*) echo `+words+`; exit 1 ;; esac`)
		}, termwire.DiffGitFailed, "git failed in the sandbox"},
		"add fails": {func(t *testing.T, x *diffEnv) {
			x.dir(t, x.workspace()+"/inner")
			x.inRepo(t, x.workspace()+"/inner", nil, "init", "-q")
			x.guestGit(t, `case "$*" in *' add '*) exit 128 ;; esac`)
		}, termwire.DiffGitFailed, "git failed in the sandbox"},
		"the new files cannot be listed": {func(t *testing.T, x *diffEnv) {
			x.guestGit(t, `case "$*" in *' ls-files '*) exit 128 ;; esac`)
		}, termwire.DiffGitFailed, "git failed in the sandbox"},
		"the new files cannot be entered": {func(t *testing.T, x *diffEnv) {
			x.guestGit(t, `case "$*" in *' update-index '*) exit 128 ;; esac`)
		}, termwire.DiffGitFailed, "git failed in the sandbox"},
		"the repository is gone": {func(t *testing.T, x *diffEnv) {
			if err := os.RemoveAll(x.workspace() + "/.git"); err != nil {
				t.Fatal(err)
			}
		}, termwire.DiffGitFailed, "git failed in the sandbox"},
		"a hang": {func(t *testing.T, x *diffEnv) { x.hangs(t) }, termwire.DiffGitFailed, "did not end in time"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newDiffEnv(t)
			if name == "a hang" {
				x.cfg.terminalPace.diff = 3 * time.Second
			}
			b, _, _ := x.attached(t)
			tc.arrange(t, x)
			if got, why := b.diff(); why != tc.want || got != "" {
				t.Errorf("answered %d with %d bytes, want %d", why, len(got), tc.want)
			}
			if tc.log != "" && !x.logged(tc.log) || strings.Contains(x.out.String(), words) {
				t.Errorf("the log is\n%s\nwant %q and no words of the guest", x.out, tc.log)
			}
			b.acked(b.typed(1, "still\n"))
			b.sees("got still")
		})
	}
}

// There is a diff only of a workspace that this boot was given, and only while the
// sandbox is that boot. Otherwise nothing is run under its name.
func TestWorkspaceDiffAsksNoOtherSandbox(t *testing.T) {
	x := newWorkspaceEnv(t)
	log := &termAnswers{}
	m := x.workspaceCommander(t, log)
	x.checkReady(t, answerTo(t, m, log, x.prepare("p1", x.args())))
	ready, _, err := x.record()
	if err != nil {
		t.Fatal(err)
	}
	execs := len(x.execs())
	workspace := func(w *workspaceRecord) func(*managedCommander) {
		return func(*managedCommander) {
			rec := ready
			rec.Workspace = w
			x.writeRecord(t, rec)
		}
	}
	boot := x.boots[managedSandbox]
	for name, tc := range map[string]struct {
		change func(*managedCommander)
		boot   string
		want   uint8
	}{
		"no workspace":         {workspace(nil), testBootID, termwire.DiffNoRepository},
		"one that is not made": {workspace(&workspaceRecord{Commit: x.commit}), testBootID, termwire.DiffNoRepository},
		"one that failed":      {workspace(&workspaceRecord{Commit: x.commit, Failure: failureDiskFull}), testBootID, termwire.DiffNoRepository},
		"another boot asks":    {func(*managedCommander) {}, strings.Repeat("0", 32), termwire.DiffNoRepository},
		"another boot runs": {func(*managedCommander) { x.boots[managedSandbox] = bootInfo{BootedAt: x.clock.now().Add(time.Hour)} },
			testBootID, termwire.DiffGitFailed},
		"stopped":            {func(*managedCommander) { x.rt.set(managedSandbox, stateStopped) }, testBootID, termwire.DiffGitFailed},
		"a closed gate":      {func(m *managedCommander) { m.permitted = func() bool { return false } }, testBootID, termwire.DiffGitFailed},
		"a hull that cannot": {func(m *managedCommander) { m.workspace = nil }, testBootID, termwire.DiffGitFailed},
	} {
		t.Run(name, func(t *testing.T) {
			m := x.workspaceCommander(t, log)
			tc.change(m)
			parts, why := m.workspaceDiff(t.Context(), managedSandbox, tc.boot)
			if why != tc.want || parts != nil || len(x.execs()) != execs {
				t.Errorf("answered %d with %d parts and the guest asked %d times more, want %d", why, len(parts), len(x.execs())-execs, tc.want)
			}
			x.writeRecord(t, ready)
			x.boots[managedSandbox] = boot
			x.rt.set(managedSandbox, stateRunning)
		})
	}
	if parts, why := m.workspaceDiff(t.Context(), managedSandbox, testBootID); why != 0 || len(parts) != 1 || len(x.execs()) != execs+1 {
		t.Errorf("in the end the diff is %q (%d)", parts, why)
	}
}

// A reader may not ask, and nothing is run for it.
func TestWorkspaceDiffNeedsAWriteGrant(t *testing.T) {
	x := newDiffEnv(t)
	b, conn, _ := x.attached(t)
	execs := len(x.execs())
	r := x.link.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	r.sees("ready")
	r.send(1, 0, termwire.DiffRequest{})
	conn.closed(t, r.id, "not_writer")
	b.acked(b.typed(1, "still\n"))
	if n := len(x.execs()); n != execs {
		t.Errorf("the guest was asked %d times for a reader", n-execs)
	}
}

// A session makes one diff at a time, whoever asks. A diff ends with the attachment
// that asked, and until its command in the guest is over it has its place.
func TestWorkspaceDiffIsOneAtATime(t *testing.T) {
	for name, end := range map[string]func(x *diffEnv, b *browser){
		"its browser goes": func(_ *diffEnv, b *browser) { b.conn.text(map[string]any{"type": "detach", "attachment": b.id}) },
		"its grant ends":   func(x *diffEnv, _ *browser) { x.clock.add(2 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			x := newDiffEnv(t)
			b, conn, _ := x.attached(t)
			reached := x.hangs(t)
			b.send(1, 0, termwire.DiffRequest{})
			pid := reached()
			execs := len(x.execs())
			for range 2 {
				if _, why := b.diff(); why != termwire.DiffBusy {
					t.Errorf("a second diff is answered %d, want busy", why)
				}
			}
			b.acked(b.typed(1, "meanwhile\n"))
			b.sees("got meanwhile")
			if n := len(x.execs()); n != execs {
				t.Errorf("the guest was asked %d times more", n-execs)
			}
			end(x, b)
			if !gone(t, pid) {
				t.Error("git runs on in the guest")
			}
			x.guestGit(t, "")
			c := x.link.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
			if !waitFor(t, func() bool { _, why := c.diff(); return why == 0 }) {
				t.Errorf("the next writer gets no diff\n%s", x.out)
			}
		})
	}
}

// A request that comes while the managed gate is closed waits for it, as input does,
// and asks neither the runtime nor the guest. It has the session's place meanwhile,
// and gives it free when its browser goes.
func TestWorkspaceDiffWaitsForTheGate(t *testing.T) {
	x := newDiffEnv(t)
	log := &termAnswers{}
	m, gate := x.workspaceCommander(t, log), &atomic.Bool{}
	gate.Store(true)
	m.permitted = gate.Load
	var listed atomic.Int32
	list := m.list
	m.list = func() ([]brigruntime.Instance, error) { listed.Add(1); return list() }
	x.checkReady(t, answerTo(t, m, log, x.prepare("p1", x.args())))
	conn := x.link.served(t, m, log)
	b := x.link.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	x.file(t, x.workspace()+"/new", "new\n")
	execs := len(x.execs())

	gate.Store(false)
	b.send(1, 0, termwire.DiffRequest{})
	b.send(1, 0, termwire.DiffRequest{})
	x.link.turnedAway(t, conn, 10, 7)
	if diffs, failures := b.answers(); len(diffs)+len(failures) != 0 || len(x.execs()) != execs {
		t.Errorf("while the gate was closed the browser got %q %d, and the guest was asked %d times", diffs, failures, len(x.execs())-execs)
	}
	gate.Store(true)
	var diffs []string
	var failures []uint8
	if !waitFor(t, func() bool { diffs, failures = b.answers(); return len(diffs)+len(failures) == 2 }) ||
		len(diffs) != 1 || !strings.Contains(diffs[0], "\n+new\n") || !slices.Equal(failures, []uint8{termwire.DiffBusy}) {
		t.Fatalf("once it opened the browser got %q %d, want one diff and busy\n%s", diffs, failures, x.out)
	}

	execs = len(x.execs())
	gate.Store(false)
	before := listed.Load()
	b.send(1, 0, termwire.DiffRequest{})
	x.link.turnedAway(t, conn, 20, 7)
	conn.text(map[string]any{"type": "detach", "attachment": b.id})
	// The host has taken the detach once it answers what came after it, and its
	// place is free once the request has seen that.
	x.link.turnedAway(t, conn, 30, 7)
	x.terms.links.mu.Lock()
	l := x.terms.links.open[testBootID]
	x.terms.links.mu.Unlock()
	if !waitFor(t, func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.diff == nil }) {
		t.Error("the request of a browser that is gone keeps its place")
	}
	if n := listed.Load() - before; n != 0 {
		t.Errorf("the runtime was asked %d times while the gate was closed", n)
	}
	gate.Store(true)
	c := x.link.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
	if !waitFor(t, func() bool { _, why := c.diff(); return why == 0 }) {
		t.Errorf("the next writer gets no diff\n%s", x.out)
	}
	if n := len(x.execs()) - execs; n != 1 {
		t.Errorf("the guest was asked %d times, want once, for the browser that is there", n)
	}
}

// A diff of a writer that another one took over from goes to nobody, and has its
// place until its command is over, however long that takes to end.
func TestWorkspaceDiffOfAnEarlierWriter(t *testing.T) {
	x := newDiffEnv(t)
	reached, release := make(chan struct{}), make(chan struct{})
	freed := sync.OnceFunc(func() { close(release) })
	resolve := x.cfg.contain.workspace
	x.cfg.contain.workspace = func(rec sandboxRecord, home string) (workspaceGuest, error) {
		guest, err := resolve(rec, home)
		return func(ctx context.Context, in io.Reader, out io.Writer, script, commit string) (int, error) {
			if script == diffScript {
				select {
				case <-reached:
				default:
					close(reached)
					<-release
				}
			}
			return guest(ctx, in, out, script, commit)
		}, err
	}
	b, conn, _ := x.attached(t)
	defer freed()
	b.send(1, 0, termwire.DiffRequest{})
	<-reached
	c := x.link.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
	conn.closed(t, b.id, "superseded")
	if _, why := c.diff(); why != termwire.DiffBusy {
		t.Errorf("while the first command runs the next writer is answered %d, want busy", why)
	}
	freed()
	if !waitFor(t, func() bool { _, why := c.diff(); return why == 0 }) {
		t.Errorf("the next writer gets no diff\n%s", x.out)
	}
	if diffs, failures := b.answers(); len(diffs)+len(failures) != 0 {
		t.Errorf("the earlier writer got %q %d", diffs, failures)
	}
}

// Whatever ends the boot, the connection or the agent ends the diff in the guest,
// and waits for none.
func TestWorkspaceDiffEndsWithWhatItIsFor(t *testing.T) {
	names := []string{"refusal", "the agent stops", "the connection breaks"}
	for name := range endings {
		names = append(names, name)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			x := newDiffEnv(t)
			came := x.watchOps()
			run, cancel := x.start(t)
			defer cancel()
			b, conn := x.attachedTo(t)
			reached := x.hangs(t)
			b.send(1, 0, termwire.DiffRequest{})
			pid := reached()
			began := time.Now()
			switch name {
			case "the agent stops":
				cancel()
				_ = ended(t, run)
			case "the connection breaks":
				conn.Close()
			default:
				x.link.ending(t, name)
				if name != "refusal" {
					select {
					case <-came:
					case <-time.After(10 * time.Second):
						t.Fatalf("the sandbox was not stopped\n%s", x.out)
					}
				}
			}
			if !gone(t, pid) {
				t.Error("git runs on in the guest")
			}
			// The git that hangs would run for a minute.
			if d := time.Since(began); d > 8*time.Second {
				t.Errorf("the end took %v", d)
			}
			if diffs, failures := b.answers(); len(diffs)+len(failures) != 0 {
				t.Errorf("the browser got %q %d", diffs, failures)
			}
		})
	}
}

// Whatever a new file is named, it is in the diff with what it holds, also where
// it takes the place of a directory of the commit or the other way around. None
// is taken for a pattern.
func TestWorkspaceDiffOfNewNames(t *testing.T) {
	x := newDiffEnv(t)
	b, _, _ := x.attached(t)
	ws := x.workspace()
	names := map[string]string{
		"a space": `a/a space`, "a\nline\ttab": `"a/a\nline\ttab"`, `a "quote`: `"a/a \"quote"`, `"`: `"a/\""`, "é": `"a/\303\251"`,
		":(glob)*": `a/:(glob)*`, "*": `a/*`, "-n": `a/-n`, `back\slash`: `"a/back\\slash"`, " lead": `a/ lead`, "trail ": `a/trail `,
	}
	for name := range names {
		x.file(t, ws+"/"+name, "in "+strconv.Quote(name)+"\n")
	}
	x.file(t, ws+"/empty", "")
	// Git takes no such name into an index. It leaves the file out and goes on.
	x.file(t, ws+"/GIT~1/refused", "refused\n")
	inner := ws + "/:(no)"
	x.file(t, inner+"/file", "of a repository inside\n")
	x.inRepo(t, inner, nil, "init", "-q")
	x.inRepo(t, inner, nil, "add", ".")
	x.inRepo(t, inner, nil, "commit", "-qm", "one")
	if err := os.RemoveAll(ws + "/README"); err != nil {
		t.Fatal(err)
	}
	x.file(t, ws+"/README/inside", "inside\n")
	if err := os.RemoveAll(ws + "/.husky"); err != nil {
		t.Fatal(err)
	}
	x.file(t, ws+"/.husky", "a file now\n")
	got, why := b.diff()
	if why != 0 {
		t.Fatalf("no diff (%d)\n%s", why, x.out)
	}
	for name, quoted := range names {
		if !strings.Contains(got, "diff --git "+quoted+" ") || !strings.Contains(got, "\n+in "+strconv.Quote(name)+"\n") {
			t.Errorf("%q is not in the diff as %s", name, quoted)
		}
	}
	for _, want := range []string{
		"diff --git a/:(no) b/:(no)\nnew file mode 160000\n", "\n+Subproject commit " + x.inRepo(t, inner, nil, "rev-parse", "HEAD"),
		"diff --git a/empty b/empty\nnew file mode ", "diff --git a/README b/README\ndeleted file mode ", "\n+inside\n",
		"diff --git a/.husky b/.husky\nnew file mode ", "\n+a file now\n", "diff --git a/.husky/post-checkout b/.husky/post-checkout\ndeleted file mode ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the diff does not hold %q", want)
		}
	}
	if strings.Contains(got, "refused") {
		t.Error("a name that git refuses is in the diff now, and docs/cli-enterprise.md says that it is not")
	}
	if t.Failed() {
		t.Log(got)
	}
}

// A large diff comes whole beside a program that floods the terminal, and the
// output goes on after it. Whether output also comes between two parts depends on
// the room in the window of the browser: TestADiffTakesTurnsWithTheOutput has that.
func TestALargeDiffBesideAFlood(t *testing.T) {
	x := newDiffEnv(t)
	// Not before it is told to, or "ready" can be gone before the browser is there.
	x.runs(strings.Replace(flood, "; exec", "; read -r go; exec", 1))
	b, _, _ := x.attached(t)
	b.typed(1, "go\n")
	b.sees("0123456789")
	line := strings.Repeat("y", 1023) + "\n"
	x.file(t, x.workspace()+"/big", strings.Repeat(line, 4<<10))
	var diffs []string
	b.send(1, 0, termwire.DiffRequest{})
	if !waitFor(t, func() bool {
		diffs, _ = b.answers()
		b.ack()
		return len(diffs) == 1
	}) || strings.Count(diffs[0], "\n+"+line[:1023]) != 4<<10 {
		t.Fatalf("the diff did not come whole\n%s", x.out)
	}
	if at := b.next; !waitFor(t, func() bool { b.look(); b.ack(); return b.next > at+2*viewWindow }) {
		t.Errorf("the output stopped after the diff\n%s", x.out)
	}
}

// The frames of a diff and those of the output take turns, whoever they are for,
// and an answer goes before both.
func TestADiffTakesTurnsWithTheOutput(t *testing.T) {
	v, w := &terminalView{id: "v", resumed: true, placed: true, gen: 1, aliveAt: time.Now()}, &terminalView{id: "w", resumed: true, placed: true, gen: 1, aliveAt: time.Now()}
	l := &terminalLink{pace: terminalPace{}.resolved(), cur: generation{n: 1}, attachments: attachments{views: []*terminalView{v, w}}}
	l.cur.ring.restart(0)
	l.cur.ring.write(make([]byte, 5*viewPart))
	l.diff = &linkDiff{v: v, made: true, parts: [][]byte{{0}, {1}, {2}, {3}}, count: 4}
	var got []string
	next := func() bool {
		f, ok := l.nextFrameLocked(true)
		if ok {
			got = append(got, f.v.id+" "+f.payload.Type().String())
		}
		return ok
	}
	next()
	next()
	v.busy = 1
	for next() {
	}
	want := []string{"v output", "v diff", "v diff_failed", "w output", "v diff", "v output", "v diff", "w output", "v diff", "v output"}
	if len(got) != 15 || !slices.Equal(got[:len(want)], want) {
		t.Errorf("the frames are %q, want %q first", got, want)
	}
	if l.diff != nil {
		t.Error("the diff that was sent keeps its place")
	}
}

// The bytes of a diff are counted as they come, and what is kept of them is no
// more than they are.
func TestTheOutputOfADiffIsCapped(t *testing.T) {
	stopped := 0
	out := diffOutput{stop: func() { stopped++ }}
	all := bytes.Repeat([]byte("0123456789"), maxDiffBytes/10+1)[:maxDiffBytes]
	for rest := all; len(rest) > 0; {
		n := min(len(rest), 32<<10-7)
		if m, err := out.Write(rest[:n]); m != n || err != nil {
			t.Fatalf("Write = %d, %v", m, err)
		}
		rest = rest[n:]
	}
	held := 0
	for _, p := range out.parts {
		held += cap(p)
	}
	if !bytes.Equal(bytes.Join(out.parts, nil), all) || held > maxDiffBytes || stopped != 0 {
		t.Errorf("%d parts of %d bytes are held, stopped %d times", len(out.parts), held, stopped)
	}
	if n, err := out.Write([]byte{1}); n != 0 || err == nil || !out.over || out.parts != nil || stopped != 1 {
		t.Errorf("one byte more: Write = %d, %v, %d parts held, stopped %d times", n, err, len(out.parts), stopped)
	}
}
