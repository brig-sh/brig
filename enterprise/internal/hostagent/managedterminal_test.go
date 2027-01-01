// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

const (
	termSession = "7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7"
	// polite runs until it is told to end, and then ends by itself, as a hull
	// that passes the signal on does.
	polite = `trap 'exit 3' HUP TERM; echo ready; while :; do sleep 0.02; done`
	// blunt is cut off by the first signal.
	blunt = `echo ready; exec sleep 100`
)

// termStart is the start id n of the tests.
func termStart(n int) string { return fmt.Sprintf("0f8fad5b-d9cb-469f-a165-%012d", n) }

// termEnv is a managed host with a version 1 sandbox up, whose terminals run
// under a real supervisor on a fakeHull.
type termEnv struct {
	*v1Env
	hull  fakeHull
	terms *terminals

	tmu    sync.Mutex
	script string
	// launching, when set, is called as a start resolves its program, which is
	// after its record is on disk and before anything is launched.
	launching func(sandboxRecord) error
}

// termAnswers is a client that keeps the answers a commander posts, by command.
type termAnswers struct {
	answerLog
	mu   sync.Mutex
	byID map[string][]managedResult
}

func (a *termAnswers) PostCommandResult(_ context.Context, id string, result any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.byID == nil {
		a.byID = map[string][]managedResult{}
	}
	a.byID[id] = append(a.byID[id], result.(managedResult))
	return nil
}

func (a *termAnswers) of(id string) []managedResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.byID[id])
}

func newTermEnv(t *testing.T) *termEnv {
	t.Helper()
	x := &termEnv{v1Env: newV1Env(t), hull: newFakeHull(t), script: polite}
	// The path of a socket is bounded, and t.TempDir holds the test's name.
	short, err := os.MkdirTemp("/tmp", "bt")
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(short, "s")
	if err := os.Symlink(x.stateDir, state); err != nil {
		t.Fatal(err)
	}
	x.cfg.StateDir = func() (string, error) { return state, nil }
	x.terms = newTerminals(state, t.Logf)
	x.cfg.contain.terminal = x.resolve(t)
	x.on("darwin")
	x.hull.macOS(t, passesSignals)
	rt := x.rt
	x.cfg.runtime = func() (sandboxRuntime, error) {
		return factsRuntime{sandboxRuntime: rt, kind: "hull", bin: x.hull.bin}, nil
	}
	x.v1Booted(t)
	t.Cleanup(func() {
		x.terms.endAll(x.stateDir, managedConnector)
		waitFor(t, func() bool { return !x.active(testBootID) })
		os.RemoveAll(short)
	})
	return x
}

func (x *termEnv) resolve(t *testing.T) func(sandboxRecord, string, string) (terminalExec, error) {
	return func(rec sandboxRecord, _, dir string) (terminalExec, error) {
		x.tmu.Lock()
		script, launching := x.script, x.launching
		x.tmu.Unlock()
		if launching != nil {
			if err := launching(rec); err != nil {
				return terminalExec{}, err
			}
		}
		exe, err := os.Executable()
		return terminalExec{supervisor: []string{exe, "host", TerminalSupervisorCommand, dir, rec.Sandbox, x.hull.bin, "/work", ""},
			argv: []string{"sh", "-c", script}, env: []execsup.Var{{Name: "PLAIN", Value: execsup.NewValue("plain-env-value")}}}, err
	}
}

func (x *termEnv) runs(script string) {
	x.tmu.Lock()
	defer x.tmu.Unlock()
	x.script = script
}

func (x *termEnv) onLaunch(f func(sandboxRecord) error) {
	x.tmu.Lock()
	defer x.tmu.Unlock()
	x.launching = f
}

// on makes the host one of the system goos. What it says of hull is what the fake
// one answers.
func (x *termEnv) on(goos string) {
	x.cfg.facts = func() factReaders {
		f := fakeFactReaders(goos, "arm64", "", "")
		f.runtimeVersion, f.ttySignals = brigruntime.Version, brigruntime.ExecTTYSignals
		return f
	}
}

// ready waits until the program of the last start has written something: a shell
// that sets a trap first has it by then. A start is confirmed once hull runs,
// so a signal can come before the program is there to catch it.
func (x *termEnv) ready(t *testing.T) {
	t.Helper()
	c, err := termsup.Dial(x.terms.path(testBootID))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.Send(termsup.Subscribe{})
	for {
		m, err := c.Next()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := m.(termsup.Output); ok {
			return
		}
	}
}

// execs are the command lines hull logged, once there are at least n: it logs
// one a moment after the start is confirmed.
func (x *termEnv) execs(t *testing.T, n int) []string {
	t.Helper()
	waitFor(t, func() bool { return len(x.hull.execs(t)) >= n })
	return x.hull.execs(t)
}

func (x *termEnv) active(boot string) bool {
	st, err := termsup.Inspect(x.terms.path(boot))
	return err == nil && (st.Status == termsup.Starting || st.Status == termsup.Running)
}

func (x *termEnv) inspect(t *testing.T) termsup.State {
	t.Helper()
	st, err := termsup.Inspect(x.terms.path(testBootID))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// commander is a commander of this host with no agent around it, whose answers
// go to log.
func (x *termEnv) commander(t *testing.T, log *termAnswers) *managedCommander {
	t.Helper()
	m := x.bareCommander(t, log)
	m.list, m.homes = x.rt.List, newSandboxHomes(x.stateDir, managedConnector)
	m.sleep = func(ctx context.Context, _ time.Duration) bool { return sleepCtx(ctx, 5*time.Millisecond) }
	m.terminals, m.terminal = x.terms, x.cfg.contain.terminal
	m.terminalServed = func() (bool, bool) { return true, true }
	return m
}

type termArgs struct {
	boot, session, start string
	generation           int
	cols                 int
	workspace, auth      string
}

func startArgs(start, generation int) termArgs {
	return termArgs{boot: testBootID, session: termSession, start: termStart(start), generation: generation, cols: 80, workspace: "empty", auth: "none"}
}

func (x *termEnv) startCommand(id string, a termArgs) controlroom.Command {
	cmd, _ := x.v1Statement(cid(id), hoststmt.ManagedTerminalStart, fmt.Sprintf(
		`{"auth":%q,"boot_id":%q,"cols":%d,"generation":%d,"rows":24,"session":%q,"start":%q,"workspace":%q}`,
		a.auth, a.boot, a.cols, a.generation, a.session, a.start, a.workspace))
	return cmd
}

func (x *termEnv) endCommand(id, boot, session string, generation int) controlroom.Command {
	cmd, _ := x.v1Statement(cid(id), hoststmt.ManagedTerminalEnd, fmt.Sprintf(`{"boot_id":%q,"generation":%d,"session":%q}`, boot, generation, session))
	return cmd
}

// answer takes cmd to its answer.
func answerTo(t *testing.T, m *managedCommander, log *termAnswers, cmd controlroom.Command) managedResult {
	t.Helper()
	before := len(log.of(cmd.ID))
	m.handle(context.Background(), cmd)
	got := log.of(cmd.ID)
	if len(got) != before+1 {
		t.Fatalf("command %s has %d answers, want %d", cmd.ID, len(got), before+1)
	}
	return got[before]
}

func checkRefused(t *testing.T, what string, got managedResult, failure string) {
	t.Helper()
	if got.Confirmed || got.Result.Failure != failure || got.Detail == "" || got.Result.BootID != "" || got.Result.Session != "" || got.Result.Generation != 0 {
		t.Errorf("%s: %+v, want %s", what, got, failure)
	}
}

func checkConfirmed(t *testing.T, what string, got managedResult, generation int64) {
	t.Helper()
	if !got.Confirmed || got.Detail == "" || got.Result.Failure != "" || got.Result.BootID != testBootID ||
		got.Result.Session != termSession || got.Result.Generation != generation {
		t.Errorf("%s: %+v, want generation %d confirmed", what, got, generation)
	}
}

// A start and an end through the whole agent: the record is on disk before
// anything is launched, the answer has the fields of the contract, the program
// runs at the size asked for, and an end leaves the sandbox up.
func TestTerminalStartAndEnd(t *testing.T) {
	x := newTermEnv(t)
	var before sandboxRecord
	x.onLaunch(func(sandboxRecord) error {
		before, _, _ = x.record()
		if execs := x.hull.execs(t); len(execs) != 0 || x.active(testBootID) {
			t.Errorf("something was launched before the record was on disk: %q", execs)
		}
		return nil
	})
	x.runs(`stty size > '` + x.hull.calls + `.size'; ` + polite)
	x.deliver(x.startCommand("s1", startArgs(1, 1)))
	x.runUntil(t, func() bool { return len(x.results()) == 1 })
	r := x.results()[0]
	checkConfirmed(t, "the start", managedPayload(t, r), 1)
	var raw struct{ Result map[string]any }
	if err := json.Unmarshal([]byte(r.raw), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"op", "sandbox", "nonce", "boot_id", "session", "generation"} {
		if _, ok := raw.Result[k]; !ok || len(raw.Result) != 6 {
			t.Errorf("the result is %s, want six keys with %s", r.raw, k)
		}
	}
	if s := before.Terminal.last(); s == nil || before.BootID != testBootID || before.Terminal.Session != termSession ||
		before.Terminal.Generation != 1 || s.Start != termStart(1) {
		t.Errorf("at the launch the record was %+v", before.Terminal)
	}
	if !waitFor(t, func() bool { b, _ := os.ReadFile(x.hull.calls + ".size"); return string(b) == "24 80\n" }) {
		t.Error("the program does not run on a terminal of 80 columns and 24 rows")
	}
	if execs := x.execs(t, 1); len(execs) != 1 || strings.Contains(execs[0], "plain-env-value") {
		t.Errorf("hull was run as %q, want once and with no value", execs)
	}
	x.ready(t)
	x.runDelivering(t, func() bool { return len(x.results()) == 2 }, x.endCommand("e1", testBootID, termSession, 1))
	checkConfirmed(t, "the end", managedPayload(t, x.results()[1]), 1)
	if st := x.inspect(t); st.Status != termsup.Exited || st.ExitCode != 3 {
		t.Errorf("the program is %+v, want ended with 3", st)
	}
	if ops := x.ops(); len(ops) != 0 || !x.v1Env.runs() {
		t.Errorf("ops %q, and the sandbox runs: %v; want it left up", ops, x.v1Env.runs())
	}
}

// Every word that refuses a start, and that a start refused so uses up nothing
// and starts nothing.
func TestTerminalStartRefusals(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	change := func(f func(*termArgs)) termArgs { a := startArgs(1, 1); f(&a); return a }
	n := 0
	refused := func(what string, a termArgs, failure string) {
		t.Helper()
		n++
		checkRefused(t, what, answerTo(t, m, log, x.startCommand(fmt.Sprint("r", n), a)), failure)
	}
	other := strings.Repeat("0", 32)
	early := []struct {
		what    string
		args    termArgs
		failure string
	}{
		{"another boot", change(func(a *termArgs) { a.boot = other }), failureWrongBoot},
		{"a generation too high", change(func(a *termArgs) { a.generation = 2 }), failureWrongGeneration},
		{"a commit", change(func(a *termArgs) { a.workspace = strings.Repeat("a", 40) }), failureWorkspaceNotReady},
		{"native auth", change(func(a *termArgs) { a.auth = "native" }), failureAuthNotIsolated},
	}
	for _, c := range early {
		refused(c.what, c.args, c.failure)
	}
	if rec, _, _ := x.record(); rec.Terminal != nil {
		t.Errorf("a refused start is in the record: %+v", rec.Terminal)
	}

	// The same id with the args as they should be, and then what is refused
	// beside a program that runs.
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	refused("another boot later", change(func(a *termArgs) { a.boot = other }), failureWrongBoot)
	for what, a := range map[string]termArgs{
		"the id with another size":       change(func(a *termArgs) { a.cols = 81 }),
		"the id with another generation": change(func(a *termArgs) { a.generation = 2 }),
		"the id with another session":    change(func(a *termArgs) { a.session = termStart(9) }),
		"the id with another workspace":  change(func(a *termArgs) { a.workspace = strings.Repeat("a", 40) }),
		"the id with another auth":       change(func(a *termArgs) { a.auth = "native" }),
		"another session of the boot":    change(func(a *termArgs) { a.session, a.start, a.generation = termStart(9), termStart(2), 2 }),
	} {
		refused(what, a, failureStartConflict)
	}
	refused("the next one while the last runs", startArgs(2, 2), failureWrongGeneration)
	refused("the same generation again", startArgs(3, 1), failureWrongGeneration)
	if execs := x.execs(t, 1); len(execs) != 1 {
		t.Errorf("hull was run %d times, want once", len(execs))
	}

	// A record of a version 0 create has no boot id, so whatever the command
	// says of itself the sandbox is not interactive.
	rec, _, err := x.record()
	if err != nil {
		t.Fatal(err)
	}
	v0 := rec
	v0.BootID, v0.StopAt, v0.Terminal = "", time.Time{}, nil
	x.writeRecord(t, v0)
	refused("a version 0 sandbox", startArgs(4, 1), failureNotInteractive)
	x.writeRecord(t, rec)
}

// Boot ids have no order, and termsup has a directory for each: it finds none
// for an old boot, and would start the program. The caller must refuse a boot
// that is not the current one before termsup is asked, by the host's record.
func TestTerminalStartForAnOldBootStartsNothing(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	old, current := testBootID, strings.Repeat("fe", 16)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	// hull logs its exec a moment after the start is confirmed, and an end before
	// that would leave nothing to count.
	if n := len(x.execs(t, 1)); n != 1 {
		t.Fatalf("hull was run %d times, want once", n)
	}
	x.terms.end(old)
	if !waitFor(t, func() bool { return !x.active(old) }) {
		t.Fatal("the program of the old boot did not end")
	}

	rec := x.v1Record()
	rec.BootID, rec.BootedAt, rec.Started = current, x.clock.now(), true
	x.writeRecord(t, rec)
	resolved := false
	x.onLaunch(func(sandboxRecord) error { resolved = true; return nil })
	// The next generation of the old boot, a new session of it, and the start it
	// had.
	fresh := startArgs(3, 1)
	fresh.session = termStart(9)
	for i, a := range []termArgs{startArgs(2, 2), fresh, startArgs(1, 1)} {
		checkRefused(t, fmt.Sprint("start ", i, " for the old boot"), answerTo(t, m, log, x.startCommand(fmt.Sprint("o", i), a)), failureWrongBoot)
	}
	checkRefused(t, "the end for the old boot", answerTo(t, m, log, x.endCommand("e1", old, termSession, 1)), failureWrongBoot)
	// A person ran the name since: the record names the boot, and brig's boot
	// records hold another one.
	x.boots[managedSandbox] = bootInfo{BootedAt: x.clock.now().Add(time.Minute)}
	a := startArgs(4, 1)
	a.boot = current
	checkRefused(t, "a start in a person's sandbox", answerTo(t, m, log, x.startCommand("p1", a)), failureWrongBoot)
	if execs := x.execs(t, 1); len(execs) != 1 || resolved || x.active(old) || x.active(current) {
		t.Errorf("hull was run %d times, resolved %v, active %v and %v; want nothing started", len(execs), resolved, x.active(old), x.active(current))
	}
	if entries, _ := os.ReadDir(x.terms.dir); len(entries) != 1 {
		t.Errorf("%d directories, want that of the first start alone", len(entries))
	}
}

// 20 starts of one boot at once make one program: with one start id each is
// answered with it, and with 20 ids one is, and the others are refused.
func TestTerminalConcurrentStartsMakeOneProgram(t *testing.T) {
	for name, oneID := range map[string]bool{"one id": true, "20 ids": false} {
		t.Run(name, func(t *testing.T) {
			x := newTermEnv(t)
			log := &termAnswers{}
			m := x.commander(t, log)
			var wg sync.WaitGroup
			for i := range 20 {
				a := startArgs(1, 1)
				if !oneID {
					a.start = termStart(i + 1)
				}
				cmd := x.startCommand(fmt.Sprint("s", i), a)
				wg.Go(func() { m.handle(context.Background(), cmd) })
			}
			wg.Wait()
			confirmed := 0
			for i := range 20 {
				got := log.of(cid(fmt.Sprint("s", i)))
				if len(got) != 1 {
					t.Fatalf("start %d has %d answers", i, len(got))
				}
				if got[0].Confirmed {
					confirmed++
					checkConfirmed(t, "a start", got[0], 1)
				} else {
					checkRefused(t, "a start", got[0], failureWrongGeneration)
				}
			}
			if want := map[bool]int{true: 20, false: 1}[oneID]; confirmed != want {
				t.Errorf("%d starts are confirmed, want %d", confirmed, want)
			}
			if execs := x.execs(t, 1); len(execs) != 1 {
				t.Errorf("hull was run %d times, want once", len(execs))
			}
		})
	}
}

// A new agent finds the program that an earlier one started, answers a repeat of
// the start with it, also under another command id, and can end it.
func TestTerminalOutlivesAnAgentRestart(t *testing.T) {
	x := newTermEnv(t)
	x.deliver(x.startCommand("s1", startArgs(1, 1)))
	x.runUntil(t, func() bool { return len(x.results()) == 1 })
	st := x.inspect(t)
	x.runDelivering(t, func() bool { return len(x.results()) == 3 }, x.startCommand("s1", startArgs(1, 1)), x.startCommand("s2", startArgs(1, 1)))
	for _, r := range x.results() {
		checkConfirmed(t, r.id, managedPayload(t, r), 1)
	}
	if now := x.inspect(t); now != st || now.Status != termsup.Running {
		t.Errorf("the program is %+v, was %+v", now, st)
	}
	if execs := x.execs(t, 1); len(execs) != 1 {
		t.Errorf("hull was run %d times, want once", len(execs))
	}
	x.ready(t)
	x.runDelivering(t, func() bool { return len(x.results()) == 4 }, x.endCommand("e1", testBootID, termSession, 1))
	checkConfirmed(t, "the end", managedPayload(t, x.results()[3]), 1)
}

// After an end, neither its start nor another one of its generation starts
// anything, and the next generation does.
func TestTerminalOldGenerationAfterAnEndStartsNothing(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	x.ready(t)
	checkConfirmed(t, "the end", answerTo(t, m, log, x.endCommand("e1", testBootID, termSession, 1)), 1)
	checkConfirmed(t, "the start again", answerTo(t, m, log, x.startCommand("s2", startArgs(1, 1))), 1)
	checkRefused(t, "another start of its generation", answerTo(t, m, log, x.startCommand("s3", startArgs(2, 1))), failureWrongGeneration)
	if execs := x.execs(t, 1); len(execs) != 1 || x.active(testBootID) {
		t.Fatalf("hull was run %d times, active %v; want nothing started", len(execs), x.active(testBootID))
	}
	checkConfirmed(t, "the next generation", answerTo(t, m, log, x.startCommand("s4", startArgs(3, 2))), 2)
	checkConfirmed(t, "the first start, late", answerTo(t, m, log, x.startCommand("s5", startArgs(1, 1))), 1)
	checkRefused(t, "an end of the first generation", answerTo(t, m, log, x.endCommand("e2", testBootID, termSession, 1)), failureWrongGeneration)
	if !x.active(testBootID) || len(x.execs(t, 2)) != 2 {
		t.Error("the program of the second generation does not run alone")
	}
}

// A start that failed uses its generation up, a repeat of it fails the same and
// is not tried, and the next generation starts.
func TestTerminalStartFailed(t *testing.T) {
	unset := func(*termEnv, *managedCommander) {}
	for name, c := range map[string]struct {
		// broken makes the start fail, and mended undoes it.
		broken, mended func(*termEnv, *managedCommander)
	}{
		"the program cannot be resolved": {func(x *termEnv, _ *managedCommander) {
			x.onLaunch(func(sandboxRecord) error { return errors.New("no such profile") })
		}, func(x *termEnv, _ *managedCommander) { x.onLaunch(nil) }},
		"the sandbox does not run": {func(x *termEnv, _ *managedCommander) { x.rt.set(managedSandbox, stateStopped) },
			func(x *termEnv, _ *managedCommander) { x.rt.set(managedSandbox, stateRunning) }},
		"the sandbox is paused": {func(x *termEnv, _ *managedCommander) { x.rt.set(managedSandbox, statePaused) },
			func(x *termEnv, _ *managedCommander) { x.rt.set(managedSandbox, stateRunning) }},
		"hull is gone": {func(x *termEnv, _ *managedCommander) { _ = os.Rename(x.hull.bin, x.hull.bin+".off") },
			func(x *termEnv, _ *managedCommander) { _ = os.Rename(x.hull.bin+".off", x.hull.bin) }},
		"it is past its not_after": {func(x *termEnv, m *managedCommander) {
			m.now = func() time.Time { return x.clock.now().Add(time.Hour) }
		}, func(x *termEnv, m *managedCommander) { m.now = x.clock.now }},
		"the stop time has passed": {func(x *termEnv, _ *managedCommander) { x.stopAt(x.clock.now()) },
			func(x *termEnv, _ *managedCommander) { x.stopAt(x.clock.now().Add(testStopAfter)) }},
		"it expires during the load": {func(x *termEnv, m *managedCommander) {
			x.onLaunch(func(sandboxRecord) error {
				m.now = func() time.Time { return x.clock.now().Add(20 * time.Minute) }
				return nil
			})
		}, func(x *termEnv, m *managedCommander) { x.onLaunch(nil); m.now = x.clock.now }},
		"a person boots the name during the load": {func(x *termEnv, _ *managedCommander) {
			x.onLaunch(func(rec sandboxRecord) error {
				x.boots[managedSandbox] = bootInfo{BootedAt: rec.BootedAt.Add(time.Minute)}
				return nil
			})
		}, func(x *termEnv, _ *managedCommander) {
			x.onLaunch(nil)
			rec, _, _ := x.record()
			x.boots[managedSandbox] = bootInfo{BootedAt: rec.BootedAt}
		}},
		"the agent died before the launch": {func(x *termEnv, _ *managedCommander) {
			rec, _, _ := x.record()
			rec.Terminal = &terminalRecord{Session: termSession, Generation: 1, Starts: []terminalStart{
				{Start: termStart(1), Generation: 1, Cols: 80, Rows: 24, Workspace: "empty", Auth: "none"}}}
			_ = newSandboxRecords(x.stateDir, managedConnector).write(rec)
		}, unset},
	} {
		t.Run(name, func(t *testing.T) {
			x := newTermEnv(t)
			log := &termAnswers{}
			m := x.commander(t, log)
			c.broken(x, m)
			checkRefused(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), failureStartFailed)
			c.mended(x, m)
			checkRefused(t, "the start again", answerTo(t, m, log, x.startCommand("s2", startArgs(1, 1))), failureStartFailed)
			checkRefused(t, "another start of its generation", answerTo(t, m, log, x.startCommand("s3", startArgs(2, 1))), failureWrongGeneration)
			if execs := x.hull.execs(t); len(execs) != 0 {
				t.Errorf("hull was run as %q, want not at all", execs)
			}
			checkConfirmed(t, "the next generation", answerTo(t, m, log, x.startCommand("s4", startArgs(3, 2))), 2)
			// Also once another program has taken its place.
			checkRefused(t, "the start, late", answerTo(t, m, log, x.startCommand("s5", startArgs(1, 1))), failureStartFailed)
		})
	}
}

func (x *termEnv) stopAt(at time.Time) {
	rec, _, _ := x.record()
	rec.StopAt = at
	_ = newSandboxRecords(x.stateDir, managedConnector).write(rec)
}

// Every word that refuses an end. One that cannot show that the program ended
// says so, and never confirms.
func TestTerminalEndRefusals(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	checkRefused(t, "an end before any start", answerTo(t, m, log, x.endCommand("e0", testBootID, termSession, 1)), failureWrongSession)
	x.runs(blunt)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	checkRefused(t, "another boot", answerTo(t, m, log, x.endCommand("e1", strings.Repeat("0", 32), termSession, 1)), failureWrongBoot)
	checkRefused(t, "another session", answerTo(t, m, log, x.endCommand("e2", testBootID, termStart(9), 1)), failureWrongSession)
	checkRefused(t, "another generation", answerTo(t, m, log, x.endCommand("e3", testBootID, termSession, 2)), failureWrongGeneration)
	m.now = func() time.Time { return x.clock.now().Add(time.Hour) }
	checkRefused(t, "an end past its not_after", answerTo(t, m, log, x.endCommand("e4", testBootID, termSession, 1)), failureEndUnconfirmed)
	m.now = x.clock.now
	if !x.active(testBootID) {
		t.Fatal("an end that was refused ended the program")
	}

	// A signal cut the client off, which then passed nothing on.
	checkRefused(t, "a client cut off", answerTo(t, m, log, x.endCommand("e5", testBootID, termSession, 1)), failureEndUnconfirmed)
	if x.active(testBootID) {
		t.Error("the program was not told to end")
	}

	// The supervisor is gone, so nobody knows.
	x.runs(polite)
	checkConfirmed(t, "the second start", answerTo(t, m, log, x.startCommand("s2", startArgs(2, 2))), 2)
	x.crash(t)
	checkRefused(t, "a lost program", answerTo(t, m, log, x.endCommand("e6", testBootID, termSession, 2)), failureEndUnconfirmed)

	// One that ended by itself is known to have ended, and so is one that never
	// ran.
	x.runs("exit 0")
	checkConfirmed(t, "the third start", answerTo(t, m, log, x.startCommand("s3", startArgs(3, 3))), 3)
	// Confirmed as it started, it can still run, and an end would cut it off.
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the third program did not end")
	}
	checkConfirmed(t, "an end after the end", answerTo(t, m, log, x.endCommand("e7", testBootID, termSession, 3)), 3)
	x.onLaunch(func(sandboxRecord) error { return errors.New("broken") })
	checkRefused(t, "the fourth start", answerTo(t, m, log, x.startCommand("s4", startArgs(4, 4))), failureStartFailed)
	checkConfirmed(t, "an end of what never ran", answerTo(t, m, log, x.endCommand("e8", testBootID, termSession, 4)), 4)

	rec, _, _ := x.record()
	rec.BootID, rec.StopAt, rec.Terminal = "", time.Time{}, nil
	x.writeRecord(t, rec)
	checkRefused(t, "a version 0 sandbox", answerTo(t, m, log, x.endCommand("e9", testBootID, termSession, 1)), failureWrongBoot)
}

// crash kills the supervisor outright, as a crash or a reboot ends it.
func (x *termEnv) crash(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(x.inspect(t).PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the supervisor did not go")
	}
}

// endings are the ways a sandbox is stopped, and what each is for the agent.
var endings = map[string]func(*testing.T, *termEnv) controlroom.Command{
	"stop": func(_ *testing.T, x *termEnv) controlroom.Command {
		c, _ := x.managedCommand(cid("op"), hoststmt.ManagedStop)
		return c
	},
	"remove": func(_ *testing.T, x *termEnv) controlroom.Command {
		c, _ := x.managedCommand(cid("op"), hoststmt.ManagedRemove)
		return c
	},
	"kill": func(t *testing.T, x *termEnv) controlroom.Command { return x.kill(t, "op") },
	"credential revoke": func(t *testing.T, x *termEnv) controlroom.Command {
		stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": hoststmt.OpRevokeCredentials})
		return delivered("op", stmt, x.signer.Sign(stmt))
	},
	"stop time": nil,
}

// ops of the host in these tests: each notes whether the program still ran when
// it came, and leaves the sandbox as the real one would.
func (x *termEnv) watchOps() <-chan bool {
	ch := make(chan bool, 10)
	act := func(state string, rb readBack) func(string) readBack {
		return func(sandbox string) readBack {
			ch <- x.active(testBootID)
			if state != stateRunning {
				x.rt.set(sandbox, state)
			}
			return rb
		}
	}
	x.cfg.contain.kill = act(stateStopped, readBack{State: stateStopped, Confirmed: true})
	revoke := act(stateRunning, readBack{State: stateRevoked, Confirmed: true})
	x.cfg.contain.revoke = func(sandbox, _ string) readBack { return revoke(sandbox) }
	stop := act(stateStopped, readBack{State: stateStopped, Confirmed: true})
	x.cfg.contain.stop = func(sandbox string, _ func() string) readBack { return stop(sandbox) }
	remove := act("", readBack{State: stateAbsent, Confirmed: true})
	x.cfg.contain.remove = func(sandbox string, _ func() string) readBack { return remove(sandbox) }
	return ch
}

// Whatever stops the sandbox ends the program and its supervisor as well, and
// does not wait for it: a program that takes its time still runs as the stop
// itself begins.
func TestWhatStopsASandboxEndsItsTerminal(t *testing.T) {
	for name, command := range endings {
		t.Run(name, func(t *testing.T) {
			x := newTermEnv(t)
			came := x.watchOps()
			x.runs(`trap 'sleep 0.7; exit 0' HUP TERM; echo ready; while :; do sleep 0.02; done`)
			x.deliver(x.startCommand("s1", startArgs(1, 1)))
			x.start(t)
			if !waitFor(t, func() bool { return len(x.results()) == 1 }) {
				t.Fatalf("the start was not answered\n%s", x.out)
			}
			checkConfirmed(t, "the start", managedPayload(t, x.results()[0]), 1)
			x.ready(t)
			if command == nil {
				x.clock.add(testStopAfter)
			} else {
				x.deliver(command(t, x))
			}
			select {
			case ran := <-came:
				if !ran {
					t.Error("the program had ended before the sandbox was stopped, so the stop waited for it")
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("the sandbox was not stopped\n%s", x.out)
			}
			if !waitFor(t, func() bool { return !x.active(testBootID) }) {
				t.Errorf("the program runs on after a %s", name)
			}
		})
	}
}

// A stop that comes while a start is on its way does not wait for the start, and
// leaves no program: neither one that comes before the supervisor is launched,
// nor one that comes before the program is.
func TestAStopDuringAStartLeavesNoProgram(t *testing.T) {
	for name, command := range endings {
		for _, launched := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, launched %v", name, launched), func(t *testing.T) {
				x := newTermEnv(t)
				came := x.watchOps()
				reached, release := make(chan struct{}), make(chan struct{})
				if launched {
					x.hull.psAnswers(t, "sleep 1")
				} else {
					x.onLaunch(func(sandboxRecord) error { close(reached); <-release; return nil })
				}
				x.deliver(x.startCommand("s1", startArgs(1, 1)))
				x.start(t)
				if launched {
					if !waitFor(t, func() bool { return x.active(testBootID) }) {
						t.Fatalf("the supervisor was not launched\n%s", x.out)
					}
				} else {
					<-reached
				}
				if command == nil {
					x.clock.add(testStopAfter)
				} else {
					x.deliver(command(t, x))
				}
				select {
				case <-came:
				case <-time.After(15 * time.Second):
					t.Errorf("the stop waited for the start\n%s", x.out)
				}
				// A revoke leaves the sandbox up, so nothing but its end keeps the
				// program from it.
				close(release)
				if !waitFor(t, func() bool {
					return slices.ContainsFunc(x.results(), func(r roomResult) bool { return r.id == cid("s1") })
				}) {
					t.Fatalf("the start was not answered\n%s", x.out)
				}
				checkRefused(t, "the start", managedPayload(t, x.resultFor(t, cid("s1"))), failureStartFailed)
				if execs := x.hull.execs(t); len(execs) != 0 || x.active(testBootID) {
					t.Errorf("hull was run as %q, active %v; want no program", execs, x.active(testBootID))
				}
			})
		}
	}
}

// A refusal of the host ends its programs, as it does its execs: no agent is
// left to take the command that would.
func TestARefusalOfTheHostEndsItsTerminals(t *testing.T) {
	x := newTermEnv(t)
	x.deliver(x.startCommand("s1", startArgs(1, 1)))
	done, cancel := x.start(t)
	if !waitFor(t, func() bool { return len(x.results()) == 1 }) {
		t.Fatalf("the start was not answered\n%s", x.out)
	}
	x.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	x.mr.room.mu.Lock()
	x.mr.room.pollStatus, x.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"manage_not_granted"}}`
	x.mr.room.mu.Unlock()
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Errorf("the program runs on a refused host\n%s", x.out)
	}
	// The agent stays for the stop time of the sandbox until a signal comes.
	cancel()
	if err := ended(t, done); err != nil && !errors.Is(err, hostlease.ErrContained) {
		t.Errorf("err = %v", err)
	}
}

// terminalsReported is the terminal key of the sandbox in each report taken, ""
// for none, with a repeat left out.
func (x *termEnv) terminalsReported(t *testing.T) []string {
	t.Helper()
	x.mr.room.mu.Lock()
	defer x.mr.room.mu.Unlock()
	var out []string
	for _, p := range x.mr.room.reports {
		var body struct {
			Sandboxes []map[string]json.RawMessage `json:"sandboxes"`
		}
		if err := json.Unmarshal(p, &body); err != nil {
			t.Fatal(err)
		}
		for _, sb := range body.Sandboxes {
			if term := string(sb["terminal"]); len(out) == 0 || out[len(out)-1] != term {
				out = append(out, term)
			}
		}
	}
	return out
}

func reportOf(state string, generation int, rest string) string {
	return fmt.Sprintf(`{"session":"%s","boot_id":"%s","generation":%d,"state":"%s"%s}`, termSession, testBootID, generation, state, rest)
}

// The report names the program's state once the control plane said that it takes
// it, and at once when it changes: the ticks here are an hour apart.
func TestTheReportCarriesTheTerminal(t *testing.T) {
	x := newTermEnv(t)
	x.mr.room.sandboxTerminal = true
	x.cfg.ReportInterval = 50 * time.Millisecond
	x.runUntil(t, func() bool { return len(x.terminalsReported(t)) > 0 })
	x.cfg.ReportInterval = time.Hour
	last := func(want string) {
		t.Helper()
		if !waitFor(t, func() bool { got := x.terminalsReported(t); return len(got) > 0 && got[len(got)-1] == want }) {
			t.Fatalf("the terminals reported are %q, want %s last\n%s", x.terminalsReported(t), want, x.out)
		}
	}
	x.start(t)
	n := 0
	send := func(cmd controlroom.Command) {
		t.Helper()
		n++
		x.deliver(cmd)
		if !waitFor(t, func() bool { return len(x.results()) == n }) {
			t.Fatalf("command %d was not answered\n%s", n, x.out)
		}
	}
	send(x.startCommand("s1", startArgs(1, 1)))
	last(reportOf("running", 1, ""))
	x.ready(t)
	send(x.endCommand("e1", testBootID, termSession, 1))
	last(reportOf("exited", 1, `,"exit_kind":"exited","exit_code":3`))
	x.runs(blunt)
	send(x.startCommand("s2", startArgs(2, 2)))
	last(reportOf("running", 2, ""))
	send(x.endCommand("e2", testBootID, termSession, 2))
	last(reportOf("exited", 2, `,"exit_kind":"signalled","exit_code":1`))
	x.onLaunch(func(sandboxRecord) error { return errors.New("broken") })
	send(x.startCommand("s3", startArgs(3, 3)))
	last(reportOf("exited", 3, `,"exit_kind":"not_started"`))
	x.onLaunch(nil)
	x.runs("exit 0")
	send(x.startCommand("s4", startArgs(4, 4)))
	last(reportOf("exited", 4, `,"exit_kind":"exited","exit_code":0`))
	// A crash, or a reboot, is lost: nobody saw an end.
	x.runs(polite)
	send(x.startCommand("s5", startArgs(5, 5)))
	last(reportOf("running", 5, ""))
	x.crash(t)
	last(reportOf("lost", 5, ""))
}

// A control plane that did not announce it is sent no terminal, whatever runs.
func TestTheReportLeavesTheTerminalOutUnlessAnnounced(t *testing.T) {
	x := newTermEnv(t)
	x.deliver(x.startCommand("s1", startArgs(1, 1)))
	x.start(t)
	if !waitFor(t, func() bool { return len(x.results()) == 1 }) {
		t.Fatalf("the start was not answered\n%s", x.out)
	}
	time.Sleep(3 * terminalWatchEvery / 2)
	if got := x.terminalsReported(t); !slices.Equal(got, []string{""}) {
		t.Errorf("the terminals reported are %q, want none", got)
	}
}

// What the record says before the supervisor has a state: it starts while the
// start is in progress, and never ran when no agent is left that does.
func TestTheTerminalBeforeItsSupervisor(t *testing.T) {
	x := newTermEnv(t)
	records := newSandboxRecords(x.stateDir, managedConnector)
	state := func(booted time.Time) string {
		t.Helper()
		got, err := x.terms.report(records, managedSandbox, booted)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			return ""
		}
		return got.State
	}
	rec, _, _ := x.record()
	if got := state(rec.BootedAt); got != "" {
		t.Errorf("with no start it is %q", got)
	}
	rec.Terminal = &terminalRecord{Session: termSession, Generation: 1, Starts: []terminalStart{{Start: termStart(1), Generation: 1}}}
	if err := records.write(rec); err != nil {
		t.Fatal(err)
	}
	_, done := x.terms.begin(testBootID, termStart(1))
	if got := state(rec.BootedAt); got != controlroom.TerminalStarting {
		t.Errorf("during its start it is %q", got)
	}
	done()
	if got := state(rec.BootedAt); got != controlroom.TerminalExited {
		t.Errorf("with no start in progress it is %q, want one that never ran", got)
	}
	if got := state(rec.BootedAt.Add(time.Minute)); got != "" {
		t.Errorf("for another boot of the name it is %q, want none", got)
	}
}

// Only a host whose runtime can serve a terminal announces it, and one that
// cannot starts none.
func TestOnlyHullAnnouncesTerminals(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	if got := m.capabilities(); !slices.Equal(got, []string{"sandbox_policy", "terminal_v1"}) {
		t.Errorf("a host with hull announces %q", got)
	}
	m.terminal = nil
	if got := m.capabilities(); !slices.Equal(got, []string{"sandbox_policy"}) {
		t.Errorf("a host without announces %q", got)
	}
	if got := answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))); got.Confirmed || !strings.Contains(got.Detail, "does not run terminal_start") {
		t.Errorf("a host without answers a start %+v", got)
	}
}

// On macOS a terminal takes a hull that says it passes the signals on. The agent
// announces it and serves it with one, and does neither with one that does not
// say so. While its report cannot be read, a start is left for later. On Linux each
// hull serves it.
func TestTheHullOfTheHostDecidesOnTerminals(t *testing.T) {
	const none, no = `{"run":{"hostname":true}}`, `{"exec":{"ttySignals":false}}`
	for _, c := range []struct {
		goos, name, report string
		served             bool
	}{
		{"darwin", "true", passesSignals, true},
		{"darwin", "false", no, false},
		{"darwin", "no section", none, false},
		{"darwin", "unreadable", "", false},
		{"linux", "true", passesSignals, true},
		{"linux", "false", no, true},
		{"linux", "no section", none, true},
		{"linux", "unreadable", "", true},
	} {
		t.Run(c.goos+" "+c.name, func(t *testing.T) {
			x := newTermEnv(t)
			x.on(c.goos)
			x.hull.macOS(t, c.report)
			if !c.served {
				x.mr.room.pollWant = `{"wait_s":25,"capabilities":["sandbox_policy"]}`
			}
			x.deliver(x.startCommand("s1", startArgs(1, 1)))
			unread := c.goos == "darwin" && c.report == ""
			x.runUntil(t, func() bool { return (unread || len(x.results()) == 1) && x.polls() >= 3 })
			if unread {
				if got := x.results(); len(got) != 0 {
					t.Errorf("the start is answered %+v", got)
				}
				if rec, _, _ := x.record(); rec.Terminal != nil || len(x.hull.execs(t)) != 0 {
					t.Errorf("the start left %+v and hull was run as %q", rec.Terminal, x.hull.execs(t))
				}
				return
			}
			got := managedPayload(t, x.results()[0])
			if c.served {
				checkConfirmed(t, "the start", got, 1)
				return
			}
			if got.Confirmed || got.Detail != "this version of brig does not run terminal_start; nothing was done" {
				t.Errorf("the start is answered %+v", got)
			}
			if rec, _, _ := x.record(); rec.Terminal != nil || len(x.hull.execs(t)) != 0 {
				t.Errorf("the start left %+v and hull was run as %q", rec.Terminal, x.hull.execs(t))
			}
		})
	}
}

// A host that stopped serving terminals still ends a program that it started, and
// answers a start by what it knows: not run when hull said no, nothing when hull
// has not answered yet, unless the start has expired.
func TestAHostThatStoppedServingEndsItsProgram(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	x.ready(t)
	served, known := false, false
	m.terminalServed = func() (bool, bool) { return served, known }
	again := x.startCommand("s2", startArgs(2, 2))
	m.handle(t.Context(), again)
	if got := log.of(again.ID); len(got) != 0 {
		t.Errorf("a start before hull has answered is answered %+v", got)
	}
	checkConfirmed(t, "the end", answerTo(t, m, log, x.endCommand("e1", testBootID, termSession, 1)), 1)
	if x.active(testBootID) {
		t.Error("the program still runs")
	}
	known = true
	if got := answerTo(t, m, log, again); got.Confirmed || !strings.Contains(got.Detail, "does not run terminal_start") {
		t.Errorf("a start once hull said no is answered %+v", got)
	}
	known = false
	late := x.startCommand("s3", startArgs(2, 2))
	now := m.now
	m.now = func() time.Time { return now().Add(24 * time.Hour) }
	if got := answerTo(t, m, log, late); got.Confirmed || !strings.Contains(got.Detail, "expired") {
		t.Errorf("an expired start is answered %+v", got)
	}
}

// A start that an earlier agent launched is answered from the record of the
// sandbox, however late it is delivered again, and whether or not hull has said
// that it can serve a terminal: its program runs.
func TestAStartThatWasMadeIsAnsweredWithoutHull(t *testing.T) {
	for name, known := range map[string]bool{"hull has not answered": false, "hull said no": true} {
		t.Run(name, func(t *testing.T) {
			x := newTermEnv(t)
			log := &termAnswers{}
			checkConfirmed(t, "the start", answerTo(t, x.commander(t, log), log, x.startCommand("s1", startArgs(1, 1))), 1)
			x.ready(t)
			m := x.commander(t, log) // the next agent
			m.terminalServed = func() (bool, bool) { return false, known }
			checkConfirmed(t, "the start again", answerTo(t, m, log, x.startCommand("s2", startArgs(1, 1))), 1)
			again, other := x.startCommand("s3", startArgs(1, 1)), x.startCommand("s4", startArgs(2, 2))
			now := m.now
			m.now = func() time.Time { return now().Add(24 * time.Hour) }
			checkConfirmed(t, "the start past its not_after", answerTo(t, m, log, again), 1)
			if got := answerTo(t, m, log, other); got.Confirmed || !strings.Contains(got.Detail, "expired") {
				t.Errorf("an expired start that was never made is answered %+v", got)
			}
		})
	}
}

// Without its record nobody knows whether an earlier delivery of a start made the
// program, so the start waits for its next delivery, until it expires.
func TestAStartWithoutARecordToReadIsLeft(t *testing.T) {
	for _, known := range []bool{true, false} {
		x := newTermEnv(t)
		log := &termAnswers{}
		m := x.commander(t, log)
		m.terminalServed = func() (bool, bool) { return false, known }
		path := filepath.Join(newSandboxRecords(x.stateDir, managedConnector).dir, managedSandbox+".json")
		if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := x.startCommand("s1", startArgs(1, 1))
		m.handle(t.Context(), cmd)
		if got := log.of(cmd.ID); len(got) != 0 {
			t.Errorf("with the answer of hull known %v, the start is answered %+v", known, got)
		}
		now := m.now
		m.now = func() time.Time { return now().Add(24 * time.Hour) }
		if got := answerTo(t, m, log, cmd); got.Confirmed || !strings.Contains(got.Detail, "expired") {
			t.Errorf("with the answer of hull known %v, the expired start is answered %+v", known, got)
		}
	}
}

// Why an older hull on macOS is not enough: it dies of the signal, and its end
// says nothing of the program in the guest.
func TestAnEndTakesAHullThatPassesTheSignalOn(t *testing.T) {
	for report, passes := range map[string]bool{`{}`: false, passesSignals: true} {
		t.Run(report, func(t *testing.T) {
			x := newTermEnv(t)
			x.hull.macOS(t, report)
			log := &termAnswers{}
			m := x.commander(t, log)
			checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
			x.ready(t)
			got := answerTo(t, m, log, x.endCommand("e1", testBootID, termSession, 1))
			if passes {
				checkConfirmed(t, "the end", got, 1)
				return
			}
			checkRefused(t, "the end", got, failureEndUnconfirmed)
			if st := x.inspect(t); st.ExitKind != termsup.BySignal {
				t.Errorf("the client ended as %+v, want by a signal", st)
			}
		})
	}
}

// Nothing that the terminal carries, and no value of its environment, is in a
// file, a log line, an answer or a report.
func TestNoTerminalContentLeavesTheTerminal(t *testing.T) {
	x := newTermEnv(t)
	x.mr.room.sandboxTerminal = true
	const typed, printed = "typed-in-the-terminal", "printed-by-the-program"
	x.runs(`trap 'exit 0' HUP TERM; printf 'printed-%s\n' by-the-program; while :; do sleep 0.02; done`)
	x.deliver(x.startCommand("s1", startArgs(1, 1)))
	x.start(t)
	if !waitFor(t, func() bool { return len(x.results()) == 1 }) {
		t.Fatalf("the start was not answered\n%s", x.out)
	}
	c, err := termsup.Dial(x.terms.path(testBootID))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.Send(termsup.Input{Data: []byte(typed + "\n")})
	_ = c.Send(termsup.Subscribe{})
	var seen strings.Builder
	for !strings.Contains(seen.String(), printed) || !strings.Contains(seen.String(), typed) {
		m, err := c.Next()
		if err != nil {
			t.Fatal(err)
		}
		if o, ok := m.(termsup.Output); ok {
			seen.Write(o.Data)
		}
	}
	x.deliver(x.endCommand("e1", testBootID, termSession, 1))
	if !waitFor(t, func() bool { return len(x.results()) == 2 && !x.active(testBootID) }) {
		t.Fatalf("the end was not answered\n%s", x.out)
	}
	clean := func(where, s string) {
		for _, secret := range []string{typed, printed, "plain-env-value"} {
			if strings.Contains(s, secret) {
				t.Errorf("%s holds %q", where, secret)
			}
		}
	}
	clean("the log", x.out.String())
	for _, r := range x.results() {
		clean("an answer", r.raw)
	}
	x.mr.room.mu.Lock()
	for _, r := range x.mr.room.reports {
		clean("a report", string(r))
	}
	x.mr.room.mu.Unlock()
	clean("hull's command line", strings.Join(x.hull.execs(t), "\n"))
	if err := filepath.WalkDir(x.stateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(path)
		clean(path, string(b))
		return err
	}); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

// The record keeps a bounded number of starts. The repeat of one it dropped
// starts nothing either.
func TestTheRecordKeepsABoundedNumberOfStarts(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	rec, _, _ := x.record()
	rec.Terminal = &terminalRecord{Session: termSession, Generation: maxTerminalStarts}
	for i := range maxTerminalStarts {
		rec.Terminal.Starts = append(rec.Terminal.Starts, terminalStart{Start: termStart(i + 1), Generation: int64(i + 1), Cols: 80, Rows: 24,
			Workspace: "empty", Auth: "none", Failed: true})
	}
	x.writeRecord(t, rec)
	checkConfirmed(t, "the next start", answerTo(t, m, log, x.startCommand("s1", startArgs(maxTerminalStarts+1, maxTerminalStarts+1))), maxTerminalStarts+1)
	if rec, _, _ := x.record(); len(rec.Terminal.Starts) != maxTerminalStarts || rec.Terminal.find(termStart(1)) != nil {
		t.Errorf("the record keeps %d starts", len(rec.Terminal.Starts))
	}
	checkRefused(t, "the one dropped", answerTo(t, m, log, x.startCommand("s2", startArgs(1, 1))), failureWrongGeneration)
	if execs := x.execs(t, 1); len(execs) != 1 {
		t.Errorf("hull was run %d times, want once", len(execs))
	}
}

// The state of a program goes once no record names its boot and its supervisor
// is gone, and not before, nor while a record cannot be read.
func TestTheStateOfAProgramIsPruned(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	there := func() bool { _, err := os.Stat(x.terms.path(testBootID)); return err == nil }
	prune := func(wantErr bool) {
		t.Helper()
		if err := x.terms.prune(x.stateDir); (err != nil) != wantErr {
			t.Errorf("prune = %v", err)
		}
	}
	prune(false)
	if !there() {
		t.Fatal("the state of a boot with a record was pruned")
	}
	records := newSandboxRecords(x.stateDir, managedConnector)
	if err := records.remove(managedSandbox); err != nil {
		t.Fatal(err)
	}
	prune(false)
	if !there() {
		t.Fatal("the state of a program that runs was pruned")
	}
	// The prune told it to end too: see TestAProgramWithNoRecordIsEnded.
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the program did not end")
	}
	bad := filepath.Join(records.dir, "brig-other.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	prune(true)
	if !there() {
		t.Fatal("pruned with a record that cannot be read")
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	prune(false)
	if there() {
		t.Error("the state of a boot that is gone stays")
	}
}

// A program whose boot no record names any more is told to end, as no command
// can name it, and its state then goes.
func TestAProgramWithNoRecordIsEnded(t *testing.T) {
	x := newTermEnv(t)
	log := &termAnswers{}
	checkConfirmed(t, "the start", answerTo(t, x.commander(t, log), log, x.startCommand("s1", startArgs(1, 1))), 1)
	if err := newSandboxRecords(x.stateDir, managedConnector).remove(managedSandbox); err != nil {
		t.Fatal(err)
	}
	if err := x.terms.prune(x.stateDir); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Error("the program runs on with no record")
	}
}

// otherDeployment is a second connector on the host, whose sandbox runs a
// program of its own in the same directory as those of the first. It returns
// the boot id.
func (x *termEnv) otherDeployment(t *testing.T) (records sandboxRecords, boot string) {
	t.Helper()
	const sandbox = "brig-ubuntu-other"
	boot = strings.Repeat("ab", 16)
	rec, _, _ := x.record()
	rec.Sandbox, rec.SandboxRef, rec.BootID = sandbox, "ubuntu@other", boot
	records = newSandboxRecords(x.stateDir, "1b2d3e4f-2d3b-4f5a-9c7e-8a6f4c1e5a6b")
	if err := records.write(rec); err != nil {
		t.Fatal(err)
	}
	run, err := x.cfg.contain.terminal(rec, "", x.terms.path(boot))
	if err != nil {
		t.Fatal(err)
	}
	if err := hoststmt.EnsureDir(x.terms.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := termsup.Start(x.terms.path(boot), termsup.Job{Session: termSession, BootID: boot, Generation: 1,
		StartID: termStart(1), Cols: 80, Rows: 24, Argv: run.argv, Env: run.env}, run.supervisor); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		x.terms.end(boot)
		waitFor(t, func() bool { return !x.active(boot) })
	})
	return records, boot
}

// A refusal of one deployment ends its own programs and leaves those of another
// deployment on the host alone. It also ends one that no record names, and one
// whose record cannot be read, as nobody else would.
func TestARefusalLeavesAnotherDeploymentsProgramAlone(t *testing.T) {
	own := func(x *termEnv) string {
		return filepath.Join(newSandboxRecords(x.stateDir, managedConnector).dir, managedSandbox+".json")
	}
	for name, c := range map[string]struct {
		spoil func(*termEnv, sandboxRecords) error
		// runs is whether the refused deployment's program is left.
		runs bool
	}{
		"both have a record": {func(*termEnv, sandboxRecords) error { return nil }, false},
		"its record is gone": {func(x *termEnv, _ sandboxRecords) error { return os.Remove(own(x)) }, false},
		"its record cannot be read": {func(x *termEnv, _ sandboxRecords) error {
			return os.WriteFile(own(x), []byte("{"), 0o600)
		}, false},
		"one of the other's cannot be read": {func(_ *termEnv, other sandboxRecords) error {
			return os.WriteFile(filepath.Join(other.dir, "brig-bad.json"), []byte("{"), 0o600)
		}, false},
		"neither its record nor one of the other's can be read": {func(x *termEnv, other sandboxRecords) error {
			return errors.Join(os.WriteFile(own(x), []byte("{"), 0o600),
				os.WriteFile(filepath.Join(other.dir, "brig-bad.json"), []byte("{"), 0o600))
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			x := newTermEnv(t)
			log := &termAnswers{}
			checkConfirmed(t, "the start", answerTo(t, x.commander(t, log), log, x.startCommand("s1", startArgs(1, 1))), 1)
			records, other := x.otherDeployment(t)
			if err := c.spoil(x, records); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { x.terms.end(testBootID) })
			x.terms.endAll(x.stateDir, managedConnector)
			if c.runs {
				time.Sleep(200 * time.Millisecond)
			} else {
				waitFor(t, func() bool { return !x.active(testBootID) })
			}
			if got := x.active(testBootID); got != c.runs {
				t.Errorf("the program of the refused deployment runs: %v, want %v", got, c.runs)
			}
			// An end that was sent takes a moment to show.
			time.Sleep(300 * time.Millisecond)
			if !x.active(other) {
				t.Error("the program of the other deployment was ended")
			}
		})
	}
}

// Terminal commands that wait fill their own bound, and a stop delivered then is
// still taken.
func TestAStopIsTakenWhileStartsFillTheirSlots(t *testing.T) {
	x := newTermEnv(t)
	x.created(t, "build-2")
	reached, release := make(chan struct{}, 1), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	x.onLaunch(func(sandboxRecord) error { reached <- struct{}{}; <-release; return nil })
	// One start under many command ids: each waits for the one launch.
	var starts []controlroom.Command
	for i := range maxTerminalInFlight + 1 {
		starts = append(starts, x.startCommand(fmt.Sprint("s", i), startArgs(1, 1)))
	}
	x.deliver(starts...)
	x.start(t)
	t.Cleanup(free)
	select {
	case <-reached:
	case <-time.After(15 * time.Second):
		t.Fatalf("no start was launched\n%s", x.out)
	}
	settled := x.polls() + 20
	if !waitFor(t, func() bool { return x.polls() >= settled }) {
		t.Fatal("the agent does not poll")
	}
	x.deliver(x.managedNamed(cid("stop"), hoststmt.ManagedStop, "build-2"))
	if !waitFor(t, func() bool { return x.answered(cid("stop")) }) {
		t.Errorf("a stop was held back by starts that wait\n%s", x.out)
	}
	free()
	if !waitFor(t, func() bool { return len(x.results()) >= maxTerminalInFlight+1 }) {
		t.Fatalf("%d answers\n%s", len(x.results()), x.out)
	}
	settled = x.polls() + 20
	waitFor(t, func() bool { return x.polls() >= settled })
	// Each was delivered once, so the one past the bound has no answer.
	if n := len(x.results()); n != maxTerminalInFlight+1 {
		t.Errorf("%d answers, want those of %d starts and the stop", n, maxTerminalInFlight)
	}
}

// An end that comes while the next generation is launched is not judged by what
// the one before left: it ends the launch.
func TestAnEndDuringALaunchEndsThatGeneration(t *testing.T) {
	for name, script := range map[string]string{"the last one exited": "exit 0", "the last one was cut off": blunt} {
		t.Run(name, func(t *testing.T) {
			x := newTermEnv(t)
			log := &termAnswers{}
			m := x.commander(t, log)
			x.runs(script)
			checkConfirmed(t, "the first start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
			x.execs(t, 1)
			if script == blunt {
				x.terms.end(testBootID)
			}
			if !waitFor(t, func() bool { return !x.active(testBootID) }) {
				t.Fatal("the first program did not end")
			}
			x.runs(polite)
			reached, release := make(chan struct{}), make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			x.onLaunch(func(sandboxRecord) error { close(reached); <-release; return nil })
			var wg sync.WaitGroup
			defer wg.Wait()
			defer free()
			start, end := x.startCommand("s2", startArgs(2, 2)), x.endCommand("e2", testBootID, termSession, 2)
			wg.Go(func() { m.handle(context.Background(), start) })
			<-reached
			wg.Go(func() { m.handle(context.Background(), end) })
			told := func() bool {
				x.terms.mu.Lock()
				defer x.terms.mu.Unlock()
				l := x.terms.launching[testBootID]
				return l != nil && l.ended
			}
			if !waitFor(t, func() bool { return told() || len(log.of(end.ID)) > 0 }) {
				t.Fatal("the end did nothing")
			}
			if got := log.of(end.ID); len(got) != 0 {
				t.Errorf("the end was answered during the launch: %+v", got)
			}
			free()
			wg.Wait()
			checkRefused(t, "the second start", log.of(start.ID)[0], failureStartFailed)
			checkConfirmed(t, "the end", log.of(end.ID)[0], 2)
			if execs := x.hull.execs(t); len(execs) != 1 || x.active(testBootID) {
				t.Errorf("hull was run %d times, active %v; want no second program", len(execs), x.active(testBootID))
			}
		})
	}
}

// The start, the end and the report agree on a generation that did not start,
// whichever of them is asked first, and none claims more than the host knows.
func TestTheAnswersAgreeOnAStartThatFailed(t *testing.T) {
	for name, c := range map[string]struct {
		// lost has the supervisor die before it recorded a start, which it may
		// have made. Without, the agent died before it launched one.
		lost   bool
		end    string // the failure of the end, "" for confirmed
		report string
	}{
		"nothing was launched":    {false, "", controlroom.TerminalExited},
		"the supervisor was lost": {true, failureEndUnconfirmed, controlroom.TerminalLost},
	} {
		for _, startFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, start first %v", name, startFirst), func(t *testing.T) {
				x := newTermEnv(t)
				log := &termAnswers{}
				m := x.commander(t, log)
				rec, _, _ := x.record()
				if c.lost {
					checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
					x.crash(t)
					path := filepath.Join(x.terms.path(testBootID), "state.json")
					b, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					b = []byte(strings.Replace(string(b), `"state":"running"`, `"state":"starting"`, 1))
					if err := os.WriteFile(path, b, 0o600); err != nil {
						t.Fatal(err)
					}
					if st := x.inspect(t); st.Status != termsup.Lost || st.Began {
						t.Fatalf("the state is %+v", st)
					}
				} else {
					rec.Terminal = &terminalRecord{Session: termSession, Generation: 1, Starts: []terminalStart{
						{Start: termStart(1), Generation: 1, Cols: 80, Rows: 24, Workspace: "empty", Auth: "none"}}}
					x.writeRecord(t, rec)
				}
				start := func() {
					t.Helper()
					got := answerTo(t, m, log, x.startCommand("s2", startArgs(1, 1)))
					checkRefused(t, "the start", got, failureStartFailed)
					if says := strings.Contains(got.Detail, "did not start"); says == c.lost {
						t.Errorf("the start says %q", got.Detail)
					}
				}
				if startFirst {
					start()
				}
				got := answerTo(t, m, log, x.endCommand("e1", testBootID, termSession, 1))
				if c.end == "" {
					checkConfirmed(t, "the end", got, 1)
				} else {
					checkRefused(t, "the end", got, c.end)
				}
				term, err := x.terms.report(m.records, managedSandbox, rec.BootedAt)
				if err != nil || term == nil || term.State != c.report || (term.ExitKind == controlroom.TerminalNotStarted) == c.lost {
					t.Errorf("the report says %+v, %v, want %s", term, err, c.report)
				}
				if !startFirst {
					start()
				}
			})
		}
	}
}
