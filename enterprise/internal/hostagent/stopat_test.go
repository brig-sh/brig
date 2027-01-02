// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// The three together are what keep a sandbox from running more than 60 s past
// its stop time: one look late, one try that hangs, and the stop after it.
func TestStopperIsWithinTheBound(t *testing.T) {
	if late := stopEvery + stopPatience + stopEvery; late >= time.Minute {
		t.Errorf("a stop after one that hangs begins %v late", late)
	}
}

// testStopAfter is how long after its issue a version 1 create of these tests
// has its sandbox stopped.
const testStopAfter = 2 * time.Hour

// testBootID is the boot id in a record that these tests write themselves.
const testBootID = "0123456789abcdef0123456789abcdef"

// v1Env is a createEnv whose lease carries the policy web, whose stopper looks
// every few milliseconds, and whose kill takes effect in the fake list.
type v1Env struct {
	*createEnv
	// kills is what each kill answers, in turn, before one that works. mu
	// guards it.
	kills []readBack
}

func newV1Env(t *testing.T) *v1Env {
	t.Helper()
	v := &v1Env{createEnv: newCreateEnv(t)}
	v.leaseWith(policyEntry("web", 1, webSpec))
	v.cfg.contain.stopEvery, v.cfg.contain.stopHold = 5*time.Millisecond, 300*time.Millisecond
	v.cfg.contain.kill = func(sandbox string) readBack {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.ran = append(v.ran, "kill "+sandbox)
		if len(v.kills) > 0 {
			rb := v.kills[0]
			v.kills = v.kills[1:]
			return rb
		}
		v.rt.set(sandbox, stateStopped)
		return readBack{State: stateStopped, Confirmed: true}
	}
	return v
}

func (v *v1Env) record() (sandboxRecord, bool, error) {
	return newSandboxRecords(v.stateDir, managedConnector).read(managedSandbox)
}

func (v *v1Env) runs() bool {
	up, _ := v.rt.Running(managedSandbox)
	return up
}

// killed reports how many kills the stopper made.
func (v *v1Env) killed() int {
	n := 0
	for _, op := range v.ops() {
		if op == "kill "+managedSandbox {
			n++
		}
	}
	return n
}

// plantRecordLink puts a link where the record of the sandbox goes, and
// returns the file it names.
func plantRecordLink(t *testing.T, stateDir string) (target string) {
	t.Helper()
	target = filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("a person's"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := newSandboxRecords(stateDir, managedConnector).dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, managedSandbox+".json")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(target); err != nil || string(b) != "a person's" {
			t.Errorf("the file outside is now %q (%v)", b, err)
		}
	})
	return target
}

// v1Record is the record of the version 1 create c1, before its boot.
func (v *v1Env) v1Record() sandboxRecord {
	return sandboxRecord{V: 1, Command: cid("c1"), Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", Policy: "policy:web",
		PolicyRevision: 1, PolicyDigest: specDigest(webSpec), BootID: testBootID, StopAt: v.clock.now().Add(testStopAfter)}
}

// writeRecord writes r, and has brig's boot records and the run journal hold
// the boot it names, if any.
func (v *v1Env) writeRecord(t *testing.T, r sandboxRecord) {
	t.Helper()
	if err := newSandboxRecords(v.stateDir, managedConnector).write(r); err != nil {
		t.Fatal(err)
	}
	if !r.BootedAt.IsZero() {
		v.boots[r.Sandbox] = bootInfo{BootedAt: r.BootedAt}
		journalBoot(t, v.stateDir, r.Sandbox, v.deployment, hostlease.FormatBootedAt(r.BootedAt))
	}
}

// v1Booted leaves what a version 1 create leaves that worked: its sandbox
// running, to be stopped testStopAfter from now.
func (v *v1Env) v1Booted(t *testing.T) {
	t.Helper()
	r := v.v1Record()
	r.BootedAt, r.Started = v.clock.now(), true
	v.writeRecord(t, r)
	v.rt.set(managedSandbox, stateRunning)
}

// settled gives the stopper the time of many looks.
func settled() { time.Sleep(60 * time.Millisecond) }

// The stop comes from the host alone. It does not need the gate, the lease or
// the deployment, and not the agent that armed it.
func TestStopAtHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		// arrange changes the host before the agent that is to stop the
		// sandbox runs, and meanwhile changes it while that agent runs.
		arrange, meanwhile func(*testing.T, *v1Env)
		// late is whether the time comes before that agent runs.
		late bool
	}{
		{name: "after a restart of the agent"},
		{name: "while no agent ran", late: true},
		{name: "after a reboot", late: true, arrange: func(_ *testing.T, v *v1Env) {
			// The guest came down with the host, and something brought it up
			// again. The agent comes up before the runtime does.
			v.rt.set(managedSandbox, stateStopped)
			v.rt.set(managedSandbox, stateRunning)
			found, tried := v.cfg.runtime, atomic.Bool{}
			v.cfg.contain.list = nil
			v.cfg.runtime = func() (sandboxRuntime, error) {
				if !tried.Swap(true) {
					return nil, brigruntime.ErrNoRuntime
				}
				return found()
			}
		}},
		{name: "while the gate is closed", meanwhile: func(t *testing.T, v *v1Env) {
			if !v.dropManage(t) {
				t.Errorf("the gate did not close:\n%s", v.out)
			}
		}},
		{name: "while the Control Room is unreachable", arrange: func(_ *testing.T, v *v1Env) { v.srv.Close() }},
		{name: "while the Control Room does not answer", arrange: func(_ *testing.T, v *v1Env) {
			v.mr.mu.Lock()
			v.mr.hang = true
			v.mr.mu.Unlock()
			if err := v.leases.ForgetManaged(v.deployment); err != nil {
				panic(err)
			}
		}},
		{name: "while the host enrolled again under another connector", arrange: func(t *testing.T, v *v1Env) {
			v.rec.ConnectorID = "11111111-2222-4333-8444-555555555555"
			v.save(t)
			v.mr.room.mu.Lock()
			v.mr.room.expect.Connector = v.rec.ConnectorID
			v.mr.room.mu.Unlock()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newV1Env(t)
			v.v1Booted(t)
			if tc.arrange != nil {
				tc.arrange(t, v)
			}
			if tc.late {
				v.clock.add(testStopAfter)
			}
			done, cancel := v.start(t)
			if !tc.late {
				if tc.meanwhile != nil {
					tc.meanwhile(t, v)
				}
				settled()
				if v.killed() != 0 || !v.runs() {
					t.Fatalf("stopped before its time:\n%s", v.out)
				}
				v.clock.add(testStopAfter)
			}
			if !waitFor(t, func() bool { return !v.runs() }) {
				t.Fatalf("still runs past its stop time:\n%s", v.out)
			}
			cancel()
			_ = ended(t, done)
			if !v.logged("sandbox " + managedSandbox + " is stopped, by its stop time") {
				t.Errorf("the log does not say so:\n%s", v.out)
			}
		})
	}
}

// A version 0 sandbox has no stop time.
func TestStopperLeavesAVersion0SandboxAlone(t *testing.T) {
	v := newV1Env(t)
	cmd, _ := v.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	v.deliver(cmd)
	v.runUntil(t, func() bool { return len(v.results()) == 1 })
	v.clock.add(100 * 24 * time.Hour)
	v.runUntil(t, func() bool { settled(); return true })
	if v.killed() != 0 || !v.runs() {
		t.Errorf("%d kills, running %v", v.killed(), v.runs())
	}
}

// A stop that fails is tried again until the runtime says that the sandbox is
// stopped, and is not a line in the log for each try.
func TestStopIsRetriedUntilItReadsBack(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	stuck := readBack{State: stateRunning, Detail: "the sandbox is still running after the stop"}
	v.kills = []readBack{stuck, stuck, {State: stateUnknown, Detail: "the list could not be read"}}
	v.clock.add(testStopAfter)
	v.runUntil(t, func() bool { return !v.runs() })
	if n := v.killed(); n != 4 {
		t.Errorf("%d stops, want three that failed and one that worked", n)
	}
	if n := v.count("still running after the stop"); n != 1 {
		t.Errorf("%d lines for the same failure, want one:\n%s", n, v.out)
	}
	v.runUntil(t, func() bool { settled(); return true })
	if n := v.killed(); n != 4 {
		t.Errorf("%d stops of a stopped sandbox", n-4)
	}
}

// A list that cannot be read is no reason to wait with the stop.
func TestStopGoesOnWithoutAList(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.cfg.contain.list = func() ([]brigruntime.Instance, error) { return nil, errors.New("the runtime is down") }
	v.clock.add(testStopAfter)
	v.runUntil(t, func() bool { return !v.runs() })
}

// A runtime can list one name twice. A stopped row, before or after the one of a
// sandbox that runs, does not keep it up past its time.
func TestStopReadsEveryRowOfTheSandbox(t *testing.T) {
	for _, states := range [][]string{{stateRunning, stateStopped}, {stateStopped, stateRunning}} {
		t.Run(strings.Join(states, " then "), func(t *testing.T) {
			v := newV1Env(t)
			v.v1Booted(t)
			v.cfg.contain.list = func() ([]brigruntime.Instance, error) {
				if !v.runs() {
					return []brigruntime.Instance{{Name: managedSandbox, State: stateStopped}}, nil
				}
				var rows []brigruntime.Instance
				for _, state := range states {
					rows = append(rows, brigruntime.Instance{Name: managedSandbox, State: state})
				}
				return rows, nil
			}
			v.clock.add(testStopAfter)
			v.runUntil(t, func() bool { return !v.runs() })
		})
	}
}

// A sandbox someone starts again past its time is stopped again.
func TestStopHoldsForASandboxStartedAgain(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.clock.add(testStopAfter)
	done, cancel := v.start(t)
	for i := range 2 {
		if !waitFor(t, func() bool { return !v.runs() }) {
			t.Fatalf("still runs, start %d:\n%s", i, v.out)
		}
		v.rt.set(managedSandbox, stateRunning)
	}
	if !waitFor(t, func() bool { return !v.runs() }) {
		t.Errorf("still runs:\n%s", v.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
}

// The clock decides anew at each look. One that jumps forward an hour brings
// the stop with it; one that jumps back an hour puts it off, and does not drop
// it; and one that jumps back once a stop began does not end that stop.
func TestStopAtWithAClockThatJumps(t *testing.T) {
	t.Run("forward", func(t *testing.T) {
		v := newV1Env(t)
		v.v1Booted(t)
		v.clock.add(testStopAfter - time.Hour)
		done, cancel := v.start(t)
		settled()
		if v.killed() != 0 {
			t.Fatal("stopped an hour early")
		}
		v.clock.add(time.Hour)
		if !waitFor(t, func() bool { return !v.runs() }) {
			t.Errorf("still runs:\n%s", v.out)
		}
		cancel()
		_ = ended(t, done)
	})
	t.Run("back", func(t *testing.T) {
		v := newV1Env(t)
		v.v1Booted(t)
		v.clock.add(testStopAfter - time.Second)
		done, cancel := v.start(t)
		settled()
		v.clock.add(-time.Hour)
		v.clock.add(time.Hour - time.Second)
		settled()
		if v.killed() != 0 {
			t.Error("stopped before the clock said so")
		}
		v.clock.add(2 * time.Second)
		if !waitFor(t, func() bool { return !v.runs() }) {
			t.Errorf("still runs:\n%s", v.out)
		}
		cancel()
		_ = ended(t, done)
	})
	t.Run("back in the middle of a stop", func(t *testing.T) {
		v := newV1Env(t)
		v.v1Booted(t)
		for range 20 {
			v.kills = append(v.kills, readBack{State: stateRunning, Detail: "stuck"})
		}
		v.clock.add(testStopAfter)
		done, cancel := v.start(t)
		if !waitFor(t, func() bool { return v.killed() > 0 }) {
			t.Fatalf("no stop began:\n%s", v.out)
		}
		v.clock.add(-time.Hour)
		if !waitFor(t, func() bool { return !v.runs() }) {
			t.Errorf("still runs, after %d stops:\n%s", v.killed(), v.out)
		}
		cancel()
		_ = ended(t, done)
	})
}

// testStopper is a stopper of its own over the records of v.
func (v *v1Env) testStopper(t *testing.T) *stopper {
	cfg := v.cfg
	cfg.contain.boot = func(sandbox string) bootInfo { return v.cfg.boots()[sandbox] }
	cfg.contain.list = v.rt.List
	return cfg.newStopper(v.stateDir, t.Logf)
}

// testPatience is how long a stopper of these tests waits for a runtime that
// hangs.
const testPatience = 25 * time.Millisecond

// lookFor has s look every few milliseconds, for several times testPatience.
func lookFor(s *stopper) {
	for end := time.Now().Add(8 * testPatience); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		s.sweep()
	}
}

func (v *v1Env) armedRecord(t *testing.T) sandboxRecord {
	t.Helper()
	rec := v.v1Record()
	v.writeRecord(t, rec)
	return rec
}

// A stop time is armed only when the disk holds it, for this boot and in time
// to come.
func TestArmReadsTheRecordBack(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*testing.T, *v1Env, *sandboxRecord)
		want   string
	}{
		"as it was written": {change: func(*testing.T, *v1Env, *sandboxRecord) {}},
		"no record": {want: "does not read back", change: func(t *testing.T, v *v1Env, r *sandboxRecord) {
			if err := newSandboxRecords(v.stateDir, managedConnector).remove(r.Sandbox); err != nil {
				t.Fatal(err)
			}
		}},
		"another stop time": {want: "another stop time", change: func(_ *testing.T, _ *v1Env, r *sandboxRecord) {
			r.StopAt = r.StopAt.Add(-time.Minute)
		}},
		"another boot id": {want: "another stop time or boot id", change: func(_ *testing.T, _ *v1Env, r *sandboxRecord) {
			r.BootID = strings.Repeat("f", 32)
		}},
		"another create": {want: "does not read back", change: func(_ *testing.T, _ *v1Env, r *sandboxRecord) { r.Command = cid("c2") }},
		"a time that passed": {want: errStopAtPassed.Error(), change: func(_ *testing.T, v *v1Env, _ *sandboxRecord) {
			v.clock.add(testStopAfter)
		}},
	} {
		v := newV1Env(t)
		rec := v.armedRecord(t)
		tc.change(t, v, &rec)
		err := v.testStopper(t).arm(rec)
		if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

// A record that cannot be read any more is kept as it was read: a link planted
// over it is not followed, and does not take the stop away.
func TestStopHoldsWhenTheRecordCannotBeRead(t *testing.T) {
	v := newV1Env(t)
	v.armedRecord(t)
	v.rt.set(managedSandbox, stateRunning)
	s := v.testStopper(t)
	if n := len(s.armed()); n != 1 {
		t.Fatalf("%d records armed, want one", n)
	}
	path := filepath.Join(newSandboxRecords(v.stateDir, managedConnector).dir, managedSandbox+".json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	plantRecordLink(t, v.stateDir)
	v.clock.add(testStopAfter)
	s.sweep()
	s.drain()
	if v.killed() != 1 {
		t.Errorf("%d stops, want one", v.killed())
	}
	// One that is gone is no longer armed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if n := len(s.armed()); n != 0 {
		t.Errorf("%d records armed once the record is gone", n)
	}
}

// A stop that hangs holds up neither the next try nor the stop of another
// sandbox, and the tries that hang are bounded.
func TestAStopThatHangsIsNotTheLast(t *testing.T) {
	v := newV1Env(t)
	rec := v.armedRecord(t)
	rec.Sandbox, rec.Command = "brig-ubuntu-build-2", cid("c2")
	if err := newSandboxRecords(v.stateDir, managedConnector).write(rec); err != nil {
		t.Fatal(err)
	}
	v.rt.set(managedSandbox, stateRunning)
	v.rt.set("brig-ubuntu-build-2", stateRunning)
	release := make(chan struct{})
	s := v.testStopper(t)
	s.patience = testPatience
	lines := logOf(s)
	works := s.kill
	calls := make(chan string, 100)
	s.kill = func(sandbox string) readBack {
		calls <- sandbox
		if sandbox == managedSandbox {
			<-release
		}
		return works(sandbox)
	}
	v.clock.add(testStopAfter)
	lookFor(s)
	if up, _ := v.rt.Running("brig-ubuntu-build-2"); up {
		t.Error("the other sandbox waits for the stop that hangs")
	}
	hung := 0
	for len(calls) > 0 {
		if <-calls == managedSandbox {
			hung++
		}
	}
	if hung != maxStopTries {
		t.Errorf("%d tries of the stop that hangs, want %d", hung, maxStopTries)
	}
	said := 0
	for _, line := range lines() {
		if strings.Contains(line, managedSandbox+" is past its stop time") && strings.Contains(line, "3 tries have had no answer") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("the log says %d times that the sandbox could not be stopped, want once: %q", said, lines())
	}
	close(release)
	s.drain()
	if v.runs() {
		t.Error("still runs once the runtime answers")
	}
}

// A list that hangs does not hold up the stop for good either.
func TestAListThatHangsIsNotTheLast(t *testing.T) {
	v := newV1Env(t)
	v.armedRecord(t)
	v.rt.set(managedSandbox, stateRunning)
	release := make(chan struct{})
	defer close(release)
	s := v.testStopper(t)
	s.patience = testPatience
	first := make(chan struct{}, 1)
	first <- struct{}{}
	s.list = func() ([]brigruntime.Instance, error) {
		select {
		case <-first:
			<-release
		default:
		}
		return v.rt.List()
	}
	v.clock.add(testStopAfter)
	lookFor(s)
	if v.runs() {
		t.Error("still runs: the stop waits for a list that hangs")
	}
}

// logOf has s log into the lines it returns.
func logOf(s *stopper) func() []string {
	var mu sync.Mutex
	var lines []string
	s.logf = func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, a...))
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(lines)
	}
}

// Nor does the stop wait when no list ever answers. One that was stopped, or
// that hangs, is not a line in the log for each look.
func TestStopsGoOnWhileEveryListHangs(t *testing.T) {
	v := newV1Env(t)
	v.armedRecord(t)
	v.rt.set(managedSandbox, stateRunning)
	release := make(chan struct{})
	s := v.testStopper(t)
	s.patience = testPatience
	lines := logOf(s)
	s.list = func() ([]brigruntime.Instance, error) { <-release; return v.rt.List() }
	v.clock.add(testStopAfter)
	lookFor(s)
	if v.runs() {
		t.Error("still runs: the stop waits for the lists that hang")
	}
	if got := lines(); len(got) != 3 || !strings.Contains(got[0], "has not answered with its list") ||
		!strings.Contains(got[1], "its stop time") || !strings.Contains(got[2], "is stopped") {
		t.Errorf("the log is %q, want one line each for the list, the stop and its end", got)
	}
	// Once a list answers, a stop is news again.
	close(release)
	s.wg.Wait()
	v.rt.set(managedSandbox, stateRunning)
	s.sweep()
	s.wg.Wait()
	if n := len(lines()); v.runs() || n != 5 {
		t.Errorf("running %v after %q, want the sandbox someone started again stopped, and logged", v.runs(), lines())
	}
}

// A stop that works and whose read-back hangs, as the list of the same runtime
// does, ran for the sandbox all the same. Once the runtime answers, a sandbox
// that someone started again meanwhile is stopped too.
func TestStopsGoOnWhileTheirReadBackHangs(t *testing.T) {
	v := newV1Env(t)
	v.armedRecord(t)
	v.rt.set(managedSandbox, stateRunning)
	release := make(chan struct{})
	s := v.testStopper(t)
	s.patience = testPatience
	s.list = func() ([]brigruntime.Instance, error) { <-release; return v.rt.List() }
	works := s.kill
	s.kill = func(sandbox string) readBack {
		rb := works(sandbox)
		<-release
		return rb
	}
	v.clock.add(testStopAfter)
	lookFor(s)
	if v.runs() {
		t.Error("still runs: the stop waits for a read-back that hangs")
	}
	if n := v.killed(); n != maxStopTries {
		t.Errorf("%d stops wait for their read-back, want %d", n, maxStopTries)
	}
	v.rt.set(managedSandbox, stateRunning)
	close(release)
	s.wg.Wait()
	s.sweep()
	s.wg.Wait()
	if v.runs() {
		t.Error("still runs once the runtime answers")
	}
}

// A list that takes longer than a look is waited for: without it, a sandbox that
// is stopped already would be stopped again at each look.
func TestAListThatIsSlowIsWaitedFor(t *testing.T) {
	v := newV1Env(t)
	v.armedRecord(t)
	v.rt.set(managedSandbox, stateStopped)
	release := make(chan struct{})
	s := v.testStopper(t)
	asked := make(chan struct{}, 100)
	s.list = func() ([]brigruntime.Instance, error) { asked <- struct{}{}; <-release; return v.rt.List() }
	v.clock.add(testStopAfter)
	for range 20 {
		s.sweep()
	}
	close(release)
	s.wg.Wait()
	if n := v.killed(); n != 0 || len(asked) != 1 {
		t.Errorf("%d stops of a stopped sandbox and %d lists, want none and one", n, len(asked))
	}
}

// A sandbox under the name is left alone only when it is shown to be a
// person's: another boot, on a home that is not the agent's. One boot of the
// agent's own home by someone else is stopped.
func TestStopperLeavesOnlyAPersonsSandbox(t *testing.T) {
	for _, persons := range []bool{true, false} {
		v := newV1Env(t)
		v.v1Booted(t)
		// Run again with brig since.
		v.boots[managedSandbox] = bootInfo{BootedAt: v.clock.now().Add(time.Minute)}
		home := newSandboxHomes(v.stateDir, managedConnector).path(managedSandbox)
		if persons {
			home = t.TempDir()
		}
		plantSession(t, v.stateDir, "ubuntu@build-1", managedSandbox, home, false)
		v.clock.add(testStopAfter)
		v.runUntil(t, func() bool { settled(); return true })
		if v.runs() != persons {
			t.Errorf("a person's: %v, and it runs: %v", persons, v.runs())
		}
	}
}

// A sandbox that still boots has no boot in brig's records. Its home, which brig
// recorded before it, or the session of an older boot, says whose it is. With
// nothing to say so it is the agent's.
func TestStopperLeavesAPersonsSandboxThatStillBoots(t *testing.T) {
	const own = "own"
	for name, tc := range map[string]struct{ booting, session string }{
		"a person's home":                        {booting: "/home/person/x"},
		"a person's session":                     {session: "/home/person/x"},
		"a person's home on the agent's session": {booting: "/home/person/x", session: own},
		"the agent's home":                       {booting: own},
		"the agent's session":                    {session: own},
		"nothing":                                {},
	} {
		t.Run(name, func(t *testing.T) {
			v := newV1Env(t)
			v.v1Booted(t)
			agents := newSandboxHomes(v.stateDir, managedConnector).path(managedSandbox)
			persons := strings.Contains(tc.booting+tc.session, "person")
			at := func(home string) string {
				if home == own {
					return agents
				}
				return home
			}
			v.boots[managedSandbox] = bootInfo{Home: at(tc.booting)}
			if tc.session != "" {
				blob := fmt.Sprintf(`{"ubuntu@build-1": {"home": %q, "sandbox": %q, "runtime": "hull"}}`, at(tc.session), managedSandbox)
				if err := os.WriteFile(filepath.Join(v.stateDir, "sessions.json"), []byte(blob), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			v.clock.add(testStopAfter)
			s := v.testStopper(t)
			s.sweep()
			s.wg.Wait()
			if v.runs() != persons {
				t.Errorf("a person's: %v, and it runs: %v", persons, v.runs())
			}
		})
	}
}

// The agent reads both homes from the record that brig writes.
func TestTheAgentReadsTheHomeOfABootThatHasBegun(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	path := filepath.Join(os.Getenv("BRIG_STATE_DIR"), "boots.json")
	if err := os.WriteFile(path, []byte(`{"brig-x": {"home": "/home/person/x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b := bootRecords()["brig-x"]; b.Home != "/home/person/x" || !b.BootedAt.IsZero() {
		t.Errorf("the boot is %+v, want its home and no time", b)
	}
}

// staying is an agent that ended for good and stays, over a list that the test
// gives. Each look at the runtime may take 10 s.
func (v *v1Env) staying(t *testing.T, list func() ([]brigruntime.Instance, error)) (s *stopper, lines func() []string,
	mark func(string), cancel context.CancelFunc, done chan error) {
	t.Helper()
	v.v1Booted(t)
	s = v.testStopper(t)
	s.every, s.list = 10*time.Second, list
	lines = logOf(s)
	var reason atomic.Value
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done = make(chan error, 1)
	go func() {
		done <- s.stay(ctx, noRestart{errors.New("the host is revoked")}, func() (string, bool) {
			r, ok := reason.Load().(string)
			return r, ok
		})
	}()
	return s, lines, func(r string) { reason.Store(r) }, cancel, done
}

// A runtime that does not answer holds up neither a signal nor an enrollment,
// whose marker is gone again after a few seconds, and is asked once meanwhile.
func TestAnAgentThatStaysWatchesWhileTheRuntimeHangs(t *testing.T) {
	for name, tc := range map[string]struct {
		end  func(mark func(string), cancel context.CancelFunc)
		want func(error) bool
	}{
		"a signal": {end: func(_ func(string), cancel context.CancelFunc) { cancel() },
			want: func(err error) bool { return err == nil }},
		"an enrollment": {end: func(mark func(string), _ context.CancelFunc) { mark(hostlease.StopManagedEnrolledAgain) },
			want: func(err error) bool { return err != nil && !errors.Is(err, ErrNoRestart) }},
	} {
		t.Run(name, func(t *testing.T) {
			release, asked := make(chan struct{}), make(chan struct{}, 100)
			defer close(release)
			_, _, mark, cancel, done := newV1Env(t).staying(t, func() ([]brigruntime.Instance, error) {
				asked <- struct{}{}
				<-release
				return nil, errors.New("the test is over")
			})
			<-asked
			time.Sleep(2 * stopCheck)
			tc.end(mark, cancel)
			select {
			case err := <-done:
				if !tc.want(err) {
					t.Errorf("err = %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Error("the agent waits for the runtime")
			}
			if n := len(asked); n != 0 {
				t.Errorf("the runtime was asked %d more times while it did not answer", n)
			}
		})
	}
}

// A list that takes longer than a look is still an answer: an agent that ended
// for good sees that its sandboxes are stopped, and ends.
func TestAnAgentThatStaysTakesASlowList(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.rt.set(managedSandbox, stateStopped)
	s := v.testStopper(t)
	lines := logOf(s)
	s.list = func() ([]brigruntime.Instance, error) {
		time.Sleep(10 * s.every)
		return v.rt.List()
	}
	done := make(chan error, 1)
	go func() {
		done <- s.stay(t.Context(), noRestart{errors.New("the host is revoked")}, func() (string, bool) { return "", false })
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNoRestart) || len(lines()) != 0 {
			t.Errorf("err = %v, and the log says %q", err, lines())
		}
	case <-time.After(5 * time.Second):
		t.Errorf("the agent never takes the answer: %q", lines())
	}
}

// A runtime that was killed during the pull of the image lists the sandbox as
// being created for good, and refuses to stop it. An agent that ended for good
// waits for one that may still boot, and not for ever.
func TestAnAgentThatStaysLeavesACreateThatNeverEnds(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.rt.set(managedSandbox, stateCreating)
	s := v.testStopper(t)
	for _, tc := range []struct {
		after time.Duration
		owed  bool
	}{{0, true}, {createGrace, true}, {time.Second, false}} {
		v.clock.add(tc.after)
		if tc.after == 0 {
			v.clock.add(testStopAfter)
		}
		if o := s.owes(false, s.patience); o.owed != tc.owed || o.unread != nil {
			t.Errorf("%v later: %+v, want owed %v", tc.after, o, tc.owed)
		}
		s.wg.Wait()
	}
	v.rt.set(managedSandbox, stateRunning)
	if !s.owes(false, s.patience).owed {
		t.Error("a sandbox that runs is not waited for")
	}
}

// An enrollment waits a few seconds for the agent, and the next agent goes on
// with the stops. So one that systemd starts again does not stay for them.
func TestAnEnrollmentEndsTheStayBeforeARestart(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.clock.add(testStopAfter)
	s := v.testStopper(t)
	s.hold = time.Minute
	s.kill = func(string) readBack { return readBack{State: stateRunning, Detail: "stuck"} }
	why, at := stopMarkerError(hostlease.StopManagedEnrolledAgain), time.Now()
	err := s.stay(t.Context(), why, func() (string, bool) { return hostlease.StopManagedEnrolledAgain, true })
	if err != why || time.Since(at) > 5*time.Second {
		t.Errorf("err = %v after %v, want it at once", err, time.Since(at))
	}
}

// An agent that cannot read the list stays, as a sandbox may run past its time.
// The log says what it waits for and what ends that.
func TestAnAgentThatCannotReadTheListSaysWhatItWaitsFor(t *testing.T) {
	v := newV1Env(t)
	_, lines, _, cancel, done := v.staying(t, func() ([]brigruntime.Instance, error) {
		return nil, errors.New("no runtime was found on this host")
	})
	if !waitFor(t, func() bool { return len(lines()) > 0 }) {
		t.Fatal("the agent says nothing")
	}
	for _, want := range []string{"list of sandboxes cannot be read (no runtime was found on this host)",
		"waits for a list that shows each sandbox with a stop time stopped", "To end the wait", "the host is revoked"} {
		if got := lines()[0]; !strings.Contains(got, want) || len(got) > 1000 {
			t.Errorf("the line is %q, want it to say %q", got, want)
		}
	}
	select {
	case err := <-done:
		t.Fatalf("the agent ended with %v and does not stay", err)
	default:
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("err = %v after a signal", err)
	}
}

// An agent that ends for good is followed by none, as systemd does not start it
// again. It stays for the stop times it armed, and no longer: until they are
// kept, a signal comes, or an enrollment asks for a restart.
func TestAnAgentThatEndsForGoodStaysForItsStops(t *testing.T) {
	refused := func(t *testing.T) (*v1Env, *agentRun, context.CancelFunc) {
		v := newV1Env(t)
		v.v1Booted(t)
		if err := v.leases.ForgetManaged(v.deployment); err != nil {
			t.Fatal(err)
		}
		v.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
		done, cancel := v.start(t)
		if !waitFor(t, func() bool { return v.logged("stays until the sandboxes that have a stop time are stopped") }) {
			t.Fatalf("the agent does not stay:\n%s", v.out)
		}
		settled()
		if !done.running() || v.killed() != 0 {
			t.Fatalf("running %v, %d stops", done.running(), v.killed())
		}
		return v, done, cancel
	}
	t.Run("until the stop", func(t *testing.T) {
		v, done, _ := refused(t)
		v.clock.add(testStopAfter)
		if err := ended(t, done); !errors.Is(err, ErrNoRestart) || v.runs() {
			t.Errorf("err = %v, running %v, want the refusal once the sandbox is stopped\n%s", err, v.runs(), v.out)
		}
	})
	t.Run("until a signal", func(t *testing.T) {
		v, done, cancel := refused(t)
		cancel()
		if err := ended(t, done); err != nil || !v.runs() {
			t.Errorf("err = %v, running %v, want the sandbox left as it is", err, v.runs())
		}
	})
	t.Run("until an enrollment", func(t *testing.T) {
		v, done, _ := refused(t)
		if err := hostlease.WriteStopMarker(v.stateDir, v.deployment, hostlease.StopManagedEnrolledAgain, testNow); err != nil {
			t.Fatal(err)
		}
		if err := ended(t, done); err == nil || errors.Is(err, ErrNoRestart) {
			t.Errorf("err = %v, want one that systemd restarts for", err)
		}
	})
}

// The stops do not wait for the gate: an agent whose gate never opens keeps
// them, and one that systemd restarts stays for those that are due.
func TestStopComesBeforeTheGate(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.clock.add(testStopAfter)
	v.cfg.MachineID = func() (string, error) { return "another machine", nil }
	v.kills = []readBack{{State: stateRunning, Detail: "stuck"}}
	opened := v.count("the gate is open")
	done, _ := v.start(t)
	if err := ended(t, done); err == nil {
		t.Error("the gate opened on another machine")
	}
	if v.runs() {
		t.Errorf("the agent ended with the sandbox past its time:\n%s", v.out)
	}
	if v.count("the gate is open") != opened {
		t.Error("the gate opened")
	}
}

// An agent that systemd starts again does not stay longer than stopHold for a
// stop that does not work: the next agent goes on with it.
func TestAnAgentThatIsRestartedDoesNotStayForLong(t *testing.T) {
	v := newV1Env(t)
	v.v1Booted(t)
	v.clock.add(testStopAfter)
	s := v.testStopper(t)
	s.kill = func(string) readBack { return readBack{State: stateRunning, Detail: "stuck"} }
	none := func() (string, bool) { return "", false }
	why := errors.New("the secret store does not answer")
	at := time.Now()
	if err := s.stay(context.Background(), why, none); err != why {
		t.Errorf("err = %v", err)
	}
	if stayed := time.Since(at); stayed < s.hold || stayed > 10*s.hold {
		t.Errorf("stayed %v, want about %v", stayed, s.hold)
	}
	// And not at all with nothing due.
	v.clock.add(-time.Hour)
	s = v.testStopper(t)
	at = time.Now()
	if err := s.stay(context.Background(), why, none); err != why || time.Since(at) >= s.hold {
		t.Errorf("err = %v after %v, want it at once", err, time.Since(at))
	}
}
