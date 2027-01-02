// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/wrap"
)

var bootIDShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

// newV1CreateEnv is newV1Env with a load that honours what it is asked for.
func newV1CreateEnv(t *testing.T) *v1Env {
	t.Helper()
	v := newV1Env(t)
	v.altered(nil)
	return v
}

// altered has the load honour what the request asks for, as the real one does,
// and then change what it resolved.
func (v *v1Env) altered(change func(*loadedSandbox)) {
	v.alter = func(l *loadedSandbox) {
		v.cmu.Lock()
		l.NoHostCredentials = v.loads[len(v.loads)-1].NoHostCredentials
		v.cmu.Unlock()
		if change != nil {
			change(l)
		}
	}
}

// v1Statement is a version 1 command of kind for ubuntu@build-1.
func (v *v1Env) v1Statement(id, kind, args string) (controlroom.Command, []byte) {
	now := v.clock.now()
	stmt := managedStmtArgs(id, kind, "build-1", args, now, now.Add(10*time.Minute))
	stmt = []byte(strings.Replace(string(stmt), hoststmt.ManagedCommandType, hoststmt.ManagedCommandV1Type, 1))
	return delivered(id, stmt, v.signer.Sign(stmt)), stmt
}

// v1Create is a version 1 create of ubuntu@build-1 under the policy web of
// spec, to be stopped at stopAt.
func (v *v1Env) v1Create(id, spec string, stopAt time.Time) (controlroom.Command, []byte) {
	return v.v1Statement(id, hoststmt.ManagedCreate, fmt.Sprintf(`{"cpus":1,"host_credentials":"none","mem_mb":512,"name":"NAME",`+
		`"policy":"policy:web","policy_digest":"%s","policy_revision":1,"profile":"ubuntu","stop_at":"%s"}`,
		specDigest(spec), stopAt.UTC().Format(time.RFC3339)))
}

// checkFailed checks that r is a create answered failed with failure, and that
// nothing was booted for it.
func (v *v1Env) checkFailed(t *testing.T, r roomResult, failure string) {
	t.Helper()
	got := managedPayload(t, r)
	if got.Confirmed || got.Result.Failure != failure || got.Detail == "" || got.Result.BootID != "" {
		t.Errorf("result %s, want failed with %q", r.raw, failure)
	}
	if _, started := v.counts(); started != 0 || v.runs() {
		t.Errorf("%d starts, running %v, want nothing booted", started, v.runs())
	}
}

// A version 1 create boots once, with its boot id and its stop time on disk
// before the boot, and answers that boot id each time it is delivered.
func TestV1CreateAnswersTheBootIDItRecordedBeforeTheBoot(t *testing.T) {
	v := newV1CreateEnv(t)
	stopAt := v.clock.now().Add(testStopAfter)
	var before sandboxRecord
	var beforeErr error
	v.altered(func(l *loadedSandbox) {
		start := l.start
		l.start = func() error {
			var ok bool
			if before, ok, beforeErr = v.record(); !ok && beforeErr == nil {
				beforeErr = errors.New("there is no record")
			}
			return start()
		}
	})
	cmd, stmt := v.v1Create(cid("c1"), webSpec, stopAt)
	v.runDelivering(t, func() bool { return len(v.results()) == 1 }, cmd)
	got := managedPayload(t, v.results()[0])
	want := managedRecord{Op: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), Policy: "policy:web",
		PolicyRevision: 1, PolicyDigest: specDigest(webSpec), BootID: before.BootID}
	if !got.Confirmed || got.Result != want || !bootIDShape.MatchString(got.Result.BootID) {
		t.Fatalf("result %s, want confirmed with %+v", v.results()[0].raw, want)
	}
	if beforeErr != nil || !before.StopAt.Equal(stopAt) || !before.BootedAt.IsZero() {
		t.Errorf("at the boot the record was %+v (%v), want the stop time %v and no boot yet", before, beforeErr, stopAt)
	}
	v.cmu.Lock()
	if !v.loads[0].NoHostCredentials {
		t.Error("the load was not asked to keep the credentials of the host out")
	}
	if _, bounded := v.loads[0].Ctx.Deadline(); !bounded {
		t.Error("the start is not bounded by the stop time")
	}
	v.cmu.Unlock()
	rec, ok, err := v.record()
	if err != nil || !ok || rec.BootID != before.BootID || !rec.StopAt.Equal(stopAt) || !rec.Started {
		t.Errorf("the record is %+v, %v, %v", rec, ok, err)
	}
	dir := newSandboxRecords(v.stateDir, managedConnector).dir
	for path, want := range map[string]os.FileMode{dir: 0o700 | os.ModeDir, filepath.Join(dir, managedSandbox+".json"): 0o600} {
		if fi, err := os.Lstat(path); err != nil || fi.Mode() != want {
			t.Errorf("%s is %v (%v), want %v", path, fi, err, want)
		}
	}
	// To the next agent, long after.
	v.runDelivering(t, func() bool { return len(v.results()) == 2 }, cmd)
	if again := managedPayload(t, v.results()[1]); again.Result != want {
		t.Errorf("delivered again it answers %+v, want the same", again.Result)
	}
	if _, started := v.counts(); started != 1 {
		t.Errorf("%d starts, want one", started)
	}
}

// A version 0 create leaves the record it always left, and answers no boot id.
func TestV0CreateHasNoBootIDAndNoStopTime(t *testing.T) {
	v := newV1CreateEnv(t)
	cmd, _ := v.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	v.deliver(cmd)
	v.runUntil(t, func() bool { return len(v.results()) == 1 })
	if raw := v.results()[0].raw; !managedPayload(t, v.results()[0]).Confirmed || strings.Contains(raw, "boot_id") {
		t.Errorf("result %s, want confirmed with no boot id", raw)
	}
	blob, err := os.ReadFile(filepath.Join(newSandboxRecords(v.stateDir, managedConnector).dir, managedSandbox+".json"))
	if err != nil || strings.Contains(string(blob), "boot_id") || strings.Contains(string(blob), "stop_at") {
		t.Errorf("the record is %s (%v)", blob, err)
	}
	v.cmu.Lock()
	defer v.cmu.Unlock()
	if v.loads[0].NoHostCredentials {
		t.Error("a version 0 create was loaded with no credential of the host")
	}
}

// The sensor keeps only a version 1 create from its boot, and only when it is on.
func TestCreatesThatBootBesideTheIntrospectionVariable(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		v1          bool
	}{{"a version 0 create with the sensor on", "1", false}, {"a version 1 create with it off", "0", true}} {
		t.Run(tc.name, func(t *testing.T) {
			v := newV1CreateEnv(t)
			t.Setenv("HULL_INTROSPECT", tc.value)
			cmd, _ := v.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			if tc.v1 {
				cmd, _ = v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
			}
			v.deliver(cmd)
			v.runUntil(t, func() bool { return len(v.results()) == 1 })
			if r := managedPayload(t, v.results()[0]); !r.Confirmed {
				t.Errorf("result %+v, want confirmed", r)
			}
		})
	}
}

// A profile can write the variable out, and brig can hand it to the runtime.
func TestProfileIntrospects(t *testing.T) {
	for body, want := range map[string]bool{
		"{name: HULL_INTROSPECT, value: \"1\"}":     true,
		"{name: HULL_INTROSPECT, value: \"false\"}": true,
		"{name: HULL_INTROSPECT, value: \"0\"}":     false,
		"{name: HULL_INTROSPECT_DIR, value: /tmp}":  false,
	} {
		state := fakerProfile(t)
		blob := "name: faker\nimage: img\nguestHome: /home/faker\nbinary: agent\nmem: 1024\ncpus: 1\nenv:\n  - " + body + "\n"
		if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_PROFILE_DIR"), "faker.yaml"), []byte(blob), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := profile.Load(profile.Dir()); err != nil {
			t.Fatal(err)
		}
		homes := newSandboxHomes(state, managedConnector)
		if err := homes.fresh("brig-faker-build-1"); err != nil {
			t.Fatal(err)
		}
		l, err := sandboxOps{rt: &sourcesGuest{}, logf: t.Logf}.load(createRequest{Profile: "faker", Name: "build-1",
			Home: homes.path("brig-faker-build-1"), CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}, NoHostCredentials: true})
		if err != nil {
			t.Fatal(err)
		}
		if l.Introspects != want {
			t.Errorf("%s: the load says %v, want %v", body, l.Introspects, want)
		}
	}
}

// What a version 1 create cannot hold to boots nothing, and says which of the
// reasons it was.
func TestV1CreateRefusals(t *testing.T) {
	const open = `{"egress":{"default":"allow","deny":[{"host":"example.com"}]}}`
	notKept := fmt.Errorf("%w: a source nobody heard of", wrap.ErrHostCredentials)
	for _, tc := range []struct {
		name, spec, failure string
		stopAfter           time.Duration
		// unloaded is whether the refusal comes before the load.
		unloaded bool
		arrange  func(*testing.T, *v1Env)
	}{
		{name: "a policy that allows by default", spec: open, failure: failurePolicyNotLoaded, unloaded: true},
		{name: "an egress that allows by default once loaded", failure: failurePolicyNotLoaded,
			arrange: func(_ *testing.T, v *v1Env) { v.altered(func(l *loadedSandbox) { l.Egress.Default = "allow" }) }},
		{name: "a load that keeps the credentials", failure: failureCredentialsNotExcluded,
			arrange: func(_ *testing.T, v *v1Env) { v.altered(func(l *loadedSandbox) { l.NoHostCredentials = false }) }},
		{name: "a load that says it cannot", failure: failureCredentialsNotExcluded,
			arrange: func(_ *testing.T, v *v1Env) {
				v.cfg.contain.load = func(createRequest) (*loadedSandbox, error) { return nil, notKept }
			}},
		{name: "a start that says it cannot", failure: failureCredentialsNotExcluded,
			arrange: func(_ *testing.T, v *v1Env) {
				v.altered(func(l *loadedSandbox) { l.start = func() error { return notKept } })
			}},
		{name: "an agent that introspects", failure: failureIntrospectionAttached, unloaded: true,
			arrange: func(t *testing.T, _ *v1Env) { t.Setenv("HULL_INTROSPECT", "false") }},
		{name: "a profile that introspects", failure: failureIntrospectionAttached,
			arrange: func(_ *testing.T, v *v1Env) { v.altered(func(l *loadedSandbox) { l.Introspects = true }) }},
		{name: "a stop time that has passed", stopAfter: time.Second, failure: failureStopAtNotArmed, unloaded: true,
			arrange: func(_ *testing.T, v *v1Env) { v.clock.add(time.Second) }},
		{name: "a stop time that passes during the load", failure: failureStopAtNotArmed,
			arrange: func(_ *testing.T, v *v1Env) {
				// The lease and the command outlast it, so nothing but the
				// stop time is what refuses.
				v.altered(func(*loadedSandbox) { v.clock.add(5 * time.Minute) })
			}, stopAfter: 5 * time.Minute},
		{name: "a link planted at the record", failure: failureStopAtNotArmed,
			arrange: func(t *testing.T, v *v1Env) {
				v.altered(func(*loadedSandbox) { plantRecordLink(t, v.stateDir) })
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newV1CreateEnv(t)
			if tc.spec == "" {
				tc.spec = webSpec
			}
			v.leaseWith(policyEntry("web", 1, tc.spec))
			if tc.stopAfter == 0 {
				tc.stopAfter = testStopAfter
			}
			cmd, _ := v.v1Create(cid("c1"), tc.spec, v.clock.now().Add(tc.stopAfter))
			if tc.arrange != nil {
				tc.arrange(t, v)
			}
			v.deliver(cmd)
			v.runUntil(t, func() bool { return len(v.results()) == 1 })
			v.checkFailed(t, v.results()[0], tc.failure)
			if loads, _ := v.counts(); tc.unloaded && loads != 0 {
				t.Errorf("%d loads, want none", loads)
			}
			if _, ok, _ := v.record(); ok {
				t.Error("a record stays of a create that started nothing")
			}
			if n := len(managedJournalLines(t, v.stateDir)); n != 2 {
				t.Errorf("%d journal lines, want the create accepted and done", n)
			}
		})
	}
}

// A stop time that passes while the sandbox still starts ends the start, and the
// answer says that it was the time. Another start that fails says nothing of it.
func TestV1CreateWhoseStopTimePassesInItsStart(t *testing.T) {
	broke := errors.New("the runtime was cut off")
	for name, tc := range map[string]struct {
		stopAfter time.Duration
		start     func(context.Context) error
		failure   string
	}{
		"and the run says so": {stopAfter: time.Second, failure: failureStopAtNotArmed,
			start: func(ctx context.Context) error { <-ctx.Done(); return context.Cause(ctx) }},
		"and the runtime fails of it": {stopAfter: time.Second, failure: failureStopAtNotArmed,
			start: func(ctx context.Context) error { <-ctx.Done(); return broke }},
		"no, it fails before": {stopAfter: testStopAfter, start: func(context.Context) error { return broke }},
	} {
		t.Run(name, func(t *testing.T) {
			v := newV1CreateEnv(t)
			v.altered(func(l *loadedSandbox) {
				boot := l.start
				l.start = func() error {
					v.cmu.Lock()
					ctx := v.loads[len(v.loads)-1].Ctx
					v.cmu.Unlock()
					return errors.Join(boot(), tc.start(ctx))
				}
			})
			cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(tc.stopAfter))
			v.deliver(cmd)
			v.runUntil(t, func() bool { return len(v.results()) == 1 })
			if got := managedPayload(t, v.results()[0]); got.Result.Failure != tc.failure {
				t.Errorf("result %s, want the failure %q", v.results()[0].raw, tc.failure)
			}
			v.checkFailedOnce(t, 1)
			if _, ok, err := v.record(); ok || err != nil {
				t.Errorf("the record stays (%v)", err)
			}
		})
	}
}

// An agent whose stopper does not take the stop time boots nothing, whether it
// has none or it says no, and leaves neither the record nor the home.
func TestV1CreateThatCannotBeArmedBootsNothing(t *testing.T) {
	for _, arm := range []func(sandboxRecord) error{nil, func(sandboxRecord) error { return errors.New("the disk is gone") }} {
		v := newV1CreateEnv(t)
		v.runUntil(t, func() bool { return v.logged("the gate is open") })
		lease, err := v.leases.VerifiedManaged(v.rec, v.clock.now())
		if err != nil {
			t.Fatal(err)
		}
		log := &answerLog{}
		m := v.bareCommander(t, log)
		m.lease = func() (hostlease.ManagedLease, bool) { return lease, true }
		m.load, m.list = v.load, v.rt.List
		m.elsewhere = func(string) string { return "" }
		m.homes = newSandboxHomes(v.stateDir, managedConnector)
		m.arm = arm
		cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
		m.handle(context.Background(), cmd)
		lines := managedJournalLines(t, v.stateDir)
		if n := len(lines); n != 2 || lines[1].Result == nil || lines[1].Result.Confirmed || lines[1].Result.Result.Failure != failureStopAtNotArmed {
			t.Errorf("journal = %+v, want the create failed with %s", lines, failureStopAtNotArmed)
		}
		if _, started := v.counts(); started != 0 {
			t.Errorf("%d starts, want none", started)
		}
		if _, ok, err := v.record(); ok || err != nil {
			t.Errorf("the record stays (%v)", err)
		}
		if _, err := os.Stat(m.homes.path(managedSandbox)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the guest home stays (%v)", err)
		}
	}
}

// A kind of version 1 that this host cannot run verifies, is answered as not run,
// and does nothing. Above all, it is not taken for a remove. An old hull
// stalls on a large input, so it is given no workspace.
func TestV1KindsThatThisVersionDoesNotRun(t *testing.T) {
	hex40, hex64 := strings.Repeat("a", 40), strings.Repeat("b", 64)
	v := newV1CreateEnv(t)
	v.created(t, "build-1")
	v.cfg.runtime = func() (sandboxRuntime, error) { return feedLimitedRuntime{kindRuntime{v.rt, "hull"}, 4096}, nil }
	kinds := map[string]string{
		hoststmt.ManagedWorkspacePrepare: `{"boot_id":"` + testBootID + `","bundle_bytes":1,"bundle_sha256":"` + hex64 + `","commit":"` + hex40 + `"}`,
	}
	var cmds []controlroom.Command
	for kind, args := range kinds {
		cmd, _ := v.v1Statement(cid(kind), kind, args)
		cmds = append(cmds, cmd)
	}
	v.deliver(cmds...)
	v.runUntil(t, func() bool { return len(v.results()) >= len(cmds) })
	for kind := range kinds {
		got := managedPayload(t, v.resultFor(t, cid(kind)))
		if got.Confirmed || got.Detail != "this version of brig does not run "+kind+"; nothing was done" ||
			got.Result.Op != kind || got.Result.Sandbox != managedSandbox || got.Result.Nonce == "" {
			t.Errorf("%s answered %+v", kind, got)
		}
	}
	if ops := v.ops(); len(ops) != 0 {
		t.Errorf("ops = %q, want none", ops)
	}
	if _, ok, _ := v.record(); !ok {
		t.Error("the record of the sandbox is gone")
	}
}

// v1Died leaves what an agent leaves that died during the version 1 create c1,
// and returns the create to deliver again. rec, when it is not nil, changes the
// record the agent left; a nil one is an agent that died before its record.
func (v *v1Env) v1Died(t *testing.T, state string, rec func(*sandboxRecord)) controlroom.Command {
	t.Helper()
	now := v.clock.now()
	cmd, stmt := v.v1Create(cid("c1"), webSpec, now.Add(testStopAfter))
	if err := newManagedJournal(v.stateDir, managedConnector).append(managedEntry{Time: now, ID: cid("c1"), State: managedAccepted,
		Kind: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	v.rt.set(managedSandbox, state)
	if rec == nil {
		return cmd
	}
	r := v.v1Record()
	rec(&r)
	v.writeRecord(t, r)
	return cmd
}

// The next agent finds the create at each step the last one could die at. It
// boots only when nothing shows that a boot was begun, answers the boot id of
// the one boot there was, and leaves no sandbox that no stop time is kept for.
func TestV1CreateDeliveredAgainAfterARestartAtEachStep(t *testing.T) {
	booted := func(started bool) func(*sandboxRecord) {
		return func(r *sandboxRecord) { r.BootedAt, r.Started = testNow, started }
	}
	for _, tc := range []struct {
		name, state string
		rec         func(*sandboxRecord)
		stuck       bool
		// What follows: whether it is confirmed, the starts, whether the
		// sandbox runs and whether its record is there.
		confirmed       bool
		starts          int
		runs, hasRecord bool
	}{
		{name: "accepted", starts: 1, confirmed: true, runs: true, hasRecord: true},
		{name: "recorded and nothing booted", rec: func(*sandboxRecord) {}, hasRecord: true},
		{name: "booted and not told", state: stateRunning, rec: func(*sandboxRecord) {}, runs: true, hasRecord: true},
		{name: "booted", state: stateRunning, rec: booted(false)},
		{name: "booted and not removable", state: stateRunning, rec: booted(false), stuck: true, runs: true, hasRecord: true},
		{name: "booted and gone", rec: booted(false)},
		{name: "started", state: stateRunning, rec: booted(true), confirmed: true, runs: true, hasRecord: true},
		{name: "started and stopped", state: stateStopped, rec: booted(true), confirmed: true, hasRecord: true},
		{name: "started and gone", rec: booted(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newV1CreateEnv(t)
			cmd := v.v1Died(t, tc.state, tc.rec)
			if tc.stuck {
				v.cfg.contain.remove = func(string, func() string) readBack {
					return readBack{State: stateRunning, Detail: "the runtime is stuck"}
				}
			}
			// To one agent, and again to the next.
			v.runDelivering(t, func() bool { return len(v.results()) == 1 }, cmd)
			v.runDelivering(t, func() bool { return len(v.results()) == 2 }, cmd)
			first := managedPayload(t, v.results()[0])
			for _, r := range v.results() {
				if got := managedPayload(t, r); got.Confirmed != tc.confirmed || got.Result != first.Result || got.Detail != first.Detail {
					t.Errorf("answered %s, want confirmed %v and the same each time", r.raw, tc.confirmed)
				}
			}
			if _, started := v.counts(); started != tc.starts {
				t.Errorf("%d starts, want %d", started, tc.starts)
			}
			rec, ok, err := v.record()
			if ok != tc.hasRecord || err != nil {
				t.Errorf("record %v (%v), want %v", ok, err, tc.hasRecord)
			}
			if tc.confirmed && (first.Result.BootID != rec.BootID || !bootIDShape.MatchString(rec.BootID)) {
				t.Errorf("answered boot id %q, and the record holds %q", first.Result.BootID, rec.BootID)
			}
			if tc.rec != nil && tc.hasRecord && rec.BootID != testBootID {
				t.Errorf("the record now holds boot id %q", rec.BootID)
			}
			if v.runs() != tc.runs {
				t.Fatalf("the sandbox runs: %v, want %v", v.runs(), tc.runs)
			}
			if !tc.runs {
				return
			}
			// Whatever runs is stopped at its time.
			v.clock.add(testStopAfter)
			v.runUntil(t, func() bool { return !v.runs() })
		})
	}
}

// An agent that cannot write the done line keeps the record, so the next one
// finds that the create ran, and does not boot it again.
func TestV1RecordOfAFailedStartStaysUntilItIsJournaled(t *testing.T) {
	v := newV1CreateEnv(t)
	var restore func()
	v.altered(func(l *loadedSandbox) {
		start := l.start
		l.start = func() error {
			err := start()
			restore = blockJournalWrites(t, newManagedJournal(v.stateDir, managedConnector))
			return errors.Join(err, errors.New("the guest did not answer"))
		}
	})
	cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
	v.deliver(cmd)
	v.runUntil(t, func() bool { return len(v.results()) == 1 })
	v.checkFailedOnce(t, 1)
	if _, ok, err := v.record(); !ok || err != nil {
		t.Fatalf("the record is gone before the answer is journaled (%v)", err)
	}
	restore()
	v.runDelivering(t, func() bool { return len(v.results()) == 2 }, cmd)
	v.checkFailedOnce(t, 2)
}

// checkFailedOnce checks that a create was answered failed n times and started
// once.
func (v *v1Env) checkFailedOnce(t *testing.T, n int) {
	t.Helper()
	rs := v.results()
	if len(rs) != n || managedPayload(t, rs[n-1]).Confirmed {
		t.Errorf("results = %+v, want %d, failed", rs, n)
	}
	if _, started := v.counts(); started != 1 || v.runs() {
		t.Errorf("%d starts, running %v, want one start and nothing left", started, v.runs())
	}
}

// A kill at each step ends the create for good.
func TestV1CreateKilledAtEachStep(t *testing.T) {
	kill := func(t *testing.T, v *v1Env) controlroom.Command {
		stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": hoststmt.OpKill})
		return delivered("k1", stmt, v.signer.Sign(stmt))
	}
	t.Run("in its start", func(t *testing.T) {
		v := newV1CreateEnv(t)
		waiting, free := v.startAndWait(t)
		slow := v.alter
		v.altered(slow)
		done, cancel := v.start(t)
		defer free()
		cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
		v.deliver(cmd)
		<-waiting
		v.deliver(kill(t, v))
		if !waitFor(t, func() bool { return len(v.results()) == 2 }) {
			t.Fatalf("not answered:\n%s", v.out)
		}
		cancel()
		if err := ended(t, done); err != nil {
			t.Fatal(err)
		}
		if got := managedPayload(t, v.resultFor(t, cid("c1"))); got.Confirmed || !strings.Contains(got.Detail, errCreateEnded.Error()) {
			t.Errorf("the create was answered %+v, want ended", got)
		}
		if _, ok, _ := v.record(); ok || v.runs() {
			t.Errorf("record %v, running %v, want neither", ok, v.runs())
		}
		v.runDelivering(t, func() bool { return len(v.results()) == 3 }, cmd)
		if _, started := v.counts(); started != 1 {
			t.Errorf("%d starts, want one", started)
		}
	})
	for name, state := range map[string]string{"after an agent died before its boot": "", "after an agent died after its boot": stateRunning} {
		t.Run(name, func(t *testing.T) {
			v := newV1CreateEnv(t)
			var rec func(*sandboxRecord)
			if state != "" {
				rec = func(r *sandboxRecord) { r.BootedAt = testNow }
			}
			cmd := v.v1Died(t, state, rec)
			v.runDelivering(t, func() bool { return len(v.results()) == 2 }, kill(t, v), cmd)
			if got := managedPayload(t, v.resultFor(t, cid("c1"))); got.Confirmed {
				t.Errorf("the create was answered %+v, want failed", got)
			}
			if _, started := v.counts(); started != 0 || v.runs() {
				t.Errorf("%d starts, running %v, want neither", started, v.runs())
			}
		})
	}
	t.Run("once confirmed", func(t *testing.T) {
		v := newV1CreateEnv(t)
		cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
		v.runDelivering(t, func() bool { return len(v.results()) == 1 }, cmd)
		v.runDelivering(t, func() bool { return len(v.results()) == 2 }, kill(t, v))
		if !v.resultFor(t, "k1").payload.Confirmed || v.runs() {
			t.Errorf("the kill was answered %s, running %v", v.resultFor(t, "k1").raw, v.runs())
		}
		v.runDelivering(t, func() bool { return len(v.results()) == 3 }, cmd)
		if _, started := v.counts(); started != 1 {
			t.Errorf("%d starts, want one", started)
		}
	})
}

// A stop and a remove act on the sandbox as on any other, and the remove takes
// the record with it.
func TestV1SandboxIsStoppedAndRemovedAsAnyOther(t *testing.T) {
	v := newV1CreateEnv(t)
	cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
	v.runDelivering(t, func() bool { return len(v.results()) == 1 }, cmd)
	stop, _ := v.managedCommand(cid("s1"), hoststmt.ManagedStop)
	remove, _ := v.managedCommand(cid("r1"), hoststmt.ManagedRemove)
	v.runDelivering(t, func() bool { return len(v.results()) == 3 }, stop, remove)
	for _, id := range []string{"s1", "r1"} {
		if r := v.resultFor(t, cid(id)); !managedPayload(t, r).Confirmed {
			t.Errorf("%s answered %s, want confirmed", id, r.raw)
		}
	}
	if ops := v.ops(); !slices.Contains(ops, "stop "+managedSandbox) || !slices.Contains(ops, "remove "+managedSandbox) {
		t.Errorf("ops = %q, want the stop and the remove", ops)
	}
	if _, ok, err := v.record(); ok || err != nil {
		t.Errorf("the record stays after the remove (%v)", err)
	}
}

// The host's own record decides that a sandbox takes no exec: the command is
// the same one that runs in a version 0 sandbox.
func TestExecIsRefusedInAnInteractiveSandbox(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		x := newExecEnv(t)
		if interactive {
			records := newSandboxRecords(x.stateDir, managedConnector)
			rec, _, err := records.read(managedSandbox)
			if err != nil {
				t.Fatal(err)
			}
			rec.BootID, rec.StopAt = testBootID, x.clock.now().Add(testStopAfter)
			if err := records.write(rec); err != nil {
				t.Fatal(err)
			}
		}
		cmd, _ := x.managedCommand(cid("e1"), hoststmt.ManagedExec)
		x.deliver(cmd)
		x.runUntil(t, func() bool { return len(x.results()) == 1 })
		got := managedPayload(t, x.results()[0])
		if refused := strings.Contains(got.Detail, "interactive_sandbox"); refused != interactive || got.Confirmed == interactive {
			t.Errorf("interactive %v: answered %s", interactive, x.results()[0].raw)
		}
		if _, err := os.Stat(x.dir(cid("e1"))); interactive && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the exec left a directory (%v)", err)
		}
	}
}

// Values this host holds in each source the profile below names.
const (
	hostStored  = "stored-value-of-the-host"
	hostFiled   = "filed-value-of-the-host"
	hostForward = "forwarded-value-of-the-host"
)

// sourcesGuest is a bootRuntime that keeps every environment and file brig
// hands its guest, and answers the checks of a delivery.
type sourcesGuest struct {
	bootRuntime
	handed strings.Builder
	home   string
	mounts []string
	spec   brigruntime.RunSpec
}

func (g *sourcesGuest) MaxFeed() int { return 0 }
func (g *sourcesGuest) take(env []brigruntime.Var) {
	for _, v := range env {
		g.handed.WriteString(v.Name + "=" + v.Value + "\n")
	}
}
func (g *sourcesGuest) Run(s brigruntime.RunSpec) error {
	g.take(s.Env)
	g.home, g.spec = s.Shares[0].Host, s
	return nil
}
func (g *sourcesGuest) Output(s brigruntime.ExecSpec) (string, error) {
	g.take(s.Env)
	last := s.Cmd[len(s.Cmd)-1]
	switch {
	case s.Cmd[0] == "stat":
		return "tmpfs", nil
	case s.Cmd[0] == "mount":
		g.mounts = append(g.mounts, last)
	case last == "/proc/self/mountinfo":
		var b strings.Builder
		for _, m := range g.mounts {
			fmt.Fprintf(&b, "1 2 0:1 / %s rw - tmpfs tmpfs rw\n", m)
		}
		return b.String(), nil
	case last == "/proc/swaps":
		return "Filename Type Size Used Priority\n", nil
	case s.Cmd[0] == "sh":
		// The marker of the home, which the guest reads back.
		b, _ := os.ReadFile(filepath.Join(g.home, filepath.Base(last)))
		return string(b), nil
	}
	return "", nil
}
func (g *sourcesGuest) Feed(s brigruntime.ExecSpec) error {
	g.take(s.Env)
	b, err := io.ReadAll(s.Stdin)
	g.handed.Write(b)
	return err
}

// The real load, on a host where each source of the profile holds a value,
// hands all of them to a version 0 sandbox and none to a version 1 one. A
// broker route comes only from a policy, and a lease's policy with one is
// refused for both: see managedPolicySet, and internal/wrap for a route there.
func TestV1LoadKeepsEverySourceOfAProfileOut(t *testing.T) {
	for _, without := range []bool{false, true} {
		state := fakerProfile(t)
		body := `name: faker
image: img
guestHome: /home/faker
binary: agent
mem: 1024
cpus: 1
secrets: [{name: stored}, {name: filed}]
files: [{ref: secrets.filed, path: .faker/token, mode: "0600"}]
volumes: [{kind: tmpfs, path: .faker}]
env:
  - {name: STORED, ref: secrets.stored}
  - {name: FORWARDED, ref: env.HOST_VALUE}
  - {name: PLAIN, value: plain}
`
		if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_PROFILE_DIR"), "faker.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := profile.Load(profile.Dir()); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOST_VALUE", hostForward)
		homes := newSandboxHomes(state, managedConnector)
		if err := homes.fresh("brig-faker-build-1"); err != nil {
			t.Fatal(err)
		}
		g := &sourcesGuest{}
		ops := sandboxOps{rt: g, logf: t.Logf, openStore: func() (creds.SecretReader, error) {
			return heldSecrets{"stored": hostStored, "filed": hostFiled}, nil
		}}
		l, err := ops.load(createRequest{Profile: "faker", Name: "build-1", Home: homes.path("brig-faker-build-1"), CPUs: 1, MemMB: 512,
			Policies: &wrap.PolicySet{}, NoHostCredentials: without})
		if err != nil {
			t.Fatal(err)
		}
		if l.NoHostCredentials != without {
			t.Errorf("without = %v: the load says %v", without, l.NoHostCredentials)
		}
		if err := l.start(); err != nil {
			t.Fatalf("without = %v: %v", without, err)
		}
		handed := g.handed.String()
		for _, value := range []string{hostStored, hostFiled, hostForward} {
			if got := strings.Contains(handed, value); got == without {
				t.Errorf("without = %v: the guest was handed %s: %v", without, value, got)
			}
		}
		if !strings.Contains(handed, "PLAIN=plain") {
			t.Errorf("without = %v: the guest was not handed what the profile writes out:\n%s", without, handed)
		}
	}
}

// heldSecrets is a secret store that holds what is in it.
type heldSecrets map[string]string

func (h heldSecrets) Read(name string) ([]byte, error) {
	if v, ok := h[name]; ok {
		return []byte(v), nil
	}
	return nil, secret.ErrNotFound
}

// The stop time holds from before the boot: a clock that jumps past it while
// the sandbox still starts has it stopped.
func TestV1SandboxStillStartingIsStoppedAtItsTime(t *testing.T) {
	v := newV1CreateEnv(t)
	waiting, free := v.startAndWait(t)
	slow := v.alter
	v.altered(slow)
	done, cancel := v.start(t)
	defer free()
	cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
	v.deliver(cmd)
	<-waiting
	v.clock.add(testStopAfter)
	if !waitFor(t, func() bool { return !v.runs() }) {
		t.Errorf("a sandbox still starting runs past its time:\n%s", v.out)
	}
	free()
	cancel()
	_ = ended(t, done)
}

// A start that fails with a sandbox under the name that nothing shows to be
// this create's leaves it, as version 0 does, but keeps the record: should it be
// the create's after all, it is still stopped at its time.
func TestV1StartThatFailsWithASandboxLeftKeepsItsStopTime(t *testing.T) {
	v := newV1CreateEnv(t)
	v.altered(func(l *loadedSandbox) {
		l.start = func() error {
			v.rt.set(managedSandbox, stateRunning)
			return errors.New("the runtime went away")
		}
	})
	cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
	v.deliver(cmd)
	v.runUntil(t, func() bool { return len(v.results()) == 1 })
	if got := managedPayload(t, v.results()[0]); got.Confirmed || !strings.Contains(got.Detail, notBooted) {
		t.Errorf("answered %+v, want failed with the sandbox left", got)
	}
	if _, ok, err := v.record(); !ok || err != nil || !v.runs() {
		t.Fatalf("record %v (%v), running %v, want both", ok, err, v.runs())
	}
	v.clock.add(testStopAfter)
	v.runUntil(t, func() bool { return !v.runs() })
}

// brig ls keeps the mark that a boot begun left behind, so the cleanup of the
// create is what drops it. The agent after one that died keeps it too: the boot
// may still be going on, and a later run of the name must then pass the guest no
// credential of this host.
func TestTheMarkOfAFailedV1Create(t *testing.T) {
	mark := func(t *testing.T, v *v1Env) {
		blob := `{"` + managedSandbox + `": {"noHostCredentials": true}}`
		if err := os.WriteFile(filepath.Join(v.stateDir, "boots.json"), []byte(blob), 0o600); err != nil {
			t.Error(err)
		}
		wrap.PruneBoots(nil, time.Now())
		if !wrap.BootRecords()[managedSandbox].NoHostCredentials {
			t.Error("brig ls dropped the mark")
		}
	}
	for name, tc := range map[string]struct {
		stays   bool
		arrange func(*testing.T, *v1Env) controlroom.Command
	}{
		"the boot failed": {arrange: func(t *testing.T, v *v1Env) controlroom.Command {
			v.altered(func(l *loadedSandbox) {
				l.start = func() error { mark(t, v); return errors.New("the runtime went away") }
			})
			cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
			return cmd
		}},
		"the agent died": {stays: true, arrange: func(t *testing.T, v *v1Env) controlroom.Command {
			mark(t, v)
			return v.v1Died(t, "", func(*sandboxRecord) {})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			v := newV1CreateEnv(t)
			cmd := tc.arrange(t, v)
			v.runDelivering(t, func() bool { return len(v.results()) == 1 }, cmd)
			if managedPayload(t, v.results()[0]).Confirmed {
				t.Errorf("answered %s, want failed", v.results()[0].raw)
			}
			if all := wrap.BootRecords(); all[managedSandbox].NoHostCredentials != tc.stays || !tc.stays && len(all) != 0 {
				t.Errorf("the boot records are %+v, want the mark %v", all, tc.stays)
			}
		})
	}
}

// The poll loop notes a version 1 create before it starts any command of the
// answer, as it does a version 0 one. A kill in that answer would otherwise be
// refused as of an unknown sandbox, and the create would boot.
func TestV1CreateIsNotedBeforeItsAnswerIsRun(t *testing.T) {
	v := newV1CreateEnv(t)
	m := v.bareCommander(t, &answerLog{})
	cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
	m.registerCreates([]controlroom.Command{cmd})
	if r := m.createOf(managedSandbox); r == nil || r.cmd.Command != cid("c1") || r.cmd.Create.V1 == nil {
		t.Errorf("the create in progress is %+v, want c1", r)
	}
}
