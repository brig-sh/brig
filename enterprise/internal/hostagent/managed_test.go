// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// managedConnector is a managed host's connector id: a managed command
// names its connector as a UUID.
const managedConnector = "8a6f4c1e-2d3b-4f5a-9c7e-1b2d3e4f5a6b"

// managedCmdEnv is a managed host served by brig host serve, with its stop
// and remove replaced by recorders and the poll gap cut to a millisecond.
type managedCmdEnv struct {
	*serveEnv

	mu      sync.Mutex
	ran     []string // each op that ran, as "op sandbox"
	back    readBack // what a stop or a remove reads back
	release chan struct{}
}

// The agent has created the sandboxes the tests' commands name.
func newManagedCmdEnv(t *testing.T) *managedCmdEnv {
	t.Helper()
	m := newEmptyManagedCmdEnv(t)
	m.created(t, "build-1", "build-2")
	return m
}

// created writes the record a create of ubuntu@name leaves, for each name, and
// has brig's boot records hold the boot it names, testBoot.
func (m *managedCmdEnv) created(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := newSandboxRecords(m.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("created " + name),
			Sandbox: "brig-ubuntu-" + name, SandboxRef: "ubuntu@" + name, BootedAt: testBoot, Started: true}); err != nil {
			t.Fatal(err)
		}
		m.booted("brig-ubuntu-"+name, testBoot)
	}
}

// booted has brig's boot records hold a boot of sandbox at at, beside those
// they hold already. It is called before the agent starts.
func (m *managedCmdEnv) booted(sandbox string, at time.Time) {
	before := m.cfg.boots
	m.cfg.boots = func() map[string]bootInfo {
		all := map[string]bootInfo{}
		if before != nil {
			maps.Copy(all, before())
		}
		all[sandbox] = bootInfo{BootedAt: at}
		return all
	}
}

// newEmptyManagedCmdEnv is newManagedCmdEnv on a host whose agent has created
// no sandbox.
func newEmptyManagedCmdEnv(t *testing.T) *managedCmdEnv {
	t.Helper()
	s := newServeEnv(t)
	s.rec.ConnectorID = managedConnector
	s.save(t)
	s.mr.room.expect.Connector = managedConnector
	m := &managedCmdEnv{serveEnv: s, back: readBack{State: stateAbsent, Confirmed: true}}
	op := func(name string) func(string, func() string) readBack {
		return func(sandbox string, _ func() string) readBack {
			m.mu.Lock()
			m.ran = append(m.ran, name+" "+sandbox)
			release, back := m.release, m.back
			m.mu.Unlock()
			if release != nil {
				<-release
			}
			return back
		}
	}
	s.cfg.contain.stop, s.cfg.contain.remove = op("stop"), op("remove")
	s.cfg.contain.sleep = func(ctx context.Context, _ time.Duration) bool { return sleepCtx(ctx, time.Millisecond) }
	return m
}

func (m *managedCmdEnv) ops() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.ran...)
}

func (m *managedCmdEnv) results() []roomResult {
	m.mr.room.mu.Lock()
	defer m.mr.room.mu.Unlock()
	return append([]roomResult(nil), m.mr.room.results...)
}

func (m *managedCmdEnv) polls() int {
	m.mr.room.mu.Lock()
	defer m.mr.room.mu.Unlock()
	return m.mr.room.polls
}

// deliver queues each command as the answer to one poll.
func (m *managedCmdEnv) deliver(cmds ...controlroom.Command) {
	m.mr.room.mu.Lock()
	defer m.mr.room.mu.Unlock()
	for _, c := range cmds {
		m.mr.room.commands = append(m.mr.room.commands, []controlroom.Command{c})
	}
}

var managedNonces atomic.Int64

// managedArgs are the args of each kind for the sandbox ubuntu@NAME.
var managedArgs = map[string]string{
	hoststmt.ManagedStop:   `{"ref":"ubuntu@NAME"}`,
	hoststmt.ManagedRemove: `{"ref":"ubuntu@NAME"}`,
	hoststmt.ManagedCreate: `{"cpus":1,"mem_mb":512,"name":"NAME","profile":"ubuntu"}`,
	hoststmt.ManagedExec:   `{"argv_b64":["dW5hbWU="],"timeout_s":30}`,
}

// managedSandbox is the runtime name of ubuntu@build-1, the sandbox the
// tests' commands are for.
const managedSandbox = "brig-ubuntu-build-1"

// managedStmtFor is a managed command of kind for ubuntu@build-1, issued at
// issued and valid until notAfter, spelled as the Control Room signs it,
// with a fresh nonce.
func managedStmtFor(id, kind string, issued, notAfter time.Time) []byte {
	return managedStmtNamed(id, kind, "build-1", issued, notAfter)
}

// managedStmtNamed is managedStmtFor for the sandbox ubuntu@name.
func managedStmtNamed(id, kind, name string, issued, notAfter time.Time) []byte {
	return managedStmtArgs(id, kind, name, managedArgs[kind], issued, notAfter)
}

// managedStmtArgs is managedStmtNamed with args as given, NAME in them
// replaced by name.
func managedStmtArgs(id, kind, name, args string, issued, notAfter time.Time) []byte {
	stmt := fmt.Sprintf(`{"args":%s,"command":"%s","connector":"%s",`+
		`"invocation":"7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7","issued_at":"%s","kind":"%s","nonce":"%032d",`+
		`"not_after":"%s","sandbox":"brig-ubuntu-NAME","sandbox_ref":"ubuntu@NAME","type":"brig.managed-host-command/v0"}`,
		args, id, managedConnector, issued.UTC().Format(time.RFC3339), kind, managedNonces.Add(1),
		notAfter.UTC().Format(time.RFC3339))
	// NAMESPACE stays as it is, or an exec that signs CONTAINERD_NAMESPACE
	// would carry another name.
	return []byte(strings.NewReplacer("NAMESPACE", "NAMESPACE", "NAME", name).Replace(stmt))
}

// managedCommand is a managed command signed by the deployment's key, valid
// for ten minutes from the clock's now.
func (m *managedCmdEnv) managedCommand(id, kind string) (controlroom.Command, []byte) {
	now := m.clock.now()
	stmt := managedStmtFor(id, kind, now, now.Add(10*time.Minute))
	return delivered(id, stmt, m.signer.Sign(stmt)), stmt
}

// nonceOf is the nonce a managed statement carries.
func nonceOf(t *testing.T, stmt []byte) string {
	t.Helper()
	var c managedClaim
	if err := json.Unmarshal(stmt, &c); err != nil {
		t.Fatal(err)
	}
	return c.Nonce
}

// checkManagedPayload checks that a result is shaped as a managed result:
// op, sandbox and nonce set as given, a detail, and no refused key.
func checkManagedPayload(t *testing.T, r roomResult, confirmed bool, op, nonce string) {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.raw), &p); err != nil {
		t.Fatalf("the result does not parse: %v", err)
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(p["result"], &inner); err != nil {
		t.Fatalf("the result has no result object: %s", r.raw)
	}
	if _, ok := inner["refused"]; ok {
		t.Errorf("a managed result carries refused: %s", r.raw)
	}
	for _, k := range []string{"exit_code", "stdout", "stderr", "truncated", "merged_output", "policy", "policy_revision", "policy_digest", "failure"} {
		if _, ok := inner[k]; ok {
			t.Errorf("a managed result carries %s: %s", k, r.raw)
		}
	}
	got := r.payload
	if got.Confirmed != confirmed || got.Detail == "" || got.Result.Op != op || got.Result.Sandbox != managedSandbox || got.Result.Nonce != nonce {
		t.Errorf("result %s, want confirmed %v, op %s, sandbox %s, nonce %s and a detail", r.raw, confirmed, op, managedSandbox, nonce)
	}
}

// managedJournalLines reads the managed command journal.
func managedJournalLines(t *testing.T, stateDir string) []managedEntry {
	t.Helper()
	var out []managedEntry
	_, err := hostlease.ScanLines(newManagedJournal(stateDir, managedConnector).path(), 0, func(b []byte) bool {
		var e managedEntry
		if err := json.Unmarshal(b, &e); err != nil {
			t.Errorf("a journal line does not parse: %v", err)
		}
		out = append(out, e)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// runDelivering runs a fresh agent and queues cmds only once it polls, then
// runs it until cond holds and stops it. The last poll of an agent stopped
// before can still be open at the test server, which hands a queued command
// to the first poll it answers, so a command queued before the new agent
// polls can go to the stopped one and never be answered.
func (m *managedCmdEnv) runDelivering(t *testing.T, cond func() bool, cmds ...controlroom.Command) {
	t.Helper()
	polled := m.polls()
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return m.polls() >= polled+2 })
	if ok {
		m.deliver(cmds...)
		ok = waitFor(t, cond)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the agent did not get there: %d polls, %d results, ops %q\n%s", m.polls(), len(m.results()), m.ops(), m.out)
	}
}

// runUntil runs the agent until cond holds, then stops it.
func (m *managedCmdEnv) runUntil(t *testing.T, cond func() bool) {
	t.Helper()
	done, cancel := m.start(t)
	ok := waitFor(t, cond)
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the agent did not get there: %d polls, %d results, ops %q\n%s", m.polls(), len(m.results()), m.ops(), m.out)
	}
}

// Every poll a managed host sends announces sandbox_policy.
func TestManagedPollAnnouncesCapabilitiesEveryTime(t *testing.T) {
	m := newManagedCmdEnv(t)
	m.runUntil(t, func() bool { return m.polls() >= 3 })
	m.mr.room.mu.Lock()
	defer m.mr.room.mu.Unlock()
	for i, b := range m.mr.room.pollBodies {
		if b != managedPollBody {
			t.Errorf("poll %d sent %s", i, b)
		}
	}
}

// A poll refused manage_not_granted or contain_not_granted asks for a lease
// at once, without waiting for the half-life, and polling goes on.
func TestManagedPollRefusalAsksForALease(t *testing.T) {
	for _, code := range []string{"manage_not_granted", "contain_not_granted"} {
		t.Run(code, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			m.mr.room.pollStatus, m.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"`+code+`"}}`
			// The leaser steps once a tick; the clock stays inside the lease's
			// first half, so only the refusal makes it ask.
			m.runUntil(t, func() bool { return m.mr.requests() >= 2 && m.polls() >= 2 })
			if !m.logged("refused the command poll (" + code + "); asking it for a lease") {
				t.Errorf("the refusal was not logged:\n%s", m.out)
			}
		})
	}
}

// pollScript is a managedClient that answers each poll with the next error of
// errs, nil for an accepted one, and ends the loop after the last.
type pollScript struct {
	errs []error
	end  context.CancelFunc
}

func (p *pollScript) PollCommandsWith(context.Context, []string) ([]controlroom.Command, error) {
	err := p.errs[0]
	if p.errs = p.errs[1:]; len(p.errs) == 0 {
		p.end()
	}
	return nil, err
}

func (p *pollScript) PostCommandResult(context.Context, string, any) error { return nil }

func (*pollScript) AppendCommandOutput(context.Context, string, int64, []byte) (controlroom.OutputAnswer, error) {
	return controlroom.OutputAnswer{State: controlroom.OutputEnded}, nil
}

// Only the first of the polls refused in a row for want of a grant asks for a
// lease, since asking clears the lease back-off. Another failure between them
// does not end the row; an accepted poll does.
func TestManagedPollsRefusedInARowAskForOneLease(t *testing.T) {
	refused := &controlroom.StatusError{Status: http.StatusForbidden, Code: "contain_not_granted"}
	down := &controlroom.StatusError{Status: http.StatusServiceUnavailable}
	for _, c := range []struct {
		name  string
		polls []error
		want  int
	}{
		{"three refused", []error{refused, refused, refused, nil}, 1},
		{"another failure between", []error{refused, down, refused, nil}, 1},
		{"accepted between", []error{refused, refused, nil, refused, refused, nil}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ready := make(chan struct{})
			close(ready)
			asked := 0
			m := &managedCommander{
				client:    &pollScript{errs: c.polls, end: cancel},
				journal:   newManagedJournal(t.TempDir(), managedConnector),
				now:       func() time.Time { return testNow },
				logf:      t.Logf,
				permitted: func() bool { return true },
				ready:     ready,
				askLease:  func() { asked++ },
				sleep:     func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
			}
			m.run(ctx)
			if asked != c.want {
				t.Errorf("asked for a lease %d times, want %d", asked, c.want)
			}
		})
	}
}

// A verified stop acts once and is answered with a signed managed result;
// the journal holds accepted, then done with the whole result.
func TestManagedStopAndRemoveActOnceAndAnswer(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove} {
		t.Run(kind, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			cmd, stmt := m.managedCommand(cid("c1"), kind)
			m.deliver(cmd)
			m.runUntil(t, func() bool { return len(m.results()) == 1 })
			if got := m.ops(); len(got) != 1 || got[0] != kind+" "+managedSandbox {
				t.Errorf("ops = %q, want one %s", got, kind)
			}
			r := m.results()[0]
			if r.id != cid("c1") {
				t.Errorf("the result went to %q", r.id)
			}
			checkManagedPayload(t, r, true, kind, nonceOf(t, stmt))
			lines := managedJournalLines(t, m.stateDir)
			if len(lines) != 2 || lines[0].State != managedAccepted || lines[1].State != managedDone || lines[1].Result == nil {
				t.Fatalf("journal = %+v, want accepted then done", lines)
			}
			if b, _ := json.Marshal(*lines[1].Result); string(b) != r.raw {
				t.Errorf("the journal holds %s, the deployment got %s", b, r.raw)
			}
		})
	}
}

// A stop whose read-back does not show the sandbox stopped is answered
// confirmed false with the read-back's reason.
func TestManagedStopNotReadBackIsNotConfirmed(t *testing.T) {
	m := newManagedCmdEnv(t)
	m.back = readBack{State: stateRunning, Detail: "the sandbox is still running after the stop"}
	cmd, stmt := m.managedCommand(cid("c1"), hoststmt.ManagedStop)
	m.deliver(cmd)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	r := m.results()[0]
	checkManagedPayload(t, r, false, hoststmt.ManagedStop, nonceOf(t, stmt))
	if r.payload.Detail != "the sandbox is still running after the stop" {
		t.Errorf("detail = %q", r.payload.Detail)
	}
}

// A command answered before and delivered again, here after its not_after
// and after a restart, is answered with the stored result and not acted on.
func TestManagedRedeliveryAfterDoneIsAnsweredFromTheJournal(t *testing.T) {
	m := newManagedCmdEnv(t)
	cmd, _ := m.managedCommand(cid("c1"), hoststmt.ManagedStop)
	m.deliver(cmd)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	first := m.results()[0]

	m.clock.add(time.Hour)
	m.runDelivering(t, func() bool { return len(m.results()) == 2 }, cmd)
	if got := m.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want the one stop", got)
	}
	if again := m.results()[1]; again.raw != first.raw {
		t.Errorf("the redelivery was answered %s, first %s", again.raw, first.raw)
	}
	if lines := managedJournalLines(t, m.stateDir); len(lines) != 2 {
		t.Errorf("%d journal lines, want 2", len(lines))
	}
}

// A command accepted but never done, as when the agent died while it acted,
// is acted on again while it is valid, and answered failed after not_after.
func TestManagedAcceptedWithoutDone(t *testing.T) {
	for _, c := range []struct {
		name    string
		advance time.Duration
		acts    bool
	}{
		{"before not_after", time.Minute, true},
		{"after not_after", time.Hour, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			cmd, stmt := m.managedCommand(cid("c1"), hoststmt.ManagedRemove)
			now := m.clock.now()
			j := newManagedJournal(m.stateDir, managedConnector)
			if err := j.append(managedEntry{Time: now, ID: cid("c1"), State: managedAccepted, Kind: hoststmt.ManagedRemove,
				Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
				t.Fatal(err)
			}
			m.clock.add(c.advance)
			m.deliver(cmd)
			m.runUntil(t, func() bool { return len(m.results()) == 1 })
			if got := m.ops(); (len(got) == 1) != c.acts {
				t.Errorf("ops = %q, acted = %v, want %v", got, len(got) == 1, c.acts)
			}
			checkManagedPayload(t, m.results()[0], c.acts, hoststmt.ManagedRemove, nonceOf(t, stmt))
			lines := managedJournalLines(t, m.stateDir)
			if n := len(lines); n != 2 || lines[n-1].State != managedDone {
				t.Errorf("journal = %+v, want the accepted line and a done line", lines)
			}
		})
	}
}

// A command the journal does not know, delivered at or after its not_after,
// is answered expired and not acted on.
func TestManagedExpiredNeverSeenIsNotRun(t *testing.T) {
	m := newManagedCmdEnv(t)
	now := m.clock.now()
	stmt := managedStmtFor(cid("c1"), hoststmt.ManagedStop, now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	m.deliver(delivered(cid("c1"), stmt, m.signer.Sign(stmt)))
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	if got := m.ops(); len(got) != 0 {
		t.Errorf("an expired command ran: %q", got)
	}
	r := m.results()[0]
	checkManagedPayload(t, r, false, hoststmt.ManagedStop, nonceOf(t, stmt))
	if r.payload.Detail != "expired" {
		t.Errorf("detail = %q, want expired", r.payload.Detail)
	}
}

// A statement whose signature does not verify, or that is for another
// connector, is answered with its refusal code, never run and not journaled.
func TestManagedUnverifiedIsAnsweredFailedAndNotRun(t *testing.T) {
	m := newManagedCmdEnv(t)
	now := m.clock.now()
	good := managedStmtFor(cid("bad-sig"), hoststmt.ManagedStop, now, now.Add(10*time.Minute))
	other := managedStmtFor(cid("wrong-conn"), hoststmt.ManagedRemove, now, now.Add(10*time.Minute))
	// Signed, then one byte of the statement changed.
	forged := []byte(strings.Replace(string(good), "ubuntu@build-1\",\"type", "ubuntu@build-1\" ,\"type", 1))
	wrongConn := []byte(strings.ReplaceAll(string(other), managedConnector, "11111111-2222-4333-8444-555555555555"))
	m.deliver(
		delivered(cid("bad-sig"), forged, m.signer.Sign(good)),
		delivered(cid("wrong-conn"), wrongConn, m.signer.Sign(wrongConn)),
	)
	m.runUntil(t, func() bool { return len(m.results()) == 2 })
	if got := m.ops(); len(got) != 0 {
		t.Errorf("an unverified command ran: %q", got)
	}
	want := map[string]string{cid("bad-sig"): "bad_signature", cid("wrong-conn"): "wrong_connector"}
	for _, r := range m.results() {
		if r.payload.Confirmed || r.payload.Detail != want[r.id] {
			t.Errorf("%s answered %s, want confirmed false with %s", r.id, r.raw, want[r.id])
		}
		if strings.Contains(r.raw, `"refused"`) {
			t.Errorf("%s carries refused: %s", r.id, r.raw)
		}
	}
	// The two run in goroutines of their own, so they are answered in either
	// order.
	for _, r := range m.results() {
		if r.id == cid("bad-sig") && (r.payload.Result.Op != hoststmt.ManagedStop || r.payload.Result.Nonce != nonceOf(t, good)) {
			t.Errorf("the refusal does not name what the statement claimed: %s", r.raw)
		}
	}
	if _, err := os.Stat(newManagedJournal(m.stateDir, managedConnector).path()); err == nil {
		if lines := managedJournalLines(t, m.stateDir); len(lines) != 0 {
			t.Errorf("an unverified command was journaled: %+v", lines)
		}
	}
}

// An exec on a runtime the agent cannot run one on is answered as not
// supported, and a create that names no policy as policy_not_loaded. Neither
// is acted on.
func TestManagedCreateAndExecAreNotSupportedYet(t *testing.T) {
	m := newManagedCmdEnv(t)
	var loads atomic.Int32
	m.cfg.contain.load = func(createRequest) (*loadedSandbox, error) {
		loads.Add(1)
		return nil, fmt.Errorf("not booted in a test")
	}
	m.cfg.contain.supervisor = sandboxOps{rt: namedRuntime{kind: "other", bin: "/opt/other"}}.supervisorArgv
	create, cs := m.managedCommand(cid("c-create"), hoststmt.ManagedCreate)
	exec, es := m.managedCommand(cid("c-exec"), hoststmt.ManagedExec)
	m.deliver(create, exec)
	m.runUntil(t, func() bool { return len(m.results()) == 2 })
	if got := m.ops(); len(got) != 0 || loads.Load() != 0 {
		t.Errorf("ops ran: %q, %d loads", got, loads.Load())
	}
	for _, r := range m.results() {
		switch r.id {
		case cid("c-exec"):
			checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, es))
			if want := "exec is not supported on other"; r.payload.Detail != want {
				t.Errorf("exec detail = %q, want %q", r.payload.Detail, want)
			}
		case cid("c-create"):
			got := managedPayload(t, r)
			if got.Confirmed || got.Result.Failure != failurePolicyNotLoaded || got.Result.Op != hoststmt.ManagedCreate ||
				got.Result.Nonce != nonceOf(t, cs) || got.Result.Policy != "" {
				t.Errorf("create answered %s, want failed with policy_not_loaded", r.raw)
			}
		}
	}
}

// A run's values delivered with an exec are never written: not to the
// journal, not to the log, not to any file under the state directory.
func TestManagedEnvIsNeverWritten(t *testing.T) {
	m := newManagedCmdEnv(t)
	const secret = "s3cr3t-value-that-must-not-leak"
	cmd, _ := m.managedCommand(cid("c-exec"), hoststmt.ManagedExec)
	body := fmt.Sprintf(`{"commands":[{"id":%q,"statement":%q,"signature":%q,"env":{"API_TOKEN":%q}}]}`,
		cmd.ID, cmd.Statement, cmd.Signature, secret)
	m.mr.room.mu.Lock()
	m.mr.room.rawAnswers = append(m.mr.room.rawAnswers, body)
	m.mr.room.mu.Unlock()
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	if strings.Contains(m.out.String(), secret) {
		t.Errorf("the value reached the log")
	}
	if strings.Contains(m.results()[0].raw, secret) {
		t.Errorf("the value reached the result")
	}
	err := filepath.WalkDir(m.stateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), secret) || strings.Contains(string(b), base64.StdEncoding.EncodeToString([]byte(secret))) {
			t.Errorf("the value was written to %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if lines := managedJournalLines(t, m.stateDir); len(lines) != 1 || lines[0].State != managedDone {
		t.Errorf("journal = %+v, want one done line", lines)
	}
}

// A slow stop does not hold up the poll: a command for another sandbox
// delivered meanwhile is answered while the stop still runs. The exec is for
// a sandbox this agent did not create, so it is answered without running.
func TestManagedSlowStopDoesNotBlockThePoll(t *testing.T) {
	m := newManagedCmdEnv(t)
	m.release = make(chan struct{})
	stop, _ := m.managedCommand(cid("c-stop"), hoststmt.ManagedStop)
	now := m.clock.now()
	other := managedStmtNamed(cid("c-exec"), hoststmt.ManagedExec, "build-2", now, now.Add(10*time.Minute))
	exec := delivered(cid("c-exec"), other, m.signer.Sign(other))
	m.deliver(stop, exec)
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool {
		rs := m.results()
		return len(rs) == 1 && rs[0].id == cid("c-exec")
	})
	close(m.release)
	if ok {
		ok = waitFor(t, func() bool { return len(m.results()) == 2 })
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("results = %+v, want the exec answered while the stop ran, then the stop", m.results())
	}
}

// Two removes of different sandboxes delivered in one poll do not overlap when
// the bound is one: the second waits its turn, and is then run.
func TestManagedRemovesOfDifferentSandboxesDoNotOverlap(t *testing.T) {
	boundActs(t, 1)
	m := newManagedCmdEnv(t)
	var active, overlaps atomic.Int32
	m.cfg.contain.remove = func(string, func() string) readBack {
		if active.Add(1) > 1 {
			overlaps.Add(1)
		}
		// Long enough for the other remove, started by the same poll, to
		// come in were nothing holding it back.
		time.Sleep(200 * time.Millisecond)
		active.Add(-1)
		return readBack{State: stateAbsent, Confirmed: true}
	}
	now := m.clock.now()
	var both []controlroom.Command
	for _, name := range []string{"build-1", "build-2"} {
		stmt := managedStmtNamed(cid(name), hoststmt.ManagedRemove, name, now, now.Add(10*time.Minute))
		both = append(both, delivered(cid(name), stmt, m.signer.Sign(stmt)))
	}
	m.mr.room.mu.Lock()
	m.mr.room.commands = append(m.mr.room.commands, both)
	m.mr.room.mu.Unlock()
	m.runUntil(t, func() bool { return len(m.results()) == 2 })
	if n := overlaps.Load(); n != 0 {
		t.Errorf("%d removes ran while another did", n)
	}
	for _, r := range m.results() {
		if !r.payload.Confirmed {
			t.Errorf("%s answered %s, want confirmed", r.id, r.raw)
		}
	}
}

// A kill of another sandbox does not wait for a stop that still runs.
func TestManagedKillDoesNotWaitForASlowStop(t *testing.T) {
	m := newManagedCmdEnv(t)
	sandboxes := map[string]bool{"brig-a": true}
	m.cfg.runtime = ofKind(func() (sandboxRuntime, error) { return brigRuntime(func() map[string]bool { return sandboxes }), nil }, "hull")
	m.booted("brig-a", testBoot)
	journal(t, m.stateDir, "brig-a", m.deployment)
	m.cfg.contain.kill = func(string) readBack { return readBack{State: stateStopped, Confirmed: true} }
	m.release = make(chan struct{})
	stop, _ := m.managedCommand(cid("c-stop"), hoststmt.ManagedStop)
	kill := statement(t, map[string]any{"connector": managedConnector})
	m.deliver(stop)
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return len(m.ops()) == 1 })
	if ok {
		m.deliver(delivered("k1", kill, m.signer.Sign(kill)))
		ok = waitFor(t, func() bool {
			rs := m.results()
			return len(rs) == 1 && rs[0].id == "k1" && rs[0].payload.Confirmed
		})
	}
	close(m.release)
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("results = %+v, want the kill confirmed while the stop ran", m.results())
	}
}

// A kill whose signature is missing or is not base64 is refused as a laptop
// refuses it: with its reason in the host command journal and a laptop's
// result. No command_refused event follows, on a laptop either: the refusal
// comes before the statement is read, so its line names no sandbox to file an
// event under. A managed statement like that, and one that is not base64, get
// the managed answer and are not journaled.
func TestManagedHostCommandWithABadSignatureIsRefusedByTheHostPath(t *testing.T) {
	m := newManagedCmdEnv(t)
	unsigned := m.killOf(t, "no-signature", "brig-a")
	unsigned.Signature = ""
	stmt := statement(t, map[string]any{"connector": managedConnector})
	notBase64 := delivered("bad-signature", stmt, nil)
	notBase64.Signature = "%"
	var kills atomic.Int32
	m.cfg.contain.kill = func(string) readBack { kills.Add(1); return readBack{State: stateStopped, Confirmed: true} }
	stop := m.managedNamed(cid("stop"), hoststmt.ManagedStop, "build-1")
	stop.Signature = ""
	m.deliver(unsigned, notBase64, stop, controlroom.Command{ID: cid("garbage"), Statement: "%", Signature: "%"})
	m.runUntil(t, func() bool { return len(m.results()) == 4 })

	if n := kills.Load(); n != 0 || len(m.ops()) != 0 {
		t.Errorf("%d kills and ops %q ran", n, m.ops())
	}
	host := map[string]string{"no-signature": reasonUnsigned, "bad-signature": reasonMalformed}
	for _, r := range m.results() {
		if reason, ok := host[r.id]; ok {
			if r.payload.Confirmed || r.payload.Result.Refused != reason {
				t.Errorf("%s was answered %s, want refused %s", r.id, r.raw, reason)
			}
			if e, ok := commandOf(t, m.stateDir, m.deployment, r.id); !ok || e.Outcome != OutcomeRefused || e.Reason != reason {
				t.Errorf("%s was journaled %+v, want refused %s", r.id, e, reason)
			}
			continue
		}
		if r.payload.Confirmed || r.payload.Detail != reasonMalformed || strings.Contains(r.raw, `"refused"`) {
			t.Errorf("%s was answered %s, want the managed %s", r.id, r.raw, reasonMalformed)
		}
	}
	if _, entries := journalLines(t, m.stateDir); len(entries) != 2 {
		t.Errorf("the host command journal = %+v, want the two kills", entries)
	}
	if lines := managedJournalLines(t, m.stateDir); len(lines) != 0 {
		t.Errorf("the managed journal = %+v, want nothing", lines)
	}
}

// managedNamed is a managed command of kind for ubuntu@name, valid for ten
// minutes from the clock's now.
func (m *managedCmdEnv) managedNamed(id, kind, name string) controlroom.Command {
	now := m.clock.now()
	stmt := managedStmtNamed(id, kind, name, now, now.Add(10*time.Minute))
	return delivered(id, stmt, m.signer.Sign(stmt))
}

// killOf makes sandbox one a kill can act on, and returns a kill of it.
func (m *managedCmdEnv) killOf(t *testing.T, id, sandbox string) controlroom.Command {
	t.Helper()
	sandboxes := map[string]bool{sandbox: true}
	m.cfg.runtime = ofKind(func() (sandboxRuntime, error) { return brigRuntime(func() map[string]bool { return sandboxes }), nil }, "hull")
	m.booted(sandbox, testBoot)
	journal(t, m.stateDir, sandbox, m.deployment)
	m.cfg.contain.kill = func(string) readBack { return readBack{State: stateStopped, Confirmed: true} }
	stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": sandbox})
	return delivered(id, stmt, m.signer.Sign(stmt))
}

// whileStopHangs runs the agent, bound to one act at a time, with a stop of
// ubuntu@build-1 that hangs, delivers queued behind it, calls then once those have had many polls' time
// to reach their locks, and waits for cond. The stop hangs until cond held or
// the wait for it ran out.
func (m *managedCmdEnv) whileStopHangs(t *testing.T, queued []controlroom.Command, then func(), cond func() bool) {
	t.Helper()
	boundActs(t, 1)
	m.release = make(chan struct{})
	m.deliver(m.managedNamed(cid("hung"), hoststmt.ManagedStop, "build-1"))
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return len(m.ops()) == 1 })
	if ok {
		m.deliver(queued...)
		settled := m.polls() + len(queued) + 50
		ok = waitFor(t, func() bool { return m.polls() >= settled })
	}
	if ok {
		then()
		ok = waitFor(t, cond)
	}
	ops := m.ops()
	close(m.release)
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("not answered while a stop hung: results = %+v\n%s", m.results(), m.out)
	}
	if len(ops) != 1 {
		t.Errorf("ops = %q while the stop hung, want only that stop", ops)
	}
}

// answered reports whether id has a confirmed result.
func (m *managedCmdEnv) answered(id string) bool {
	for _, r := range m.results() {
		if r.id == id && r.payload.Confirmed {
			return true
		}
	}
	return false
}

// A stop that waits for another sandbox's hung stop does not hold up a kill
// of its own sandbox: nothing acts on that sandbox yet.
func TestManagedKillDoesNotWaitForAQueuedStopOfItsSandbox(t *testing.T) {
	m := newManagedCmdEnv(t)
	kill := m.killOf(t, "k1", "brig-ubuntu-build-2")
	m.whileStopHangs(t,
		[]controlroom.Command{m.managedNamed(cid("queued"), hoststmt.ManagedStop, "build-2")},
		func() { m.deliver(kill) },
		func() bool { return m.answered("k1") })
}

// Stops queued behind a hung one fill the managed commands' slots, and a
// kill delivered then is still taken.
func TestManagedKillIsTakenWhileStopsFillTheirSlots(t *testing.T) {
	m := newManagedCmdEnv(t)
	kill := m.killOf(t, "k1", "brig-a")
	var stops []controlroom.Command
	for i := range maxManagedInFlight {
		name := fmt.Sprint("queued-", i)
		stops = append(stops, m.managedNamed(cid(name), hoststmt.ManagedStop, name))
	}
	// Delivered once: a kill dropped at the bound would never be answered.
	m.whileStopHangs(t, stops,
		func() { m.deliver(kill) },
		func() bool { return m.answered("k1") })
}

// A remove whose not_after passes while it waits for another sandbox's stop
// is not run, whether it is new or was accepted before a restart.
func TestManagedExpiredWhileQueuedIsNotRun(t *testing.T) {
	for _, c := range []struct {
		name     string
		accepted bool
		detail   string
	}{
		{"new", false, "expired"},
		{"accepted before", true, "the agent stopped while it acted on the command, and the command is now past its not_after"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			now := m.clock.now()
			notAfter := now.Add(time.Minute)
			stmt := managedStmtNamed(cid("late"), hoststmt.ManagedRemove, "build-2", now, notAfter)
			if c.accepted {
				if err := newManagedJournal(m.stateDir, managedConnector).append(managedEntry{Time: now, ID: cid("late"),
					State: managedAccepted, Kind: hoststmt.ManagedRemove, Sandbox: "brig-ubuntu-build-2",
					Nonce: nonceOf(t, stmt), NotAfter: notAfter}); err != nil {
					t.Fatal(err)
				}
			}
			m.whileStopHangs(t, []controlroom.Command{delivered(cid("late"), stmt, m.signer.Sign(stmt))},
				func() { m.clock.add(2 * time.Minute) },
				func() bool { return true })
			// The agent ends only once the queued remove is answered too.
			if got := m.ops(); len(got) != 1 {
				t.Errorf("ops = %q, want only the stop ahead of the remove", got)
			}
			lines := managedJournalLines(t, m.stateDir)
			var last managedEntry
			for _, l := range lines {
				if l.ID == cid("late") {
					last = l
				}
			}
			if last.State != managedDone || last.Result == nil || last.Result.Confirmed || last.Result.Detail != c.detail {
				t.Errorf("journal = %+v, want the remove done, not confirmed, with %q", lines, c.detail)
			}
		})
	}
}

// dropManage moves the clock just past the lease's half life, when the
// renewal grants report and contain but not manage, and waits until that
// closed the gate. mr.lifetime, set before the agent starts, says how far.
func (m *managedCmdEnv) dropManage(t *testing.T) bool {
	t.Helper()
	m.mr.grant(hostlease.CapabilityReport, hostlease.CapabilityContain)
	m.clock.add(m.mr.lifetime/2 + time.Second)
	return waitFor(t, func() bool { return m.logged("the gate is closed: the managed lease does not grant") })
}

// A remove that waits behind a slow stop while the lease is taken away is
// neither run nor answered, and nothing is journaled for it: the deployment
// delivers it again once the gate opens. The stop, already started, is
// answered.
func TestManagedQueuedWhenTheGateClosesIsNotRun(t *testing.T) {
	boundActs(t, 1)
	m := newManagedCmdEnv(t)
	m.mr.lifetime = 10 * time.Minute
	m.release = make(chan struct{})
	m.deliver(m.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-1"))
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return len(m.ops()) == 1 })
	if ok {
		m.deliver(m.managedNamed(cid("queued"), hoststmt.ManagedRemove, "build-2"))
		// Many polls' time for the remove to reach its locks.
		settled := m.polls() + 50
		ok = waitFor(t, func() bool { return m.polls() >= settled })
	}
	ok = ok && m.dropManage(t)
	close(m.release)
	if ok {
		ok = waitFor(t, func() bool {
			return m.answered(cid("slow")) &&
				(len(m.ops()) > 1 || m.logged("did not run managed command "+cid("queued")))
		})
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the remove did not get its turn: results = %+v\n%s", m.results(), m.out)
	}
	if got := m.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want only the stop", got)
	}
	for _, r := range m.results() {
		if r.id == cid("queued") {
			t.Errorf("the remove was answered %s", r.raw)
		}
	}
	for _, l := range managedJournalLines(t, m.stateDir) {
		if l.ID == cid("queued") {
			t.Errorf("the remove was journaled: %+v", l)
		}
	}
}

// A kill or a credential revoke that waits behind a slow stop of its own
// sandbox while the lease is taken away is neither run nor answered, and
// nothing is journaled for it, as for a stop or a remove.
func TestManagedHostCommandQueuedWhenTheGateClosesIsNotRun(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			// The kill is valid for two minutes, longer than the clock moves, so
			// that only the gate can stop it.
			m.mr.lifetime = 2 * time.Minute
			m.killOf(t, "k1", managedSandbox)
			var ran atomic.Int32
			m.cfg.contain.kill = func(string) readBack { ran.Add(1); return readBack{State: stateStopped, Confirmed: true} }
			m.cfg.contain.revoke = func(string, string) readBack { ran.Add(1); return readBack{State: stateRevoked, Confirmed: true} }
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
			m.release = make(chan struct{})
			m.deliver(m.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-1"))
			done, cancel := m.start(t)
			ok := waitFor(t, func() bool { return len(m.ops()) == 1 })
			if ok {
				m.deliver(delivered("k1", stmt, m.signer.Sign(stmt)))
				// Many polls' time for the command to reach its locks.
				settled := m.polls() + 50
				ok = waitFor(t, func() bool { return m.polls() >= settled })
			}
			ok = ok && m.dropManage(t)
			close(m.release)
			if ok {
				ok = waitFor(t, func() bool {
					return m.answered(cid("slow")) && (len(m.results()) > 1 || m.logged("did not run host command k1"))
				})
			}
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("the %s did not get its turn: results = %+v\n%s", op, m.results(), m.out)
			}
			if n := ran.Load(); n != 0 {
				t.Errorf("the %s ran %d times", op, n)
			}
			for _, r := range m.results() {
				if r.id == "k1" {
					t.Errorf("the %s was answered %s", op, r.raw)
				}
			}
			if e, ok := commandOf(t, m.stateDir, m.deployment, "k1"); ok {
				t.Errorf("the %s was journaled: %+v", op, e)
			}
		})
	}
}

// A command that finds the gate closed once it holds its locks is not
// answered or journaled though it waited for nothing and acts on nothing.
func TestManagedUnqueuedWhenTheGateIsClosedIsNotAnswered(t *testing.T) {
	m := newManagedCmdEnv(t)
	now := m.clock.now()
	expired := managedStmtFor(cid("expired"), hoststmt.ManagedStop, now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	create, _ := m.managedCommand(cid("create"), hoststmt.ManagedCreate)
	client := &answerLog{}
	mc := m.bareCommander(t, client)
	mc.permitted = func() bool { return false }
	for _, cmd := range []controlroom.Command{create, delivered(cid("expired"), expired, m.signer.Sign(expired))} {
		mc.handle(t.Context(), cmd)
	}
	if len(client.ids) != 0 {
		t.Errorf("answered %q with the gate closed", client.ids)
	}
	if lines := managedJournalLines(t, m.stateDir); len(lines) != 0 {
		t.Errorf("journaled %+v with the gate closed", lines)
	}
}

// An exec that finds the gate closed once it has its turn is answered failed,
// not left for a redelivery as a stop or a remove is: its values are handed
// out once, so a later delivery could not run it.
func TestManagedExecWhenTheGateIsClosedIsAnswered(t *testing.T) {
	m := newManagedCmdEnv(t)
	now := m.clock.now()
	stmt := managedStmtArgs(cid("exec"), hoststmt.ManagedExec, "build-1", execArgsOf(30, nil, "true"), now, now.Add(10*time.Minute))
	pub, err := compsig.ParsePublicKey(m.signer.Public)
	if err != nil {
		t.Fatal(err)
	}
	client := &answerLog{}
	mc := &managedCommander{
		client: client, journal: newManagedJournal(m.stateDir, managedConnector), pub: pub,
		expect: hoststmt.ManagedExpect{Connector: managedConnector}, now: m.clock.now, logf: t.Logf,
		permitted: func() bool { return false },
	}
	mc.handle(t.Context(), delivered(cid("exec"), stmt, m.signer.Sign(stmt)))
	if !slices.Equal(client.ids, []string{cid("exec")}) {
		t.Fatalf("answered %q, want the exec", client.ids)
	}
	lines := managedJournalLines(t, m.stateDir)
	if len(lines) == 0 {
		t.Fatal("the exec was not journaled")
	}
	last := lines[len(lines)-1]
	if last.State != managedDone || last.Result == nil || last.Result.Confirmed ||
		!strings.Contains(last.Result.Detail, "no longer allows") {
		t.Errorf("journaled %+v, want a failed answer naming the closed gate", last)
	}
}

// bareCommander is a managedCommander with no poll loop, for a test that
// hands it commands itself. Its gate is open, it has no stop or remove, and
// the sandboxes that created made are its own.
func (m *managedCmdEnv) bareCommander(t *testing.T, client managedClient) *managedCommander {
	t.Helper()
	pub, err := compsig.ParsePublicKey(m.signer.Public)
	if err != nil {
		t.Fatal(err)
	}
	return &managedCommander{
		client: client, journal: newManagedJournal(m.stateDir, managedConnector), pub: pub,
		expect: hoststmt.ManagedExpect{Connector: managedConnector}, now: m.clock.now, logf: t.Logf,
		permitted: func() bool { return true },
		signalled: func() bool { return false },
		records:   newSandboxRecords(m.stateDir, managedConnector),
		boot:      func(sandbox string) bootInfo { return m.cfg.boots()[sandbox] },
	}
}

// A stop or a remove whose done line cannot be read is neither run nor
// answered, and nothing is journaled for it: an answer that it was not acted
// on would be false and would end its delivery. Delivered again once the
// journal reads, it gets the stored result.
func TestManagedJournalReadErrorIsNotAnswered(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove} {
		t.Run(kind, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			client := &answerLog{}
			mc := m.bareCommander(t, client)
			ran := 0
			op := func(string, func() string) readBack {
				ran++
				return readBack{State: stateAbsent, Confirmed: true}
			}
			mc.stop, mc.remove = op, op
			cmd := m.managedNamed(cid("c1"), kind, "build-1")
			stored := managedResult{Confirmed: true, Detail: "stored"}
			if err := mc.journal.append(managedEntry{ID: cid("c1"), State: managedDone,
				NotAfter: m.clock.now().Add(10 * time.Minute), Result: &stored}); err != nil {
				t.Fatal(err)
			}
			reads := mc.journal.scan
			failsPartway(mc.journal, 0)
			mc.handle(t.Context(), cmd)
			if ran != 0 || len(client.ids) != 0 {
				t.Errorf("ran %d times and answered %+v with the journal unreadable, want neither", ran, client.results)
			}
			if lines := managedJournalLines(t, m.stateDir); len(lines) != 1 {
				t.Errorf("journal = %+v, want the done line alone", lines)
			}
			mc.journal.scan = reads
			mc.handle(t.Context(), cmd)
			if ran != 0 || len(client.results) != 1 || client.results[0] != stored {
				t.Errorf("ran %d times and answered %+v, want the stored result alone", ran, client.results)
			}
		})
	}
}

// An exec whose journal cannot be read is answered failed at once, since a
// later delivery would not carry its values, and nothing is run or journaled
// for it. One that an earlier delivery started may have run, so it is left
// unanswered, and gets its stored result once the journal reads.
func TestManagedExecWithAnUnreadableJournalIsAnswered(t *testing.T) {
	for _, started := range []bool{false, true} {
		t.Run(fmt.Sprintf("started before %v", started), func(t *testing.T) {
			m := newManagedCmdEnv(t)
			client := &answerLog{}
			mc := m.bareCommander(t, client)
			mc.supervisor = func(string, string) ([]string, error) {
				t.Error("the exec was run")
				return nil, errors.New("not run")
			}
			cmd := m.managedNamed(cid("c1"), hoststmt.ManagedExec, "build-1")
			stored := managedResult{Confirmed: true, Detail: "stored"}
			id := cid("other")
			if started {
				id = cid("c1")
				if err := os.MkdirAll(mc.journal.execDir(id), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := mc.journal.append(managedEntry{ID: id, State: managedDone,
				NotAfter: m.clock.now().Add(10 * time.Minute), Result: &stored}); err != nil {
				t.Fatal(err)
			}
			reads := mc.journal.scan
			failsPartway(mc.journal, 0)
			mc.handle(t.Context(), cmd)
			if lines := managedJournalLines(t, m.stateDir); len(lines) != 1 {
				t.Errorf("journal = %+v, want nothing new", lines)
			}
			if !started {
				if rs := client.results; len(rs) != 1 || rs[0].Confirmed || rs[0].Detail != errJournalUnread.Error() || rs[0].Result.Nonce == "" {
					t.Errorf("answered %+v, want failed for the journal", rs)
				}
				return
			}
			if len(client.ids) != 0 {
				t.Errorf("answered %+v, want no answer for an exec that may have run", client.results)
			}
			mc.journal.scan = reads
			mc.handle(t.Context(), cmd)
			if rs := client.results; len(rs) != 1 || rs[0] != stored {
				t.Errorf("then answered %+v, want the stored result", rs)
			}
		})
	}
}

// answerLog is a managedClient that keeps the id of each result posted, and
// each managed result.
type answerLog struct {
	ids     []string
	results []managedResult
}

func (a *answerLog) PollCommandsWith(context.Context, []string) ([]controlroom.Command, error) {
	return nil, nil
}

// PollCommands lets an answerLog stand in for the host commander's client too.
func (a *answerLog) PollCommands(context.Context) ([]controlroom.Command, error) { return nil, nil }

func (a *answerLog) PostCommandResult(_ context.Context, id string, result any) error {
	a.ids = append(a.ids, id)
	if r, ok := result.(managedResult); ok {
		a.results = append(a.results, r)
	}
	return nil
}

func (*answerLog) AppendCommandOutput(context.Context, string, int64, []byte) (controlroom.OutputAnswer, error) {
	return controlroom.OutputAnswer{State: controlroom.OutputEnded}, nil
}

// A stop answered before and delivered again gets its stored answer while a
// stop of another sandbox hangs: it runs nothing, so it waits for no turn.
func TestManagedStoredAnswerDoesNotWaitForAHungStop(t *testing.T) {
	m := newManagedCmdEnv(t)
	again := m.managedNamed(cid("again"), hoststmt.ManagedStop, "build-2")
	if err := newManagedJournal(m.stateDir, managedConnector).append(managedEntry{
		ID: cid("again"), State: managedDone, NotAfter: m.clock.now().Add(10 * time.Minute),
		Result: &managedResult{Confirmed: true, Detail: "stored"},
	}); err != nil {
		t.Fatal(err)
	}
	m.whileStopHangs(t, nil,
		func() { m.deliver(again) },
		func() bool { return m.answered(cid("again")) })
}

// On a managed host a kill is a laptop's statement, answered with a laptop's
// payload, and permitted by the managed lease alone: no person's consent is
// on the record, and none is asked.
func TestManagedKillActsUnderTheManagedLeaseWithoutConsent(t *testing.T) {
	m := newManagedCmdEnv(t)
	m.rec.Contain = ""
	m.save(t)
	sandboxes := map[string]bool{"brig-a": true}
	m.cfg.runtime = ofKind(func() (sandboxRuntime, error) { return brigRuntime(func() map[string]bool { return sandboxes }), nil }, "hull")
	m.cfg.boots = func() map[string]bootInfo { return map[string]bootInfo{"brig-a": {BootedAt: testBoot}} }
	journal(t, m.stateDir, "brig-a", m.deployment)
	var kills []string
	var mu sync.Mutex
	m.cfg.contain.kill = func(sandbox string) readBack {
		mu.Lock()
		defer mu.Unlock()
		kills = append(kills, sandbox)
		return readBack{State: stateStopped, Confirmed: true}
	}
	stmt := statement(t, map[string]any{"connector": managedConnector})
	m.deliver(delivered("k1", stmt, m.signer.Sign(stmt)))
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(kills) != 1 || kills[0] != "brig-a" {
		t.Errorf("kills = %q, want brig-a once", kills)
	}
	r := m.results()[0].payload
	if !r.Confirmed || r.Result.Op != hoststmt.OpKill || r.Result.VerifiedBy != "agent" || r.Result.Refused != "" {
		t.Errorf("result %+v, want a confirmed laptop result", r)
	}
	if strings.Contains(m.out.String(), "consent") {
		t.Errorf("the agent spoke of consent:\n%s", m.out)
	}
}

// The managed rule of containPermitted: the managed lease alone decides, not
// the record's consent, and it must grant report, contain and manage.
func TestContainPermittedOnAManagedHost(t *testing.T) {
	s := newServeEnv(t)
	rec := s.rec
	rec.Contain = hostlease.ContainDeclined
	ml := s.cfg.managedLeaser(s.leases, t.Logf)
	if containPermitted(rec, s.leases, ml, testNow) {
		t.Error("permitted with no managed lease")
	}
	keep := func(caps ...string) {
		t.Helper()
		stmt := managedStatement(t, s.env, testNow.Add(-time.Minute), testNow.Add(time.Hour), caps...)
		l, err := hostlease.VerifyManagedLease(rec, stmt, s.signer.Sign(stmt), rec.SigningKeyID, testNow)
		if err != nil {
			t.Fatal(err)
		}
		ml.hold(l)
	}
	keep()
	if !containPermitted(rec, s.leases, ml, testNow) {
		t.Error("not permitted under a managed lease that grants contain, with consent declined")
	}
	if containPermitted(rec, s.leases, ml, testNow.Add(2*time.Hour)) {
		t.Error("permitted under an expired managed lease")
	}
	// A newer lease that grants less is held, so each of these is a state a
	// managed host is in for as long as the lease runs.
	for _, caps := range [][]string{
		{hostlease.CapabilityReport},
		{hostlease.CapabilityReport, hostlease.CapabilityContain},
	} {
		keep(caps...)
		if containPermitted(rec, s.leases, ml, testNow) {
			t.Errorf("permitted under a managed lease that grants only %q", caps)
		}
	}
}

// A renewal that drops manage closes the command gate too when the narrower
// lease cannot be written: the wider one still on disk opens nothing, and a
// command delivered then stays with the deployment.
func TestManagedLeaseThatCannotBeWrittenStillClosesTheCommandGate(t *testing.T) {
	m := newManagedCmdEnv(t)
	done, cancel := m.start(t)
	if !waitFor(t, func() bool { return m.logged("renewed the managed lease") && m.polls() >= 1 }) {
		t.Fatalf("the agent did not poll:\n%s", m.out)
	}
	restore := blockManagedLeaseWrites(t, m.leases)
	if !m.dropManage(t) {
		t.Fatalf("the narrower lease did not close the gate:\n%s", m.out)
	}
	if !m.logged("could not keep the managed lease") {
		t.Fatalf("the narrower lease was written:\n%s", m.out)
	}
	restore()
	if l, err := m.leases.VerifiedManaged(m.rec, m.clock.now()); err != nil || l.Expired(m.clock.now()) || !grantsAll(l) {
		t.Fatalf("the lease on disk = %q (%v), want the wider one, unexpired", l.Capabilities, err)
	}
	if !waitFor(t, func() bool { return m.logged("not polling for commands while the managed lease does not allow it") }) {
		t.Errorf("the command loop did not see the gate closed:\n%s", m.out)
	}
	m.settledSent(t)
	m.deliver(m.managedNamed(cid("c1"), hoststmt.ManagedStop, "build-1"))
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if got, rs := m.ops(), m.results(); len(got) != 0 || len(rs) != 0 {
		t.Errorf("ops = %q and results = %+v with the gate closed, want none", got, rs)
	}
}

// blockManagedLeaseWrites makes each write of a managed lease fail, whoever
// runs the test, until the returned function is called: a rename onto a
// directory that is not empty fails for root too. The lease kept so far is
// put aside meanwhile, and put back then.
func blockManagedLeaseWrites(t *testing.T, leases *hostlease.LeaseStore) (restore func()) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(leases.Dir(), "managed-lease-*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("managed leases on disk = %q (%v), want one", paths, err)
	}
	path, aside := paths[0], paths[0]+".aside"
	if err := errors.Join(os.Rename(path, aside), os.MkdirAll(filepath.Join(path, "full"), 0o700)); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := errors.Join(os.RemoveAll(path), os.Rename(aside, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// A refusal that ends the agent closes the gate at once for the commands
// still queued, not only for the next agent.
func TestManagedRefusalClosesTheCommandGate(t *testing.T) {
	for name, a := range map[string]struct {
		status int
		body   string
	}{
		"revoked":     {http.StatusUnauthorized, `{"success":false,"errors":"Invalid API key"}`},
		"contained":   {http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`},
		"not managed": {http.StatusForbidden, `{"error":{"code":"forbidden"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServeEnv(t)
			ml := s.cfg.managedLeaser(s.leases, t.Logf)
			if err := ml.step(t.Context(), testNow, s.rec); err != nil || !ml.usable(testNow) {
				t.Fatalf("no lease was taken: %v", err)
			}
			s.mr.answer(a.status, a.body)
			ml.askNow()
			if err := ml.step(t.Context(), testNow, s.rec); err == nil {
				t.Fatal("the refusal did not end the agent")
			}
			if ml.usable(testNow) {
				t.Error("the gate is open after the refusal")
			}
		})
	}
}

// Lines past their not_after by more than a day are pruned when the loop
// starts; the rest stay.
func TestManagedJournalPrunesOldLines(t *testing.T) {
	dir := t.TempDir()
	j := newManagedJournal(dir, managedConnector)
	for i, na := range []time.Time{testNow.Add(-25 * time.Hour), testNow.Add(-23 * time.Hour), testNow.Add(time.Hour)} {
		if err := j.append(managedEntry{ID: fmt.Sprint("c", i), State: managedDone, NotAfter: na}); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.prune(testNow); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := j.find("c0"); ok {
		t.Error("a line past not_after plus a day was kept")
	}
	for _, id := range []string{"c1", "c2"} {
		if _, ok, _ := j.find(id); !ok {
			t.Errorf("%s was pruned", id)
		}
	}
	fi, err := os.Stat(j.path())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("journal mode = %v, want 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(j.dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("journal directory mode = %v, want 0700", di.Mode().Perm())
	}
}

// failsPartway makes j's reads fail once the first keep bytes were read.
func failsPartway(j *managedJournal, keep int64) error {
	var broken error
	j.scan, broken = partialScan(keep)
	return broken
}

// partialScan is a lineScan whose read fails once the first keep bytes were
// read, and the error it fails with.
func partialScan(keep int64) (lineScan, error) {
	broken := errors.New("input/output error")
	return func(path string, from int64, fn func([]byte) bool) (int64, error) {
		f, err := os.Open(path)
		if err != nil {
			return from, err
		}
		defer f.Close()
		return hostlease.ScanReader(io.MultiReader(io.LimitReader(f, keep), iotest.ErrReader(broken)), from, fn)
	}, broken
}

// A read that fails before the line of a done command is an error, not "not
// seen", so the command is not run again; and the prune that meets it leaves
// the journal as it is, though a line before the failure was due to go.
func TestManagedJournalReadErrorIsNotAnAbsence(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	if err := j.append(managedEntry{ID: cid("old"), State: managedDone, NotAfter: testNow.Add(-25 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(j.path())
	if err != nil {
		t.Fatal(err)
	}
	if err := j.append(managedEntry{ID: cid("c1"), State: managedDone, NotAfter: testNow.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(j.path())
	if err != nil {
		t.Fatal(err)
	}
	broken := failsPartway(j, fi.Size())
	if _, ok, err := j.find(cid("c1")); ok || !errors.Is(err, broken) {
		t.Errorf("find = %v, %v, want the read error", ok, err)
	}
	if err := j.prune(testNow); !errors.Is(err, broken) {
		t.Errorf("prune = %v, want the read error", err)
	}
	if after, _ := os.ReadFile(j.path()); string(after) != string(before) {
		t.Errorf("the prune rewrote the journal to %q, was %q", after, before)
	}
}

// Entries appended together go in one write, after a newline when the journal
// was cut short, so the accepted and done lines of a create that never ran
// cannot be split by a crash between two appends.
func TestManagedJournalAppendsEntriesInOneWrite(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	const fragment = `{"time":"2026-01-01T00:00:00Z","id":"`
	if err := os.MkdirAll(filepath.Dir(j.path()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(j.path(), []byte(fragment), 0o600); err != nil {
		t.Fatal(err)
	}
	accepted := managedEntry{ID: cid("c1"), State: managedAccepted, NotAfter: testNow}
	done := accepted
	done.State, done.Result = managedDone, &managedResult{Detail: "ended"}
	if err := j.append(accepted, done); err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(accepted)
	if err != nil {
		t.Fatal(err)
	}
	d, err := json.Marshal(done)
	if err != nil {
		t.Fatal(err)
	}
	want := fragment + "\n" + string(a) + "\n" + string(d) + "\n"
	if got, _ := os.ReadFile(j.path()); string(got) != want {
		t.Errorf("journal = %q, want %q", got, want)
	}
	if e, ok, err := j.find(cid("c1")); err != nil || !ok || e.State != managedDone {
		t.Errorf("find = %+v, %v, %v, want the done entry", e, ok, err)
	}
}

// An entry appended after a line that was cut short is on a line of its own,
// so find sees it, and the lines before the cut one are untouched.
func TestManagedJournalAppendsAfterACutLine(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	accepted := managedEntry{ID: cid("c1"), State: managedAccepted, NotAfter: testNow}
	if err := j.append(accepted); err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(j.path())
	if err != nil {
		t.Fatal(err)
	}
	const fragment = `{"time":"2026-01-01T00:00:00Z","id":"`
	if err := os.WriteFile(j.path(), append(whole, fragment...), 0o600); err != nil {
		t.Fatal(err)
	}
	done := accepted
	done.State, done.Result = managedDone, &managedResult{Confirmed: true, Detail: "stopped"}
	if err := j.append(done); err != nil {
		t.Fatal(err)
	}
	e, ok, err := j.find(cid("c1"))
	if err != nil || !ok || e.State != managedDone || e.Result == nil || *e.Result != *done.Result {
		t.Errorf("find = %+v, %v, %v, want the done entry", e, ok, err)
	}
	line, err := json.Marshal(done)
	if err != nil {
		t.Fatal(err)
	}
	want := string(whole) + fragment + "\n" + string(line) + "\n"
	if got, _ := os.ReadFile(j.path()); string(got) != want {
		t.Errorf("journal = %q, want %q", got, want)
	}
}

// A planted link at the journal is refused, not written through, and the
// command it would guard is neither acted on nor answered.
func TestManagedPlantedJournalLinkIsRefusedAndNothingRuns(t *testing.T) {
	m := newManagedCmdEnv(t)
	j := newManagedJournal(m.stateDir, managedConnector)
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, j.path()); err != nil {
		t.Fatal(err)
	}
	cmd, _ := m.managedCommand(cid("c1"), hoststmt.ManagedStop)
	m.deliver(cmd)
	m.runUntil(t, func() bool {
		return len(m.results()) > 0 || m.logged("did not run managed command "+cid("c1")+": could not read the managed command journal")
	})
	if got := m.ops(); len(got) != 0 {
		t.Errorf("a command ran with no journal to guard it: %q", got)
	}
	if rs := m.results(); len(rs) != 0 {
		t.Errorf("results = %+v, want none", rs)
	}
	if b, _ := os.ReadFile(outside); len(b) != 0 {
		t.Errorf("the journal was written through the link: %q", b)
	}
}

// cid is the command id a test names name: a UUID, as the deployment
// delivers each command under the command id its statement signs.
func cid(name string) string {
	return fmt.Sprintf("%08x-0000-4000-8000-000000000000", crc32.ChecksumIEEE([]byte(name)))
}

// A verified statement delivered under an id other than the command id it
// signs is refused and never acted on, so one signed stop cannot run again
// under a fresh id.
func TestManagedStatementUnderAnotherIDIsRefused(t *testing.T) {
	m := newManagedCmdEnv(t)
	first, stmt := m.managedCommand(cid("c1"), hoststmt.ManagedStop)
	m.deliver(first)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	again := delivered(cid("c2"), stmt, m.signer.Sign(stmt))
	m.runDelivering(t, func() bool { return len(m.results()) == 2 }, again)
	if got := m.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want the one stop", got)
	}
	r := m.results()[1]
	if r.id != cid("c2") || r.payload.Confirmed || r.payload.Detail != reasonWrongCommand {
		t.Errorf("the second delivery was answered %+v, want refused %s", r, reasonWrongCommand)
	}
}

// A running agent prunes its journal again after an hour, not only when the
// loop starts, so a long-lived agent's journal does not grow without end.
func TestManagedJournalIsPrunedWhileRunning(t *testing.T) {
	m := newManagedCmdEnv(t)
	now := m.clock.now()
	j := newManagedJournal(m.stateDir, managedConnector)
	if err := j.append(managedEntry{Time: now, ID: cid("old"), State: managedDone, NotAfter: now}); err != nil {
		t.Fatal(err)
	}
	done, cancel := m.start(t)
	started := waitFor(t, func() bool { return m.polls() >= 1 })
	m.clock.add(25 * time.Hour)
	pruned := waitFor(t, func() bool { _, ok, _ := j.find(cid("old")); return !ok })
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !started || !pruned {
		t.Fatalf("started = %v, pruned = %v\n%s", started, pruned, m.out)
	}
}

// A remove that waits behind a slow stop when the agent is told to stop is
// neither run nor answered, and nothing is journaled for it: the next agent
// gets it again. The stop, already started, finishes.
func TestManagedQueuedWhenTheAgentStopsIsNotRun(t *testing.T) {
	boundActs(t, 1)
	m := newManagedCmdEnv(t)
	m.release = make(chan struct{})
	m.deliver(m.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-1"))
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return len(m.ops()) == 1 })
	if ok {
		m.deliver(m.managedNamed(cid("queued"), hoststmt.ManagedRemove, "build-2"))
		// Many polls' time for the remove to reach its turn.
		settled := m.polls() + 50
		ok = waitFor(t, func() bool { return m.polls() >= settled })
	}
	cancel()
	close(m.release)
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the remove was not queued:\n%s", m.out)
	}
	if got := m.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want only the stop", got)
	}
	if !m.logged("did not run managed command " + cid("queued") + ": the agent is stopping") {
		t.Errorf("the remove did not reach its turn:\n%s", m.out)
	}
	for _, r := range m.results() {
		if r.id == cid("queued") {
			t.Errorf("the remove was answered %s", r.raw)
		}
	}
	for _, l := range managedJournalLines(t, m.stateDir) {
		if l.ID == cid("queued") {
			t.Errorf("the remove was journaled: %+v", l)
		}
	}
}

// A create accepted with no done line outlives the day the other lines are
// kept, so that a late redelivery still finds it, and goes after 30 days. One
// done in time, or another kind of command, does not get that long.
func TestManagedJournalKeepsAnUnansweredCreate(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	for _, e := range []managedEntry{
		{ID: "open", Kind: hoststmt.ManagedCreate, State: managedAccepted},
		{ID: "answered", Kind: hoststmt.ManagedCreate, State: managedAccepted},
		{ID: "answered", Kind: hoststmt.ManagedCreate, State: managedDone},
		{ID: "stop", Kind: hoststmt.ManagedStop, State: managedAccepted},
	} {
		e.NotAfter = testNow
		if err := j.append(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		at   time.Duration
		kept []string
	}{
		{23 * time.Hour, []string{"open", "answered", "stop"}},
		{24 * time.Hour, []string{"open"}},
		{30*24*time.Hour - time.Second, []string{"open"}},
		{30 * 24 * time.Hour, nil},
	} {
		if err := j.prune(testNow.Add(step.at)); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"open", "answered", "stop"} {
			if _, ok, err := j.find(id); err != nil || ok != slices.Contains(step.kept, id) {
				t.Errorf("%s after not_after: %s kept %v (%v), want kept %q", step.at, id, ok, err, step.kept)
			}
		}
	}
}

// A create done only after its not_after keeps both its lines for 30 days,
// however soon after it that was: pruned after a day, a create confirmed late
// whose answer was lost would be answered expired. A stop done late, or a
// create done at its not_after, is kept for a day as before.
func TestManagedJournalKeepsACreateDoneLate(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	day := 24 * time.Hour
	for _, c := range []struct {
		id, kind string
		done     time.Duration // from not_after
	}{
		{"hour", hoststmt.ManagedCreate, time.Hour},
		{"days", hoststmt.ManagedCreate, 3 * day},
		{"in-time", hoststmt.ManagedCreate, 0},
		{"stop", hoststmt.ManagedStop, 3 * day},
	} {
		for _, e := range []managedEntry{
			{State: managedAccepted, Time: testNow.Add(-time.Minute)},
			{State: managedDone, Time: testNow.Add(c.done), Result: &managedResult{Confirmed: true}},
		} {
			e.ID, e.Kind, e.NotAfter = c.id, c.kind, testNow
			if err := j.append(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, step := range []struct {
		at   time.Duration
		kept []string
	}{
		{3 * day, []string{"hour", "days"}},
		{30*day - time.Second, []string{"hour", "days"}},
		{30 * day, nil},
	} {
		if err := j.prune(testNow.Add(step.at)); err != nil {
			t.Fatal(err)
		}
		lines := map[string]int{}
		if _, err := hostlease.ScanLines(j.path(), 0, func(b []byte) bool {
			var e managedEntry
			if err := json.Unmarshal(b, &e); err != nil {
				t.Errorf("a journal line does not parse: %v", err)
			}
			lines[e.ID]++
			return true
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"hour", "days", "in-time", "stop"} {
			want := 0
			if slices.Contains(step.kept, id) {
				want = 2
			}
			if lines[id] != want {
				t.Errorf("%s after not_after: %d lines of %s, want %d", step.at, lines[id], id, want)
			}
		}
	}
}

// The done line of a confirmed remove is kept for 30 days past its not_after,
// however early it was done, so that a create delivered again within them still
// finds it. A remove that was not confirmed goes after a day.
func TestManagedJournalKeepsAConfirmedRemove(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	day := 24 * time.Hour
	since := testNow.Add(-time.Hour)
	for _, confirmed := range []bool{true, false} {
		if err := j.append(managedEntry{Time: since, ID: fmt.Sprint(confirmed), State: managedDone, Kind: hoststmt.ManagedRemove,
			Sandbox: fmt.Sprint("brig-ubuntu-", confirmed), NotAfter: testNow, Result: &managedResult{Confirmed: confirmed}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		at   time.Duration
		kept bool
	}{{day, true}, {30*day - time.Second, true}, {30 * day, false}} {
		if err := j.prune(testNow.Add(step.at)); err != nil {
			t.Fatal(err)
		}
		if got, err := j.removedSince("brig-ubuntu-true", since); err != nil || got != step.kept {
			t.Errorf("%s after not_after: the confirmed remove is found %v (%v), want %v", step.at, got, err, step.kept)
		}
		if _, ok, err := j.find("false"); err != nil || ok {
			t.Errorf("%s after not_after: the remove that was not confirmed is kept %v (%v)", step.at, ok, err)
		}
	}
}

// A confirmed remove is kept as long as an unanswered create of its sandbox,
// however much later the create's not_after is, and the two go together. A
// create that was answered, or one of another sandbox, does not keep it.
func TestManagedJournalKeepsARemoveAsLongAsAnOpenCreate(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	day := 24 * time.Hour
	since := testNow.Add(-time.Hour)
	// The longest is past what a time.Duration can hold.
	forever := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, e := range []managedEntry{
		{ID: "open", Sandbox: "brig-open", NotAfter: testNow.Add(90 * day)},
		{ID: "sooner", Sandbox: "brig-open", NotAfter: testNow.Add(60 * day)},
		{ID: "forever", Sandbox: "brig-forever", NotAfter: forever},
		{ID: "answered", Sandbox: "brig-answered", NotAfter: testNow.Add(90 * day)},
		{ID: "answered", Sandbox: "brig-answered", NotAfter: testNow.Add(90 * day), State: managedDone, Result: &managedResult{}},
	} {
		e.Time, e.Kind = since, hoststmt.ManagedCreate
		if e.State == "" {
			e.State = managedAccepted
		}
		if err := j.append(e); err != nil {
			t.Fatal(err)
		}
	}
	sandboxes := []string{"brig-open", "brig-forever", "brig-answered", "brig-other"}
	for _, sandbox := range sandboxes {
		if err := j.append(managedEntry{Time: since, ID: "remove " + sandbox, State: managedDone, Kind: hoststmt.ManagedRemove,
			Sandbox: sandbox, NotAfter: testNow, Result: &managedResult{Confirmed: true}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		at   time.Duration
		kept []string
	}{
		{30*day - time.Second, sandboxes},
		{30 * day, []string{"brig-open", "brig-forever"}},
		{120*day - time.Second, []string{"brig-open", "brig-forever"}},
		{120 * day, []string{"brig-forever"}},
	} {
		if err := j.prune(testNow.Add(step.at)); err != nil {
			t.Fatal(err)
		}
		for _, sandbox := range sandboxes {
			if got, err := j.removedSince(sandbox, since); err != nil || got != slices.Contains(step.kept, sandbox) {
				t.Errorf("%s after not_after: the remove of %s is found %v (%v)", step.at, sandbox, got, err)
			}
		}
		if _, ok, err := j.find("open"); err != nil || ok != slices.Contains(step.kept, "brig-open") {
			t.Errorf("%s after not_after: the open create is kept %v (%v), want it to go with the remove", step.at, ok, err)
		}
	}
}

// hangingPost is a managedClient whose post of the result of hung waits until
// release is closed. posted gets each id as its post starts.
type hangingPost struct {
	hung    string
	posted  chan string
	release chan struct{}
}

func (h *hangingPost) PollCommandsWith(context.Context, []string) ([]controlroom.Command, error) {
	return nil, nil
}

func (h *hangingPost) PollCommands(context.Context) ([]controlroom.Command, error) { return nil, nil }

func (h *hangingPost) PostCommandResult(_ context.Context, id string, _ any) error {
	h.posted <- id
	if id == h.hung {
		<-h.release
	}
	return nil
}

func (*hangingPost) AppendCommandOutput(context.Context, string, int64, []byte) (controlroom.OutputAnswer, error) {
	return controlroom.OutputAnswer{State: controlroom.OutputEnded}, nil
}

// While the post of one command's result hangs, a second command for the same
// sandbox runs and is answered, and so is one for another sandbox after it:
// the second does not wait for the sandbox while it holds the lock every
// create, stop and remove needs.
func TestManagedHungPostHoldsUpNoOtherCommand(t *testing.T) {
	boundActs(t, 1)
	m := newManagedCmdEnv(t)
	client := &hangingPost{hung: cid("first"), posted: make(chan string, 3), release: make(chan struct{})}
	mc := m.bareCommander(t, client)
	op := func(string, func() string) readBack { return readBack{State: stateAbsent, Confirmed: true} }
	mc.stop, mc.remove = op, op
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(client.release)
	for _, c := range []struct{ id, kind, name string }{
		{"first", hoststmt.ManagedStop, "build-1"},
		{"same sandbox", hoststmt.ManagedRemove, "build-1"},
		{"other sandbox", hoststmt.ManagedStop, "build-2"},
	} {
		cmd := m.managedNamed(cid(c.id), c.kind, c.name)
		wg.Go(func() { mc.handle(t.Context(), cmd) })
		select {
		case id := <-client.posted:
			if id != cid(c.id) {
				t.Fatalf("%s was answered, want %s", id, cid(c.id))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the command for the %s was not answered while the first one's post hung", c.id)
		}
	}
}

// While the post of a kill's or a credential revoke's result hangs, a stop of
// its sandbox runs and is answered, and so are a stop and a kill of another
// sandbox after it. The command is journaled before its post, and runs once.
func TestManagedHungPostOfAKillHoldsUpNoOtherCommand(t *testing.T) {
	boundActs(t, 1)
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			c.created(t, "build-1", "build-2")
			client := &hangingPost{hung: "first", posted: make(chan string, 4), release: make(chan struct{})}
			mc := c.polledCommander(t)
			mc.client, mc.host.client, mc.permitted = client, client, func() bool { return true }
			mc.boot = func(string) bootInfo { return bootInfo{BootedAt: testBoot} }
			mc.stop = func(string, func() string) readBack { return readBack{State: stateStopped, Confirmed: true} }
			var ran atomic.Int32
			act := func(state string) readBack { ran.Add(1); return readBack{State: state, Confirmed: true} }
			live := func(string) (time.Time, bool) { return testBoot, true }
			mc.host.live, mc.host.bound, mc.host.boot = live, live, mc.boot
			mc.host.kill = func(string) readBack { return act(stateStopped) }
			mc.host.revoke = func(string, string) readBack { return act(stateRevoked) }
			host := func(id, sandbox string) controlroom.Command {
				stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": sandbox, "op": op})
				return delivered(id, stmt, c.signer.Sign(stmt))
			}
			var wg sync.WaitGroup
			defer wg.Wait()
			defer close(client.release)
			for _, cmd := range []controlroom.Command{
				host("first", managedSandbox),
				c.managedNamed(cid("same sandbox"), hoststmt.ManagedStop, "build-1"),
				c.managedNamed(cid("other sandbox"), hoststmt.ManagedStop, "build-2"),
				host("other-kill", "brig-ubuntu-build-2"),
			} {
				wg.Go(func() { mc.handle(t.Context(), cmd) })
				select {
				case id := <-client.posted:
					if id != cmd.ID {
						t.Fatalf("%s was answered, want %s", id, cmd.ID)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("%s was not answered while the post of the %s hung", cmd.ID, op)
				}
			}
			if e, ok := commandOf(t, c.stateDir, c.deployment, "first"); !ok || e.Outcome != OutcomeConfirmed {
				t.Errorf("the %s was journaled %+v before its post returned, want confirmed", op, e)
			}
			if n := ran.Load(); n != 2 {
				t.Errorf("%d host commands ran, want each of the two once", n)
			}
		})
	}
}

// loopEndPost is a client whose post returns only once the command loop has
// ended, and fails if the post's own ctx ended with it. posting is closed as
// the post starts.
type loopEndPost struct {
	answerLog
	loop    context.Context
	posting chan struct{}
}

func (l *loopEndPost) PostCommandResult(ctx context.Context, id string, result any) error {
	close(l.posting)
	<-l.loop.Done()
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.answerLog.PostCommandResult(ctx, id, result)
}

// A post in flight when the command loop ends is not cut off with it: the
// result of a managed command, and that of a kill, still reach the deployment.
func TestManagedPostInFlightWhenTheLoopEndsCompletes(t *testing.T) {
	c := newCreateEnv(t)
	c.created(t, "build-1")
	for id, cmd := range map[string]controlroom.Command{
		cid("stop"): c.managedNamed(cid("stop"), hoststmt.ManagedStop, "build-1"),
		"k1":        c.kill(t, "k1"),
	} {
		t.Run(id, func(t *testing.T) {
			loop, end := context.WithCancel(t.Context())
			defer end()
			client := &loopEndPost{loop: loop, posting: make(chan struct{})}
			mc := c.polledCommander(t)
			mc.client, mc.host.client, mc.permitted = client, client, func() bool { return true }
			mc.boot = func(string) bootInfo { return bootInfo{BootedAt: testBoot} }
			mc.stop = func(string, func() string) readBack { return readBack{State: stateStopped, Confirmed: true} }
			live := func(string) (time.Time, bool) { return testBoot, true }
			mc.host.live, mc.host.bound, mc.host.boot = live, live, mc.boot
			mc.host.kill = func(string) readBack { return readBack{State: stateStopped, Confirmed: true} }
			mc.dispatch(loop, cmd)
			select {
			case <-client.posting:
			case <-time.After(10 * time.Second):
				t.Fatal("the result was not posted")
			}
			end()
			mc.wg.Wait()
			if !slices.Equal(client.ids, []string{id}) {
				t.Errorf("posted %q, want the result of %s once the loop ended", client.ids, id)
			}
		})
	}
}

// A post has hostPostAfterStop from the end of the loop, however long it was in
// flight before that, and no longer.
func TestPostContextEndsAfterTheLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		loop, end := context.WithCancel(t.Context())
		ctx, cancel := postContext(loop)
		defer cancel()
		time.Sleep(time.Hour)
		end()
		time.Sleep(hostPostAfterStop - time.Nanosecond)
		synctest.Wait()
		if err := ctx.Err(); err != nil {
			t.Errorf("the post's ctx ended early: %v", err)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Errorf("the post's ctx has not ended %s after the loop", hostPostAfterStop)
		}
	})
}

// Kills and credential revokes that wait their turn when the agent is told to
// stop are neither run nor answered, and nothing is journaled for them: the
// next agent gets them again. The kill already started finishes.
func TestManagedHostCommandQueuedWhenTheAgentStopsIsNotRun(t *testing.T) {
	m := newManagedCmdEnv(t)
	first := m.killOf(t, "running", managedSandbox)
	started, release := make(chan struct{}, 3), make(chan struct{})
	var ran atomic.Int32
	op := func(state string) readBack {
		ran.Add(1)
		started <- struct{}{}
		<-release
		return readBack{State: state, Confirmed: true}
	}
	m.cfg.contain.kill = func(string) readBack { return op(stateStopped) }
	m.cfg.contain.revoke = func(string, string) readBack { return op(stateRevoked) }
	m.deliver(first)
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return len(started) == 1 })
	queued := []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials}
	if ok {
		for _, name := range queued {
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": name})
			m.deliver(delivered(name, stmt, m.signer.Sign(stmt)))
		}
		// Many polls' time for both to reach their locks.
		settled := m.polls() + 50
		ok = waitFor(t, func() bool { return m.polls() >= settled })
	}
	cancel()
	close(release)
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the commands were not queued:\n%s", m.out)
	}
	if n := ran.Load(); n != 1 {
		t.Errorf("%d commands ran, want only the one started", n)
	}
	if e, ok := commandOf(t, m.stateDir, m.deployment, "running"); !ok || e.Outcome != OutcomeConfirmed {
		t.Errorf("the kill that had started was journaled %+v, want it confirmed", e)
	}
	for _, id := range queued {
		if !m.logged("did not run host command " + id + ": the agent is stopping") {
			t.Errorf("%s did not reach its turn:\n%s", id, m.out)
		}
		if e, ok := commandOf(t, m.stateDir, m.deployment, id); ok {
			t.Errorf("%s was journaled: %+v", id, e)
		}
		for _, r := range m.results() {
			if r.id == id {
				t.Errorf("%s was answered %s", id, r.raw)
			}
		}
	}
}

// Kills and credential revokes that wait their turn when the agent ends for a
// reason other than a signal, here a stop marker, are run and journaled: no
// next agent may come, and the sandbox would keep its credentials.
func TestManagedHostCommandQueuedWhenTheAgentEndsWithNoSignalIsRun(t *testing.T) {
	m := newManagedCmdEnv(t)
	first := m.killOf(t, "running", managedSandbox)
	started, release := make(chan struct{}, 3), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	var ran atomic.Int32
	op := func(state string) readBack {
		ran.Add(1)
		started <- struct{}{}
		<-release
		return readBack{State: state, Confirmed: true}
	}
	m.cfg.contain.kill = func(string) readBack { return op(stateStopped) }
	m.cfg.contain.revoke = func(string, string) readBack { return op(stateRevoked) }
	// The command loop alone sleeps with its context.
	var loopOver atomic.Bool
	m.cfg.contain.sleep = func(ctx context.Context, _ time.Duration) bool {
		context.AfterFunc(ctx, func() { loopOver.Store(true) })
		return sleepCtx(ctx, time.Millisecond)
	}
	m.deliver(first)
	done, _ := m.start(t)
	// Before the agent's own cleanup, which waits for the kill.
	defer letGo()
	if !waitFor(t, func() bool { return len(started) == 1 }) {
		t.Fatalf("the first kill did not start:\n%s", m.out)
	}
	queued := []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials}
	for _, name := range queued {
		stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": name})
		m.deliver(delivered(name, stmt, m.signer.Sign(stmt)))
	}
	// Many polls' time for both to reach their locks.
	settled := m.polls() + 50
	if !waitFor(t, func() bool { return m.polls() >= settled }) {
		t.Fatalf("the commands were not queued:\n%s", m.out)
	}
	if err := hostlease.WriteStopMarker(m.stateDir, m.deployment, "logged out", testNow); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, loopOver.Load) {
		t.Fatalf("the stop marker did not end the agent:\n%s", m.out)
	}
	letGo()
	if err := ended(t, done); err == nil {
		t.Error("the agent returned nil, as for a signal")
	}
	if n := ran.Load(); n != 3 {
		t.Errorf("%d commands ran, want the one started and the two queued\n%s", n, m.out)
	}
	for _, id := range queued {
		if e, ok := commandOf(t, m.stateDir, m.deployment, id); !ok || e.Outcome != OutcomeConfirmed {
			t.Errorf("%s was journaled %+v (%v), want it confirmed", id, e, ok)
		}
		if !m.answered(id) {
			t.Errorf("%s ran and was not answered: its post was cut off with the loop", id)
		}
	}
}

// A stop and a remove that wait their turn when the agent ends for a reason
// other than a signal, here a stop marker, are run and answered, and so is the
// stop that had started: no next agent may come, and the Control Room would keep
// each of them pending. A create that waits then still boots nothing, as no
// agent is left to take a kill for its sandbox.
func TestManagedQueuedWhenTheAgentEndsWithNoSignalIsRun(t *testing.T) {
	boundActs(t, 1)
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.created(t, "build-1", "build-2", "build-3")
	c.release = make(chan struct{})
	letGo := sync.OnceFunc(func() { close(c.release) })
	// The command loop alone sleeps with its context.
	var loopOver atomic.Bool
	c.cfg.contain.sleep = func(ctx context.Context, _ time.Duration) bool {
		context.AfterFunc(ctx, func() { loopOver.Store(true) })
		return sleepCtx(ctx, time.Millisecond)
	}
	c.deliver(c.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-1"))
	done, _ := c.start(t)
	// Before the agent's own cleanup, which waits for the stop.
	defer letGo()
	if !waitFor(t, func() bool { return len(c.ops()) == 1 }) {
		t.Fatalf("the first stop did not start:\n%s", c.out)
	}
	now := c.clock.now()
	create := managedStmtArgs(cid("create"), hoststmt.ManagedCreate, "build-4",
		createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(10*time.Minute))
	c.deliver(c.managedNamed(cid("stop"), hoststmt.ManagedStop, "build-2"),
		c.managedNamed(cid("remove"), hoststmt.ManagedRemove, "build-3"),
		delivered(cid("create"), create, c.signer.Sign(create)))
	// Many polls' time for each to reach its turn.
	settled := c.polls() + 50
	if !waitFor(t, func() bool { return c.polls() >= settled }) {
		t.Fatalf("the commands were not queued:\n%s", c.out)
	}
	if err := hostlease.WriteStopMarker(c.stateDir, c.deployment, "logged out", testNow); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, loopOver.Load) {
		t.Fatalf("the stop marker did not end the agent:\n%s", c.out)
	}
	letGo()
	if err := ended(t, done); err == nil {
		t.Error("the agent returned nil, as for a signal")
	}
	for _, op := range []string{"stop brig-ubuntu-build-2", "remove brig-ubuntu-build-3"} {
		if !slices.Contains(c.ops(), op) {
			t.Errorf("ops = %q, want %s among them\n%s", c.ops(), op, c.out)
		}
	}
	for _, id := range []string{cid("slow"), cid("stop"), cid("remove")} {
		if !c.answered(id) {
			t.Errorf("%s was not answered:\n%s", id, c.out)
		} else if r := c.resultFor(t, id); !r.payload.Confirmed {
			t.Errorf("%s was answered %s, want confirmed", id, r.raw)
		}
	}
	if _, started := c.counts(); started != 0 || c.answered(cid("create")) {
		t.Errorf("the create started %d sandboxes and was answered %v, want neither", started, c.answered(cid("create")))
	}
}

// A kill or a credential revoke that ended a create, and waits for the create's
// cleanup when the agent is told to stop, is journaled as confirmed with what
// it ended. Left for the next agent, which finds neither the create nor its
// sandbox, it would be refused as of an unknown sandbox.
func TestManagedHostCommandThatEndedACreateIsJournaledWhenTheAgentStops(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			waiting, free := c.startAndWait(t)
			// The create holds its sandbox's lock while its cleanup hangs here.
			removing, release := make(chan struct{}), make(chan struct{})
			remove := c.cfg.contain.remove
			c.cfg.contain.remove = func(sandbox string, last func() string) readBack {
				close(removing)
				<-release
				return remove(sandbox, last)
			}
			done, cancel := c.start(t)
			// Before the agent's own cleanup, which waits for the create.
			letGo := sync.OnceFunc(func() { close(release) })
			defer letGo()
			defer free()
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(create)
			select {
			case <-waiting:
			case <-time.After(10 * time.Second):
				t.Fatalf("the create did not start:\n%s", c.out)
			}
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
			c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
			select {
			case <-removing:
			case <-time.After(10 * time.Second):
				t.Fatalf("the %s did not end the create:\n%s", op, c.out)
			}
			cancel()
			letGo()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			e, ok := commandOf(t, c.stateDir, c.deployment, "k1")
			if !ok {
				t.Fatalf("the %s that ended the create was left unanswered:\n%s", op, c.out)
			}
			if e.Outcome != OutcomeConfirmed || e.Reason != "" || e.State != stateAbsent ||
				!strings.Contains(e.Detail, "the command ended the create of the sandbox in progress") {
				t.Errorf("the %s was journaled %+v, want it confirmed with the create it ended", op, e)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 2 || lines[1].State != managedDone || lines[1].Result.Confirmed {
				t.Errorf("journal = %+v, want the create accepted, then done and failed", lines)
			}
		})
	}
}

// lostPost is an answerLog whose first post is lost.
type lostPost struct {
	answerLog
	lost int
}

func (l *lostPost) PostCommandResult(ctx context.Context, id string, result any) error {
	if l.lost == 0 {
		l.lost++
		return errors.New("connection reset")
	}
	return l.answerLog.PostCommandResult(ctx, id, result)
}

// blockJournalWrites puts a directory in the place of j's file, which fails
// each append, for root too. The returned function puts the file back.
func blockJournalWrites(t *testing.T, j *managedJournal) (restore func()) {
	t.Helper()
	path, aside := j.path(), j.path()+".aside"
	if err := errors.Join(os.Rename(path, aside), os.Mkdir(path, 0o700)); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := errors.Join(os.Remove(path), os.Rename(aside, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// A command whose done line could not be written and whose post was lost is
// answered with its true result when it is delivered again, before its
// not_after or past it, and is not run again.
func TestManagedResultThatWasNotJournaledAnswersTheRedelivery(t *testing.T) {
	for name, later := range map[string]time.Duration{"still valid": time.Minute, "past not_after": time.Hour} {
		t.Run(name, func(t *testing.T) {
			m := newManagedCmdEnv(t)
			client := &lostPost{}
			mc := m.bareCommander(t, client)
			ran := 0
			var restore func()
			// The accepted line is written by the time the stop runs.
			mc.stop = func(string, func() string) readBack {
				ran++
				restore = blockJournalWrites(t, mc.journal)
				return readBack{State: stateStopped, Confirmed: true, Detail: "stopped"}
			}
			cmd := m.managedNamed(cid("c1"), hoststmt.ManagedStop, "build-1")
			mc.handle(t.Context(), cmd)
			if ran != 1 || client.lost != 1 || len(client.ids) != 0 {
				t.Fatalf("ran %d times, lost %d posts, answered %q; want one stop and its post lost", ran, client.lost, client.ids)
			}
			restore()
			if lines := managedJournalLines(t, m.stateDir); len(lines) != 1 || lines[0].State != managedAccepted {
				t.Fatalf("journal = %+v, want the accepted line alone", lines)
			}
			m.clock.add(later)
			mc.handle(t.Context(), cmd)
			if ran != 1 {
				t.Errorf("the stop ran %d times, want once", ran)
			}
			if rs := client.results; len(rs) != 1 || !rs[0].Confirmed || rs[0].Detail != "stopped" || rs[0].Result.Nonce == "" {
				t.Errorf("the redelivery was answered %+v, want the first result", rs)
			}
		})
	}
}
