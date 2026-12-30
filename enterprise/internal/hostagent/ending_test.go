// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

func TestOnlyAKillOrARevokeEndsACreate(t *testing.T) {
	for op, ends := range map[string]bool{
		hoststmt.OpKill:              true,
		hoststmt.OpRevokeCredentials: true,
		hoststmt.ManagedStop:         false,
		"test_only_op":               false,
		"":                           false,
	} {
		if got := endsCreate(op); got != ends {
			t.Errorf("endsCreate(%q) = %v, want %v", op, got, ends)
		}
		if got := refusedWhileCreating(op, true); got == ends {
			t.Errorf("refusedWhileCreating(%q, true) = %v, want %v", op, got, !ends)
		}
		if refusedWhileCreating(op, false) {
			t.Errorf("refusedWhileCreating(%q, false) = true, want false with no create in progress", op)
		}
	}
}

func TestManagedKillAndRevokeEndACreateInProgress(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			m := c.polledCommander(t)
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			m.registerCreates([]controlroom.Command{create})
			now := c.clock.now()
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op,
				"issued_at": now.Format(time.RFC3339), "expires_at": now.Add(2 * time.Minute).Format(time.RFC3339)})
			r, err := m.endCreate(managedSandbox, delivered("k1", stmt, c.signer.Sign(stmt)))
			if err != nil || r == nil || !errors.Is(r.ended(), errCreateEnded) {
				t.Fatalf("endCreate = %v, %v; want the create ended", r, err)
			}
		})
	}
}

// A command that does not end a create takes no lock of the sandbox, which the
// create holds until it is done. An op the agent does not know is still
// answered unknown_op. A closed gate, a stopping agent and an unreadable
// journal each leave it unanswered.
func TestManagedCommandThatEndsNoCreateDoesNotWaitForOne(t *testing.T) {
	c := newCreateEnv(t)
	m := c.polledCommander(t)
	permitted, signalled := true, false
	m.permitted = func() bool { return permitted }
	m.signalled = func() bool { return signalled }
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	m.registerCreates([]controlroom.Command{create})
	r := m.createOf(managedSandbox)
	if r == nil {
		t.Fatal("the create was not noted")
	}
	unlock := m.locks.lock(managedSandbox)
	defer unlock()

	now := c.clock.now().Truncate(time.Second)
	stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": "test_only_op",
		"issued_at": now.Format(time.RFC3339), "expires_at": now.Add(2 * time.Minute).Format(time.RFC3339)})
	cmd := delivered("p1", stmt, c.signer.Sign(stmt))
	answer := func() (commandResult, bool) {
		t.Helper()
		var res commandResult
		var ok bool
		done := make(chan struct{})
		go func() { res, ok = m.answerHost(cmd, stmt); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the command waited for the create")
		}
		return res, ok
	}
	unanswered := func(why string) {
		t.Helper()
		if res, ok := answer(); ok {
			t.Errorf("answered %+v %s", res, why)
		}
		if _, err := os.Stat(commandsJournal(c.stateDir)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a command was journaled %s (%v)", why, err)
		}
	}

	permitted = false
	unanswered("with the gate closed")
	permitted, signalled = true, true
	unanswered("while the agent stops")
	signalled = false
	m.host.scan, _ = partialScan(0)
	unanswered("with the journal unreadable")

	m.host.scan = hostlease.ScanLines
	res, ok := answer()
	if !ok || res.Confirmed || res.Result.Refused != hoststmt.ErrCmdUnknownOp.Reason {
		t.Errorf("answered %+v, %v; want refused as unknown_op", res, ok)
	}
	if r.ended() != nil {
		t.Errorf("the create was ended: %v", r.ended())
	}
}

// command_issued_at is kept on a journal line, left out when there is none, and
// a line written before the field reads as zero.
func TestTheCommandJournalKeepsWhenACommandWasIssued(t *testing.T) {
	dir := t.TempDir()
	issued := testNow.Add(-time.Hour)
	for _, e := range []CommandEntry{
		{Deployment: testDeployment, ID: "with", CommandIssuedAt: issued},
		{Deployment: testDeployment, ID: "without"},
	} {
		if err := appendCommand(dir, e); err != nil {
			t.Fatal(err)
		}
	}
	old := fmt.Sprintf(`{"time":%q,"deployment":%q,"id":"old","op":"kill","sandbox":"brig-a","issued_by":"a","outcome":"confirmed","reason":""}`,
		testNow.Format(time.RFC3339), testDeployment)
	if err := hostlease.AppendLine(commandsJournal(dir), []byte(old)); err != nil {
		t.Fatal(err)
	}
	lines, _ := journalLines(t, dir)
	if !strings.Contains(lines["with"], `"command_issued_at":`) || strings.Contains(lines["without"], "command_issued_at") {
		t.Errorf("lines = %v, want the field on the first alone", lines)
	}
	for id, want := range map[string]time.Time{"with": issued, "without": {}, "old": {}} {
		if e, ok := commandOf(t, dir, testDeployment, id); !ok || !e.CommandIssuedAt.Equal(want) {
			t.Errorf("%s reads back issued at %s (%v), want %s", id, e.CommandIssuedAt, ok, want)
		}
	}
}

// The journal line of a command that ran, and of one refused, holds the time
// its statement says it was first issued, not when this delivery was signed.
func TestAJournaledCommandHoldsWhenItWasIssued(t *testing.T) {
	e := newEnv(t)
	pub, err := compsig.ParsePublicKey(e.signer.Public)
	if err != nil {
		t.Fatal(err)
	}
	live := true
	act := func() readBack { return readBack{State: stateStopped, Confirmed: true} }
	c := &commander{
		client: &resultLog{}, stateDir: e.stateDir, scan: hostlease.ScanLines, deployment: e.deployment, pub: pub,
		expect: hoststmt.CommandExpect{Connector: testConnector, MachineID: testMachine},
		nonces: hoststmt.NewFileNonceStore(t.TempDir(), e.deployment),
		now:    func() time.Time { return testNow }, logf: t.Logf,
		live:   func(string) (time.Time, bool) { return testBoot, live },
		boot:   func(string) bootInfo { return bootInfo{BootedAt: testBoot} },
		bound:  func(string) (time.Time, bool) { return testBoot, true },
		kill:   func(string) readBack { return act() },
		revoke: func(string, string) readBack { return act() },
	}
	issued := testNow.Add(-30 * time.Second).Truncate(time.Second)
	for _, id := range []string{"ran", "refused"} {
		live = id == "ran"
		stmt := statement(t, map[string]any{"command_issued_at": issued.UTC().Format(time.RFC3339)})
		c.handle(t.Context(), delivered(id, stmt, e.signer.Sign(stmt)))
		line, ok := commandOf(t, e.stateDir, e.deployment, id)
		if !ok || (line.Outcome == OutcomeRefused) != (id == "refused") || !line.CommandIssuedAt.Equal(issued) {
			t.Errorf("%s: line = %+v (%v), want it issued at %s", id, line, ok, issued)
		}
	}
}

func TestLatestCommandIssuedAt(t *testing.T) {
	dir := t.TempDir()
	ops := map[string]bool{"op_one": true, "op_two": true}
	latest := func() (time.Time, error) { return latestCommandIssuedAt(dir, testDeployment, "brig-a", ops) }
	if at, err := latest(); err != nil || !at.IsZero() {
		t.Errorf("with no journal = %s, %v; want zero", at, err)
	}
	add := func(deployment, sandbox, op, outcome string, after time.Duration) {
		t.Helper()
		e := CommandEntry{Deployment: deployment, Sandbox: sandbox, Op: op, Outcome: outcome, CommandIssuedAt: testNow.Add(after)}
		if err := appendCommand(dir, e); err != nil {
			t.Fatal(err)
		}
	}
	add(testDeployment, "brig-a", "op_two", OutcomeUnconfirmed, 2*time.Minute)
	// Journaled later, issued earlier: the time counts, not the order.
	add(testDeployment, "brig-a", "op_one", OutcomeConfirmed, time.Minute)
	add(testDeployment, "brig-a", "op_other", OutcomeConfirmed, time.Hour)
	add(testDeployment, "brig-b", "op_one", OutcomeConfirmed, time.Hour)
	add("another", "brig-a", "op_one", OutcomeConfirmed, time.Hour)
	add(testDeployment, "brig-a", "op_one", OutcomeRefused, time.Hour)
	if at, err := latest(); err != nil || !at.Equal(testNow.Add(2*time.Minute)) {
		t.Errorf("latest = %s, %v; want %s", at, err, testNow.Add(2*time.Minute))
	}
	// A directory in the journal's place cannot be read, for root either.
	if err := errors.Join(os.Remove(commandsJournal(dir)), os.Mkdir(commandsJournal(dir), 0o700)); err != nil {
		t.Fatal(err)
	}
	if at, err := latest(); err == nil {
		t.Errorf("of an unreadable journal = %s, want an error", at)
	}
}

func TestContainedSinceCountsOnlyAKillOrARevoke(t *testing.T) {
	for op, counts := range map[string]bool{
		"test_only_op":               false,
		hoststmt.OpKill:              true,
		hoststmt.OpRevokeCredentials: true,
	} {
		for _, outcome := range []string{OutcomeConfirmed, OutcomeRefused} {
			dir := t.TempDir()
			if err := appendCommand(dir, CommandEntry{Time: testNow, Deployment: testDeployment, Op: op,
				Sandbox: "brig-a", Outcome: outcome, Reason: reasonUnknownSandbox}); err != nil {
				t.Fatal(err)
			}
			if got, err := containedSince(dir, testDeployment, "brig-a", testNow, testNow); err != nil || got != counts {
				t.Errorf("%s %s: containedSince = %v, %v; want %v", op, outcome, got, err, counts)
			}
		}
	}
}

// A claim is read before its statement is verified. A time in a spelling that
// JSON cannot write back must not keep the refusal out of the journal.
func TestAClaimedIssueTimeNeverBreaksTheJournalLine(t *testing.T) {
	for _, c := range []struct {
		name, at string
		zero     bool
	}{
		{"the spelling a statement has", "2026-12-30T01:02:03Z", false},
		{"an offset of 24 hours", "2026-01-01T00:00:00+24:00", true},
		{"a year past 9999 once in UTC", "9999-12-31T23:59:59-01:00", true},
		{"another offset", "2026-12-30T01:02:03+02:00", true},
		{"a fraction of a second", "2026-12-30T01:02:03.5Z", true},
		{"not a time", "soon", true},
		{"nothing", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := claim{CommandIssuedAt: c.at}.issuedAt()
			if got.IsZero() != c.zero {
				t.Errorf("issuedAt(%q) = %v, want zero %v", c.at, got, c.zero)
			}
			if _, err := json.Marshal(CommandEntry{CommandIssuedAt: got}); err != nil {
				t.Errorf("a line with issuedAt(%q) does not marshal: %v", c.at, err)
			}
		})
	}
}

// The refusal of a statement with a bad signature and such a time is still
// journaled and reported.
func TestARefusedCommandWithAnUnwritableIssueTimeIsJournaled(t *testing.T) {
	c := newCmdEnv(t)
	forged := c.command(t, "forged", map[string]any{"command_issued_at": "2026-01-01T00:00:00+24:00"})
	good := c.command(t, "good", nil)
	forged.Signature = good.Signature
	c.deliver(forged)
	c.run(t, func() bool { return len(c.results()) == 1 })
	if got := c.ops(); len(got) != 0 {
		t.Errorf("a forged command ran %q", got)
	}
	if r := c.results()[0].payload; r.Confirmed || r.Result.Refused == "" {
		t.Errorf("result %+v, want a refusal", r)
	}
	_, entries := journalLines(t, c.stateDir)
	if len(entries) != 1 || entries[0].Outcome != OutcomeRefused || !entries[0].CommandIssuedAt.IsZero() {
		t.Errorf("journal = %+v, want one refusal with no issue time", entries)
	}
}
