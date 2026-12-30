// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// cmdEnv is an enrolled host whose kept lease grants contain and whose person
// accepted, with three live sandboxes of this deployment, a fake deployment
// that serves commands, and the containment ops replaced by recorders.
type cmdEnv struct {
	*env
	room *fakeRoom
	srv  *httptest.Server
	cfg  Config

	mu       sync.Mutex
	ran      []string // each op that ran, as "op sandbox"
	killBack readBack
	boots    map[string]bootInfo
}

var live = map[string]bool{"brig-a": true, "brig-b": true, "brig-c": true}

func newCmdEnv(t *testing.T) *cmdEnv {
	t.Helper()
	e, room, srv := startAgentRoom(t)
	t.Cleanup(srv.Close)
	c := &cmdEnv{env: e, room: room, srv: srv, killBack: readBack{State: "stopped", Confirmed: true}, boots: map[string]bootInfo{}}
	for name := range live {
		c.boots[name] = bootInfo{BootedAt: testBoot}
	}
	e.rec.Contain = hostlease.ContainAccepted
	e.save(t)
	e.grantLease(t, []string{hostlease.CapabilityReport, hostlease.CapabilityContain})
	for name := range live {
		journal(t, e.stateDir, name, e.deployment)
	}
	c.cfg = e.config(srv, func() map[string]bool { return live })
	c.cfg.contain = containSeams{
		kill: func(sandbox string) readBack {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.ran = append(c.ran, "kill "+sandbox)
			return c.killBack
		},
		revoke: func(sandbox, _ string) readBack {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.ran = append(c.ran, "revoke_credentials "+sandbox)
			return readBack{State: stateRevoked, Confirmed: true}
		},
		sleep: func(ctx context.Context, _ time.Duration) bool { return sleepCtx(ctx, time.Millisecond) },
	}
	// The view and the check before an op read the same boot records.
	c.cfg.boots = func() map[string]bootInfo {
		c.mu.Lock()
		defer c.mu.Unlock()
		return maps.Clone(c.boots)
	}
	return c
}

// reboot is a new boot of sandbox at at, booted by a run of this deployment:
// its boot record and its journal line.
func (c *cmdEnv) reboot(t *testing.T, sandbox string, at time.Time) {
	t.Helper()
	c.mu.Lock()
	c.boots[sandbox] = bootInfo{BootedAt: at}
	c.mu.Unlock()
	journalBoot(t, c.stateDir, sandbox, c.deployment, hostlease.FormatBootedAt(at))
}

var nonces atomic.Int64

// statement is a kill of brig-a for this host, first issued now and signed now
// for two minutes, with a fresh nonce; over replaces its fields.
func statement(t *testing.T, over map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"type": hoststmt.CommandType, "connector": testConnector, "machine_id": testMachine,
		"sandbox": "brig-a", "boot_id": "boot-1", "op": hoststmt.OpKill, "issued_by": "alice@example.com",
		"issued_at":  testNow.Format(time.RFC3339),
		"expires_at": testNow.Add(2 * time.Minute).Format(time.RFC3339),
		"nonce":      fmt.Sprintf("nonce-%016d", nonces.Add(1)),
	}
	for k, v := range over {
		m[k] = v
	}
	// A command signed once is first issued when it is signed, unless the case
	// says otherwise.
	if _, ok := over["command_issued_at"]; !ok {
		m["command_issued_at"] = m["issued_at"]
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func delivered(id string, stmt, sig []byte) controlroom.Command {
	return controlroom.Command{ID: id, Statement: base64.StdEncoding.EncodeToString(stmt), Signature: base64.StdEncoding.EncodeToString(sig)}
}

// command is a command signed by the deployment's key.
func (c *cmdEnv) command(t *testing.T, id string, over map[string]any) controlroom.Command {
	stmt := statement(t, over)
	return delivered(id, stmt, c.signer.Sign(stmt))
}

// deliver queues each command as the answer to one poll.
func (c *cmdEnv) deliver(cmds ...controlroom.Command) {
	c.room.mu.Lock()
	defer c.room.mu.Unlock()
	for _, cmd := range cmds {
		c.room.commands = append(c.room.commands, []controlroom.Command{cmd})
	}
}

// run runs the agent until cond holds, then stops it.
func (c *cmdEnv) run(t *testing.T, cond func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.cfg.run(ctx); close(done) }()
	ok := waitFor(t, cond)
	cancel()
	<-done
	if !ok {
		paths, evs, _ := c.room.snapshot()
		t.Fatalf("the agent did not get there: %d requests, %d events, %d results", len(paths), len(evs), len(c.results()))
	}
}

func (c *cmdEnv) results() []roomResult {
	c.room.mu.Lock()
	defer c.room.mu.Unlock()
	return append([]roomResult(nil), c.room.results...)
}

func (c *cmdEnv) ops() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.ran...)
}

func (c *cmdEnv) refusedEvents() []controlroom.Event {
	_, evs, _ := c.room.snapshot()
	var out []controlroom.Event
	for _, ev := range evs {
		if ev.Kind == KindCommandRefused {
			out = append(out, ev)
		}
	}
	return out
}

// journalLines reads the command journal, each line as written, by command id.
func journalLines(t *testing.T, stateDir string) (map[string]string, []CommandEntry) {
	t.Helper()
	f, err := os.Open(filepath.Join(stateDir, hostlease.HostDirName, CommandsJournalName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := map[string]string{}
	var entries []CommandEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e CommandEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("a journal line does not parse: %v", err)
		}
		lines[e.ID] = sc.Text()
		entries = append(entries, e)
	}
	return lines, entries
}

// splice is a composite signature whose ML-DSA half comes from one signature
// and whose ECDSA half comes from another.
func splice(mldsaFrom, ecdsaFrom []byte) []byte {
	n := compsig.MinSignatureSize - (2 + 2*(2+1)) // the fixed ML-DSA-87 size
	return append(append([]byte(nil), mldsaFrom[:n]...), ecdsaFrom[n:]...)
}

// Every command that fails verification is refused without running, journaled
// with its reason, answered with a refused result, and sent as a
// command_refused event whose line is the journal line.
func TestRefusedCommandsAreJournaledAndReportedTwice(t *testing.T) {
	c := newCmdEnv(t)
	other := compsigtest.GenerateKey(t)
	c.reboot(t, "brig-b", testNow.Add(-time.Minute))
	c.reboot(t, "brig-c", testNow.Add(-time.Minute))

	forged := func(id string, sign func(stmt []byte) []byte) controlroom.Command {
		stmt := statement(t, nil)
		return delivered(id, stmt, sign(stmt))
	}
	replayStmt := statement(t, nil)
	replaySig := c.signer.Sign(replayStmt)

	cases := []struct {
		id, reason string
		cmd        controlroom.Command
	}{
		{"forged-mldsa", "bad_signature", forged("forged-mldsa", func(s []byte) []byte { return splice(other.Sign(s), c.signer.Sign(s)) })},
		{"forged-ecdsa", "bad_signature", forged("forged-ecdsa", func(s []byte) []byte { return splice(c.signer.Sign(s), other.Sign(s)) })},
		{"other-key", "bad_signature", forged("other-key", other.Sign)},
		{"other-connector", "wrong_connector", c.command(t, "other-connector", map[string]any{"connector": "conn-8"})},
		{"other-machine", "wrong_machine", c.command(t, "other-machine", map[string]any{"machine_id": "MACHINE-2"})},
		{"expired", "expired", c.command(t, "expired", map[string]any{
			"issued_at": testNow.Add(-3 * time.Minute).Format(time.RFC3339), "expires_at": testNow.Add(-time.Minute).Format(time.RFC3339)})},
		{"too-long", "lifetime_too_long", c.command(t, "too-long", map[string]any{
			"expires_at": testNow.Add(6 * time.Minute).Format(time.RFC3339)})},
		{"replayed", "replayed", delivered("replayed", replayStmt, replaySig)},
		{"unknown-op", "unknown_op", c.command(t, "unknown-op", map[string]any{"op": "delete_files"})},
		{"unknown-sandbox", "unknown_sandbox", c.command(t, "unknown-sandbox", map[string]any{"sandbox": "brig-z"})},
		{"re-signed-after-the-boot", "wrong_boot", c.command(t, "re-signed-after-the-boot", map[string]any{
			"sandbox": "brig-b", "command_issued_at": testNow.Add(-3 * time.Minute).Format(time.RFC3339)})},
		{"before-the-boot", "wrong_boot", c.command(t, "before-the-boot", map[string]any{
			"sandbox": "brig-c", "issued_at": testNow.Add(-3 * time.Minute).Format(time.RFC3339),
			"expires_at": testNow.Add(time.Minute).Format(time.RFC3339)})},
	}
	// The replayed command's nonce is first spent by a command that runs.
	c.deliver(delivered("first-use", replayStmt, replaySig))
	for _, tc := range cases {
		c.deliver(tc.cmd)
	}
	c.run(t, func() bool { return len(c.results()) == len(cases)+1 && len(c.refusedEvents()) == len(cases) })

	if got := c.ops(); len(got) != 1 || got[0] != "kill brig-a" {
		t.Errorf("ops that ran = %q, want only the first use's kill", got)
	}
	lines, _ := journalLines(t, c.stateDir)
	results := map[string]commandResult{}
	for _, r := range c.results() {
		results[r.id] = r.payload
	}
	events := map[string]bool{}
	for _, ev := range c.refusedEvents() {
		events[ev.Line] = true
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			var e CommandEntry
			if err := json.Unmarshal([]byte(lines[tc.id]), &e); err != nil {
				t.Fatalf("no journal line: %v", err)
			}
			if e.Outcome != OutcomeRefused || e.Reason != tc.reason {
				t.Errorf("journaled %s/%s, want refused/%s", e.Outcome, e.Reason, tc.reason)
			}
			res, ok := results[tc.id]
			if !ok {
				t.Fatal("no result was posted")
			}
			if res.Confirmed || res.Result.Refused != tc.reason || res.Result.VerifiedBy != "agent" {
				t.Errorf("result %+v, want unconfirmed, refused %s, verified by the agent", res, tc.reason)
			}
			if !events[lines[tc.id]] {
				t.Errorf("no command_refused event carries the journal line %s", lines[tc.id])
			}
		})
	}
}

// A kill first issued before the sandbox's current boot is refused, even when
// the deployment delivered it again and signed it afresh after the boot: the
// fresh signing time once passed the boot check and killed the newer sandbox.
func TestAReSignedOldKillDoesNotKillANewerBoot(t *testing.T) {
	c := newCmdEnv(t)
	c.reboot(t, "brig-a", testNow.Add(-time.Minute))
	c.deliver(c.command(t, "old-kill", map[string]any{
		"command_issued_at": testNow.Add(-4 * time.Minute).Format(time.RFC3339)}))
	c.run(t, func() bool { return len(c.results()) == 1 })
	if got := c.ops(); len(got) != 0 {
		t.Fatalf("ops = %q: a kill issued before the boot ran", got)
	}
	if r := c.results()[0].payload; r.Confirmed || r.Result.Refused != reasonWrongBoot {
		t.Errorf("result %+v, want refused %s", r, reasonWrongBoot)
	}
}

// An entry with no statement or no signature is refused as unsigned, and runs
// nothing.
func TestAnUnsignedCommandIsRefused(t *testing.T) {
	c := newCmdEnv(t)
	signed := c.command(t, "x", nil)
	c.deliver(
		controlroom.Command{ID: "no-signature", Statement: signed.Statement},
		controlroom.Command{ID: "no-statement", Signature: signed.Signature},
	)
	c.run(t, func() bool { return len(c.results()) == 2 })
	if got := c.ops(); len(got) != 0 {
		t.Errorf("an unsigned command ran %q", got)
	}
	for _, r := range c.results() {
		if r.payload.Confirmed || r.payload.Result.Refused != reasonUnsigned {
			t.Errorf("%s: result %+v, want refused unsigned", r.id, r.payload)
		}
	}
	_, entries := journalLines(t, c.stateDir)
	if len(entries) != 2 || entries[0].Reason != reasonUnsigned || entries[1].Reason != reasonUnsigned {
		t.Errorf("journal = %+v, want two unsigned refusals", entries)
	}
}

// A command whose id cannot address a result is refused unrun, since the
// deployment could never hear what it did, and nothing is posted for it.
func TestACommandWithABadIDIsRefusedUnrun(t *testing.T) {
	c := newCmdEnv(t)
	c.deliver(c.command(t, "../events", nil), c.command(t, "after", nil))
	c.run(t, func() bool { return len(c.results()) == 1 })
	if got := c.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want only the valid command's", got)
	}
	_, entries := journalLines(t, c.stateDir)
	if len(entries) != 2 || entries[0].Outcome != OutcomeRefused || entries[0].Reason != reasonMalformed {
		t.Errorf("journal = %+v, want the bad id refused as malformed first", entries)
	}
	paths, _, _ := c.room.snapshot()
	for _, p := range paths {
		if strings.Contains(p, "events/result") || strings.Contains(p, "..") {
			t.Errorf("a request reached %s", p)
		}
	}
}

// With no contain in the lease, or a consent that was declined or never
// given, the agent sends nothing to the command routes, not even a poll, and
// still reports.
func TestNoContainSendsNoCommandRequest(t *testing.T) {
	for name, set := range map[string]func(t *testing.T, c *cmdEnv){
		"a lease without contain": func(t *testing.T, c *cmdEnv) {
			c.grantLease(t, []string{hostlease.CapabilityReport})
		},
		"a declined consent": func(t *testing.T, c *cmdEnv) {
			c.rec.Contain = hostlease.ContainDeclined
			c.save(t)
		},
		"no consent asked": func(t *testing.T, c *cmdEnv) {
			c.rec.Contain = ""
			c.save(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCmdEnv(t)
			set(t, c)
			c.deliver(c.command(t, "k1", nil))
			c.run(t, func() bool {
				_, _, sb := c.room.snapshot()
				return sb > 0
			})
			time.Sleep(50 * time.Millisecond)
			paths, _, _ := c.room.snapshot()
			for _, p := range paths {
				if strings.Contains(p, "/agent/commands") {
					t.Errorf("a request reached %s", p)
				}
			}
			if got := c.ops(); len(got) != 0 {
				t.Errorf("ops ran: %q", got)
			}
		})
	}
}

// A poll refused with report_only_host or contain_not_granted ends the polling
// for this run of the agent, and the reporting goes on.
func TestAPollRefusalStopsPollingAndKeepsReporting(t *testing.T) {
	for _, code := range []string{"report_only_host", "contain_not_granted"} {
		t.Run(code, func(t *testing.T) {
			c := newCmdEnv(t)
			c.room.pollStatus, c.room.pollBody = http.StatusForbidden, `{"error":{"code":"`+code+`"}}`
			var wrote bool
			c.run(t, func() bool {
				c.room.mu.Lock()
				polled := c.room.polls > 0
				c.room.mu.Unlock()
				if !polled {
					return false
				}
				if !wrote {
					// A run that starts after the refusal is still reported.
					wrote = true
					journal(t, c.stateDir, "brig-a", c.deployment)
				}
				_, evs, _ := c.room.snapshot()
				for _, ev := range evs {
					if ev.Kind == controlroom.KindRunStarted {
						return true
					}
				}
				return false
			})
			c.room.mu.Lock()
			defer c.room.mu.Unlock()
			if c.room.polls != 1 {
				t.Errorf("%d polls, want one", c.room.polls)
			}
		})
	}
}

// A kill whose read-back says the sandbox still runs is sent unconfirmed, and
// journaled with the state read back.
func TestAKillStillRunningIsNotConfirmed(t *testing.T) {
	c := newCmdEnv(t)
	c.killBack = readBack{State: "running", Detail: "the sandbox is still running after the stop"}
	c.deliver(c.command(t, "k1", nil))
	c.run(t, func() bool { return len(c.results()) == 1 })
	r := c.results()[0].payload
	if r.Confirmed || r.Result.State != "running" || r.Result.Refused != "" {
		t.Errorf("result %+v, want unconfirmed with the state running", r)
	}
	_, entries := journalLines(t, c.stateDir)
	if len(entries) != 1 || entries[0].Outcome != OutcomeUnconfirmed || entries[0].State != "running" {
		t.Errorf("journal = %+v", entries)
	}
	if evs := c.refusedEvents(); len(evs) != 0 {
		t.Errorf("a command that ran was sent as refused: %+v", evs)
	}
}

// runPolls runs the agent until the room has answered n more polls.
func (c *cmdEnv) runPolls(t *testing.T, n int) {
	t.Helper()
	polls := func() int {
		c.room.mu.Lock()
		defer c.room.mu.Unlock()
		return c.room.polls
	}
	until := polls() + n
	c.run(t, func() bool { return polls() >= until })
}

// A command delivered twice runs once and is answered once: a poll answered
// before the deployment recorded the result still lists the command, and a
// second batch for it would be refused.
func TestADuplicateDeliveryRunsOnce(t *testing.T) {
	c := newCmdEnv(t)
	cmd := c.command(t, "k1", nil)
	c.deliver(cmd, cmd)
	c.runPolls(t, 8)
	if got := c.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want one kill", got)
	}
	if rs := c.results(); len(rs) != 1 {
		t.Errorf("%d results sent, want one", len(rs))
	}
	if _, entries := journalLines(t, c.stateDir); len(entries) != 1 {
		t.Errorf("%d journal lines, want one", len(entries))
	}
}

// A command that runs is answered with its read-back, signed on the result
// route as the next link of the same batch chain the reports are on.
func TestACommandResultContinuesTheBatchChain(t *testing.T) {
	c := newCmdEnv(t)
	c.deliver(c.command(t, "k1", map[string]any{"op": hoststmt.OpRevokeCredentials}))
	c.run(t, func() bool { return len(c.results()) == 1 })

	r := c.results()[0].payload
	want := resultRecord{Op: hoststmt.OpRevokeCredentials, Sandbox: "brig-a", BootID: "boot-1", State: stateRevoked, VerifiedBy: "agent"}
	got := r.Result
	got.Nonce = ""
	if !r.Confirmed || got != want || r.Result.Nonce == "" {
		t.Errorf("result %+v, want confirmed %+v with the nonce", r, want)
	}

	c.room.mu.Lock()
	chain := c.room.chain
	c.room.mu.Unlock()
	var sawResult bool
	for i, stmt := range chain {
		var b struct {
			Route string `json:"route"`
			Seq   int64  `json:"seq"`
			Prev  string `json:"prev"`
		}
		if err := json.Unmarshal(stmt, &b); err != nil {
			t.Fatal(err)
		}
		if b.Route == string(hoststmt.RouteResult) {
			sawResult = true
			if i == 0 {
				t.Error("the result opened a chain of its own")
			}
		}
		if i == 0 {
			continue
		}
		sum := sha256.Sum256(chain[i-1])
		if b.Seq != int64(i+1) || b.Prev != "sha256:"+hex.EncodeToString(sum[:]) {
			t.Errorf("statement %d (%s) has seq %d prev %s, not the next link", i, b.Route, b.Seq, b.Prev)
		}
	}
	if !sawResult {
		t.Error("no statement on the result route")
	}
}

// The deployment refuses a result with an empty detail, so every result
// carries one, a confirmed kill whose read-back gave none included.
func TestEveryResultHasADetail(t *testing.T) {
	c := newCmdEnv(t)
	c.deliver(c.command(t, "k1", nil))
	c.run(t, func() bool { return len(c.results()) == 1 })
	if r := c.results()[0]; !r.payload.Confirmed || r.payload.Detail == "" {
		t.Fatalf("result = %+v, want a confirmed result with a detail", r.payload)
	}
}

// A result the deployment rejects as invalid is not posted again on its own:
// it was once posted at about six a second as copies piled up on each poll.
// The deployment's redelivery of the command posts it once more each time.
func TestARejectedResultIsNotRetried(t *testing.T) {
	c := newCmdEnv(t)
	c.room.mu.Lock()
	c.room.resultStatus = http.StatusBadRequest
	c.room.mu.Unlock()
	cmd := c.command(t, "k1", nil)
	c.deliver(cmd)
	c.run(t, func() bool {
		c.room.mu.Lock()
		defer c.room.mu.Unlock()
		return c.room.polls >= 6
	})
	if n := len(c.results()); n != 1 {
		t.Fatalf("%d result posts for one delivery, want 1", n)
	}
}

// A result that fails is not kept to post again on its own: each delivery of
// the command posts it once, however many times the command is delivered,
// and the command runs once.
func TestAFailedResultIsKeptOncePerCommand(t *testing.T) {
	c := newCmdEnv(t)
	c.room.mu.Lock()
	c.room.resultStatus = http.StatusServiceUnavailable
	c.room.mu.Unlock()
	cmd := c.command(t, "k1", nil)
	c.deliver(cmd, cmd, cmd)
	c.run(t, func() bool {
		c.room.mu.Lock()
		defer c.room.mu.Unlock()
		return c.room.polls >= 8
	})
	if n := len(c.results()); n != 3 {
		t.Fatalf("%d result posts for three deliveries, want one each", n)
	}
	if got := c.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want one kill", got)
	}
}

// The deployment delivers a command again until it has a result, signed
// afresh with a new nonce and signing time each time. A redelivery of a
// command id already handled runs nothing, and is not answered again once the
// deployment took the first result: with a new nonce it once passed the check
// and ran again. The journal is what tells it. An answer read back from it
// is in TestAHandledCommandIsAnsweredAfterARestart.
func TestARedeliveredCommandIsAnsweredFromTheJournal(t *testing.T) {
	c := newCmdEnv(t)
	first := c.command(t, "k1", nil)
	again := c.command(t, "k1", map[string]any{
		"issued_at":         testNow.Add(time.Second).Format(time.RFC3339),
		"command_issued_at": testNow.Format(time.RFC3339),
	})
	c.deliver(first, again)
	c.runPolls(t, 8)
	if got := c.ops(); len(got) != 1 {
		t.Fatalf("ops = %q, want one kill for one command", got)
	}
	if rs := c.results(); len(rs) != 1 {
		t.Errorf("%d results sent, want one", len(rs))
	}
	if _, entries := journalLines(t, c.stateDir); len(entries) != 1 {
		t.Errorf("%d journal lines, want one", len(entries))
	}
}

// A command handled before the agent restarted is answered from the journal
// when it is delivered again, with the result it had, and not refused: its
// nonce is already recorded, so checking it again refused it as replayed.
func TestAHandledCommandIsAnsweredAfterARestart(t *testing.T) {
	c := newCmdEnv(t)
	cmd := c.command(t, "k1", nil)
	c.deliver(cmd)
	c.run(t, func() bool { return len(c.results()) == 1 })
	c.deliver(cmd)
	c.run(t, func() bool { return len(c.results()) == 2 })
	rs := c.results()
	if rs[1].payload.Result.Refused != "" || fmt.Sprint(rs[0]) != fmt.Sprint(rs[1]) {
		t.Errorf("after a restart the command was answered %+v, want the first result %+v", rs[1], rs[0])
	}
	if got := c.ops(); len(got) != 1 {
		t.Errorf("ops = %q, want one kill", got)
	}
}

// A command refused because its sandbox was missing from the listing is decided
// again when the deployment re-signs it with a fresh nonce: answered from the
// journal, a kill for a sandbox the agent had not seen yet would never run. The
// same statement again is still answered from the journal, since its nonce was
// spent.
func TestACommandForASandboxNotYetListedIsDecidedAgainUnderAFreshNonce(t *testing.T) {
	c := newCmdEnv(t)
	var mu sync.Mutex
	listed := map[string]bool{"brig-a": true}
	brig := func() map[string]bool {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]bool{}
		for k, v := range listed {
			out[k] = v
		}
		return out
	}
	c.cfg.runtime = func() (sandboxRuntime, error) { return brigRuntime(brig), nil }
	c.reboot(t, "brig-z", testBoot)

	first := c.command(t, "k1", map[string]any{"sandbox": "brig-z"})
	c.deliver(first, first)
	c.runPolls(t, 8)
	rs := c.results()
	if len(rs) != 1 || rs[0].payload.Result.Refused != reasonUnknownSandbox {
		t.Fatalf("results = %+v, want unknown_sandbox once", rs)
	}

	mu.Lock()
	listed["brig-z"] = true
	mu.Unlock()
	c.deliver(c.command(t, "k1", map[string]any{"sandbox": "brig-z"})) // re-signed: a fresh nonce
	c.run(t, func() bool { return len(c.results()) == 2 })
	if got := c.ops(); fmt.Sprint(got) != "[kill brig-z]" {
		t.Fatalf("ops = %q, want the kill once the sandbox is listed", got)
	}
}

// A signed kill for a sandbox of this deployment's name that booted again for
// another deployment, or booted again with no journal line at all, is refused
// as unknown_sandbox and runs nothing; the sandbox booted for this deployment
// beside it is killed.
func TestAKillForASandboxBootedAgainNotForThisDeploymentIsRefused(t *testing.T) {
	newBoot := testBoot.Add(time.Minute)
	for _, tc := range []struct {
		name    string
		journal func(c *cmdEnv)
	}{
		{"for another deployment", func(c *cmdEnv) {
			journalBoot(t, c.stateDir, "brig-a", "https://other.example.com", hostlease.FormatBootedAt(newBoot))
		}},
		{"with no journal line", func(*cmdEnv) {}},
		{"and attached to by a run of this deployment", func(c *cmdEnv) {
			journalBoot(t, c.stateDir, "brig-a", "https://other.example.com", hostlease.FormatBootedAt(newBoot))
			journalBoot(t, c.stateDir, "brig-a", c.deployment, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCmdEnv(t)
			c.boots["brig-a"] = bootInfo{BootedAt: newBoot}
			tc.journal(c)
			c.deliver(c.command(t, "kill-a", nil), c.command(t, "kill-b", map[string]any{"sandbox": "brig-b"}))
			c.run(t, func() bool { return len(c.results()) == 2 })
			if got := c.ops(); fmt.Sprint(got) != "[kill brig-b]" {
				t.Fatalf("ops = %q, want only the kill of brig-b", got)
			}
			for _, r := range c.results() {
				if r.id == "kill-a" && r.payload.Result.Refused != reasonUnknownSandbox {
					t.Errorf("kill of brig-a: result %+v, want refused %s", r.payload, reasonUnknownSandbox)
				}
			}
		})
	}
}

// The boot record is read again just before an op runs. A sandbox that booted
// again, or whose boot record went, after the command was checked against the
// view is not acted on: the op is refused as unknown_sandbox.
func TestABootThatChangesBeforeTheOpRunsStopsIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		now  bootInfo
	}{
		{"booted again", bootInfo{BootedAt: testBoot.Add(time.Second)}},
		{"boot record gone", bootInfo{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCmdEnv(t)
			c.cfg.contain.boot = func(sandbox string) bootInfo {
				if sandbox == "brig-a" {
					return tc.now
				}
				return bootInfo{BootedAt: testBoot}
			}
			c.deliver(c.command(t, "kill-a", nil),
				c.command(t, "revoke-a", map[string]any{"op": hoststmt.OpRevokeCredentials}),
				c.command(t, "kill-b", map[string]any{"sandbox": "brig-b"}))
			c.run(t, func() bool { return len(c.results()) == 3 })
			if got := c.ops(); fmt.Sprint(got) != "[kill brig-b]" {
				t.Fatalf("ops = %q, want only the kill of brig-b", got)
			}
			for _, r := range c.results() {
				if r.id != "kill-b" && r.payload.Result.Refused != reasonUnknownSandbox {
					t.Errorf("%s: result %+v, want refused %s", r.id, r.payload, reasonUnknownSandbox)
				}
			}
		})
	}
}

// The run journal is read again just before an op runs, as the boot record
// is. A run for another deployment that attached to the sandbox after the
// command was checked writes a journal line and leaves the boot as it was; the
// sandbox is no longer this deployment's, and the op is refused as
// unknown_sandbox.
func TestARunForAnotherDeploymentBeforeTheOpRunsStopsIt(t *testing.T) {
	c := newCmdEnv(t)
	var once sync.Once
	c.cfg.contain.boot = func(sandbox string) bootInfo {
		if sandbox == "brig-a" {
			// Between the check against the view and the op: a hull attach
			// of a run for another deployment.
			once.Do(func() { journalBoot(t, c.stateDir, "brig-a", "https://other.example.com", "") })
		}
		return bootInfo{BootedAt: testBoot}
	}
	c.deliver(c.command(t, "kill-a", nil), c.command(t, "kill-b", map[string]any{"sandbox": "brig-b"}))
	c.run(t, func() bool { return len(c.results()) == 2 })
	if got := c.ops(); fmt.Sprint(got) != "[kill brig-b]" {
		t.Fatalf("ops = %q, want only the kill of brig-b", got)
	}
	for _, r := range c.results() {
		if r.id == "kill-a" && r.payload.Result.Refused != reasonUnknownSandbox {
			t.Errorf("kill of brig-a: result %+v, want refused %s", r.payload, reasonUnknownSandbox)
		}
	}
}

// commandOf is findCommand over a journal that must read.
func commandOf(t *testing.T, stateDir, deployment, id string) (CommandEntry, bool) {
	t.Helper()
	e, ok, err := findCommand(hostlease.ScanLines, stateDir, deployment, id)
	if err != nil {
		t.Fatal(err)
	}
	return e, ok
}

// A read of the command journal that fails partway is an error, whether or not
// a line before the failure matched: that line need not be the last.
func TestTheCommandJournalReadErrorIsNotAnAbsence(t *testing.T) {
	dir := t.TempDir()
	add := func(outcome string) int64 {
		t.Helper()
		if err := appendCommand(dir, CommandEntry{Time: testNow, Deployment: testDeployment, ID: "c1", Outcome: outcome}); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(commandsJournal(dir))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	first := add(OutcomeRefused)
	add(OutcomeConfirmed)
	for _, keep := range []int64{0, first} {
		scan, broken := partialScan(keep)
		if e, ok, err := findCommand(scan, dir, testDeployment, "c1"); ok || !errors.Is(err, broken) {
			t.Errorf("after %d bytes findCommand = %+v, %v, %v; want the read error", keep, e, ok, err)
		}
	}
	if e, ok, err := LastCommand(dir, testDeployment, testNow); err != nil || !ok || e.Outcome != OutcomeConfirmed {
		t.Errorf("LastCommand = %+v, %v, %v; want the last line", e, ok, err)
	}
	// A directory in the journal's place cannot be read, for root either.
	if err := errors.Join(os.Remove(commandsJournal(dir)), os.Mkdir(commandsJournal(dir), 0o700)); err != nil {
		t.Fatal(err)
	}
	if e, ok, err := LastCommand(dir, testDeployment, testNow); ok || err == nil {
		t.Errorf("LastCommand of an unreadable journal = %+v, %v, %v; want an error", e, ok, err)
	}
}

// resultLog is a commandClient that keeps each result posted.
type resultLog struct{ results []commandResult }

func (r *resultLog) PollCommands(context.Context) ([]controlroom.Command, error) { return nil, nil }

func (r *resultLog) PostCommandResult(_ context.Context, _ string, result any) error {
	r.results = append(r.results, result.(commandResult))
	return nil
}

// A kill or a credential revoke whose journal line cannot be read is neither
// run nor answered, though it would verify, and nothing is journaled for it.
// Delivered again once the journal reads, one done before gets its first
// answer and a new one runs.
func TestACommandIsNotDecidedWhenItsJournalCannotBeRead(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		for _, done := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/done %v", op, done), func(t *testing.T) {
				e := newEnv(t)
				pub, err := compsig.ParsePublicKey(e.signer.Public)
				if err != nil {
					t.Fatal(err)
				}
				id := "c1"
				if !done {
					id = "c2"
				}
				if err := appendCommand(e.stateDir, CommandEntry{Time: testNow, Deployment: e.deployment, ID: "c1",
					Op: op, Sandbox: "brig-a", Outcome: OutcomeConfirmed, Detail: "stored"}); err != nil {
					t.Fatal(err)
				}
				client, ran := &resultLog{}, 0
				act := func() readBack { ran++; return readBack{State: stateStopped, Confirmed: true, Detail: "ran"} }
				c := &commander{
					client: client, stateDir: e.stateDir, deployment: e.deployment, pub: pub,
					expect: hoststmt.CommandExpect{Connector: testConnector, MachineID: testMachine},
					nonces: hoststmt.NewFileNonceStore(t.TempDir(), e.deployment),
					now:    func() time.Time { return testNow }, logf: t.Logf,
					live:   func(string) (time.Time, bool) { return testBoot, true },
					boot:   func(string) bootInfo { return bootInfo{BootedAt: testBoot} },
					bound:  func(string) (time.Time, bool) { return testBoot, true },
					kill:   func(string) readBack { return act() },
					revoke: func(string, string) readBack { return act() },
				}
				stmt := statement(t, map[string]any{"op": op})
				cmd := delivered(id, stmt, e.signer.Sign(stmt))
				c.scan, _ = partialScan(0)
				c.handle(t.Context(), cmd)
				if ran != 0 || len(client.results) != 0 {
					t.Errorf("ran %d times and answered %+v with the journal unreadable, want neither", ran, client.results)
				}
				if _, entries := journalLines(t, e.stateDir); len(entries) != 1 {
					t.Errorf("journal = %+v, want nothing new", entries)
				}

				c.scan = hostlease.ScanLines
				c.handle(t.Context(), cmd)
				wantRan, detail := 1, "ran"
				if done {
					wantRan, detail = 0, "stored"
				}
				if ran != wantRan || len(client.results) != 1 || !client.results[0].Confirmed || client.results[0].Detail != detail {
					t.Errorf("then ran %d times and answered %+v, want %d and %q", ran, client.results, wantRan, detail)
				}
			})
		}
	}
}
