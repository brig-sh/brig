// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/egress"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

const (
	relaxID      = "7e1a0000-0000-4000-8000-000000000041"
	otherRelaxID = "7e1a0000-0000-4000-8000-000000000042"
	// relaxScope is the scope of the base policy of the test leases, and
	// the policy_scope the test journal lines carry.
	relaxScope = "policy:laptops"
)

// relaxBlock is a relaxation block allowing extra besides the base host, until
// notAfter, with its digest over the egress bytes as they are signed.
func relaxBlock(id, extra string, notAfter time.Time) map[string]any {
	eg := fmt.Sprintf(`{"allow":[{"host":"api.example.com"},{"host":%q}],"default":"deny"}`, extra)
	sum := sha256.Sum256([]byte(eg))
	return map[string]any{"id": id, "digest": "sha256:" + hex.EncodeToString(sum[:]),
		"egress": json.RawMessage(eg), "not_after": notAfter.UTC().Format(time.RFC3339)}
}

// relaxedStatement is a lease statement for e with a base policy, and the
// relaxation block relax beside it when it is not nil.
func relaxedStatement(e *env, issued, expires time.Time, relax map[string]any) []byte {
	stmt := map[string]any{
		"type": hostlease.LeaseType, "account": "a", "connector": e.rec.ConnectorID, "host": e.rec.Host,
		"machine_id": e.rec.MachineID, "user": "u",
		"issued_at":  issued.Format(time.RFC3339),
		"expires_at": expires.Format(time.RFC3339),
		"policy": map[string]any{"scope": relaxScope, "revision": 3, "digest": "d", "head_seq": 5,
			"document": map[string]any{"egress": map[string]any{"default": "deny",
				"allow": []any{map[string]any{"host": "api.example.com"}}}}},
		"capabilities": []string{hostlease.CapabilityReport},
	}
	if relax != nil {
		stmt["relaxation"] = relax
	}
	b, _ := json.Marshal(stmt)
	return b
}

// keepRelaxed keeps a lease issued at issued, an hour long, with relax.
func (e *env) keepRelaxed(t *testing.T, issued time.Time, relax map[string]any) {
	t.Helper()
	b := relaxedStatement(e, issued, issued.Add(time.Hour), relax)
	l, err := hostlease.VerifyLease(e.rec, b, e.signer.Sign(b), e.rec.SigningKeyID, issued, nil, nil)
	if err != nil {
		t.Fatalf("the test lease did not verify: %v", err)
	}
	if err := e.leases.Accept(e.deployment, l); err != nil {
		t.Fatal(err)
	}
}

// swapRuntime records the swaps and reverts the relaxer asks for, and
// refuses with err while it is set.
type swapRuntime struct {
	err     error
	swaps   []string
	reverts []string
	// asked counts every revert asked for, failed or not.
	asked int
}

func (s *swapRuntime) SwapEgress(name string, relaxed runtime.Egress, until time.Time) error {
	if s.err != nil {
		return s.err
	}
	s.swaps = append(s.swaps, fmt.Sprintf("%s:%d:%s", name, len(relaxed.Allow), until.Format(time.RFC3339)))
	return nil
}

func (s *swapRuntime) RevertEgress(name string) error {
	s.asked++
	if s.err != nil {
		return s.err
	}
	s.reverts = append(s.reverts, name)
	return nil
}

type relaxEnv struct {
	*env
	rt   *swapRuntime
	rx   *relaxer
	logs []string
}

func newRelaxEnv(t *testing.T) *relaxEnv {
	t.Helper()
	r := &relaxEnv{env: newEnv(t), rt: &swapRuntime{}}
	r.rx = &relaxer{leases: r.leases, rt: r.rt,
		journal: hostlease.ReportFilesFor(r.stateDir, r.deployment).Relaxations,
		logf:    func(f string, a ...any) { r.logs = append(r.logs, fmt.Sprintf(f, a...)) }}
	return r
}

// lines is the relaxation journal, as relaxation_id/sandbox/state.
func (r *relaxEnv) lines(t *testing.T) []string {
	t.Helper()
	var out []string
	_, err := hostlease.ScanLines(r.rx.journal, 0, func(b []byte) bool {
		var l RelaxationLine
		if err := json.Unmarshal(b, &l); err != nil || l.V != 1 || l.At == "" {
			t.Errorf("a bad line: %s", b)
		}
		out = append(out, l.RelaxationID[len(l.RelaxationID)-2:]+"/"+l.Sandbox+"/"+l.State)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var twoRunning = map[string]string{"brig-a": relaxScope, "brig-b": relaxScope}

// A lease that gains a relaxation applies it to each running sandbox once,
// with not_after as the deadline, and one applied line goes per sandbox. The
// same block in a renewed lease applies nothing again. When a fresh lease
// loses it before not_after, each sandbox is reverted at once and one
// reverted line goes per sandbox.
func TestTheRelaxerAppliesOnGainAndRevertsOnEarlyLoss(t *testing.T) {
	r := newRelaxEnv(t)
	notAfter := testNow.Add(30 * time.Minute)
	r.keepRelaxed(t, testNow, nil)
	r.rx.step(testNow, r.rec, twoRunning)
	if len(r.rt.swaps) != 0 {
		t.Fatalf("swaps with no relaxation: %v", r.rt.swaps)
	}
	// The first step put each sandbox back once, for what an earlier agent
	// may have left; that is not this test's subject.
	r.rt.reverts = nil

	r.keepRelaxed(t, testNow.Add(time.Minute), relaxBlock(relaxID, "pypi.org", notAfter))
	r.rx.step(testNow.Add(time.Minute), r.rec, twoRunning)
	want := "brig-a:2:" + notAfter.Format(time.RFC3339)
	if len(r.rt.swaps) != 2 || !strings.Contains(strings.Join(r.rt.swaps, " "), want) {
		t.Fatalf("swaps = %v, want both sandboxes until not_after", r.rt.swaps)
	}

	// A renewal with the same block, and steps in between: nothing again.
	r.keepRelaxed(t, testNow.Add(2*time.Minute), relaxBlock(relaxID, "pypi.org", notAfter))
	for i := 2; i < 5; i++ {
		r.rx.step(testNow.Add(time.Duration(i)*time.Minute), r.rec, twoRunning)
	}
	if len(r.rt.swaps) != 2 {
		t.Fatalf("an unchanged block was applied again: %v", r.rt.swaps)
	}

	// Ended early: the fresh lease has no block, before not_after.
	r.keepRelaxed(t, testNow.Add(5*time.Minute), nil)
	r.rx.step(testNow.Add(5*time.Minute), r.rec, twoRunning)
	if fmt.Sprint(sortStrings(r.rt.reverts)) != "[brig-a brig-b]" {
		t.Fatalf("reverts = %v, want both sandboxes", r.rt.reverts)
	}
	got := sortStrings(r.lines(t))
	wantLines := []string{"41/brig-a/applied", "41/brig-a/reverted", "41/brig-b/applied", "41/brig-b/reverted"}
	if fmt.Sprint(got) != fmt.Sprint(wantLines) {
		t.Errorf("lines = %v, want %v", got, wantLines)
	}
	r.rx.step(testNow.Add(6*time.Minute), r.rec, twoRunning)
	if len(r.rt.reverts) != 2 {
		t.Errorf("reverted again: %v", r.rt.reverts)
	}
}

// An agent that starts after a relaxation ended early while no agent ran
// knows nothing of it: on its first step with no relaxation to want, it puts
// every running sandbox back once, and sends no line for what it did not
// apply. Later steps do not ask again.
func TestTheFirstStepPutsBackARelaxationThatEndedWhileNoAgentRan(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, nil)
	r.rx.step(testNow, r.rec, twoRunning)
	if fmt.Sprint(sortStrings(r.rt.reverts)) != "[brig-a brig-b]" {
		t.Fatalf("reverts = %v, want both sandboxes put back on the first step", r.rt.reverts)
	}
	if got := r.lines(t); len(got) != 0 {
		t.Errorf("lines for reverts this agent did not apply: %v", got)
	}
	r.rx.step(testNow.Add(time.Minute), r.rec, twoRunning)
	if len(r.rt.reverts) != 2 {
		t.Errorf("reverted again after the first step: %v", r.rt.reverts)
	}
}

// The first step's revert of what an earlier agent may have left is asked
// again after a failure that may pass, until it is done. The failure is
// logged once. No line goes for it, as this agent applied nothing.
func TestTheFirstStepRetriesARevertThatFailed(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, nil)
	running := map[string]string{"brig-a": relaxScope}
	r.rt.err = errors.New("the resolver did not answer")
	r.rx.step(testNow, r.rec, running)
	r.rx.step(testNow.Add(time.Minute), r.rec, running)
	if r.rt.asked != 2 || len(r.logs) != 1 || !strings.Contains(r.logs[0], "trying again") {
		t.Fatalf("asked %d, logs = %q, want the revert asked twice and logged once", r.rt.asked, r.logs)
	}
	r.rt.err = nil
	r.rx.step(testNow.Add(2*time.Minute), r.rec, running)
	r.rx.step(testNow.Add(3*time.Minute), r.rec, running)
	if fmt.Sprint(r.rt.reverts) != "[brig-a]" {
		t.Errorf("reverts = %v, want brig-a put back once the failure passed", r.rt.reverts)
	}
	if got := r.lines(t); len(got) != 0 {
		t.Errorf("lines for a revert this agent did not apply: %v", got)
	}
	// A revert that cannot be done is logged once and not asked again.
	r2 := newRelaxEnv(t)
	r2.keepRelaxed(t, testNow, nil)
	r2.rt.err = fmt.Errorf("could not revert: %w", runtime.ErrNoEgressEnforcer)
	for i := 0; i < 3; i++ {
		r2.rx.step(testNow.Add(time.Duration(i)*time.Minute), r2.rec, running)
	}
	if len(r2.logs) != 1 || !strings.Contains(r2.logs[0], "not asking again") {
		t.Errorf("logs = %q, want one", r2.logs)
	}
}

// A first-step revert that keeps failing for a reason that may pass is not
// asked forever: the relaxation it would end is not known, and no enforcer
// holds a swap longer than egress.MaxSwapSpan, so past that the base is back.
func TestTheFirstStepStopsRetryingPastTheLongestSwap(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, nil)
	running := map[string]string{"brig-a": relaxScope}
	r.rt.err = errors.New("the resolver did not answer")
	r.rx.step(testNow, r.rec, running)
	r.rx.step(testNow.Add(egress.MaxSwapSpan-time.Minute), r.rec, running)
	if r.rt.asked != 2 {
		t.Fatalf("asked %d, want the revert asked again before the longest swap ends", r.rt.asked)
	}
	r.rx.step(testNow.Add(egress.MaxSwapSpan), r.rec, running)
	r.rx.step(testNow.Add(egress.MaxSwapSpan+time.Minute), r.rec, running)
	if r.rt.asked != 2 {
		t.Errorf("asked %d, want no revert asked past the longest swap", r.rt.asked)
	}
}

// A sandbox this agent relaxed that leaves running, as when a run attaches to
// it for another deployment, is put back while its relaxation is in force,
// with a reverted line. A failure that may pass is asked again; one from a
// sandbox that is gone is logged once and dropped.
func TestASandboxThatLeftRunningIsPutBack(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(time.Hour)))
	r.rx.step(testNow, r.rec, twoRunning)
	if len(r.rt.swaps) != 2 {
		t.Fatalf("swaps = %v", r.rt.swaps)
	}
	onlyA := map[string]string{"brig-a": relaxScope}
	r.rt.err = errors.New("the resolver did not answer")
	r.rx.step(testNow.Add(time.Minute), r.rec, onlyA)
	r.rt.err = nil
	r.rx.step(testNow.Add(2*time.Minute), r.rec, onlyA)
	r.rx.step(testNow.Add(3*time.Minute), r.rec, onlyA)
	if fmt.Sprint(r.rt.reverts) != "[brig-b]" {
		t.Errorf("reverts = %v, want brig-b put back once", r.rt.reverts)
	}
	got := sortStrings(r.lines(t))
	if want := []string{"41/brig-a/applied", "41/brig-b/applied", "41/brig-b/reverted"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("lines = %v, want %v", got, want)
	}

	// A sandbox that is gone cannot be put back: logged once, no line.
	r2 := newRelaxEnv(t)
	r2.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(time.Hour)))
	r2.rx.step(testNow, r2.rec, twoRunning)
	r2.rt.err = fmt.Errorf("could not revert: %w", runtime.ErrNoEgressEnforcer)
	for i := 1; i <= 3; i++ {
		r2.rx.step(testNow.Add(time.Duration(i)*time.Minute), r2.rec, onlyA)
	}
	if len(r2.logs) != 1 || !strings.Contains(r2.logs[0], "brig-b") {
		t.Errorf("logs = %q, want one for brig-b", r2.logs)
	}
	if got := r2.lines(t); len(got) != 2 {
		t.Errorf("lines = %v, want only the applied ones", got)
	}
}

// An agent that exits puts the base back on each sandbox it relaxed, with one
// reverted line each, so a logged-out or revoked host does not keep a relaxed
// egress until not_after. A revert that fails is logged and left to the
// enforcer.
func TestReleaseRevertsWhatTheAgentApplied(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	r.rx.step(testNow, r.rec, twoRunning)
	if len(r.rt.swaps) != 2 {
		t.Fatalf("swaps = %v", r.rt.swaps)
	}
	r.rx.release(testNow.Add(time.Minute))
	if fmt.Sprint(sortStrings(r.rt.reverts)) != "[brig-a brig-b]" {
		t.Fatalf("reverts = %v, want both sandboxes", r.rt.reverts)
	}
	got := sortStrings(r.lines(t))
	want := []string{"41/brig-a/applied", "41/brig-a/reverted", "41/brig-b/applied", "41/brig-b/reverted"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("lines = %v, want %v", got, want)
	}

	// A relaxation past its not_after was reverted by its enforcer.
	r2 := newRelaxEnv(t)
	r2.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(10*time.Minute)))
	r2.rx.step(testNow, r2.rec, twoRunning)
	r2.rx.release(testNow.Add(time.Hour))
	if len(r2.rt.reverts) != 0 {
		t.Errorf("reverted past not_after: %v", r2.rt.reverts)
	}

	// A revert that fails is logged, once, and sends no line.
	r3 := newRelaxEnv(t)
	r3.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	r3.rx.step(testNow, r3.rec, map[string]string{"brig-a": relaxScope})
	r3.rt.err = errors.New("the resolver did not answer")
	r3.rx.release(testNow.Add(time.Minute))
	if len(r3.logs) != 1 || !strings.Contains(r3.logs[0], "on exit") {
		t.Errorf("logs = %q", r3.logs)
	}
	if got := r3.lines(t); len(got) != 1 {
		t.Errorf("lines = %v, want only the applied one", got)
	}
}

// blockingRuntime swaps at once and never answers a revert.
type blockingRuntime struct{ block chan struct{} }

func (blockingRuntime) SwapEgress(string, runtime.Egress, time.Time) error { return nil }
func (b blockingRuntime) RevertEgress(string) error                        { <-b.block; return nil }

// An enforcer that does not answer cannot hold an exiting agent past
// releaseBudget.
func TestReleaseGivesUpAfterItsBudget(t *testing.T) {
	old := releaseBudget
	releaseBudget = 20 * time.Millisecond
	t.Cleanup(func() { releaseBudget = old })
	r := newRelaxEnv(t)
	b := blockingRuntime{block: make(chan struct{})}
	t.Cleanup(func() { close(b.block) })
	r.rx.rt = b
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	r.rx.step(testNow, r.rec, twoRunning)
	done := make(chan struct{})
	go func() { r.rx.release(testNow.Add(time.Minute)); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("release waited on an enforcer that does not answer")
	}
	if len(r.logs) != 1 || !strings.Contains(r.logs[0], "gave up") {
		t.Errorf("logs = %q", r.logs)
	}
}

// A relaxation that ran to its not_after was reverted by the enforcer: the
// agent asks for no revert and sends no line. A changed block is applied
// again, and a sandbox that starts while one is in force gets it too.
func TestTheRelaxerLeavesTheDeadlineToTheEnforcer(t *testing.T) {
	r := newRelaxEnv(t)
	notAfter := testNow.Add(10 * time.Minute)
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", notAfter))
	r.rx.step(testNow, r.rec, map[string]string{"brig-a": relaxScope})
	r.rx.step(testNow.Add(time.Minute), r.rec, twoRunning)
	if len(r.rt.swaps) != 2 {
		t.Fatalf("swaps = %v, want the new sandbox relaxed too", r.rt.swaps)
	}
	r.keepRelaxed(t, testNow.Add(2*time.Minute), relaxBlock(otherRelaxID, "files.pythonhosted.org", notAfter))
	r.rx.step(testNow.Add(2*time.Minute), r.rec, twoRunning)
	if len(r.rt.swaps) != 4 {
		t.Fatalf("swaps = %v, want a changed block applied again", r.rt.swaps)
	}
	r.rx.step(notAfter, r.rec, twoRunning)
	r.rx.step(notAfter.Add(time.Minute), r.rec, twoRunning)
	if len(r.rt.reverts) != 0 {
		t.Errorf("reverted past not_after: %v", r.rt.reverts)
	}
	for _, l := range r.lines(t) {
		if strings.HasSuffix(l, "reverted") {
			t.Errorf("a reverted line for a relaxation that ran out: %v", r.lines(t))
		}
	}
}

// A runtime that cannot swap, or whose kernel cannot hold the deadline,
// leaves the sandbox on the base policy: one log line per sandbox, no line
// sent, and it is not asked again. A failure that may pass sends nothing and
// is tried at the next step.
func TestASwapErrorKeepsTheBaseAndSendsNoLine(t *testing.T) {
	for name, tc := range map[string]struct {
		err   error
		retry bool
	}{
		"no swap API":        {runtime.ErrNoSwapAPI, false},
		"no kernel deadline": {fmt.Errorf("the egress resolver refused: %w: nft 0.9.3", egress.ErrNoKernelDeadline), false},
		"no egress enforcer": {fmt.Errorf("could not swap: %w", runtime.ErrNoEgressEnforcer), false},
		"transient":          {errors.New("the resolver did not answer"), true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRelaxEnv(t)
			r.rt.err = tc.err
			r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(time.Hour)))
			running := map[string]string{"brig-a": relaxScope}
			for i := 0; i < 3; i++ {
				r.rx.step(testNow.Add(time.Duration(i)*10*time.Second), r.rec, running)
			}
			if got := r.lines(t); len(got) != 0 {
				t.Errorf("lines after a failed swap: %v", got)
			}
			wantLogs := 1
			if tc.retry {
				wantLogs = 3
			}
			if len(r.logs) != wantLogs {
				t.Errorf("logs = %q, want %d", r.logs, wantLogs)
			}
			if !tc.retry && !strings.Contains(r.logs[0], "stays on the base policy") {
				t.Errorf("log = %q", r.logs[0])
			}
			// Once it passes, the next step applies.
			r.rt.err = nil
			r.rx.step(testNow.Add(time.Minute), r.rec, running)
			if tc.retry != (len(r.rt.swaps) == 1) {
				t.Errorf("swaps after the failure passed = %v", r.rt.swaps)
			}
		})
	}
}

// A revert the enforcer can never do, as when the sandbox's resolver is gone,
// is logged once and not asked again: the enforcer's own deadline ends the
// relaxation. A revert that may pass is tried at each step and logged once.
func TestARevertErrorThatCannotPassIsNotRetried(t *testing.T) {
	for name, tc := range map[string]struct {
		err   error
		retry bool
	}{
		"no egress enforcer": {fmt.Errorf("could not revert: %w", runtime.ErrNoEgressEnforcer), false},
		"transient":          {errors.New("the resolver did not answer"), true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRelaxEnv(t)
			notAfter := testNow.Add(time.Hour)
			running := map[string]string{"brig-a": relaxScope}
			r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", notAfter))
			r.rx.step(testNow, r.rec, running)
			if len(r.rt.swaps) != 1 {
				t.Fatalf("swaps = %v", r.rt.swaps)
			}
			// Ended early, and the revert fails.
			r.keepRelaxed(t, testNow.Add(time.Minute), nil)
			r.rt.err = tc.err
			for i := 1; i <= 3; i++ {
				r.rx.step(testNow.Add(time.Duration(i)*time.Minute), r.rec, running)
			}
			wantAsked := 1
			if tc.retry {
				wantAsked = 3
			}
			if len(r.logs) != 1 || r.rt.asked != wantAsked {
				t.Errorf("asked %d, logs = %q, want asked %d and logged once", r.rt.asked, r.logs, wantAsked)
			}
			if got := r.lines(t); len(got) != 1 {
				t.Errorf("lines = %v, want only the applied one", got)
			}
			_, applied := r.rx.applied["brig-a"]
			if applied != tc.retry {
				t.Errorf("still applied = %t, want %t", applied, tc.retry)
			}
		})
	}
}

// A runtime that is no swapper is the same as one with no swap API.
func TestTheRelaxerWithNoSwapperKeepsTheBase(t *testing.T) {
	r := newRelaxEnv(t)
	r.rx.rt = nil
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(time.Hour)))
	r.rx.step(testNow, r.rec, map[string]string{"brig-a": relaxScope})
	r.rx.step(testNow.Add(time.Minute), r.rec, map[string]string{"brig-a": relaxScope})
	if len(r.logs) != 1 || len(r.lines(t)) != 0 {
		t.Errorf("logs = %q, lines = %v", r.logs, r.lines(t))
	}
}

// The relaxer swaps the lease's relaxation only into a sandbox whose boot ran
// under the lease's policy. One that booted under no lease policy, or under
// another scope, stays as it booted, sends no line, and is logged once.
func TestTheRelaxerSkipsASandboxThatDidNotBootUnderTheLeasePolicy(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(time.Hour)))
	running := map[string]string{"brig-a": relaxScope, "brig-b": "", "brig-c": "policy:servers"}
	for i := 0; i < 3; i++ {
		r.rx.step(testNow.Add(time.Duration(i)*time.Minute), r.rec, running)
	}
	if len(r.rt.swaps) != 1 || !strings.HasPrefix(r.rt.swaps[0], "brig-a:") {
		t.Errorf("swaps = %v, want only brig-a", r.rt.swaps)
	}
	if got := r.lines(t); fmt.Sprint(got) != "[41/brig-a/applied]" {
		t.Errorf("lines = %v, want only brig-a applied", got)
	}
	if len(r.logs) != 2 {
		t.Errorf("logs = %q, want one for each skipped sandbox", r.logs)
	}
}

// The relaxation source sends each journal line as written, under kind
// relaxation and its sandbox.
func TestTheRelaxationSourceSendsTheLineAsWritten(t *testing.T) {
	src := relaxationSource(t.TempDir(), testDeployment)
	line := `{"v":1,"relaxation_id":"` + relaxID + `","sandbox":"brig-a","state":"applied","at":"2026-11-29T12:00:00Z"}`
	ev, ok := src.Parse(line, "", "")
	if !ok || ev.Kind != "relaxation" || ev.Sandbox != "brig-a" || ev.Line != line {
		t.Fatalf("event = %+v, %t", ev, ok)
	}
	if _, ok := src.Match(strings.TrimPrefix(hostlease.ReportFilesFor("/s", testDeployment).Relaxations, "/s/host/")); !ok {
		t.Error("the source does not match the deployment's relaxation journal")
	}
	if _, ok := src.Match("runs.jsonl"); ok {
		t.Error("the source matches the run journal")
	}
}

// While the kept lease carries a relaxation the renewer renews every minute,
// and at half-life again once it is gone.
func TestTheRenewerRenewsEveryMinuteWhileRelaxed(t *testing.T) {
	r := newRenewEnv(t)
	r.rn.stateDir = r.stateDir
	relaxedUntil := testNow.Add(10 * time.Minute)
	r.server.relaxation = func(now time.Time) map[string]any {
		if now.Before(relaxedUntil) {
			return relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute))
		}
		return nil
	}
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	const tick = 10 * time.Second
	for ; r.clock.Before(testNow.Add(50 * time.Minute)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	asked := r.server.requests()
	var relaxed, after []time.Time
	for _, at := range asked {
		if at.Before(relaxedUntil.Add(time.Minute)) {
			relaxed = append(relaxed, at)
		} else {
			after = append(after, at)
		}
	}
	if len(relaxed) < 10 {
		t.Fatalf("%d renewals in the ten relaxed minutes, want one a minute: %v", len(relaxed), asked)
	}
	for i := 1; i < len(relaxed); i++ {
		if gap := relaxed[i].Sub(relaxed[i-1]); gap < time.Minute || gap > time.Minute+tick {
			t.Errorf("a gap of %s while relaxed, want a minute", gap)
		}
	}
	// The last relaxed-cadence renewal fetched a lease with no relaxation; the
	// next is at its half-life, 30 minutes on.
	if len(after) != 1 || after[0].Sub(relaxed[len(relaxed)-1]) < 30*time.Minute {
		t.Errorf("renewals after the relaxation = %v, want one at half-life", after)
	}
}

// A kept lease whose relaxation is past its not_after has nothing in force
// to end early: the renewer renews at half-life, not every minute.
func TestTheRenewerRenewsAtHalfLifePastTheRelaxation(t *testing.T) {
	r := newRenewEnv(t)
	r.rn.stateDir = r.stateDir
	block := relaxBlock(relaxID, "pypi.org", testNow.Add(-time.Minute))
	r.server.relaxation = func(time.Time) map[string]any { return block }
	r.keepRelaxed(t, testNow, block)
	const tick = 10 * time.Second
	for ; r.clock.Before(testNow.Add(20 * time.Minute)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if asked := r.server.requests(); len(asked) != 0 {
		t.Errorf("renewals before half-life with an expired relaxation: %v", asked)
	}
}

// A request filed with brig policy relax and still pending also renews every
// minute. Once the deployment reports it decided, the pending id is forgotten
// and the cadence is half-life again.
func TestTheRenewerRenewsEveryMinuteWhileARequestIsPending(t *testing.T) {
	r := newRenewEnv(t)
	r.rn.stateDir = r.stateDir
	state := hostlease.RelaxPending
	var gets int
	r.server.other = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/api/v2/control-room/hosts/"+testConnector+"/relaxations/"+relaxID {
			t.Errorf("unexpected %s %s", req.Method, req.URL.Path)
		}
		gets++
		_ = json.NewEncoder(w).Encode(map[string]any{"relaxation": map[string]any{"id": relaxID, "state": state}})
	})
	if err := hostlease.WritePendingRelaxation(r.stateDir, r.deployment, relaxID, testNow); err != nil {
		t.Fatal(err)
	}
	const tick = 10 * time.Second
	for ; r.clock.Before(testNow.Add(5 * time.Minute)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if n := len(r.server.requests()); n < 5 || gets != n {
		t.Fatalf("%d renewals and %d reads in five pending minutes, want one of each a minute", n, gets)
	}
	state = hostlease.RelaxRejected
	for ; r.clock.Before(testNow.Add(20 * time.Minute)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if _, ok := hostlease.PendingRelaxation(r.stateDir, r.deployment); ok {
		t.Error("a rejected request is still pending")
	}
	if n := len(r.server.requests()); n > 7 {
		t.Errorf("%d renewals, want the cadence back at half-life after the rejection", n)
	}
}

// An approval reaches the deployment before a lease carries it. The renewer
// keeps the pending id, and the minute cadence, while the deployment reports
// the relaxation active and the fresh lease does not carry it yet, and
// forgets it only once a lease that carries it is kept.
func TestTheRenewerKeepsAnApprovedRequestUntilALeaseCarriesIt(t *testing.T) {
	r := newRenewEnv(t)
	r.rn.stateDir = r.stateDir
	r.server.other = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"relaxation": map[string]any{"id": relaxID, "state": hostlease.RelaxActive}})
	})
	carried := testNow.Add(3 * time.Minute)
	r.server.relaxation = func(now time.Time) map[string]any {
		if now.Before(carried) {
			return nil
		}
		return relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute))
	}
	if err := hostlease.WritePendingRelaxation(r.stateDir, r.deployment, relaxID, testNow); err != nil {
		t.Fatal(err)
	}
	const tick = 10 * time.Second
	for ; r.clock.Before(carried); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if n := len(r.server.requests()); n < 3 {
		t.Fatalf("%d renewals in three approved minutes, want one a minute", n)
	}
	if _, ok := hostlease.PendingRelaxation(r.stateDir, r.deployment); !ok {
		t.Fatal("the approval forgot the pending id before a lease carried the relaxation")
	}
	for ; r.clock.Before(carried.Add(2 * time.Minute)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if _, ok := hostlease.PendingRelaxation(r.stateDir, r.deployment); ok {
		t.Error("the pending id is kept after a lease carried the relaxation")
	}
}

// A request still pending longer than the longest relaxation it could ask
// for counts as settled: the renewer forgets it, logs that once, and renews
// at half-life rather than every minute, though the deployment would still
// answer pending.
func TestTheRenewerForgetsARequestPendingLongerThanTheLongestRelaxation(t *testing.T) {
	r := newRenewEnv(t)
	r.rn.stateDir = r.stateDir
	var gets int
	r.server.other = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gets++
		_ = json.NewEncoder(w).Encode(map[string]any{"relaxation": map[string]any{"id": relaxID, "state": hostlease.RelaxPending}})
	})
	filed := testNow.Add(-hostlease.RelaxMaxTTL - time.Minute)
	if err := hostlease.WritePendingRelaxation(r.stateDir, r.deployment, relaxID, filed); err != nil {
		t.Fatal(err)
	}
	const tick = 10 * time.Second
	for ; r.clock.Before(testNow.Add(5 * time.Minute)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if _, ok := hostlease.PendingRelaxation(r.stateDir, r.deployment); ok {
		t.Error("a request pending past the longest relaxation is still kept")
	}
	if n := len(r.server.requests()); n != 0 || gets != 0 {
		t.Errorf("%d renewals and %d reads in five minutes, want the half-life cadence", n, gets)
	}
	var forgot int
	for _, l := range r.logs {
		if strings.Contains(l, "forgot a relaxation request") {
			forgot++
		}
	}
	if forgot != 1 {
		t.Errorf("logs = %q, want the request forgotten once", r.logs)
	}
}

func sortStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// swappingBrig is brigRuntime that also swaps, recording what it is asked,
// for tests that run the whole agent.
type swappingBrig struct {
	brigRuntime
	mu      sync.Mutex
	swaps   []string
	reverts []string
}

func (s *swappingBrig) SwapEgress(name string, _ runtime.Egress, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.swaps = append(s.swaps, name)
	return nil
}

func (s *swappingBrig) RevertEgress(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reverts = append(s.reverts, name)
	return nil
}

func (s *swappingBrig) seen() (swaps, reverts []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.swaps...), append([]string(nil), s.reverts...)
}

// brig logout writes the stop marker. The agent that sees it puts the base
// back on the sandbox it relaxed before it exits, rather than leaving the
// logged-out host relaxed until not_after, and sends the reverted line before
// it exits: logout deletes the host record, so no later agent would send it.
func TestTheAgentRevertsItsRelaxationsWhenItIsStopped(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)
	e.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))

	rt := &swappingBrig{brigRuntime: func() map[string]bool { return map[string]bool{"brig-a": true} }}
	cfg := e.config(srv, rt.brigRuntime)
	cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	if !waitFor(t, func() bool { s, _ := rt.seen(); return len(s) > 0 }) {
		t.Fatal("the agent never relaxed the sandbox")
	}
	if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, "logged out", testNow); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not stop after the stop marker")
	}
	swaps, reverts := rt.seen()
	if len(swaps) != 1 || fmt.Sprint(reverts) != "[brig-a]" {
		t.Fatalf("swaps = %v, reverts = %v, want brig-a put back on exit", swaps, reverts)
	}
	_, events, _ := room.snapshot()
	var reverted bool
	for _, ev := range events {
		var l RelaxationLine
		if ev.Kind == KindRelaxation && json.Unmarshal([]byte(ev.Line), &l) == nil &&
			l.State == relaxReverted && l.Sandbox == "brig-a" {
			reverted = true
		}
	}
	if !reverted {
		t.Errorf("the reverted line was not sent before the agent exited; events = %+v", events)
	}
}

// A stop marker written only to restart the agent, by brig host
// introspection enable or disable, leaves the relaxations in force: they are
// still granted, and the next agent, which brig host introspection starts,
// reconciles them in its first step. No revert is asked and no reverted line
// goes.
func TestARestartStopMarkerKeepsTheRelaxations(t *testing.T) {
	for _, reason := range []string{hostlease.StopIntrospectionChanged} {
		t.Run(reason, func(t *testing.T) {
			e, room, srv := startAgentRoom(t)
			defer srv.Close()
			journal(t, e.stateDir, "brig-a", e.deployment)
			e.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))

			rt := &swappingBrig{brigRuntime: func() map[string]bool { return map[string]bool{"brig-a": true} }}
			cfg := e.config(srv, rt.brigRuntime)
			cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
			start := time.Now()
			cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
			done := make(chan struct{})
			go func() { cfg.run(context.Background()); close(done) }()
			if !waitFor(t, func() bool { s, _ := rt.seen(); return len(s) > 0 }) {
				t.Fatal("the agent never relaxed the sandbox")
			}
			if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, reason, testNow); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("the agent did not stop after the stop marker")
			}
			if _, reverts := rt.seen(); len(reverts) != 0 {
				t.Errorf("reverts = %v, want none on a restart", reverts)
			}
			_, events, _ := room.snapshot()
			for _, ev := range events {
				var l RelaxationLine
				if ev.Kind == KindRelaxation && json.Unmarshal([]byte(ev.Line), &l) == nil && l.State == relaxReverted {
					t.Errorf("a reverted line went on a restart: %s", ev.Line)
				}
			}
		})
	}
}

// An agent that stops only to be restarted puts the base back on a sandbox
// that passed to another deployment since its last tick, and finishes a revert
// still asked again on one that passed before: the next agent knows of
// neither. The sandboxes of this deployment keep their egress, and a revert
// owed on one is left to the next agent.
func TestARestartStopPutsBackTheEgressOfAMovedSandbox(t *testing.T) {
	r := newRelaxEnv(t)
	for _, name := range []string{"brig-a", "brig-b", "brig-c"} {
		journal(t, r.stateDir, name, r.deployment)
	}
	rt := &fakeRuntime{list: []string{"brig-a running", "brig-b running", "brig-c running", "brig-d running", "brig-e running"}}
	v := newSandboxView(r.stateDir, r.deployment, rt, bootsImage(rt, "", "", ""))
	v.refresh()
	until := testNow.Add(30 * time.Minute)
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", until))
	r.rx.step(testNow, r.rec, v.RunningScopes())
	if len(r.rt.swaps) != 3 {
		t.Fatalf("swaps = %v, want three sandboxes relaxed", r.rt.swaps)
	}
	delete(r.rx.applied, "brig-c")
	r.rx.unreverted = map[string]pendingRevert{
		"brig-c": {id: relaxID, until: until, line: true},
		"brig-d": {id: relaxID, until: until, line: true},
		// Never applied by this agent, so no line is owed.
		"brig-e": {until: until},
	}

	journal(t, r.stateDir, "brig-b", "https://other.example.com")
	cfg := Config{Now: func() time.Time { return testNow.Add(time.Minute) }}
	cfg.releaseOnStop(context.Background(), hostlease.StopIntrospectionChanged, &reporterState{view: v}, r.rx)

	if got := sortStrings(r.rt.reverts); fmt.Sprint(got) != "[brig-b brig-d brig-e]" {
		t.Errorf("reverts = %v, want the moved sandboxes alone", got)
	}
	var reverted []string
	for _, l := range r.lines(t) {
		if strings.HasSuffix(l, relaxReverted) {
			reverted = append(reverted, l)
		}
	}
	if got := sortStrings(reverted); fmt.Sprint(got) != "[41/brig-b/reverted 41/brig-d/reverted]" {
		t.Errorf("reverted lines = %v, want one for each line owed", got)
	}
}

// An agent whose gate fails for a passing reason finishes a revert that owes
// no reverted line too, as a restart does: once the sandbox has moved to
// another deployment, no later agent knows of it. Unlike a restart, it also
// puts back the sandboxes of this deployment.
func TestATransientExitFinishesARevertThatOwesNoLine(t *testing.T) {
	e, _, srv := startAgentRoom(t)
	defer srv.Close()
	r := newRelaxEnv(t)
	r.env = e
	r.rx.leases, r.rx.journal = e.leases, hostlease.ReportFilesFor(e.stateDir, e.deployment).Relaxations
	journal(t, e.stateDir, "brig-a", e.deployment)
	journal(t, e.stateDir, "brig-b", "https://other.example.com")
	until := testNow.Add(30 * time.Minute)
	e.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", until))
	r.rx.step(testNow, e.rec, map[string]string{"brig-a": relaxScope})
	r.rx.unreverted["brig-b"] = pendingRevert{until: until}

	rt := &fakeRuntime{list: []string{"brig-a running", "brig-b running"}}
	v := newSandboxView(e.stateDir, e.deployment, rt, bootsImage(rt, "", "", ""))
	cfg := e.config(srv, func() map[string]bool { return nil })
	cfg.Now = func() time.Time { return testNow.Add(time.Minute) }
	cfg.MachineID = func() (string, error) { return "", errors.New("busy") }
	signer, err := e.rec.Signer(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := pass{rec: e.rec, signer: signer}
	rs, _, err := cfg.build(e.stateDir, e.stateDir, hostlease.ReportFilesFor(e.stateDir, e.deployment), p, v, r.rx.logf)
	if err != nil {
		t.Fatal(err)
	}
	// With no GateEvery the first pass of the loop checks the gate.
	if err := cfg.loop(context.Background(), e.stateDir, cfg.gate(e.stateDir), p, rs, nil, nil, nil, r.rx, r.rx.logf); err == nil {
		t.Fatal("the gate did not fail")
	}

	if got := sortStrings(r.rt.reverts); fmt.Sprint(got) != "[brig-a brig-b]" {
		t.Errorf("reverts = %v, want both sandboxes put back", got)
	}
	if got := r.lines(t); fmt.Sprint(got) != "[41/brig-a/applied 41/brig-a/reverted]" {
		t.Errorf("lines = %v, want no line for brig-b", got)
	}
}

// brig login stops a running agent with the "enrolled again" marker and
// starts no agent of its own. The stopped agent puts the base back on the
// sandbox it relaxed and sends the reverted line, as on logout: kept in
// force, the relaxation would have no agent to end it early until the next
// run started one.
func TestAnAgentStoppedByANewEnrollmentRevertsItsRelaxations(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)
	e.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))

	rt := &swappingBrig{brigRuntime: func() map[string]bool { return map[string]bool{"brig-a": true} }}
	cfg := e.config(srv, rt.brigRuntime)
	cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	if !waitFor(t, func() bool { s, _ := rt.seen(); return len(s) > 0 }) {
		t.Fatal("the agent never relaxed the sandbox")
	}
	if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, hostlease.StopEnrolledAgain, testNow); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not stop after the stop marker")
	}
	if _, reverts := rt.seen(); fmt.Sprint(reverts) != "[brig-a]" {
		t.Fatalf("reverts = %v, want brig-a put back on exit", reverts)
	}
	_, events, _ := room.snapshot()
	var reverted bool
	for _, ev := range events {
		var l RelaxationLine
		if ev.Kind == KindRelaxation && json.Unmarshal([]byte(ev.Line), &l) == nil &&
			l.State == relaxReverted && l.Sandbox == "brig-a" && l.RelaxationID == relaxID {
			reverted = true
		}
	}
	if !reverted {
		t.Errorf("the reverted line was not sent before the agent exited; events = %+v", events)
	}
}

// A run under an Empty lease policy went under the local rules, so its line
// carries no policy scope. A later lease of the same scope that binds egress
// and carries a relaxation swaps nothing into that sandbox and sends no
// line: the relaxed egress would replace the local rules, not the lease base.
func TestARelaxationIsNotSwappedIntoAnEmptyPolicyBoot(t *testing.T) {
	r := newRelaxEnv(t)
	var stmt map[string]any
	if err := json.Unmarshal(relaxedStatement(r.env, testNow, testNow.Add(time.Hour), nil), &stmt); err != nil {
		t.Fatal(err)
	}
	stmt["policy"].(map[string]any)["document"] = map[string]any{"routes": []any{map[string]any{"preset": "anthropic"}}}
	b, _ := json.Marshal(stmt)
	l, err := hostlease.VerifyLease(r.rec, b, r.signer.Sign(b), r.rec.SigningKeyID, testNow, nil, nil)
	if err != nil || l.Policy == nil || !l.Policy.Empty {
		t.Fatalf("the Empty test lease: %+v, %v", l.Policy, err)
	}
	if err := r.leases.Accept(r.deployment, l); err != nil {
		t.Fatal(err)
	}
	run := decidedRunner(t, r.env)
	boot := wrap.BootRecord{BootedAt: testBoot}
	writeBootRecord(t, r.stateDir, "brig-a", boot)
	run.RecordBoot(wrap.BootedRun{Sandbox: "brig-a", Ref: "claude-code", Boot: boot})

	r.keepRelaxed(t, testNow.Add(time.Minute), relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	v := newSandboxView(r.stateDir, r.deployment, &fakeRuntime{list: []string{"brig-a Up 3 minutes"}}, bootRecords)
	v.refresh()
	if got := v.RunningScopes(); len(got) != 1 || got["brig-a"] != "" {
		t.Errorf("scopes = %v, want brig-a under no lease scope", got)
	}
	r.rx.step(testNow.Add(2*time.Minute), r.rec, v.RunningScopes())
	if len(r.rt.swaps) != 0 || len(r.lines(t)) != 0 {
		t.Errorf("swaps = %v, lines = %v, want none for an Empty boot", r.rt.swaps, r.lines(t))
	}
}

// keepScoped keeps a lease like keepRelaxed whose base policy has scope.
func (e *env) keepScoped(t *testing.T, issued time.Time, scope string, relax map[string]any) {
	t.Helper()
	var stmt map[string]any
	if err := json.Unmarshal(relaxedStatement(e, issued, issued.Add(time.Hour), relax), &stmt); err != nil {
		t.Fatal(err)
	}
	stmt["policy"].(map[string]any)["scope"] = scope
	b, _ := json.Marshal(stmt)
	l, err := hostlease.VerifyLease(e.rec, b, e.signer.Sign(b), e.rec.SigningKeyID, issued, nil, nil)
	if err != nil {
		t.Fatalf("the test lease did not verify: %v", err)
	}
	if err := e.leases.Accept(e.deployment, l); err != nil {
		t.Fatal(err)
	}
}

// A lease that moves to another scope with a relaxation of its own ends the
// relaxation this agent applied under the old scope: the sandbox did not
// boot under the new scope, so it gets nothing swapped in, and the old one
// is reverted at once with its reverted line, not left until not_after.
func TestAScopeChangeRevertsTheOldRelaxation(t *testing.T) {
	r := newRelaxEnv(t)
	running := map[string]string{"brig-a": relaxScope}
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	r.rx.step(testNow, r.rec, running)
	r.keepScoped(t, testNow.Add(time.Minute), "policy:other", relaxBlock(otherRelaxID, "x.org", testNow.Add(40*time.Minute)))
	r.rx.step(testNow.Add(2*time.Minute), r.rec, running)
	r.rx.step(testNow.Add(3*time.Minute), r.rec, running)
	if len(r.rt.swaps) != 1 || fmt.Sprint(r.rt.reverts) != "[brig-a]" {
		t.Errorf("swaps = %v, reverts = %v, want the old relaxation reverted once", r.rt.swaps, r.rt.reverts)
	}
	if got := fmt.Sprint(r.lines(t)); got != "[41/brig-a/applied 41/brig-a/reverted]" {
		t.Errorf("lines = %s", got)
	}
}

// A run journals its relaxation after the agent read its view, and the
// renewal in that same tick drops the relaxation: the step that saw it end
// did not know the sandbox. The next step finds the sandbox with a journaled
// relaxation the lease no longer holds, reverts it and sends the reverted
// line, once. No sandbox stays relaxed past one tick after its relaxation
// stopped being the lease's.
func TestARunJournaledAfterTheViewIsRevertedAtTheNextStep(t *testing.T) {
	r := newRelaxEnv(t)
	journaled := map[string]journaledRelaxation{}
	r.rx.journaled = func() map[string]journaledRelaxation { return journaled }
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	r.rx.step(testNow, r.rec, map[string]string{})

	// The view of the next tick is read before the run's line; the renewal
	// then drops the relaxation, and the run swaps it in.
	r.keepRelaxed(t, testNow.Add(time.Minute), nil)
	r.rx.step(testNow.Add(time.Minute), r.rec, map[string]string{})
	if len(r.rt.reverts) != 0 {
		t.Fatalf("reverts = %v before the sandbox was seen", r.rt.reverts)
	}
	journaled["brig-a"] = journaledRelaxation{ID: relaxID, Boot: testBoot}
	running := map[string]string{"brig-a": relaxScope}
	for i := 2; i < 5; i++ {
		r.rx.step(testNow.Add(time.Duration(i)*time.Minute), r.rec, running)
	}
	if fmt.Sprint(r.rt.reverts) != "[brig-a]" || len(r.rt.swaps) != 0 {
		t.Errorf("swaps = %v, reverts = %v, want brig-a put back once", r.rt.swaps, r.rt.reverts)
	}
	if got := fmt.Sprint(r.lines(t)); got != "[41/brig-a/reverted]" {
		t.Errorf("lines = %s", got)
	}
}

// A journaled relaxation that is not the lease's active one is ended on any
// step: in a sandbox outside the lease's scope it is reverted with its line;
// in one inside it the lease's own relaxation is swapped over it. One that
// is still the lease's is left to the swap as before, and nothing is
// reverted.
func TestAJournaledRelaxationTheLeaseNoLongerHoldsIsEnded(t *testing.T) {
	r := newRelaxEnv(t)
	r.rx.journaled = func() map[string]journaledRelaxation {
		return map[string]journaledRelaxation{
			"brig-a": {ID: relaxID, Boot: testBoot},
			"brig-b": {ID: relaxID, Boot: testBoot},
			"brig-c": {ID: otherRelaxID, Boot: testBoot},
		}
	}
	r.keepRelaxed(t, testNow, relaxBlock(otherRelaxID, "x.org", testNow.Add(30*time.Minute)))
	running := map[string]string{"brig-a": "policy:other", "brig-b": relaxScope, "brig-c": relaxScope}
	r.rx.step(testNow, r.rec, running)
	r.rx.step(testNow.Add(time.Minute), r.rec, running)
	if fmt.Sprint(r.rt.reverts) != "[brig-a]" || len(r.rt.swaps) != 2 {
		t.Errorf("swaps = %v, reverts = %v, want brig-a put back and brig-b, brig-c swapped", r.rt.swaps, r.rt.reverts)
	}
	got := sortStrings(r.lines(t))
	if fmt.Sprint(got) != "[41/brig-a/reverted 42/brig-b/applied 42/brig-c/applied]" {
		t.Errorf("lines = %v", got)
	}
}

// A revert that keeps failing for a reason that may pass is asked every
// step until its bound, but logged only on the first failure and when the
// reason changes, and once more when it is dropped at its bound: a sandbox
// whose gateway has no API socket once logged a line every tick for a day.
func TestARevertThatKeepsFailingIsLoggedOnlyWhenItsReasonChanges(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, nil)
	running := map[string]string{"brig-a": relaxScope}
	r.rt.err = errors.New("no API socket")
	tick := 10 * time.Second
	for i := 0; i < 500; i++ {
		r.rx.step(testNow.Add(time.Duration(i)*tick), r.rec, running)
	}
	r.rt.err = errors.New("the resolver did not answer")
	for i := 500; i < 1000; i++ {
		r.rx.step(testNow.Add(time.Duration(i)*tick), r.rec, running)
	}
	if r.rt.asked != 1000 || len(r.logs) != 2 {
		t.Fatalf("asked %d, logs = %q, want 1000 asks and one line per reason", r.rt.asked, r.logs)
	}
	for i := 0; i < 5; i++ {
		r.rx.step(testNow.Add(egress.MaxSwapSpan+time.Duration(i)*tick), r.rec, running)
	}
	if r.rt.asked != 1000 || len(r.logs) != 3 || !strings.Contains(r.logs[2], "stopped asking") {
		t.Errorf("asked %d, logs = %q, want one line when it is dropped at its bound", r.rt.asked, r.logs)
	}
}

// A sandbox that left the running set while relaxed, and whose revert has
// not taken yet, is put back on exit too, with its reverted line: release
// walks the reverts still owed as well as what is applied.
func TestReleaseRevertsASandboxThatLeftRunningWhileRelaxed(t *testing.T) {
	r := newRelaxEnv(t)
	r.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))
	r.rx.step(testNow, r.rec, twoRunning)
	r.rt.err = errors.New("the resolver did not answer")
	r.rx.step(testNow.Add(time.Minute), r.rec, map[string]string{"brig-a": relaxScope})
	if _, ok := r.rx.unreverted["brig-b"]; !ok {
		t.Fatalf("brig-b is not owed a revert: %v", r.rx.unreverted)
	}
	r.rt.err = nil
	r.rx.release(testNow.Add(2 * time.Minute))
	if fmt.Sprint(sortStrings(r.rt.reverts)) != "[brig-a brig-b]" {
		t.Errorf("reverts = %v, want both sandboxes", r.rt.reverts)
	}
	got := sortStrings(r.lines(t))
	want := []string{"41/brig-a/applied", "41/brig-a/reverted", "41/brig-b/applied", "41/brig-b/reverted"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("lines = %v, want %v", got, want)
	}
	if len(r.rx.unreverted) != 0 {
		t.Errorf("still owed: %v", r.rx.unreverted)
	}
}

// flakyBrig is swappingBrig whose listing and reverts the test switches: the
// sandbox is listed while up, and a revert fails while failing.
type flakyBrig struct {
	swappingBrig
	up, failing atomic.Bool
}

func (f *flakyBrig) RevertEgress(name string) error {
	if f.failing.Load() {
		return errors.New("the resolver did not answer")
	}
	return f.swappingBrig.RevertEgress(name)
}

// The agent does not exit for being idle while a revert is still owed inside
// its bound: a sandbox that left the running set while relaxed would keep
// the relaxation until not_after with no agent to put the base back. Once
// the revert takes, its reverted line goes and the idle agent exits.
func TestTheAgentStaysWhileARevertIsOwed(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)
	e.keepRelaxed(t, testNow, relaxBlock(relaxID, "pypi.org", testNow.Add(30*time.Minute)))

	rt := &flakyBrig{}
	rt.up.Store(true)
	rt.brigRuntime = func() map[string]bool {
		if rt.up.Load() {
			return map[string]bool{"brig-a": true}
		}
		return map[string]bool{}
	}
	cfg := e.config(srv, rt.brigRuntime)
	cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
	cfg.IdleStop = 20 * time.Millisecond
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	if !waitFor(t, func() bool { s, _ := rt.seen(); return len(s) > 0 }) {
		t.Fatal("the agent never relaxed the sandbox")
	}
	rt.failing.Store(true)
	rt.up.Store(false)
	select {
	case <-done:
		t.Fatal("the agent exited idle while a revert was owed")
	case <-time.After(500 * time.Millisecond):
	}
	rt.failing.Store(false)
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not exit once the revert took")
	}
	if _, reverts := rt.seen(); fmt.Sprint(reverts) != "[brig-a]" {
		t.Errorf("reverts = %v, want brig-a put back", reverts)
	}
	_, events, _ := room.snapshot()
	var reverted bool
	for _, ev := range events {
		var l RelaxationLine
		if ev.Kind == KindRelaxation && json.Unmarshal([]byte(ev.Line), &l) == nil &&
			l.State == relaxReverted && l.Sandbox == "brig-a" {
			reverted = true
		}
	}
	if !reverted {
		t.Errorf("the reverted line was not sent; events = %+v", events)
	}
}
