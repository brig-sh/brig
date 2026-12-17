// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/wrap"
)

// leaseAt is a lease statement issued at issued and expiring at expires.
func leaseAt(seq int64, issued, expires time.Time) map[string]any {
	m := statementMap(policyMap("team", seq, docYAML))
	m["issued_at"] = issued.Format(time.RFC3339)
	m["expires_at"] = expires.Format(time.RFC3339)
	return m
}

// hold keeps m as the lease an earlier run accepted, verified at its own issue
// time so an already expired one can be held.
func (e *sourceEnv) hold(t *testing.T, m map[string]any) {
	t.Helper()
	sg := e.signer.signMap(t, m)
	issued, err := time.Parse(time.RFC3339, m["issued_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	l, err := VerifyLease(e.rec, sg.Statement, sg.Signature, sg.KeyID, issued, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.leases.Accept(e.srv.URL, l); err != nil {
		t.Fatal(err)
	}
}

// noJournal fails the test when the run journal exists.
func (e *sourceEnv) noJournal(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(e.state, HostDirName, JournalName)); !errors.Is(err, os.ErrNotExist) {
		b, _ := os.ReadFile(filepath.Join(e.state, HostDirName, JournalName))
		t.Errorf("the journal was written: %q", b)
	}
}

// An expired lease and a deployment that cannot be reached: the run does not
// start, the person is told to get online or sign in, and nothing is journaled.
// The same holds when the sign-in cannot be used, which sends no request.
func TestPolicySourceExpiredLeaseUnreachableDoesNotRun(t *testing.T) {
	for name, tc := range map[string]struct {
		token TokenResult
		hits  int32
	}{
		"the deployment is down":  {TokenResult{Token: testToken}, 1},
		"the sign-in has expired": {TokenResult{Expired: true}, 0},
		"the keychain timed out":  {TokenResult{TimedOut: true}, 0},
		"the trust store differs": {TokenResult{Unaccepted: "SSL_CERT_FILE"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			*e.token = tc.token
			e.hold(t, leaseAt(5, testNow.Add(-3*time.Hour), testNow.Add(-time.Second)))
			e.status(503, `{"error":"down"}`)
			set, err := e.ask(wrap.Normal)
			var refusal *wrap.PolicyRefusal
			if !errors.As(err, &refusal) || set != nil {
				t.Fatalf("set = %+v, err = %v", set, err)
			}
			for _, sub := range []string{"expired at", "did not start", "Get online", "brig login " + e.srv.URL} {
				if !strings.Contains(refusal.Message, sub) {
					t.Errorf("message %q lacks %q", refusal.Message, sub)
				}
			}
			if strings.Contains(refusal.Message, "out of lease") {
				t.Errorf("message %q still speaks of a run out of lease", refusal.Message)
			}
			if got := e.hits.Load(); got != tc.hits {
				t.Errorf("%d requests, want %d", got, tc.hits)
			}
			e.r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code"})
			e.noJournal(t)
		})
	}
}

// An expired lease and a deployment that answers: the fresh lease is kept and
// the run goes as any other, journaled current.
func TestPolicySourceExpiredLeaseRenewsWhenTheDeploymentAnswers(t *testing.T) {
	e := newSourceEnv(t, true)
	e.hold(t, leaseAt(5, testNow.Add(-3*time.Hour), testNow.Add(-time.Hour)))
	e.serve(t, leaseAt(6, testNow.Add(-time.Minute), testNow.Add(time.Hour)))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if d := e.r.Decision(); d.Outcome != Current {
		t.Errorf("outcome = %s", d.Outcome)
	}
	held, ok := e.leases.Load(e.srv.URL)
	if !ok {
		t.Fatal("no lease kept")
	}
	l, err := VerifyLease(e.rec, held.Statement, held.Signature, held.KeyID, testNow, nil, nil)
	if err != nil || !l.ExpiresAt.Equal(testNow.Add(time.Hour)) {
		t.Errorf("kept lease expires %v (%v), want the fresh one", l.ExpiresAt, err)
	}
	e.r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code"})
	if got := readJournal(t, e.state); len(got) != 1 || got[0]["lease_state"] != "current" {
		t.Errorf("journal = %v", got)
	}
}

// A run that finds less than half of its lease left renews it before the boot:
// the request goes out, and the lease kept afterwards is the fresh one.
func TestPolicySourceRenewsALeasePastHalfBeforeBoot(t *testing.T) {
	e := newSourceEnv(t, true)
	// An hour's lease with ten minutes left.
	e.hold(t, leaseAt(5, testNow.Add(-50*time.Minute), testNow.Add(10*time.Minute)))
	e.serve(t, leaseAt(5, testNow, testNow.Add(time.Hour)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if e.hits.Load() != 1 {
		t.Fatalf("%d lease requests before the boot, want 1", e.hits.Load())
	}
	held, _ := e.leases.Load(e.srv.URL)
	l, err := VerifyLease(e.rec, held.Statement, held.Signature, held.KeyID, testNow, nil, nil)
	if err != nil || !l.ExpiresAt.Equal(testNow.Add(time.Hour)) {
		t.Errorf("kept lease expires %v (%v), want the renewed one", l.ExpiresAt, err)
	}
}

// A renewal that fails while the kept lease still has time left lets the run
// start under that lease. Only an expired lease stops a run.
func TestPolicySourceFailedRenewalWithTimeLeftRuns(t *testing.T) {
	for _, code := range []int{503, 404, 502} {
		e := newSourceEnv(t, true)
		e.hold(t, leaseAt(5, testNow.Add(-50*time.Minute), testNow.Add(10*time.Minute)))
		e.status(code, `{"error":"down"}`)
		set, err := e.ask(wrap.Normal)
		if err != nil || set == nil {
			t.Fatalf("HTTP %d: set = %+v, err = %v", code, set, err)
		}
		if d := e.r.Decision(); d.Outcome != Cached {
			t.Errorf("HTTP %d: outcome = %s", code, d.Outcome)
		}
		e.r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code"})
		if got := readJournal(t, e.state); len(got) != 1 || got[0]["lease_state"] != "current" {
			t.Errorf("HTTP %d: journal = %v", code, got)
		}
	}
}

// A revoked answer stops a run whatever lease is held, fresh or expired.
func TestPolicySourceRevokedStillStopsAnExpiringRun(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"time left": leaseAt(5, testNow.Add(-50*time.Minute), testNow.Add(10*time.Minute)),
		"expired":   leaseAt(5, testNow.Add(-3*time.Hour), testNow.Add(-time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			e.hold(t, m)
			e.answer = func(w http.ResponseWriter) {
				w.WriteHeader(403)
				w.Write([]byte(`{"error":{"code":"host_revoked"}}`))
			}
			_, err := e.ask(wrap.Normal)
			var refusal *wrap.PolicyRefusal
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "revoked this host") {
				t.Fatalf("err = %v", err)
			}
			e.r.RecordRun(RunInfo{Sandbox: "brig-x"})
			e.noJournal(t)
		})
	}
}

// A host that is not enrolled has no lease to expire: the run goes as the stock
// binary would, whatever lease files lie in the state directory.
func TestPolicySourceExpiryLeavesAnUnenrolledHostAlone(t *testing.T) {
	e := newSourceEnv(t, false)
	e.hold(t, leaseAt(5, testNow.Add(-3*time.Hour), testNow.Add(-time.Hour)))
	e.status(503, "")
	set, err := e.ask(wrap.Normal)
	if set != nil || err != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if d := e.r.Decision(); d.Outcome != NotEnrolled {
		t.Errorf("outcome = %s", d.Outcome)
	}
}

// Decide refuses a run on an expired lease and binds it to no lease: an older
// build ran it out_of_lease, and no path can journal that again.
func TestDecideNeverReturnsOutOfLease(t *testing.T) {
	s := newSigner(t)
	rec := s.record()
	expired := s.signMap(t, leaseAt(5, testNow.Add(-3*time.Hour), testNow.Add(-time.Hour)))
	for _, in := range []Input{
		{Record: &rec, Fetched: Lease{Signed: expired}, Now: testNow},
		{Record: &rec, FetchErr: ErrUnreachable, Stored: &expired, Now: testNow},
		{Record: &rec, FetchErr: ErrSignInUnusable, Stored: &expired, Now: testNow},
	} {
		if d := Decide(in); d.Outcome != Refused || d.Lease != nil {
			t.Errorf("outcome = %s, lease = %v, want a refusal with no lease", d.Outcome, d.Lease)
		}
	}
}
