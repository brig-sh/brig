// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	rec := s.record()

	withPolicy := func(seq int64) map[string]any { return statementMap(policyMap("team", seq, docYAML)) }
	expiredStmt := func() map[string]any {
		m := withPolicy(5)
		m["issued_at"] = testNow.Add(-3 * time.Hour).Format(time.RFC3339)
		m["expires_at"] = testNow.Add(-2 * time.Hour).Format(time.RFC3339)
		return m
	}
	asLease := func(sg Signed) Lease { return Lease{Signed: sg} }
	ptr := func(sg Signed) *Signed { return &sg }
	outage := fmt.Errorf("%w: connection refused", ErrUnreachable)

	good := s.signMap(t, withPolicy(5))
	goodNullPolicy := s.signMap(t, statementMap(nil))
	expired := s.signMap(t, expiredStmt())
	otherConnector := withPolicy(5)
	otherConnector["connector"] = "conn-other"
	storedOtherDeployment := s.signMap(t, otherConnector)
	storedOtherKey := other.signMap(t, withPolicy(5))
	badSig := good
	badSig.Statement = append([]byte(nil), good.Statement...)
	badSig.Statement[5] ^= 1
	wrongMachine := withPolicy(5)
	wrongMachine["machine_id"] = "MACHINE-2"

	tests := []struct {
		name       string
		in         Input
		want       Outcome
		leaseScope string // wanted policy scope of the bound lease, "" for none
		saves      bool
		notice     []string // substrings of Notice
		verbose    bool
		refusal    []string // substrings of Refusal
	}{
		{name: "not enrolled", in: Input{Now: testNow}, want: NotEnrolled},
		{name: "not enrolled, whatever else is there", in: Input{FetchErr: ErrRevoked, Stored: ptr(good), Now: testNow}, want: NotEnrolled},

		{name: "a fresh lease", in: Input{Record: &rec, Fetched: asLease(good), Now: testNow},
			want: Current, leaseScope: "team", saves: true},
		{name: "a fresh lease with no policy", in: Input{Record: &rec, Fetched: asLease(goodNullPolicy), Now: testNow},
			want: Current, saves: true},
		{name: "a fresh lease beside a stored one", in: Input{Record: &rec, Fetched: asLease(good), Stored: ptr(expired), Now: testNow},
			want: Current, leaseScope: "team", saves: true},
		{name: "a fresh lease that is already expired", in: Input{Record: &rec, Fetched: asLease(expired), Now: testNow},
			want:    Refused,
			refusal: []string{"expired at " + testNow.Add(-2*time.Hour).Format(time.RFC3339), "before it arrived", "did not start", "clock"}},
		{name: "a fresh lease at the floor", in: Input{Record: &rec, Fetched: asLease(good), Floors: Floors{"team": 5}, Now: testNow},
			want: Current, leaseScope: "team", saves: true},

		{name: "an outage with a current stored lease", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(good), Now: testNow},
			want: Cached, leaseScope: "team", verbose: true},
		{name: "an outage with an expired stored lease", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(expired), Now: testNow},
			want:    Refused,
			refusal: []string{"expired at " + testNow.Add(-2*time.Hour).Format(time.RFC3339), "could not be fetched", "did not start", "Get online", "brig login " + rec.Deployment}},
		{name: "an unusable sign-in with an expired stored lease", in: Input{Record: &rec, FetchErr: fmt.Errorf("%w (%w): expired", ErrUnreachable, ErrSignInUnusable), Stored: ptr(expired), Now: testNow},
			want:    Refused,
			refusal: []string{"sign-in could not be used", "did not start", "brig login " + rec.Deployment}},
		{name: "an outage with no stored lease", in: Input{Record: &rec, FetchErr: outage, Now: testNow},
			want: NoLease, notice: []string{"no lease is held", "could not be reached"}},
		{name: "an outage with a stored lease of another deployment", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(storedOtherDeployment), Now: testNow},
			want: NoLease, notice: []string{"no lease is held"}},
		{name: "an outage with a stored lease of another key", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(storedOtherKey), Now: testNow},
			want: NoLease, notice: []string{"no lease is held"}},
		{name: "an outage with a stored lease whose bytes changed", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(badSig), Now: testNow},
			want: NoLease, notice: []string{"no lease is held"}},
		{name: "an outage with a stored lease below the floor", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(good), Floors: Floors{"team": 6}, Now: testNow},
			want: NoLease, notice: []string{"no lease is held"}},
		{name: "an error of no known kind is an outage", in: Input{Record: &rec, FetchErr: errors.New("something odd"), Stored: ptr(good), Now: testNow},
			want: Cached, leaseScope: "team", verbose: true},
		{name: "an outage with a stored lease with no policy", in: Input{Record: &rec, FetchErr: outage, Stored: ptr(goodNullPolicy), Now: testNow},
			want: Cached, verbose: true},

		{name: "host revoked", in: Input{Record: &rec, FetchErr: ErrRevoked, Now: testNow},
			want: Refused, refusal: []string{"revoked this host", "administrator"}},
		{name: "host revoked beside a good stored lease", in: Input{Record: &rec, FetchErr: ErrRevoked, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"revoked this host"}},
		{name: "a revoked marker, whatever else is held", in: Input{Record: func() *HostRecord { r := rec; r.Revoked = true; return &r }(), Fetched: asLease(good), Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"revoked this host", "administrator"}},
		{name: "host contained", in: Input{Record: &rec, FetchErr: ErrContained, Now: testNow},
			want: Refused, refusal: []string{"contained this host", "did not start", "administrator", "release"}},
		{name: "host contained beside a good stored lease", in: Input{Record: &rec, FetchErr: ErrContained, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"contained this host"}},
		{name: "host key off", in: Input{Record: &rec, FetchErr: ErrKeyOff, Now: testNow},
			want: Refused, refusal: []string{"turned this host's key off", "did not start", "owner or an administrator", "reinstate this host", "brig login"}},
		{name: "host key off beside a good stored lease", in: Input{Record: &rec, FetchErr: ErrKeyOff, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"turned this host's key off"}},
		{name: "sign-in invalid", in: Input{Record: &rec, FetchErr: ErrSignInInvalid, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"no longer accepts your sign-in", "brig login"}},
		{name: "policy revoked", in: Input{Record: &rec, FetchErr: ErrPolicyRevoked, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"policy that applies to this host was revoked", "administrator"}},
		{name: "unknown host", in: Input{Record: &rec, FetchErr: ErrUnknownHost, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"does not know this host", "brig login"}},
		{name: "a refusal wrapped in context", in: Input{Record: &rec, FetchErr: fmt.Errorf("lease: %w", ErrRevoked), Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"revoked this host"}},

		{name: "a fresh lease with a bad signature beside a good stored one", in: Input{Record: &rec, Fetched: asLease(badSig), Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"did not verify", "signature"}},
		{name: "a fresh lease of another connector", in: Input{Record: &rec, Fetched: asLease(storedOtherDeployment), Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"did not verify", "another host enrollment"}},
		{name: "a fresh lease of another machine", in: Input{Record: &rec, Fetched: asLease(s.signMap(t, wrongMachine)), Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"did not verify", "another machine"}},
		{name: "a fresh lease of another key", in: Input{Record: &rec, Fetched: asLease(storedOtherKey), Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"did not verify"}},
		{name: "a fresh lease older than the floor", in: Input{Record: &rec, Fetched: asLease(good), Floors: Floors{"team": 9}, Stored: ptr(good), Now: testNow},
			want: Refused, refusal: []string{"older than one this host already accepted"}},

		{name: "the record is of another machine", in: Input{Record: &rec, Fetched: asLease(good), CurrentMachineID: "MACHINE-2", Now: testNow},
			want: Refused, refusal: []string{"another machine", "brig login"}},
		{name: "the machine id matches", in: Input{Record: &rec, Fetched: asLease(good), CurrentMachineID: testMachine, Now: testNow},
			want: Current, leaseScope: "team", saves: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := Decide(tc.in)
			if d.Outcome != tc.want {
				t.Fatalf("outcome = %s, want %s (refusal %q)", d.Outcome, tc.want, d.Refusal)
			}
			if d.Save != tc.saves {
				t.Errorf("Save = %v", d.Save)
			}
			scope := ""
			if d.Lease != nil && d.Lease.Policy != nil {
				scope = d.Lease.Policy.Scope
			}
			if scope != tc.leaseScope {
				t.Errorf("bound scope = %q, want %q", scope, tc.leaseScope)
			}
			if (d.Lease != nil) != (tc.want == Current || tc.want == Cached) {
				t.Errorf("Lease = %v", d.Lease)
			}
			for _, sub := range tc.notice {
				if !strings.Contains(d.Notice, sub) {
					t.Errorf("notice %q lacks %q", d.Notice, sub)
				}
			}
			if len(tc.notice) == 0 && d.Notice != "" {
				t.Errorf("notice = %q, want none", d.Notice)
			}
			if (d.Verbose != "") != tc.verbose {
				t.Errorf("verbose = %q", d.Verbose)
			}
			for _, sub := range tc.refusal {
				if !strings.Contains(d.Refusal, sub) {
					t.Errorf("refusal %q lacks %q", d.Refusal, sub)
				}
			}
			if tc.want != Refused && d.Refusal != "" {
				t.Errorf("refusal = %q", d.Refusal)
			}
			for _, secret := range []string{string(good.Signature), "host-key-secret"} {
				if strings.Contains(d.Refusal+d.Notice+d.Verbose, secret) {
					t.Errorf("a line holds %q", secret)
				}
			}
		})
	}
}

// An outage never stops a run, and a refusal is never an outage: every server
// refusal gives Refused whatever the stored lease holds, and every other error
// gives a run that starts.
func TestDecideRefusalsAreNeverOutages(t *testing.T) {
	s := newSigner(t)
	rec := s.record()
	good := s.signMap(t, statementMap(policyMap("team", 5, docYAML)))
	for _, err := range []error{ErrRevoked, ErrContained, ErrKeyOff, ErrSignInInvalid, ErrPolicyRevoked, ErrUnknownHost} {
		for _, stored := range []*Signed{nil, &good} {
			if d := Decide(Input{Record: &rec, FetchErr: err, Stored: stored, Now: testNow}); d.Outcome != Refused || d.Refusal == "" {
				t.Errorf("%v with stored %v: outcome %s", err, stored != nil, d.Outcome)
			}
		}
	}
	for _, err := range []error{ErrUnreachable, unreachable("HTTP 503"), errors.New("x")} {
		if d := Decide(Input{Record: &rec, FetchErr: err, Now: testNow}); d.Outcome == Refused || d.Outcome == NotEnrolled {
			t.Errorf("%v: outcome %s, want a run that starts", err, d.Outcome)
		}
	}
}

// A contained host and a revoked one get different words: a release lifts a
// containment, and a person told the host is revoked would not ask for one.
func TestDecideContainedIsNotRevoked(t *testing.T) {
	s := newSigner(t)
	rec := s.record()
	contained := Decide(Input{Record: &rec, FetchErr: ErrContained, Now: testNow}).Refusal
	revoked := Decide(Input{Record: &rec, FetchErr: ErrRevoked, Now: testNow}).Refusal
	if strings.Contains(contained, "revoked") || strings.Contains(contained, "restore") {
		t.Errorf("contained refusal = %q, holds the revoked text", contained)
	}
	if strings.Contains(revoked, "contained") || strings.Contains(revoked, "release") {
		t.Errorf("revoked refusal = %q, holds the contained text", revoked)
	}
	want := rec.Deployment + " revoked this host, so this run did not start. Ask an administrator of " + rec.Deployment + " to restore it"
	if revoked != want {
		t.Errorf("revoked refusal = %q, want %q", revoked, want)
	}
}

// A host whose key is off is not told it was revoked, nor to have it revoked:
// the administrator finds nothing revoked to restore, and a revoke is final
// for that person and machine.
func TestDecideKeyOffIsNotRevoked(t *testing.T) {
	s := newSigner(t)
	rec := s.record()
	keyOff := Decide(Input{Record: &rec, FetchErr: ErrKeyOff, Now: testNow}).Refusal
	if strings.Contains(keyOff, "revoke") || strings.Contains(keyOff, "restore") {
		t.Errorf("key-off refusal = %q, holds the revoked text", keyOff)
	}
}

func TestLeaseState(t *testing.T) {
	for out, want := range map[Outcome]string{Current: "current", Cached: "current", NoLease: "none", Refused: "none"} {
		if got := (Decision{Outcome: out}).LeaseState(); got != want {
			t.Errorf("%s: %q, want %q", out, got, want)
		}
	}
}
