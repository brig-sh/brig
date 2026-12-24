// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/egress"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// relaxedFixture is the deployment's pinned lease with a relaxation, byte for
// byte as it signs it. Its digest is over the egress bytes as they stand here.
const relaxedFixture = `{"account":"6f1c2a7e-9b3d-4c55-8e21-3a9d7b0c4f10","connector":"conn-1","expires_at":"2026-11-29T12:15:00Z","host":"laptop","issued_at":"2026-11-29T11:59:00Z","machine_id":"MACHINE-1","policy":{"digest":"91d8d88582e6844349008aab13edae90d20ed1dcc62ea288db8c15f7a8e741b5","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"laptops"},"spec":{"egress":{"allow":[{"host":"api.example.com"}],"default":"deny"}}},"head_seq":5,"revision":3,"scope":"policy:laptops"},"relaxation":{"digest":"sha256:f0a35dfbac63c8ecba16b04b153475a03ef54bf5ad9d39df9a08b5d6bb7419bc","egress":{"allow":[{"host":"api.example.com"},{"host":"pypi.org"}],"default":"deny"},"id":"7e1a0000-0000-4000-8000-000000000041","not_after":"2026-11-29T12:30:00Z"},"type":"brig.host-lease/v0","user":"user:7"}`

func verifyBytes(t *testing.T, s signer, b []byte) (Lease, error) {
	t.Helper()
	sg := s.signBytes(b)
	return VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil)
}

// The deployment's fixture verifies, and its digest is the one of the egress
// bytes as signed.
func TestTheRelaxedLeaseFixtureVerifies(t *testing.T) {
	l, err := verifyBytes(t, newSigner(t), []byte(relaxedFixture))
	if err != nil {
		t.Fatalf("the fixture did not verify: %v", err)
	}
	r := l.Relaxation
	if r == nil {
		t.Fatal("the fixture's relaxation was not read")
	}
	if r.ID != "7e1a0000-0000-4000-8000-000000000041" ||
		r.Digest != "sha256:f0a35dfbac63c8ecba16b04b153475a03ef54bf5ad9d39df9a08b5d6bb7419bc" ||
		!r.NotAfter.Equal(time.Date(2026, 11, 29, 12, 30, 0, 0, time.UTC)) {
		t.Errorf("relaxation = %+v", r)
	}
	if string(r.Egress.Default) != "deny" || len(r.Egress.Allow) != 2 || r.Egress.Allow[1].Host != "pypi.org" {
		t.Errorf("relaxed egress = %+v", r.Egress)
	}
	// The policy stays the base.
	if e := l.Policy.Document.Spec.Egress; e == nil || len(e.Allow) != 1 {
		t.Errorf("the base egress changed: %+v", e)
	}
	// The relaxation outlives the lease: the host renews it.
	if l.ActiveRelaxation(testNow) != r || l.ActiveRelaxation(r.NotAfter) != nil {
		t.Error("the relaxation is not active exactly before not_after")
	}
}

// Egress bytes that differ from the ones the digest names fail, even when
// they mean the same rules: the digest is over the bytes, never a re-encoding.
func TestARelaxationWhoseEgressBytesChangedFails(t *testing.T) {
	for name, repl := range map[string][2]string{
		"another host":           {`{"host":"pypi.org"}`, `{"host":"evil.org"}`},
		"same rules, re-encoded": {`],"default":"deny"},"id"`, `], "default":"deny"},"id"`},
		"another digest":         {`sha256:f0a35dfb`, `sha256:00a35dfb`},
		"no prefix":              {`"sha256:f0a35dfb`, `"f0a35dfb`},
	} {
		t.Run(name, func(t *testing.T) {
			b := []byte(relaxedFixture)
			if !bytes.Contains(b, []byte(repl[0])) {
				t.Fatalf("the fixture has no %s", repl[0])
			}
			b = bytes.Replace(b, []byte(repl[0]), []byte(repl[1]), 1)
			if _, err := verifyBytes(t, newSigner(t), b); !errors.Is(err, ErrPolicy) {
				t.Errorf("err = %v, want ErrPolicy", err)
			}
		})
	}
}

// A relaxation with no base policy has nothing to relax or revert to.
func TestARelaxationWithNoPolicyFails(t *testing.T) {
	m := statementMap(nil)
	m["relaxation"] = map[string]any{"id": "r1", "digest": "sha256:x", "not_after": testNow.Add(time.Hour).Format(time.RFC3339),
		"egress": map[string]any{"default": "allow"}}
	if _, err := verifyBytes(t, newSigner(t), []byte(mustJSON(m))); !errors.Is(err, ErrPolicy) {
		t.Errorf("err = %v, want ErrPolicy", err)
	}
}

// The relaxation is a known field now; any other unknown top-level field is
// still refused.
func TestAnUnknownTopLevelFieldIsStillRefusedBesideARelaxation(t *testing.T) {
	b := bytes.Replace([]byte(relaxedFixture), []byte(`"type":`), []byte(`"widen":true,"type":`), 1)
	if _, err := verifyBytes(t, newSigner(t), b); !errors.Is(err, ErrStatement) {
		t.Errorf("err = %v, want ErrStatement", err)
	}
}

// A relaxation whose egress the policy loader refuses makes the lease invalid,
// as does a block missing its id or not_after, or one with a field this build
// does not know.
func TestARelaxationThatDoesNotParseFails(t *testing.T) {
	for name, block := range map[string]map[string]any{
		"no default":    {"id": "r1", "not_after": "2026-11-29T12:30:00Z", "egress": map[string]any{"allow": []any{}}},
		"bad default":   {"id": "r1", "not_after": "2026-11-29T12:30:00Z", "egress": map[string]any{"default": "maybe"}},
		"unknown rule":  {"id": "r1", "not_after": "2026-11-29T12:30:00Z", "egress": map[string]any{"default": "deny", "allow": []any{map[string]any{"port": 1}}}},
		"no id":         {"not_after": "2026-11-29T12:30:00Z", "egress": map[string]any{"default": "deny"}},
		"no not_after":  {"id": "r1", "egress": map[string]any{"default": "deny"}},
		"no egress":     {"id": "r1", "not_after": "2026-11-29T12:30:00Z"},
		"unknown field": {"id": "r1", "not_after": "2026-11-29T12:30:00Z", "egress": map[string]any{"default": "deny"}, "scope": "all"},
	} {
		t.Run(name, func(t *testing.T) {
			if eg, ok := block["egress"]; ok {
				block["digest"] = digestOf(mustJSON(eg))
			}
			m := statementMap(policyMap("policy:team-egress", 1, docObject))
			m["relaxation"] = block
			if _, err := verifyBytes(t, newSigner(t), []byte(mustJSON(m))); !errors.Is(err, ErrPolicy) {
				t.Errorf("err = %v, want ErrPolicy", err)
			}
		})
	}
}

// A relaxation of null is no relaxation.
func TestANullRelaxationIsNone(t *testing.T) {
	m := statementMap(policyMap("policy:team-egress", 1, docObject))
	m["relaxation"] = nil
	l, err := verifyBytes(t, newSigner(t), []byte(mustJSON(m)))
	if err != nil || l.Relaxation != nil {
		t.Fatalf("lease = %+v, err = %v", l.Relaxation, err)
	}
}

// digestOf is the digest of a relaxation's egress bytes.
func digestOf(egress string) string {
	sum := sha256.Sum256([]byte(egress))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// fakeSwapper is a runtime that swaps egress, or refuses with err.
type fakeSwapper struct {
	err     error
	swapped map[string]time.Time
	egress  runtime.Egress
}

func (f *fakeSwapper) SwapEgress(name string, relaxed runtime.Egress, until time.Time) error {
	if f.err != nil {
		return f.err
	}
	if f.swapped == nil {
		f.swapped = map[string]time.Time{}
	}
	f.swapped[name], f.egress = until, relaxed
	return nil
}

func (f *fakeSwapper) RevertEgress(string) error { return f.err }

// relaxedReporting is the relaxed fixture with the report capability added,
// signed again: a run applies a relaxation only under a lease that lets an
// agent run to end it.
func relaxedReporting(t *testing.T, s signer) Lease {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(relaxedFixture), &m); err != nil {
		t.Fatal(err)
	}
	m["capabilities"] = []string{CapabilityReport}
	return s.verified(t, m, testNow, nil)
}

// A run under a lease with a relaxation in force boots on the base policy,
// gets the relaxation swapped in until not_after, and its journal line names
// the relaxation. The line is written before the swap, so where the runtime
// refuses the swap the line still names it while the sandbox stays on the
// base: the agent's revert of it is harmless. Where the lease has none in
// force, the line says "".
func TestTheJournalCarriesTheRelaxationOfTheRun(t *testing.T) {
	s := newSigner(t)
	relaxed := relaxedReporting(t, s)
	plain := s.verified(t, statementMap(policyMap("policy:team-egress", 1, docObject)), testNow, nil)
	for name, tc := range map[string]struct {
		lease   Lease
		now     time.Time
		rt      any
		want    string
		swapped bool
	}{
		"relaxed":                    {relaxed, testNow, &fakeSwapper{}, "7e1a0000-0000-4000-8000-000000000041", true},
		"past not_after":             {relaxed, testNow.Add(31 * time.Minute), &fakeSwapper{}, "", false},
		"no relaxation":              {plain, testNow, &fakeSwapper{}, "", false},
		"no swap API":                {relaxed, testNow, &fakeSwapper{err: runtime.ErrNoSwapAPI}, "7e1a0000-0000-4000-8000-000000000041", false},
		"no kernel deadline":         {relaxed, testNow, &fakeSwapper{err: fmt.Errorf("refused: %w", egress.ErrNoKernelDeadline)}, "7e1a0000-0000-4000-8000-000000000041", false},
		"a runtime that cannot swap": {relaxed, testNow, struct{}{}, "7e1a0000-0000-4000-8000-000000000041", false},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			var out strings.Builder
			rec, ls := s.record(), NewLeaseStore(state)
			if err := ls.Accept(rec.Deployment, tc.lease); err != nil {
				t.Fatal(err)
			}
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return tc.now },
				Runtime: func() (any, error) { return tc.rt, nil }, Leases: func() (*LeaseStore, error) { return ls, nil }, Out: &out}
			l := tc.lease
			r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &l, record: &rec})
			r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: wrap.BootRecord{BootedAt: tc.now}})
			got := readJournal(t, state)
			if len(got) != 1 {
				t.Fatalf("lines = %v, want one", got)
			}
			// A run with no relaxation in force has no relaxation_id at all.
			if id, has := got[0]["relaxation_id"]; (tc.want == "" && has) || (tc.want != "" && id != tc.want) {
				t.Fatalf("lines = %v, want relaxation_id %q", got, tc.want)
			}
			f, _ := tc.rt.(*fakeSwapper)
			if tc.swapped {
				if until := f.swapped["brig-x"]; !until.Equal(l.Relaxation.NotAfter) || len(f.egress.Allow) != 2 {
					t.Errorf("swapped until %v with %+v", until, f.egress)
				}
				return
			}
			if f != nil && len(f.swapped) != 0 {
				t.Errorf("a swap was made: %v", f.swapped)
			}
			if tc.lease.Relaxation.Active(tc.now) && !strings.Contains(out.String(), "so its egress stays on the base policy") {
				t.Errorf("a refused swap said %q", out.String())
			}
		})
	}
}

// A run that attaches to a sandbox it did not boot binds nothing, so it is
// not relaxed either: that sandbox never ran this lease's base policy as
// this deployment's, and the agent would not put its base back.
func TestARunThatAttachesIsNotRelaxed(t *testing.T) {
	relaxed, err := verifyBytes(t, newSigner(t), []byte(relaxedFixture))
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	f := &fakeSwapper{}
	r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
		Runtime: func() (any, error) { return f, nil }, BootDigest: func(string) string { return "sha256:img" }, Out: io.Discard}
	r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &relaxed})
	r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code"})
	got := readJournal(t, state)
	if len(got) != 1 {
		t.Fatalf("lines = %v, want one", got)
	}
	if id, has := got[0]["relaxation_id"]; has {
		t.Errorf("the attached run names relaxation %v", id)
	}
	if len(f.swapped) != 0 {
		t.Errorf("an attached sandbox was relaxed: %v", f.swapped)
	}
}

// The decision is made before the image pull and the boot. A relaxation that
// ended in that window, or was replaced by another, is gone from the lease
// kept since, and the boot is not relaxed: the agent's one revert for the
// early end may already have run, and nothing else would put the base back
// before not_after.
func TestARelaxationEndedDuringTheBootIsNotSwappedIn(t *testing.T) {
	s := newSigner(t)
	relaxed, err := verifyBytes(t, s, []byte(relaxedFixture))
	if err != nil {
		t.Fatal(err)
	}
	later := func(relaxation any) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(relaxedFixture), &m); err != nil {
			t.Fatal(err)
		}
		m["issued_at"] = "2026-11-29T11:59:30Z"
		m["relaxation"] = relaxation
		return m
	}
	other := map[string]any{"id": "7e1a0000-0000-4000-8000-000000000042",
		"digest": digestOf(`{"default":"allow"}`), "egress": json.RawMessage(`{"default":"allow"}`),
		"not_after": "2026-11-29T12:30:00Z"}
	for name, kept := range map[string]Lease{
		"ended":    s.verified(t, later(nil), testNow, nil),
		"replaced": s.verified(t, later(other), testNow, nil),
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			rec, ls := s.record(), NewLeaseStore(state)
			if err := ls.Accept(rec.Deployment, kept); err != nil {
				t.Fatal(err)
			}
			f := &fakeSwapper{}
			var out strings.Builder
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
				Runtime: func() (any, error) { return f, nil }, Leases: func() (*LeaseStore, error) { return ls, nil }, Out: &out}
			r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &relaxed, record: &rec})
			r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: wrap.BootRecord{BootedAt: testNow}})
			if len(f.swapped) != 0 {
				t.Errorf("a relaxation the kept lease no longer holds was swapped in: %v", f.swapped)
			}
			got := readJournal(t, state)
			if len(got) != 1 {
				t.Fatalf("lines = %v, want one", got)
			}
			if id, has := got[0]["relaxation_id"]; has {
				t.Errorf("the line names relaxation %v", id)
			}
			if !strings.Contains(out.String(), "runs under the base policy") {
				t.Errorf("output = %q", out.String())
			}
		})
	}
}

// The enforcer refuses a swap deadline more than egress.MaxSwapSpan away, so
// a relaxation whose not_after is further than that from the lease's
// issued_at is refused with the lease. Exactly MaxSwapSpan is accepted.
func TestARelaxationPastTheLongestSwapFails(t *testing.T) {
	issued := testNow.Add(-time.Minute)
	eg := `{"default":"deny"}`
	for name, tc := range map[string]struct {
		notAfter time.Time
		ok       bool
	}{
		"exactly the longest swap": {issued.Add(egress.MaxSwapSpan), true},
		"a second more":            {issued.Add(egress.MaxSwapSpan + time.Second), false},
	} {
		t.Run(name, func(t *testing.T) {
			m := statementMap(policyMap("policy:team-egress", 1, docObject))
			m["relaxation"] = map[string]any{"id": "r1", "digest": digestOf(eg), "egress": json.RawMessage(eg),
				"not_after": tc.notAfter.Format(time.RFC3339)}
			_, err := verifyBytes(t, newSigner(t), []byte(mustJSON(m)))
			if tc.ok && err != nil {
				t.Errorf("err = %v, want the lease accepted", err)
			}
			if !tc.ok && !errors.Is(err, ErrPolicy) {
				t.Errorf("err = %v, want ErrPolicy", err)
			}
		})
	}
}

// relaxedAt is a statement of scope team at head_seq 5, issued at issued,
// with a relaxation when relaxed.
func relaxedAt(issued time.Time, relaxed bool) map[string]any {
	m := statementMap(policyMap("team", 5, docObject))
	m["issued_at"] = issued.Format(time.RFC3339)
	if relaxed {
		eg := `{"default":"allow"}`
		m["relaxation"] = map[string]any{"id": "r1", "digest": digestOf(eg), "egress": json.RawMessage(eg),
			"not_after": testNow.Add(time.Hour).Format(time.RFC3339)}
	}
	return m
}

// The deployment may end a relaxation without raising head_seq. A lease of
// the same head_seq issued before the newest one this host accepted, and that
// still carries a relaxation, is a replay and is refused; one of the same
// age is the same lease and verifies. A replayed lease with no relaxation
// verifies, as it can only take a relaxation away.
func TestAnOlderRelaxedLeaseAtTheFloorIsRefused(t *testing.T) {
	s := newSigner(t)
	older, newer := testNow.Add(-10*time.Minute), testNow.Add(-time.Minute)
	floors, issued := Floors{"team": 5}, FloorIssued{"team": newer}
	for name, tc := range map[string]struct {
		m    map[string]any
		want error
	}{
		"an older relaxed lease":          {relaxedAt(older, true), ErrOlderLease},
		"a relaxed lease of the same age": {relaxedAt(newer, true), nil},
		"an older lease with none":        {relaxedAt(older, false), nil},
	} {
		t.Run(name, func(t *testing.T) {
			sg := s.signMap(t, tc.m)
			_, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, floors, issued)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// The store keeps the issued_at of the newest lease accepted at each floor,
// so a replay of the earlier relaxed lease fails against what is on disk
// after a newer lease of the same head_seq dropped the relaxation. A higher
// head_seq resets it to that lease's issued_at. Accept does not store the
// replay either.
func TestTheStoreKeepsTheIssuedAtOfTheFloor(t *testing.T) {
	s := newSigner(t)
	st := NewLeaseStore(t.TempDir())
	relaxed := s.verified(t, relaxedAt(testNow.Add(-10*time.Minute), true), testNow, nil)
	ended := s.verified(t, relaxedAt(testNow.Add(-time.Minute), false), testNow, nil)
	for _, l := range []Lease{relaxed, ended} {
		if err := st.Accept(testDeployment, l); err != nil {
			t.Fatal(err)
		}
	}
	if got := st.FloorIssued(testDeployment)["team"]; !got.Equal(ended.IssuedAt) {
		t.Fatalf("issued_at = %v, want %v", got, ended.IssuedAt)
	}
	if _, err := VerifyLease(s.record(), relaxed.Statement, relaxed.Signature, relaxed.KeyID, testNow,
		st.Floors(testDeployment), st.FloorIssued(testDeployment)); !errors.Is(err, ErrOlderLease) {
		t.Errorf("the replayed relaxed lease: err = %v, want ErrOlderLease", err)
	}
	if err := st.Accept(testDeployment, relaxed); err != nil {
		t.Fatal(err)
	}
	if l, err := st.Verified(s.record(), testNow); err != nil || l.Relaxation != nil {
		t.Errorf("after a replayed Accept, Verified = %+v, %v; want the lease with no relaxation", l.Relaxation, err)
	}
	// An older lease with no relaxation leaves the issued_at where it is.
	if err := st.Accept(testDeployment, s.verified(t, relaxedAt(testNow.Add(-20*time.Minute), false), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	if got := st.FloorIssued(testDeployment)["team"]; !got.Equal(ended.IssuedAt) {
		t.Errorf("issued_at = %v after an older lease, want %v", got, ended.IssuedAt)
	}
	m := relaxedAt(testNow.Add(-30*time.Minute), false)
	m["policy"] = policyMap("team", 6, docObject)
	raised := s.verified(t, m, testNow, nil)
	if err := st.Accept(testDeployment, raised); err != nil {
		t.Fatal(err)
	}
	if got := st.FloorIssued(testDeployment)["team"]; !got.Equal(raised.IssuedAt) || st.Floors(testDeployment)["team"] != 6 {
		t.Errorf("after a higher head_seq: floor %v, issued_at %v", st.Floors(testDeployment), got)
	}
}

// Only the reporting agent ends a relaxation early or puts the base back at
// logout. A lease that does not grant the report capability, or a stop
// marker that keeps the agent from starting, leaves no agent to do either,
// so the run is not relaxed: nothing is swapped, the line names no
// relaxation, and the run says why.
func TestARelaxationIsNotAppliedWithoutAnAgentToEndIt(t *testing.T) {
	s := newSigner(t)
	noReport, err := verifyBytes(t, s, []byte(relaxedFixture))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		lease  Lease
		marker bool
		want   string
	}{
		"no report capability": {noReport, false, "does not grant the report capability"},
		"a stop marker":        {relaxedReporting(t, s), true, "the reporting agent is stopped (refused)"},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			rec, ls := s.record(), NewLeaseStore(state)
			if err := ls.Accept(rec.Deployment, tc.lease); err != nil {
				t.Fatal(err)
			}
			if tc.marker {
				if err := WriteStopMarker(state, testDeployment, "refused", testNow); err != nil {
					t.Fatal(err)
				}
			}
			f := &fakeSwapper{}
			var out strings.Builder
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
				Runtime: func() (any, error) { return f, nil }, Leases: func() (*LeaseStore, error) { return ls, nil }, Out: &out}
			l := tc.lease
			r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &l, record: &rec})
			r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: wrap.BootRecord{BootedAt: testNow}})
			if len(f.swapped) != 0 {
				t.Errorf("a relaxation no agent could end was swapped in: %v", f.swapped)
			}
			got := readJournal(t, state)
			if len(got) != 1 {
				t.Fatalf("lines = %v, want one", got)
			}
			if id, has := got[0]["relaxation_id"]; has {
				t.Errorf("the line names relaxation %v", id)
			}
			if !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), "runs under the base policy") {
				t.Errorf("output = %q, want %q", out.String(), tc.want)
			}
		})
	}
}

// The run journals the relaxation before it swaps it in, so an agent always
// learns of a sandbox that may hold it. A journal that cannot be written
// would leave the swap unknown to every agent, so nothing is swapped and the
// run says why.
func TestARelaxationIsNotSwappedWhenTheJournalCannotBeWritten(t *testing.T) {
	s := newSigner(t)
	relaxed := relaxedReporting(t, s)
	state := t.TempDir()
	rec, ls := s.record(), NewLeaseStore(state)
	if err := ls.Accept(rec.Deployment, relaxed); err != nil {
		t.Fatal(err)
	}
	// A directory where the journal file goes: the append fails.
	if err := os.Mkdir(filepath.Join(state, HostDirName, JournalName), 0o700); err != nil {
		t.Fatal(err)
	}
	f := &fakeSwapper{}
	var out strings.Builder
	r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
		Runtime: func() (any, error) { return f, nil }, Leases: func() (*LeaseStore, error) { return ls, nil }, Out: &out}
	r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &relaxed, record: &rec})
	r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: wrap.BootRecord{BootedAt: testNow}})
	if len(f.swapped) != 0 {
		t.Errorf("a relaxation with no journal line was swapped in: %v", f.swapped)
	}
	if !strings.Contains(out.String(), "because the run journal could not be written") {
		t.Errorf("output = %q", out.String())
	}
}

// journalAtSwap is a runtime that, when asked to swap, reads the run journal
// as it stands then.
type journalAtSwap struct {
	t     *testing.T
	state string
	seen  []map[string]any
}

func (j *journalAtSwap) SwapEgress(string, runtime.Egress, time.Time) error {
	j.seen = readJournal(j.t, j.state)
	return nil
}

func (j *journalAtSwap) RevertEgress(string) error { return nil }

// The journal line that names the relaxation is on disk before the swap is
// asked for, so no sandbox holds a relaxation no line names.
func TestTheRelaxationIsJournaledBeforeTheSwap(t *testing.T) {
	s := newSigner(t)
	relaxed := relaxedReporting(t, s)
	state := t.TempDir()
	rec, ls := s.record(), NewLeaseStore(state)
	if err := ls.Accept(rec.Deployment, relaxed); err != nil {
		t.Fatal(err)
	}
	j := &journalAtSwap{t: t, state: state}
	r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
		Runtime: func() (any, error) { return j, nil }, Leases: func() (*LeaseStore, error) { return ls, nil }, Out: io.Discard}
	r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &relaxed, record: &rec})
	r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: wrap.BootRecord{BootedAt: testNow}})
	if len(j.seen) != 1 || j.seen[0]["relaxation_id"] != relaxed.Relaxation.ID {
		t.Errorf("the journal at the swap = %v, want the line naming %s", j.seen, relaxed.Relaxation.ID)
	}
}

// endsAtSwap is a swapper that, as it swaps, has the kept lease replaced by
// one without the relaxation, as an agent's renewal and revert would between
// the run's journal line and its swap.
type endsAtSwap struct {
	fakeSwapper
	end      func()
	reverted []string
}

func (e *endsAtSwap) SwapEgress(name string, relaxed runtime.Egress, until time.Time) error {
	if err := e.fakeSwapper.SwapEgress(name, relaxed, until); err != nil {
		return err
	}
	e.end()
	return nil
}

func (e *endsAtSwap) RevertEgress(name string) error {
	e.reverted = append(e.reverted, name)
	return nil
}

// A relaxation that ends between the run's journal line and its swap is put
// back by the run itself: the agent may have reverted the sandbox already and
// will not revert it again, so the swap would hold until not_after.
func TestARelaxationEndedDuringTheSwapIsPutBack(t *testing.T) {
	s := newSigner(t)
	relaxed := relaxedReporting(t, s)
	var m map[string]any
	if err := json.Unmarshal([]byte(relaxedFixture), &m); err != nil {
		t.Fatal(err)
	}
	m["capabilities"] = []string{CapabilityReport}
	m["issued_at"] = "2026-11-29T11:59:30Z"
	m["relaxation"] = nil
	ended := s.verified(t, m, testNow, nil)
	for name, tc := range map[string]struct {
		end    bool
		revert bool
	}{
		"ended during the swap": {end: true, revert: true},
		"still in force":        {end: false, revert: false},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			rec, ls := s.record(), NewLeaseStore(state)
			if err := ls.Accept(rec.Deployment, relaxed); err != nil {
				t.Fatal(err)
			}
			e := &endsAtSwap{end: func() {
				if tc.end {
					if err := ls.Accept(rec.Deployment, ended); err != nil {
						t.Fatal(err)
					}
				}
			}}
			var out strings.Builder
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
				Runtime: func() (any, error) { return e, nil }, Leases: func() (*LeaseStore, error) { return ls, nil }, Out: &out}
			r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &relaxed, record: &rec})
			r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: wrap.BootRecord{BootedAt: testNow}})
			if len(e.swapped) != 1 {
				t.Fatalf("swapped = %v, want the one swap", e.swapped)
			}
			if got := len(e.reverted) == 1 && e.reverted[0] == "brig-x"; got != tc.revert {
				t.Errorf("reverted = %v, want a revert of brig-x: %v", e.reverted, tc.revert)
			}
			if tc.revert && !strings.Contains(out.String(), "ended while it was applied to brig-x") {
				t.Errorf("output = %q", out.String())
			}
		})
	}
}
