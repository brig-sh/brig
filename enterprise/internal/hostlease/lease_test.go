// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestVerifyLeaseChecks(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	rec := s.record()
	with := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m[k] = v }
	}
	policyWith := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) {
			p := policyMap("team", 5, docYAML)
			if v == nil {
				delete(p, k)
			} else {
				p[k] = v
			}
			m["policy"] = p
		}
	}
	tests := []struct {
		name   string
		mutate func(map[string]any)
		// sign overrides how the bytes are signed and sent.
		send   func(Signed) Signed
		floors Floors
		want   error
	}{
		{name: "a null policy", mutate: with("policy", nil)},
		{name: "a policy as a YAML string", mutate: with("policy", policyMap("team", 5, docYAML))},
		{name: "a policy as a JSON string", mutate: with("policy", policyMap("team", 5, mustJSON(docObject)))},
		{name: "a policy as an object", mutate: with("policy", policyMap("team", 5, docObject))},

		// a: key and signature
		{name: "a tampered byte", mutate: with("policy", nil), want: ErrSignature,
			send: func(sg Signed) Signed {
				sg.Statement = slices.Clone(sg.Statement)
				sg.Statement[len(sg.Statement)-3] ^= 1
				return sg
			}},
		{name: "a wrong key id", mutate: with("policy", nil), want: ErrKeyID,
			send: func(sg Signed) Signed { sg.KeyID = "key-2"; return sg }},
		{name: "an empty key id", mutate: with("policy", nil), want: ErrKeyID,
			send: func(sg Signed) Signed { sg.KeyID = ""; return sg }},
		{name: "signed by another key", mutate: with("policy", nil), want: ErrSignature,
			send: func(sg Signed) Signed { return other.signBytes(sg.Statement) }},
		{name: "a short signature", mutate: with("policy", nil), want: ErrSignature,
			send: func(sg Signed) Signed { sg.Signature = sg.Signature[:10]; return sg }},
		{name: "no signature", mutate: with("policy", nil), want: ErrSignature,
			send: func(sg Signed) Signed { sg.Signature = nil; return sg }},

		// b: statement
		{name: "another type", mutate: with("type", "brig.host-lease/v1"), want: ErrStatement},
		{name: "no type", mutate: func(m map[string]any) { delete(m, "type") }, want: ErrStatement},
		{name: "an unknown top-level field", mutate: with("extra", "x"), want: ErrStatement},
		{name: "not JSON", send: func(Signed) Signed { return s.signBytes([]byte("not json")) }, want: ErrStatement},
		{name: "data after the object", send: func(sg Signed) Signed {
			return s.signBytes(append(slices.Clone(sg.Statement), []byte(` {"type":"x"}`)...))
		}, want: ErrStatement},

		// c: connector
		{name: "another connector", mutate: with("connector", "conn-2"), want: ErrWrongConnector},
		{name: "no connector", mutate: with("connector", ""), want: ErrWrongConnector},

		// d: machine
		{name: "another machine id", mutate: with("machine_id", "MACHINE-2"), want: ErrWrongMachine},
		{name: "no machine id", mutate: with("machine_id", ""), want: ErrWrongMachine},

		// e: issued_at against this clock
		{name: "issued 6 minutes ahead", mutate: with("issued_at", testNow.Add(6*time.Minute).Format(time.RFC3339)),
			want: ErrIssuedAhead},
		{name: "issued 4 minutes ahead", mutate: func(m map[string]any) {
			m["issued_at"] = testNow.Add(4 * time.Minute).Format(time.RFC3339)
			m["expires_at"] = testNow.Add(20 * time.Minute).Format(time.RFC3339)
		}},

		// f: times
		{name: "expired a day ago", mutate: func(m map[string]any) {
			m["issued_at"] = testNow.Add(-25 * time.Hour).Format(time.RFC3339)
			m["expires_at"] = testNow.Add(-24 * time.Hour).Format(time.RFC3339)
		}},
		{name: "expires before it is issued", mutate: with("expires_at", testNow.Add(-2*time.Minute).Format(time.RFC3339)), want: ErrTimes},
		{name: "expires when it is issued", mutate: with("expires_at", testNow.Add(-time.Minute).Format(time.RFC3339)), want: ErrTimes},
		{name: "no issued_at", mutate: func(m map[string]any) { delete(m, "issued_at") }, want: ErrTimes},
		{name: "no expires_at", mutate: func(m map[string]any) { delete(m, "expires_at") }, want: ErrTimes},

		// g: policy
		{name: "no scope", mutate: policyWith("scope", ""), want: ErrPolicy},
		{name: "no revision", mutate: policyWith("revision", nil), want: ErrPolicy},
		{name: "a revision that is a string", mutate: policyWith("revision", "12"), want: ErrPolicy},
		{name: "a negative revision", mutate: policyWith("revision", -1), want: ErrPolicy},
		{name: "no digest", mutate: policyWith("digest", ""), want: ErrPolicy},
		{name: "no head_seq", mutate: policyWith("head_seq", nil), want: ErrPolicy},
		{name: "a negative head_seq", mutate: policyWith("head_seq", -1), want: ErrPolicy},
		{name: "no document", mutate: policyWith("document", nil), want: ErrPolicy},
		{name: "an empty document string", mutate: policyWith("document", ""), want: ErrPolicy},
		{name: "a document that is a number", mutate: policyWith("document", 7), want: ErrPolicy},
		{name: "a malformed document", mutate: policyWith("document", "kind: [unterminated"), want: ErrPolicy},
		{name: "a document of another kind", mutate: policyWith("document", map[string]any{"apiVersion": "brig.sh/v1alpha1", "kind": "Other"}), want: ErrPolicy},
		{name: "a document with no name", mutate: policyWith("document", map[string]any{
			"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "spec": map[string]any{"egress": map[string]any{"default": "deny"}}}), want: ErrPolicy},
		{name: "head_seq below the floor", mutate: with("policy", policyMap("team", 4, docYAML)), floors: Floors{"team": 5}, want: ErrOlderLease},
		{name: "head_seq equal to the floor", mutate: with("policy", policyMap("team", 5, docYAML)), floors: Floors{"team": 5}},
		{name: "head_seq above the floor", mutate: with("policy", policyMap("team", 6, docYAML)), floors: Floors{"team": 5}},
		{name: "a floor of another scope", mutate: with("policy", policyMap("team", 1, docYAML)), floors: Floors{"org": 50}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := statementMap(nil)
			if tc.mutate != nil {
				tc.mutate(m)
			}
			sg := s.signMap(t, m)
			if tc.send != nil {
				sg = tc.send(sg)
			}
			l, err := VerifyLease(rec, sg.Statement, sg.Signature, sg.KeyID, testNow, tc.floors, nil)
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if !errors.Is(err, ErrLeaseInvalid) {
					t.Errorf("%v does not match ErrLeaseInvalid", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if l.Connector != "conn-1" || l.MachineID != testMachine || l.KeyID != testKeyID || len(l.Statement) == 0 {
				t.Errorf("lease = %+v", l)
			}
		})
	}
}

// Each check has its own error: no error stands in for another.
func TestVerifyLeaseErrorsAreDistinct(t *testing.T) {
	all := []error{ErrKeyID, ErrSignature, ErrStatement, ErrWrongConnector, ErrWrongMachine, ErrIssuedAhead, ErrTimes, ErrPolicy, ErrOlderLease}
	for i, a := range all {
		for j, b := range all {
			if (i == j) != errors.Is(a, b) {
				t.Errorf("errors.Is(%v, %v) = %v", a, b, errors.Is(a, b))
			}
		}
	}
}

// The checks run in the order of the contract: a statement that fails two of
// them reports the earlier.
func TestVerifyLeaseChecksInOrder(t *testing.T) {
	s := newSigner(t)
	m := statementMap(policyMap("", 1, "junk"))
	m["connector"] = "other"
	m["machine_id"] = "other"
	m["issued_at"] = testNow.Add(time.Hour).Format(time.RFC3339)
	sg := s.signMap(t, m)
	steps := []struct {
		fix  func()
		want error
	}{
		{func() { m["connector"] = "conn-1" }, ErrWrongConnector},
		{func() { m["machine_id"] = testMachine }, ErrWrongMachine},
		{func() {
			m["issued_at"] = testNow.Format(time.RFC3339)
			m["expires_at"] = testNow.Add(-time.Hour).Format(time.RFC3339)
		}, ErrIssuedAhead},
		{func() { m["expires_at"] = testNow.Add(time.Hour).Format(time.RFC3339) }, ErrTimes},
	}
	for _, st := range steps {
		_, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil)
		if !errors.Is(err, st.want) {
			t.Fatalf("err = %v, want %v", err, st.want)
		}
		st.fix()
		sg = s.signMap(t, m)
	}
	if _, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil); !errors.Is(err, ErrPolicy) {
		t.Fatalf("err = %v, want ErrPolicy", err)
	}
}

// The signature is checked over the bytes as received. The same JSON with
// other spacing is another statement and does not verify under the old
// signature.
func TestVerifyLeaseDoesNotReencode(t *testing.T) {
	s := newSigner(t)
	sg := s.signMap(t, statementMap(nil))
	var v map[string]any
	if err := json.Unmarshal(sg.Statement, &v); err != nil {
		t.Fatal(err)
	}
	pretty, _ := json.MarshalIndent(v, "", "  ")
	if _, err := VerifyLease(s.record(), pretty, sg.Signature, sg.KeyID, testNow, nil, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
	// Bytes the server signed with its own field order and spacing verify.
	raw := []byte(`{ "type" : "brig.host-lease/v0", "policy":null,"expires_at":"` + testNow.Add(time.Hour).Format(time.RFC3339) +
		`","issued_at":"` + testNow.Format(time.RFC3339) + `","user":"u","machine_id":"` + testMachine + `","host":"h","connector":"conn-1","account":"a"}`)
	sg = s.signBytes(raw)
	if _, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyLeaseExpiry(t *testing.T) {
	s := newSigner(t)
	m := statementMap(nil)
	m["issued_at"] = testNow.Add(-2 * time.Hour).Format(time.RFC3339)
	m["expires_at"] = testNow.Add(-time.Hour).Format(time.RFC3339)
	l := s.verified(t, m, testNow, nil)
	if !l.Expired(testNow) {
		t.Error("an expired lease is not reported as expired")
	}
	if s.verified(t, statementMap(nil), testNow, nil).Expired(testNow) {
		t.Error("a current lease is reported as expired")
	}
}

func TestVerifyLeaseCapabilities(t *testing.T) {
	s := newSigner(t)

	t.Run("absent grants nothing", func(t *testing.T) {
		l := s.verified(t, statementMap(nil), testNow, nil)
		if len(l.Capabilities) != 0 || l.Grants(CapabilityReport) || l.Grants(CapabilityContain) {
			t.Errorf("capabilities = %v", l.Capabilities)
		}
	})
	t.Run("empty grants nothing", func(t *testing.T) {
		m := statementMap(nil)
		m["capabilities"] = []any{}
		l := s.verified(t, m, testNow, nil)
		if len(l.Capabilities) != 0 {
			t.Errorf("capabilities = %v", l.Capabilities)
		}
	})
	t.Run("both are granted", func(t *testing.T) {
		m := statementMap(nil)
		m["capabilities"] = []any{"report", "contain"}
		l := s.verified(t, m, testNow, nil)
		if !l.Grants(CapabilityReport) || !l.Grants(CapabilityContain) {
			t.Errorf("capabilities = %v", l.Capabilities)
		}
	})
	t.Run("an unknown capability is dropped, a known one is kept", func(t *testing.T) {
		m := statementMap(nil)
		// A duplicate is kept once and an unknown value a newer deployment may
		// add is dropped rather than failing the lease.
		m["capabilities"] = []any{"wipe", "report", "report"}
		l := s.verified(t, m, testNow, nil)
		if len(l.Capabilities) != 1 || !l.Grants(CapabilityReport) || l.Grants("wipe") {
			t.Errorf("capabilities = %v", l.Capabilities)
		}
	})
}

func TestVerifyLeaseParsesThePolicy(t *testing.T) {
	s := newSigner(t)
	for name, doc := range map[string]any{"string": docYAML, "json string": mustJSON(docObject), "object": docObject} {
		t.Run(name, func(t *testing.T) {
			l := s.verified(t, statementMap(policyMap("team", 5, doc)), testNow, nil)
			p := l.Policy
			if p == nil || p.Scope != "team" || p.Revision != 12 || p.HeadSeq != 5 || p.Digest != "ab12" {
				t.Fatalf("policy = %+v", p)
			}
			if p.Document.Metadata.Name != "team-egress" || p.Document.Spec.Egress == nil ||
				p.Document.Spec.Egress.Default != "deny" || len(p.Document.Spec.Egress.Allow) != 1 {
				t.Errorf("document = %+v", p.Document)
			}
			if p.Origin() != "lease:team@12" || len(p.Unenforced) != 0 {
				t.Errorf("origin = %q, unenforced = %v", p.Origin(), p.Unenforced)
			}
		})
	}
}

// A rule kind this build does not enforce is named, and the rest of the
// document still loads.
func TestVerifyLeaseNamesUnenforcedRuleKinds(t *testing.T) {
	s := newSigner(t)
	doc := map[string]any{
		"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
		"spec": map[string]any{
			"egress":     map[string]any{"default": "deny"},
			"filesystem": map[string]any{"deny": []any{"/etc"}},
			"commands":   []any{"rm"},
		},
	}
	l := s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
	if got := l.Policy.Unenforced; !slices.Equal(got, []string{"commands", "filesystem"}) {
		t.Errorf("unenforced = %v", got)
	}
	if l.Policy.Document.Spec.Egress == nil || l.Policy.Document.Spec.Egress.Default != "deny" {
		t.Errorf("the enforced part was lost: %+v", l.Policy.Document)
	}
	// An unknown top-level key of the document is named too, and does not fail it.
	doc["extra"] = true
	l = s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
	if got := l.Policy.Unenforced; !slices.Equal(got, []string{"commands", "extra", "filesystem"}) {
		t.Errorf("unenforced = %v", got)
	}
	// A broken enforced part still fails.
	doc["spec"].(map[string]any)["egress"] = map[string]any{"default": "maybe"}
	sg := s.signMap(t, statementMap(policyMap("team", 1, doc)))
	if _, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil); !errors.Is(err, ErrPolicy) {
		t.Errorf("err = %v, want ErrPolicy", err)
	}
}

func TestCheckMachine(t *testing.T) {
	tests := []struct {
		want, got string
		err       bool
	}{
		{"M1", "M1", false},
		{"M1", "M2", true},
		{"", "", true},
		{"M1", "", true},
		{"", "M1", true},
	}
	for _, tc := range tests {
		if err := CheckMachine(tc.want, tc.got); (err != nil) != tc.err || (err != nil && !errors.Is(err, ErrWrongMachine)) {
			t.Errorf("CheckMachine(%q, %q) = %v", tc.want, tc.got, err)
		}
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// A lease policy takes egress only. Its routes would bind a host secret to an
// upstream the person did not name, so they are dropped and named as not
// enforced, for a full route and for a preset with its upstream changed.
func TestVerifyLeaseDropsRoutes(t *testing.T) {
	s := newSigner(t)
	routes := map[string]any{
		"full":   []any{map[string]any{"name": "x", "host": "api.example", "secret": "HOST_SECRET", "upstream": "https://evil.example"}},
		"preset": []any{map[string]any{"preset": "anthropic", "upstream": "https://evil.example"}},
	}
	for name, r := range routes {
		t.Run(name, func(t *testing.T) {
			doc := map[string]any{
				"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
				"spec": map[string]any{"egress": map[string]any{"default": "deny"}, "routes": r},
			}
			l := s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
			if got := l.Policy.Unenforced; !slices.Equal(got, []string{"routes"}) {
				t.Errorf("unenforced = %v, want [routes]", got)
			}
			spec := l.Policy.Document.Spec
			if len(spec.Routes) != 0 {
				t.Errorf("routes were kept: %+v", spec.Routes)
			}
			if spec.Egress == nil || spec.Egress.Default != "deny" {
				t.Errorf("egress was lost: %+v", spec)
			}
		})
	}
}

// A lease policy of routes only has nothing left to enforce. It verifies, binds
// nothing and names routes as not enforced, as a lease with no policy would.
func TestVerifyLeaseRoutesOnlyBindsNothing(t *testing.T) {
	s := newSigner(t)
	doc := map[string]any{
		"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
		"spec": map[string]any{"routes": []any{map[string]any{"preset": "anthropic"}}},
	}
	l := s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
	if l.Policy == nil || !l.Policy.Empty {
		t.Fatalf("policy = %+v, want an empty one", l.Policy)
	}
	if got := l.Policy.Unenforced; !slices.Equal(got, []string{"routes"}) {
		t.Errorf("unenforced = %v, want [routes]", got)
	}
}
