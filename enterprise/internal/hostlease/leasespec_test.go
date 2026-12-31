// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

// The two statements below are a lease as a deployment signs it, for the same
// policy: once with the document as the policy's spec alone, and once in the
// envelope. The bytes are pinned on purpose, as the deployment sends them, and
// are not built from a map: a test that re-encoded them would test this
// package's idea of the form, not the deployment's. They match record() and
// testNow.
const (
	specAloneStatement = `{"account":"6f1c2a7e-9b3d-4c55-8e21-3a9d7b0c4f10","connector":"conn-1","expires_at":"2026-11-29T12:15:00Z","host":"laptop","issued_at":"2026-11-29T11:59:00Z","machine_id":"MACHINE-1","policy":{"digest":"91d8d88582e6844349008aab13edae90d20ed1dcc62ea288db8c15f7a8e741b5","document":{"egress":{"allow":[{"host":"api.example.com"}],"default":"deny"}},"head_seq":5,"revision":3,"scope":"policy:laptops"},"type":"brig.host-lease/v0","user":"user:7"}`

	envelopeStatement = `{"account":"6f1c2a7e-9b3d-4c55-8e21-3a9d7b0c4f10","connector":"conn-1","expires_at":"2026-11-29T12:15:00Z","host":"laptop","issued_at":"2026-11-29T11:59:00Z","machine_id":"MACHINE-1","policy":{"digest":"91d8d88582e6844349008aab13edae90d20ed1dcc62ea288db8c15f7a8e741b5","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"laptops"},"spec":{"egress":{"allow":[{"host":"api.example.com"}],"default":"deny"}}},"head_seq":5,"revision":3,"scope":"policy:laptops"},"type":"brig.host-lease/v0","user":"user:7"}`
)

// A deployment may send a policy as its spec alone. Under a scope that names
// the policy, it binds the same policy as the envelope does, and the run goes
// ahead on it.
func TestVerifyLeaseSpecAloneBindsTheNamedPolicy(t *testing.T) {
	s := newSigner(t)
	rec := s.record()
	var docs []LeasePolicy
	for name, stmt := range map[string]string{"spec alone": specAloneStatement, "envelope": envelopeStatement} {
		t.Run(name, func(t *testing.T) {
			sg := s.signBytes([]byte(stmt))
			l, err := VerifyLease(rec, sg.Statement, sg.Signature, sg.KeyID, testNow, Floors{}, nil)
			if err != nil {
				t.Fatalf("VerifyLease: %v", err)
			}
			p := l.Policy
			if p == nil || p.Scope != "policy:laptops" || p.Revision != 3 || p.HeadSeq != 5 || p.Empty || len(p.Unenforced) != 0 {
				t.Fatalf("policy = %+v", p)
			}
			d := p.Document
			if d.Metadata.Name != "laptops" || d.Spec.Egress == nil || d.Spec.Egress.Default != "deny" ||
				len(d.Spec.Egress.Allow) != 1 || d.Spec.Egress.Allow[0].Host != "api.example.com" {
				t.Errorf("document = %+v", d)
			}
			docs = append(docs, *p)

			dec := Decide(Input{Record: &rec, Fetched: Lease{Signed: sg}, Now: testNow})
			if dec.Outcome != Current {
				t.Fatalf("outcome = %s, want %s (refusal %q)", dec.Outcome, Current, dec.Refusal)
			}
			if dec.Lease == nil || dec.Lease.Policy == nil || dec.Lease.Policy.Scope != "policy:laptops" {
				t.Errorf("bound lease = %+v", dec.Lease)
			}
		})
	}
	if len(docs) == 2 && !reflect.DeepEqual(docs[0].Document, docs[1].Document) {
		t.Errorf("the two forms bind different policies:\n%+v\n%+v", docs[0].Document, docs[1].Document)
	}
}

// A spec alone goes through the same filter as the envelope: a key this build
// does not enforce is named, and the rest is bound.
func TestVerifyLeaseSpecAloneNamesUnenforced(t *testing.T) {
	s := newSigner(t)
	doc := map[string]any{
		"egress": map[string]any{"default": "deny", "allow": []any{map[string]any{"host": "api.example.com"}}},
		"warden": map[string]any{"mode": "strict"},
	}
	l := s.verified(t, statementMap(policyMap("policy:laptops", 1, doc)), testNow, nil)
	if got := l.Policy.Unenforced; !slices.Equal(got, []string{"warden"}) {
		t.Errorf("unenforced = %v, want [warden]", got)
	}
	if l.Policy.Empty || l.Policy.Document.Metadata.Name != "laptops" ||
		l.Policy.Document.Spec.Egress == nil || l.Policy.Document.Spec.Egress.Default != "deny" {
		t.Errorf("egress was not bound: %+v", l.Policy)
	}
}

// A spec alone of routes only has nothing left to enforce. The lease verifies
// and binds nothing, as the envelope of the same spec does.
func TestVerifyLeaseSpecAloneRoutesOnlyBindsNothing(t *testing.T) {
	s := newSigner(t)
	doc := map[string]any{"routes": []any{map[string]any{"preset": "anthropic"}}}
	l := s.verified(t, statementMap(policyMap("policy:laptops", 1, doc)), testNow, nil)
	if l.Policy == nil || !l.Policy.Empty {
		t.Fatalf("policy = %+v, want an empty one", l.Policy)
	}
	if got := l.Policy.Unenforced; !slices.Equal(got, []string{"routes"}) {
		t.Errorf("unenforced = %v, want [routes]", got)
	}
	if len(l.Policy.Document.Spec.Routes) != 0 {
		t.Errorf("routes were kept: %+v", l.Policy.Document.Spec.Routes)
	}
}

// The document as a JSON string of YAML of the spec alone is read as the
// object form is.
func TestVerifyLeaseSpecAloneAsYAMLString(t *testing.T) {
	s := newSigner(t)
	const spec = "egress:\n  default: deny\n  allow:\n    - host: api.example.com\n"
	l := s.verified(t, statementMap(policyMap("policy:laptops", 5, spec)), testNow, nil)
	p := l.Policy
	if p == nil || p.Empty || len(p.Unenforced) != 0 || p.Document.Metadata.Name != "laptops" ||
		p.Document.Spec.Egress == nil || p.Document.Spec.Egress.Default != "deny" ||
		len(p.Document.Spec.Egress.Allow) != 1 || p.Document.Spec.Egress.Allow[0].Host != "api.example.com" {
		t.Fatalf("policy = %+v", p)
	}
}

// Only a non-empty document with no envelope key, under a scope that names a
// valid policy, is read as a spec. Everything else is refused as before.
func TestVerifyLeaseSpecAloneRefusals(t *testing.T) {
	s := newSigner(t)
	egress := map[string]any{"default": "deny", "allow": []any{map[string]any{"host": "api.example.com"}}}
	tests := []struct {
		name  string
		scope string
		doc   any
	}{
		{"scope org", "org", map[string]any{"egress": egress}},
		{"scope team", "team:payments", map[string]any{"egress": egress}},
		{"kind with a top-level egress", "policy:laptops", map[string]any{"kind": "Policy", "egress": egress}},
		{"empty mapping", "policy:laptops", map[string]any{}},
		{"not a policy name", "policy:Not A Name", map[string]any{"egress": egress}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sg := s.signMap(t, statementMap(policyMap(tc.scope, 1, tc.doc)))
			if _, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, Floors{}, nil); !errors.Is(err, ErrPolicy) {
				t.Errorf("err = %v, want ErrPolicy", err)
			}
		})
	}
}
