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
	"slices"
	"strings"
	"testing"
	"time"
)

// The statements below are pinned bytes as the Control Room signs them, not
// built from a map. denyDigest was computed outside this package, with
// printf '%s' '{"egress":{"default":"deny"}}' | shasum -a 256, so the digest
// check is held to the format and not to itself.
const (
	denyDigest = "7b536df7f8e026f977e7a3df89b60d109fb9469b574282b0b771fdf2acb235ea"

	managedNoPolicies = `{"account":"6f1c2a7e-9b3d-4c55-8e21-3a9d7b0c4f10","capabilities":["report","contain","manage"],"connector":"8a6f4c1e-2d3b-4f5a-9c7e-1b2d3e4f5a6b","expires_at":"2026-12-19T17:00:00Z","host":"srv-01.example","issued_at":"2026-12-19T09:00:00Z","machine_id":"machine-srv-01","policies":[],"policy":null,"type":"brig.managed-host-lease/v0"}`

	managedCI1     = `{"digest":"` + denyDigest + `","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"ci"},"spec":{"egress":{"default":"deny"}}},"head_seq":2,"revision":1,"scope":"policy:ci"}`
	managedCI2     = `{"digest":"` + denyDigest + `","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"ci"},"spec":{"egress":{"default":"deny"}}},"head_seq":3,"revision":2,"scope":"policy:ci"}`
	managedReview1 = `{"digest":"` + denyDigest + `","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"review"},"spec":{"egress":{"default":"deny"}}},"head_seq":2,"revision":1,"scope":"policy:review"}`

	managedThreePolicies = `{"account":"6f1c2a7e-9b3d-4c55-8e21-3a9d7b0c4f10","capabilities":["report","contain","manage"],"connector":"8a6f4c1e-2d3b-4f5a-9c7e-1b2d3e4f5a6b","expires_at":"2026-12-19T17:00:00Z","host":"srv-01.example","issued_at":"2026-12-19T09:00:00Z","machine_id":"machine-srv-01","policies":[` +
		managedCI1 + "," + managedCI2 + "," + managedReview1 + `],"policy":null,"type":"brig.managed-host-lease/v0"}`
)

var managedNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// managedRecord is the record of the managed host the vectors are for.
func (s signer) managedRecord() HostRecord {
	r := s.record()
	r.ConnectorID, r.Host, r.MachineID = "8a6f4c1e-2d3b-4f5a-9c7e-1b2d3e4f5a6b", "srv-01.example", "machine-srv-01"
	return r
}

func verifyManaged(s signer, b []byte, now time.Time) (ManagedLease, error) {
	sg := s.signBytes(b)
	return VerifyManagedLease(s.managedRecord(), sg.Statement, sg.Signature, sg.KeyID, now)
}

func TestVerifyManagedLeaseVectors(t *testing.T) {
	s := newSigner(t)
	l, err := verifyManaged(s, []byte(managedNoPolicies), managedNow)
	if err != nil {
		t.Fatalf("no policies: %v", err)
	}
	if l.Account != "6f1c2a7e-9b3d-4c55-8e21-3a9d7b0c4f10" || l.Host != "srv-01.example" || l.MachineID != "machine-srv-01" ||
		!l.IssuedAt.Equal(time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)) || !l.ExpiresAt.Equal(time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)) ||
		!slices.Equal(l.Capabilities, []string{"report", "contain", "manage"}) || len(l.policies) != 0 {
		t.Errorf("lease = %+v", l)
	}
	if string(l.Statement) != managedNoPolicies || l.KeyID != testKeyID || len(l.Signature) == 0 {
		t.Error("the signed bytes were not kept")
	}

	l, err = verifyManaged(s, []byte(managedThreePolicies), managedNow)
	if err != nil {
		t.Fatalf("three policies: %v", err)
	}
	var got []string
	for _, p := range l.policies {
		got = append(got, fmt.Sprintf("%s@%d/%d", p.Scope, p.Revision, p.HeadSeq))
		if p.Digest != denyDigest || string(p.Spec) != `{"egress":{"default":"deny"}}` || p.Empty ||
			p.Document.Spec.Egress == nil || p.Document.Spec.Egress.Default != "deny" {
			t.Errorf("entry = %+v", p)
		}
	}
	if want := []string{"policy:ci@1/2", "policy:ci@2/3", "policy:review@1/2"}; !slices.Equal(got, want) {
		t.Errorf("policies = %v, want %v", got, want)
	}

	// An expired lease verifies; Expired is how the caller asks.
	after := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	if l, err = verifyManaged(s, []byte(managedNoPolicies), after); err != nil {
		t.Fatalf("expired: %v", err)
	}
	if !l.Expired(after) || !l.Expired(l.ExpiresAt) || l.Expired(managedNow) {
		t.Error("Expired does not follow expires_at")
	}
	if !l.Grants(CapabilityManage) || l.Grants(CapabilityIntrospect) {
		t.Error("Grants does not follow capabilities")
	}
}

// The digest is over document.spec as the statement holds it. This spec has
// its keys out of order and spaces in it, and verifies only with the digest of
// those bytes, not with that of a re-encoding.
func TestVerifyManagedLeaseHashesSpecAsSigned(t *testing.T) {
	const asSigned = "ff8533056f6748ad459fabdfd12dcf134262f85614b9a8095be1d48935539756"
	const reencoded = "91d8d88582e6844349008aab13edae90d20ed1dcc62ea288db8c15f7a8e741b5"
	spec := `{"egress": {"default": "deny", "allow": [{"host": "api.example.com"}]}}`
	s := newSigner(t)
	for digest, want := range map[string]error{asSigned: nil, reencoded: ErrPolicy} {
		entry := `{"digest":"` + digest + `","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"ci"},"spec":` + spec + `},"head_seq":2,"revision":1,"scope":"policy:ci"}`
		stmt := strings.Replace(managedNoPolicies, `"policies":[]`, `"policies":[`+entry+`]`, 1)
		l, err := verifyManaged(s, []byte(stmt), managedNow)
		if !errors.Is(err, want) || (want == nil && string(l.policies[0].Spec) != spec) {
			t.Errorf("digest %s: err = %v, want %v", digest[:8], err, want)
		}
	}
}

// managedEntry is an entry of the vectors' form for policy:name at rev.
func managedEntry(name string, rev int) map[string]any {
	return map[string]any{"digest": denyDigest, "head_seq": rev + 1, "revision": rev, "scope": "policy:" + name,
		"document": map[string]any{"apiVersion": "brig.sh/v1alpha1", "kind": "Policy",
			"metadata": map[string]any{"name": name}, "spec": map[string]any{"egress": map[string]any{"default": "deny"}}}}
}

func TestVerifyManagedLeaseChecks(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	entry := func(m map[string]any, i int) map[string]any { return m["policies"].([]any)[i].(map[string]any) }
	setEntry := func(k string, v any) func(map[string]any) { return func(m map[string]any) { entry(m, 1)[k] = v } }
	setDoc := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { entry(m, 1)["document"].(map[string]any)[k] = v }
	}
	entries := func(es ...map[string]any) func(map[string]any) { return func(m map[string]any) { m["policies"] = es } }
	ci1, ci2, review1 := managedEntry("ci", 1), managedEntry("ci", 2), managedEntry("review", 1)
	many := func(n int) []map[string]any {
		var es []map[string]any
		for i := 1; i <= n; i++ {
			es = append(es, managedEntry("ci", i))
		}
		return es
	}
	type check struct {
		name   string
		mutate func(map[string]any)
		edit   func([]byte) []byte
		send   func(Signed) Signed
		rec    func(HostRecord) HostRecord
		want   error
	}
	tests := []check{
		{name: "the vector as is"},
		{name: "32 entries", mutate: entries(many(32)...)},
		{name: "a subset of capabilities", mutate: set("capabilities", []string{"report", "manage"})},
		{name: "the highest revision", mutate: setEntry("revision", 2147483647)},
		{name: "issued 4 minutes ahead", mutate: set("issued_at", "2026-12-19T12:04:00Z")},

		{name: "an ed25519 record", rec: func(r HostRecord) HostRecord { r.SigningAlgorithm = ""; return r }, want: ErrSigningAlgorithm},
		{name: "another key id", send: func(sg Signed) Signed { sg.KeyID = "key-2"; return sg }, want: ErrKeyID},
		{name: "signed by another key", send: func(sg Signed) Signed { return other.signBytes(sg.Statement) }, want: ErrSignature},
		{name: "a tampered byte", send: func(sg Signed) Signed {
			sg.Statement = slices.Clone(sg.Statement)
			sg.Statement[len(sg.Statement)-5] ^= 1
			return sg
		}, want: ErrSignature},

		{name: "a laptop lease type", mutate: set("type", LeaseType), want: ErrStatement},
		{name: "an extra top-level key", mutate: set("user", "user-1"), want: ErrStatement},
		{name: "a top-level key in another case", edit: func(b []byte) []byte { return bytes.Replace(b, []byte(`"type"`), []byte(`"Type"`), 1) }, want: ErrStatement},
		{name: "a repeated top-level key", edit: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"account":`), []byte(`"account":"x","account":`), 1)
		}, want: ErrStatement},
		{name: "data after the object", edit: func(b []byte) []byte { return append(b, []byte(` {}`)...) }, want: ErrStatement},
		{name: "an empty account", mutate: set("account", ""), want: ErrStatement},
		{name: "an upper-case host", mutate: set("host", "SRV-01.example"), want: ErrStatement},
		{name: "a time with an offset", mutate: set("issued_at", "2026-12-19T09:00:00+00:00"), want: ErrStatement},
		{name: "a time with a fraction", mutate: set("issued_at", "2026-12-19T09:00:00.5Z"), want: ErrStatement},
		{name: "capabilities out of order", mutate: set("capabilities", []string{"contain", "report"}), want: ErrStatement},
		{name: "a repeated capability", mutate: set("capabilities", []string{"report", "report"}), want: ErrStatement},
		{name: "an unknown capability", mutate: set("capabilities", []string{"report", "introspect"}), want: ErrStatement},
		{name: "no capabilities", mutate: set("capabilities", []string{}), want: ErrStatement},
		{name: "a policy that is not null", mutate: set("policy", managedEntry("ci", 1)), want: ErrStatement},
		{name: "policies null", mutate: set("policies", nil), want: ErrStatement},
		{name: "policies an object", mutate: set("policies", map[string]any{}), want: ErrStatement},

		{name: "another connector", mutate: set("connector", "conn-2"), want: ErrWrongConnector},
		{name: "another machine", mutate: set("machine_id", "machine-srv-02"), want: ErrWrongMachine},
		{name: "issued 6 minutes ahead", mutate: set("issued_at", "2026-12-19T12:06:00Z"), want: ErrIssuedAhead},
		{name: "expires when it is issued", mutate: set("expires_at", "2026-12-19T09:00:00Z"), want: ErrTimes},

		{name: "33 entries", mutate: entries(many(33)...), want: ErrPolicy},
		{name: "revisions out of order", mutate: entries(ci2, ci1, review1), want: ErrPolicy},
		{name: "scopes out of order", mutate: entries(review1, ci1), want: ErrPolicy},
		{name: "a repeated entry", mutate: entries(ci1, ci1), want: ErrPolicy},
		{name: "an extra key in an entry", mutate: setEntry("note", "x"), want: ErrPolicy},
		{name: "a repeated key in metadata", edit: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"metadata":{`), []byte(`"metadata":{"name":"ci",`), 1)
		}, want: ErrPolicy},
		{name: "a repeated key in an entry", edit: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"head_seq":3,`), []byte(`"head_seq":3,"head_seq":3,`), 1)
		}, want: ErrPolicy},
		{name: "a digest that does not match", mutate: setEntry("digest", strings.Repeat("0", 64)), want: ErrPolicy},
		{name: "an upper-case digest", mutate: setEntry("digest", strings.ToUpper(denyDigest)), want: ErrPolicy},
		{name: "a name that is not the slug", mutate: setDoc("metadata", map[string]any{"name": "review"}), want: ErrPolicy},
		{name: "a scope with no prefix", mutate: setEntry("scope", "ci"), want: ErrPolicy},
		{name: "a slug with another character", mutate: func(m map[string]any) {
			setEntry("scope", "policy:Bad_Name")(m)
			setDoc("metadata", map[string]any{"name": "Bad_Name"})(m)
		}, want: ErrPolicy},
		{name: "a slug that starts with a dot", mutate: func(m map[string]any) {
			setEntry("scope", "policy:.ci")(m)
			setDoc("metadata", map[string]any{"name": ".ci"})(m)
		}, want: ErrPolicy},
		{name: "an empty slug", mutate: setEntry("scope", "policy:"), want: ErrPolicy},
		{name: "revision 0", mutate: setEntry("revision", 0), want: ErrPolicy},
		{name: "a revision past int32", mutate: setEntry("revision", 2147483648), want: ErrPolicy},
		{name: "a revision that is not an integer", mutate: setEntry("revision", 2.5), want: ErrPolicy},
		{name: "a head_seq that is a string", mutate: setEntry("head_seq", "3"), want: ErrPolicy},
		{name: "a head_seq that is null", mutate: setEntry("head_seq", nil), want: ErrPolicy},
		{name: "a negative head_seq", mutate: setEntry("head_seq", -1), want: ErrPolicy},
		{name: "a document that is a string", mutate: setEntry("document", docYAML), want: ErrPolicy},
	}
	for _, top := range []string{"account", "capabilities", "connector", "expires_at", "host", "issued_at", "machine_id", "policies", "policy", "type"} {
		tests = append(tests, check{name: "no " + top, mutate: func(m map[string]any) { delete(m, top) }, want: ErrStatement})
	}
	for _, k := range []string{"digest", "document", "head_seq", "revision", "scope"} {
		tests = append(tests, check{name: "an entry with no " + k, mutate: func(m map[string]any) { delete(entry(m, 1), k) }, want: ErrPolicy})
	}
	tests = append(tests, check{name: "a document with no spec", mutate: func(m map[string]any) {
		delete(entry(m, 1)["document"].(map[string]any), "spec")
	}, want: ErrPolicy})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal([]byte(managedThreePolicies), &m); err != nil {
				t.Fatal(err)
			}
			if tc.mutate != nil {
				tc.mutate(m)
			}
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				b = tc.edit(b)
			}
			sg, rec := s.signBytes(b), s.managedRecord()
			if tc.send != nil {
				sg = tc.send(sg)
			}
			if tc.rec != nil {
				rec = tc.rec(rec)
			}
			_, err = VerifyManagedLease(rec, sg.Statement, sg.Signature, sg.KeyID, managedNow)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want != nil && !errors.Is(err, ErrLeaseInvalid) {
				t.Errorf("%v does not match ErrLeaseInvalid", err)
			}
		})
	}
}

// Neither verifier takes the other's lease.
func TestManagedAndLaptopLeasesAreNotInterchangeable(t *testing.T) {
	s := newSigner(t)
	sg := s.signBytes([]byte(managedNoPolicies))
	if _, err := VerifyLease(s.managedRecord(), sg.Statement, sg.Signature, sg.KeyID, managedNow, nil, nil); !errors.Is(err, ErrStatement) {
		t.Errorf("VerifyLease of a managed lease: err = %v, want %v", err, ErrStatement)
	}
	sg = s.signMap(t, statementMap(policyMap("policy:ci", 1, docObject)))
	if _, err := VerifyManagedLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow); !errors.Is(err, ErrStatement) {
		t.Errorf("VerifyManagedLease of a laptop lease: err = %v, want %v", err, ErrStatement)
	}
}

func TestManagedLeaseSandboxPolicy(t *testing.T) {
	s := newSigner(t)
	l, err := verifyManaged(s, []byte(managedThreePolicies), managedNow)
	if err != nil {
		t.Fatal(err)
	}
	p, err := l.SandboxPolicy("policy:ci", 2, denyDigest)
	if err != nil || p.Scope != "policy:ci" || p.Revision != 2 || p.HeadSeq != 3 || p.Document.Metadata.Name != "ci" {
		t.Fatalf("hit: %+v, %v", p, err)
	}
	for name, q := range map[string]struct {
		scope    string
		revision int64
		digest   string
	}{
		"a wrong revision": {"policy:ci", 3, denyDigest},
		"a wrong digest":   {"policy:ci", 1, strings.Repeat("0", 64)},
		"an unknown scope": {"policy:deploy", 1, denyDigest},
	} {
		if p, err := l.SandboxPolicy(q.scope, q.revision, q.digest); !errors.Is(err, ErrPolicyNotLeased) || p.Scope != "" {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
}

// A policy this build cannot read makes its own entry unusable and nothing
// else: the lease still verifies, still grants what it grants, and the other
// entry is still returned. A policy written for a newer brig arrives so: with
// a new rule in its spec, another apiVersion, or a new key around the spec.
func TestManagedLeaseKeepsALeaseWithAPolicyItCannotLoad(t *testing.T) {
	const spec = `{"egress":{"default":"deny"}}`
	const newerSpec = `{"egress":{"allow":[{"host":"example.com","port":443}],"default":"deny"}}`
	for name, tc := range map[string]struct{ slug, document, spec string }{
		"a new rule in the spec":      {"newer", `{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"newer"},"spec":SPEC}`, newerSpec},
		"another apiVersion":          {"newer", `{"apiVersion":"brig.sh/v1","kind":"Policy","metadata":{"name":"newer"},"spec":SPEC}`, spec},
		"another kind":                {"newer", `{"apiVersion":"brig.sh/v1alpha1","kind":"PolicySet","metadata":{"name":"newer"},"spec":SPEC}`, spec},
		"no kind":                     {"newer", `{"apiVersion":"brig.sh/v1alpha1","metadata":{"name":"newer"},"spec":SPEC}`, spec},
		"a new document key":          {"newer", `{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"newer"},"spec":SPEC,"status":{}}`, spec},
		"a new metadata key":          {"newer", `{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"labels":{},"name":"newer"},"spec":SPEC}`, spec},
		"no name":                     {"newer", `{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{},"spec":SPEC}`, spec},
		"such a name, routes only":    {"on", `{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"on"},"spec":SPEC}`, `{"routes":[]}`},
		"a name YAML reads as a bool": {"on", `{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"on"},"spec":SPEC}`, spec},
	} {
		t.Run(name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(tc.spec))
			digest, scope := hex.EncodeToString(sum[:]), "policy:"+tc.slug
			entry := `{"digest":"` + digest + `","document":` + strings.Replace(tc.document, "SPEC", tc.spec, 1) +
				`,"head_seq":2,"revision":1,"scope":"` + scope + `"}`
			stmt := strings.Replace(managedNoPolicies, `"policies":[]`, `"policies":[`+managedCI1+`,`+entry+`]`, 1)
			l, err := verifyManaged(newSigner(t), []byte(stmt), managedNow)
			if err != nil {
				t.Fatalf("one policy this build cannot read refused the whole lease: %v", err)
			}
			if !l.Grants(CapabilityContain) {
				t.Error("the lease no longer grants contain")
			}
			if _, err := l.SandboxPolicy("policy:ci", 1, denyDigest); err != nil {
				t.Errorf("the other entry: %v", err)
			}
			if p, err := l.SandboxPolicy(scope, 1, digest); !errors.Is(err, ErrPolicyUnreadable) || p.Scope != "" {
				t.Errorf("SandboxPolicy of the unreadable entry = %+v, %v; want ErrPolicyUnreadable", p, err)
			}
		})
	}
}

// A policy name may hold a dot and an underscore, and one that does loads.
func TestManagedLeaseTakesEveryPolicyName(t *testing.T) {
	const spec = `{"egress":{"default":"deny"}}`
	for _, slug := range []string{"team.ci", "web_app", "web.v2", "2ci"} {
		sum := sha256.Sum256([]byte(spec))
		digest := hex.EncodeToString(sum[:])
		entry := `{"digest":"` + digest + `","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"` +
			slug + `"},"spec":` + spec + `},"head_seq":2,"revision":1,"scope":"policy:` + slug + `"}`
		stmt := strings.Replace(managedNoPolicies, `"policies":[]`, `"policies":[`+entry+`]`, 1)
		l, err := verifyManaged(newSigner(t), []byte(stmt), managedNow)
		if err != nil {
			t.Errorf("%s: %v", slug, err)
			continue
		}
		if _, err := l.SandboxPolicy("policy:"+slug, 1, digest); err != nil {
			t.Errorf("SandboxPolicy(%s): %v", slug, err)
		}
	}
}

// A policy with nothing this build enforces is readable: it comes back empty,
// with what was dropped by name.
func TestManagedLeaseReadsAPolicyOfRoutesOnly(t *testing.T) {
	const spec = `{"routes":[]}`
	sum := sha256.Sum256([]byte(spec))
	digest := hex.EncodeToString(sum[:])
	entry := `{"digest":"` + digest + `","document":{"apiVersion":"brig.sh/v1alpha1","kind":"Policy","metadata":{"name":"web"},"spec":` +
		spec + `},"head_seq":2,"revision":1,"scope":"policy:web"}`
	stmt := strings.Replace(managedNoPolicies, `"policies":[]`, `"policies":[`+entry+`]`, 1)
	l, err := verifyManaged(newSigner(t), []byte(stmt), managedNow)
	if err != nil {
		t.Fatal(err)
	}
	p, err := l.SandboxPolicy("policy:web", 1, digest)
	if err != nil || !p.Empty || len(p.Unenforced) != 1 || p.Unenforced[0] != "routes" {
		t.Errorf("SandboxPolicy = empty %v, unenforced %q, %v; want empty, [routes]", p.Empty, p.Unenforced, err)
	}
}
