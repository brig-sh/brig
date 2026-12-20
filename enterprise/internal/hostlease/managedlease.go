// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/internal/policy"
)

// ManagedLeaseType is the type of the lease the Control Room gives a managed
// host, a server enrolled with a one-time token.
const ManagedLeaseType = "brig.managed-host-lease/v0"

// CapabilityManage is a capability only a managed lease grants. What it lets
// the host do is decided by the code that acts on it, not here.
const CapabilityManage = "manage"

// managedCapabilities are what a managed lease may grant, in the order it lists them.
var managedCapabilities = []string{CapabilityReport, CapabilityContain, CapabilityManage}

// MaxManagedPolicies is the most policies a managed lease may carry.
const MaxManagedPolicies = 32

// ErrPolicyNotLeased is the error of SandboxPolicy for a scope, revision and
// digest that the lease does not carry together. It matches ErrLeaseInvalid,
// as every refusal of this file does, and is told apart from a lease that did
// not verify with errors.Is(err, ErrPolicyNotLeased).
var ErrPolicyNotLeased = newVerifyError("the lease does not carry that revision of the policy")

// ErrPolicyUnreadable is the error of SandboxPolicy for an entry the lease
// carries, signed and with the right digest, whose spec this build cannot load.
var ErrPolicyUnreadable = newVerifyError("this brig cannot load that revision of the policy; a newer brig may")

// ManagedLease is a managed lease that VerifyManagedLease checked. It keeps the
// signed bytes, as Lease does, so the lease can be stored beside a sandbox and
// verified again from them.
type ManagedLease struct {
	Signed

	Account   string
	Connector string
	Host      string
	MachineID string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// Capabilities are what the lease grants, a non-empty subsequence of
	// CapabilityReport, CapabilityContain and CapabilityManage in that order.
	Capabilities []string

	// policies are the policies the host may put on a sandbox, ordered by
	// scope, then revision. SandboxPolicy is the one way to them: a caller that
	// ranged over the list could bind an entry this build could not load, whose
	// Document is empty, and run a sandbox with no rules.
	policies []ManagedPolicy
}

// Expired reports whether the lease is past its expiry at now. VerifyManagedLease
// accepts an expired lease: whether it is still good enough is the caller's
// question, as for Lease.
func (l ManagedLease) Expired(now time.Time) bool { return !now.Before(l.ExpiresAt) }

// Grants reports whether the lease grants the named capability.
func (l ManagedLease) Grants(capability string) bool {
	return slices.Contains(l.Capabilities, capability)
}

// ManagedPolicy is one revision of a policy a managed lease carries.
//
// It has no head_seq floor, unlike the policy of a laptop lease. A sandbox is
// created for one scope, revision and digest, and SandboxPolicy returns that
// entry or none: an older revision is never used in its place, so there is
// nothing for a floor to stop.
type ManagedPolicy struct {
	Scope    string
	Revision int64
	// Digest is the lower-case hex SHA-256 of Spec, checked.
	Digest  string
	HeadSeq int64
	// Spec is document.spec exactly as the statement holds it, the bytes the
	// digest is over.
	Spec json.RawMessage
	// Document, Unenforced and Empty are as in LeasePolicy. Whether the policy
	// is fit for a sandbox is decided where the sandbox boots, not here.
	Document   policy.Policy
	Unenforced []string
	Empty      bool

	// unreadable is set when this build could not load Spec.
	unreadable bool
}

// SandboxPolicy returns the entry of the lease with this scope and revision,
// when its digest is digest, and ErrPolicyNotLeased otherwise. An entry whose
// spec this build cannot load is ErrPolicyUnreadable. It never falls back to
// another revision or to any other policy of the host: a sandbox runs under
// the revision it was created for, or not at all. The result shares memory
// with the lease and is for reading only.
func (l ManagedLease) SandboxPolicy(scope string, revision int64, digest string) (ManagedPolicy, error) {
	for _, p := range l.policies {
		if p.Scope == scope && p.Revision == revision && p.Digest == digest {
			if p.unreadable {
				return ManagedPolicy{}, ErrPolicyUnreadable
			}
			return p, nil
		}
	}
	return ManagedPolicy{}, ErrPolicyNotLeased
}

// VerifyManagedLease checks a managed lease against the host record, in this
// order, and stops at the first failure:
//
//  1. the record pinned a mldsa87-ecdsa-p384 key (ErrSigningAlgorithm); keyID
//     is the pinned key id, and both halves of the composite signature verify
//     over the statement bytes exactly as received (ErrKeyID, ErrSignature)
//  2. the bytes are one JSON object of type ManagedLeaseType with exactly the
//     keys of the format, each once and of its type: non-empty account,
//     connector, host and machine_id, a lower-case host, times in RFC 3339
//     UTC to the second, capabilities a non-empty ordered subsequence of
//     report, contain and manage, policy null and policies an array
//     (ErrStatement)
//  3. connector is the record's connector id (ErrWrongConnector)
//  4. machine_id is the record's machine id (ErrWrongMachine)
//  5. issued_at is no later than now plus ClockAllowance (ErrIssuedAhead)
//  6. expires_at is after issued_at (ErrTimes)
//  7. policies holds at most MaxManagedPolicies entries, strictly ordered by
//     scope, then revision, and every entry is valid, its digest that of its
//     document.spec as signed (ErrPolicy)
//
// One bad entry refuses the whole lease: a signed lease that contradicts
// itself is not one to act on in part. An entry that is sound but whose spec
// this build cannot load is not that: it is kept, and SandboxPolicy refuses it.
// Otherwise one policy written for a newer brig would cost the host its whole
// lease, and with it the right to be told to stop a sandbox.
//
// An expired lease is valid, as for VerifyLease; ask Expired. Every error
// matches ErrLeaseInvalid.
func VerifyManagedLease(rec HostRecord, statement, signature []byte, keyID string, now time.Time) (ManagedLease, error) {
	if rec.Algorithm() != compsig.Algorithm {
		return ManagedLease{}, ErrSigningAlgorithm
	}
	if rec.SigningKeyID == "" || keyID != rec.SigningKeyID {
		return ManagedLease{}, ErrKeyID
	}
	if len(rec.SigningPublicKey) != compsig.PublicKeySize ||
		len(signature) < compsig.MinSignatureSize || len(signature) > compsig.MaxSignatureSize {
		return ManagedLease{}, ErrSignature
	}
	pk, err := compsig.ParsePublicKey(rec.SigningPublicKey)
	if err != nil || !pk.Verify(statement, signature) {
		return ManagedLease{}, ErrSignature
	}

	top, ok := exactObject(statement, "account", "capabilities", "connector", "expires_at",
		"host", "issued_at", "machine_id", "policies", "policy", "type")
	if !ok {
		return ManagedLease{}, ErrStatement
	}
	var typ string
	l := ManagedLease{Signed: Signed{Statement: bytes.Clone(statement), Signature: bytes.Clone(signature), KeyID: keyID}}
	if !nonEmptyString(top["type"], &typ) || typ != ManagedLeaseType ||
		!nonEmptyString(top["account"], &l.Account) || !nonEmptyString(top["connector"], &l.Connector) ||
		!nonEmptyString(top["host"], &l.Host) || l.Host != strings.ToLower(l.Host) ||
		!nonEmptyString(top["machine_id"], &l.MachineID) ||
		!leaseTime(top["issued_at"], &l.IssuedAt) || !leaseTime(top["expires_at"], &l.ExpiresAt) ||
		string(top["policy"]) != "null" {
		return ManagedLease{}, ErrStatement
	}
	if json.Unmarshal(top["capabilities"], &l.Capabilities) != nil || !orderedCapabilities(l.Capabilities) {
		return ManagedLease{}, ErrStatement
	}
	var entries []json.RawMessage
	if !bytes.HasPrefix(top["policies"], []byte("[")) || json.Unmarshal(top["policies"], &entries) != nil {
		return ManagedLease{}, ErrStatement
	}
	if l.Connector != rec.ConnectorID {
		return ManagedLease{}, ErrWrongConnector
	}
	if err := CheckMachine(rec.MachineID, l.MachineID); err != nil {
		return ManagedLease{}, err
	}
	if l.IssuedAt.After(now.Add(ClockAllowance)) {
		return ManagedLease{}, ErrIssuedAhead
	}
	if !l.ExpiresAt.After(l.IssuedAt) {
		return ManagedLease{}, ErrTimes
	}
	if len(entries) > MaxManagedPolicies {
		return ManagedLease{}, ErrPolicy
	}
	l.policies = make([]ManagedPolicy, 0, len(entries))
	for i, raw := range entries {
		p, err := parseManagedPolicy(raw)
		if err != nil {
			return ManagedLease{}, err
		}
		if i > 0 {
			prev := l.policies[i-1]
			if p.Scope < prev.Scope || (p.Scope == prev.Scope && p.Revision <= prev.Revision) {
				return ManagedLease{}, ErrPolicy
			}
		}
		l.policies = append(l.policies, p)
	}
	return l, nil
}

// parseManagedPolicy reads one entry of policies. The digest is checked over
// document.spec exactly as the statement holds it: the bytes are never
// re-encoded before they are hashed, so a spec whose keys are in another order
// or spaced otherwise hashes as it stands.
func parseManagedPolicy(raw []byte) (ManagedPolicy, error) {
	e, ok := exactObject(raw, "digest", "document", "head_seq", "revision", "scope")
	if !ok {
		return ManagedPolicy{}, ErrPolicy
	}
	var p ManagedPolicy
	if !nonEmptyString(e["scope"], &p.Scope) || !nonEmptyString(e["digest"], &p.Digest) ||
		json.Unmarshal(e["revision"], &p.Revision) != nil || json.Unmarshal(e["head_seq"], &p.HeadSeq) != nil ||
		string(e["head_seq"]) == "null" || p.HeadSeq < 0 {
		return ManagedPolicy{}, ErrPolicy
	}
	slug, ok := strings.CutPrefix(p.Scope, policyScope)
	if !ok || !slugShape(slug) || p.Revision < 1 || p.Revision > 2147483647 {
		return ManagedPolicy{}, ErrPolicy
	}
	doc, ok := uniqueObject(e["document"])
	if !ok || doc["spec"] == nil {
		return ManagedPolicy{}, ErrPolicy
	}
	p.Spec = doc["spec"]
	// The hex encoding is lower case, so an equal digest is also 64 lower-case
	// hex characters, and one in upper case is refused.
	sum := sha256.Sum256(p.Spec)
	if hex.EncodeToString(sum[:]) != p.Digest {
		return ManagedPolicy{}, ErrPolicy
	}
	// What follows is whether this build can read the document, not whether the
	// signer contradicts itself: another apiVersion or a new key is how a
	// policy written for a newer brig arrives, and costs the host that policy
	// alone. A name that is not the scope's is a contradiction.
	meta, ok := uniqueObject(doc["metadata"])
	if !ok && bytes.HasPrefix(doc["metadata"], []byte("{")) {
		return ManagedPolicy{}, ErrPolicy // a key twice
	}
	var apiVersion, kind, name string
	if nonEmptyString(meta["name"], &name) && name != slug {
		return ManagedPolicy{}, ErrPolicy
	}
	// CheckName is called here because the loader does not reach its own call
	// for a spec with nothing this build enforces.
	p.unreadable = len(doc) != 4 || len(meta) != 1 || name == "" || v1alpha1.CheckName(slug) != nil ||
		!nonEmptyString(doc["apiVersion"], &apiVersion) || apiVersion != v1alpha1.APIVersion ||
		!nonEmptyString(doc["kind"], &kind) || kind != v1alpha1.Kind
	if p.unreadable {
		return p, nil
	}
	var err error
	if p.Document, p.Unenforced, p.Empty, err = parseDocument(e["document"]); err != nil {
		p.Document, p.Unenforced, p.Empty, p.unreadable = policy.Policy{}, nil, false, true
	}
	return p, nil
}

// slugShape reports whether s holds only what a policy name may: lower-case
// letters and digits, and after the first character dots, dashes and
// underscores. Whether this build's loader takes the name is a separate
// question: it refuses on and 2025, which YAML reads as other types.
func slugShape(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '-' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return s != ""
}

// exactObject is uniqueObject for an object whose keys are exactly keys.
func exactObject(raw []byte, keys ...string) (map[string]json.RawMessage, bool) {
	m, ok := uniqueObject(raw)
	for _, k := range keys {
		_, has := m[k]
		ok = ok && has
	}
	return m, ok && len(m) == len(keys)
}

// uniqueObject reads raw as one JSON object with each key once and nothing
// after it, and returns each value as its bytes stand. The decoder of
// encoding/json keeps the last of two equal keys, and matches a struct field
// whatever its case, so the keys are read one by one: a repeated key is
// refused, and a key in another case is another key, which exactObject refuses.
func uniqueObject(raw []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		k, _ := t.(string)
		if _, dup := out[k]; err != nil || dup {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		out[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return out, true
}

// nonEmptyString decodes raw, a JSON string that is not empty, into s.
func nonEmptyString(raw json.RawMessage, s *string) bool {
	return bytes.HasPrefix(raw, []byte(`"`)) && json.Unmarshal(raw, s) == nil && *s != ""
}

// leaseTime decodes raw, a time in RFC 3339 UTC to the whole second, into t.
// Another offset or a fraction is refused, so one instant has one spelling.
func leaseTime(raw json.RawMessage, t *time.Time) bool {
	var s string
	if !nonEmptyString(raw, &s) {
		return false
	}
	v, err := time.Parse(time.RFC3339, s)
	if err != nil || v.UTC().Format(time.RFC3339) != s {
		return false
	}
	*t = v.UTC()
	return true
}

// orderedCapabilities reports whether caps is a non-empty subsequence of
// managedCapabilities, in its order, with no repeat. Unlike a laptop lease, a
// capability this build does not know refuses the lease: the managed format
// fixes the names, so another one is a statement this build cannot read.
func orderedCapabilities(caps []string) bool {
	next := 0
	for _, c := range caps {
		i := slices.Index(managedCapabilities, c)
		if i < next {
			return false
		}
		next = i + 1
	}
	return len(caps) > 0
}
