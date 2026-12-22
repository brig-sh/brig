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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/internal/egress"
	"github.com/brig-sh/brig/internal/policy"
)

// LeaseType is the value of the type field of a lease statement.
const LeaseType = "brig.host-lease/v0"

// The capabilities a lease may grant this host. A lease carries any subset of
// them in its capabilities array; one absent is not granted, and an empty or
// missing array grants nothing.
const (
	// CapabilityReport lets the host report to the deployment.
	CapabilityReport = "report"
	// CapabilityContain lets the host act on a contain command, such as killing
	// a sandbox or revoking its credentials.
	CapabilityContain = "contain"
	// CapabilityIntrospect lets the host install the introspection bundle the
	// deployment describes and report what its warden sees. A host acts on it
	// only when its person accepted the contain question at login.
	CapabilityIntrospect = "introspect"
)

// ClockAllowance is how far in the future of this host's clock a lease may be
// issued. It covers a clock that runs behind the server's, and nothing more.
const ClockAllowance = 5 * time.Minute

// Signed is a lease as the server sent it: the statement bytes exactly as
// signed, the signature over them, and the id of the key that made it. Nothing
// in it is trusted until VerifyLease has checked it against the host record.
type Signed struct {
	Statement []byte
	Signature []byte
	KeyID     string
}

// Lease is a signed statement of the server about this host. FetchLease returns
// it with only Signed set. VerifyLease returns it with every field set, and a
// Lease from VerifyLease is the only kind that is acted on.
type Lease struct {
	Signed

	Account   string
	Connector string
	Host      string
	MachineID string
	User      string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// Policy is the policy this host is bound to, or nil for a lease that
	// carries none.
	Policy *LeasePolicy
	// Capabilities are what the lease grants this host, a subset of
	// CapabilityReport, CapabilityContain and CapabilityIntrospect in the order
	// the statement lists them, with each kept only once. A capability a newer deployment may add
	// that this build does not know is dropped, not a failed lease. Absent or
	// empty grants nothing.
	Capabilities []string
	// Relaxation is the relaxation of the policy's egress the deployment
	// granted this host, or nil when none is active. A lease with one always
	// has a Policy.
	Relaxation *Relaxation
}

// Relaxation is a relaxed egress section a lease carries beside its policy.
// The policy stays the base: the relaxation is put in force on a sandbox
// until NotAfter through a swap whose deadline the enforcer holds, so the
// base comes back without the host agent or the network.
type Relaxation struct {
	// ID is the deployment's id of the relaxation, carried into the run
	// journal and the relaxation report lines.
	ID string
	// Digest is "sha256:" and the hex SHA-256 of the egress bytes exactly as
	// the statement holds them. VerifyLease checked it.
	Digest string
	// NotAfter is when the relaxation ends. It may be later than the lease's
	// expiry, since the host renews the lease while it lasts.
	NotAfter time.Time
	// Egress is the whole relaxed egress section, parsed with the loader the
	// base policy is parsed with.
	Egress policy.Egress
	// Routes are the digests of the Brigfile routes that may apply on this
	// host until NotAfter, sorted. A digest names a route the Brigfile
	// already declares (see wrap.RouteRow) and holds nothing of it, so a
	// lease still carries no route. Nil when it approves none.
	Routes []string
	// MCPTools are the tools added to the lease's nofire server until
	// NotAfter, sorted. Nil when it adds none.
	MCPTools []string
}

// Active reports whether the relaxation is in force at now.
func (r *Relaxation) Active(now time.Time) bool { return r != nil && now.Before(r.NotAfter) }

// Same reports whether r and o are the same relaxation, deadline included,
// so a renewal that carries it again applies nothing.
func (r *Relaxation) Same(o *Relaxation) bool {
	if r == nil || o == nil {
		return r == o
	}
	return r.ID == o.ID && r.Digest == o.Digest && r.NotAfter.Equal(o.NotAfter)
}

// ActiveRelaxation is the relaxation of the lease when it is in force at now,
// and nil otherwise. A policy that binds nothing has no egress to relax, so a
// relaxation beside it is not put in force either.
func (l Lease) ActiveRelaxation(now time.Time) *Relaxation {
	if l.Policy == nil || l.Policy.Empty || !l.Relaxation.Active(now) {
		return nil
	}
	return l.Relaxation
}

// Expired reports whether the lease is past its expiry at now.
func (l Lease) Expired(now time.Time) bool { return !now.Before(l.ExpiresAt) }

// Grants reports whether the lease grants the named capability.
func (l Lease) Grants(capability string) bool {
	for _, c := range l.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

// LeasePolicy is the policy a lease binds this host to.
type LeasePolicy struct {
	Scope    string
	Revision int64
	// Digest is the digest the deployment sent beside the document. It is
	// required and kept for display and audit. This build does not check it
	// against the document: how the deployment computes it is not defined here.
	Digest  string
	HeadSeq int64
	// Document is the policy, parsed. Fields of a rule kind this build does
	// not enforce are dropped from it and named in Unenforced. It holds
	// egress, MCP servers of a preset in leasePresets, or both, and never a
	// route, a credential or an upstream.
	Document policy.Policy
	// Unenforced names what of the document this build does not enforce on a
	// host, sorted: unknown keys under spec, unknown top-level keys, and
	// each mcp entry a lease may not carry, as mcp[<index>] (<why>).
	Unenforced []string
	// Empty is true when nothing was left of the spec to enforce, as when it
	// held only routes, or only mcp entries a lease may not carry. Such a
	// policy binds nothing and the local policies stay as they are, as for a
	// lease with no policy. It still holds its scope and head_seq, so the
	// floor and the status see it.
	Empty bool
}

// Origin is the name the plan shows for the policy of a lease.
func (p LeasePolicy) Origin() string {
	return "lease:" + p.Scope + "@" + strconv.FormatInt(p.Revision, 10)
}

// Floors is the highest head_seq this host has accepted, by policy scope, for
// one deployment.
type Floors map[string]int64

// FloorIssued is, by policy scope, the issued_at of the newest lease this host
// accepted at the scope's head_seq floor, for one deployment. A scope with
// none has the zero time. The deployment may end a relaxation without raising
// head_seq, so the floor alone lets an earlier lease of the same head_seq,
// one that still carries the ended relaxation, verify again.
type FloorIssued map[string]time.Time

// ErrLeaseInvalid is what every verification failure matches with errors.Is.
// A caller that must tell a bad lease from an outage tests for it.
var ErrLeaseInvalid = errors.New("the lease did not verify")

// verifyError is one verification failure. It matches ErrLeaseInvalid and
// itself. Its text names the check, never a key, a signature or the statement.
type verifyError struct{ msg string }

func (e *verifyError) Error() string        { return e.msg }
func (e *verifyError) Is(target error) bool { return target == ErrLeaseInvalid }

func newVerifyError(msg string) error { return &verifyError{msg} }

// The checks of VerifyLease, in the order it makes them.
var (
	ErrSigningAlgorithm = newVerifyError("this host is pinned to a signing algorithm this Brig does not accept. Run `brig logout`, then `brig login`")
	ErrKeyID            = newVerifyError("the lease names a signing key this host did not pin")
	ErrSignature        = newVerifyError("the lease signature does not match the pinned signing key")
	ErrStatement        = newVerifyError("the lease statement is not a valid host lease")
	ErrWrongConnector   = newVerifyError("the lease is for another host enrollment")
	ErrWrongMachine     = newVerifyError("the lease is for another machine")
	ErrIssuedAhead      = newVerifyError("the lease was issued in the future of this machine's clock")
	ErrTimes            = newVerifyError("the lease times are not valid")
	ErrPolicy           = newVerifyError("the policy in the lease is not valid")
	ErrOlderLease       = newVerifyError("the lease is older than one this host already accepted")
)

// statement is the signed JSON. Unknown fields are refused.
type statement struct {
	Type         string          `json:"type"`
	Account      string          `json:"account"`
	Connector    string          `json:"connector"`
	Host         string          `json:"host"`
	MachineID    string          `json:"machine_id"`
	User         string          `json:"user"`
	IssuedAt     time.Time       `json:"issued_at"`
	ExpiresAt    time.Time       `json:"expires_at"`
	Policy       json.RawMessage `json:"policy"`
	Capabilities []string        `json:"capabilities"`
	Relaxation   json.RawMessage `json:"relaxation"`
}

// statementRelaxation is the relaxation block. Egress stays raw: its digest
// is over the bytes as signed, never over a re-encoding. Unknown fields are
// refused, as at the top level: a field an older host ignored could narrow
// what the deployment meant to relax.
//
// Routes, MCPTools and ExtrasDigest stay raw so that one that is present and
// null or empty is told from one that is not there: a deployment leaves out a
// list with nothing in it.
type statementRelaxation struct {
	ID           string          `json:"id"`
	Digest       string          `json:"digest"`
	NotAfter     time.Time       `json:"not_after"`
	Egress       json.RawMessage `json:"egress"`
	Routes       json.RawMessage `json:"routes"`
	MCPTools     json.RawMessage `json:"mcp_tools"`
	ExtrasDigest json.RawMessage `json:"extras_digest"`
}

type statementPolicy struct {
	Scope    string          `json:"scope"`
	Revision *int64          `json:"revision"`
	Digest   string          `json:"digest"`
	HeadSeq  *int64          `json:"head_seq"`
	Document json.RawMessage `json:"document"`
}

// VerifyLease checks a lease against the host record, in this order, and stops
// at the first failure:
//
//  1. the record pinned a mldsa87-ecdsa-p384 key, not ed25519 and not
//     a record with no algorithm (ErrSigningAlgorithm); keyID is the pinned
//     key id, and both halves of the composite signature verify over the
//     statement bytes exactly as received, with the pinned public key
//     (ErrKeyID, ErrSignature)
//  2. the bytes are JSON of type LeaseType with no unknown top-level field
//     (ErrStatement)
//  3. connector is the record's connector id (ErrWrongConnector)
//  4. machine_id is the record's machine id (ErrWrongMachine)
//  5. issued_at is no later than now plus ClockAllowance (ErrIssuedAhead)
//  6. expires_at is after issued_at (ErrTimes)
//  7. a policy has a scope, a revision, a digest and a document that parses,
//     and a head_seq not below the floor of its scope (ErrPolicy, ErrOlderLease)
//  8. a relaxation comes with a policy, has an id, a not_after no later than
//     issued_at plus egress.MaxSwapSpan, and an egress whose digest is that of
//     its bytes as signed, and the egress parses as an egress section of a
//     policy; its routes and its mcp_tools, when it has them, are sorted
//     lists of digests and of tool names, and match its extras_digest
//     (ErrPolicy)
//  9. a lease that carries a relaxation, at the head_seq floor of its scope,
//     was issued no earlier than the issued_at kept for that floor
//     (ErrOlderLease); a lease with no relaxation is not held to it, since
//     replaying one can only take a relaxation away
//
// An expired lease is valid: expiry is a fact the caller reports, not a
// failure. The bytes are never re-encoded before the signature is checked.
// Every error matches ErrLeaseInvalid.
func VerifyLease(rec HostRecord, statementBytes, signature []byte, keyID string, now time.Time, floors Floors, issued FloorIssued) (Lease, error) {
	// A record pinned to ed25519 verifies nothing: the deployment no longer
	// signs with that key, so whatever verifies with it is not from the
	// deployment of today.
	if rec.Algorithm() != compsig.Algorithm {
		return Lease{}, ErrSigningAlgorithm
	}
	if rec.SigningKeyID == "" || keyID != rec.SigningKeyID {
		return Lease{}, ErrKeyID
	}
	if len(rec.SigningPublicKey) != compsig.PublicKeySize ||
		len(signature) < compsig.MinSignatureSize || len(signature) > compsig.MaxSignatureSize {
		return Lease{}, ErrSignature
	}
	pk, err := compsig.ParsePublicKey(rec.SigningPublicKey)
	if err != nil || !pk.Verify(statementBytes, signature) {
		return Lease{}, ErrSignature
	}

	var st statement
	dec := json.NewDecoder(bytes.NewReader(statementBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || st.Type != LeaseType {
		return Lease{}, ErrStatement
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Lease{}, ErrStatement
	}
	if st.Connector == "" || st.Connector != rec.ConnectorID {
		return Lease{}, ErrWrongConnector
	}
	if err := CheckMachine(rec.MachineID, st.MachineID); err != nil {
		return Lease{}, err
	}
	if st.IssuedAt.IsZero() || st.ExpiresAt.IsZero() {
		return Lease{}, ErrTimes
	}
	if st.IssuedAt.After(now.Add(ClockAllowance)) {
		return Lease{}, ErrIssuedAhead
	}
	if !st.ExpiresAt.After(st.IssuedAt) {
		return Lease{}, ErrTimes
	}

	l := Lease{
		Signed:       Signed{Statement: append([]byte(nil), statementBytes...), Signature: append([]byte(nil), signature...), KeyID: keyID},
		Account:      st.Account,
		Connector:    st.Connector,
		Host:         st.Host,
		MachineID:    st.MachineID,
		User:         st.User,
		IssuedAt:     st.IssuedAt.UTC(),
		ExpiresAt:    st.ExpiresAt.UTC(),
		Capabilities: knownCapabilities(st.Capabilities),
	}
	raw := bytes.TrimSpace(st.Policy)
	relaxed := !absent(st.Relaxation)
	if absent(raw) {
		if relaxed {
			// A relaxation is of a base policy's egress; with no base there
			// is nothing it relaxes and nothing to revert to.
			return Lease{}, ErrPolicy
		}
		return l, nil
	}
	p, err := parseLeasePolicy(raw)
	if err != nil {
		return Lease{}, err
	}
	if floor, ok := floors[p.Scope]; ok && p.HeadSeq < floor {
		return Lease{}, ErrOlderLease
	}
	l.Policy = p
	if relaxed {
		if l.Relaxation, err = parseRelaxation(st.Relaxation, p, l.IssuedAt); err != nil {
			return Lease{}, err
		}
		if floor, ok := floors[p.Scope]; ok && p.HeadSeq == floor && l.IssuedAt.Before(issued[p.Scope]) {
			// An earlier lease of the floor's head_seq, replayed: the newer one
			// this host accepted may have dropped the relaxation it carries.
			return Lease{}, ErrOlderLease
		}
	}
	return l, nil
}

// absent reports whether a member of the statement is missing or null.
func absent(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || bytes.Equal(raw, []byte("null"))
}

// relaxationDigestPrefix is the algorithm prefix of a relaxation's digest.
const relaxationDigestPrefix = "sha256:"

// parseRelaxation reads the relaxation block of a lease whose base policy is
// base. The digest is checked over the egress bytes exactly as they are in
// the signed statement: json.RawMessage keeps them as they came. The egress
// is parsed as the spec of a policy named as the base, with the same loader,
// so an egress section this build would refuse on its own is refused here
// too: an unknown field, a default other than allow or deny, a rule without
// exactly one of host and cidr, a CIDR that does not parse. The
// document carries no routes, so the checks that read the routes beside the
// egress (that a passthrough route's upstream is not also allowed, see
// refuseOwnAllow in internal/policy) have nothing to check and pass.
//
// A not_after later than issuedAt plus egress.MaxSwapSpan is refused too: the
// enforcer refuses a swap whose deadline is that far away, with an error that
// may pass, so the agent would ask again every step until not_after. The
// whole lease is refused, as for any other malformed relaxation.
func parseRelaxation(raw json.RawMessage, base *LeasePolicy, issuedAt time.Time) (*Relaxation, error) {
	var sr statementRelaxation
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sr); err != nil {
		return nil, ErrPolicy
	}
	if sr.ID == "" || sr.NotAfter.IsZero() || absent(sr.Egress) {
		return nil, ErrPolicy
	}
	if sr.NotAfter.After(issuedAt.Add(egress.MaxSwapSpan)) {
		return nil, ErrPolicy
	}
	sum := sha256.Sum256(sr.Egress)
	if sr.Digest != relaxationDigestPrefix+hex.EncodeToString(sum[:]) {
		return nil, ErrPolicy
	}
	routes, tools, err := parseExtras(sr)
	if err != nil {
		return nil, err
	}
	name := base.Document.Metadata.Name
	if name == "" {
		name, _ = strings.CutPrefix(base.Scope, policyScope)
	}
	doc, err := json.Marshal(map[string]any{
		"apiVersion": v1alpha1.APIVersion,
		"kind":       v1alpha1.Kind,
		"metadata":   map[string]string{"name": name},
		"spec":       map[string]json.RawMessage{"egress": sr.Egress},
	})
	if err != nil {
		return nil, ErrPolicy
	}
	p, err := policy.Parse(doc)
	if err != nil || p.Spec.Egress == nil {
		return nil, ErrPolicy
	}
	return &Relaxation{ID: sr.ID, Digest: sr.Digest, NotAfter: sr.NotAfter.UTC(), Egress: *p.Spec.Egress,
		Routes: routes, MCPTools: tools}, nil
}

// routeDigest is the form of an entry of a relaxation's routes, and toolName
// that of an entry of its mcp_tools. A tool name has no "*" in it, so a
// relaxation cannot open every tool of the server.
var (
	routeDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	toolName    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// ValidToolName reports whether name can be asked for as a tool of a
// relaxation.
func ValidToolName(name string) bool { return toolName.MatchString(name) }

// parseExtras reads the routes and the mcp_tools of a relaxation block, and
// checks them against its extras_digest. That digest is over the canonical
// JSON of the two lists, not over bytes of the statement: they are two members
// of the block and not one. The digest of the egress does not cover them, so
// a block with a list and no extras_digest is refused, and so is one with an
// extras_digest and no list.
func parseExtras(sr statementRelaxation) (routes, tools []string, err error) {
	if sr.Routes == nil && sr.MCPTools == nil {
		if sr.ExtrasDigest != nil {
			return nil, nil, ErrPolicy
		}
		return nil, nil, nil
	}
	if routes, err = sortedList(sr.Routes, routeDigest); err != nil {
		return nil, nil, err
	}
	if tools, err = sortedList(sr.MCPTools, toolName); err != nil {
		return nil, nil, err
	}
	// The keys are declared in the order they sort in, and no entry the two
	// patterns take has a character encoding/json escapes.
	canonical, err := json.Marshal(struct {
		MCPTools []string `json:"mcp_tools,omitempty"`
		Routes   []string `json:"routes,omitempty"`
	}{tools, routes})
	if err != nil {
		return nil, nil, ErrPolicy
	}
	var digest string
	sum := sha256.Sum256(canonical)
	if json.Unmarshal(sr.ExtrasDigest, &digest) != nil || digest != relaxationDigestPrefix+hex.EncodeToString(sum[:]) {
		return nil, nil, ErrPolicy
	}
	return routes, tools, nil
}

// sortedList is raw as a list of strings that each match form, or nil when
// raw is not there. A list that is null, empty, out of order or holds an
// entry twice is refused: the deployment sends none, so it is not from one
// this build knows.
func sortedList(raw json.RawMessage, form *regexp.Regexp) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || len(list) == 0 {
		return nil, ErrPolicy
	}
	for i, v := range list {
		if !form.MatchString(v) || (i > 0 && list[i-1] >= v) {
			return nil, ErrPolicy
		}
	}
	return list, nil
}

// CheckMachine is the machine check on its own: want, the machine id a record
// or a lease carries, must be got, the id of the machine that is running. A
// caller compares a record to a fresh MachineID() read with it. Neither side
// may be empty.
func CheckMachine(want, got string) error {
	if want == "" || got == "" || want != got {
		return ErrWrongMachine
	}
	return nil
}

// knownCapabilities keeps the capabilities this build knows, in the order the
// statement lists them and each only once. A value this build does not know is
// dropped: a newer deployment may grant a capability an older host cannot act
// on, and that is not a reason to refuse the lease.
func knownCapabilities(raw []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range raw {
		if c != CapabilityReport && c != CapabilityContain && c != CapabilityIntrospect {
			continue
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

func parseLeasePolicy(raw []byte) (*LeasePolicy, error) {
	var sp statementPolicy
	if err := json.Unmarshal(raw, &sp); err != nil {
		return nil, ErrPolicy
	}
	if sp.Scope == "" || sp.Revision == nil || *sp.Revision < 0 || sp.Digest == "" || sp.HeadSeq == nil || *sp.HeadSeq < 0 {
		return nil, ErrPolicy
	}
	text, ok := documentText(sp.Document)
	if !ok {
		return nil, ErrPolicy
	}
	if text, ok = specEnvelope(sp.Scope, text); !ok {
		return nil, ErrPolicy
	}
	doc, unenforced, empty, err := parseDocument(text)
	if err != nil {
		return nil, ErrPolicy
	}
	return &LeasePolicy{Scope: sp.Scope, Revision: *sp.Revision, Digest: sp.Digest, HeadSeq: *sp.HeadSeq,
		Document: doc, Unenforced: unenforced, Empty: empty}, nil
}

// documentText is the policy document as text, whether the statement carries
// it as a JSON string of YAML or JSON, or as a JSON object.
func documentText(raw json.RawMessage) ([]byte, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, false
	}
	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil || strings.TrimSpace(s) == "" {
			return nil, false
		}
		return []byte(s), true
	case '{':
		return raw, true
	}
	return nil, false
}

// policyScope is the prefix of the scope of a lease policy that names one
// policy of the deployment.
const policyScope = "policy:"

// specEnvelope is the document of a lease policy in the envelope the loader
// reads. A deployment stores a policy as its spec and may send it that way: the
// keys of spec at the top of the document, with no apiVersion, kind or
// metadata. The scope of such a policy names it, so the spec is put in a Policy
// of that name, and from there it is parsed as any other document. A document
// with any envelope key, an empty one, or one under a scope that names no
// policy is returned as it came, and the loader decides it as before: a mix of
// kind and a top-level egress is still refused, not guessed at. A name that is
// not a valid policy name is refused by the loader when anything of the spec is
// enforced here; a spec with nothing enforced binds nothing, whatever its name.
// A key that is no spec key, a mistyped one included, is dropped and named like
// any key this build does not enforce, so such a lease binds nothing where it
// was refused before. It returns false only when the envelope cannot be built.
func specEnvelope(scope string, text []byte) ([]byte, bool) {
	name, ok := strings.CutPrefix(scope, policyScope)
	if !ok {
		return text, true
	}
	var top map[string]json.RawMessage
	if err := v1alpha1.UnmarshalStrict(text, &top); err != nil || len(top) == 0 {
		return text, true
	}
	for k := range top {
		if documentKeys[k] {
			return text, true
		}
	}
	b, err := json.Marshal(map[string]any{
		"apiVersion": v1alpha1.APIVersion,
		"kind":       v1alpha1.Kind,
		"metadata":   map[string]string{"name": name},
		"spec":       top,
	})
	if err != nil {
		return nil, false
	}
	return b, true
}

// enforcedSpec are the keys of a policy's spec that a host takes from a lease:
// egress, and mcp for the entries leaseMCP keeps. The lease owns the egress of
// the run and each MCP preset it names; the person's own routes and other MCP
// servers stay as they are (see wrap.PolicySource). Routes are left out on
// purpose: a route carries a credential, and the guest gets only the
// credentials the person names for it. A repository policy's routes are held
// to rules (internal/brigfile), and a lease route has none yet, so a route in
// a lease policy would bind a host secret to an upstream the person never
// named. It is dropped and reported as not enforced.
var enforcedSpec = map[string]bool{"egress": true, "mcp": true}

// leasePresets are the MCP presets a lease may name. The list is fixed here
// and is not the list of presets brig ships: a preset decides where a
// credential goes, and the one a lease server gets is the person's own
// sign-in to the deployment that signed the lease. A preset brig ships later
// is not a lease's to name until it is added here on purpose.
var leasePresets = map[v1alpha1.MCPPreset]bool{v1alpha1.MCPPresetNofire: true}

// leaseMCPKeys are the keys of an mcp entry a lease may set, spelled exactly.
// The loader matches a key in any case, so a key is compared here as written:
// "URL" is not one of them.
var leaseMCPKeys = map[string]bool{"name": true, "preset": true, "tools": true}

// maxDroppedWord is how much of a key or a preset the deployment wrote is
// quoted when its entry is named as not enforced.
const maxDroppedWord = 40

// documentKeys are the top-level keys of a policy document.
var documentKeys = map[string]bool{"apiVersion": true, "kind": true, "metadata": true, "spec": true}

// parseDocument parses a policy document with the policy loader. A key of the
// document or of its spec that is not one this build enforces is dropped before
// the load and returned by name: a newer server may send a rule kind an older
// build lacks, and that is a line to the person, not a failed run. What is left
// is loaded strictly.
func parseDocument(text []byte) (policy.Policy, []string, bool, error) {
	var top map[string]json.RawMessage
	if err := v1alpha1.UnmarshalStrict(text, &top); err != nil || top == nil || top["kind"] == nil || top["spec"] == nil {
		// Not the shape read here, or not a document at all: the loader decides,
		// and says why.
		p, err := policy.Parse(text)
		return p, nil, false, err
	}
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(top["spec"], &spec); err != nil || spec == nil {
		p, err := policy.Parse(text)
		return p, nil, false, err
	}
	var extra []string
	for k := range top {
		if !documentKeys[k] {
			extra = append(extra, k)
			delete(top, k)
		}
	}
	for k := range spec {
		if !enforcedSpec[k] {
			extra = append(extra, k)
			delete(spec, k)
		}
	}
	sort.Strings(extra)
	// The mcp list is rebuilt from the entries a lease may carry, so what the
	// loader reads below holds nothing of an entry that was dropped.
	raw, hasMCP := spec["mcp"]
	if hasMCP {
		kept, dropped := leaseMCP(raw)
		if kept == nil {
			delete(spec, "mcp")
		} else {
			spec["mcp"] = kept
		}
		extra = withDroppedMCP(extra, dropped)
	}
	if len(extra) == 0 && !hasMCP {
		p, err := policy.Parse(text)
		return p, nil, false, err
	}
	if len(spec) == 0 {
		// Nothing of the spec is enforced here, for instance a spec of routes
		// only, or of mcp entries a lease may not carry. The loader would
		// refuse an empty spec, and that is not a bad lease: it binds nothing.
		return policy.Policy{}, extra, true, nil
	}
	var err error
	if top["spec"], err = json.Marshal(spec); err != nil {
		return policy.Policy{}, nil, false, errors.New("cannot rebuild the document")
	}
	cleaned, err := json.Marshal(top)
	if err != nil {
		return policy.Policy{}, nil, false, errors.New("cannot rebuild the document")
	}
	p, err := policy.Parse(cleaned)
	return p, extra, false, err
}

// withDroppedMCP is extra, sorted, with the dropped mcp entries where the key
// mcp sorts, in the order the list has them.
func withDroppedMCP(extra, dropped []string) []string {
	if len(dropped) == 0 {
		return extra
	}
	at := sort.SearchStrings(extra, "mcp")
	out := append([]string{}, extra[:at]...)
	out = append(out, dropped...)
	return append(out, extra[at:]...)
}

// leaseMCP is the mcp list of a lease policy with only the entries a lease may
// carry, rebuilt from the fields read here, and the name of each entry that
// was dropped, with why. A list with no entry left is nil.
//
// An entry is taken only when it is a preset entry for a preset in
// leasePresets whose allowlist names its tools one by one. It sets name,
// preset and tools.allow and nothing else. So a lease cannot bind a host
// secret (credential), choose how one is sent (inject), name an upstream (url)
// or open every tool the server has now or adds later (the wildcard). Such an
// entry is not a failed lease: it is dropped and named, as routes is, and the
// rest of the policy applies.
func leaseMCP(raw json.RawMessage) (json.RawMessage, []string) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		// Not a list, so nothing in it reads as a server.
		return nil, []string{"mcp"}
	}
	var kept []v1alpha1.MCPServer
	var dropped []string
	names := map[string]bool{}
	for i, e := range entries {
		s, why := leaseMCPEntry(e)
		// The loader refuses a document with two servers of one name, and a
		// lease is not refused for an entry it could not carry.
		if why == "" && names[s.Name] {
			why = "a second server named " + s.Name
		}
		if why != "" {
			dropped = append(dropped, "mcp["+strconv.Itoa(i)+"] ("+why+")")
			continue
		}
		names[s.Name] = true
		kept = append(kept, s)
	}
	if len(kept) == 0 {
		return nil, dropped
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return nil, append(dropped, "mcp")
	}
	return b, dropped
}

// leaseMCPEntry is one mcp entry of a lease as the server the run is handed,
// or why the entry is not taken. The server holds a name, a preset and a tool
// list, and no other field is ever set on it.
func leaseMCPEntry(raw json.RawMessage) (v1alpha1.MCPServer, string) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return v1alpha1.MCPServer{}, "is not a server"
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !leaseMCPKeys[k] {
			return v1alpha1.MCPServer{}, "sets " + clipWord(k)
		}
	}
	var e struct {
		Name   string             `json:"name"`
		Preset v1alpha1.MCPPreset `json:"preset"`
		Tools  *struct {
			Allow []string `json:"allow"`
		} `json:"tools"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return v1alpha1.MCPServer{}, "is not a valid server"
	}
	switch {
	case e.Preset == "":
		return v1alpha1.MCPServer{}, "names no preset"
	case !leasePresets[e.Preset]:
		return v1alpha1.MCPServer{}, "preset " + clipWord(string(e.Preset))
	case e.Tools == nil || len(e.Tools.Allow) == 0:
		return v1alpha1.MCPServer{}, "lists no tools"
	}
	for _, tool := range e.Tools.Allow {
		if tool == v1alpha1.MCPAllTools {
			return v1alpha1.MCPServer{}, "allows every tool"
		}
	}
	s := v1alpha1.MCPServer{Name: e.Name, Preset: e.Preset, Tools: &v1alpha1.MCPTools{Allow: e.Tools.Allow}}
	// Checked alone, as the loader will check it in the document, so an entry
	// with a bad name or an empty tool is dropped here and does not fail the
	// lease there.
	if _, err := policy.ExpandMCP(s); err != nil {
		return v1alpha1.MCPServer{}, "is not a valid server"
	}
	return s, ""
}

// clipWord is a word the deployment wrote, cut to maxDroppedWord runes.
func clipWord(s string) string {
	if r := []rune(s); len(r) > maxDroppedWord {
		return string(r[:maxDroppedWord])
	}
	return s
}
