// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package hoststmt holds the statements a host signs for a NOFire AI deployment
// and the chain it keeps of them, and verifies the command statements the
// deployment signs back.
//
// There are three statements, each a JSON object signed with the RFC 10073
// composite of ML-DSA-87 and ECDSA P-384 that internal/compsig defines:
//
//   - A host-batch statement (BatchType) accompanies each batch of sandbox or
//     event reports a host sends. It names the connector, the machine, the
//     route, a sequence number and the digest of the batch it follows, so the
//     server sees one ordered chain per connector and a gap or a replay stands
//     out. The signature is over the statement, and the statement commits to
//     the batch body by its digest; the batch itself travels beside the
//     statement in an envelope, because a composite signature is too large for
//     a request header.
//
//   - A host-lease statement is the deployment's, verified in internal/hostlease.
//
//   - A host-command statement (CommandType) is the deployment's, carried to a
//     host to kill a sandbox or revoke its credentials. This package only
//     verifies it, with Check, against the key the host pinned at enrollment.
//     It never issues one.
//
// What a signature proves depends on how the key is held, which the custody
// grade in each batch statement records. A signature at custody user-readable
// proves only that whoever holds the key bytes made it: the key is a value any
// process of the user can read, so the signature authenticates the host no more
// strongly than that value is kept secret. It does not prove the signing
// happened on the enrolled machine, in a trusted process, or at the time
// claimed. It still binds the batch to the key and orders the chain, so a
// server can tell one host's stream from another's and refuse a gap or a
// replay. A hardware or os-protected grade is a stronger claim about where the
// key lives; the grade is the host's own word for it, recorded, not proven.
package hoststmt

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// BatchType is the value of the type field of a batch statement.
const BatchType = "brig.host-batch/v0"

// ContentType is the media type of a signed batch request body, the envelope
// Envelope builds. A request with application/json is the unsigned form.
const ContentType = "application/vnd.brig.host-batch+json"

// Route is which stream a batch belongs to. One chain carries them all, so a
// deployment sees one ordered history of what the host sent.
type Route string

const (
	// RouteSandboxes is the sandbox-report route.
	RouteSandboxes Route = "sandboxes"
	// RouteEvents is the event route. An empty events payload with a statement
	// is the heartbeat.
	RouteEvents Route = "events"
	// RouteResult is the result of a containment command. It is on the same
	// chain as the reports, so a result cannot be replayed or dropped without
	// the gap showing in the chain.
	RouteResult Route = "result"
)

func (r Route) valid() bool { return r == RouteSandboxes || r == RouteEvents || r == RouteResult }

// Errors Verify and OpenEnvelope return. A caller that answers with an HTTP
// status tells them apart: a bad envelope or a malformed statement is a 400,
// and every signature, key, connector, machine or digest failure is the one
// 401 the wire contract names batch_signature_invalid.
var (
	// ErrEnvelope is a request body that is not a valid batch envelope.
	ErrEnvelope = errors.New("the batch envelope is not valid")
	// ErrBatchMalformed is a statement that is not the shape a batch allows.
	ErrBatchMalformed = errors.New("the batch statement is malformed")
	// ErrBatchType is a statement whose type is not a batch, such as a command
	// statement offered as a batch.
	ErrBatchType = errors.New("the statement is not a host batch")
	// ErrBatchSignature is a signature that does not verify with the key.
	ErrBatchSignature = errors.New("the batch signature does not verify")
	// ErrBatchKeyID is a statement whose key_id is not the registered key.
	ErrBatchKeyID = errors.New("the batch names another signing key")
	// ErrBatchConnector is a statement for another connector.
	ErrBatchConnector = errors.New("the batch is for another connector")
	// ErrBatchMachine is a statement for another machine.
	ErrBatchMachine = errors.New("the batch is for another machine")
	// ErrBatchDigest is a statement whose body digest is not the payload's.
	ErrBatchDigest = errors.New("the batch body digest does not match the payload")
)

// batchStatement is the signed JSON, with the fields in the exact order the
// wire contract lists them: encoding/json writes a struct in field order, so
// Build emits that order byte for byte.
type batchStatement struct {
	Type      string `json:"type"`
	Connector string `json:"connector"`
	MachineID string `json:"machine_id"`
	Route     string `json:"route"`
	Seq       int64  `json:"seq"`
	Prev      string `json:"prev"`
	Body      string `json:"body"`
	SentAt    string `json:"sent_at"`
	Custody   string `json:"custody"`
	KeyID     string `json:"key_id"`
}

var batchKeys = map[string]bool{
	"type": true, "connector": true, "machine_id": true, "route": true,
	"seq": true, "prev": true, "body": true, "sent_at": true,
	"custody": true, "key_id": true,
}

// Batch is a verified batch statement. Verify returns it with every field set.
type Batch struct {
	Connector string
	MachineID string
	Route     Route
	Seq       int64
	Prev      string
	Body      string
	SentAt    time.Time
	Custody   string
	KeyID     string
}

// Build returns the exact bytes of a batch statement, the bytes a Signer signs.
// prev is "" when seq is 1 and "sha256:"+hex of the previous statement's digest
// otherwise; body is taken from the payload. now is stamped as RFC 3339 UTC to
// the whole second.
func Build(connector, machineID string, route Route, seq int64, prev string, payload []byte, custody, keyID string, now time.Time) ([]byte, error) {
	switch {
	case connector == "" || machineID == "":
		return nil, errors.New("the connector and machine id are required")
	case !route.valid():
		return nil, fmt.Errorf("the route %q is not sandboxes, events or result", route)
	case seq < 1:
		return nil, errors.New("the sequence number must be at least 1")
	case seq == 1 && prev != "":
		return nil, errors.New("the first batch has no previous digest")
	case seq > 1 && !validDigest(prev):
		return nil, errors.New("the previous digest is not a sha256 digest")
	case custody == "":
		return nil, errors.New("the custody grade is required")
	case !validKeyID(keyID):
		return nil, errors.New("the key id is not 16 hex characters")
	}
	st := batchStatement{
		Type:      BatchType,
		Connector: connector,
		MachineID: machineID,
		Route:     string(route),
		Seq:       seq,
		Prev:      prev,
		Body:      digestOf(payload),
		SentAt:    now.UTC().Truncate(time.Second).Format(time.RFC3339),
		Custody:   custody,
		KeyID:     keyID,
	}
	return json.Marshal(st)
}

// Envelope builds the request body and the content type of a signed batch: the
// statement, the signature over it, and the route's payload, each as standard
// base64 under exactly the three keys the wire contract names.
func Envelope(statement, signature, payload []byte) ([]byte, string, error) {
	body, err := json.Marshal(envelope{
		Statement: base64.StdEncoding.EncodeToString(statement),
		Signature: base64.StdEncoding.EncodeToString(signature),
		Payload:   base64.StdEncoding.EncodeToString(payload),
	})
	if err != nil {
		return nil, "", err
	}
	return body, ContentType, nil
}

// envelope is the three-key request body of a signed batch.
type envelope struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
	Payload   string `json:"payload"`
}

var envelopeKeys = map[string]bool{"statement": true, "signature": true, "payload": true}

// OpenEnvelope decodes a signed batch request body into its three parts. It is
// strict: an unknown key, a repeated key, a missing key, a value that is not
// base64, or a byte after the object is refused. It does not verify the
// signature; the caller passes the parts to Verify.
func OpenEnvelope(body []byte) (statement, signature, payload []byte, err error) {
	m, err := strictObject(body, envelopeKeys)
	if err != nil || len(m) != len(envelopeKeys) {
		return nil, nil, nil, ErrEnvelope
	}
	dec := func(key string) ([]byte, bool) {
		s, ok := unmarshalString(m[key])
		if !ok {
			return nil, false
		}
		b, derr := base64.StdEncoding.DecodeString(s)
		return b, derr == nil
	}
	st, ok1 := dec("statement")
	sig, ok2 := dec("signature")
	pl, ok3 := dec("payload")
	if !ok1 || !ok2 || !ok3 {
		return nil, nil, nil, ErrEnvelope
	}
	return st, sig, pl, nil
}

// Expect is what the server knows the batch must match: the connector it
// registered, the machine of its host record, and the id of the signing key it
// pinned. An empty KeyID skips the key id check, for a caller that has already
// chosen the key another way.
type Expect struct {
	Connector string
	MachineID string
	KeyID     string
}

// Verify checks a signed batch and returns the parsed statement. It checks, in
// order: the signature over the statement bytes exactly as received; that the
// bytes are one strict batch object with every field present and well shaped;
// that the type is a batch; the connector; the machine; the key id; and that
// the body digest is the sha256 of the payload bytes as received. The statement
// is never re-encoded before the signature is checked.
func Verify(statement, signature, payload []byte, pub *compsig.PublicKey, expect Expect) (Batch, error) {
	if pub == nil || !pub.Verify(statement, signature) {
		return Batch{}, ErrBatchSignature
	}
	// The type is read before the strict decode, so a command statement offered
	// as a batch is refused by its type and not by its differing key set.
	switch typ, ok := peekType(statement); {
	case !ok:
		return Batch{}, ErrBatchMalformed
	case typ != BatchType:
		return Batch{}, ErrBatchType
	}
	b, err := parseBatch(statement)
	if err != nil {
		return Batch{}, err
	}
	switch {
	case expect.Connector != "" && b.Connector != expect.Connector:
		return Batch{}, ErrBatchConnector
	case expect.MachineID != "" && b.MachineID != expect.MachineID:
		return Batch{}, ErrBatchMachine
	case expect.KeyID != "" && b.KeyID != expect.KeyID:
		return Batch{}, ErrBatchKeyID
	case b.Body != digestOf(payload):
		return Batch{}, ErrBatchDigest
	}
	return b, nil
}

// parseBatch strictly decodes and shape-checks a batch statement. It refuses a
// command statement offered as a batch by its type.
func parseBatch(statement []byte) (Batch, error) {
	m, err := strictObject(statement, batchKeys)
	if err != nil || len(m) != len(batchKeys) {
		return Batch{}, ErrBatchMalformed
	}
	var st batchStatement
	if json.Unmarshal(statement, &st) != nil {
		return Batch{}, ErrBatchMalformed
	}
	if st.Type != BatchType {
		return Batch{}, ErrBatchType
	}
	switch {
	case st.Connector == "" || st.MachineID == "":
		return Batch{}, ErrBatchMalformed
	case !Route(st.Route).valid():
		return Batch{}, ErrBatchMalformed
	case st.Seq < 1:
		return Batch{}, ErrBatchMalformed
	case st.Seq == 1 && st.Prev != "":
		return Batch{}, ErrBatchMalformed
	case st.Seq > 1 && !validDigest(st.Prev):
		return Batch{}, ErrBatchMalformed
	case !validDigest(st.Body):
		return Batch{}, ErrBatchMalformed
	case !validCustody(st.Custody):
		return Batch{}, ErrBatchMalformed
	case !validKeyID(st.KeyID):
		return Batch{}, ErrBatchMalformed
	}
	sentAt, ok := parseWholeSecondUTC(st.SentAt)
	if !ok {
		return Batch{}, ErrBatchMalformed
	}
	return Batch{
		Connector: st.Connector,
		MachineID: st.MachineID,
		Route:     Route(st.Route),
		Seq:       st.Seq,
		Prev:      st.Prev,
		Body:      st.Body,
		SentAt:    sentAt,
		Custody:   st.Custody,
		KeyID:     st.KeyID,
	}, nil
}

// peekType reads the type field of a statement leniently, before any strict
// decode, so one statement kind offered where another is expected is refused by
// its type. It reports false only when the bytes are not a JSON object at all.
func peekType(statement []byte) (string, bool) {
	var t struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(statement, &t) != nil {
		return "", false
	}
	return t.Type, true
}

// digestOf is the statement's digest string for a payload: the chain's "prev"
// over a statement and the batch's "body" over a payload are both this.
func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// validDigest reports whether s is "sha256:" followed by 64 hex characters.
func validDigest(s string) bool {
	const p = "sha256:"
	return len(s) == len(p)+64 && s[:len(p)] == p && isHex(s[len(p):])
}

// validKeyID reports whether s is 16 hex characters, the shape KeyID returns.
func validKeyID(s string) bool { return len(s) == 16 && isHex(s) }

// validCustody reports whether s is one of the known custody grades. A grade
// this build does not know is refused rather than recorded as if understood.
func validCustody(s string) bool {
	return s == CustodyHardware || s == CustodyOSProtected || s == CustodyUserReadable
}

// parseWholeSecondUTC parses an RFC 3339 time and requires it to be UTC with no
// fractional second, the exact spelling Build writes.
func parseWholeSecondUTC(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	if s != t.UTC().Format(time.RFC3339) {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// isHex reports whether s is non-empty and all lower-case hex digits.
func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
