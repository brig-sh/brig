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
// A terminal has three statements of its own, in terminal.go: the grant the
// deployment signs for each attachment, and the connect and the hello the host
// signs. Package termwire holds what they are for.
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
// key lives; the grade is the host's own word for it, recorded, not proven. At
// hardware, one half of the composite key, the ECDSA P-384 half, is held by
// the machine's TPM and cannot be copied off it, so a copy of what the host
// keeps on disk does not sign; the ML-DSA-87 half is software. The whole key is
// not in hardware, and the grade does not say it is.
package hoststmt

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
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
		Body:      Digest(payload),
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

// Digest is the digest string of a statement, a payload or a journal line:
// "sha256:" and the hex of the SHA-256. The chain's "prev" over a statement
// and the batch's "body" over a payload are both this.
func Digest(b []byte) string {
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

// parseWholeSecondUTC parses an RFC 3339 time and requires it to be UTC with no
// fractional second, the exact spelling Build writes.
func parseWholeSecondUTC(s string) (time.Time, bool) {
	t, ok := parseRFC3339(s)
	if !ok || s != t.UTC().Format(time.RFC3339) {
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
