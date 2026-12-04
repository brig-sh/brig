// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// The deployment's side of the batch protocol: opening a signed envelope and
// verifying the batch statement in it. A host only builds batches, so this is
// test code; the tests use it to check that every batch Build and Chain make
// is one a strict verifier takes.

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
	case b.Body != Digest(payload):
		return Batch{}, ErrBatchDigest
	}
	return b, nil
}

// parseBatch strictly decodes and shape-checks a batch statement.
func parseBatch(statement []byte) (Batch, error) {
	var st batchStatement
	if !decodeStrict(statement, batchKeys, &st) {
		return Batch{}, ErrBatchMalformed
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

// validCustody reports whether s is one of the known custody grades. A grade
// this build does not know is refused rather than recorded as if understood.
func validCustody(s string) bool {
	return s == CustodyHardware || s == CustodyOSProtected || s == CustodyUserReadable
}

// unmarshalString reads a JSON string value, refusing anything else.
func unmarshalString(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// MemoryNonceStore keeps nonces in memory, for a caller that does not persist
// across a restart. It drops expired nonces as it reads them.
type MemoryNonceStore struct {
	nonces map[string]time.Time
}

// NewMemoryNonceStore is an empty in-memory store.
func NewMemoryNonceStore() *MemoryNonceStore {
	return &MemoryNonceStore{nonces: map[string]time.Time{}}
}

// Seen reports whether the nonce is recorded and unexpired.
func (s *MemoryNonceStore) Seen(nonce string) bool {
	until, ok := s.nonces[nonce]
	return ok && time.Now().Before(until)
}

// Remember records the nonce until until.
func (s *MemoryNonceStore) Remember(nonce string, until time.Time) error {
	s.nonces[nonce] = until
	return nil
}

var _ NonceStore = (*MemoryNonceStore)(nil)

// Head is the current head of the chain.
func (c *Chain) Head() Head { return c.head }
