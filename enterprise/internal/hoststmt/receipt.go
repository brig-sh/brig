// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"encoding/json"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// ReceiptType is the value of the type field of a batch receipt.
const ReceiptType = "brig.batch-receipt/v0"

// A batch receipt is the deployment's answer to a signed batch: it says the
// deployment accepted the batch, names the ledger rows the batch became, and
// carries the deployment's composite signature over those exact bytes, made
// with the key the host pinned at enrollment. The host keeps it so that it can
// later show what the deployment acknowledged, without asking the deployment
// again. A receipt proves the deployment took a batch; it is not proof that a
// host's own journal has not since been rewritten. See the package doc and the
// host-agent page for the limit.

// ReceiptError is a refusal of VerifyReceipt. Reason is a stable word, the same
// across releases, for a log or the verify command to key on. Every refusal
// reason is a distinct value, so errors.Is tells them apart.
type ReceiptError struct {
	Reason  string
	message string
}

func (e *ReceiptError) Error() string { return e.message }

func receiptErr(reason, message string) *ReceiptError {
	return &ReceiptError{Reason: reason, message: message}
}

// The refusals of VerifyReceipt, in the order VerifyReceipt makes them.
var (
	ErrReceiptSignature   = receiptErr("bad_signature", "the receipt signature does not verify")
	ErrReceiptMalformed   = receiptErr("malformed", "the receipt statement is malformed")
	ErrReceiptType        = receiptErr("wrong_type", "the statement is not a batch receipt")
	ErrReceiptConnector   = receiptErr("wrong_connector", "the receipt is for another connector")
	ErrReceiptBatchSeq    = receiptErr("wrong_batch_seq", "the receipt is for another batch sequence")
	ErrReceiptBatchDigest = receiptErr("wrong_batch_digest", "the receipt is for another batch digest")
	ErrReceiptRange       = receiptErr("bad_range", "the receipt ledger range is not well formed")
)

// Receipt is a verified batch receipt. VerifyReceipt returns it with every
// field set.
type Receipt struct {
	Account       string
	Connector     string
	BatchSeq      int64
	BatchDigest   string
	LedgerFromSeq int64
	LedgerToSeq   int64
	ReceivedAt    time.Time
}

// receiptStatement is the signed JSON, with the fields in the exact order the
// wire contract lists them.
type receiptStatement struct {
	Type          string `json:"type"`
	Account       string `json:"account"`
	Connector     string `json:"connector"`
	BatchSeq      int64  `json:"batch_seq"`
	BatchDigest   string `json:"batch_digest"`
	LedgerFromSeq int64  `json:"ledger_from_seq"`
	LedgerToSeq   int64  `json:"ledger_to_seq"`
	ReceivedAt    string `json:"received_at"`
}

var receiptKeys = map[string]bool{
	"type": true, "account": true, "connector": true, "batch_seq": true,
	"batch_digest": true, "ledger_from_seq": true, "ledger_to_seq": true,
	"received_at": true,
}

// ReceiptExpect is what the host knows the receipt must match: the connector it
// reports under, and the sequence number and digest of the batch it just sent.
type ReceiptExpect struct {
	Connector   string
	BatchSeq    int64
	BatchDigest string
}

// VerifyReceipt checks a batch receipt the deployment signed with the key the
// host pinned at enrollment, and returns it. It checks, in this order, each
// failure its own ReceiptError:
//
//	bad_signature      the signature over the bytes as received
//	malformed          one strict receipt object, every field present and shaped
//	wrong_type         the type is a batch receipt
//	wrong_connector    the connector is the one the host reports under
//	wrong_batch_seq    the batch sequence is the batch the host just sent
//	wrong_batch_digest the batch digest is the batch the host just sent
//	bad_range          ledger_from_seq <= ledger_to_seq, both 0 or both positive
//
// The statement is never re-encoded before the signature is checked: a receipt
// that re-orders, adds, drops or repeats a key is a different statement and is
// refused, so the signature stands for the exact bytes kept.
func VerifyReceipt(statement, signature []byte, pub *compsig.PublicKey, expect ReceiptExpect) (Receipt, error) {
	if pub == nil || !pub.Verify(statement, signature) {
		return Receipt{}, ErrReceiptSignature
	}
	// The type is read before the strict decode, so a batch or command statement
	// offered as a receipt is refused by its type, not by its differing key set.
	switch typ, ok := peekType(statement); {
	case !ok:
		return Receipt{}, ErrReceiptMalformed
	case typ != ReceiptType:
		return Receipt{}, ErrReceiptType
	}
	m, err := strictObject(statement, receiptKeys)
	if err != nil || len(m) != len(receiptKeys) {
		return Receipt{}, ErrReceiptMalformed
	}
	var st receiptStatement
	if json.Unmarshal(statement, &st) != nil {
		return Receipt{}, ErrReceiptMalformed
	}
	receivedAt, ok := parseWholeSecondUTC(st.ReceivedAt)
	switch {
	case st.Type != ReceiptType:
		return Receipt{}, ErrReceiptType
	case st.Account == "" || st.Connector == "":
		return Receipt{}, ErrReceiptMalformed
	case !validDigest(st.BatchDigest):
		return Receipt{}, ErrReceiptMalformed
	case st.BatchSeq < 1:
		return Receipt{}, ErrReceiptMalformed
	case !ok:
		return Receipt{}, ErrReceiptMalformed
	}
	switch {
	case st.Connector != expect.Connector:
		return Receipt{}, ErrReceiptConnector
	case st.BatchSeq != expect.BatchSeq:
		return Receipt{}, ErrReceiptBatchSeq
	case st.BatchDigest != expect.BatchDigest:
		return Receipt{}, ErrReceiptBatchDigest
	case !validLedgerRange(st.LedgerFromSeq, st.LedgerToSeq):
		return Receipt{}, ErrReceiptRange
	}
	return Receipt{
		Account:       st.Account,
		Connector:     st.Connector,
		BatchSeq:      st.BatchSeq,
		BatchDigest:   st.BatchDigest,
		LedgerFromSeq: st.LedgerFromSeq,
		LedgerToSeq:   st.LedgerToSeq,
		ReceivedAt:    receivedAt,
	}, nil
}

// validLedgerRange reports whether from and to are a coherent ledger range: both
// 0, when the batch wrote no rows, or both positive with from no greater than
// to. A negative seq, or one of the two 0 while the other is positive, is a
// range no batch produces.
func validLedgerRange(from, to int64) bool {
	switch {
	case from == 0 && to == 0:
		return true
	case from > 0 && to > 0:
		return from <= to
	default:
		return false
	}
}
