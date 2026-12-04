// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// receiptFields are the receipt statement fields in the wire order, so a test
// can build the exact bytes a deployment would sign.
type receiptFields struct {
	Type          string `json:"type"`
	Account       string `json:"account"`
	Connector     string `json:"connector"`
	BatchSeq      int64  `json:"batch_seq"`
	BatchDigest   string `json:"batch_digest"`
	LedgerFromSeq int64  `json:"ledger_from_seq"`
	LedgerToSeq   int64  `json:"ledger_to_seq"`
	ReceivedAt    string `json:"received_at"`
}

const receiptDigest = "sha256:" + "ab12cd34ef56ab78cd90ef12ab34cd56ef78ab90cd12ef34ab56cd78ef90ab12"

func validReceipt() receiptFields {
	return receiptFields{
		Type:          hoststmt.ReceiptType,
		Account:       "acct-9",
		Connector:     "conn-1",
		BatchSeq:      7,
		BatchDigest:   receiptDigest,
		LedgerFromSeq: 40,
		LedgerToSeq:   42,
		ReceivedAt:    testNow.Format(time.RFC3339),
	}
}

func buildReceipt(f receiptFields) []byte {
	b, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	return b
}

var receiptExpect = hoststmt.ReceiptExpect{Connector: "conn-1", BatchSeq: 7, BatchDigest: receiptDigest}

func receiptKey(t *testing.T) (compsigtest.Key, *compsig.PublicKey) {
	t.Helper()
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	return k, pub
}

func TestVerifyReceiptAccepts(t *testing.T) {
	k, pub := receiptKey(t)
	st := buildReceipt(validReceipt())
	r, err := hoststmt.VerifyReceipt(st, k.Sign(st), pub, receiptExpect)
	if err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if r.Account != "acct-9" || r.BatchSeq != 7 || r.BatchDigest != receiptDigest ||
		r.LedgerFromSeq != 40 || r.LedgerToSeq != 42 {
		t.Errorf("receipt = %+v", r)
	}
	if !r.ReceivedAt.Equal(testNow) {
		t.Errorf("received_at = %v, want %v", r.ReceivedAt, testNow)
	}
}

func TestVerifyReceiptAcceptsEmptyRange(t *testing.T) {
	k, pub := receiptKey(t)
	f := validReceipt()
	f.LedgerFromSeq, f.LedgerToSeq = 0, 0
	st := buildReceipt(f)
	if _, err := hoststmt.VerifyReceipt(st, k.Sign(st), pub, receiptExpect); err != nil {
		t.Fatalf("a batch that wrote no rows should verify: %v", err)
	}
}

// TestVerifyReceiptRefuses is the negative battery: each reason is refused and
// carries its own sentinel, so a caller can key on why.
func TestVerifyReceiptRefuses(t *testing.T) {
	k, pub := receiptKey(t)
	other := compsigtest.GenerateKey(t)

	tests := []struct {
		name string
		// make returns the statement, the signature, and the key to verify with.
		make func() (st, sig []byte)
		want *hoststmt.RefusalError
	}{
		{"re-encoded after signing", func() ([]byte, []byte) {
			st := buildReceipt(validReceipt())
			sig := k.Sign(st)
			// Re-marshal through a map so the key order changes: the bytes differ
			// from what was signed, so the signature no longer stands.
			var m map[string]json.RawMessage
			if err := json.Unmarshal(st, &m); err != nil {
				t.Fatal(err)
			}
			reordered, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if string(reordered) == string(st) {
				t.Skip("the re-encode did not change the bytes")
			}
			return reordered, sig
		}, hoststmt.ErrReceiptSignature},
		{"signed by another key", func() ([]byte, []byte) {
			st := buildReceipt(validReceipt())
			return st, other.Sign(st)
		}, hoststmt.ErrReceiptSignature},
		{"wrong type", func() ([]byte, []byte) {
			f := validReceipt()
			f.Type = hoststmt.BatchType
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptType},
		{"another connector", func() ([]byte, []byte) {
			f := validReceipt()
			f.Connector = "conn-2"
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptConnector},
		{"another batch seq", func() ([]byte, []byte) {
			f := validReceipt()
			f.BatchSeq = 8
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptBatchSeq},
		{"another batch digest", func() ([]byte, []byte) {
			f := validReceipt()
			f.BatchDigest = "sha256:" + strings.Repeat("00", 32)
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptBatchDigest},
		{"range from after to", func() ([]byte, []byte) {
			f := validReceipt()
			f.LedgerFromSeq, f.LedgerToSeq = 43, 42
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptRange},
		{"range one zero one set", func() ([]byte, []byte) {
			f := validReceipt()
			f.LedgerFromSeq, f.LedgerToSeq = 0, 42
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptRange},
		{"malformed extra key", func() ([]byte, []byte) {
			st := append(buildReceipt(validReceipt())[:0:0], []byte(`{"type":"brig.batch-receipt/v0","account":"a","connector":"conn-1","batch_seq":7,"batch_digest":"`+receiptDigest+`","ledger_from_seq":0,"ledger_to_seq":0,"received_at":"`+testNow.Format(time.RFC3339)+`","extra":1}`)...)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptMalformed},
		{"malformed trailing data", func() ([]byte, []byte) {
			st := append(buildReceipt(validReceipt()), ' ', '1')
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptMalformed},
		{"received_at not utc whole second", func() ([]byte, []byte) {
			f := validReceipt()
			f.ReceivedAt = "2026-12-04T10:00:00.5Z"
			st := buildReceipt(f)
			return st, k.Sign(st)
		}, hoststmt.ErrReceiptMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, sig := tc.make()
			_, err := hoststmt.VerifyReceipt(st, sig, pub, receiptExpect)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			var re *hoststmt.RefusalError
			if !errors.As(err, &re) || re.Reason != tc.want.Reason {
				t.Fatalf("reason = %v, want %s", err, tc.want.Reason)
			}
		})
	}
}

func TestVerifyReceiptNilKey(t *testing.T) {
	st := buildReceipt(validReceipt())
	if _, err := hoststmt.VerifyReceipt(st, nil, nil, receiptExpect); !errors.Is(err, hoststmt.ErrReceiptSignature) {
		t.Fatalf("a nil key should refuse with bad_signature: %v", err)
	}
}
