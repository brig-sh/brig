// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// checkpointFields are the checkpoint statement fields in the wire order. A
// checkpoint carries no type field.
type checkpointFields struct {
	Account    string `json:"account"`
	HeadSeq    int64  `json:"head_seq"`
	HeadDigest string `json:"head_digest"`
	PrevSeq    int64  `json:"prev_seq"`
	PrevDigest string `json:"prev_digest"`
	IssuedAt   string `json:"issued_at"`
}

func validCheckpoint() checkpointFields {
	return checkpointFields{
		Account:    "acct-9",
		HeadSeq:    42,
		HeadDigest: receiptDigest,
		PrevSeq:    30,
		PrevDigest: "sha256:" + "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
		IssuedAt:   testNow.Format(time.RFC3339),
	}
}

func buildCheckpoint(f checkpointFields) []byte {
	b, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	return b
}

func TestVerifyCheckpointAccepts(t *testing.T) {
	k, pub := receiptKey(t)
	st := buildCheckpoint(validCheckpoint())
	ck, err := hoststmt.VerifyCheckpoint(st, k.Sign(st), pub)
	if err != nil {
		t.Fatalf("VerifyCheckpoint: %v", err)
	}
	if ck.Account != "acct-9" || ck.HeadSeq != 42 || ck.HeadDigest != receiptDigest || ck.PrevSeq != 30 {
		t.Errorf("checkpoint = %+v", ck)
	}
}

func TestVerifyCheckpointAcceptsGenesisPrev(t *testing.T) {
	k, pub := receiptKey(t)
	f := validCheckpoint()
	f.PrevSeq, f.PrevDigest = 0, ""
	st := buildCheckpoint(f)
	if _, err := hoststmt.VerifyCheckpoint(st, k.Sign(st), pub); err != nil {
		t.Fatalf("a checkpoint with no previous should verify: %v", err)
	}
}

func TestVerifyCheckpointRefuses(t *testing.T) {
	k, pub := receiptKey(t)
	other := compsigtest.GenerateKey(t)
	tests := []struct {
		name string
		make func() (st, sig []byte)
		want *hoststmt.RefusalError
	}{
		{"signed by another key", func() ([]byte, []byte) {
			st := buildCheckpoint(validCheckpoint())
			return st, other.Sign(st)
		}, hoststmt.ErrCheckpointSignature},
		{"extra key", func() ([]byte, []byte) {
			st := []byte(`{"account":"acct-9","head_seq":42,"head_digest":"` + receiptDigest + `","prev_seq":0,"prev_digest":"","issued_at":"` + testNow.Format(time.RFC3339) + `","extra":1}`)
			return st, k.Sign(st)
		}, hoststmt.ErrCheckpointMalformed},
		{"head not after the previous checkpoint", func() ([]byte, []byte) {
			f := validCheckpoint()
			f.HeadSeq, f.PrevSeq = 5, 9
			st := buildCheckpoint(f)
			return st, k.Sign(st)
		}, hoststmt.ErrCheckpointMalformed},
		{"missing account", func() ([]byte, []byte) {
			f := validCheckpoint()
			f.Account = ""
			st := buildCheckpoint(f)
			return st, k.Sign(st)
		}, hoststmt.ErrCheckpointMalformed},
		{"bad head digest", func() ([]byte, []byte) {
			f := validCheckpoint()
			f.HeadDigest = "not-a-digest"
			st := buildCheckpoint(f)
			return st, k.Sign(st)
		}, hoststmt.ErrCheckpointMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, sig := tc.make()
			_, err := hoststmt.VerifyCheckpoint(st, sig, pub)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
