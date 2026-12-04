// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"encoding/json"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// A checkpoint is the deployment's signed word for where its ledger stands: the
// head sequence and digest, the previous checkpoint it follows, and when it was
// issued. The deployment publishes it, and the host can verify it with the same
// pinned key it verifies a receipt with. A checkpoint is the authority a
// receipt is not: a host whose user account is compromised can delete or
// rewrite its own receipt journal, but it cannot forge a checkpoint, so a
// checkpoint that covers a batch's ledger rows is the deployment's own record
// that the batch landed.

// CheckpointError is a refusal of VerifyCheckpoint. Reason is a stable word for
// a log or the verify command to key on.
type CheckpointError struct {
	Reason  string
	message string
}

func (e *CheckpointError) Error() string { return e.message }

func checkpointErr(reason, message string) *CheckpointError {
	return &CheckpointError{Reason: reason, message: message}
}

// The refusals of VerifyCheckpoint, in the order it makes them.
var (
	ErrCheckpointSignature = checkpointErr("bad_signature", "the checkpoint signature does not verify")
	ErrCheckpointMalformed = checkpointErr("malformed", "the checkpoint statement is malformed")
)

// Checkpoint is a verified checkpoint. VerifyCheckpoint returns it with every
// field set.
type Checkpoint struct {
	Account    string
	HeadSeq    int64
	HeadDigest string
	PrevSeq    int64
	PrevDigest string
	IssuedAt   time.Time
}

// checkpointStatement is the signed JSON. The keys are exactly these; a
// checkpoint carries no type field, so the keys alone name its shape.
type checkpointStatement struct {
	Account    string `json:"account"`
	HeadSeq    int64  `json:"head_seq"`
	HeadDigest string `json:"head_digest"`
	PrevSeq    int64  `json:"prev_seq"`
	PrevDigest string `json:"prev_digest"`
	IssuedAt   string `json:"issued_at"`
}

var checkpointKeys = map[string]bool{
	"account": true, "head_seq": true, "head_digest": true,
	"prev_seq": true, "prev_digest": true, "issued_at": true,
}

// VerifyCheckpoint checks a checkpoint the deployment signed with the key the
// host pinned at enrollment, and returns it. It checks the signature over the
// bytes as received, then that the bytes are one strict checkpoint object with
// every field present and well shaped. It does not judge the account; the
// caller checks that against the account its receipts carry. The statement is
// never re-encoded before the signature is checked.
func VerifyCheckpoint(statement, signature []byte, pub *compsig.PublicKey) (Checkpoint, error) {
	if pub == nil || !pub.Verify(statement, signature) {
		return Checkpoint{}, ErrCheckpointSignature
	}
	m, err := strictObject(statement, checkpointKeys)
	if err != nil || len(m) != len(checkpointKeys) {
		return Checkpoint{}, ErrCheckpointMalformed
	}
	var st checkpointStatement
	if json.Unmarshal(statement, &st) != nil {
		return Checkpoint{}, ErrCheckpointMalformed
	}
	issuedAt, ok := parseRFC3339(st.IssuedAt)
	switch {
	case st.Account == "":
		return Checkpoint{}, ErrCheckpointMalformed
	case st.HeadSeq < 0 || st.PrevSeq < 0:
		return Checkpoint{}, ErrCheckpointMalformed
	case !validHead(st.HeadSeq, st.HeadDigest):
		return Checkpoint{}, ErrCheckpointMalformed
	case !validHead(st.PrevSeq, st.PrevDigest):
		return Checkpoint{}, ErrCheckpointMalformed
	case !ok:
		return Checkpoint{}, ErrCheckpointMalformed
	}
	return Checkpoint{
		Account:    st.Account,
		HeadSeq:    st.HeadSeq,
		HeadDigest: st.HeadDigest,
		PrevSeq:    st.PrevSeq,
		PrevDigest: st.PrevDigest,
		IssuedAt:   issuedAt.UTC(),
	}, nil
}
