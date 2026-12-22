// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// receiptStmt builds the bytes a deployment signs for a batch receipt, in wire
// order.
func receiptStmt(account, connector string, seq int64, digest string, from, to int64, at time.Time) []byte {
	b, err := json.Marshal(struct {
		Type          string `json:"type"`
		Account       string `json:"account"`
		Connector     string `json:"connector"`
		BatchSeq      int64  `json:"batch_seq"`
		BatchDigest   string `json:"batch_digest"`
		LedgerFromSeq int64  `json:"ledger_from_seq"`
		LedgerToSeq   int64  `json:"ledger_to_seq"`
		ReceivedAt    string `json:"received_at"`
	}{hoststmt.ReceiptType, account, connector, seq, digest, from, to, at.UTC().Format(time.RFC3339)})
	if err != nil {
		panic(err)
	}
	return b
}

// receiptResponse is a batch answer that carries a receipt the key k signed.
func receiptResponse(k compsigtest.Key, account, connector string, seq int64, digest string, from, to int64, at time.Time) []byte {
	stmt := receiptStmt(account, connector, seq, digest, from, to, at)
	sig := k.Sign(stmt)
	b, err := json.Marshal(map[string]any{
		"accepted": 0,
		"receipt": map[string]string{
			"statement": base64.StdEncoding.EncodeToString(stmt),
			"signature": base64.StdEncoding.EncodeToString(sig),
		},
	})
	if err != nil {
		panic(err)
	}
	return b
}

// newTestBatcher builds a batcher over a fresh chain, with the deployment key k
// as the pinned key and journal as the receipts file.
func newTestBatcher(t *testing.T, k compsigtest.Key, journal string) *batcher {
	t.Helper()
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	chainDir := filepath.Join(t.TempDir(), "chain")
	if err := os.MkdirAll(chainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	chain, err := hoststmt.NewChain(chainDir, testConnector, testMachine, hoststmt.NewMemorySigner(rk))
	if err != nil {
		t.Fatal(err)
	}
	return newBatcher(chain, func() time.Time { return testNow }, testConnector, "", "", pub, journal, func(string, ...any) {})
}

func TestBatcherKeepsVerifiedReceipt(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	journal := filepath.Join(t.TempDir(), "report-x.receipts.jsonl")
	b := newTestBatcher(t, k, journal)

	if _, _, err := b.Seal("events", "/agent/events", []byte(`{"events":[]}`)); err != nil {
		t.Fatal(err)
	}
	h, ok := b.chain.Pending()
	if !ok {
		t.Fatal("no pending batch after Seal")
	}
	resp := receiptResponse(k, "acct-1", testConnector, h.Seq, h.Digest, 10, 12, testNow)
	if err := b.Accept(resp); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 {
		t.Fatalf("lines = %d, want 1", len(lines))
	}
	l := lines[0]
	if l.Receipt == nil || l.Reason != "" || l.BatchSeq != h.Seq || l.BatchDigest != h.Digest || l.Route != "events" {
		t.Fatalf("line = %+v", l)
	}
}

// TestBatcherKeepsForgedReceipt is the heart of it: a receipt that does not
// verify is kept with its reason and does not stop reporting.
func TestBatcherKeepsForgedReceipt(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	forger := compsigtest.GenerateKey(t)
	journal := filepath.Join(t.TempDir(), "report-x.receipts.jsonl")
	b := newTestBatcher(t, k, journal)

	if _, _, err := b.Seal("sandboxes", "/agent/sandboxes", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	h, _ := b.chain.Pending()
	// The forger signs a receipt for the right batch, but with the wrong key.
	resp := receiptResponse(forger, "acct-1", testConnector, h.Seq, h.Digest, 0, 0, testNow)
	if err := b.Accept(resp); err != nil {
		t.Fatalf("a forged receipt must not stop reporting: %v", err)
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0].Receipt == nil || lines[0].Reason != "bad_signature" {
		t.Fatalf("line = %+v", lines[0])
	}
}

func TestBatcherKeepsReceiptForAnotherBatchAsFailed(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	journal := filepath.Join(t.TempDir(), "report-x.receipts.jsonl")
	b := newTestBatcher(t, k, journal)
	if _, _, err := b.Seal("events", "/agent/events", []byte(`{"events":[]}`)); err != nil {
		t.Fatal(err)
	}
	h, _ := b.chain.Pending()
	// A valid signature over a receipt for a different batch sequence.
	resp := receiptResponse(k, "acct-1", testConnector, h.Seq+1, h.Digest, 0, 0, testNow)
	if err := b.Accept(resp); err != nil {
		t.Fatal(err)
	}
	lines, _ := ReadReceiptJournal(journal)
	if len(lines) != 1 || lines[0].Reason != "wrong_batch_seq" {
		t.Fatalf("line = %+v", lines[0])
	}
}

// TestBatcherKeepsNoneWhenNoReceipt is the older deployment: no receipt in the
// answer, so the line says none and reporting goes on.
func TestBatcherKeepsNoneWhenNoReceipt(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	journal := filepath.Join(t.TempDir(), "report-x.receipts.jsonl")
	b := newTestBatcher(t, k, journal)
	if _, _, err := b.Seal("events", "/agent/events", []byte(`{"events":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := b.Accept([]byte(`{"accepted":0,"duplicates":0,"rejected":0}`)); err != nil {
		t.Fatal(err)
	}
	lines, _ := ReadReceiptJournal(journal)
	if len(lines) != 1 || lines[0].Receipt != nil || lines[0].Reason != ReasonNone {
		t.Fatalf("line = %+v", lines[0])
	}
}

// --- the journal mechanics on their own ---

func receiptLineFor(seq int64, sentAt time.Time) ReceiptLine {
	return ReceiptLine{
		BatchDigest: "sha256:" + "aa",
		BatchSeq:    seq,
		Route:       "events",
		SentAt:      sentAt.UTC().Format(time.RFC3339),
		Reason:      ReasonNone,
	}
}

func TestReceiptJournalChains(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	for i := int64(1); i <= 3; i++ {
		if err := j.append(receiptLineFor(i, testNow), testNow); err != nil {
			t.Fatal(err)
		}
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	if lines[0].Prev != "" {
		t.Errorf("first line prev = %q, want empty", lines[0].Prev)
	}
	for i := 1; i < len(lines); i++ {
		if lines[i].Prev != hoststmt.Digest(lines[i-1].Raw) {
			t.Errorf("line %d prev does not chain", i)
		}
	}
	if at, ok := ChainBreak(lines); !ok {
		t.Errorf("chain reported broken at %d", at)
	}
}

// rewriteLinesRaw writes raw lines to the journal with a plain write, standing
// in for an edit that bypasses the appender.
func rewriteLinesRaw(t *testing.T, path string, raws [][]byte) {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range raws {
		buf.Write(r)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func seededJournal(t *testing.T) (string, [][]byte) {
	t.Helper()
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	for i := int64(1); i <= 3; i++ {
		if err := j.append(receiptLineFor(i, testNow), testNow); err != nil {
			t.Fatal(err)
		}
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	raws := make([][]byte, len(lines))
	for i, l := range lines {
		raws[i] = l.Raw
	}
	return journal, raws
}

func TestReceiptJournalDetectsEdit(t *testing.T) {
	journal, raws := seededJournal(t)
	// Edit the middle line's bytes, keeping valid JSON.
	raws[1] = bytes.Replace(raws[1], []byte(`"batch_seq":2`), []byte(`"batch_seq":9`), 1)
	rewriteLinesRaw(t, journal, raws)
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ChainBreak(lines); ok {
		t.Fatal("an edited line was not caught")
	}
}

func TestReceiptJournalDetectsRemoval(t *testing.T) {
	journal, raws := seededJournal(t)
	rewriteLinesRaw(t, journal, [][]byte{raws[0], raws[2]}) // drop the middle
	lines, _ := ReadReceiptJournal(journal)
	if _, ok := ChainBreak(lines); ok {
		t.Fatal("a removed line was not caught")
	}
}

func TestReceiptJournalDetectsSwap(t *testing.T) {
	journal, raws := seededJournal(t)
	rewriteLinesRaw(t, journal, [][]byte{raws[1], raws[0], raws[2]})
	lines, _ := ReadReceiptJournal(journal)
	if _, ok := ChainBreak(lines); ok {
		t.Fatal("two swapped lines were not caught")
	}
}

func TestReceiptJournalRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "secret")
	if err := os.WriteFile(outside, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "r.receipts.jsonl")
	if err := os.Symlink(outside, journal); err != nil {
		t.Fatal(err)
	}
	err := (&receiptJournal{path: journal}).append(receiptLineFor(1, testNow), testNow)
	if !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Fatalf("append through a symlink: err = %v", err)
	}
	if _, err := ReadReceiptJournal(journal); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Fatalf("read through a symlink: err = %v", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "do not touch" {
		t.Fatalf("the file the symlink pointed at was written: %q", b)
	}
}

func TestReceiptJournalDropsOldLines(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	old := testNow.Add(-40 * 24 * time.Hour)
	if err := j.append(receiptLineFor(1, old), old); err != nil {
		t.Fatal(err)
	}
	if err := j.append(receiptLineFor(2, old), old); err != nil {
		t.Fatal(err)
	}
	// A fresh append a day or more after the last trim drops the two lines older
	// than the 30-day window.
	if err := j.append(receiptLineFor(3, testNow), testNow); err != nil {
		t.Fatal(err)
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0].BatchSeq != 3 {
		t.Fatalf("lines = %+v, want only seq 3", lines)
	}
}

func TestReceiptJournalCapDropsOldest(t *testing.T) {
	orig := receiptMaxBytes
	receiptMaxBytes = 400
	defer func() { receiptMaxBytes = orig }()

	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	for i := int64(1); i <= 20; i++ {
		if err := j.append(receiptLineFor(i, testNow), testNow); err != nil {
			t.Fatal(err)
		}
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || len(lines) >= 20 {
		t.Fatalf("lines = %d, want the oldest dropped under the cap", len(lines))
	}
	// The newest line is always kept; the oldest ones went first.
	if lines[len(lines)-1].BatchSeq != 20 {
		t.Fatalf("last kept seq = %d, want 20", lines[len(lines)-1].BatchSeq)
	}
	if lines[0].BatchSeq == 1 {
		t.Fatalf("the oldest line was not dropped under the cap")
	}
	// What remains must still read as a whole file under the cap.
	total := 0
	for _, l := range lines {
		total += len(l.Raw) + 1
	}
	if total > receiptMaxBytes {
		t.Fatalf("journal is %d bytes, over the %d cap", total, receiptMaxBytes)
	}
}

// An append reads no line: the journal is read once, and after that each line
// is one write, with at most a look at the journal's last byte before it. It
// once read and parsed the whole journal for every batch, so a journal the
// agent cannot read, but can still append to, now takes the line where it
// once failed.
func TestAReceiptAppendDoesNotReadTheJournal(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	if err := j.append(receiptLineFor(1, testNow), testNow); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(journal, 0o200); err != nil {
		t.Fatal(err)
	}
	if err := j.append(receiptLineFor(2, testNow), testNow); err != nil {
		t.Fatalf("the second append read the journal: %v", err)
	}
	if err := os.Chmod(journal, 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[1].Prev != hoststmt.Digest(lines[0].Raw) {
		t.Fatalf("lines = %+v, want two chained lines", lines)
	}
}

// A journal at the cap is trimmed to three quarters of it, not to just under
// it, so the next appends do not each rewrite the whole journal.
func TestAReceiptJournalPastTheCapIsTrimmedWithRoomToGrow(t *testing.T) {
	orig := receiptMaxBytes
	receiptMaxBytes = 1000
	defer func() { receiptMaxBytes = orig }()
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	inode := func() uint64 {
		fi, err := os.Stat(journal)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Sys().(*syscall.Stat_t).Ino
	}
	seq := int64(0)
	for prev := int64(-1); j.size > prev; {
		prev = j.size
		seq++
		if err := j.append(receiptLineFor(seq, testNow), testNow); err != nil {
			t.Fatal(err)
		}
		if seq > 1000 {
			t.Fatal("the journal never passed the cap")
		}
	}
	if j.size > int64(receiptMaxBytes)/4*3 {
		t.Fatalf("after the trim the journal is %d bytes, want at most three quarters of %d", j.size, receiptMaxBytes)
	}
	before := inode()
	seq++
	if err := j.append(receiptLineFor(seq, testNow), testNow); err != nil {
		t.Fatal(err)
	}
	if inode() != before {
		t.Error("the append after a trim rewrote the journal")
	}
}

// A write cut short by a crash leaves a last line with no newline. It is not a
// line: a read leaves it out, and the next append drops it first. Appended
// after, the new line joined onto it and broke the chain at that line for good.
func TestATornLastLineIsDroppedBeforeTheNextAppend(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	j := &receiptJournal{path: journal}
	for i := int64(1); i <= 2; i++ {
		if err := j.append(receiptLineFor(i, testNow), testNow); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"prev":"sha256:aa","batch_seq":3,"rou`); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if lines, err := ReadReceiptJournal(journal); err != nil || len(lines) != 2 {
		t.Fatalf("read %d lines, err %v; want the 2 complete ones", len(lines), err)
	}
	again := &receiptJournal{path: journal} // as after a restart
	if err := again.append(receiptLineFor(3, testNow), testNow); err != nil {
		t.Fatal(err)
	}
	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 || lines[2].BatchSeq != 3 || lines[2].Unreadable {
		t.Fatalf("lines after the append: %d, last %+v", len(lines), lines[len(lines)-1])
	}
	if at, ok := ChainBreak(lines); !ok {
		t.Fatalf("the chain breaks at line %d after a torn write", at)
	}
}

// Each kept line records the enrollment its receipt was verified under, so a
// later re-enrollment does not make it read as a failure.
func TestAKeptReceiptRecordsItsEnrollment(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")
	b := newTestBatcher(t, k, journal)
	b.keyID = "kid-1"
	b.last = sealed{digest: "sha256:" + strings.Repeat("ab", 32), seq: 1, route: "events", sentAt: testNow}
	b.keepReceipt(nil)
	lines, err := ReadReceiptJournal(journal)
	if err != nil || len(lines) != 1 {
		t.Fatalf("lines %d, err %v", len(lines), err)
	}
	if lines[0].Connector != testConnector || lines[0].KeyID != "kid-1" {
		t.Fatalf("line records connector %q and key %q", lines[0].Connector, lines[0].KeyID)
	}
}
