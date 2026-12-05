// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/cli"
)

var verifyNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// verifyRec is an enrolled record whose pinned signing key is a real composite
// key, so receipts can be verified against it.
func verifyRec(t *testing.T, dep string) (hostlease.HostRecord, compsigtest.Key) {
	t.Helper()
	k := compsigtest.GenerateKey(t)
	r := hostlease.HostRecord{
		Deployment: dep, ConnectorID: "c-42", Host: "dev-laptop", MachineID: "m1",
		Team: "sre", ReportOnly: true, HostKey: secretKey,
		SigningKeyID: compsig.KeyID(k.Public), SigningPublicKey: k.Public, SigningAlgorithm: compsig.Algorithm,
		ReportingKeyID: "r-9", ReportingKey: secretReportKey, ReportingCustody: "user-readable",
		EnrolledAt: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC),
	}
	return r, k
}

func digestFor(seq int64) string { return "sha256:" + fmt.Sprintf("%064x", seq) }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func receiptStatementBytes(account, connector string, seq int64, digest string, from, to int64, at time.Time) []byte {
	b, err := json.Marshal(struct {
		Type          string `json:"type"`
		Account       string `json:"account"`
		Connector     string `json:"connector"`
		BatchSeq      int64  `json:"batch_seq"`
		BatchDigest   string `json:"batch_digest"`
		LedgerFromSeq int64  `json:"ledger_from_seq"`
		LedgerToSeq   int64  `json:"ledger_to_seq"`
		ReceivedAt    string `json:"received_at"`
	}{"brig.batch-receipt/v0", account, connector, seq, digest, from, to, at.UTC().Format(time.RFC3339)})
	if err != nil {
		panic(err)
	}
	return b
}

func receiptBytes(k compsigtest.Key, account string, seq int64, digest string, from, to int64) *hostagent.ReceiptBytes {
	stmt := receiptStatementBytes(account, "c-42", seq, digest, from, to, verifyNow)
	return &hostagent.ReceiptBytes{Statement: b64(stmt), Signature: b64(k.Sign(stmt))}
}

// writeJournal writes lines to the journal for dep, chaining them by prev. It
// returns the journal path and the raw bytes of each line, so a test can tamper
// with one.
func writeJournal(t *testing.T, dep string, lines []hostagent.ReceiptLine) (string, [][]byte) {
	t.Helper()
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Dir(ls.Dir())
	path := hostlease.ReportFilesFor(stateDir, dep).Receipts
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	var raws [][]byte
	prev := ""
	for _, l := range lines {
		l.Prev = prev
		l.Raw = nil
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
		buf.Write(raw)
		buf.WriteByte('\n')
		sum := sha256.Sum256(raw)
		prev = "sha256:" + hex.EncodeToString(sum[:])
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, raws
}

func goodLine(k compsigtest.Key, seq int64, from, to int64) hostagent.ReceiptLine {
	d := digestFor(seq)
	return hostagent.ReceiptLine{
		BatchDigest: d, BatchSeq: seq, Route: "events", SentAt: verifyNow.UTC().Format(time.RFC3339),
		Receipt: receiptBytes(k, "acct-1", seq, d, from, to),
	}
}

func runVerify(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := hostCmd(&out, append([]string{"verify"}, args...))
	return out.String(), err
}

func TestVerifyGoodAndForged(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	forger := compsigtest.GenerateKey(t)

	l1 := goodLine(k, 1, 10, 12)
	l2 := goodLine(k, 2, 13, 13)
	l2.Receipt = receiptBytes(forger, "acct-1", 2, digestFor(2), 13, 13) // forged
	writeJournal(t, def, []hostagent.ReceiptLine{l1, l2})

	out, err := runVerify(t)
	if cli.ExitCode(err) != 1 {
		t.Fatalf("exit = %d, want 1; out:\n%s", cli.ExitCode(err), out)
	}
	for _, w := range []string{"Verified:", "Failed:", "batch 2: bad_signature", "Chain:", "intact"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestVerifyAllGoodExits0(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 10, 12), goodLine(k, 2, 13, 15)})
	out, err := runVerify(t)
	if err != nil {
		t.Fatalf("exit = %d (%v); out:\n%s", cli.ExitCode(err), err, out)
	}
	if !strings.Contains(out, "Batch range:       1-2 (no gap)") {
		t.Errorf("output lacks the range line:\n%s", out)
	}
}

func TestVerifyChainBrokenExits1(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	path, raws := writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 1, 1), goodLine(k, 2, 2, 2), goodLine(k, 3, 3, 3)})
	// Edit the middle line on disk; the next line's prev no longer matches.
	raws[1] = bytes.Replace(raws[1], []byte(`"batch_seq":2`), []byte(`"batch_seq":8`), 1)
	var buf bytes.Buffer
	for _, r := range raws {
		buf.Write(r)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runVerify(t)
	if cli.ExitCode(err) != 1 {
		t.Fatalf("exit = %d, want 1; out:\n%s", cli.ExitCode(err), out)
	}
	if !strings.Contains(out, "broken at line 3") {
		t.Errorf("output lacks the broken-chain line:\n%s", out)
	}
}

func TestVerifySymlinkExits1(t *testing.T) {
	def := canon(t, signedIn)
	r, _ := verifyRec(t, def)
	setupVerify(t, r)
	ls, _ := openLeases()
	stateDir := filepath.Dir(ls.Dir())
	path := hostlease.ReportFilesFor(stateDir, def).Receipts
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	out, err := runVerify(t)
	if cli.ExitCode(err) != 1 {
		t.Fatalf("exit = %d, want 1; out:\n%s", cli.ExitCode(err), out)
	}
	if b, _ := os.ReadFile(outside); string(b) != "do not touch" {
		t.Fatalf("the file the symlink pointed at changed: %q", b)
	}
}

func TestVerifyUsageError(t *testing.T) {
	def := canon(t, signedIn)
	r, _ := verifyRec(t, def)
	setupVerify(t, r)
	if _, err := runVerify(t, "--bogus"); cli.ExitCode(err) != 2 {
		t.Fatalf("exit = %d, want 2", cli.ExitCode(err))
	}
}

func TestVerifyNotEnrolledExits0(t *testing.T) {
	setupVerify(t)
	out, err := runVerify(t)
	if err != nil {
		t.Fatalf("exit = %d (%v)", cli.ExitCode(err), err)
	}
	if !strings.Contains(out, "not enrolled") {
		t.Errorf("output lacks not-enrolled:\n%s", out)
	}
}

func TestVerifyJSON(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 10, 12)})
	out, err := runVerify(t, "--json")
	if err != nil {
		t.Fatalf("exit = %d (%v)", cli.ExitCode(err), err)
	}
	var doc struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Data       struct {
			Verified int    `json:"verified"`
			Account  string `json:"account"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.Kind != "HostVerify" || doc.APIVersion == "" || doc.Data.Verified != 1 || doc.Data.Account != "acct-1" {
		t.Errorf("doc = %+v", doc)
	}
}

// --- checkpoints ---

func checkpointFile(t *testing.T, k compsigtest.Key, account string, headSeq int64) string {
	t.Helper()
	stmt, err := json.Marshal(struct {
		Account    string `json:"account"`
		HeadSeq    int64  `json:"head_seq"`
		HeadDigest string `json:"head_digest"`
		PrevSeq    int64  `json:"prev_seq"`
		PrevDigest string `json:"prev_digest"`
		IssuedAt   string `json:"issued_at"`
	}{account, headSeq, digestFor(headSeq), 0, "", verifyNow.UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(map[string]string{"statement": b64(stmt), "signature": b64(k.Sign(stmt))})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyCheckpointCovers(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	// Receipt 1 lands at ledger 12, receipt 2 at ledger 20. A checkpoint at head
	// 15 covers the first and not the second.
	writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 10, 12), goodLine(k, 2, 16, 20)})
	cp := checkpointFile(t, k, "acct-1", 15)
	out, err := runVerify(t, "--checkpoint", cp)
	if err != nil {
		t.Fatalf("exit = %d (%v); out:\n%s", cli.ExitCode(err), err, out)
	}
	if !strings.Contains(out, "Checkpoint:        verified") || !strings.Contains(out, "Covered:           1") || !strings.Contains(out, "Not yet covered:   1") {
		t.Errorf("checkpoint coverage wrong:\n%s", out)
	}
}

func TestVerifyCheckpointWrongKeyExits1(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 10, 12)})
	other := compsigtest.GenerateKey(t)
	cp := checkpointFile(t, other, "acct-1", 15)
	out, err := runVerify(t, "--checkpoint", cp)
	if cli.ExitCode(err) != 1 {
		t.Fatalf("exit = %d, want 1; out:\n%s", cli.ExitCode(err), out)
	}
	if !strings.Contains(out, "not verified (bad_signature)") {
		t.Errorf("output lacks the checkpoint refusal:\n%s", out)
	}
}

func TestVerifyCheckpointWrongAccountExits1(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 10, 12)})
	cp := checkpointFile(t, k, "acct-2", 15) // signed well, but another account
	out, err := runVerify(t, "--checkpoint", cp)
	if cli.ExitCode(err) != 1 {
		t.Fatalf("exit = %d, want 1; out:\n%s", cli.ExitCode(err), out)
	}
	if !strings.Contains(out, "differs") {
		t.Errorf("output lacks the account mismatch:\n%s", out)
	}
}

// failRoundTripper fails the test if anything dials through it.
type failRoundTripper struct{ t *testing.T }

func (f failRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("brig host verify opened a network connection to %s", r.URL)
	return nil, fmt.Errorf("no network in verify")
}

func TestVerifyNeverDials(t *testing.T) {
	def := canon(t, signedIn)
	r, k := verifyRec(t, def)
	setupVerify(t, r)
	writeJournal(t, def, []hostagent.ReceiptLine{goodLine(k, 1, 10, 12)})

	saved := http.DefaultTransport
	http.DefaultTransport = failRoundTripper{t}
	defer func() { http.DefaultTransport = saved }()

	if _, err := runVerify(t); err != nil {
		t.Fatalf("exit = %d (%v)", cli.ExitCode(err), err)
	}
}

// setupVerify is setup with the verify clock, so stamped times are stable.
func setupVerify(t *testing.T, recs ...hostlease.HostRecord) {
	t.Helper()
	setup(t, true, recs...)
	now = func() time.Time { return verifyNow }
}

// After brig logout and brig login the host may pin another connector or key.
// A receipt kept under the earlier enrollment is reported as such and does not
// fail the verify; it once failed it for up to 30 days.
func TestVerifyReportsAnEarlierEnrollmentWithoutFailing(t *testing.T) {
	dep := canon(t, signedIn)
	rec, k := verifyRec(t, dep)
	setupVerify(t, rec)
	old := goodLine(compsigtest.GenerateKey(t), 1, 1, 1)
	old.Connector, old.KeyID = "connector-before", "kid-before"
	now := goodLine(k, 2, 2, 2)
	now.Connector, now.KeyID = rec.ConnectorID, rec.SigningKeyID
	writeJournal(t, dep, []hostagent.ReceiptLine{old, now})
	out, err := runVerify(t, "--json")
	if err != nil {
		t.Fatalf("verify exited with %v; want 0:\n%s", err, out)
	}
	if !strings.Contains(out, `"earlier_enrollment": 1`) || !strings.Contains(out, `"verified": 1`) || !strings.Contains(out, `"failed": 0`) {
		t.Fatalf("out = %s", out)
	}
}

// A line that does not parse fails the verify and is not counted as a batch
// with no receipt, nor as batch 0 in the sequence range.
func TestVerifyCountsAnUnreadableLineAsAFailure(t *testing.T) {
	dep := canon(t, signedIn)
	rec, k := verifyRec(t, dep)
	setupVerify(t, rec)
	path, raws := writeJournal(t, dep, []hostagent.ReceiptLine{goodLine(k, 4, 1, 1), goodLine(k, 5, 2, 2)})
	raws[1] = []byte(`{not json`)
	if err := os.WriteFile(path, append(bytes.Join(raws, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runVerify(t, "--json")
	if err == nil {
		t.Fatalf("verify passed with an unreadable line:\n%s", out)
	}
	for _, want := range []string{`"unreadable": 1`, `"none": 0`, `"seq_from": 4`, `"seq_to": 4`} {
		if !strings.Contains(out, want) {
			t.Fatalf("out lacks %s: %s", want, out)
		}
	}
}

// Receipts that name two accounts fail the verify, and a receipt whose batch
// wrote no ledger rows is counted apart from those a checkpoint covers.
func TestVerifyFlagsAnotherAccountAndCountsBatchesWithNoRows(t *testing.T) {
	dep := canon(t, signedIn)
	rec, k := verifyRec(t, dep)
	setupVerify(t, rec)
	other := goodLine(k, 3, 3, 3)
	other.Receipt = receiptBytes(k, "acct-2", 3, digestFor(3), 3, 3)
	writeJournal(t, dep, []hostagent.ReceiptLine{goodLine(k, 1, 1, 1), goodLine(k, 2, 0, 0), other})
	out, err := runVerify(t, "--json", "--checkpoint", checkpointFile(t, k, "acct-1", 10))
	if err == nil {
		t.Fatalf("verify passed with receipts of two accounts:\n%s", out)
	}
	for _, want := range []string{`"other_accounts": 1`, `"no_rows": 1`} {
		if !strings.Contains(out, want) {
			t.Fatalf("out lacks %s: %s", want, out)
		}
	}
}

// Each brig login mints a new reporting key and starts the batch sequence again
// at 1. The sequence is checked for the current key only, so a login does not
// read as a gap, and the receipts of the earlier login still verify: the
// deployment's key did not change.
func TestVerifyChecksTheSequenceOfTheCurrentReportingKey(t *testing.T) {
	dep := canon(t, signedIn)
	rec, k := verifyRec(t, dep)
	setupVerify(t, rec)
	var lines []hostagent.ReceiptLine
	for seq := int64(1); seq <= 3; seq++ {
		l := goodLine(k, seq, seq, seq)
		l.ReportingKey = "r-before"
		lines = append(lines, l)
	}
	for seq := int64(1); seq <= 2; seq++ {
		l := goodLine(k, seq, 3+seq, 3+seq)
		l.ReportingKey = rec.ReportingKeyID
		lines = append(lines, l)
	}
	writeJournal(t, dep, lines)
	out, err := runVerify(t, "--json")
	if err != nil {
		t.Fatalf("verify exited with %v; want 0:\n%s", err, out)
	}
	for _, want := range []string{`"verified": 5`, `"seq_from": 1`, `"seq_to": 2`, `"seq_gap": false`} {
		if !strings.Contains(out, want) {
			t.Fatalf("out lacks %s: %s", want, out)
		}
	}
}
