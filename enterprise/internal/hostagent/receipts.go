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
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The reporting agent keeps one line per batch in a receipts journal beside its
// chain. Each line records the batch it sent and the deployment's signed receipt
// for it, or no receipt with a reason when an older deployment sent none or a
// receipt did not verify. The lines are chained by a per-line "prev" digest, so
// a later edit of one line shows when the journal is read back. A receipt proves
// the deployment accepted a batch; it is not proof the journal has not since been
// rewritten by the host's own user account. The deployment's checkpoints are the
// authority for that, which brig host verify checks against.

const (
	// receiptMaxAge is how long a line is kept. Older lines are dropped when the
	// journal is trimmed.
	receiptMaxAge = 30 * 24 * time.Hour
	// receiptTrimEvery is how often the age bound is applied. Between trims a
	// line may outlive receiptMaxAge by up to this much.
	receiptTrimEvery = 24 * time.Hour
	// receiptReadLimit bounds a journal read. It is above the cap, so a journal at
	// the cap reads whole and one past it is refused as corrupt.
	receiptReadLimit = (64 << 20) + (1 << 20)
)

// receiptMaxBytes caps the journal. Once an append takes it past the cap, the
// oldest lines are dropped until it is three quarters of the cap, so a host
// that reports for a long time does not grow the file without bound, and a
// journal at the cap is not rewritten on every append. It is a var so a test
// can lower it without writing the cap.
var receiptMaxBytes = 64 << 20

// ReasonNone is the reason recorded when a batch carried no receipt, as an older
// deployment sends.
const ReasonNone = "none"

// ReceiptBytes is a receipt as the deployment sent it: the statement and the
// signature, each standard base64. They are kept verbatim so the verify command
// can re-check the signature with the pinned key over the exact bytes received.
type ReceiptBytes struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
}

// ReceiptLine is one line of the receipts journal.
type ReceiptLine struct {
	// Prev is the sha256 digest of the line before this one, or empty for the
	// first line kept, so an edit of a line breaks the next line's Prev.
	Prev string `json:"prev"`
	// BatchDigest and BatchSeq are the batch statement the host sent, and Route
	// and SentAt are its route and when it was sent.
	BatchDigest string `json:"batch_digest"`
	BatchSeq    int64  `json:"batch_seq"`
	Route       string `json:"route"`
	SentAt      string `json:"sent_at"`
	// Receipt is the deployment's receipt, or nil when none was sent. Reason is
	// why there is no verified receipt: ReasonNone when none was sent, or the
	// reason word of a receipt that did not verify. It is empty when the receipt
	// verified.
	Receipt *ReceiptBytes `json:"receipt"`
	Reason  string        `json:"reason,omitempty"`
	// Connector and KeyID are the enrollment the receipt was verified under:
	// the connector and the deployment signing key the host had pinned. After
	// brig logout and brig login a host can have another of either, and a
	// receipt from before is then from an earlier enrollment, not a failure.
	Connector string `json:"connector,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	// ReportingKey is the id of the host's own signing key the batch was
	// signed with. Each brig login mints a new one and starts its chain again
	// at sequence 1, so the sequence of batches is checked per reporting key.
	ReportingKey string `json:"reporting_key,omitempty"`
	// Raw is the exact bytes of this line as read, for the chain check. It is not
	// part of the line's JSON.
	Raw []byte `json:"-"`
	// Unreadable is set on a line that does not parse as a journal line.
	Unreadable bool `json:"-"`
}

// VerifyLine verifies the receipt a line carries, with the pinned key pub,
// against the batch the line records for connector. It returns the receipt
// and "" when it verifies, or the reason word when it does not: "unreadable"
// for halves that are not standard base64, else the refusal's reason. The
// agent verifies a receipt with it as it keeps one, and brig host verify as it
// reads one back, so both name a failure the same. l.Receipt must be set.
func VerifyLine(l ReceiptLine, connector string, pub *compsig.PublicKey) (hoststmt.Receipt, string) {
	stmt, serr := base64.StdEncoding.DecodeString(l.Receipt.Statement)
	sig, gerr := base64.StdEncoding.DecodeString(l.Receipt.Signature)
	if serr != nil || gerr != nil {
		return hoststmt.Receipt{}, "unreadable"
	}
	rcpt, err := hoststmt.VerifyReceipt(stmt, sig, pub, hoststmt.ReceiptExpect{
		Connector:   connector,
		BatchSeq:    l.BatchSeq,
		BatchDigest: l.BatchDigest,
	})
	if err != nil {
		var re *hoststmt.RefusalError
		if errors.As(err, &re) {
			return hoststmt.Receipt{}, re.Reason
		}
		return hoststmt.Receipt{}, "malformed"
	}
	return rcpt, ""
}

// ChainBreak reports the first line whose Prev does not match the digest of the
// line before it, so a later edit, removal or swap of a line shows. The first
// line's Prev is not checked: lines older than it may have been dropped by the
// age or size bound, so its Prev names a line no longer kept. ok is true when
// the chain is intact.
func ChainBreak(lines []ReceiptLine) (index int, ok bool) {
	for i := 1; i < len(lines); i++ {
		if lines[i].Prev != hoststmt.Digest(lines[i-1].Raw) {
			return i, false
		}
	}
	return 0, true
}

// ReadReceiptJournal reads the receipts journal at path through the host file
// rules: a missing journal reads as no lines and no error, and a symlink
// planted at the path is refused with hoststmt.ErrPlantedSymlink. Each
// returned line carries its Raw bytes for the chain check.
func ReadReceiptJournal(path string) ([]ReceiptLine, error) {
	lines, _, err := readReceiptJournal(path)
	return lines, err
}

// readReceiptJournal also reports the bytes of a last line with no newline. Each
// line is written with its newline in one append, so such a tail is a write that
// was cut short, by a crash or a power loss, or one still being written: it is
// not a line, and an append after it would join onto it.
func readReceiptJournal(path string) (lines []ReceiptLine, torn int, err error) {
	dir, name := filepath.Split(path)
	blob, err := hoststmt.ReadFile(dir, name, receiptReadLimit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if i := bytes.LastIndexByte(blob, '\n'); i < len(blob)-1 {
		torn = len(blob) - 1 - i
		blob = blob[:i+1]
	}
	for _, raw := range bytes.Split(blob, []byte{'\n'}) {
		if len(raw) == 0 {
			continue
		}
		var l ReceiptLine
		if json.Unmarshal(raw, &l) != nil {
			// A line that does not parse is kept as a raw-only line, so the chain
			// digest still covers it and a read does not silently skip a tampered
			// line.
			l = ReceiptLine{Unreadable: true}
		}
		l.Raw = raw
		lines = append(lines, l)
	}
	return lines, torn, nil
}

// receiptJournal appends to the receipts journal at path. It reads the journal
// once, for the digest of its last line, its size and its oldest line, and
// keeps those in memory after: each append is then one write with O_APPEND,
// and the journal is read and rewritten only to trim it, when an append takes
// it past the cap or once a day to drop the lines past the age bound. It once
// read, parsed and chained the whole journal on every batch the agent sent.
type receiptJournal struct {
	path string

	loaded  bool
	last    string    // the digest of the last line, "" when there is none
	size    int64     // the journal's size in bytes
	oldest  time.Time // when the first line was sent, zero when there is none
	trimmed time.Time // when the age bound was last applied
}

// append adds line to the journal. It sets the line's Prev to the digest of the
// last line kept, then trims the journal if this append calls for it.
func (j *receiptJournal) append(line ReceiptLine, now time.Time) error {
	if !j.loaded {
		lines, torn, err := readReceiptJournal(j.path)
		if err != nil {
			return err
		}
		if torn > 0 {
			// Drop the cut-short tail first: appended after, the new line would
			// join onto it and break the chain at that line for good.
			if err := writeReceiptLines(j.path, lines); err != nil {
				return err
			}
		}
		j.take(lines, now)
	}
	line.Prev, line.Raw = j.last, nil
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if err := hostlease.AppendLine(j.path, raw); err != nil {
		return err
	}
	j.last = hoststmt.Digest(raw)
	j.size += int64(len(raw)) + 1
	if j.oldest.IsZero() {
		j.oldest = receiptTime(line.SentAt, now)
	}
	aged := now.Sub(j.trimmed) >= receiptTrimEvery && j.oldest.Before(now.Add(-receiptMaxAge))
	if j.size <= int64(receiptMaxBytes) && !aged {
		return nil
	}
	return j.trim(now)
}

// take sets the in-memory state from the lines of the journal as read.
func (j *receiptJournal) take(lines []ReceiptLine, now time.Time) {
	j.loaded, j.last, j.size, j.oldest = true, "", 0, time.Time{}
	for _, l := range lines {
		j.size += int64(len(l.Raw)) + 1
	}
	if n := len(lines); n > 0 {
		j.last = hoststmt.Digest(lines[n-1].Raw)
		j.oldest = receiptTime(lines[0].SentAt, now)
	}
}

// trim drops the lines older than receiptMaxAge and then the oldest lines until
// the rest fit three quarters of the cap, and rewrites the journal whole,
// atomically. The last line, the one just added, is always kept.
func (j *receiptJournal) trim(now time.Time) error {
	j.trimmed = now
	lines, err := ReadReceiptJournal(j.path)
	if err != nil {
		return err
	}
	start := dropOldest(lines, now)
	if start > 0 {
		if err := writeReceiptLines(j.path, lines[start:]); err != nil {
			return err
		}
	}
	j.take(lines[start:], now)
	return nil
}

// dropOldest returns the index of the first line to keep: lines older than
// receiptMaxAge go first, then the oldest lines go until the rest fit three
// quarters of receiptMaxBytes. The last line is always kept.
func dropOldest(lines []ReceiptLine, now time.Time) int {
	cutoff := now.Add(-receiptMaxAge)
	start := 0
	for start < len(lines)-1 && receiptTime(lines[start].SentAt, now).Before(cutoff) {
		start++
	}
	total := 0
	for _, l := range lines[start:] {
		total += len(l.Raw) + 1
	}
	for start < len(lines)-1 && total > receiptMaxBytes/4*3 {
		total -= len(lines[start].Raw) + 1
		start++
	}
	return start
}

// receiptTime parses a line's SentAt for the age bound. A line whose time does
// not parse is treated as now, so a corrupt time is not a reason to drop a line;
// a tampered line shows in the chain check instead.
func receiptTime(s string, now time.Time) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return now
	}
	return t
}

// writeReceiptLines rewrites the journal at path whole, atomically, with lines.
func writeReceiptLines(path string, lines []ReceiptLine) error {
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l.Raw)
		buf.WriteByte('\n')
	}
	dir, name := filepath.Split(path)
	return hoststmt.WriteFile(dir, name, buf.Bytes())
}
