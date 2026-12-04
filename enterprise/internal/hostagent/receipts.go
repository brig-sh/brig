// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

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
	// journal is rewritten.
	receiptMaxAge = 30 * 24 * time.Hour
	// receiptReadLimit bounds a journal read. It is above the cap, so a journal at
	// the cap reads whole and one past it is refused as corrupt.
	receiptReadLimit = (64 << 20) + (1 << 20)
)

// receiptMaxBytes caps the journal. The oldest lines are dropped first to stay
// under it, so a host that reports for a long time does not grow the file
// without bound. It is a var so a test can lower it without writing the cap.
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
	// Raw is the exact bytes of this line as read, for the chain check. It is not
	// part of the line's JSON.
	Raw []byte `json:"-"`
}

// lineDigest is the chain digest of a journal line's raw bytes.
func lineDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ChainBreak reports the first line whose Prev does not match the digest of the
// line before it, so a later edit, removal or swap of a line shows. The first
// line's Prev is not checked: lines older than it may have been dropped by the
// age or size bound, so its Prev names a line no longer kept. ok is true when
// the chain is intact.
func ChainBreak(lines []ReceiptLine) (index int, ok bool) {
	for i := 1; i < len(lines); i++ {
		if lines[i].Prev != lineDigest(lines[i-1].Raw) {
			return i, false
		}
	}
	return 0, true
}

// ReadReceiptJournal reads the receipts journal at path through an os.Root,
// following no symlink. A missing journal reads as no lines and no error; a
// symlink planted at the path is refused with hoststmt.ErrPlantedSymlink. Each
// returned line carries its Raw bytes for the chain check.
func ReadReceiptJournal(path string) ([]ReceiptLine, error) {
	raws, _, err := readReceiptRaws(path)
	if err != nil {
		return nil, err
	}
	lines := make([]ReceiptLine, 0, len(raws))
	for _, raw := range raws {
		var l ReceiptLine
		if json.Unmarshal(raw, &l) != nil {
			// A line that does not parse is kept as a raw-only line, so the chain
			// digest still covers it and a read does not silently skip a tampered
			// line.
			l = ReceiptLine{}
		}
		l.Raw = append([]byte(nil), raw...)
		lines = append(lines, l)
	}
	return lines, nil
}

// readReceiptRaws reads the journal file at path through an os.Root and splits it
// into the raw bytes of each line, dropping a trailing empty line.
func readReceiptRaws(path string) (raws [][]byte, existed bool, err error) {
	dir, name := filepath.Split(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer root.Close()
	// Lstat before the open: a symlink is refused by name, whether it leads
	// inside the directory, where os.Root would follow it, or out of it.
	fi, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, false, hoststmt.ErrPlantedSymlink
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, hoststmt.ErrPlantedSymlink
		}
		return nil, false, err
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, receiptReadLimit+1))
	if err != nil {
		return nil, false, err
	}
	if len(blob) > receiptReadLimit {
		return nil, false, errors.New("the receipts journal is larger than the bound")
	}
	for _, part := range bytes.Split(blob, []byte{'\n'}) {
		if len(part) == 0 {
			continue
		}
		raws = append(raws, append([]byte(nil), part...))
	}
	return raws, true, nil
}

// appendReceiptLine adds line to the journal at path. It sets the line's Prev to
// the digest of the last line kept, drops lines older than receiptMaxAge, and
// caps the journal at receiptMaxBytes by dropping the oldest lines first. When no
// line is dropped it appends the one line; when a line is dropped, or the journal
// is new, it rewrites the file whole, atomically. Both paths go through an
// os.Root and refuse a symlink planted at the path, so nothing is written through
// a link.
func appendReceiptLine(path string, line ReceiptLine, now time.Time) error {
	existing, err := ReadReceiptJournal(path)
	if err != nil {
		return err
	}
	if n := len(existing); n > 0 {
		line.Prev = lineDigest(existing[n-1].Raw)
	}
	line.Raw = nil
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}

	raws := make([][]byte, 0, len(existing)+1)
	times := make([]time.Time, 0, len(existing)+1)
	for _, l := range existing {
		raws = append(raws, l.Raw)
		times = append(times, receiptTime(l.SentAt, now))
	}
	raws = append(raws, raw)
	times = append(times, now)

	start := dropOldest(raws, times, now)
	existed := len(existing) > 0
	if start == 0 && existed {
		return appendRaw(path, raw)
	}
	var buf bytes.Buffer
	for _, r := range raws[start:] {
		buf.Write(r)
		buf.WriteByte('\n')
	}
	return rewriteJournal(path, buf.Bytes())
}

// dropOldest returns the index of the first line to keep after the age and size
// bounds are applied: lines older than receiptMaxAge go first, then the oldest
// lines go until the rest fit receiptMaxBytes. The last line, the one just
// added, is always kept.
func dropOldest(raws [][]byte, times []time.Time, now time.Time) int {
	cutoff := now.Add(-receiptMaxAge)
	start := 0
	for start < len(raws)-1 && times[start].Before(cutoff) {
		start++
	}
	total := 0
	for _, r := range raws[start:] {
		total += len(r) + 1
	}
	for start < len(raws)-1 && total > receiptMaxBytes {
		total -= len(raws[start]) + 1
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

// appendRaw appends one line's bytes, with a newline, to the journal at path
// through an os.Root, refusing a symlink planted at the path.
func appendRaw(path string, raw []byte) error {
	root, name, err := openJournalRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	if fi, err := root.Lstat(name); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return hoststmt.ErrPlantedSymlink
	}
	f, err := root.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return hoststmt.ErrPlantedSymlink
		}
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// rewriteJournal writes blob as the whole journal at path atomically: a
// temporary file in the same directory, flushed, then renamed over the target.
// It goes through an os.Root and refuses a symlink planted at the target.
func rewriteJournal(path string, blob []byte) error {
	root, name, err := openJournalRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	if fi, err := root.Lstat(name); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return hoststmt.ErrPlantedSymlink
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := name + ".tmp-" + hex.EncodeToString(suffix)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := func(orig error) error {
		f.Close()
		root.Remove(tmp)
		return orig
	}
	if _, err := f.Write(blob); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		root.Remove(tmp)
		return err
	}
	return nil
}

// openJournalRoot opens an os.Root on the journal's directory, creating it 0700,
// and returns the root and the file's name within it.
func openJournalRoot(path string) (*os.Root, string, error) {
	dir, name := filepath.Split(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	return root, name, nil
}
