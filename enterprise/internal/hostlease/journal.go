// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// JournalName is the file of the run journal, in the host directory of the
// state directory.
const JournalName = "runs.jsonl"

// JournalEntry is one line of the run journal: one run that started on this
// host. It holds names and digests only.
type JournalEntry struct {
	V         int    `json:"v"`
	StartedAt string `json:"started_at"`
	Sandbox   string `json:"sandbox"`
	// Deployment is the URL the run's lease came from, so the reporting agent of
	// one deployment can tell a run of its own from a run under another. It is
	// empty only for a line a build before this field wrote.
	Deployment string `json:"deployment,omitempty"`
	// BootedAt is the BootedAt of brig's boot record of the sandbox, in the
	// form FormatBootedAt writes, when this run booted it. It binds the line to
	// that one boot: a reporting agent takes a sandbox as its deployment's only
	// while the sandbox's boot record still holds this time. It is empty when
	// there was no boot record, when the run attached to a sandbox it found up,
	// and on a line a build before this field wrote.
	BootedAt       string `json:"booted_at,omitempty"`
	Ref            string `json:"ref"`
	ImageDigest    string `json:"image_digest"`
	PolicyScope    string `json:"policy_scope"`
	PolicyRevision string `json:"policy_revision"`
	LeaseState     string `json:"lease_state"`
	LeaseExpiresAt string `json:"lease_expires_at"`
	// RelaxationID is the id of the lease's relaxation when the run was to
	// put it in force on its sandbox. The line is written before the swap, so
	// it names the relaxation even when the swap then failed and the sandbox
	// stayed on the base policy. It names it too when the sandbox started
	// with routes of the relaxation and its egress stays the base. It is left
	// out when the run had none to put
	// in force, so the line of a run with no relaxation is the line it was
	// before relaxations.
	RelaxationID string `json:"relaxation_id,omitempty"`
}

// NewJournalEntry is the line for a run that started at now, under d. The
// caller has checked that the host is enrolled and the run was not refused.
func NewJournalEntry(now time.Time, sandbox, ref, imageDigest string, d Decision) JournalEntry {
	e := JournalEntry{V: 1, StartedAt: now.UTC().Format(time.RFC3339), Sandbox: sandbox,
		Deployment: d.Deployment, Ref: ref, ImageDigest: imageDigest, LeaseState: d.LeaseState()}
	if d.Lease != nil {
		e.LeaseExpiresAt = d.Lease.ExpiresAt.UTC().Format(time.RFC3339)
		if p := d.Lease.Policy; p != nil {
			e.PolicyRevision = strconv.FormatInt(p.Revision, 10)
			// An Empty policy binds nothing, so the run went under the local
			// rules, not the lease's base. Its scope is left out: the agent
			// swaps a relaxation only into a sandbox journaled under the
			// lease's scope, and a later revision of the same scope that is
			// not Empty would otherwise swap over the local rules and report
			// it applied.
			if !p.Empty {
				e.PolicyScope = p.Scope
			}
		}
	}
	return e
}

// bootedAtLayout is RFC 3339 in UTC with all nine digits of the nanoseconds,
// so a boot time read back compares equal to the boot record's own.
const bootedAtLayout = "2006-01-02T15:04:05.000000000Z"

// FormatBootedAt is t as a journal line's booted_at.
func FormatBootedAt(t time.Time) string {
	return t.UTC().Format(bootedAtLayout)
}

// ParseBootedAt reads a journal line's booted_at. It reports false for an
// empty value, and for one that is not a time in the form FormatBootedAt
// writes.
func ParseBootedAt(s string) (time.Time, bool) {
	t, err := time.Parse(bootedAtLayout, s)
	if err != nil || t.IsZero() {
		return time.Time{}, false
	}
	return t, true
}

// AppendJournal appends e as one line to the journal under stateDir.
func AppendJournal(stateDir string, e JournalEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return AppendLine(filepath.Join(stateDir, HostDirName, JournalName), line)
}

// AppendLine appends line and a newline to the JSONL journal at path, in one
// write to a file opened for append, 0600, in a 0700 directory. The run
// journal, the command journal and the receipts journal are all written by
// it, under the rules hoststmt keeps for every host file: no symlink is
// written through and nothing but a regular file is opened, since the host
// directory is the user's and a link or a FIFO can be planted in it.
//
// A journal cut short in its last line, as by a full disk or a power loss,
// gets a newline first. Written onto the fragment, line would not parse and
// would be lost. A journal whose end cannot be read takes the line as it is: a
// line that may join a fragment is worth more than none.
func AppendLine(path string, line []byte) error {
	dir, name := filepath.Split(path)
	if err := ensureDir(dir); err != nil {
		return err
	}
	var data []byte
	if cut, err := EndsMidLine(path); err == nil && cut {
		data = append(data, '\n')
	}
	data = append(data, line...)
	return hoststmt.AppendFile(dir, name, append(data, '\n'))
}

// EndsMidLine reports whether the journal at path is not empty and its last
// byte is not a newline. A missing journal is an empty one.
func EndsMidLine(path string) (bool, error) {
	dir, name := filepath.Split(path)
	f, err := hoststmt.OpenRead(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return false, err
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], fi.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// ErrJournalCut is ScanLines finding the journal shorter than the offset it
// was asked to scan from, as after a truncation: the caller scans it again
// from the start.
var ErrJournalCut = errors.New("the journal is shorter than the offset to scan from")

// ScanLines calls fn with each complete line of the JSONL journal at path from
// offset from on, until fn returns false, and returns the offset after the
// last line it passed to fn. The line is fn's only for the call. A missing
// journal has no lines. A last line with no newline yet is still being written
// and is left for a later scan. A read that fails partway is an error, with
// the offset reached: taken as the end, the lines after it would read as never
// written. The journal is opened under the rules AppendLine writes it by, so
// a symlink or a FIFO planted at the path is refused rather than read or
// waited on.
func ScanLines(path string, from int64, fn func(line []byte) bool) (int64, error) {
	dir, name := filepath.Split(path)
	f, err := hoststmt.OpenRead(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return from, nil
	}
	if err != nil {
		return from, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return from, err
	}
	if fi.Size() < from {
		return from, ErrJournalCut
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return from, err
	}
	return ScanReader(f, from, fn)
}

// ScanReader is ScanLines over a journal already open, with src at offset from.
func ScanReader(src io.Reader, from int64, fn func(line []byte) bool) (int64, error) {
	r := bufio.NewReaderSize(src, 64<<10)
	var line []byte
	var n int64
	for {
		chunk, err := r.ReadSlice('\n')
		n += int64(len(chunk))
		if len(line) <= maxJournalLine {
			line = append(line, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return from, nil
		}
		if err != nil {
			return from, err
		}
		from += n
		// A line longer than the bound is no line this build writes, and it is
		// skipped rather than held in memory whole.
		keep := len(line) <= maxJournalLine
		l := line[:len(line)-1]
		line, n = line[:0], 0
		if keep && !fn(l) {
			return from, nil
		}
	}
}

// maxJournalLine bounds one journal line ScanLines passes on.
const maxJournalLine = 1 << 20
