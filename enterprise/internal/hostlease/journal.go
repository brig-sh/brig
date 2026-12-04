// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"time"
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
	Deployment     string `json:"deployment,omitempty"`
	Ref            string `json:"ref"`
	ImageDigest    string `json:"image_digest"`
	PolicyScope    string `json:"policy_scope"`
	PolicyRevision string `json:"policy_revision"`
	LeaseState     string `json:"lease_state"`
	LeaseExpiresAt string `json:"lease_expires_at"`
}

// NewJournalEntry is the line for a run that started at now, under d. The
// caller has checked that the host is enrolled and the run was not refused.
func NewJournalEntry(now time.Time, sandbox, ref, imageDigest string, d Decision) JournalEntry {
	e := JournalEntry{V: 1, StartedAt: now.UTC().Format(time.RFC3339), Sandbox: sandbox,
		Deployment: d.Deployment, Ref: ref, ImageDigest: imageDigest, LeaseState: d.LeaseState()}
	if d.Lease != nil {
		e.LeaseExpiresAt = d.Lease.ExpiresAt.UTC().Format(time.RFC3339)
		if d.Lease.Policy != nil {
			e.PolicyScope, e.PolicyRevision = d.Lease.Policy.Scope, strconv.FormatInt(d.Lease.Policy.Revision, 10)
		}
	}
	return e
}

// AppendJournal appends e as one line to the journal under stateDir. The line
// is one write to a file opened for append, 0600, in a 0700 directory.
func AppendJournal(stateDir string, e JournalEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	dir := filepath.Join(stateDir, HostDirName)
	if err := ensureDir(dir); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, JournalName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
