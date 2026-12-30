// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/wrap"
)

// HostDirName is the directory of the state directory that holds what this
// package keeps on disk: the last lease and the head_seq floors of each
// deployment, and the run journal. None of it is secret.
const HostDirName = "host"

// maxStateFile bounds a file read from the state directory.
const maxStateFile = 4 << 20

// LeaseStore keeps, per deployment, the last lease that was accepted, the
// highest head_seq accepted for each policy scope, and the issued_at of the
// newest lease accepted at that head_seq. The files are non-secret:
// a lease on disk is re-verified against the host record when it is loaded, so
// a planted or edited one is ignored, and a floor on disk can be lowered by
// whoever can write the directory, which is the person who runs brig.
//
//	<state dir>/host/lease-<id>.json   the last accepted lease
//	<state dir>/host/floor-<id>.json   the head_seq floors, and issued_at
//	<state dir>/host/managed-lease-<id>.json
//	                                   a managed host's last managed lease
//
// where <id> is the first 16 hex digits of the SHA-256 of the deployment URL.
// The floor file is {"v":1,"deployment","floors":{scope:head_seq},
// "issued_at":{scope:time}}. issued_at was added later and is optional: a
// file without it, or a scope missing from it, reads as the zero time, which
// refuses nothing.
// A file that is missing or does not parse is no lease and no floor, never an
// error. Writes go to a temporary file in the directory and are renamed over
// the target. Files are 0600 in a 0700 directory.
type LeaseStore struct {
	dir string

	// mu guards verified, the last lease Verified verified and what it was
	// verified against.
	mu       sync.Mutex
	verified *verifiedLease
}

// NewLeaseStore is a LeaseStore under stateDir/host.
func NewLeaseStore(stateDir string) *LeaseStore {
	return &LeaseStore{dir: filepath.Join(stateDir, HostDirName)}
}

// DefaultLeaseStore is the LeaseStore of brig's state directory: BRIG_STATE_DIR,
// else ~/.brig.
func DefaultLeaseStore() (*LeaseStore, error) {
	dir, err := wrap.StateDir()
	if err != nil {
		return nil, err
	}
	return NewLeaseStore(dir), nil
}

// ForgetLeases deletes the stored lease and floors of a deployment, in brig's
// state directory. Logout calls it. Files that are not there are fine.
func ForgetLeases(deployment string) error {
	s, err := DefaultLeaseStore()
	if err != nil {
		return err
	}
	return s.Forget(deployment)
}

func (s *LeaseStore) path(kind, deployment string) string {
	return filepath.Join(s.dir, kind+"-"+hoststmt.ShortHash(deployment)+".json")
}

type storedLease struct {
	V          int    `json:"v"`
	Deployment string `json:"deployment"`
	Statement  []byte `json:"statement"`
	Signature  []byte `json:"signature"`
	KeyID      string `json:"key_id"`
}

type storedFloors struct {
	V          int              `json:"v"`
	Deployment string           `json:"deployment"`
	Floors     map[string]int64 `json:"floors"`
	// IssuedAt is the issued_at of the newest lease accepted at each scope's
	// floor. Optional, so a file written before it was kept still loads.
	IssuedAt map[string]time.Time `json:"issued_at,omitempty"`
}

// Load returns the stored lease of the deployment, unverified, and whether
// there is one.
func (s *LeaseStore) Load(deployment string) (Signed, bool) {
	l, _ := s.load(deployment)
	return l, l.KeyID != ""
}

// load is Load with the file's bytes as read, for Verified to key on.
func (s *LeaseStore) load(deployment string) (Signed, []byte) {
	blob := readFile(s.path("lease", deployment))
	var f storedLease
	if blob == nil || json.Unmarshal(blob, &f) != nil || f.V != 1 || f.Deployment != deployment ||
		len(f.Statement) == 0 || len(f.Signature) == 0 || f.KeyID == "" {
		return Signed{}, nil
	}
	return Signed{Statement: f.Statement, Signature: f.Signature, KeyID: f.KeyID}, blob
}

// deployments returns the deployments that have a lease file, sorted. The
// names are what the files say, unverified: whoever can write the directory
// can plant one. A directory or a file that cannot be read adds none.
func (s *LeaseStore) deployments() []string {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), "lease-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var f storedLease
		// The file is named by a hash of its deployment, so one deployment
		// has one file and is returned once.
		if path := filepath.Join(s.dir, e.Name()); readJSON(path, &f) && s.path("lease", f.Deployment) == path {
			names = append(names, f.Deployment)
		}
	}
	slices.Sort(names)
	return names
}

// Floors returns the head_seq floors of the deployment, empty when there are
// none.
func (s *LeaseStore) Floors(deployment string) Floors {
	floors, _, _ := s.floors(deployment)
	return floors
}

// FloorIssued returns the issued_at kept beside each head_seq floor of the
// deployment, empty when there is none.
func (s *LeaseStore) FloorIssued(deployment string) FloorIssued {
	_, issued, _ := s.floors(deployment)
	return issued
}

// floors is Floors and FloorIssued with the file's bytes as read, for
// Verified to key on. An issued_at is kept only for a scope that has a floor.
func (s *LeaseStore) floors(deployment string) (Floors, FloorIssued, []byte) {
	blob := readFile(s.path("floor", deployment))
	var f storedFloors
	if blob == nil || json.Unmarshal(blob, &f) != nil || f.V != 1 || f.Deployment != deployment {
		return Floors{}, FloorIssued{}, blob
	}
	out, issued := Floors{}, FloorIssued{}
	for k, v := range f.Floors {
		if v >= 0 {
			out[k] = v
			if t, ok := f.IssuedAt[k]; ok && !t.IsZero() {
				issued[k] = t
			}
		}
	}
	return out, issued, blob
}

// Accept keeps l, a lease that VerifyLease accepted, as the last lease of the
// deployment, and raises the floor of its policy scope to its head_seq. Both
// writes happen under one lock on the host directory, so two runs that start
// together cannot interleave them. The lease goes first. If the floor write
// then fails, the floor is lower than the lease on disk, which the next
// accepted lease raises; the other order would leave a floor above every lease
// on disk after a failed lease write, and the next outage would find the
// stored lease below the floor and hold none.
//
// A lease whose head_seq is below the floor already on disk was overtaken by a
// run that accepted a newer revision while this one was fetching. It is not
// stored, so the last lease on disk is never older than the floor. Neither is
// a lease at the floor that carries a relaxation and was issued before the
// issued_at kept beside the floor, for the reason VerifyLease refuses it.
//
// The issued_at beside a floor is the newest of the leases accepted at it. A
// higher head_seq sets it to that lease's issued_at.
func (s *LeaseStore) Accept(deployment string, l Lease) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	var floors Floors
	var issued FloorIssued
	if l.Policy != nil {
		floors, issued, _ = s.floors(deployment)
		cur, ok := floors[l.Policy.Scope]
		if ok && cur > l.Policy.HeadSeq {
			return nil
		}
		if ok && cur == l.Policy.HeadSeq && l.Relaxation != nil && l.IssuedAt.Before(issued[l.Policy.Scope]) {
			return nil
		}
	}
	if err := s.write(s.path("lease", deployment), storedLease{V: 1, Deployment: deployment,
		Statement: l.Statement, Signature: l.Signature, KeyID: l.KeyID}); err != nil {
		return err
	}
	if l.Policy == nil {
		return nil
	}
	scope := l.Policy.Scope
	switch cur, ok := floors[scope]; {
	case !ok || cur < l.Policy.HeadSeq:
		floors[scope], issued[scope] = l.Policy.HeadSeq, l.IssuedAt
	case l.IssuedAt.After(issued[scope]):
		issued[scope] = l.IssuedAt
	default:
		return nil
	}
	return s.write(s.path("floor", deployment), storedFloors{V: 1, Deployment: deployment, Floors: floors, IssuedAt: issued})
}

// AcceptManaged keeps l, a managed lease that VerifyManagedLease accepted, as
// the last managed lease of the deployment, so an agent that restarts can go
// on under it while it is unexpired. It is a file of its own: a managed lease
// has no head_seq floor, and the laptop's lease file is read by brig host
// status and by runs as a laptop lease.
func (s *LeaseStore) AcceptManaged(deployment string, l ManagedLease) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return s.write(s.path("managed-lease", deployment), storedLease{V: 1, Deployment: deployment,
		Statement: l.Statement, Signature: l.Signature, KeyID: l.KeyID})
}

// VerifiedManaged returns the kept managed lease of rec's deployment, verified
// against rec at now with VerifyManagedLease, or ErrNoLease when none is
// kept. Expiry is the caller's question, as for Verified: a planted or edited
// file does not verify, and an expired lease does.
func (s *LeaseStore) VerifiedManaged(rec HostRecord, now time.Time) (ManagedLease, error) {
	blob := readFile(s.path("managed-lease", rec.Deployment))
	var f storedLease
	if blob == nil || json.Unmarshal(blob, &f) != nil || f.V != 1 || f.Deployment != rec.Deployment ||
		len(f.Statement) == 0 || len(f.Signature) == 0 || f.KeyID == "" {
		return ManagedLease{}, ErrNoLease
	}
	return VerifyManagedLease(rec, f.Statement, f.Signature, f.KeyID, now)
}

// ForgetManaged deletes the kept managed lease of the deployment and leaves
// its other files. A file that is not there is fine.
func (s *LeaseStore) ForgetManaged(deployment string) error {
	if err := os.Remove(s.path("managed-lease", deployment)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// lock takes an exclusive flock on the host directory itself, so no lock file
// is left behind, and returns the release. The lock covers one read and one
// small write.
func (s *LeaseStore) lock() (func(), error) {
	if err := ensureDir(s.dir); err != nil {
		return nil, err
	}
	f, err := os.Open(s.dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// ensureDir creates dir 0700 and tightens one that already exists, which
// MkdirAll leaves as it was.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// Forget deletes the lease, the floors and the managed lease of the
// deployment.
func (s *LeaseStore) Forget(deployment string) error {
	var errs []error
	for _, p := range []string{s.path("lease", deployment), s.path("floor", deployment), s.path("managed-lease", deployment)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Dir is the directory the store writes under.
func (s *LeaseStore) Dir() string { return s.dir }

func (s *LeaseStore) write(path string, v any) error {
	blob, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.dir, path, blob)
}

// writeFileAtomic writes blob to path through a temporary file in dir, which is
// created 0700 when missing.
func writeFileAtomic(dir, path string, blob []byte) error {
	if err := ensureDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(blob); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// readJSON reads a small JSON file into v and reports whether it could. A
// missing, oversized or corrupt file is false.
func readJSON(path string, v any) bool {
	blob := readFile(path)
	return blob != nil && json.Unmarshal(blob, v) == nil
}

// readFile reads a small file whole, or returns nil when it is missing or
// oversized or cannot be read.
func readFile(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil || len(blob) > maxStateFile {
		return nil
	}
	return blob
}
