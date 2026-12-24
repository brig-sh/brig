// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestLeaseStoreRoundTrip(t *testing.T) {
	s := newSigner(t)
	state := t.TempDir()
	st := NewLeaseStore(state)
	if _, ok := st.Load(testDeployment); ok {
		t.Fatal("a lease from nowhere")
	}
	l := s.verified(t, statementMap(policyMap("team", 5, docYAML)), testNow, nil)
	if err := st.Accept(testDeployment, l); err != nil {
		t.Fatal(err)
	}
	got, ok := st.Load(testDeployment)
	if !ok {
		t.Fatal("no lease after Accept")
	}
	// What was stored verifies again, so it is never trusted from disk unverified.
	back, err := VerifyLease(s.record(), got.Statement, got.Signature, got.KeyID, testNow, st.Floors(testDeployment), nil)
	if err != nil {
		t.Fatal(err)
	}
	if back.Policy == nil || back.Policy.Scope != "team" || back.Policy.HeadSeq != 5 {
		t.Errorf("lease = %+v", back)
	}
	if f := st.Floors(testDeployment); f["team"] != 5 || len(f) != 1 {
		t.Errorf("floors = %v", f)
	}
	if _, ok := st.Load("https://other.example"); ok {
		t.Error("a lease of another deployment")
	}
}

func TestLeaseStoreFloorOnlyRises(t *testing.T) {
	s := newSigner(t)
	st := NewLeaseStore(t.TempDir())
	for _, c := range []struct {
		scope string
		seq   int64
		want  map[string]int64
	}{
		{"team", 5, map[string]int64{"team": 5}},
		{"team", 3, map[string]int64{"team": 5}},
		{"team", 5, map[string]int64{"team": 5}},
		{"team", 8, map[string]int64{"team": 8}},
		{"org", 2, map[string]int64{"team": 8, "org": 2}},
	} {
		l := s.verified(t, statementMap(policyMap(c.scope, c.seq, docYAML)), testNow, nil)
		if err := st.Accept(testDeployment, l); err != nil {
			t.Fatal(err)
		}
		got := st.Floors(testDeployment)
		if len(got) != len(c.want) {
			t.Fatalf("floors = %v, want %v", got, c.want)
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Fatalf("floors = %v, want %v", got, c.want)
			}
		}
	}
	// A lease with no policy leaves the floors as they are.
	if err := st.Accept(testDeployment, s.verified(t, statementMap(nil), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	if st.Floors(testDeployment)["team"] != 8 {
		t.Errorf("floors = %v", st.Floors(testDeployment))
	}
}

func TestLeaseStoreFilesAreAtomicAndPrivate(t *testing.T) {
	s := newSigner(t)
	state := t.TempDir()
	st := NewLeaseStore(state)
	if err := st.Accept(testDeployment, s.verified(t, statementMap(policyMap("team", 1, docYAML)), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(state, "host")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("%d files in %s, want a lease and a floor, and no temporary file", len(entries), dir)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v", fi.Mode().Perm())
	}
	for _, e := range entries {
		if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", e.Name(), fi.Mode().Perm())
		}
	}
}

func TestLeaseStoreCorruptAndMissing(t *testing.T) {
	s := newSigner(t)
	state := t.TempDir()
	st := NewLeaseStore(filepath.Join(state, "not", "yet"))
	if _, ok := st.Load(testDeployment); ok || len(st.Floors(testDeployment)) != 0 {
		t.Fatal("a lease or floor from a missing directory")
	}
	if err := st.Forget(testDeployment); err != nil {
		t.Errorf("Forget on a missing directory: %v", err)
	}
	if err := st.Accept(testDeployment, s.verified(t, statementMap(policyMap("team", 4, docYAML)), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"lease", "floor"} {
		path := st.path(kind, testDeployment)
		for name, content := range map[string]string{
			"garbage": "\x00not json", "empty": "", "an array": "[]", "another version": `{"v":2}`,
			"another deployment": `{"v":1,"deployment":"https://x.example","floors":{"team":1},"statement":"AA==","signature":"AA==","key_id":"k"}`,
		} {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, ok := st.Load(testDeployment); kind == "lease" && ok {
				t.Errorf("%s: a lease from a corrupt file", name)
			}
			if f := st.Floors(testDeployment); kind == "floor" && len(f) != 0 {
				t.Errorf("%s: floors %v from a corrupt file", name, f)
			}
		}
	}
	// A directory where the file should be reads as no lease.
	path := st.path("lease", testDeployment)
	os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Load(testDeployment); ok {
		t.Error("a lease from a directory")
	}
}

// A stored lease whose bytes or key no longer match the record is ignored by
// the decision: the file is never trusted.
func TestStoredLeaseThatNoLongerVerifiesIsIgnored(t *testing.T) {
	s := newSigner(t)
	st := NewLeaseStore(t.TempDir())
	if err := st.Accept(testDeployment, s.verified(t, statementMap(policyMap("team", 4, docYAML)), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	stored, _ := st.Load(testDeployment)
	rec := s.record()
	if d := Decide(Input{Record: &rec, FetchErr: ErrUnreachable, Stored: &stored, Now: testNow}); d.Outcome != Cached {
		t.Fatalf("outcome = %s, want cached", d.Outcome)
	}
	// The record's key changed (another enrollment): the old lease is no lease.
	rec.SigningPublicKey = newSigner(t).pub
	if d := Decide(Input{Record: &rec, FetchErr: ErrUnreachable, Stored: &stored, Now: testNow}); d.Outcome != NoLease {
		t.Errorf("outcome = %s, want no lease", d.Outcome)
	}
	// The file was edited.
	rec = s.record()
	path := st.path("lease", testDeployment)
	blob, _ := os.ReadFile(path)
	var f storedLease
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	f.Statement[len(f.Statement)-3] ^= 1
	blob, _ = json.Marshal(f)
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	edited, ok := st.Load(testDeployment)
	if !ok {
		t.Fatal("the edited file did not load as a file")
	}
	if d := Decide(Input{Record: &rec, FetchErr: ErrUnreachable, Stored: &edited, Now: testNow}); d.Outcome != NoLease {
		t.Errorf("outcome = %s after an edit, want no lease", d.Outcome)
	}
}

func TestLeaseStoreForget(t *testing.T) {
	s := newSigner(t)
	st := NewLeaseStore(t.TempDir())
	const other = "https://other.example"
	l := s.verified(t, statementMap(policyMap("team", 4, docYAML)), testNow, nil)
	for _, d := range []string{testDeployment, other} {
		if err := st.Accept(d, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Forget(testDeployment); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Load(testDeployment); ok || len(st.Floors(testDeployment)) != 0 {
		t.Error("the lease or floors survived Forget")
	}
	if _, ok := st.Load(other); !ok || st.Floors(other)["team"] != 4 {
		t.Error("another deployment's files went")
	}
	if err := st.Forget(testDeployment); err != nil {
		t.Errorf("a second Forget: %v", err)
	}
}

// A lease file is named by the hash of its deployment. One that names another
// deployment was planted or copied, and must not put that name in a run's line.
func TestLeaseStoreDeploymentsSkipsAMisnamedFile(t *testing.T) {
	st := NewLeaseStore(t.TempDir())
	const kept, planted = "https://one.example", "https://planted.example"
	for _, d := range []string{kept, planted} {
		if err := st.Accept(d, Lease{Signed: Signed{Statement: []byte("s"), Signature: []byte("g"), KeyID: "k"}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := st.deployments(); !slices.Equal(got, []string{kept, planted}) {
		t.Fatalf("deployments = %q, want both before the rename", got)
	}
	// The same bytes under the name of a third deployment's file.
	if err := os.Rename(st.path("lease", planted), st.path("lease", "https://third.example")); err != nil {
		t.Fatal(err)
	}
	if got := st.deployments(); !slices.Equal(got, []string{kept}) {
		t.Errorf("deployments = %q, want only %q", got, kept)
	}
}

func TestDefaultLeaseStoreFollowsBrigStateDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", dir)
	st, err := DefaultLeaseStore()
	if err != nil {
		t.Fatal(err)
	}
	if st.Dir() != filepath.Join(dir, "host") {
		t.Errorf("Dir = %s", st.Dir())
	}
	if err := ForgetLeases(testDeployment); err != nil {
		t.Error(err)
	}
}

// Two accepts that run together each raise their own scope, and neither loses
// the other's raise.
func TestLeaseStoreConcurrentRaisesKeepEveryScope(t *testing.T) {
	s := newSigner(t)
	st := NewLeaseStore(t.TempDir())
	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	var leases []Lease
	for i := 0; i < n; i++ {
		leases = append(leases, s.verified(t, statementMap(policyMap(fmt.Sprintf("scope-%d", i), int64(i+1), docYAML)), testNow, nil))
	}
	for _, l := range leases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- st.Accept(testDeployment, l)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	floors := st.Floors(testDeployment)
	for i := 0; i < n; i++ {
		if floors[fmt.Sprintf("scope-%d", i)] != int64(i+1) {
			t.Errorf("floors = %v, a raise was lost", floors)
			break
		}
	}
}

// The lease is written before the floor: when the lease cannot be written,
// no floor above every lease on disk is left behind.
func TestLeaseStoreFailedLeaseWriteLeavesNoFloor(t *testing.T) {
	s := newSigner(t)
	state := t.TempDir()
	st := NewLeaseStore(state)
	l := s.verified(t, statementMap(policyMap("team", 5, docYAML)), testNow, nil)
	// A directory where the lease file goes makes the rename fail.
	if err := os.MkdirAll(st.path("lease", testDeployment), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := st.Accept(testDeployment, l); err == nil {
		t.Fatal("Accept succeeded with the lease path blocked")
	}
	if f := st.Floors(testDeployment); len(f) != 0 {
		t.Errorf("floors = %v after a failed lease write", f)
	}
}

// MkdirAll leaves an existing directory as it was, so the store tightens it.
func TestStoreTightensAnExistingHostDirectory(t *testing.T) {
	s := newSigner(t)
	state := t.TempDir()
	dir := filepath.Join(state, HostDirName)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := NewLeaseStore(state).Accept(testDeployment, s.verified(t, statementMap(nil), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("after Accept the directory mode = %v", fi.Mode().Perm())
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := AppendJournal(state, JournalEntry{V: 1}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("after AppendJournal the directory mode = %v", fi.Mode().Perm())
	}
}

// Two runs that accept different revisions together leave the higher lease
// and the higher floor on disk, whichever finishes last.
func TestLeaseStoreConcurrentAcceptKeepsHigherRevision(t *testing.T) {
	s := newSigner(t)
	for i := 0; i < 20; i++ {
		st := NewLeaseStore(t.TempDir())
		low := s.verified(t, statementMap(policyMap("team", 3, docYAML)), testNow, nil)
		high := s.verified(t, statementMap(policyMap("team", 9, docYAML)), testNow, nil)
		var wg sync.WaitGroup
		for _, l := range []Lease{low, high} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := st.Accept(testDeployment, l); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if f := st.Floors(testDeployment); f["team"] != 9 {
			t.Fatalf("floors = %v, want team 9", f)
		}
		got, ok := st.Load(testDeployment)
		if !ok || string(got.Statement) != string(high.Statement) {
			t.Fatal("the stored lease is not the higher revision")
		}
	}
}

// Verified keeps the last lease it verified, but only for the record, the
// lease file and the floor file it verified against: another pinned key, an
// edited lease or a raised floor each verify afresh, and a lease that does not
// verify against them is refused, not served from the cache.
func TestVerifiedReusesALeaseOnlyForWhatItVerifiedAgainst(t *testing.T) {
	s := newSigner(t)
	st := NewLeaseStore(t.TempDir())
	if _, err := st.Verified(s.record(), testNow); !errors.Is(err, ErrNoLease) {
		t.Fatalf("no lease stored: err = %v, want ErrNoLease", err)
	}
	if err := st.Accept(testDeployment, s.verified(t, statementMap(policyMap("team", 4, docYAML)), testNow, nil)); err != nil {
		t.Fatal(err)
	}
	if l, err := st.Verified(s.record(), testNow); err != nil || l.Policy == nil || l.Policy.HeadSeq != 4 {
		t.Fatalf("Verified = %+v, %v", l, err)
	}

	other := s.record()
	other.SigningPublicKey = newSigner(t).pub
	if _, err := st.Verified(other, testNow); err == nil {
		t.Error("a lease verified for one pinned key was served for another")
	}

	path := st.path("floor", testDeployment)
	blob, err := json.Marshal(storedFloors{V: 1, Deployment: testDeployment, Floors: map[string]int64{"team": 5}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Verified(s.record(), testNow); !errors.Is(err, ErrOlderLease) {
		t.Errorf("after the floor rose past the lease: err = %v, want ErrOlderLease", err)
	}

	path = st.path("lease", testDeployment)
	blob, _ = os.ReadFile(path)
	var f storedLease
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	f.Statement[len(f.Statement)-3] ^= 1
	blob, _ = json.Marshal(f)
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(st.path("floor", testDeployment)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Verified(s.record(), testNow); err == nil {
		t.Error("an edited lease was served from the cache")
	}
}

// A floor file written before issued_at was kept still loads: the floors are
// read as before and every issued_at is the zero time, which refuses nothing.
func TestAFloorFileWithNoIssuedAtStillLoads(t *testing.T) {
	st := NewLeaseStore(t.TempDir())
	if err := ensureDir(st.Dir()); err != nil {
		t.Fatal(err)
	}
	blob := `{"v":1,"deployment":"` + testDeployment + `","floors":{"team":5}}`
	if err := os.WriteFile(st.path("floor", testDeployment), []byte(blob), 0o600); err != nil {
		t.Fatal(err)
	}
	if f := st.Floors(testDeployment); f["team"] != 5 || len(f) != 1 {
		t.Errorf("floors = %v", f)
	}
	if got := st.FloorIssued(testDeployment); len(got) != 0 {
		t.Errorf("issued_at = %v, want none", got)
	}
	s := newSigner(t)
	l := s.verified(t, relaxedAt(testNow.Add(-time.Minute), true), testNow, nil)
	if _, err := VerifyLease(s.record(), l.Statement, l.Signature, l.KeyID, testNow, st.Floors(testDeployment), st.FloorIssued(testDeployment)); err != nil {
		t.Errorf("a relaxed lease at the floor of an old file: %v", err)
	}
}
