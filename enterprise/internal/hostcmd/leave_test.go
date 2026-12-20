// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// leaveEnv is a managed record for the default deployment, pinned to a key
// that signed the lease kept for it, in the seams of brig host.
type leaveEnv struct {
	dep, stateDir string
	rec           hostlease.HostRecord
	store         hostlease.Store
	key           compsigtest.Key
}

func newLeave(t *testing.T) *leaveEnv {
	t.Helper()
	e := &leaveEnv{dep: canon(t, signedIn)}
	key := compsigtest.GenerateKey(t)
	e.key = key
	e.rec = managedRec(e.dep)
	e.rec.SigningKeyID, e.rec.SigningPublicKey, e.rec.SigningAlgorithm = key.KeyID(), key.Public, compsig.Algorithm
	setup(t, false, e.rec)
	e.store, _ = openStore()
	keep(t, e.rec, signedLease(t, e.rec, key, leaseNow.Add(-time.Hour), 24*time.Hour, nil))
	ls, _ := openLeases()
	e.stateDir = filepath.Dir(ls.Dir())
	return e
}

func (e *leaveEnv) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := hostCmd(&out, append([]string{"leave"}, args...))
	msg := out.String()
	if err != nil {
		msg += err.Error()
	}
	noSecret(t, "leave output", msg, e.rec)
	if strings.Contains(msg, pubBytes) || strings.Contains(msg, "crenr_") {
		t.Errorf("leave output holds a key or a token: %q", msg)
	}
	return out.String(), err
}

func (e *leaveEnv) leaseKept() bool {
	ls, _ := openLeases()
	_, ok := ls.Load(e.dep)
	return ok
}

func (e *leaveEnv) marker() (string, bool) { return hostlease.ReadStopMarker(e.stateDir, e.dep) }

// orderStore checks, as the record is deleted, that the agent was told to
// stop and the leases are gone, and fails the first fails deletes.
type orderStore struct {
	hostlease.Store
	e     *leaveEnv
	t     *testing.T
	fails *int
}

func (s orderStore) Delete(dep string) error {
	if _, ok := s.e.marker(); !ok || s.e.leaseKept() {
		s.t.Error("the record was deleted before the stop marker and the lease delete")
	}
	if *s.fails > 0 {
		*s.fails--
		return errors.New("the item is locked")
	}
	return s.Store.Delete(dep)
}

func TestLeaveDeletesAManagedRecordAndSaysWhatIsLeft(t *testing.T) {
	e := newLeave(t)
	fails := 0
	openStore = func() (hostlease.Store, error) { return orderStore{e.store, e, t, &fails}, nil }
	out, err := e.run(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, w := range []string{"Host dev-laptop, connector c-42, leaves " + e.dep, "Deleted the host record and the stored leases",
		"Brig sends nothing to " + e.dep, "revokes connector c-42 in the Control Room", "still accepts the host key", "left running"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if _, err := e.store.Load(e.dep); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("the record is still kept: %v", err)
	}
	if e.leaseKept() {
		t.Error("the lease is still kept")
	}
	if _, ok := e.marker(); ok {
		t.Error("the stop marker stands after a leave")
	}
	var st bytes.Buffer
	if err := hostCmd(&st, []string{"status"}); err != nil || !strings.Contains(st.String(), "not enrolled") || strings.Contains(st.String(), "stop") {
		t.Errorf("status after leave: %v\n%s", err, st.String())
	}

	// Again: nothing to delete, exit 0, and leftovers of a logout go.
	if err := hostlease.WriteStopMarker(e.stateDir, e.dep, "logged out", leaseNow); err != nil {
		t.Fatal(err)
	}
	keep(t, e.rec, signedLease(t, e.rec, e.key, leaseNow, time.Hour, nil))
	out, err = e.run(t, e.dep)
	if err != nil || !strings.Contains(out, "not enrolled with "+e.dep) || strings.Contains(out, "Deleted") {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	if _, ok := e.marker(); ok || e.leaseKept() {
		t.Error("a leftover stop marker or lease survived a run with no record")
	}
}

// A delete that fails fails the command, says what is left, and keeps the
// agent stopped; the next run finishes the job.
func TestLeaveAfterAFailedDeleteFinishesOnTheNextRun(t *testing.T) {
	e := newLeave(t)
	fails := 1
	openStore = func() (hostlease.Store, error) { return orderStore{e.store, e, t, &fails}, nil }
	out, err := e.run(t)
	if err == nil || !strings.Contains(err.Error(), "the item is locked") || !strings.Contains(err.Error(), hostlease.RecordAccount(e.dep)) ||
		!strings.Contains(err.Error(), "Run brig host leave "+e.dep+" again") || strings.Contains(out, "Deleted") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if _, err := e.store.Load(e.dep); err != nil || e.leaseKept() {
		t.Fatalf("after the failure: record %v, lease kept %v", err, e.leaseKept())
	}
	if reason, ok := e.marker(); !ok || reason != stopLeaving {
		t.Errorf("stop marker = %q, %v", reason, ok)
	}
	if out, err := e.run(t); err != nil || !strings.Contains(out, "Deleted the host record") {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	if _, err := e.store.Load(e.dep); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("record after the second run: %v", err)
	}
	if _, ok := e.marker(); ok {
		t.Error("the stop marker stands after the second run")
	}
}

// Leases that cannot be deleted fail the command, and the record still goes,
// as brig logout does; the next run, with no record, deletes them.
func TestLeaveSaysWhenTheLeasesAreKept(t *testing.T) {
	e := newLeave(t)
	good := openLeases
	openLeases = func() (*hostlease.LeaseStore, error) { return nil, errors.New("no state directory") }
	out, err := e.run(t)
	if err == nil || !strings.Contains(err.Error(), "stored leases for "+e.dep+" are still kept") || !strings.Contains(out, "no state directory") ||
		!strings.Contains(out, "Until an administrator revokes connector ") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	openLeases = good
	if out, err := e.run(t); err != nil || e.leaseKept() {
		t.Fatalf("second run: %v, lease kept %v\n%s", err, e.leaseKept(), out)
	}
}

// With no state directory Brig tells no agent to stop, so a delete that fails
// after that does not say that one stopped.
func TestLeaveClaimsNoStopWithoutAStateDirectory(t *testing.T) {
	e := newLeave(t)
	openLeases = func() (*hostlease.LeaseStore, error) { return nil, errors.New("no state directory") }
	openStore = func() (hostlease.Store, error) { return refusedDelete{e.store}, nil }
	_, err := e.run(t)
	if err == nil || strings.Contains(err.Error(), "stopped the reporting agent") ||
		!strings.Contains(err.Error(), "could not tell the reporting agent to stop") {
		t.Fatalf("err = %v", err)
	}
}

// refusedDelete is a store whose deletes fail.
type refusedDelete struct{ hostlease.Store }

func (refusedDelete) Delete(string) error { return errors.New("the item is locked") }

// A second run, with the record gone, keeps the stop marker while an agent
// still holds the lock, and removes it once the agent is gone.
func TestLeaveAgainKeepsTheMarkerWhileAnAgentRuns(t *testing.T) {
	e := newLeave(t)
	if err := e.store.Delete(e.dep); err != nil {
		t.Fatal(err)
	}
	if err := hostlease.WriteStopMarker(e.stateDir, e.dep, stopLeaving, time.Now()); err != nil {
		t.Fatal(err)
	}
	unlock, ok, err := hostlease.TryLock(e.stateDir, e.dep)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	out, err := e.run(t)
	if _, ok := e.marker(); err != nil || !ok || !strings.Contains(out, "still stopping") {
		t.Fatalf("while the agent runs: %v, marker kept %v\n%s", err, ok, out)
	}
	unlock()
	out, err = e.run(t)
	if _, ok := e.marker(); err != nil || ok || strings.Contains(out, "still stopping") {
		t.Fatalf("once it is gone: %v, marker kept %v\n%s", err, ok, out)
	}
}

// An agent that sees the marker and exits frees the lock before the record
// goes. One that does not is said to be stopping, and its marker stays.
func TestLeaveStopsARunningAgent(t *testing.T) {
	e := newLeave(t)
	unlock, ok, err := hostlease.TryLock(e.stateDir, e.dep)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, ok := e.marker(); ok {
				unlock()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	out, err := e.run(t)
	<-done
	if err != nil || strings.Contains(out, "still stopping") {
		t.Fatalf("%v\n%s", err, out)
	}

	e = newLeave(t)
	unlock, ok, err = hostlease.TryLock(e.stateDir, e.dep)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	defer unlock()
	out, err = e.run(t)
	if err != nil || !strings.Contains(out, "still stopping") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := e.store.Load(e.dep); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("record: %v", err)
	}
	if _, ok := e.marker(); !ok {
		t.Error("the stop marker was removed while the agent still runs")
	}
}

// hangingDeleteStore is a keyring whose delete waits on an unlock prompt.
type hangingDeleteStore struct {
	hostlease.Store
	release chan struct{}
}

func (s hangingDeleteStore) Delete(string) error { <-s.release; return nil }

func TestLeaveDoesNotWaitOnAHangingKeyring(t *testing.T) {
	old := probeWait
	probeWait = 50 * time.Millisecond
	t.Cleanup(func() { probeWait = old })

	e := newLeave(t)
	r := hangingReadStore{e.store, make(chan struct{})}
	defer close(r.release)
	openStore = func() (hostlease.Store, error) { return r, nil }
	_, err := e.run(t)
	if err == nil || !strings.Contains(err.Error(), "unlock prompt") || !strings.Contains(err.Error(), "Brig changed nothing") {
		t.Fatalf("hanging read: err = %v", err)
	}
	if _, ok := e.marker(); ok || !e.leaseKept() {
		t.Error("a hanging read changed something")
	}

	d := hangingDeleteStore{e.store, make(chan struct{})}
	defer close(d.release)
	openStore = func() (hostlease.Store, error) { return d, nil }
	_, err = e.run(t)
	if err == nil || !strings.Contains(err.Error(), "unlock prompt") || !strings.Contains(err.Error(), "host record may still be kept") ||
		!strings.Contains(err.Error(), "run brig host leave again") {
		t.Fatalf("hanging delete: err = %v", err)
	}
	if e.leaseKept() {
		t.Error("the lease is kept after a hanging delete")
	}
}

// A laptop's record and the marker brig login leaves are not a managed
// host's to delete; nothing is touched.
func TestLeaveRefusesARecordBrigLoginMade(t *testing.T) {
	for _, tc := range []struct {
		name, want, not string
		rec             func(dep string) hostlease.HostRecord
	}{
		{"a laptop's record", "brig logout " + canon(t, signedIn) + " removes it", "",
			func(dep string) hostlease.HostRecord { return rec(dep, true, "sre") }},
		{"a revocation marker", "revoked this host when brig login tried to enroll it, and Brig keeps a marker of that, so brig host leave kept it", "policy",
			func(dep string) hostlease.HostRecord {
				return hostlease.HostRecord{Deployment: dep, Revoked: true, RevokedAt: leaseNow}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLeave(t)
			if err := e.store.Delete(e.dep); err != nil {
				t.Fatal(err)
			}
			held := tc.rec(e.dep)
			if err := e.store.Save(held); err != nil {
				t.Fatal(err)
			}
			_, err := e.run(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.not != "" && strings.Contains(err.Error(), tc.not)) {
				t.Fatalf("err = %v", err)
			}
			if got, err := e.store.Load(e.dep); err != nil || got.HostKey != held.HostKey || !e.leaseKept() {
				t.Errorf("record %+v, %v, lease kept %v", got, err, e.leaseKept())
			}
		})
	}
}

// unreadableStore reads every record as damaged.
type unreadableStore struct{ hostlease.Store }

func (unreadableStore) Load(dep string) (hostlease.HostRecord, error) {
	return hostlease.HostRecord{}, fmt.Errorf("the stored host record for %s is unreadable: %w", dep, hostlease.ErrDamaged)
}

// downStore fails every read as a remote store that did not answer does,
// and counts the deletes it is asked for.
type downStore struct {
	hostlease.Store
	deletes *int
}

func (downStore) Load(string) (hostlease.HostRecord, error) {
	return hostlease.HostRecord{}, errors.New(`reading "h" in the gcp-secret-manager secret store: Secret Manager answered 503 UNAVAILABLE`)
}

func (f downStore) Delete(dep string) error { *f.deletes++; return f.Store.Delete(dep) }

// A store that does not answer is not a record that cannot be read: the
// record may be intact. brig host leave changes nothing, with or without
// --unreadable, does not offer --unreadable, and says what failed.
func TestLeaveDeletesNothingWhenTheStoreFails(t *testing.T) {
	e := newLeave(t)
	deletes := 0
	openStore = func() (hostlease.Store, error) { return downStore{e.store, &deletes}, nil }
	for _, args := range [][]string{nil, {"--unreadable"}} {
		out, err := e.run(t, args...)
		if err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "changed nothing") ||
			!strings.Contains(err.Error(), "brig host leave "+e.dep+" again") {
			t.Fatalf("leave %v: err = %v\n%s", args, err, out)
		}
		if strings.Contains(err.Error(), "--unreadable") {
			t.Errorf("leave %v offers to delete a record that may be intact: %v", args, err)
		}
		if _, err := e.store.Load(e.dep); err != nil || deletes != 0 || !e.leaseKept() {
			t.Fatalf("leave %v touched a record the store failed to read: %v, deletes %d, lease kept %v", args, err, deletes, e.leaseKept())
		}
		if _, stopped := hostlease.ReadStopMarker(e.stateDir, e.dep); stopped {
			t.Fatalf("leave %v wrote the stop marker", args)
		}
	}
}

func TestLeaveDeletesAnUnreadableRecordOnlyWhenTold(t *testing.T) {
	e := newLeave(t)
	_, err := e.run(t, "--unreadable")
	if err == nil || !strings.Contains(err.Error(), "--unreadable is not needed") {
		t.Fatalf("readable record: err = %v", err)
	}
	if _, err := e.store.Load(e.dep); err != nil || !e.leaseKept() {
		t.Fatalf("a readable record was touched: %v", err)
	}

	openStore = func() (hostlease.Store, error) { return unreadableStore{e.store}, nil }
	_, err = e.run(t)
	if err == nil || !strings.Contains(err.Error(), "is unreadable") || !strings.Contains(err.Error(), hostlease.RecordAccount(e.dep)) ||
		!strings.Contains(err.Error(), "--unreadable") {
		t.Fatalf("unreadable record: err = %v", err)
	}
	if _, err := e.store.Load(e.dep); err != nil || !e.leaseKept() {
		t.Fatalf("an unreadable record went without --unreadable: %v", err)
	}
	out, err := e.run(t, "--unreadable")
	if err != nil || !strings.Contains(out, hostlease.RecordAccount(e.dep)) || !strings.Contains(out, "revokes the host") || strings.Contains(out, "c-42") {
		t.Fatalf("--unreadable: %v\n%s", err, out)
	}
	if _, err := e.store.Load(e.dep); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("record after --unreadable: %v", err)
	}
}

// A host the Control Room's new signing key could not enroll again over its
// pinned record enrolls after a leave, pinned to the new key.
func TestEnrollLeaveEnrollWithAnotherSigningKey(t *testing.T) {
	e := newEnroll(t, nil)
	if _, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatal(err)
	}
	first, _ := e.store.Load(e.url)
	keep(t, first, signedLease(t, first, e.key, leaseNow.Add(-time.Hour), 24*time.Hour, nil))
	e.key = compsigtest.GenerateKey(t)
	if _, err := e.run(e.url, "--token-file", e.tokenFile); err == nil || !strings.Contains(err.Error(), "brig host leave "+e.url) {
		t.Fatalf("another key before leave: err = %v", err)
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"leave", e.url}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	noSecret(t, "leave output", out.String(), first)
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("enroll after leave: %v\n%s", err, out)
	}
	got, err := e.store.Load(e.url)
	if err != nil || got.SigningKeyID != e.key.KeyID() || got.SigningKeyID == first.SigningKeyID {
		t.Errorf("record = %+v, %v", got, err)
	}
	if ls, _ := openLeases(); ls != nil {
		if _, ok := ls.Load(e.url); ok {
			t.Error("the lease of the old key survived")
		}
	}
}
