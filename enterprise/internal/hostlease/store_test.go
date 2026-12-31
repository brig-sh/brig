// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret/hostrecord"
)

func rec(dep, keyID string, pub byte) HostRecord {
	k := make([]byte, 32)
	k[0] = pub
	return HostRecord{Deployment: dep, ConnectorID: "c-" + dep, Host: "h", MachineID: "m", HostKey: "key-" + keyID, SigningKeyID: keyID, SigningPublicKey: k}
}

func TestStoreSaveLoadReplaceDelete(t *testing.T) {
	s := NewMemoryStore()
	const dep = "https://one.example"
	if _, err := s.Load(dep); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load before Save = %v", err)
	}
	a := rec(dep, "k1", 1)
	if err := s.Save(a); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(dep)
	if err != nil || got.HostKey != a.HostKey || got.SigningKeyID != "k1" || got.ConnectorID != a.ConnectorID {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	// A later enrollment with the same signing key replaces the record.
	b := a
	b.HostKey, b.ConnectorID, b.Team = "key-new", "c2", "ops"
	if err := s.Save(b); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Load(dep); got.HostKey != "key-new" || got.ConnectorID != "c2" || got.Team != "ops" {
		t.Errorf("after replace = %+v", got)
	}
	if err := s.Delete(dep); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(dep); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Delete = %v", err)
	}
}

func TestStorePinsTheSigningKey(t *testing.T) {
	const dep = "https://one.example"
	cases := []struct {
		name string
		next HostRecord
	}{
		{"other key id", rec(dep, "k2", 1)},
		{"other public key", rec(dep, "k1", 2)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := NewMemoryStore()
			old := rec(dep, "k1", 1)
			if err := s.Save(old); err != nil {
				t.Fatal(err)
			}
			if err := s.Save(c.next); !errors.Is(err, ErrSigningKeyChanged) {
				t.Fatalf("Save = %v, want ErrSigningKeyChanged", err)
			}
			if got, _ := s.Load(dep); got.HostKey != old.HostKey || got.SigningKeyID != "k1" || got.SigningPublicKey[0] != 1 {
				t.Errorf("the old record was not kept: %+v", got)
			}
			// A deliberate reset: delete, then enroll.
			if err := s.Delete(dep); err != nil {
				t.Fatal(err)
			}
			if err := s.Save(c.next); err != nil {
				t.Errorf("Save after Delete = %v", err)
			}
		})
	}
}

func TestStoreDeploymentsAreSeparate(t *testing.T) {
	s := NewMemoryStore()
	u1, u2 := "https://one.example", "https://two.example"
	if err := s.Save(rec(u1, "k1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(rec(u2, "k9", 9)); err != nil {
		t.Fatalf("a second deployment with its own key: %v", err)
	}
	if got, _ := s.Load(u1); got.SigningKeyID != "k1" {
		t.Errorf("u1 = %+v", got)
	}
	if err := s.Delete(u2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(u1); err != nil {
		t.Errorf("u1 lost with u2: %v", err)
	}
}

// badBlobs hands back what it is told, for a record that was planted or damaged.
type badBlobs struct{ v []byte }

func (b badBlobs) Save(string, []byte) error   { return nil }
func (b badBlobs) Load(string) ([]byte, error) { return b.v, nil }
func (b badBlobs) Delete(string) error         { return nil }

var _ hostrecord.Store = badBlobs{}

func TestStoreRefusesAPlantedOrDamagedRecord(t *testing.T) {
	for name, v := range map[string]string{
		"another deployment": `{"deployment":"https://evil.example","host_key":"planted"}`,
		"not json":           `{{ planted`,
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore(badBlobs{[]byte(v)})
			got, err := s.Load("https://one.example")
			if !errors.Is(err, ErrDamaged) || StoreFailed(err) {
				t.Errorf("Load = %v, want a damaged record, not a store that failed", err)
			}
			if err == nil || errors.Is(err, ErrNotFound) || got.HostKey != "" || strings.Contains(err.Error(), "planted") || strings.Contains(err.Error(), "evil") {
				t.Errorf("Load = %+v, %v", got, err)
			}
			// A record that cannot be read is not replaced by a new one.
			if err := s.Save(rec("https://one.example", "k1", 1)); err == nil {
				t.Error("Save replaced an unreadable record")
			}
		})
	}
}

func TestMarkRevokedKeepsThePinnedKeyAndDropsTheHostKey(t *testing.T) {
	s := NewMemoryStore()
	const dep = "https://one.example"
	if err := s.Save(rec(dep, "k1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := MarkRevoked(s, dep, testNow); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Load(dep)
	if !got.Revoked || !got.RevokedAt.Equal(testNow) || got.HostKey != "" || got.SigningKeyID != "k1" || got.SigningPublicKey[0] != 1 {
		t.Errorf("record = %+v", got)
	}
	// The pin still holds against another key.
	if err := s.Save(rec(dep, "k2", 1)); !errors.Is(err, ErrSigningKeyChanged) {
		t.Errorf("Save with another key = %v", err)
	}
	// The same key replaces the marker.
	if err := s.Save(rec(dep, "k1", 1)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Load(dep); got.Revoked {
		t.Errorf("record still revoked: %+v", got)
	}
}

func TestMarkRevokedWithNoRecordPinsNothing(t *testing.T) {
	s := NewMemoryStore()
	const dep = "https://one.example"
	if err := MarkRevoked(s, dep, testNow); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(dep); err != nil || !got.Revoked {
		t.Fatalf("record = %+v, %v", got, err)
	}
	if err := s.Save(rec(dep, "k9", 9)); err != nil {
		t.Errorf("a key was pinned by an empty marker: %v", err)
	}
}

// A laptop's stored record is byte for byte what it was before a record could
// be managed: both new fields are left out when empty. A managed record keeps
// them.
func TestStoredLaptopRecordIsUnchangedByTheManagedFields(t *testing.T) {
	b := &memBlobs{items: map[string][]byte{}}
	const dep = "https://one.example"
	r := rec(dep, "k1", 1)
	r.SigningPublicKey = []byte{1}
	if err := NewStore(b).Save(r); err != nil {
		t.Fatal(err)
	}
	const want = `{"deployment":"https://one.example","connector_id":"c-https://one.example","host":"h","machine_id":"m","report_only":false,"host_key":"key-k1","signing_key_id":"k1","signing_public_key":"AQ==","enrolled_at":"0001-01-01T00:00:00Z"}`
	if got := string(b.items[dep]); got != want {
		t.Errorf("stored laptop record =\n%s\nwant\n%s", got, want)
	}
	// A managed record does not replace a laptop's, so this one starts anew.
	if err := NewStore(b).Delete(dep); err != nil {
		t.Fatal(err)
	}
	r.Managed, r.Environment = true, "prod"
	if err := NewStore(b).Save(r); err != nil {
		t.Fatal(err)
	}
	if got, err := NewStore(b).Load(dep); err != nil || !got.Managed || got.Environment != "prod" {
		t.Errorf("managed record = %+v, %v", got, err)
	}
}

// Neither kind of record replaces the other, even with the same pinned key:
// an enrollment that checked the kind before its request can find another
// kind saved since. The record kept is the earlier one, and the error says
// which kind it is.
func TestStoreRefusesARecordOfTheOtherKind(t *testing.T) {
	const dep = "https://one.example"
	laptop := rec(dep, "k1", 1)
	managed := laptop
	managed.Managed, managed.Environment, managed.HostKey = true, "prod", "key-managed"
	marker := HostRecord{Deployment: dep, Revoked: true, RevokedAt: testNow}
	for _, c := range []struct {
		name                string
		held, next          HostRecord
		wantManaged, marker bool
	}{
		{"a laptop's over a managed host's", managed, laptop, true, false},
		{"a managed host's over a laptop's", laptop, managed, false, false},
		{"a managed host's over a revocation marker", marker, managed, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := NewMemoryStore()
			if err := s.Save(c.held); err != nil {
				t.Fatal(err)
			}
			var kerr *KindError
			if err := s.Save(c.next); !errors.As(err, &kerr) || kerr.Managed != c.wantManaged || kerr.Marker != c.marker {
				t.Fatalf("Save = %v (%+v)", err, kerr)
			}
			if got, _ := s.Load(dep); got.Managed != c.held.Managed || got.HostKey != c.held.HostKey || got.Revoked != c.held.Revoked {
				t.Errorf("record = %+v, want the earlier one kept", got)
			}
		})
	}
	// A record of the same kind still replaces its own.
	s := NewMemoryStore()
	if err := s.Save(managed); err != nil {
		t.Fatal(err)
	}
	again := managed
	again.HostKey = "key-again"
	if err := s.Save(again); err != nil {
		t.Errorf("a managed record did not replace its own: %v", err)
	}
}

// probeBlobs records what the probe does to the blobs: each key written, each
// key deleted, and a write or delete that fails.
type probeBlobs struct {
	*memBlobs
	saved, deleted  []string
	saveErr, delErr error
}

func (p *probeBlobs) Save(k string, v []byte) error {
	if p.saveErr != nil {
		return p.saveErr
	}
	p.saved = append(p.saved, k)
	return p.memBlobs.Save(k, v)
}

func (p *probeBlobs) Delete(k string) error {
	p.deleted = append(p.deleted, k)
	if p.delErr != nil {
		return p.delErr
	}
	return p.memBlobs.Delete(k)
}

// The probe writes and deletes an item of its own, which no deployment's
// record shares and which holds nothing secret, and leaves a record alone. A
// write that fails is the probe's error; a delete that fails is not.
func TestStoreProbeWritesAndDeletesAnItemOfItsOwn(t *testing.T) {
	const dep = "https://one.example"
	b := &probeBlobs{memBlobs: &memBlobs{items: map[string][]byte{}}}
	s := NewStore(b)
	if err := s.Save(rec(dep, "k1", 1)); err != nil {
		t.Fatal(err)
	}
	b.saved = nil
	if err := s.Probe(); err != nil {
		t.Fatal(err)
	}
	if len(b.saved) != 1 || len(b.deleted) != 1 || b.saved[0] != b.deleted[0] || b.saved[0] == dep || strings.HasPrefix(b.saved[0], "http") {
		t.Fatalf("saved %q, deleted %q", b.saved, b.deleted)
	}
	if hostrecord.Account(b.saved[0]) == hostrecord.Account(dep) {
		t.Error("the probe shares a deployment's account")
	}
	if len(b.items) != 1 {
		t.Errorf("items left = %d, want the record alone", len(b.items))
	}
	if got, err := s.Load(dep); err != nil || got.HostKey != "key-k1" {
		t.Errorf("record = %+v, %v", got, err)
	}

	b.delErr = errors.New("delete refused")
	if err := s.Probe(); err != nil {
		t.Errorf("a failed delete failed the probe: %v", err)
	}
	if len(b.items) != 2 {
		t.Fatalf("items left = %d, want the record and the probe", len(b.items))
	}
	b.delErr = nil
	if err := s.Probe(); err != nil || len(b.items) != 1 {
		t.Errorf("the next probe = %v and left %d items, want the record alone", err, len(b.items))
	}
	b.saveErr = errors.New("write refused")
	if err := s.Probe(); err == nil || !strings.Contains(err.Error(), "write refused") {
		t.Errorf("a failed write = %v", err)
	}
}

// vanishingBlobs answers ErrNotFound to its first misses saves, as a save does
// when another enrollment deletes the item while it is being replaced.
type vanishingBlobs struct {
	*memBlobs
	misses int
}

func (v *vanishingBlobs) Save(k string, b []byte) error {
	if v.misses > 0 {
		v.misses--
		return ErrNotFound
	}
	return v.memBlobs.Save(k, b)
}

// Another enrollment that deletes the shared item does not fail the probe, and
// a store that never takes the write still does.
func TestStoreProbeWritesAgainWhenItsItemVanishes(t *testing.T) {
	if err := NewStore(&vanishingBlobs{&memBlobs{items: map[string][]byte{}}, 1}).Probe(); err != nil {
		t.Errorf("one lost write failed the probe: %v", err)
	}
	if err := NewStore(&vanishingBlobs{&memBlobs{items: map[string][]byte{}}, 100}).Probe(); !errors.Is(err, ErrNotFound) {
		t.Errorf("a store that never takes the write = %v", err)
	}
}

// A refusal of a sign-in's enrollment marks a laptop's record and not a managed
// host's, which keeps its host key.
func TestMarkSignInRevokedLeavesAManagedRecord(t *testing.T) {
	const dep = "https://one.example"
	s := NewStore(&memBlobs{items: map[string][]byte{}})
	managed := rec(dep, "k1", 1)
	managed.Managed = true
	if err := s.Save(managed); err != nil {
		t.Fatal(err)
	}
	var kerr *KindError
	if err := MarkSignInRevoked(s, dep, testNow); !errors.As(err, &kerr) || !kerr.Managed {
		t.Errorf("err = %v, want a KindError for a managed record", err)
	}
	if got, err := s.Load(dep); err != nil || got.Revoked || got.HostKey != managed.HostKey {
		t.Errorf("record = %+v, %v", got, err)
	}
	if err := MarkRevoked(s, dep, testNow); err != nil {
		t.Errorf("MarkRevoked of a managed record: %v", err)
	}
	const other = "https://two.example"
	if err := MarkSignInRevoked(s, other, testNow); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(other); err != nil || !got.Revoked {
		t.Errorf("record = %+v, %v; want a revoked marker", got, err)
	}
}

// StoreFailed tells a store that failed from the three answers a caller may
// act on: no keychain, no record, a damaged record. A setting of
// BRIG_SECRET_STORE that is wrong, or a remote store that is down, is a
// failure, whatever it wraps.
func TestStoreFailedTellsAFailureFromAnAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"nil":             {nil, false},
		"no keychain":     {fmt.Errorf("%w: no bus", ErrNoKeychain), false},
		"not found":       {ErrNotFound, false},
		"damaged":         {damaged{"the stored host record for x is unreadable"}, false},
		"keyring damaged": {fmt.Errorf("item %w", hostrecord.ErrDamaged), false},
		"remote 503":      {errors.New(`reading "h" in the gcp-secret-manager secret store: Secret Manager answered 503`), true},
		"a setting":       {errors.New("BRIG_SECRET_STORE=gcp-secret-manager needs BRIG_SECRET_STORE_PREFIX"), true},
		"a deadline":      {context.DeadlineExceeded, true},
	} {
		if got := StoreFailed(c.err); got != c.want {
			t.Errorf("%s: StoreFailed(%v) = %v, want %v", name, c.err, got, c.want)
		}
	}
}
