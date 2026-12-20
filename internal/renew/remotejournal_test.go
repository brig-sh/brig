package renew

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/secret/remote"
	"github.com/brig-sh/brig/internal/secret/remote/remotetest"
)

// A remote store whose create is two requests can be left with a journal
// that is there and holds no value: the process stopped between making the
// id and writing it. Read as absent, recover deleted nothing, and every
// later renewal failed to create its journal over it, so the credential ran
// out. The store reports it damaged, which readJournal takes as a journal it
// cannot read: recover clears it and the next renewal goes out.
func TestAVersionlessRemoteJournalIsClearedAndTheRenewalProceeds(t *testing.T) {
	clock := newFakeClock()
	mem := remotetest.NewMemory(remotetest.Shape{})
	store, err := remote.New(mem, "brigtest-")
	if err != nil {
		t.Fatal(err)
	}
	initial := fakeDoc(0, clock.Now().Add(5*time.Minute))
	if err := store.Write(credName, initial, importedFrom, false); err != nil {
		t.Fatal(err)
	}
	// The journal's id is the one id the create adds; it is then left with
	// no value, as the crash would leave it.
	ctx := context.Background()
	ids := func() []string {
		entries, err := mem.List(ctx, "brigtest-")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range entries {
			out = append(out, e.ID)
		}
		return out
	}
	before := ids()
	if err := store.Create(credJournal, []byte("half")); err != nil {
		t.Fatal(err)
	}
	var journalID string
	for _, id := range ids() {
		if !slices.Contains(before, id) {
			journalID = id
		}
	}
	if journalID == "" {
		t.Fatal("the journal's create added no id")
	}
	if err := mem.Damage(ctx, journalID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(credJournal); !errors.Is(err, secret.ErrDamaged) {
		t.Fatalf("Read of the versionless journal: %v, want ErrDamaged", err)
	}

	renewer := newFakeRenewer(clock)
	cache := NewCache(secret.StoreBroker(store), store, map[string]secret.Renewer{credName: renewer})
	cache.now = clock.Now
	var renewed []byte
	for range 5 {
		doc, err := cache.Resolve(ctx, credName, testWorkload)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if !bytes.Equal(doc, initial) {
			renewed = doc
			break
		}
		clock.Advance(retryAfter)
	}
	if renewed == nil {
		t.Fatal("the versionless journal still blocks the renewal")
	}
	if n := renewer.callCount(); n != 1 {
		t.Errorf("the provider got %d calls, want one", n)
	}
	if _, err := store.Read(credJournal); !errors.Is(err, secret.ErrNotFound) {
		t.Errorf("the journal after the renewal: %v, want it gone", err)
	}
	if got, err := store.Read(credName); err != nil || !bytes.Equal(got, renewed) {
		t.Errorf("the stored secret is %q, %v; want the renewed document", got, err)
	}
	renewer.checkNoReuse(t)
}

// youngDriver is a remote driver that reads an id in young, left with no
// value, as not found: what the Secret Manager driver reports for a secret
// another process made a moment ago and has not yet given its value.
type youngDriver struct {
	*remotetest.Memory
	young map[string]bool
}

func (d youngDriver) Get(ctx context.Context, id string) ([]byte, remote.Meta, error) {
	v, m, err := d.Memory.Get(ctx, id)
	if d.young[id] && errors.Is(err, remote.ErrDamaged) {
		return nil, remote.Meta{}, remote.ErrNotFound
	}
	return v, m, err
}

// A journal another live process is still creating, its id made and its
// value not yet written, reads as not found. recover then deletes nothing,
// and the renewal backs off when its own create finds the id there: the
// other process's journal is left alone and no refresh is sent. Once the
// create is old enough to have stopped, the id reads as damaged and the
// renewal clears it and goes out.
func TestARenewalBacksOffFromAJournalAnotherProcessIsCreating(t *testing.T) {
	clock := newFakeClock()
	mem := remotetest.NewMemory(remotetest.Shape{})
	drv := youngDriver{Memory: mem, young: map[string]bool{}}
	store, err := remote.New(drv, "brigtest-")
	if err != nil {
		t.Fatal(err)
	}
	initial := fakeDoc(0, clock.Now().Add(5*time.Minute))
	if err := store.Write(credName, initial, importedFrom, false); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ids := func() []string {
		entries, err := mem.List(ctx, "brigtest-")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range entries {
			out = append(out, e.ID)
		}
		return out
	}
	before := ids()
	if err := store.Create(credJournal, []byte("half")); err != nil {
		t.Fatal(err)
	}
	var journalID string
	for _, id := range ids() {
		if !slices.Contains(before, id) {
			journalID = id
		}
	}
	if journalID == "" {
		t.Fatal("the journal's create added no id")
	}
	if err := mem.Damage(ctx, journalID); err != nil {
		t.Fatal(err)
	}
	drv.young[journalID] = true

	renewer := newFakeRenewer(clock)
	cache := NewCache(secret.StoreBroker(store), store, map[string]secret.Renewer{credName: renewer})
	cache.now = clock.Now
	for range 3 {
		doc, _ := cache.Resolve(ctx, credName, testWorkload)
		if !bytes.Equal(doc, initial) {
			t.Fatalf("Resolve = %q, want the stored document while another process journals", doc)
		}
		clock.Advance(retryAfter)
	}
	if n := renewer.callCount(); n != 0 {
		t.Fatalf("the provider got %d calls while another process journaled, want none", n)
	}
	if _, _, err := mem.Get(ctx, journalID); !errors.Is(err, remote.ErrDamaged) {
		t.Fatalf("the other process's journal: %v, want it still there", err)
	}

	// The other process stopped half way: the id is old now, and damaged.
	delete(drv.young, journalID)
	var renewed []byte
	for range 5 {
		doc, err := cache.Resolve(ctx, credName, testWorkload)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if !bytes.Equal(doc, initial) {
			renewed = doc
			break
		}
		clock.Advance(retryAfter)
	}
	if renewed == nil {
		t.Fatal("the stopped journal still blocks the renewal")
	}
	if n := renewer.callCount(); n != 1 {
		t.Errorf("the provider got %d calls, want one", n)
	}
}
