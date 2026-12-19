package remotetest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret/remote"
)

func TestMemoryPassesTheConformanceSuite(t *testing.T) {
	for _, shape := range Shapes {
		t.Run(shape.String(), func(t *testing.T) {
			RunDriverConformance(t, func(*testing.T) remote.Driver { return NewMemory(shape) })
		})
	}
}

// The in-memory provider stands in for the strictest real one, so each limit
// it models is checked here: a suite that passes against a laxer double would
// pass a codec the real provider then refuses.
func TestMemoryComparesIDsWithoutCase(t *testing.T) {
	for _, shape := range Shapes {
		t.Run(shape.String(), func(t *testing.T) {
			m := NewMemory(shape)
			ctx := context.Background()
			if err := m.Put(ctx, "brig-token", []byte("a"), remote.Meta{}, remote.CreateOnly); err != nil {
				t.Fatal(err)
			}
			if err := m.Put(ctx, "BRIG-Token", []byte("b"), remote.Meta{}, remote.CreateOnly); !errors.Is(err, remote.ErrExists) {
				t.Fatalf("create of an id that differs only by case: %v, want ErrExists", err)
			}
			if err := m.Put(ctx, "Brig-TOKEN", []byte("c"), remote.Meta{}, remote.UpdateOnly); err != nil {
				t.Fatal(err)
			}
			v, _, err := m.Get(ctx, "brig-token")
			if err != nil || !bytes.Equal(v, []byte("c")) {
				t.Fatalf("Get: %q, %v; want the value written under another case", v, err)
			}
			entries, err := m.List(ctx, "BRIG-")
			if err != nil || len(entries) != 1 || entries[0].ID != "brig-token" {
				t.Fatalf("List: %+v, %v; want the one id, spelt as it was created", entries, err)
			}
		})
	}
}

func TestMemoryRefusesWhatTheStrictestProviderRefuses(t *testing.T) {
	m := NewMemory(Shape{})
	ctx := context.Background()
	for _, id := range []string{
		"",
		strings.Repeat("a", remote.MaxID+1),
		"brig_token",
		"brig.token",
		"9token",
		"-token",
		"brig token",
	} {
		if err := m.Put(ctx, id, []byte("v"), remote.Meta{}, remote.CreateOnly); err == nil {
			t.Errorf("Put %q succeeded", id)
		}
	}
	if err := m.Put(ctx, strings.Repeat("a", remote.MaxID), []byte("v"), remote.Meta{}, remote.CreateOnly); err != nil {
		t.Errorf("Put of a %d-byte id: %v", remote.MaxID, err)
	}
	if err := m.Put(ctx, "big", make([]byte, MemoryMaxValue+1), remote.Meta{}, remote.CreateOnly); err == nil {
		t.Error("Put of a value over the provider's limit succeeded")
	}
	if err := m.Put(ctx, "big", make([]byte, MemoryMaxValue), remote.Meta{}, remote.CreateOnly); err != nil {
		t.Errorf("Put of a value at the provider's limit: %v", err)
	}
}

// A soft-deleted id is gone to every call, and a create purges it rather
// than reviving it, so the old metadata does not come back with the new
// value.
func TestMemorySoftDeletePurgesOnCreate(t *testing.T) {
	m := NewMemory(Shape{SoftDelete: true})
	ctx := context.Background()
	if err := m.Put(ctx, "brig-a", []byte("old"), remote.Meta{From: "file:old"}, remote.CreateOnly); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(ctx, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Get(ctx, "brig-a"); !errors.Is(err, remote.ErrNotFound) {
		t.Fatalf("Get of a soft-deleted id: %v, want ErrNotFound", err)
	}
	if err := m.Put(ctx, "brig-a", []byte("x"), remote.Meta{}, remote.UpdateOnly); !errors.Is(err, remote.ErrNotFound) {
		t.Fatalf("update of a soft-deleted id: %v, want ErrNotFound", err)
	}
	if err := m.Delete(ctx, "brig-a"); !errors.Is(err, remote.ErrNotFound) {
		t.Fatalf("Delete of a soft-deleted id: %v, want ErrNotFound", err)
	}
	if entries, _ := m.List(ctx, "brig-"); len(entries) != 0 {
		t.Fatalf("List shows a soft-deleted id: %+v", entries)
	}
	if err := m.Put(ctx, "brig-a", []byte("new"), remote.Meta{}, remote.CreateOnly); err != nil {
		t.Fatal(err)
	}
	v, meta, err := m.Get(ctx, "brig-a")
	if err != nil || string(v) != "new" || !meta.IsZero() {
		t.Fatalf("Get after a create over a soft-deleted id: %q, %+v, %v", v, meta, err)
	}
}

// The value a caller passed, or got back, is a copy: a caller that reuses
// its buffer cannot change what the provider holds.
func TestMemoryCopiesValues(t *testing.T) {
	m := NewMemory(Shape{})
	ctx := context.Background()
	buf := []byte("value")
	if err := m.Put(ctx, "brig-a", buf, remote.Meta{}, remote.CreateOnly); err != nil {
		t.Fatal(err)
	}
	buf[0] = 'X'
	got, _, _ := m.Get(ctx, "brig-a")
	got[1] = 'Y'
	again, _, _ := m.Get(ctx, "brig-a")
	if string(again) != "value" {
		t.Fatalf("the stored value changed to %q", again)
	}
}
