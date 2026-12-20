// Package remotetest holds what a test of a remote secret store needs: an
// in-memory Driver that behaves like the strictest provider, and
// RunDriverConformance, the suite every real driver must pass.
//
// It is for tests alone. No binary may link it (see the architecture test in
// internal/secret/remote): a store that kept its values here would lose them
// when the process exits, and say nothing.
package remotetest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/internal/secret/remote"
)

// MemoryMaxValue is the largest value the in-memory provider takes, as the
// strictest real one does.
const MemoryMaxValue = 25000

// Shape picks how the in-memory provider writes and deletes, so the suite
// can run against each kind of provider the remote package names.
type Shape struct {
	// Upsert makes the provider's only write an upsert, so a create-only Put
	// is a Get and then a write, and not atomic. It models the weak provider
	// remote.CreateOnly warns of, and passes the suite: the suite checks
	// what one caller sees, and cannot prove a create atomic.
	Upsert bool
	// SoftDelete makes a delete leave the id reserved until it is purged.
	// The driver purges a deleted id before it creates it again.
	SoftDelete bool
}

// String names the shape, for a subtest.
func (s Shape) String() string {
	switch {
	case s.Upsert && s.SoftDelete:
		return "upsert,soft-delete"
	case s.Upsert:
		return "upsert"
	case s.SoftDelete:
		return "soft-delete"
	}
	return "conditional"
}

// Shapes are every shape the in-memory provider has.
var Shapes = []Shape{{}, {Upsert: true}, {SoftDelete: true}, {Upsert: true, SoftDelete: true}}

// Memory is a Driver over a map. Like the strictest provider, it compares ids
// without regard to case, takes ids of at most remote.MaxID bytes of letters,
// digits and `-` that start with a letter, and takes values of at most
// MemoryMaxValue bytes.
type Memory struct {
	shape Shape

	mu sync.Mutex
	// items is keyed by the id in lower case, which is how the provider
	// compares; item.id keeps the spelling it was written with.
	items map[string]*item
	now   func() time.Time
}

type item struct {
	id       string
	value    []byte
	meta     remote.Meta
	modified time.Time
	// deleted is a soft-deleted id: gone to every call, and still taken
	// until it is purged.
	deleted bool
	// damaged is an id that is there with no value, as Damage leaves it.
	damaged bool
}

var _ remote.Driver = (*Memory)(nil)

// NewMemory returns an empty in-memory provider of the given shape.
func NewMemory(shape Shape) *Memory {
	return &Memory{shape: shape, items: map[string]*item{}, now: time.Now}
}

// Kind names the provider.
func (m *Memory) Kind() string { return "memory" }

// checkID refuses an id the strictest provider refuses.
func checkID(id string) error {
	if id == "" || len(id) > remote.MaxID {
		return fmt.Errorf("memory provider: an id is 1 to %d bytes, and %q is %d", remote.MaxID, id, len(id))
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case (c >= '0' && c <= '9' || c == '-') && i > 0:
		default:
			return fmt.Errorf("memory provider: the id %q holds %q at %d; an id is letters, digits and -, and starts with a letter",
				id, string(c), i)
		}
	}
	return nil
}

func key(id string) string { return strings.ToLower(id) }

// live returns the item at id that has not been deleted, or nil.
func (m *Memory) live(id string) *item {
	it := m.items[key(id)]
	if it == nil || it.deleted {
		return nil
	}
	return it
}

// Get returns a copy of the value of id and its metadata.
func (m *Memory) Get(ctx context.Context, id string) ([]byte, remote.Meta, error) {
	if err := ctx.Err(); err != nil {
		return nil, remote.Meta{}, err
	}
	if err := checkID(id); err != nil {
		return nil, remote.Meta{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.live(id)
	if it == nil {
		return nil, remote.Meta{}, remote.ErrNotFound
	}
	if it.damaged {
		return nil, remote.Meta{}, remote.ErrDamaged
	}
	return append([]byte{}, it.value...), it.meta, nil
}

var _ Damager = (*Memory)(nil)

// Damage leaves id there with no value, as a provider whose create is two
// requests does when the process stops between them. A Get of it is
// remote.ErrDamaged; a create-only Put is remote.ErrExists; an update-only
// Put writes it whole again, and a Delete removes it.
func (m *Memory) Damage(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkID(id); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if it := m.live(id); it != nil {
		it.value, it.damaged = nil, true
		return nil
	}
	m.items[key(id)] = &item{id: id, modified: m.now(), damaged: true}
	return nil
}

// Put writes id as mode allows. In the Upsert shape the existence check and
// the write are two steps under two locks, as they are two requests to such
// a provider, so another writer can come between them.
func (m *Memory) Put(ctx context.Context, id string, value []byte, meta remote.Meta, mode remote.Mode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkID(id); err != nil {
		return err
	}
	if len(value) > MemoryMaxValue {
		return fmt.Errorf("memory provider: a value is at most %d bytes, and this one is %d", MemoryMaxValue, len(value))
	}
	if mode != remote.CreateOnly && mode != remote.UpdateOnly {
		return fmt.Errorf("memory provider: %v", mode)
	}
	if m.shape.Upsert {
		m.mu.Lock()
		exists := m.live(id) != nil
		m.mu.Unlock()
		switch {
		case mode == remote.CreateOnly && exists:
			return remote.ErrExists
		case mode == remote.UpdateOnly && !exists:
			return remote.ErrNotFound
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.write(id, value, meta)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exists := m.live(id) != nil
	switch {
	case mode == remote.CreateOnly && exists:
		return remote.ErrExists
	case mode == remote.UpdateOnly && !exists:
		return remote.ErrNotFound
	}
	m.write(id, value, meta)
	return nil
}

// write stores id under the lock. A soft-deleted id is purged first: the
// item is replaced, not revived, so nothing of the deleted one survives.
func (m *Memory) write(id string, value []byte, meta remote.Meta) {
	k := key(id)
	if it := m.items[k]; it != nil && !it.deleted {
		// An update keeps the spelling the id was created with, as a
		// provider that ignores case does.
		id = it.id
	}
	m.items[k] = &item{id: id, value: append([]byte{}, value...), meta: meta, modified: m.now()}
}

// Delete removes id, or in the SoftDelete shape marks it deleted.
func (m *Memory) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkID(id); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.live(id)
	if it == nil {
		return remote.ErrNotFound
	}
	if m.shape.SoftDelete {
		it.deleted = true
		it.value = nil
		return nil
	}
	delete(m.items, key(id))
	return nil
}

// List returns the live ids that start with prefix, compared without case,
// in map order, which is no order.
func (m *Memory) List(ctx context.Context, prefix string) ([]remote.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []remote.Entry
	for k, it := range m.items {
		if it.deleted || !strings.HasPrefix(k, key(prefix)) {
			continue
		}
		out = append(out, remote.Entry{ID: it.id, Modified: it.modified, Meta: it.meta})
	}
	return out, nil
}
