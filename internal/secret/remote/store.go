package remote

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// Store is Brig's secret store over a Driver. It holds every Brig rule, and
// the driver none.
type Store struct {
	driver Driver
	prefix string
	// ctx bounds every driver call. Nil means each call gets DefaultTimeout.
	ctx context.Context
}

// Caught at build time, in the file that has to change, rather than where a
// Store is first used as one of these.
var (
	_ keyring.Store        = (*Store)(nil)
	_ keyring.Annotator    = (*Store)(nil)
	_ keyring.ContextStore = (*Store)(nil)
	_ keyring.Checker      = (*Store)(nil)
)

// New returns the store over d whose ids all begin with prefix. The prefix
// holds lower-case letters, digits and `-`, starts with a letter and ends
// with `-`, for example "brig-". Every id under it that decodes is taken as
// Brig's, so a prefix names a namespace no other program writes to.
//
// That includes another Brig store. No two stores that share a provider
// namespace may have prefixes where one begins with the other: under "brig-"
// the name "a-foo" and under "brig-a-" the name "Foo" are both the id
// "brig-a--foo", and the List of "brig-" would decode every id of "brig-a-"
// as its own. New cannot see the other store, so whatever selects prefixes
// has to keep them apart.
func New(d Driver, prefix string) (*Store, error) {
	if d == nil {
		return nil, fmt.Errorf("a remote secret store needs a driver")
	}
	if err := validPrefix(prefix); err != nil {
		return nil, err
	}
	return &Store{driver: d, prefix: prefix}, nil
}

// Kind names the driver's provider, for reporting.
func (s *Store) Kind() string { return s.driver.Kind() }

// WithContext returns the store with every driver call bound to ctx, in
// place of DefaultTimeout.
func (s *Store) WithContext(ctx context.Context) keyring.Store {
	c := *s
	c.ctx = ctx
	return &c
}

// context returns the context of one call and the function that releases it.
func (s *Store) context() (context.Context, context.CancelFunc) {
	if s.ctx != nil {
		return s.ctx, func() {}
	}
	return context.WithTimeout(context.Background(), DefaultTimeout)
}

// id checks name against the store grammar, so a bad name reads as the
// keyring's own message, and encodes it.
func (s *Store) id(name string) (string, error) {
	if err := keyring.ValidStoreName(name); err != nil {
		return "", err
	}
	return encodeName(s.prefix, name)
}

// Create stores a new secret with no provenance, and returns ErrExists if the
// name is taken.
func (s *Store) Create(name string, value []byte) error {
	return s.Write(name, value, keyring.Provenance{}, false)
}

// Update replaces an existing value and its provenance with none, and returns
// ErrNotFound rather than creating: an update naming a secret that is not
// there is a typo, and creating it would hide that.
func (s *Store) Update(name string, value []byte) error {
	return s.Write(name, value, keyring.Provenance{}, true)
}

// Write is the Annotator arm: a create-only write, or an update-only one when
// update is set, carrying p in the driver's Meta. A zero p writes empty
// metadata, so a hand-created secret reads back with none.
func (s *Store) Write(name string, value []byte, p keyring.Provenance, update bool) error {
	id, err := s.id(name)
	if err != nil {
		return err
	}
	if limit := valueCap(name); len(value) > limit {
		// Before the driver, so the size is refused with Brig's message and
		// no value leaves the host only to be turned away.
		return fmt.Errorf("the value of %q is %d bytes, and the remote secret store takes at most %d",
			name, len(value), limit)
	}
	mode, op := CreateOnly, "creating"
	if update {
		mode, op = UpdateOnly, "updating"
	}
	ctx, cancel := s.context()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return s.fail(ctx, op, name, value, err)
	}
	if err := s.driver.Put(ctx, id, value, metaOf(p), mode); err != nil {
		return s.fail(ctx, op, name, value, err)
	}
	return nil
}

// valueCap is the largest value name may hold: MaxValue for a renewal
// journal, and MaxSecretValue, which leaves room for the journal, for a
// secret.
func valueCap(name string) int {
	if strings.HasSuffix(name, keyring.JournalSuffix) {
		return MaxValue
	}
	return MaxSecretValue
}

// Check makes the driver's cheap call under the store's prefix, when the
// driver has one (see Checker), and returns its error as every other call
// returns one. With a driver that has none, it returns nil, as before the
// check existed.
func (s *Store) Check() error {
	c, ok := s.driver.(Checker)
	if !ok {
		return nil
	}
	ctx, cancel := s.context()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return s.fail(ctx, "checking", s.prefix+"*", nil, err)
	}
	if err := c.Check(ctx, s.prefix); err != nil {
		return s.fail(ctx, "checking", s.prefix+"*", nil, err)
	}
	return nil
}

// Read returns the provider's current value of name, or ErrNotFound.
func (s *Store) Read(name string) ([]byte, error) {
	id, err := s.id(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.context()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, s.fail(ctx, "reading", name, nil, err)
	}
	var value []byte
	if r, ok := s.driver.(Reader); ok {
		value, err = r.Read(ctx, id)
	} else {
		value, _, err = s.driver.Get(ctx, id)
	}
	if err != nil {
		// A driver that returned bytes beside its error may have quoted them
		// in it, so they are what the message is checked against.
		return nil, s.fail(ctx, "reading", name, value, err)
	}
	return value, nil
}

// Delete removes name, or returns ErrNotFound.
func (s *Store) Delete(name string) error {
	id, err := s.id(name)
	if err != nil {
		return err
	}
	ctx, cancel := s.context()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return s.fail(ctx, "deleting", name, nil, err)
	}
	if err := s.driver.Delete(ctx, id); err != nil {
		return s.fail(ctx, "deleting", name, nil, err)
	}
	return nil
}

// List returns every secret under the prefix, sorted by name, with its
// modification time and provenance, and never reads a value.
//
// An id that is not the encoding of a secret name is skipped: one another
// program put under the prefix, or a renewal journal, which no keyring
// backend lists either. Listing it would offer the reader a secret every
// other verb then declines to touch.
func (s *Store) List() ([]keyring.Secret, error) {
	ctx, cancel := s.context()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, s.fail(ctx, "listing", s.prefix+"*", nil, err)
	}
	entries, err := s.driver.List(ctx, s.prefix)
	if err != nil {
		return nil, s.fail(ctx, "listing", s.prefix+"*", nil, err)
	}
	var list []keyring.Secret
	for _, e := range entries {
		name, ok := decodeID(s.prefix, e.ID)
		if !ok || keyring.ValidName(name) != nil {
			continue
		}
		list = append(list, keyring.Secret{
			Name:       name,
			Modified:   e.Modified,
			Provenance: provenanceOf(e.Meta),
		})
	}
	slices.SortFunc(list, func(a, b keyring.Secret) int { return strings.Compare(a.Name, b.Name) })
	return list, nil
}
