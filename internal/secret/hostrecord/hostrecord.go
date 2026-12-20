// Package hostrecord stores the record of a host that enrolled with a NOFire
// AI deployment: one opaque value per deployment, which holds a secret.
//
// The value lives in the OS keychain under its own service, sh.brig.hostlease,
// apart from the login tokens and from the secrets brig hands to a sandbox.
// When BRIG_SECRET_STORE names a remote store, it lives there instead, under
// ids of its own (keyring.SegmentHost), apart from them in the same way.
// Like internal/secret/login, this is a package that can open a keychain
// backend, so no run-path package of this module may import it (see
// arch_test.go): a run cannot read the record, and a profile's
// `from: keychain` cannot name its service. The package stores bytes and does
// not know what is in them. Brig Enterprise gives them their shape.
package hostrecord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// Service is the keychain service of the host records.
const Service = "sh.brig.hostlease"

// label is shown for every item in the keychain UI. It is fixed so the label
// never carries the deployment URL or anything derived from the record.
const label = "brig host"

// The errors callers distinguish, the keyring's own.
var (
	ErrNotFound    = keyring.ErrNotFound
	ErrUnsupported = keyring.ErrUnsupported
	// ErrDamaged is a record that is there and cannot be read as stored,
	// such as the keyring's half-made item. It is not a store that failed to
	// answer: the record may be intact, and a caller must not delete it as
	// it may delete a damaged one.
	ErrDamaged = keyring.ErrDamaged
)

// Store keeps one value per deployment URL. The store does not normalise the
// URL.
type Store interface {
	// Save creates the item, or replaces an existing one.
	Save(url string, value []byte) error
	// Load returns the value of url, or ErrNotFound.
	Load(url string) ([]byte, error)
	// Delete removes the value of url, or returns ErrNotFound.
	Delete(url string) error
}

// openKeyring is a variable so tests can supply a fake backend.
var openKeyring = keyring.Open

// Open returns the host record store for this host. It returns ErrUnsupported,
// wrapping the cause, when the host has no keychain, and the setting's own
// error when BRIG_SECRET_STORE names a store that cannot be used.
func Open() (Store, error) {
	k, err := openKeyring(keyring.Config{Service: Service, Label: label, Segment: keyring.SegmentHost})
	if err != nil {
		// A store BRIG_SECRET_STORE chose that failed is not a host with no
		// keychain. Callers take ErrUnsupported as that and carry on without
		// a store, which here would be a fallback the setting forbids.
		var chosen *keyring.SettingError
		if errors.Is(err, keyring.ErrUnsupported) || errors.As(err, &chosen) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", keyring.ErrUnsupported, err)
	}
	return store{k}, nil
}

// WithContext returns s with each keychain call bound to ctx, where the
// backend honours one. A store whose backend takes no context is returned as
// it is.
func WithContext(ctx context.Context, s Store) Store {
	if st, ok := s.(store); ok {
		if c, ok := st.k.(keyring.ContextStore); ok {
			return store{c.WithContext(ctx)}
		}
	}
	return s
}

// Account is the keychain account of a deployment: a hash, so the account
// never holds the URL and is always a name the keyring accepts.
func Account(url string) string {
	sum := sha256.Sum256([]byte(url))
	return "h" + hex.EncodeToString(sum[:])
}

type store struct{ k keyring.Store }

func (s store) Save(url string, v []byte) error {
	a := Account(url)
	err := s.k.Create(a, v)
	if errors.Is(err, keyring.ErrExists) {
		err = s.k.Update(a, v)
	}
	return err
}

func (s store) Load(url string) ([]byte, error) { return s.k.Read(Account(url)) }

func (s store) Delete(url string) error { return s.k.Delete(Account(url)) }
