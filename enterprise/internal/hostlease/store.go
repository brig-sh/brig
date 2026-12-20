// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/brig-sh/brig/internal/secret/hostrecord"
)

// ErrNotFound is returned by Load and Delete for a deployment with no record.
var ErrNotFound = hostrecord.ErrNotFound

// ErrNoKeychain is returned by OpenStore for a host with no keychain.
var ErrNoKeychain = hostrecord.ErrUnsupported

// ErrDamaged is returned by Load for a record that is there and cannot be
// read as stored: the keyring's half-made item, content that does not parse,
// or a record that names another deployment.
var ErrDamaged = hostrecord.ErrDamaged

// damaged is a record Load found and cannot return. It matches ErrDamaged and
// keeps its own message, which says which deployment.
type damaged struct{ msg string }

func (e damaged) Error() string        { return e.msg }
func (e damaged) Is(target error) bool { return target == ErrDamaged }

// StoreFailed reports whether err, from OpenStore or a Load, is a store that
// failed to answer: not a host with no keychain, not a record that is not
// there, and not a damaged one. A remote store that is down or refuses, and
// a setting of BRIG_SECRET_STORE that is wrong, are such failures. The record
// may be there and intact, so a caller must not take it as absent: it
// deletes, stops, marks and replaces nothing, and says what failed.
func StoreFailed(err error) bool {
	return err != nil && !errors.Is(err, ErrNoKeychain) && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDamaged)
}

// KindError is returned by Save for a record that would replace one of the
// other kind: a managed host's over a laptop's, or a laptop's over a managed
// host's. A laptop's record holds the policy its runs obey and its pin, and a
// managed host's record is not a sign-in's, so neither replaces the other.
// The record kept is the earlier one, and the fields describe it.
type KindError struct {
	// Managed says the record kept is a managed host's.
	Managed bool
	// Marker says the record kept is the revocation marker brig login leaves
	// when the deployment revoked a host it had no record of.
	Marker bool
}

func (e *KindError) Error() string {
	if e.Managed {
		return "the host record is a managed host's, and an enrollment by brig login does not replace it"
	}
	return "the host record is one brig login made, and a managed host's enrollment does not replace it"
}

// Store keeps one HostRecord per deployment URL.
type Store interface {
	// Save keeps r under r.Deployment and replaces an earlier record, unless
	// the earlier one is of the other kind, managed or not: then it returns a
	// *KindError; or unless the earlier one pinned another signing key or
	// algorithm: then it returns ErrSigningKeyChanged. Either way it keeps the
	// earlier record.
	Save(r HostRecord) error
	// Load returns the record of the deployment, or ErrNotFound.
	Load(deployment string) (HostRecord, error)
	// Delete removes the record of the deployment, or returns ErrNotFound.
	Delete(deployment string) error
	// Probe proves that the store can be written: it writes and deletes an
	// item that holds nothing secret, under an account of its own. A failed
	// delete is not an error.
	Probe() error
}

// probeKey is the key of the item Probe writes. It is not a URL, so its
// account is no deployment's.
const probeKey = "brig host write probe"

// probeWrites bounds how often Probe tries a write that another enrollment's
// delete got in the way of.
const probeWrites = 3

// RecordAccount is the keychain account of a deployment's host record. Every
// record has the same label, so a person who must delete one by hand needs it.
func RecordAccount(deployment string) string { return hostrecord.Account(deployment) }

// OpenStore opens the host record store in the keychain, under its own service.
// The whole record, secret and not, is one keychain item,
// as the sign-in is one item.
func OpenStore() (Store, error) {
	b, err := hostrecord.Open()
	if err != nil {
		return nil, err
	}
	return &blobStore{b: b}, nil
}

// OpenStoreContext is OpenStore with each keychain call bound to ctx.
func OpenStoreContext(ctx context.Context) (Store, error) {
	b, err := hostrecord.Open()
	if err != nil {
		return nil, err
	}
	return &blobStore{b: hostrecord.WithContext(ctx, b)}, nil
}

// NewStore is a Store over a hostrecord.Store, for tests and for a caller with
// its own backend.
func NewStore(b hostrecord.Store) Store { return &blobStore{b: b} }

type blobStore struct{ b hostrecord.Store }

func (s *blobStore) Save(r HostRecord) error {
	if r.Deployment == "" {
		return errors.New("a host record needs a deployment")
	}
	old, err := s.Load(r.Deployment)
	switch {
	case err == nil:
		// The callers check the kind before the request, but another
		// enrollment can save a record between that check and this save.
		// This narrows that window to the one between the read above and the
		// write below; the keychain has no compare-and-swap to close it.
		if old.Managed != r.Managed {
			return &KindError{Managed: old.Managed, Marker: !old.Managed && old.Revoked && old.ConnectorID == ""}
		}
		// A revoked marker made before any key was known pins nothing.
		pinned := old.SigningKeyID != "" || len(old.SigningPublicKey) != 0
		// The algorithm is part of the pin: a record pinned to ed25519 is
		// never moved to the composite key by an enrollment on its own.
		if pinned && (old.Algorithm() != r.Algorithm() || old.SigningKeyID != r.SigningKeyID ||
			!bytes.Equal(old.SigningPublicKey, r.SigningPublicKey)) {
			return ErrSigningKeyChanged
		}
	case errors.Is(err, ErrNotFound):
	default:
		// An unreadable record is not replaced silently: it may hold the pin.
		return err
	}
	v, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.b.Save(r.Deployment, v)
}

func (s *blobStore) Load(deployment string) (HostRecord, error) {
	v, err := s.b.Load(deployment)
	if err != nil {
		return HostRecord{}, err
	}
	var r HostRecord
	if err := json.Unmarshal(v, &r); err != nil {
		return HostRecord{}, damaged{fmt.Sprintf("the stored host record for %s is unreadable", deployment)}
	}
	// The account is a hash of the deployment, so a record that names another
	// one was planted or corrupted.
	if r.Deployment != deployment {
		return HostRecord{}, damaged{fmt.Sprintf("the stored host record for %s names another deployment", deployment)}
	}
	return r, nil
}

func (s *blobStore) Delete(deployment string) error { return s.b.Delete(deployment) }

// Probe writes before a caller spends something it cannot get back on a store
// that turns out to be read-only or locked: a read of a missing record on a
// locked collection answers not found and raises no prompt, so only a write
// shows it. Every probe uses one key, so an item that a failed delete left
// behind is replaced and deleted by the next one. Two enrollments at once may
// delete each other's item. A delete that fails is no error. A write that
// finds the item there and gone again before it replaces it is tried again
// when the store answers ErrNotFound. The keyrings word that case in other
// ways too, and then the second enrollment is refused before it spends its
// token: running it again works.
func (s *blobStore) Probe() error {
	var err error
	for range probeWrites {
		if err = s.b.Save(probeKey, []byte("probe")); !errors.Is(err, ErrNotFound) {
			break
		}
	}
	if err != nil {
		return err
	}
	_ = s.b.Delete(probeKey)
	return nil
}

// MarkRevoked records that the deployment revoked this host's enrollment. An
// earlier record keeps its pinned signing key and loses its host key, which the
// deployment no longer accepts; with no earlier record the marker holds the
// deployment alone. The run-start decision refuses while the marker stands.
func MarkRevoked(s Store, deployment string, now time.Time) error {
	return markRevoked(s, deployment, now, true)
}

// MarkSignInRevoked is MarkRevoked for a refusal of a sign-in's enrollment,
// which says nothing about a managed host: it leaves a managed record as it is
// and returns a *KindError.
func MarkSignInRevoked(s Store, deployment string, now time.Time) error {
	return markRevoked(s, deployment, now, false)
}

func markRevoked(s Store, deployment string, now time.Time, managed bool) error {
	rec, err := s.Load(deployment)
	switch {
	case err == nil && rec.Managed && !managed:
		return &KindError{Managed: true}
	case err == nil:
	case errors.Is(err, ErrNotFound):
		rec = HostRecord{Deployment: deployment}
	default:
		return err
	}
	rec.Revoked, rec.RevokedAt, rec.HostKey = true, now.UTC(), ""
	return s.Save(rec)
}
