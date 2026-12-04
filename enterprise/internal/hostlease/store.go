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

// Store keeps one HostRecord per deployment URL.
type Store interface {
	// Save keeps r under r.Deployment and replaces an earlier record, unless
	// the earlier one pinned another signing key or algorithm: then it
	// returns ErrSigningKeyChanged and keeps the earlier record.
	Save(r HostRecord) error
	// Load returns the record of the deployment, or ErrNotFound.
	Load(deployment string) (HostRecord, error)
	// Delete removes the record of the deployment, or returns ErrNotFound.
	Delete(deployment string) error
}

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
		return HostRecord{}, fmt.Errorf("the stored host record for %s is unreadable", deployment)
	}
	// The account is a hash of the deployment, so a record that names another
	// one was planted or corrupted.
	if r.Deployment != deployment {
		return HostRecord{}, fmt.Errorf("the stored host record for %s names another deployment", deployment)
	}
	return r, nil
}

func (s *blobStore) Delete(deployment string) error { return s.b.Delete(deployment) }

// MarkRevoked records that the deployment revoked this host's enrollment. An
// earlier record keeps its pinned signing key and loses its host key, which the
// deployment no longer accepts; with no earlier record the marker holds the
// deployment alone. The run-start decision refuses while the marker stands.
func MarkRevoked(s Store, deployment string, now time.Time) error {
	rec, err := s.Load(deployment)
	switch {
	case err == nil:
	case errors.Is(err, ErrNotFound):
		rec = HostRecord{Deployment: deployment}
	default:
		return err
	}
	rec.Revoked, rec.RevokedAt, rec.HostKey = true, now.UTC(), ""
	return s.Save(rec)
}
