// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package tpmkey

import (
	"errors"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// Signer is the hoststmt.Signer of a composite key whose ECDSA half a TPM
// holds, and the one signer that reports custody hardware. It takes a *Key,
// which only Create and Open make, so it cannot be built around a software
// key: a key whose ECDSA half is bytes in a record signs through
// hoststmt.MemorySigner, at user-readable.
type Signer struct {
	key *compsig.PrivateKey
}

// NewSigner joins the ML-DSA-87 seed, the software half, with the TPM key.
func NewSigner(mldsaSeed []byte, k *Key) (*Signer, error) {
	if k == nil {
		return nil, errors.New("the TPM key is missing")
	}
	key, err := compsig.NewPrivateKey(mldsaSeed, k)
	if err != nil {
		return nil, err
	}
	return &Signer{key: key}, nil
}

// Sign makes the composite signature over the statement bytes as given. The
// ECDSA half is signed inside the TPM.
func (s *Signer) Sign(statement []byte) ([]byte, error) { return s.key.Sign(statement) }

// KeyID is the id of the composite public key.
func (s *Signer) KeyID() string { return s.key.KeyID() }

// Public is the composite public key bytes, for the enrollment request.
func (s *Signer) Public() []byte { return s.key.Public() }

// Custody is hardware: the ECDSA half cannot leave the TPM. The ML-DSA half
// is software; see hoststmt.CustodyHardware.
func (s *Signer) Custody() string { return hoststmt.CustodyHardware }
