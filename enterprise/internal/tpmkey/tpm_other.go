// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build !linux

package tpmkey

import (
	"crypto"
	"fmt"
	"io"
	"runtime"
)

// Key is the ECDSA half of a host key held by a TPM. Only Linux has one, so
// here no Key is ever made and the binary links no TPM code.
type Key struct{}

func unavailable() error {
	return fmt.Errorf("%w: Brig uses a TPM on Linux only, and this is %s", ErrUnavailable, runtime.GOOS)
}

// Create returns ErrUnavailable: there is no TPM support on this system.
func Create() (*Key, error) { return nil, unavailable() }

// Open returns ErrUnavailable: there is no TPM support on this system.
func Open(Ref) (*Key, error) { return nil, unavailable() }

// Ref is empty: no Key is ever made here.
func (*Key) Ref() Ref { return Ref{} }

// Public is nil: no Key is ever made here.
func (*Key) Public() crypto.PublicKey { return nil }

// Sign returns ErrUnavailable.
func (*Key) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, unavailable()
}
