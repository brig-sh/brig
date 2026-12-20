// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build !linux

package tpmkey

import (
	"crypto"
	"errors"
	"testing"
)

// Off Linux nothing is made, and nothing signs.
func TestUnavailable(t *testing.T) {
	if _, err := Create(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Create = %v", err)
	}
	if _, err := Open(Ref{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Open = %v", err)
	}
	if _, err := NewSigner(make([]byte, 32), &Key{}); err == nil {
		t.Error("a hardware signer was built without a TPM")
	}
	if _, err := (&Key{}).Sign(nil, make([]byte, 48), crypto.SHA384); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Sign = %v", err)
	}
}
