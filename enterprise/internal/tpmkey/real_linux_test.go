// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"crypto"
	"crypto/rand"
	"os"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/google/go-tpm/tpm2"
)

// realTPMEnv names the variable that runs TestRealTPM against /dev/tpmrm0.
// Every other test drives the fake; this one needs a TPM 2.0 with P-384 and
// read-write access to the device, usually membership of the tss group.
const realTPMEnv = "BRIG_TEST_REAL_TPM"

func TestRealTPM(t *testing.T) {
	if os.Getenv(realTPMEnv) != "1" {
		t.Skip("set " + realTPMEnv + "=1 to run against /dev/tpmrm0")
	}
	k, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	rand.Read(seed)
	signVerify := func(k *Key) []byte {
		t.Helper()
		s, err := NewSigner(seed, k)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := compsig.ParsePublicKey(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign([]byte("statement"))
		if err != nil {
			t.Fatal(err)
		}
		if !pub.Verify([]byte("statement"), sig) {
			t.Fatal("the composite signature does not verify")
		}
		return s.Public()
	}
	first := signVerify(k)
	ref, err := ParseRef(k.Ref().String())
	if err != nil {
		t.Fatal(err)
	}
	again, err := Open(ref)
	if err != nil {
		t.Fatal(err)
	}
	if string(signVerify(again)) != string(first) {
		t.Error("Open made another composite public key")
	}

	// On one open device, the key is loaded while it signs and gone after:
	// the flush is Brig's own, not the resource manager's on close.
	dev, err := openDevice()
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	tpm := &strictTPM{dev: dev}
	d := make([]byte, crypto.SHA384.Size())
	_, err = withPrimary(tpm, ref.unique, ref.pub, func(h tpm2.TPMHandle, name tpm2.TPM2BName) error {
		if n := transients(t, tpm); n != 1 {
			t.Errorf("%d transient objects while signing, want 1", n)
		}
		_, err := sign(tpm, h, name, d)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := transients(t, tpm); n != 0 {
		t.Errorf("%d transient objects left after signing", n)
	}
}

// transients counts the transient objects this connection sees.
func transients(t *testing.T, tpm *strictTPM) int {
	t.Helper()
	rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(tpm2.TPMHTTransient) << 24, PropertyCount: 64}.Execute(tpm)
	if err != nil {
		t.Fatal(err)
	}
	h, err := rsp.CapabilityData.Data.Handles()
	if err != nil {
		t.Fatal(err)
	}
	return len(h.Handle)
}
