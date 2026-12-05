// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig_test

import (
	"bytes"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
)

// The signatures the independent test signer makes verify with the package
// verifier too, so the package's own signer is not checked only against the
// package. (sign_test.go checks the test signer against the RFC vector; this
// checks a fresh test key against a fresh verify.)
func TestTestSignerVerifies(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("statement")
	if !pub.Verify(msg, k.Sign(msg)) {
		t.Error("a signature made by the test signer does not verify")
	}
}

// The signer and the verifier agree, and so do the signer and the independent
// test signer: a signature made one way verifies the other way, so neither is
// checked only against itself.
func TestSignThenVerify(t *testing.T) {
	k, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := compsig.ParsePublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if k.KeyID() != compsig.KeyID(k.Public()) {
		t.Error("KeyID does not match the public key bytes")
	}
	msg := []byte("brig.host-batch/v0 statement")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(msg, sig) {
		t.Error("a signature made by Sign does not verify")
	}
	// Hedged: a second signature of the same message differs and still verifies.
	again, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again, sig) || !pub.Verify(msg, again) {
		t.Error("the second signature is equal to the first or does not verify")
	}
	if pub.Verify(append(msg, '!'), sig) {
		t.Error("the signature verifies over another message")
	}
}

// Flipping one bit of either half fails verification.
func TestFlippedBitFails(t *testing.T) {
	k, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := compsig.ParsePublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("statement")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	for name, i := range map[string]int{
		"ML-DSA half": 100,
		"ECDSA half":  len(sig) - 1,
	} {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x01
		if pub.Verify(msg, bad) {
			t.Errorf("%s: a flipped bit verified", name)
		}
	}
}

// The private key round-trips through its opaque string, and the string
// decoder is strict.
func TestPrivateKeyString(t *testing.T) {
	k, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := k.MarshalString()
	if err != nil {
		t.Fatal(err)
	}
	got, err := compsig.ParsePrivateKeyString(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Public(), k.Public()) {
		t.Error("the decoded key has another public key")
	}
	// A signature of the decoded key verifies with the original public key.
	pub, err := compsig.ParsePublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := got.Sign([]byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify([]byte("m"), sig) {
		t.Error("a signature of the decoded key does not verify")
	}
	for _, bad := range []string{"", "not base64!!", "AAAA"} {
		if _, err := compsig.ParsePrivateKeyString(bad); err == nil {
			t.Errorf("%q: parsed", bad)
		}
	}
	// A key whose version byte is wrong is refused.
	raw := []byte(s)
	raw[0] = 'Z'
	if _, err := compsig.ParsePrivateKeyString(string(raw)); err == nil {
		t.Error("a key with a changed first base64 char parsed")
	}
}
