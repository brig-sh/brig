// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// tokenSigner stands in for a key a token holds: a crypto.Signer that is not
// an *ecdsa.PrivateKey. It records what it was asked to sign with, and can be
// told to answer with another key's signature, as a faulty token might.
type tokenSigner struct {
	key   *ecdsa.PrivateKey
	wrong *ecdsa.PrivateKey
	opts  atomic.Value
}

func (s *tokenSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (s *tokenSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.opts.Store(opts.HashFunc())
	if len(digest) != crypto.SHA384.Size() {
		return nil, io.ErrShortBuffer
	}
	if s.wrong != nil {
		return ecdsa.SignASN1(r, s.wrong, digest)
	}
	return ecdsa.SignASN1(r, s.key, digest)
}

func newSeed(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	return seed
}

func newECKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A key whose ECDSA half is an external signer signs what the verifier
// accepts, asks the signer for SHA-384, and derives the same public key as the
// software key made of the same halves.
func TestNewPrivateKeyWithExternalSigner(t *testing.T) {
	seed, ec := newSeed(t), newECKey(t, elliptic.P384())
	tok := &tokenSigner{key: ec}
	k, err := compsig.NewPrivateKey(seed, tok)
	if err != nil {
		t.Fatal(err)
	}
	soft, err := compsig.NewPrivateKey(seed, ec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Public(), soft.Public()) || k.KeyID() != soft.KeyID() {
		t.Error("the external key and the software key of the same halves differ")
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
	if !pub.Verify(msg, sig) {
		t.Error("a signature of the external key does not verify")
	}
	if got := tok.opts.Load(); got != crypto.SHA384 {
		t.Errorf("the signer was asked for %v, not SHA-384", got)
	}
	// The software key of the same halves still encodes, and round-trips.
	s, err := soft.MarshalString()
	if err != nil {
		t.Fatal(err)
	}
	back, err := compsig.ParsePrivateKeyString(s)
	if err != nil || !bytes.Equal(back.Public(), k.Public()) {
		t.Errorf("the software key did not round-trip: %v", err)
	}
}

// A signer that is not P-384 ECDSA is refused, and so is a bad seed.
func TestNewPrivateKeyRefuses(t *testing.T) {
	seed := newSeed(t)
	for name, s := range map[string]crypto.Signer{
		"P-256":       newECKey(t, elliptic.P256()),
		"P-521":       newECKey(t, elliptic.P521()),
		"nil":         nil,
		"nil key":     nilKeySigner{},
		"P-256 token": &tokenSigner{key: newECKey(t, elliptic.P256())},
	} {
		if _, err := compsig.NewPrivateKey(seed, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := compsig.NewPrivateKey(seed[:31], newECKey(t, elliptic.P384())); err == nil {
		t.Error("a short seed was accepted")
	}
}

type nilKeySigner struct{}

func (nilKeySigner) Public() crypto.PublicKey { return (*ecdsa.PublicKey)(nil) }
func (nilKeySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, io.EOF
}

// A key whose ECDSA half a token holds cannot be written as a string: there
// are no bytes of that half to write, and a partial key is never written.
func TestMarshalStringRefusesExternalSigner(t *testing.T) {
	k, err := compsig.NewPrivateKey(newSeed(t), &tokenSigner{key: newECKey(t, elliptic.P384())})
	if err != nil {
		t.Fatal(err)
	}
	s, err := k.MarshalString()
	if err == nil || s != "" {
		t.Fatalf("MarshalString = %q, %v", s, err)
	}
	if !strings.Contains(err.Error(), "not a software key") {
		t.Errorf("the error does not say why: %v", err)
	}
}

// A signer that answers with a signature its own public key does not verify,
// as a faulty token might, makes no composite signature.
func TestSignRefusesSignatureThatDoesNotVerify(t *testing.T) {
	tok := &tokenSigner{key: newECKey(t, elliptic.P384()), wrong: newECKey(t, elliptic.P384())}
	k, err := compsig.NewPrivateKey(newSeed(t), tok)
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := k.Sign([]byte("statement")); err == nil || sig != nil {
		t.Fatalf("Sign = %d bytes, %v", len(sig), err)
	}
}
