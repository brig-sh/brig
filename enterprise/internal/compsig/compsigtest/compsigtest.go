// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package compsigtest signs with the composite algorithm of package compsig,
// for tests that need a lease the deployment would have signed. Only tests
// import it: Brig never signs a lease. It builds the signature from the
// contract on its own, without calling compsig, so a test that verifies its
// output checks compsig against the contract and not against itself.
package compsigtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

var (
	prefix = []byte("CompositeAlgorithmSignatures2025")
	label  = []byte("COMPSIG-MLDSA87-ECDSA-P384-SHA512")
)

// Key is a composite private key and its public key bytes.
type Key struct {
	mldsa *mldsa87.PrivateKey
	ec    *ecdsa.PrivateKey
	// Public is the composite public key bytes.
	Public []byte
}

// GenerateKey makes a new key, and fails the test if it cannot.
func GenerateKey(t testing.TB) Key {
	t.Helper()
	_, m, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := newKey(m, ec)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// ParsePrivateKey parses composite private key bytes: the 32-byte ML-DSA-87
// seed followed by an RFC 5915 ECPrivateKey on P-384.
func ParsePrivateKey(sk []byte) (Key, error) {
	if len(sk) <= mldsa87.SeedSize {
		return Key{}, errors.New("the composite private key is too short")
	}
	var seed [mldsa87.SeedSize]byte
	copy(seed[:], sk)
	_, m := mldsa87.NewKeyFromSeed(&seed)
	ec, err := x509.ParseECPrivateKey(sk[mldsa87.SeedSize:])
	if err != nil {
		return Key{}, err
	}
	if ec.Curve != elliptic.P384() {
		return Key{}, errors.New("the ECDSA key is not on P-384")
	}
	return newKey(m, ec)
}

func newKey(m *mldsa87.PrivateKey, ec *ecdsa.PrivateKey) (Key, error) {
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		return Key{}, err
	}
	mpk, err := m.Public().(*mldsa87.PublicKey).MarshalBinary()
	if err != nil {
		return Key{}, err
	}
	return Key{mldsa: m, ec: ec, Public: append(mpk, point...)}, nil
}

// KeyID is the key id the deployment would send for k.
func (k Key) KeyID() string { return compsig.KeyID(k.Public) }

// Sign signs msg with an empty context, hedged, as the deployment does.
func (k Key) Sign(msg []byte) []byte {
	sig, err := k.SignWithContext(msg, nil)
	if err != nil {
		panic(err)
	}
	return sig
}

// SignWithContext signs msg with the context ctx.
func (k Key) SignWithContext(msg, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("the context is longer than 255 bytes")
	}
	h := sha512.Sum512(msg)
	var rep []byte
	rep = append(rep, prefix...)
	rep = append(rep, label...)
	rep = append(rep, byte(len(ctx)))
	rep = append(rep, ctx...)
	rep = append(rep, h[:]...)

	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(k.mldsa, rep, label, true, sig); err != nil {
		return nil, err
	}
	digest := sha512.Sum384(rep)
	der, err := ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
	if err != nil {
		return nil, err
	}
	return append(sig, der...), nil
}
