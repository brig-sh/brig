// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"errors"
)

// A host signs its own batch statements with the composite algorithm, so the
// signing half of the scheme lives here beside the verifying half. It never
// signs a lease: a lease is the deployment's, and the test-only signer in
// compsigtest, not this one, is what stands in for the deployment in a test.
// The two agree because both build the RFC 10073 representative and neither
// calls the other.

// privateKeyVersion is the first byte of an encoded private key. A decoder that
// does not know the version refuses the key rather than guess its layout.
const privateKeyVersion = 1

// SeedSize is the size of the ML-DSA-87 seed, the whole of that half of a key.
const SeedSize = mldsaSeedSize

// PrivateKey is a composite private key: the ML-DSA-87 half and the ECDSA
// P-384 half, together with the composite public key bytes they derive.
//
// The ECDSA half is a crypto.Signer, so it can be a key this process holds
// (an *ecdsa.PrivateKey, from GenerateKey or ParsePrivateKeyString) or one a
// token holds and signs with on the key's behalf (NewPrivateKey). The ML-DSA
// half is always in this process: no token holds ML-DSA-87 yet.
type PrivateKey struct {
	mldsa *mldsaPrivateKey
	ec    crypto.Signer
	ecPub *ecdsa.PublicKey
	pub   []byte
}

// GenerateKey makes a new composite private key from the system random source.
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, mldsaSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	m, err := mldsaKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newPrivateKey(m, ec)
}

// NewPrivateKey joins an ML-DSA-87 seed, the whole of that half, with an
// ECDSA signer whose public key is on P-384. The signer is called with the
// SHA-384 digest and crypto.SHA384 and must return an ASN.1 DER signature, as
// an *ecdsa.PrivateKey does. A signer whose public key is not a P-384 ECDSA
// key is refused. The error names no byte of the seed.
func NewPrivateKey(mldsaSeed []byte, ec crypto.Signer) (*PrivateKey, error) {
	m, err := mldsaKeyFromSeed(mldsaSeed)
	if err != nil {
		return nil, errors.New("the ML-DSA-87 half of the private key is not valid")
	}
	return newPrivateKey(m, ec)
}

// newPrivateKey assembles a key and derives its composite public key bytes:
// the ML-DSA-87 public key followed by the uncompressed P-384 point, the same
// order ParsePublicKey reads.
func newPrivateKey(m *mldsaPrivateKey, ec crypto.Signer) (*PrivateKey, error) {
	if ec == nil {
		return nil, errors.New("the ECDSA half of the private key is missing")
	}
	ecPub, ok := ec.Public().(*ecdsa.PublicKey)
	if !ok || ecPub == nil || ecPub.Curve != elliptic.P384() {
		return nil, errors.New("the ECDSA half of the private key is not on P-384")
	}
	mpk, err := marshalMLDSAPublic(m)
	if err != nil {
		return nil, err
	}
	point, err := ecPub.Bytes()
	if err != nil {
		return nil, err
	}
	return &PrivateKey{mldsa: m, ec: ec, ecPub: ecPub, pub: append(mpk, point...)}, nil
}

// Public returns the composite public key bytes, the same bytes ParsePublicKey
// accepts and KeyID takes. The caller owns the slice; Public copies it.
func (k *PrivateKey) Public() []byte {
	return append([]byte(nil), k.pub...)
}

// KeyID is the id of this key, the id of its public key bytes.
func (k *PrivateKey) KeyID() string { return KeyID(k.pub) }

// Sign makes a composite signature over message with an empty context, the one
// Verify accepts. It is hedged: two signatures of one message differ, and both
// verify.
func (k *PrivateKey) Sign(message []byte) ([]byte, error) {
	rep := representative(label, nil, message)
	sig := make([]byte, mldsaSignatureSize)
	// The composite puts its label in the ML-DSA context, exactly as Verify
	// checks it.
	if err := signMLDSA(k.mldsa, rep, label, sig); err != nil {
		return nil, err
	}
	// RFC 10073 sets the ECDSA half of this algorithm to ecdsa-with-SHA384, so
	// the pre-hash is SHA-384, matching P-384 and what Verify checks.
	digest := sha512.Sum384(rep)
	der, err := k.ec.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		return nil, err
	}
	// A signer outside this process, such as a TPM, can return bytes that are
	// not a signature by this key: a fault, a reset, another key. Joined, they
	// would make a signature the Control Room refuses later, with nothing left
	// on the host to say why. VerifyASN1 also refuses bytes after the DER
	// value, so what is joined is exactly one P-384 signature.
	if !ecdsa.VerifyASN1(k.ecPub, digest[:], der) {
		return nil, errors.New("the ECDSA half returned a signature that does not verify with its own public key")
	}
	return append(sig, der...), nil
}

// MarshalString encodes the private key as one opaque string: standard base64
// of the version byte, the 32-byte ML-DSA-87 seed, and the RFC 5915
// ECPrivateKey of the P-384 half. The seed is secret; so is the string.
//
// Only a key whose ECDSA half is in this process can be written this way. One
// a token holds has no bytes to write, so it is refused whole: a string with
// the seed alone would parse as no key, or as a key that is not this one.
func (k *PrivateKey) MarshalString() (string, error) {
	ec, ok := k.ec.(*ecdsa.PrivateKey)
	if !ok {
		return "", errors.New("the ECDSA half of the private key is not a software key, so the key cannot be encoded")
	}
	seed := k.mldsa.Seed()
	der, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		return "", err
	}
	out := make([]byte, 0, 1+len(seed)+len(der))
	out = append(out, privateKeyVersion)
	out = append(out, seed...)
	out = append(out, der...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// ParsePrivateKeyString decodes a key MarshalString wrote. It is strict: a
// string that is not base64, that carries an unknown version, that is too
// short for the seed, or whose ECDSA half does not parse or is not on P-384, is
// refused. The error names no byte of the key.
func ParsePrivateKeyString(s string) (*PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("the composite private key is not valid base64")
	}
	if len(raw) < 1+mldsaSeedSize+1 || raw[0] != privateKeyVersion {
		return nil, errors.New("the composite private key is not a version 1 key")
	}
	m, err := mldsaKeyFromSeed(raw[1 : 1+mldsaSeedSize])
	if err != nil {
		return nil, errors.New("the ML-DSA-87 half of the private key is not valid")
	}
	ec, err := x509.ParseECPrivateKey(raw[1+mldsaSeedSize:])
	if err != nil {
		return nil, errors.New("the ECDSA half of the private key is not valid")
	}
	if ec.Curve != elliptic.P384() {
		return nil, errors.New("the ECDSA half of the private key is not on P-384")
	}
	return newPrivateKey(m, ec)
}
