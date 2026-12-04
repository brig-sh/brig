// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig

// This is the one file of the package that names circl. The standard library
// has no ML-DSA before Go 1.27; moving to crypto/mldsa changes this file only.
// The package is sign/mldsa/mldsa87, FIPS 204 final. circl's sign/dilithium
// and sign/eddilithium* are pre-standard and do not interoperate with it.

import (
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	mldsaPublicKeySize = mldsa87.PublicKeySize
	mldsaSignatureSize = mldsa87.SignatureSize
	// mldsaSeedSize is the seed a private key is derived from and stored as.
	mldsaSeedSize = mldsa87.SeedSize
)

type (
	mldsaPublicKey  = mldsa87.PublicKey
	mldsaPrivateKey = mldsa87.PrivateKey
)

func parseMLDSAPublicKey(b []byte) (*mldsaPublicKey, error) {
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &pk, nil
}

// verifyMLDSA checks an ML-DSA-87 signature over msg with the given context.
// The composite puts its label in the ML-DSA context.
func verifyMLDSA(pk *mldsaPublicKey, msg, ctx, sig []byte) bool {
	return mldsa87.Verify(pk, msg, ctx, sig)
}

// mldsaKeyFromSeed derives the ML-DSA-87 key pair from a 32-byte seed. The
// seed is the whole of the private key: the deployment and the host both store
// a key by its seed, so every half of a composite key round-trips through one.
func mldsaKeyFromSeed(seed []byte) (*mldsaPrivateKey, error) {
	if len(seed) != mldsaSeedSize {
		return nil, errors.New("the ML-DSA-87 seed has the wrong length")
	}
	var s [mldsaSeedSize]byte
	copy(s[:], seed)
	_, priv := mldsa87.NewKeyFromSeed(&s)
	return priv, nil
}

// marshalMLDSAPublic returns the public key bytes of priv.
func marshalMLDSAPublic(priv *mldsaPrivateKey) ([]byte, error) {
	return priv.Public().(*mldsaPublicKey).MarshalBinary()
}

// signMLDSA signs msg with ctx and writes the fixed-size signature into out.
// It is hedged: the same message signed twice gives two signatures, both
// valid, so a fault in one does not leak the key.
func signMLDSA(priv *mldsaPrivateKey, msg, ctx, out []byte) error {
	return mldsa87.SignTo(priv, msg, ctx, true, out)
}
