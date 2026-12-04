// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig

// This is the one file of the package that names circl. The standard library
// has no ML-DSA before Go 1.27; moving to crypto/mldsa changes this file only.
// The package is sign/mldsa/mldsa87, FIPS 204 final. circl's sign/dilithium
// and sign/eddilithium* are pre-standard and do not interoperate with it.

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	mldsaPublicKeySize = mldsa87.PublicKeySize
	mldsaSignatureSize = mldsa87.SignatureSize
)

type mldsaPublicKey = mldsa87.PublicKey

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
