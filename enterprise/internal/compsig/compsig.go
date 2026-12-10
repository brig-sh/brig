// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package compsig verifies the composite signature that a NOFire AI deployment
// puts on a host lease: RFC 10073 id-MLDSA87-ECDSA-P384-SHA512, ML-DSA-87
// together with ECDSA on P-384. Both halves must verify. One that does not, or
// bytes that do not parse, mean the signature does not verify; there is no
// partial answer.
//
// It also signs, with GenerateKey and PrivateKey (see sign.go): a host signs
// its own batch statements (internal/hoststmt) with the same scheme. It still
// never signs a lease. A lease is the deployment's, and the test-only signer in
// compsigtest, not this package, is what stands in for the deployment in a
// test.
package compsig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
)

// Algorithm is the wire name of the signature algorithm, in the enrollment
// answer and in the host record.
const Algorithm = "mldsa87-ecdsa-p384"

const (
	// ecPointSize is a P-384 point, uncompressed X9.62: 0x04 || X || Y.
	ecPointSize = 1 + 2*48
	// PublicKeySize is the ML-DSA-87 public key followed by the P-384 point.
	PublicKeySize = mldsaPublicKeySize + ecPointSize
	// maxECDSASize is the longest DER Ecdsa-Sig-Value on P-384: a SEQUENCE
	// header of 2 bytes around two INTEGERs of at most 2+49 bytes each.
	maxECDSASize = 2 + 2*(2+49)
	// minECDSASize is the shortest one: both INTEGERs of one byte.
	minECDSASize = 2 + 2*(2+1)
	// MinSignatureSize and MaxSignatureSize bound a signature: the ML-DSA-87
	// signature, which has a fixed size, followed by the DER value.
	MinSignatureSize = mldsaSignatureSize + minECDSASize
	MaxSignatureSize = mldsaSignatureSize + maxECDSASize
)

var (
	prefix = []byte("CompositeAlgorithmSignatures2025")
	label  = []byte("COMPSIG-MLDSA87-ECDSA-P384-SHA512")
)

// PublicKey is a parsed composite public key.
type PublicKey struct {
	mldsa *mldsaPublicKey
	ec    *ecdsa.PublicKey
}

// ParsePublicKey parses the composite public key bytes: the ML-DSA-87 public
// key followed by the uncompressed P-384 point. A point off the curve is
// refused. The error names no byte of the key.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, errors.New("the composite public key has the wrong length")
	}
	m, err := parseMLDSAPublicKey(b[:mldsaPublicKeySize])
	if err != nil {
		return nil, errors.New("the ML-DSA-87 public key is not valid")
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), b[mldsaPublicKeySize:])
	if err != nil {
		return nil, errors.New("the P-384 public key is not valid")
	}
	return &PublicKey{mldsa: m, ec: ec}, nil
}

// Verify reports whether sig is a valid composite signature over msg, the
// exact bytes that were signed, with an empty context.
func (pk *PublicKey) Verify(msg, sig []byte) bool {
	return verify(pk, label, nil, msg, sig)
}

// KeyID is the id of a composite public key: the first 16 hex characters of
// the SHA-256 of its bytes.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// verify takes the label and the context as parameters so the tests can check
// that a signature made under one does not verify under another.
func verify(pk *PublicKey, lbl, ctx, msg, sig []byte) bool {
	if pk == nil || pk.mldsa == nil || pk.ec == nil || len(ctx) > 255 {
		return false
	}
	if len(sig) < MinSignatureSize || len(sig) > MaxSignatureSize {
		return false
	}
	rep := representative(lbl, ctx, msg)
	// The composite pre-hash is SHA-512, but RFC 10073 sets the ECDSA half of
	// this algorithm to ecdsa-with-SHA384, matching P-384. SHA-512 here would
	// verify nothing the deployment signs.
	// VerifyASN1 refuses a DER value that does not parse and bytes after it.
	digest := sha512.Sum384(rep)
	ecOK := ecdsa.VerifyASN1(pk.ec, digest[:], sig[mldsaSignatureSize:])
	mldsaOK := verifyMLDSA(pk.mldsa, rep, lbl, sig[:mldsaSignatureSize])
	return ecOK && mldsaOK
}

// representative is M' of RFC 10073: Prefix || Label || len(ctx) || ctx ||
// SHA-512(M). Both halves sign it, so neither can be lifted off and passed
// as a signature of its own.
func representative(lbl, ctx, msg []byte) []byte {
	h := sha512.Sum512(msg)
	out := make([]byte, 0, len(prefix)+len(lbl)+1+len(ctx)+len(h))
	out = append(out, prefix...)
	out = append(out, lbl...)
	out = append(out, byte(len(ctx)))
	out = append(out, ctx...)
	return append(out, h[:]...)
}
