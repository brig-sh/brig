// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package tpmkey holds the ECDSA P-384 half of a host's composite signing key
// (internal/compsig) in a TPM 2.0, on Linux. A copy of the host record alone
// then cannot sign as that host: the Control Room verifies both halves, and
// this half signs only inside the TPM it was made in. Brig does not put the
// ML-DSA-87 half in a TPM, so that half stays in software; Signer joins the
// two. Brig asks a TPM only for ECC P-384, which TPMs commonly have, and few
// TPMs implement the ML-DSA that the TPM 2.0 library specification added in
// version 1.85.
//
// The key is a primary key in the owner hierarchy, so nothing is written to
// the TPM's persistent storage. The TPM derives a primary key from its own
// seed and the template, and the template's unique field holds 32 random
// bytes made at Create. Those bytes, with the public point, are the Ref: the
// only thing kept. They are not a secret. Without this TPM they give nothing,
// and on another machine or after the TPM is cleared they derive another key,
// which Open refuses with ErrKeyGone.
//
// Brig talks only to /dev/tpmrm0, the kernel's resource manager, and never to
// /dev/tpm0 or a path from the environment. Each signature opens the device,
// makes the primary key, signs, flushes the key on every path and closes, so
// no handle is held between signatures and nothing of Brig's is left in the
// TPM after a crash. Owner auth and key auth are empty, and commands go
// without parameter encryption: someone who can read the bus between the CPU
// and a discrete TPM sees the digests and the signatures, never a key. That
// is all a signer gives away anyway, but it is not protected.
//
// On every system other than Linux, Create and Open return ErrUnavailable and
// the binary links no TPM code.
package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"strings"
)

var (
	// ErrUnavailable means there is no TPM this package can use: not Linux,
	// no /dev/tpmrm0, no permission to open it, a TPM without ECC P-384, or,
	// from Create, one whose owner hierarchy has a password or is disabled.
	// The error that wraps it names the cause.
	ErrUnavailable = errors.New("no TPM is available")
	// ErrKeyGone means the TPM made a key other than the one a Ref names: the
	// TPM was cleared, or the record is on another machine. The key is gone
	// for good, and the host must enroll again.
	ErrKeyGone = errors.New("the TPM no longer holds this host's signing key; the host must enroll again")
)

const (
	// uniqueSize is the size of the random template value a Ref keeps.
	uniqueSize = 32
	// pointSize is an uncompressed P-384 point: 0x04 || X || Y.
	pointSize = 1 + 2*48
	// refPrefix is the version of the string form of a Ref. A decoder that
	// does not know the version refuses the string rather than guess.
	refPrefix = "tpm-p384-v1:"
)

// Ref is what a record keeps of a TPM key: the template's unique value and
// the public point the TPM made from it. It holds no secret.
type Ref struct {
	unique [uniqueSize]byte
	pub    *ecdsa.PublicKey
}

// String is the strict versioned form of the Ref for a record: the prefix,
// then unpadded base64url of the 32 unique bytes and the uncompressed point.
func (r Ref) String() string {
	if r.pub == nil {
		return ""
	}
	point, err := r.pub.Bytes()
	if err != nil {
		return ""
	}
	return refPrefix + base64.RawURLEncoding.EncodeToString(append(r.unique[:], point...))
}

// ParseRef reads the form String writes. It is strict: an unknown prefix,
// padding or a newline, a length other than exact, or a point off P-384 is
// refused.
func ParseRef(s string) (Ref, error) {
	body, ok := strings.CutPrefix(s, refPrefix)
	if !ok {
		return Ref{}, errors.New("the TPM key reference is not a version 1 reference")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	// The decoder skips newlines, so a string that is not the one encoding of
	// its bytes is refused here.
	if err != nil || len(raw) != uniqueSize+pointSize || base64.RawURLEncoding.EncodeToString(raw) != body {
		return Ref{}, errors.New("the TPM key reference is not valid")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), raw[uniqueSize:])
	if err != nil {
		return Ref{}, errors.New("the public key of the TPM key reference is not on P-384")
	}
	var r Ref
	copy(r.unique[:], raw[:uniqueSize])
	r.pub = pub
	return r, nil
}
