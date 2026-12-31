// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// The TPM derives the key from these bytes, so a change to any of them makes
// Open answer ErrKeyGone on every host that has enrolled. The bytes are
// written out from the TPM 2.0 structures, not taken from the code.
func TestTemplateIsFixed(t *testing.T) {
	var unique [uniqueSize]byte
	for i := range unique {
		unique[i] = byte(i)
	}
	want := strings.Join([]string{
		"0023", // type: ECC
		"000b", // name algorithm: SHA-256
		// fixedTPM 0x2, fixedParent 0x10, sensitiveDataOrigin 0x20,
		// userWithAuth 0x40, noDA 0x400, sign 0x40000
		"00040472",
		"0000",     // no policy
		"0010",     // no symmetric algorithm
		"0018000c", // ECDSA with SHA-384
		"0004",     // P-384
		"0010",     // no key derivation
		"0020" + "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", // x: the unique value
		"0000", // y: empty
	}, "")
	if got := hex.EncodeToString(tpm2.Marshal(template(unique))); got != want {
		t.Errorf("template:\n got %s\nwant %s", got, want)
	}
}
