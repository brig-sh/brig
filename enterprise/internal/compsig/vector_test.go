// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// vector is RFC 10073 Appendix E for id-MLDSA87-ECDSA-P384-SHA512. s is over m
// with an empty context, sWithContext is over m with ctx.
type vector struct {
	M, Ctx, PK, SK, S, SWithContext []byte
}

const vectorFile = "testdata/rfc10073-mldsa87-ecdsa-p384.json"

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		TcID, M, Ctx, PK, SK, S, SWithContext string
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.TcID != "id-MLDSA87-ECDSA-P384-SHA512" {
		t.Fatalf("tcId = %q", f.TcID)
	}
	dec := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return vector{M: dec(f.M), Ctx: dec(f.Ctx), PK: dec(f.PK), SK: dec(f.SK), S: dec(f.S), SWithContext: dec(f.SWithContext)}
}

func TestVectorSizes(t *testing.T) {
	v := loadVector(t)
	if len(v.PK) != PublicKeySize || PublicKeySize != 2689 {
		t.Errorf("public key is %d bytes, PublicKeySize %d, want 2689", len(v.PK), PublicKeySize)
	}
	if len(v.SK) != 96 {
		t.Errorf("private key is %d bytes, want 96", len(v.SK))
	}
	if mldsaSignatureSize != 4627 || len(v.S) < MinSignatureSize || len(v.S) > MaxSignatureSize {
		t.Errorf("signature is %d bytes, bounds %d..%d", len(v.S), MinSignatureSize, MaxSignatureSize)
	}
}

func TestVectorVerifies(t *testing.T) {
	v := loadVector(t)
	pk, err := ParsePublicKey(v.PK)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Verify(v.M, v.S) {
		t.Error("s does not verify")
	}
	if !verify(pk, label, v.Ctx, v.M, v.SWithContext) {
		t.Error("sWithContext does not verify with ctx")
	}
	// Each signature is bound to its context.
	if pk.Verify(v.M, v.SWithContext) {
		t.Error("sWithContext verifies with an empty context")
	}
	if verify(pk, label, v.Ctx, v.M, v.S) {
		t.Error("s verifies with ctx")
	}
}

func TestVectorRefusals(t *testing.T) {
	v := loadVector(t)
	pk, err := ParsePublicKey(v.PK)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte {
		b := append([]byte(nil), v.S...)
		b[i] ^= 0x01
		return b
	}
	cases := map[string][]byte{
		"one bit flipped in the ML-DSA part": flip(100),
		"one bit flipped in the ECDSA part":  flip(len(v.S) - 1),
		"truncated":                          v.S[:len(v.S)-1],
		"one trailing byte":                  append(append([]byte(nil), v.S...), 0),
		"ML-DSA part only":                   v.S[:mldsaSignatureSize],
		"empty":                              nil,
	}
	for name, sig := range cases {
		t.Run(name, func(t *testing.T) {
			if pk.Verify(v.M, sig) {
				t.Error("verified")
			}
		})
	}
	t.Run("another message", func(t *testing.T) {
		if pk.Verify(append(append([]byte(nil), v.M...), '!'), v.S) {
			t.Error("verified")
		}
	})
	t.Run("another label", func(t *testing.T) {
		if verify(pk, []byte("COMPSIG-MLDSA87-ECDSA-P521-SHA512"), nil, v.M, v.S) {
			t.Error("verified")
		}
	})
}
