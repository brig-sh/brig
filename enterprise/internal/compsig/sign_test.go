// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
)

func vectorKeys(t *testing.T) (m, pk, sk []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc10073-mldsa87-ecdsa-p384.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ M, PK, SK string }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		s   string
		out *[]byte
	}{{f.M, &m}, {f.PK, &pk}, {f.SK, &sk}} {
		if *p.out, err = base64.StdEncoding.DecodeString(p.s); err != nil {
			t.Fatal(err)
		}
	}
	return m, pk, sk
}

func TestVectorPrivateKeyDerivesPublicKey(t *testing.T) {
	_, pk, sk := vectorKeys(t)
	k, err := compsigtest.ParsePrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Public, pk) {
		t.Error("the public key derived from sk is not pk")
	}
}

func TestVectorSignThenVerify(t *testing.T) {
	m, pk, sk := vectorKeys(t)
	k, err := compsigtest.ParsePrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := compsig.ParsePublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	sig := k.Sign(m)
	if !pub.Verify(m, sig) {
		t.Error("a signature made with sk does not verify with pk")
	}
	// Hedged signing: a second signature of the same message differs.
	if again := k.Sign(m); bytes.Equal(again, sig) || !pub.Verify(m, again) {
		t.Error("the second signature is equal to the first or does not verify")
	}
}

func TestAnotherKeyDoesNotVerify(t *testing.T) {
	a, b := compsigtest.GenerateKey(t), compsigtest.GenerateKey(t)
	pb, err := compsig.ParsePublicKey(b.Public)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("statement")
	if pb.Verify(msg, a.Sign(msg)) {
		t.Error("a signature of another key verified")
	}
	// A key made of b's ML-DSA half and a's ECDSA half verifies neither
	// signature: both halves are checked.
	mixed := append(append([]byte(nil), b.Public[:compsig.PublicKeySize-97]...), a.Public[compsig.PublicKeySize-97:]...)
	pm, err := compsig.ParsePublicKey(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if pm.Verify(msg, a.Sign(msg)) || pm.Verify(msg, b.Sign(msg)) {
		t.Error("a key with one half of another key verified")
	}
}

func TestParsePublicKeyRefuses(t *testing.T) {
	_, pk, _ := vectorKeys(t)
	offCurve := append([]byte(nil), pk...)
	offCurve[len(offCurve)-1] ^= 0x01
	compressed := append([]byte(nil), pk...)
	compressed[compsig.PublicKeySize-97] = 0x02
	for name, b := range map[string][]byte{
		"short":            pk[:len(pk)-1],
		"long":             append(append([]byte(nil), pk...), 0),
		"point off curve":  offCurve,
		"not uncompressed": compressed,
		"ed25519 size":     make([]byte, 32),
	} {
		if _, err := compsig.ParsePublicKey(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestKeyID(t *testing.T) {
	_, pk, _ := vectorKeys(t)
	id := compsig.KeyID(pk)
	if len(id) != 16 || id == compsig.KeyID(pk[:len(pk)-1]) {
		t.Errorf("KeyID = %q", id)
	}
}
