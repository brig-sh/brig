// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func testRef(t *testing.T) Ref {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{pub: &k.PublicKey}
	rand.Read(r.unique[:])
	return r
}

// The string form round-trips and the decoder is strict.
func TestRefString(t *testing.T) {
	r := testRef(t)
	// Bytes that the URL and the standard alphabet encode differently.
	r.unique[0], r.unique[1], r.unique[2] = 0xff, 0xff, 0xff
	s := r.String()
	got, err := ParseRef(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.unique != r.unique || !got.pub.Equal(r.pub) || got.String() != s {
		t.Error("the Ref did not round-trip")
	}
	body := strings.TrimPrefix(s, refPrefix)
	raw, _ := base64.RawURLEncoding.DecodeString(body)
	offCurve := append([]byte(nil), raw...)
	offCurve[len(offCurve)-1] ^= 1
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p256pt, _ := p256.PublicKey.Bytes()
	enc := base64.RawURLEncoding.EncodeToString
	for name, bad := range map[string]string{
		"empty":          "",
		"no prefix":      body,
		"other version":  "tpm-p384-v2:" + body,
		"padded":         s + "=",
		"standard b64":   refPrefix + base64.StdEncoding.EncodeToString(raw),
		"newline":        s[:40] + "\n" + s[40:],
		"short":          s[:len(s)-4],
		"long":           s + "AAAA",
		"point off P384": refPrefix + enc(offCurve),
		"P-256 point":    refPrefix + enc(append(raw[:uniqueSize:uniqueSize], p256pt...)),
	} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if (Ref{}).String() != "" {
		t.Error("an empty Ref has a string form")
	}
}
