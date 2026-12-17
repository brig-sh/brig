// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
)

// ed25519Record is a record enrolled before the composite key: pinned to an
// Ed25519 key, with algorithm, which "" stands for when the field is absent.
func ed25519Record(t *testing.T, algorithm string) (HostRecord, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := newSigner(t).record()
	r.SigningPublicKey, r.SigningAlgorithm = pub, algorithm
	return r, priv
}

// enrollWith runs Enroll against a deployment that answers with the signing
// member given.
func enrollWith(t *testing.T, signing map[string]any) (HostRecord, error) {
	t.Helper()
	d := serve(t, reply(200, answer("", func(m map[string]any) { m["signing"] = signing })))
	return Enroll(context.Background(), testDeps(), d, testToken)
}

func compositeAnswer(k compsigtest.Key) map[string]any {
	return map[string]any{"key_id": k.KeyID(), "algorithm": compsig.Algorithm, "public_key": base64.StdEncoding.EncodeToString(k.Public)}
}

func ed25519Answer(t *testing.T) map[string]any {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"key_id": compsig.KeyID(pub), "algorithm": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub)}
}

func TestEnrollNewHostPinsTheCompositeKey(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	r, err := enrollWith(t, compositeAnswer(k))
	if err != nil {
		t.Fatal(err)
	}
	s := NewMemoryStore()
	if err := s.Save(r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(r.Deployment)
	if err != nil || got.SigningAlgorithm != compsig.Algorithm || got.Algorithm() != compsig.Algorithm ||
		got.SigningKeyID != k.KeyID() || string(got.SigningPublicKey) != string(k.Public) {
		t.Errorf("record = %+v, %v", got, err)
	}
}

func TestEnrollNewHostRefusesEd25519(t *testing.T) {
	if r, err := enrollWith(t, ed25519Answer(t)); err == nil || !strings.Contains(err.Error(), "algorithm") {
		t.Errorf("Enroll = %+v, %v; want an algorithm error", r, err)
	}
}

func TestEnrollEd25519PinRefusesTheCompositeKey(t *testing.T) {
	for _, alg := range []string{"", "ed25519"} {
		t.Run("algorithm "+alg, func(t *testing.T) {
			old, _ := ed25519Record(t, alg)
			s := NewMemoryStore()
			if err := s.Save(old); err != nil {
				t.Fatal(err)
			}
			r, err := enrollWith(t, compositeAnswer(compsigtest.GenerateKey(t)))
			if err != nil {
				t.Fatal(err)
			}
			r.Deployment = old.Deployment
			if err := s.Save(r); !errors.Is(err, ErrSigningKeyChanged) {
				t.Fatalf("Save = %v, want ErrSigningKeyChanged", err)
			}
			got, _ := s.Load(old.Deployment)
			if got.SigningAlgorithm != alg || string(got.SigningPublicKey) != string(old.SigningPublicKey) || got.HostKey != old.HostKey {
				t.Errorf("the pinned record changed: %+v", got)
			}
		})
	}
}

func TestEnrollCompositePinRefusesOtherKeys(t *testing.T) {
	pinned := newSigner(t).record()
	s := NewMemoryStore()
	if err := s.Save(pinned); err != nil {
		t.Fatal(err)
	}
	t.Run("another composite key", func(t *testing.T) {
		r, err := enrollWith(t, compositeAnswer(compsigtest.GenerateKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		r.Deployment = pinned.Deployment
		if err := s.Save(r); !errors.Is(err, ErrSigningKeyChanged) {
			t.Errorf("Save = %v, want ErrSigningKeyChanged", err)
		}
	})
	t.Run("an ed25519 answer", func(t *testing.T) {
		if _, err := enrollWith(t, ed25519Answer(t)); err == nil {
			t.Error("Enroll accepted an ed25519 answer")
		}
	})
	t.Run("the same key under ed25519", func(t *testing.T) {
		r := pinned
		r.SigningAlgorithm = "ed25519"
		if err := s.Save(r); !errors.Is(err, ErrSigningKeyChanged) {
			t.Errorf("Save = %v, want ErrSigningKeyChanged", err)
		}
		r.SigningAlgorithm = ""
		if err := s.Save(r); !errors.Is(err, ErrSigningKeyChanged) {
			t.Errorf("Save with no algorithm = %v, want ErrSigningKeyChanged", err)
		}
	})
	if got, _ := s.Load(pinned.Deployment); got.SigningAlgorithm != compsig.Algorithm || string(got.SigningPublicKey) != string(pinned.SigningPublicKey) {
		t.Errorf("the pinned record changed: %+v", got)
	}
}

func TestVerifyLeaseHybrid(t *testing.T) {
	s := newSigner(t)
	sg := s.signMap(t, statementMap(policyMap("team", 5, docYAML)))
	if _, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil); err != nil {
		t.Fatalf("a hybrid lease did not verify: %v", err)
	}
	flip := func(i int) []byte {
		b := append([]byte(nil), sg.Signature...)
		b[i] ^= 0x01
		return b
	}
	for name, sig := range map[string][]byte{
		"one bit flipped in the ML-DSA half": flip(7),
		"one bit flipped in the ECDSA half":  flip(len(sg.Signature) - 1),
		"truncated":                          sg.Signature[:len(sg.Signature)-1],
		"one trailing byte":                  append(append([]byte(nil), sg.Signature...), 0),
		"the ML-DSA half alone":              sg.Signature[:compsig.MinSignatureSize-8],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyLease(s.record(), sg.Statement, sig, sg.KeyID, testNow, nil, nil); !errors.Is(err, ErrSignature) {
				t.Errorf("err = %v, want ErrSignature", err)
			}
		})
	}
}

func TestVerifyLeaseRefusesEd25519(t *testing.T) {
	stmt, err := json.Marshal(statementMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	oldNone, priv := ed25519Record(t, "")
	oldNamed := oldNone
	oldNamed.SigningAlgorithm = "ed25519"
	composite := newSigner(t).record()
	// The algorithm field says composite and the key is the Ed25519 one, as a
	// record edited by hand would.
	relabeled := oldNone
	relabeled.SigningAlgorithm = compsig.Algorithm
	sig := ed25519.Sign(priv, stmt)
	for name, c := range map[string]struct {
		rec  HostRecord
		want error
	}{
		"record with no algorithm": {oldNone, ErrSigningAlgorithm},
		"record pinned to ed25519": {oldNamed, ErrSigningAlgorithm},
		"composite record":         {composite, ErrSignature},
		"relabeled ed25519 key":    {relabeled, ErrSignature},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyLease(c.rec, stmt, sig, testKeyID, testNow, nil, nil)
			if !errors.Is(err, c.want) || !errors.Is(err, ErrLeaseInvalid) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestOldRecordLoadsAsEd25519AndIsRefused(t *testing.T) {
	old, priv := ed25519Record(t, "")
	blob, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "signing_algorithm") {
		t.Fatalf("the old record JSON names an algorithm: %s", blob)
	}
	b := &memBlobs{items: map[string][]byte{old.Deployment: blob}}
	got, err := NewStore(b).Load(old.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	if got.SigningAlgorithm != "" || got.Algorithm() != "ed25519" {
		t.Fatalf("algorithm = %q, Algorithm() = %q", got.SigningAlgorithm, got.Algorithm())
	}
	stmt, _ := json.Marshal(statementMap(nil))
	_, err = VerifyLease(got, stmt, ed25519.Sign(priv, stmt), testKeyID, testNow, nil, nil)
	if !errors.Is(err, ErrLeaseInvalid) || !errors.Is(err, ErrSigningAlgorithm) {
		t.Fatalf("err = %v, want ErrSigningAlgorithm", err)
	}
	for _, want := range []string{"brig logout", "brig login"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err %q does not say %q", err, want)
		}
	}
	// A run on it is refused, with or without a server, and is told to
	// enroll again.
	for name, in := range map[string]Input{
		"fetched lease": {Record: &got, Fetched: Lease{Signed: Signed{Statement: stmt, Signature: ed25519.Sign(priv, stmt), KeyID: testKeyID}}, Now: testNow},
		"outage":        {Record: &got, FetchErr: ErrUnreachable, Now: testNow},
	} {
		d := Decide(in)
		if d.Outcome != Refused || !strings.Contains(d.Refusal, "brig logout "+old.Deployment) || !strings.Contains(d.Refusal, "brig login "+old.Deployment) {
			t.Errorf("%s: decision = %+v", name, d)
		}
	}
	for _, secret := range []string{old.HostKey, base64.StdEncoding.EncodeToString(old.SigningPublicKey)} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("err %q holds a key", err)
		}
	}
}
