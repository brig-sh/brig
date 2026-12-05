// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

var testNow = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

// signerKey is a composite key and the public key parsed from it, for a host
// that signs its own batches.
type signerKey struct {
	key    *compsig.PrivateKey
	signer *hoststmt.MemorySigner
	pub    *compsig.PublicKey
}

func newSignerKey(t *testing.T) signerKey {
	t.Helper()
	k, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := compsig.ParsePublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return signerKey{key: k, signer: hoststmt.NewMemorySigner(k), pub: pub}
}

// signBatch builds, signs and envelopes a batch, and returns the three decoded
// parts a verifier sees.
func signBatch(t *testing.T, sk signerKey, route hoststmt.Route, seq int64, prev string, payload []byte) (statement, signature []byte) {
	t.Helper()
	st, err := hoststmt.Build("conn-1", "MACHINE-1", route, seq, prev, payload, sk.signer.Custody(), sk.signer.KeyID(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sk.signer.Sign(st)
	if err != nil {
		t.Fatal(err)
	}
	return st, sig
}

func TestBatchRoundTrip(t *testing.T) {
	sk := newSignerKey(t)
	payload := []byte(`{"sandboxes":[]}`)
	st, sig := signBatch(t, sk, hoststmt.RouteSandboxes, 1, "", payload)
	body, ct, err := hoststmt.Envelope(st, sig, payload)
	if err != nil {
		t.Fatal(err)
	}
	if ct != hoststmt.ContentType {
		t.Errorf("content type = %q", ct)
	}
	gotSt, gotSig, gotPayload, err := hoststmt.OpenEnvelope(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSt, st) || !bytes.Equal(gotSig, sig) || !bytes.Equal(gotPayload, payload) {
		t.Fatal("a part did not survive the envelope")
	}
	b, err := hoststmt.Verify(gotSt, gotSig, gotPayload, sk.pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1", KeyID: sk.signer.KeyID()})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if b.Seq != 1 || b.Route != hoststmt.RouteSandboxes || b.Prev != "" || b.Custody != hoststmt.CustodyUserReadable {
		t.Errorf("batch = %+v", b)
	}
	if b.KeyID != sk.signer.KeyID() {
		t.Errorf("key id = %q", b.KeyID)
	}
}

func TestVerifyRefusals(t *testing.T) {
	sk := newSignerKey(t)
	payload := []byte(`{"sandboxes":[]}`)
	st, sig := signBatch(t, sk, hoststmt.RouteSandboxes, 1, "", payload)
	expect := hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1", KeyID: sk.signer.KeyID()}

	t.Run("a flipped statement byte fails the signature", func(t *testing.T) {
		bad := append([]byte(nil), st...)
		bad[10] ^= 1
		if _, err := hoststmt.Verify(bad, sig, payload, sk.pub, expect); !errors.Is(err, hoststmt.ErrBatchSignature) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a changed payload fails the digest", func(t *testing.T) {
		if _, err := hoststmt.Verify(st, sig, []byte(`{"sandboxes":[1]}`), sk.pub, expect); !errors.Is(err, hoststmt.ErrBatchDigest) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("another connector is refused", func(t *testing.T) {
		if _, err := hoststmt.Verify(st, sig, payload, sk.pub, hoststmt.Expect{Connector: "conn-2", MachineID: "MACHINE-1"}); !errors.Is(err, hoststmt.ErrBatchConnector) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("another machine is refused", func(t *testing.T) {
		if _, err := hoststmt.Verify(st, sig, payload, sk.pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-2"}); !errors.Is(err, hoststmt.ErrBatchMachine) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("another key id is refused", func(t *testing.T) {
		if _, err := hoststmt.Verify(st, sig, payload, sk.pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1", KeyID: "0000000000000000"}); !errors.Is(err, hoststmt.ErrBatchKeyID) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a re-encoded statement with another key order fails the signature", func(t *testing.T) {
		// A map marshals its keys in sorted order, a different order than Build
		// wrote, so the signature over the original bytes no longer matches.
		var m map[string]json.RawMessage
		if err := json.Unmarshal(st, &m); err != nil {
			t.Fatal(err)
		}
		reordered, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(reordered, st) {
			t.Fatal("the re-encoding did not change the byte order")
		}
		if _, err := hoststmt.Verify(reordered, sig, payload, sk.pub, expect); !errors.Is(err, hoststmt.ErrBatchSignature) {
			t.Errorf("err = %v", err)
		}
	})
}

// A statement with an unknown key, a duplicate key, or trailing data is
// refused, even when it is signed. The signature is made over the exact bytes,
// so these reach the strict decode rather than the signature check.
func TestStrictDecodeRefusals(t *testing.T) {
	sk := newSignerKey(t)
	payload := []byte(`{}`)
	st, _ := signBatch(t, sk, hoststmt.RouteEvents, 1, "", payload)
	base := string(st)

	cases := map[string]string{
		"unknown key":   base[:len(base)-1] + `,"extra":1}`,
		"duplicate key": `{"type":"brig.host-batch/v0",` + base[1:len(base)-1] + `,"seq":1}`,
		"trailing data": base + " x",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			sig, err := sk.signer.Sign([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			_, err = hoststmt.Verify([]byte(raw), sig, payload, sk.pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1"})
			if !errors.Is(err, hoststmt.ErrBatchMalformed) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestEnvelopeRefusals(t *testing.T) {
	good := func() map[string]string {
		return map[string]string{
			"statement": base64.StdEncoding.EncodeToString([]byte("s")),
			"signature": base64.StdEncoding.EncodeToString([]byte("g")),
			"payload":   base64.StdEncoding.EncodeToString([]byte("p")),
		}
	}
	marshal := func(m map[string]string) []byte {
		b, _ := json.Marshal(m)
		return b
	}
	t.Run("a fourth key is refused", func(t *testing.T) {
		m := good()
		m["extra"] = "AA=="
		if _, _, _, err := hoststmt.OpenEnvelope(marshal(m)); !errors.Is(err, hoststmt.ErrEnvelope) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a missing key is refused", func(t *testing.T) {
		m := good()
		delete(m, "payload")
		if _, _, _, err := hoststmt.OpenEnvelope(marshal(m)); !errors.Is(err, hoststmt.ErrEnvelope) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("trailing data is refused", func(t *testing.T) {
		if _, _, _, err := hoststmt.OpenEnvelope(append(marshal(good()), '!')); !errors.Is(err, hoststmt.ErrEnvelope) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a duplicate key is refused", func(t *testing.T) {
		raw := `{"statement":"AA==","signature":"AA==","payload":"AA==","statement":"AA=="}`
		if _, _, _, err := hoststmt.OpenEnvelope([]byte(raw)); !errors.Is(err, hoststmt.ErrEnvelope) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a non-base64 value is refused", func(t *testing.T) {
		m := good()
		m["signature"] = "not base64!"
		if _, _, _, err := hoststmt.OpenEnvelope(marshal(m)); !errors.Is(err, hoststmt.ErrEnvelope) {
			t.Errorf("err = %v", err)
		}
	})
}

// A command result is a batch on the result route; any route outside the
// three is refused when built.
func TestBatchResultRoute(t *testing.T) {
	sk := newSignerKey(t)
	payload := []byte(`{"confirmed":false}`)
	st, sig := signBatch(t, sk, hoststmt.RouteResult, 3, "sha256:"+strings.Repeat("ab", 32), payload)
	b, err := hoststmt.Verify(st, sig, payload, sk.pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1", KeyID: sk.signer.KeyID()})
	if err != nil || b.Route != hoststmt.RouteResult {
		t.Fatalf("batch = %+v, err = %v", b, err)
	}
	if _, err := hoststmt.Build("conn-1", "MACHINE-1", hoststmt.Route("exec"), 1, "", payload, sk.signer.Custody(), sk.signer.KeyID(), testNow); err == nil {
		t.Error("a batch on the route exec was built")
	}
}
