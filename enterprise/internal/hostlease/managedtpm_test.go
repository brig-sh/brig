// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/tpmkey"
)

// enrollKey runs a managed enrollment with tpm and choice against a server
// that answers 201, and returns the record, the error, and the signing key the
// request carried, or nil when no request was sent.
func enrollKey(t *testing.T, tpm TPM, choice KeyChoice) (HostRecord, error, map[string]string) {
	t.Helper()
	pub := testPub(t)
	var sent map[string]string
	d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SigningKey map[string]string `json:"signing_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sent = body.SigningKey
		reply(201, managedAnswer(pub))(w, r)
	})
	deps := testDeps()
	deps.TPM, deps.Key = tpm, choice
	rec, err := EnrollManaged(context.Background(), deps, d, testEnrollToken)
	return rec, err, sent
}

// With a usable TPM, the key is made there: the request and the record carry
// the custody its signer reports, and the record signs again through Signer
// with the public key that was sent.
func TestEnrollManagedMakesTheKeyInTheTPM(t *testing.T) {
	f := &fakeTPM{}
	rec, err, sent := enrollKey(t, f, KeyTPMIfAny)
	if err != nil {
		t.Fatal(err)
	}
	if sent["custody"] != hoststmt.CustodyHardware || rec.ReportingCustody != hoststmt.CustodyHardware ||
		!rec.KeyInTPM() || rec.NoTPM != nil || f.creates != 1 {
		t.Fatalf("sent custody %q, record custody %q, in TPM %v, NoTPM %v, %d creates",
			sent["custody"], rec.ReportingCustody, rec.KeyInTPM(), rec.NoTPM, f.creates)
	}
	s, err := rec.Signer(f)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(s.Public()) != sent["public_key"] || s.KeyID() != rec.ReportingKeyID {
		t.Fatal("the record's key is not the one the request sent")
	}
	if err := signs(t, s); err != nil {
		t.Fatal(err)
	}
}

// Each reason tpmkey gives for no usable TPM makes the key in software, with
// the reason kept to show; --require-tpm refuses it instead and sends nothing.
func TestEnrollManagedWithNoTPM(t *testing.T) {
	for reason, cause := range noTPM {
		rec, err, sent := enrollKey(t, &fakeTPM{createErr: cause}, KeyTPMIfAny)
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if rec.KeyInTPM() || rec.ReportingCustody != hoststmt.CustodyUserReadable ||
			sent["custody"] != hoststmt.CustodyUserReadable || !errors.Is(rec.NoTPM, cause) {
			t.Errorf("%s: in TPM %v, custody %q sent %q, NoTPM %v", reason, rec.KeyInTPM(), rec.ReportingCustody, sent["custody"], rec.NoTPM)
		}

		_, err, sent = enrollKey(t, &fakeTPM{createErr: cause}, KeyRequireTPM)
		if !errors.Is(err, tpmkey.ErrUnavailable) || sent != nil {
			t.Errorf("%s, TPM required: err = %v, sent %v", reason, err, sent)
		}
	}
	// No TPM at all, as off Linux: software with no reason to show, unless the
	// TPM is required.
	rec, err, _ := enrollKey(t, nil, KeyTPMIfAny)
	if err != nil || rec.KeyInTPM() || rec.NoTPM != nil {
		t.Errorf("no TPM: err %v, in TPM %v, NoTPM %v", err, rec.KeyInTPM(), rec.NoTPM)
	}
	if _, err, sent := enrollKey(t, nil, KeyRequireTPM); !errors.Is(err, tpmkey.ErrUnavailable) || sent != nil {
		t.Errorf("no TPM, TPM required: err = %v, sent %v", err, sent)
	}
}

// A TPM that is there and fails, at create or at the test signature, refuses
// the enrollment before the request, whatever the choice but software.
func TestEnrollManagedRefusesAFailingTPM(t *testing.T) {
	for name, f := range map[string]*fakeTPM{
		"create":          {createErr: errors.New("TPM_RC_FAILURE")},
		"test signature":  {signErr: errors.New("TPM_RC_LOCKOUT")},
		"bad signature":   {badSig: true},
		"wrong public":    {wrongPub: true},
		"gone at signing": {cleared: true},
	} {
		for _, choice := range []KeyChoice{KeyTPMIfAny, KeyRequireTPM} {
			_, err, sent := enrollKey(t, f, choice)
			if !errors.Is(err, ErrTPMFailed) || sent != nil {
				t.Errorf("%s, choice %d: err = %v, sent %v", name, choice, err, sent)
			}
		}
	}
}

// --software-key never opens the TPM, and a laptop's enrollment never does.
func TestSoftwareKeyNeverOpensTheTPM(t *testing.T) {
	f := &fakeTPM{createErr: errors.New("opened"), openErr: errors.New("opened")}
	rec, err, sent := enrollKey(t, f, KeySoftware)
	if err != nil || rec.KeyInTPM() || sent["custody"] != hoststmt.CustodyUserReadable || rec.NoTPM != nil {
		t.Fatalf("software key: err %v, in TPM %v, custody %q, NoTPM %v", err, rec.KeyInTPM(), sent["custody"], rec.NoTPM)
	}
	deps := testDeps()
	deps.TPM, deps.Key = f, KeyRequireTPM
	pub := testPub(t)
	rec, err = Enroll(context.Background(), deps, serve(t, reply(200, answer(pub, nil))), testToken)
	if err != nil || rec.KeyInTPM() {
		t.Fatalf("laptop: err %v, in TPM %v", err, rec.KeyInTPM())
	}
	if f.creates != 0 || f.opens != 0 {
		t.Fatalf("the TPM was used: %d creates, %d opens", f.creates, f.opens)
	}
}

// A software key that fails its test signature is refused before the request
// too, and is not taken for a TPM failure.
func TestEnrollManagedRefusesAFailingSoftwareKey(t *testing.T) {
	deps := testDeps()
	deps.Key = KeySoftware
	deps.GenerateReportingKey = func() (*compsig.PrivateKey, error) {
		seed := make([]byte, compsig.SeedSize)
		return compsig.NewPrivateKey(seed, failingEC{})
	}
	var sent bool
	d := serve(t, func(w http.ResponseWriter, r *http.Request) { sent = true })
	_, err := EnrollManaged(context.Background(), deps, d, testEnrollToken)
	if err == nil || !strings.Contains(err.Error(), "new signing key cannot sign") || errors.Is(err, ErrTPMFailed) || sent {
		t.Fatalf("err = %v, sent %v", err, sent)
	}
}

// failingEC is an ECDSA half that cannot sign.
type failingEC struct{}

func (failingEC) Public() crypto.PublicKey {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return &k.PublicKey
}

func (failingEC) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("cannot sign")
}
