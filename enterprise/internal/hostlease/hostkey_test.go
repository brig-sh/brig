// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// A TPM record survives the store's JSON and signs through Signer, at the
// custody its signer reports, with the key whose id the record names.
func TestTPMRecordRoundTrip(t *testing.T) {
	f := &fakeTPM{}
	rec := tpmRecord(t, f)
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var back HostRecord
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.KeyInTPM() {
		t.Fatal("KeyInTPM is false for a TPM record")
	}
	s, err := back.Signer(f)
	if err != nil {
		t.Fatal(err)
	}
	if s.Custody() != hoststmt.CustodyHardware || s.KeyID() != rec.ReportingKeyID {
		t.Fatalf("signer custody %q id %q, want hardware and %q", s.Custody(), s.KeyID(), rec.ReportingKeyID)
	}
	if err := signs(t, s); err != nil {
		t.Fatal(err)
	}
}

// A software record signs from memory at user-readable and opens no TPM.
func TestSoftwareRecordSignsWithoutTheTPM(t *testing.T) {
	key, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	str, _ := key.MarshalString()
	rec := HostRecord{ReportingKeyID: key.KeyID(), ReportingKey: str}
	f := &fakeTPM{openErr: errors.New("opened")}
	s, err := rec.Signer(f)
	if err != nil {
		t.Fatal(err)
	}
	if rec.KeyInTPM() || s.Custody() != hoststmt.CustodyUserReadable || f.opens != 0 {
		t.Fatalf("software record: in TPM %v, custody %q, %d opens", rec.KeyInTPM(), s.Custody(), f.opens)
	}
	if err := signs(t, s); err != nil {
		t.Fatal(err)
	}
	if _, err := (HostRecord{}).Signer(f); err == nil {
		t.Fatal("a record with no key gave a signer")
	}
}

// A Brig that predates the TPM form parses the key with
// compsig.ParsePrivateKeyString. It must refuse the whole key, never parse a
// part of it and sign with half a key.
func TestTPMRecordRefusedByTheOldParser(t *testing.T) {
	rec := tpmRecord(t, &fakeTPM{})
	if _, err := compsig.ParsePrivateKeyString(rec.ReportingKey); err == nil {
		t.Fatal("the old key parser accepted a TPM record's key")
	}
	if _, err := base64.StdEncoding.DecodeString(rec.ReportingKey); err == nil {
		t.Fatal("a TPM record's key decodes as standard base64, the form of a software key")
	}
}

// A record copied to another machine, or to one with no TPM, cannot sign, and
// the error says how to recover.
func TestCopiedTPMRecordCannotSign(t *testing.T) {
	rec := tpmRecord(t, &fakeTPM{})
	for name, tpm := range map[string]TPM{"another TPM": &fakeTPM{}, "no TPM": nil} {
		_, err := rec.Signer(tpm)
		if !errors.Is(err, ErrKeyGone) {
			t.Fatalf("%s: err = %v, want ErrKeyGone", name, err)
		}
		for _, want := range []string{"brig host leave", "brig host enroll", "new enrollment token"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not say %q", name, err, want)
			}
		}
	}
}

// A TPM that is cleared before the open, or between two signatures, gives
// ErrKeyGone; any other failure of the TPM passes through as itself.
func TestTPMKeyGone(t *testing.T) {
	f := &fakeTPM{}
	rec := tpmRecord(t, f)
	s, err := rec.Signer(f)
	if err != nil {
		t.Fatal(err)
	}
	f.cleared = true
	if err := signs(t, s); !errors.Is(err, ErrKeyGone) {
		t.Fatalf("sign after a clear: err = %v, want ErrKeyGone", err)
	}
	if _, err := rec.Signer(f); !errors.Is(err, ErrKeyGone) {
		t.Fatalf("open after a clear: err = %v, want ErrKeyGone", err)
	}
	f.cleared, f.openErr = false, errors.New("the TPM did not answer in time")
	if _, err := rec.Signer(f); errors.Is(err, ErrKeyGone) || err == nil {
		t.Fatalf("a TPM that times out: err = %v, want its own error", err)
	}
}

// The record form is read strictly, and its error names no part of the key.
func TestTPMRecordFormIsStrict(t *testing.T) {
	f := &fakeTPM{}
	rec := tpmRecord(t, f)
	if _, err := rec.Signer(f); err != nil {
		t.Fatal(err)
	}
	good := rec.ReportingKey
	seed, ref, _ := strings.Cut(strings.TrimPrefix(good, tpmKeyPrefix), ".")
	for name, bad := range map[string]string{
		"no dot":        tpmKeyPrefix + seed + ref,
		"short seed":    tpmKeyPrefix + seed[:40] + "." + ref,
		"padded seed":   tpmKeyPrefix + seed + "=." + ref,
		"newline":       tpmKeyPrefix + seed[:10] + "\n" + seed[10:] + "." + ref,
		"bad ref":       tpmKeyPrefix + seed + "." + ref[:len(ref)-2],
		"unknown ref":   tpmKeyPrefix + seed + ".tpm-p384-v2:" + strings.TrimPrefix(ref, "tpm-p384-v1:"),
		"other version": "tpm-v2:" + seed + "." + ref,
	} {
		r := rec
		r.ReportingKey = bad
		_, err := r.Signer(f)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), seed[:8]) || strings.Contains(err.Error(), "tpm-p384") {
			t.Errorf("%s: error %q names the key", name, err)
		}
	}
}

// A software record is stored byte for byte as before the TPM form: the same
// fields in the same order, and the key in the form the old parser reads.
func TestSoftwareRecordIsByteForByte(t *testing.T) {
	pub := testPub(t)
	for _, managed := range []bool{false, true} {
		status := 200
		if managed {
			status = 201
		}
		d := serve(t, reply(status, managedAnswer(pub)))
		var rec HostRecord
		var err error
		if managed {
			rec, err = EnrollManaged(context.Background(), testDeps(), d, testEnrollToken)
		} else {
			rec, err = Enroll(context.Background(), testDeps(), d, testToken)
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		// A laptop enrollment fills teams from team when the server sends no
		// list; a managed one keeps only the list the server sends.
		teams := `"teams":["sre"],`
		if managed {
			teams = ""
		}
		want := `{"deployment":%q,"connector_id":"c1","host":"web-1","machine_id":"MACHINE-1","team":"sre",` +
			teams + `"report_only":false,"host_key":"hk-SECRET-host-key","signing_key_id":%q,"signing_public_key":%q,` +
			`"signing_algorithm":"mldsa87-ecdsa-p384","reporting_key_id":%q,"reporting_key":%q,` +
			`"reporting_custody":"user-readable","enrolled_at":"1970-01-01T00:16:40Z"`
		if managed {
			want += `,"contain":"accepted","managed":true,"environment":"prod"`
		}
		want = fmt.Sprintf(want+"}", d.String(), keyIDOf(pub), pub, rec.ReportingKeyID, rec.ReportingKey)
		if string(raw) != want {
			t.Errorf("managed %v: stored record\n%s\nwant\n%s", managed, raw, want)
		}
		if _, err := compsig.ParsePrivateKeyString(rec.ReportingKey); err != nil {
			t.Errorf("managed %v: the old parser refuses the software key: %v", managed, err)
		}
	}
}

// Every signer of a host's own key comes from HostRecord.Signer, so no caller
// parses the key, or chooses its custody, on its own. The Control Room's
// batchsign tool reads a key file of its own, not a host record, and is
// outside the walk.
func TestOnlySignerParsesTheHostKey(t *testing.T) {
	allowed := []string{"internal/compsig/sign.go", "internal/hostlease/hostkey.go"}
	root := filepath.Join("..", "..")
	var found []string
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(src), "ParsePrivateKeyString(") {
				rel, _ := filepath.Rel(root, path)
				found = append(found, filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range found {
		if !slices.Contains(allowed, f) {
			t.Errorf("%s parses a host key outside HostRecord.Signer", f)
		}
	}
	if !slices.Contains(found, allowed[1]) {
		t.Error("the walk did not find hostkey.go, so it proves nothing")
	}
}
