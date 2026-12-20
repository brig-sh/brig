// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package hostlease

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// TestRealTPMRecord runs the record path against /dev/tpmrm0, under the
// variable tpmkey's TestRealTPM reads: a key made in the TPM goes into a
// record, through the store's JSON and back, and signs through Signer.
func TestRealTPMRecord(t *testing.T) {
	if os.Getenv("BRIG_TEST_REAL_TPM") != "1" {
		t.Skip("set BRIG_TEST_REAL_TPM=1 to run against /dev/tpmrm0")
	}
	k, err := SystemTPM().Create()
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, compsig.SeedSize)
	rand.Read(seed)
	made, err := k.Signer(seed)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(HostRecord{ReportingKeyID: made.KeyID(), ReportingKey: encodeTPMKey(seed, k.Ref())})
	if err != nil {
		t.Fatal(err)
	}
	var rec HostRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	s, err := rec.Signer(SystemTPM())
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() != rec.ReportingKeyID || s.Custody() != hoststmt.CustodyHardware {
		t.Fatalf("signer id %q custody %q, want %q and hardware", s.KeyID(), s.Custody(), rec.ReportingKeyID)
	}
	if err := signs(t, s); err != nil {
		t.Fatal(err)
	}
	if _, err := compsig.ParsePrivateKeyString(rec.ReportingKey); err == nil {
		t.Fatal("the old key parser accepted the record's key")
	}
}
