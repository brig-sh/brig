// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// Status of a managed host says what serves it and shows the managed lease
// brig host serve keeps, not the laptop lease file, and only when it verifies
// with the pinned key.
func TestStatusShowsTheManagedLease(t *testing.T) {
	key := compsigtest.GenerateKey(t)
	r := managedRec(canon(t, signedIn))
	r.SigningKeyID, r.SigningPublicKey, r.SigningAlgorithm = key.KeyID(), key.Public, compsig.Algorithm
	setup(t, false, r)
	// A laptop lease with another expiry, which status must not show.
	keep(t, r, signedLease(t, r, key, leaseNow.Add(-time.Hour), 24*time.Hour, nil))

	out := hostStatus(t)
	if !strings.Contains(out, "brig host serve serves it") || strings.Contains(out, "nothing serves it") {
		t.Errorf("status does not say what serves the host:\n%s", out)
	}
	if !strings.Contains(out, "Lease state:      none") {
		t.Errorf("status shows a laptop lease for a managed host:\n%s", out)
	}

	expires := leaseNow.Add(40 * time.Minute)
	stmt, err := json.Marshal(map[string]any{
		"type": hostlease.ManagedLeaseType, "account": "a", "connector": r.ConnectorID,
		"host": r.Host, "machine_id": r.MachineID,
		"issued_at":    leaseNow.Add(-time.Minute).UTC().Format(time.RFC3339),
		"expires_at":   expires.UTC().Format(time.RFC3339),
		"capabilities": []string{"report", "contain", "manage"}, "policy": nil, "policies": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := hostlease.VerifyManagedLease(r, stmt, key.Sign(stmt), key.KeyID(), leaseNow)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	if err := ls.AcceptManaged(r.Deployment, l); err != nil {
		t.Fatal(err)
	}
	want := expires.UTC().Format(time.RFC3339)
	if out = hostStatus(t); !strings.Contains(out, "Lease state:      current") || !strings.Contains(out, want) {
		t.Errorf("status lacks the managed lease until %s:\n%s", want, out)
	}
	now = func() time.Time { return expires }
	if out = hostStatus(t); !strings.Contains(out, "Lease state:      expired") {
		t.Errorf("status of an expired managed lease:\n%s", out)
	}

	// The same lease signed by a key the record did not pin is never shown.
	now = func() time.Time { return leaseNow }
	l.Signature = compsigtest.GenerateKey(t).Sign(stmt)
	if err := ls.AcceptManaged(r.Deployment, l); err != nil {
		t.Fatal(err)
	}
	if out = hostStatus(t); !strings.Contains(out, "Lease state:      none") || strings.Contains(out, want) {
		t.Errorf("status shows a managed lease that does not verify:\n%s", out)
	}
}
