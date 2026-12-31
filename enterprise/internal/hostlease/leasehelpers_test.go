// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
)

const (
	testDeployment = "https://brig.example"
	testKeyID      = "key-1"
	testMachine    = "MACHINE-1"
)

var testNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

const docYAML = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: team-egress
spec:
  egress:
    default: deny
    allow:
      - host: api.example.com
`

// docObject is the same document as docYAML, as a JSON object.
var docObject = map[string]any{
	"apiVersion": "brig.sh/v1alpha1",
	"kind":       "Policy",
	"metadata":   map[string]any{"name": "team-egress"},
	"spec": map[string]any{"egress": map[string]any{
		"default": "deny",
		"allow":   []any{map[string]any{"host": "api.example.com"}},
	}},
}

// signer stands in for the deployment, with a composite key.
type signer struct {
	pub []byte
	key compsigtest.Key
}

func newSigner(t *testing.T) signer {
	t.Helper()
	k := compsigtest.GenerateKey(t)
	return signer{k.Public, k}
}

func (s signer) record() HostRecord {
	return HostRecord{
		Deployment:       testDeployment,
		ConnectorID:      "conn-1",
		Host:             "laptop",
		MachineID:        testMachine,
		HostKey:          "host-key-secret",
		SigningKeyID:     testKeyID,
		SigningPublicKey: s.pub,
		SigningAlgorithm: compsig.Algorithm,
	}
}

// policyMap is a lease's policy member with the given scope and head_seq.
func policyMap(scope string, seq int64, doc any) map[string]any {
	return map[string]any{"scope": scope, "revision": 12, "digest": "ab12", "head_seq": seq, "document": doc}
}

// statementMap is a valid statement for the record, issued 1 minute before
// testNow and expiring 15 minutes after it, with the policy given.
func statementMap(policy any) map[string]any {
	return map[string]any{
		"type":       LeaseType,
		"account":    "acct-1",
		"connector":  "conn-1",
		"host":       "laptop",
		"machine_id": testMachine,
		"user":       "user-1",
		"issued_at":  testNow.Add(-time.Minute).Format(time.RFC3339),
		"expires_at": testNow.Add(15 * time.Minute).Format(time.RFC3339),
		"policy":     policy,
	}
}

// signMap signs the JSON of m and returns it as the server would send it.
func (s signer) signMap(t *testing.T, m map[string]any) Signed {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return s.signBytes(b)
}

func (s signer) signBytes(b []byte) Signed {
	return Signed{Statement: b, Signature: s.key.Sign(b), KeyID: testKeyID}
}

// responseJSON is the 200 body of the lease route for a signed lease.
func responseJSON(sg Signed) string {
	b, _ := json.Marshal(map[string]string{
		"statement": base64.StdEncoding.EncodeToString(sg.Statement),
		"signature": base64.StdEncoding.EncodeToString(sg.Signature),
		"key_id":    sg.KeyID,
	})
	return string(b)
}

// verified signs and verifies a statement, for tests that need a Lease.
func (s signer) verified(t *testing.T, m map[string]any, now time.Time, floors Floors) Lease {
	t.Helper()
	sg := s.signMap(t, m)
	l, err := VerifyLease(s.record(), sg.Statement, sg.Signature, sg.KeyID, now, floors, nil)
	if err != nil {
		t.Fatalf("VerifyLease: %v", err)
	}
	return l
}
