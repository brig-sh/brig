// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

const (
	testDeployment = "https://my.nofire.ai"
	testMachine    = "MACHINE-1"
	testConnector  = "conn-7"
	testHostKey    = "host-key-secret"
)

var testNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// env is a host enrolled with one deployment: its records, lease store and the
// deployment's signing key, all under a fresh state directory.
type env struct {
	stateDir   string
	deployment string
	rec        hostlease.HostRecord
	store      hostlease.Store
	leases     *hostlease.LeaseStore
	signer     compsigtest.Key // the deployment's lease-signing key
	reportPub  []byte          // the host's reporting public key
}

// newEnv builds an enrolled host whose kept lease grants the report capability.
func newEnv(t *testing.T) *env { return newEnvAt(t, testDeployment) }

// newEnvAt is newEnv for a deployment URL the caller names, so an integration
// test can enroll the host with its own test server.
func newEnvAt(t *testing.T, deployment string) *env {
	t.Helper()
	e := &env{stateDir: t.TempDir(), deployment: deployment, signer: compsigtest.GenerateKey(t)}
	rk, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rkStr, err := rk.MarshalString()
	if err != nil {
		t.Fatal(err)
	}
	e.rec = hostlease.HostRecord{
		Deployment:       e.deployment,
		ConnectorID:      testConnector,
		Host:             "laptop",
		MachineID:        testMachine,
		HostKey:          testHostKey,
		SigningKeyID:     compsig.KeyID(e.signer.Public),
		SigningPublicKey: e.signer.Public,
		SigningAlgorithm: compsig.Algorithm,
		ReportingKeyID:   rk.KeyID(),
		ReportingKey:     rkStr,
		ReportingCustody: "user-readable",
	}
	e.reportPub = rk.Public()
	e.store = hostlease.NewMemoryStore()
	if err := e.store.Save(e.rec); err != nil {
		t.Fatal(err)
	}
	e.leases = hostlease.NewLeaseStore(e.stateDir)
	e.grantLease(t, []string{hostlease.CapabilityReport})
	return e
}

// grantLease stores a lease with the given capabilities, verified as a run
// would verify it.
func (e *env) grantLease(t *testing.T, caps []string) {
	t.Helper()
	stmt := map[string]any{
		"type": hostlease.LeaseType, "account": "a", "connector": e.rec.ConnectorID, "host": e.rec.Host,
		"machine_id": e.rec.MachineID, "user": "u",
		"issued_at":    testNow.Add(-time.Minute).Format(time.RFC3339),
		"expires_at":   testNow.Add(time.Hour).Format(time.RFC3339),
		"policy":       nil,
		"capabilities": caps,
	}
	b, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	sig := e.signer.Sign(b)
	l, err := hostlease.VerifyLease(e.rec, b, sig, e.rec.SigningKeyID, testNow, nil, nil)
	if err != nil {
		t.Fatalf("the test lease did not verify: %v", err)
	}
	if err := e.leases.Accept(e.deployment, l); err != nil {
		t.Fatal(err)
	}
}

// gate returns a gate over this env, with the record read from its store, the
// machine id and clock fixed, and no trust store in the environment.
func (e *env) gate() gate {
	return gate{
		StateDir:   e.stateDir,
		Deployment: e.deployment,
		OpenStore:  func(context.Context) (hostlease.Store, error) { return e.store, nil },
		Leases:     e.leases,
		MachineID:  func() (string, error) { return testMachine, nil },
		Getenv:     func(string) string { return "" },
		Now:        func() time.Time { return testNow },
	}
}

// save writes the current record back to the store, after a test mutates it.
func (e *env) save(t *testing.T) {
	t.Helper()
	if err := e.store.Save(e.rec); err != nil {
		t.Fatal(err)
	}
}

// batchExpect is what a fake deployment knows a signed batch must match: the
// connector it registered, the machine, and the host's reporting key id.
type batchExpect struct {
	Connector, MachineID, KeyID string
}

// openBatch opens a signed batch request body as a deployment does: the
// envelope's three standard base64 parts, the signature over the statement
// as sent, the connector, machine and key id the statement names, and its
// body digest over the payload. It returns the statement, its route and the
// payload.
func openBatch(body []byte, pub *compsig.PublicKey, want batchExpect) (stmt []byte, route string, payload []byte, err error) {
	var env struct {
		Statement, Signature, Payload string
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, "", nil, fmt.Errorf("not a batch envelope: %w", err)
	}
	stmt, err1 := base64.StdEncoding.DecodeString(env.Statement)
	sig, err2 := base64.StdEncoding.DecodeString(env.Signature)
	payload, err3 := base64.StdEncoding.DecodeString(env.Payload)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, "", nil, fmt.Errorf("not a batch envelope: %w", err)
	}
	if !pub.Verify(stmt, sig) {
		return nil, "", nil, errors.New("the batch signature does not verify")
	}
	var st struct {
		Type, Connector, Route, Body string
		MachineID                    string `json:"machine_id"`
		KeyID                        string `json:"key_id"`
	}
	switch {
	case json.Unmarshal(stmt, &st) != nil || st.Type != hoststmt.BatchType:
		return nil, "", nil, errors.New("the statement is not a batch")
	case st.Connector != want.Connector || st.MachineID != want.MachineID || st.KeyID != want.KeyID:
		return nil, "", nil, fmt.Errorf("the batch names %s on %s with key %s", st.Connector, st.MachineID, st.KeyID)
	case st.Body != hoststmt.Digest(payload):
		return nil, "", nil, errors.New("the batch body digest does not match the payload")
	}
	return stmt, st.Route, payload, nil
}
