// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// The gate opens only for a host that is enrolled with this deployment, holds a
// host key and a signing key, is on this machine, keeps a report-granting lease,
// stands under no stop marker, and runs under the accepted trust store.
func TestGateOpensForAHealthyHost(t *testing.T) {
	e := newEnv(t)
	p, ok, reason := e.gate().check()
	if !ok {
		t.Fatalf("gate refused a healthy host: %s", reason)
	}
	if p.rec.HostKey != testHostKey || p.signKey == nil || p.signKey.KeyID() != e.rec.ReportingKeyID {
		t.Fatalf("gate returned the wrong pass: %+v", p)
	}
}

// Every one of these keeps the gate shut, so no agent takes the lock and no
// request is sent.
func TestGateRefuses(t *testing.T) {
	tests := []struct {
		name   string
		break_ func(t *testing.T, e *env, g *gate)
	}{
		{"not enrolled", func(t *testing.T, e *env, g *gate) {
			g.OpenStore = func(context.Context) (hostlease.Store, error) { return hostlease.NewMemoryStore(), nil }
		}},
		{"managed record", func(t *testing.T, e *env, g *gate) {
			// A managed record does not replace a laptop's.
			_ = e.store.Delete(e.rec.Deployment)
			e.rec.Managed = true
			e.save(t)
		}},
		{"revoked record", func(t *testing.T, e *env, g *gate) {
			e.rec.Revoked = true
			e.save(t)
		}},
		{"record of another deployment", func(t *testing.T, e *env, g *gate) {
			g.Deployment = "https://other.example.com"
		}},
		{"record made on another machine", func(t *testing.T, e *env, g *gate) {
			g.MachineID = func() (string, error) { return "ANOTHER-MACHINE", nil }
		}},
		{"no signing key", func(t *testing.T, e *env, g *gate) {
			e.rec.ReportingKeyID, e.rec.ReportingKey = "", ""
			e.save(t)
		}},
		{"no host key", func(t *testing.T, e *env, g *gate) {
			e.rec.HostKey = ""
			e.save(t)
		}},
		{"expired lease", func(t *testing.T, e *env, g *gate) {
			// The kept lease runs an hour from a minute before testNow.
			g.Now = func() time.Time { return testNow.Add(2 * time.Hour) }
		}},
		{"lease without report", func(t *testing.T, e *env, g *gate) {
			e.grantLease(t, nil) // a verifying lease that grants nothing
		}},
		{"no lease at all", func(t *testing.T, e *env, g *gate) {
			if err := e.leases.Forget(e.deployment); err != nil {
				t.Fatal(err)
			}
		}},
		{"a stop marker stands", func(t *testing.T, e *env, g *gate) {
			if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, "refused", testNow); err != nil {
				t.Fatal(err)
			}
		}},
		{"an unaccepted trust store", func(t *testing.T, e *env, g *gate) {
			g.Getenv = func(k string) string {
				if k == "SSL_CERT_FILE" {
					return "/etc/ssl/other.pem"
				}
				return ""
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			g := e.gate()
			tc.break_(t, e, &g)
			if _, ok, reason := g.check(); ok {
				t.Fatalf("gate opened for %q; want it shut", tc.name)
			} else if reason == "" {
				t.Fatalf("gate gave no reason for %q", tc.name)
			}
		})
	}
}

// After a refusal the next run starts nothing until brig login removes the
// marker: the gate is shut while it stands and opens once it is cleared.
func TestARefusalBlocksUntilLoginClearsIt(t *testing.T) {
	e := newEnv(t)
	if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, "reporting_not_granted", testNow); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.gate().check(); ok {
		t.Fatal("gate opened while the stop marker stood")
	}
	if err := hostlease.RemoveStopMarker(e.stateDir, e.deployment); err != nil {
		t.Fatal(err)
	}
	if _, ok, reason := e.gate().check(); !ok {
		t.Fatalf("gate still shut after the marker was cleared: %s", reason)
	}
}

// A machine id that cannot be read keeps the gate shut: the agent cannot
// confirm the host record was made on this machine.
func TestGateRefusesWhenTheMachineIDCannotBeRead(t *testing.T) {
	e := newEnv(t)
	g := e.gate()
	g.MachineID = func() (string, error) { return "", context.DeadlineExceeded }
	if _, ok, _ := g.check(); ok {
		t.Fatal("gate opened with no machine id")
	}
}

// The gate opens when the trust store in the environment is the one the record
// says was accepted at login.
func TestGateOpensForAnAcceptedTrustStore(t *testing.T) {
	e := newEnv(t)
	e.rec.Trust = map[string]string{"SSL_CERT_FILE": "/etc/ssl/accepted.pem"}
	e.save(t)
	g := e.gate()
	g.Getenv = func(k string) string {
		if k == "SSL_CERT_FILE" {
			return "/etc/ssl/accepted.pem"
		}
		return ""
	}
	if _, ok, reason := g.check(); !ok {
		t.Fatalf("gate refused the accepted trust store: %s", reason)
	}
}

// The agent a run starts builds its gate from a Config that sets only the
// deployment. The gate it gets must read the process environment and clock,
// not panic: it once called a nil Getenv on every real start while every test
// passed one in. The gate is built the way the agent builds it, from a
// resolved Config with no Getenv; the rest is fixed so the check reaches the
// trust-store step, which reads the environment.
func TestGateWithProductionDefaultsDoesNotPanic(t *testing.T) {
	e := newEnv(t)
	e.grantLease(t, []string{hostlease.CapabilityReport})
	cfg := Config{
		Deployment: e.deployment,
		StateDir:   func() (string, error) { return e.stateDir, nil },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return e.store, nil },
		MachineID:  func() (string, error) { return testMachine, nil },
		Now:        func() time.Time { return testNow },
	}.resolved()
	g := cfg.gate(e.stateDir)
	t.Setenv("SSL_CERT_FILE", "")
	t.Setenv("SSL_CERT_DIR", "")
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("gate.check panicked with no Getenv: %v", r)
		}
	}()
	if _, ok, reason := g.check(); !ok {
		t.Fatalf("gate refused a healthy host with no Getenv: %s", reason)
	}
}

// The agent does not start for a managed host's record, says why in its log,
// and sends nothing: nothing serves a managed host yet.
func TestTheAgentDoesNotStartForAManagedHost(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()
	// A managed record does not replace a laptop's.
	_ = e.store.Delete(e.rec.Deployment)
	e.rec.Managed = true
	e.save(t)
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent ran for a managed host")
	}
	log, _ := os.ReadFile(hostlease.ReportFilesFor(e.stateDir, e.deployment).Log)
	if !strings.Contains(string(log), "not reporting: the host record is a managed host's") {
		t.Errorf("the log does not say why:\n%s", log)
	}
	if paths, _, _ := room.snapshot(); len(paths) != 0 {
		t.Errorf("the agent sent %v for a managed host", paths)
	}
}
