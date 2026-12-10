// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/wrap"
)

// decidedRunner is the Runner of a run on e's host, past its lease decision:
// the sign-in has expired, so the kept lease decides with no request. Brig's
// state directory is e's, so the boot records the agent reads are the ones
// the test writes.
func decidedRunner(t *testing.T, e *env) *hostlease.Runner {
	t.Helper()
	t.Setenv("BRIG_STATE_DIR", e.stateDir)
	r := &hostlease.Runner{
		Deployment: func() (nofireauth.Deployment, error) { return nofireauth.ParseDeployment(e.deployment) },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return e.store, nil },
		Token:      func(nofireauth.Deployment) hostlease.TokenResult { return hostlease.TokenResult{Expired: true} },
		Leases:     func() (*hostlease.LeaseStore, error) { return e.leases, nil },
		StateDir:   func() (string, error) { return e.stateDir, nil },
		MachineID:  func() (string, error) { return testMachine, nil },
		Now:        func() time.Time { return testNow },
		Out:        io.Discard,
	}
	if _, err := r.PolicySource(context.Background(), wrap.PolicyRun{Profile: "claude-code", Sandbox: "brig-a"}); err != nil {
		t.Fatal(err)
	}
	if d := r.Decision(); d == nil || d.Outcome != hostlease.Cached || d.Deployment != e.deployment {
		t.Fatalf("decision = %+v, want the kept lease of %s", d, e.deployment)
	}
	return r
}

// writeBootRecord writes brig's boot record of sandbox, as a boot does.
func writeBootRecord(t *testing.T, stateDir, sandbox string, rec wrap.BootRecord) {
	t.Helper()
	blob, err := json.Marshal(map[string]wrap.BootRecord{sandbox: rec})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "boots.json"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The line the boot hook writes, with the boot record of the same boot and a
// runtime that lists the sandbox up, makes the sandbox this deployment's, on
// whatever runtime booted it.
func TestABootLineMakesTheSandboxThisDeployments(t *testing.T) {
	e := newEnv(t)
	r := decidedRunner(t, e)
	rec := wrap.BootRecord{BootedAt: testNow.Add(1234567891 * time.Nanosecond)}
	writeBootRecord(t, e.stateDir, "brig-a", rec)
	r.RecordBoot(wrap.BootedRun{Sandbox: "brig-a", Ref: "claude-code", Boot: rec})

	v := newSandboxView(e.stateDir, e.deployment, &fakeRuntime{list: []string{"brig-a Up 3 minutes"}}, bootRecords)
	v.refresh()
	if !v.Mine()["brig-a"] {
		t.Fatalf("a sandbox booted for this deployment is not its own: %v", v.Mine())
	}
	if _, ok := v.Running()["brig-a"]; !ok {
		t.Errorf("a sandbox listed Up 3 minutes is not live: %v", v.Running())
	}
}

// The line the attach hook writes binds no boot, even one that started after
// the run's decision: the run may have found the sandbox up, booted by
// another run. Alone, it claims nothing.
func TestAnAttachLineAloneClaimsNothing(t *testing.T) {
	e := newEnv(t)
	r := decidedRunner(t, e)
	writeBootRecord(t, e.stateDir, "brig-a", wrap.BootRecord{BootedAt: testNow.Add(time.Second)})
	r.RecordRun(hostlease.RunInfo{Sandbox: "brig-a", Ref: "claude-code"})

	v := newSandboxView(e.stateDir, e.deployment, &fakeRuntime{list: []string{"brig-a Up 3 minutes"}}, bootRecords)
	v.refresh()
	if v.Mine()["brig-a"] {
		t.Errorf("an attach line alone made the sandbox this deployment's")
	}
}
