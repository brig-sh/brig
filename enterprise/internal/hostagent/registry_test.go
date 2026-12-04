// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// touchJournal creates an empty run journal, so an agent that scans it before a
// line is written starts at offset zero and later reads the line, rather than
// starting at a non-empty file's end and skipping it as history.
func touchJournal(t *testing.T, stateDir string) {
	t.Helper()
	dir := filepath.Join(stateDir, hostlease.HostDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hostlease.JournalName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// journal writes one run journal line under stateDir.
func journal(t *testing.T, stateDir, sandbox, deployment string) {
	t.Helper()
	e := hostlease.JournalEntry{V: 1, StartedAt: testNow.Format("2006-01-02T15:04:05Z"), Sandbox: sandbox,
		Deployment: deployment, LeaseState: "current"}
	if err := hostlease.AppendJournal(stateDir, e); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryHoldsOnlyThisDeploymentsLiveSandboxes(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	journal(t, dir, "brig-b", "https://other.example.com")
	journal(t, dir, "brig-gone", testDeployment)
	reg := registry{stateDir: dir, deployment: testDeployment, brigSandboxes: func() map[string]bool {
		// brig still lists brig-a and brig-b, but brig-gone was removed.
		return map[string]bool{"brig-a": true, "brig-b": true}
	}}
	got := reg.Running()
	if len(got) != 1 || got["brig-a"] != "brig-a" {
		t.Fatalf("running = %v, want only brig-a: not another deployment's and not a removed one", got)
	}
}

// A line that names another deployment's sandbox is in no batch; one that names
// this deployment's is kept, and one that names no sandbox is kept.
func TestFilterDropsAnotherDeploymentsSandbox(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	f := &deploymentFilter{}
	f.refresh(journalSandboxes(dir, testDeployment))

	if !f.allows("brig-a") {
		t.Error("dropped this deployment's sandbox")
	}
	if f.allows("brig-b") {
		t.Error("kept another deployment's sandbox")
	}
	if !f.allows("") {
		t.Error("dropped a line that names no sandbox")
	}

	// The run journal source is dropped by the line's own deployment field.
	src := f.wrap(controlroom.RunJournalSource(dir), testDeployment)
	mine := `{"v":1,"sandbox":"brig-a","deployment":"` + testDeployment + `"}`
	theirs := `{"v":1,"sandbox":"brig-b","deployment":"https://other.example.com"}`
	if _, ok := src.Parse(mine, "", ""); !ok {
		t.Error("dropped a journal line for this deployment")
	}
	if _, ok := src.Parse(theirs, "", ""); ok {
		t.Error("sent a journal line for another deployment")
	}
}
