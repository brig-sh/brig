package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/wrap"
)

func writeBoots(t *testing.T, recs map[string]wrap.BootRecord) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", dir)
	blob, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "boots.json"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The table grows an ISOLATION column only when a row has a recorded
// isolation, and a microVM row then says so.
func TestLsShowsTheIsolationColumnOnlyForAProcessSandbox(t *testing.T) {
	rows := []sandboxRow{
		{ref: "claude-code", name: "brig-claude-code", state: "running", workspace: "/ws/a"},
		{ref: "codex", name: "brig-codex", state: "running", workspace: "/ws/b"},
	}
	var plain bytes.Buffer
	printSandboxes(&plain, rows)
	if strings.Contains(plain.String(), "ISOLATION") {
		t.Errorf("a host with no process sandbox grew a column:\n%s", plain.String())
	}

	rows[1].isolation = "process"
	var with bytes.Buffer
	printSandboxes(&with, rows)
	lines := strings.Split(strings.TrimSpace(with.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "ISOLATION") {
		t.Fatalf("no ISOLATION column:\n%s", with.String())
	}
	if !strings.Contains(lines[1], "microvm") || !strings.Contains(lines[2], "process") {
		t.Errorf("rows do not name their isolation:\n%s", with.String())
	}
}

// --json carries the isolation under boot, for the row that recorded one.
func TestLsJSONCarriesTheBootIsolationOnlyWhenRecorded(t *testing.T) {
	writeBoots(t, map[string]wrap.BootRecord{
		"brig-codex":       {Isolation: wrap.IsolationProcess},
		"brig-claude-code": {},
	})
	rows := []sandboxRow{
		{ref: "claude-code", name: "brig-claude-code", state: "running"},
		{ref: "codex", name: "brig-codex", state: "running", isolation: "process"},
	}
	var buf bytes.Buffer
	if err := writeJSONDocument(&buf, "SandboxList", sandboxListData(rows, nil)); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Data struct {
			Sandboxes []struct {
				Sandbox string `json:"sandbox"`
				Boot    *struct {
					Isolation string `json:"isolation"`
				} `json:"boot"`
			} `json:"sandboxes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, s := range doc.Data.Sandboxes {
		got := ""
		if s.Boot != nil {
			got = s.Boot.Isolation
		}
		want := ""
		if s.Sandbox == "brig-codex" {
			want = "process"
		}
		if got != want {
			t.Errorf("%s: boot.isolation = %q, want %q", s.Sandbox, got, want)
		}
	}
}
