// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func readJournal(t *testing.T, state string) []map[string]any {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(state, "host", "runs.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(string(blob), "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestNewJournalEntry(t *testing.T) {
	s := newSigner(t)
	withPolicy := s.verified(t, statementMap(policyMap("team", 5, docYAML)), testNow, nil)
	noPolicy := s.verified(t, statementMap(nil), testNow, nil)
	exp := withPolicy.ExpiresAt.Format(time.RFC3339)
	tests := []struct {
		name string
		d    Decision
		want JournalEntry
	}{
		{"current", Decision{Outcome: Current, Lease: &withPolicy},
			JournalEntry{PolicyScope: "team", PolicyRevision: "12", LeaseState: "current", LeaseExpiresAt: exp}},
		{"cached is current", Decision{Outcome: Cached, Lease: &withPolicy},
			JournalEntry{PolicyScope: "team", PolicyRevision: "12", LeaseState: "current", LeaseExpiresAt: exp}},
		{"a lease with no policy", Decision{Outcome: Current, Lease: &noPolicy},
			JournalEntry{LeaseState: "current", LeaseExpiresAt: noPolicy.ExpiresAt.Format(time.RFC3339)}},
		{"no lease", Decision{Outcome: NoLease}, JournalEntry{LeaseState: "none"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NewJournalEntry(testNow, "brig-claude-code", "claude-code@work", "sha256:abc", tc.d)
			tc.want.V, tc.want.StartedAt = 1, "2026-11-29T12:00:00Z"
			tc.want.Sandbox, tc.want.Ref, tc.want.ImageDigest = "brig-claude-code", "claude-code@work", "sha256:abc"
			if got != tc.want {
				t.Errorf("entry = %+v\nwant    %+v", got, tc.want)
			}
		})
	}
}

// The journal line carries the deployment the decision was made for, so the
// reporting agent of one deployment can tell a run of its own from another's.
func TestJournalCarriesDeployment(t *testing.T) {
	e := NewJournalEntry(testNow, "brig-x", "claude", "sha256:abc",
		Decision{Outcome: NoLease, Deployment: "https://my.nofire.ai"})
	if e.Deployment != "https://my.nofire.ai" {
		t.Fatalf("deployment = %q", e.Deployment)
	}
	blob, _ := json.Marshal(e)
	if !bytes.Contains(blob, []byte(`"deployment":"https://my.nofire.ai"`)) {
		t.Fatalf("line = %s", blob)
	}
}

func TestAppendJournal(t *testing.T) {
	state := t.TempDir()
	for _, sandbox := range []string{"one", "two", "three"} {
		if err := AppendJournal(state, JournalEntry{V: 1, StartedAt: "2026-11-29T12:00:00Z", Sandbox: sandbox, LeaseState: "none"}); err != nil {
			t.Fatal(err)
		}
	}
	lines := readJournal(t, state)
	if len(lines) != 3 || lines[0]["sandbox"] != "one" || lines[2]["sandbox"] != "three" {
		t.Fatalf("lines = %v", lines)
	}
	// Every field of the format is on every line, in this order.
	blob, _ := os.ReadFile(filepath.Join(state, "host", "runs.jsonl"))
	first := strings.SplitN(string(blob), "\n", 2)[0]
	want := `{"v":1,"started_at":"2026-11-29T12:00:00Z","sandbox":"one","ref":"","image_digest":"","policy_scope":"","policy_revision":"","lease_state":"none","lease_expires_at":""}`
	if first != want {
		t.Errorf("line = %s\nwant   %s", first, want)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(state, "host", "runs.jsonl")); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(filepath.Join(state, "host")); fi.Mode().Perm() != 0o700 {
			t.Errorf("dir mode = %v", fi.Mode().Perm())
		}
	}
}

func TestRunnerRecordRun(t *testing.T) {
	s := newSigner(t)
	l := s.verified(t, statementMap(policyMap("team", 5, docYAML)), testNow, nil)
	tests := []struct {
		name    string
		d       *Decision
		lines   int
		state   string
		scope   string
		expires string
	}{
		{"current", &Decision{Outcome: Current, Lease: &l}, 1, "current", "team", l.ExpiresAt.Format(time.RFC3339)},
		{"cached is written as current", &Decision{Outcome: Cached, Lease: &l}, 1, "current", "team", l.ExpiresAt.Format(time.RFC3339)},
		{"no lease", &Decision{Outcome: NoLease}, 1, "none", "", ""},
		{"not enrolled writes nothing", &Decision{Outcome: NotEnrolled}, 0, "", "", ""},
		{"a refused run writes nothing", &Decision{Outcome: Refused}, 0, "", "", ""},
		{"no decision writes nothing", nil, 0, "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			var out bytes.Buffer
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
				BootDigest: func(sb string) string { return "sha256:" + sb }, Out: &out}
			if tc.d != nil {
				r.remember(*tc.d)
			}
			r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code@work"})
			if tc.lines == 0 {
				if _, err := os.Stat(filepath.Join(state, "host")); err == nil {
					t.Error("something was written")
				}
				return
			}
			got := readJournal(t, state)
			if len(got) != 1 {
				t.Fatalf("lines = %v", got)
			}
			e := got[0]
			if e["v"] != float64(1) || e["sandbox"] != "brig-x" || e["ref"] != "claude-code@work" || e["image_digest"] != "sha256:brig-x" ||
				e["started_at"] != "2026-11-29T12:00:00Z" || e["lease_state"] != tc.state || e["policy_scope"] != tc.scope ||
				e["lease_expires_at"] != tc.expires {
				t.Errorf("entry = %v", e)
			}
			// One line per started run.
			r.RecordRun(RunInfo{Sandbox: "brig-y"})
			if n := len(readJournal(t, state)); n != 2 {
				t.Errorf("%d lines after two runs", n)
			}
			if out.Len() != 0 {
				t.Errorf("printed %q", out.String())
			}
		})
	}
}

// A journal that cannot be written never fails the run, and says so once.
func TestRunnerRecordRunFailureIsOneLine(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "state")
	if err := os.WriteFile(blocker, []byte("a file where the directory should be"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := &Runner{StateDir: func() (string, error) { return blocker, nil }, Now: func() time.Time { return testNow },
		BootDigest: func(string) string { return "" }, Out: &out}
	r.remember(Decision{Outcome: NoLease})
	for i := 0; i < 3; i++ {
		r.RecordRun(RunInfo{Sandbox: "brig-x"}) // must not panic or return an error
	}
	if n := strings.Count(out.String(), "could not write the run journal"); n != 1 {
		t.Errorf("%d lines, want 1: %q", n, out.String())
	}
}

// The journals are read and written under the host file rules: an append
// through a planted symlink is refused and leaves the file outside as it was,
// and a scan of a planted FIFO is refused at once instead of waiting on it.
func TestTheJournalsRefuseAPlantedLinkOrFIFO(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, HostDirName)
	if err := os.MkdirAll(host, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(host, JournalName)); err != nil {
		t.Fatal(err)
	}
	if err := AppendJournal(dir, JournalEntry{V: 1, Sandbox: "brig-a"}); err == nil {
		t.Error("a journal line was appended through a symlink")
	}
	if b, _ := os.ReadFile(outside); string(b) != "kept\n" {
		t.Errorf("the file outside holds %q", b)
	}

	fifo := filepath.Join(host, "fifo.jsonl")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ScanLines(fifo, 0, func([]byte) bool { return true })
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was scanned as a journal")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a scan of a FIFO waited on it")
	}
}

// A scan passes each complete line once and resumes after the last; a line
// still being written is left for the next scan.
func TestScanLinesResumesAfterTheLastCompleteLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j.jsonl")
	if err := os.WriteFile(path, []byte("a\nb\npart"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []string
	next, err := ScanLines(path, 0, func(l []byte) bool { got = append(got, string(l)); return true })
	if err != nil || strings.Join(got, ",") != "a,b" || next != 4 {
		t.Fatalf("lines %q, next %d, err %v; want a,b and 4", got, next, err)
	}
	if err := os.WriteFile(path, []byte("a\nb\npartial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got = nil
	if _, err := ScanLines(path, next, func(l []byte) bool { got = append(got, string(l)); return true }); err != nil || strings.Join(got, ",") != "partial" {
		t.Fatalf("lines %q, err %v; want partial", got, err)
	}
	if _, err := ScanLines(path, 100, func([]byte) bool { return true }); !errors.Is(err, ErrJournalCut) {
		t.Errorf("a scan past the end: %v, want ErrJournalCut", err)
	}
}
