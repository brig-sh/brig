// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package controlroom

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// terminalRoom takes a sandbox report as the control plane does: one that does
// not know the terminal key refuses a report that has it.
type terminalRoom struct {
	knows, announce, fail bool
	terminals             []string // the terminal of each report taken, "" for none
	refused               int
}

func (s *terminalRoom) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sandboxes []map[string]json.RawMessage `json:"sandboxes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Sandboxes) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.fail {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	term, has := body.Sandboxes[0]["terminal"]
	if has && !s.knows {
		s.refused++
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.terminals = append(s.terminals, string(term))
	if s.announce {
		_, _ = io.WriteString(w, `{"accepted":1,"capabilities":["host_facts","sandbox_terminal"]}`)
		return
	}
	_, _ = io.WriteString(w, `{"accepted":1,"capabilities":["host_facts"]}`)
}

// oneTerminal is a host with one sandbox. It makes a new SandboxTerminal for
// each snapshot, as the agent does.
type oneTerminal struct{ term SandboxTerminal }

func (o *oneTerminal) Snapshot() ([]Sandbox, bool) {
	t := o.term
	if t.ExitCode != nil {
		code := *t.ExitCode
		t.ExitCode = &code
	}
	return []Sandbox{{Sandbox: "brig-x", State: "running", Terminal: &t}}, true
}

func terminalReporter(t *testing.T, room http.Handler) (*Reporter, *oneTerminal) {
	t.Helper()
	srv := httptest.NewServer(room)
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	host := &oneTerminal{SandboxTerminal{Session: "s", BootID: "b", Generation: 1, State: TerminalStarting}}
	return &Reporter{Client: c, Dir: t.TempDir(), Registry: registry{}, Snapshots: host,
		Log: log.New(io.Discard, "", 0)}, host
}

// Once announced, the terminal is sent at the next look, and again at the next
// look after it changed. One that is the same waits for the repeat.
func TestTheTerminalIsSentOnceAnnounced(t *testing.T) {
	room := &terminalRoom{knows: true, announce: true}
	r, host := terminalReporter(t, room)
	now := time.Now()
	tick := func() { now = now.Add(time.Second); r.Tick(context.Background(), now) }
	tick()
	tick()
	tick()
	host.term.State = TerminalRunning
	tick()
	tick()
	code := 0
	host.term.State, host.term.ExitKind, host.term.ExitCode = TerminalExited, TerminalByExit, &code
	tick()
	tick()
	host.term.ExitKind, host.term.ExitCode = TerminalNotStarted, nil
	tick()
	host.term.State, host.term.ExitKind = TerminalLost, ""
	tick()
	want := []string{"",
		`{"session":"s","boot_id":"b","generation":1,"state":"starting"}`,
		`{"session":"s","boot_id":"b","generation":1,"state":"running"}`,
		`{"session":"s","boot_id":"b","generation":1,"state":"exited","exit_kind":"exited","exit_code":0}`,
		`{"session":"s","boot_id":"b","generation":1,"state":"exited","exit_kind":"not_started"}`,
		`{"session":"s","boot_id":"b","generation":1,"state":"lost"}`,
	}
	if !slices.Equal(room.terminals, want) {
		t.Errorf("the terminal of each report = %q, want %q", room.terminals, want)
	}
}

// One that does not know the key refuses the whole report, so it must never get
// it, and a change of a terminal alone sends it no report.
func TestTheTerminalIsNotSentUnlessAnnounced(t *testing.T) {
	for name, room := range map[string]*terminalRoom{"older": {}, "silent": {knows: true}} {
		r, host := terminalReporter(t, room)
		now := time.Now()
		for _, state := range []string{TerminalStarting, TerminalRunning, TerminalLost} {
			host.term.State = state
			now = now.Add(time.Second)
			r.Tick(context.Background(), now)
		}
		if room.refused != 0 || !slices.Equal(room.terminals, []string{""}) {
			t.Errorf("%s: refused %d, terminals %q", name, room.refused, room.terminals)
		}
	}
}

// After a control plane went back to a version that refuses the key, one report
// is refused, and the next goes at once without it.
func TestTheTerminalStopsWhenTheControlPlaneRefusesIt(t *testing.T) {
	room := &terminalRoom{knows: true, announce: true}
	r, host := terminalReporter(t, room)
	now := time.Now()
	tick := func() {
		now = now.Add(time.Second)
		r.mu.Lock()
		r.next = time.Time{} // past the back-off
		r.mu.Unlock()
		r.Tick(context.Background(), now)
	}
	tick()
	tick()
	room.knows, room.announce = false, false
	host.term.State = TerminalRunning
	tick()
	if room.refused != 1 {
		t.Fatalf("refused %d reports, want 1", room.refused)
	}
	tick()
	tick()
	if room.refused != 1 || len(room.terminals) != 3 || room.terminals[2] != "" {
		t.Errorf("refused %d, terminals %q", room.refused, room.terminals)
	}
	// The control plane takes it again.
	room.knows, room.announce = true, true
	now = now.Add(snapshotEvery)
	tick()
	tick()
	if n := len(room.terminals); n != 5 || room.terminals[4] == "" {
		t.Errorf("terminals %q, want the last one sent", room.terminals)
	}
}

// A report that fails for another reason does not keep a new state back for the
// whole time between two repeats.
func TestTheTerminalIsSentSoonAfterAFailedReport(t *testing.T) {
	room := &terminalRoom{knows: true, announce: true}
	r, host := terminalReporter(t, room)
	now := time.Now()
	r.Tick(context.Background(), now)
	r.Tick(context.Background(), now.Add(time.Second))
	host.term.State, room.fail = TerminalRunning, true
	r.Tick(context.Background(), now.Add(2*time.Second))
	room.fail = false
	for i := range 3 {
		r.Tick(context.Background(), now.Add(2*time.Second+minBackoff+time.Duration(i)*time.Second))
	}
	if got := room.terminals[len(room.terminals)-1]; got != `{"session":"s","boot_id":"b","generation":1,"state":"running"}` {
		t.Errorf("terminals %q, want the running one last", room.terminals)
	}
}
