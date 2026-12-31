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
	"strings"
	"testing"
	"time"
)

// strictRoom decodes a sandbox report as the control plane does, refusing a
// field it does not know. One that knows host_facts takes that field, and
// announces it when announce is set.
type strictRoom struct {
	knows, announce bool
	blocks          []string // the host_facts of each report taken, "" for none
	refused         int
}

func (s *strictRoom) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var old struct {
		Snapshot  bool      `json:"snapshot"`
		Sandboxes []Sandbox `json:"sandboxes"`
	}
	var current struct {
		Snapshot  bool            `json:"snapshot"`
		Sandboxes []Sandbox       `json:"sandboxes"`
		HostFacts json.RawMessage `json:"host_facts"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var into any = &old
	if s.knows {
		into = &current
	}
	if err := dec.Decode(into); err != nil {
		s.refused++
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.blocks = append(s.blocks, string(current.HostFacts))
	if s.announce {
		_, _ = io.WriteString(w, `{"accepted":0,"capabilities":["other","host_facts"]}`)
		return
	}
	_, _ = io.WriteString(w, `{"accepted":0}`)
}

type noSandboxes struct{}

func (noSandboxes) Snapshot() ([]Sandbox, bool) { return nil, true }

func factsReporter(t *testing.T, room http.Handler, facts *HostFacts) (*Reporter, func()) {
	t.Helper()
	srv := httptest.NewServer(room)
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &Reporter{Client: c, Dir: t.TempDir(), Registry: registry{}, Snapshots: noSandboxes{},
		HostFacts: func() HostFacts { return *facts }, Log: log.New(io.Discard, "", 0)}
	now := time.Now().Add(time.Minute) // later than a tick a test makes itself
	// Each call is one repeat of the snapshot later than the last.
	return r, func() {
		now = now.Add(snapshotEvery)
		r.Tick(context.Background(), now)
	}
}

func TestHostFactsAreSentOnceAndAgainOnAChange(t *testing.T) {
	room := &strictRoom{knows: true, announce: true}
	facts := &HostFacts{OS: "linux", CPUs: 4}
	r, repeat := factsReporter(t, room, facts)
	start := time.Now()
	r.Tick(context.Background(), start)
	// Once announced, facts never sent do not wait for the repeat.
	r.Tick(context.Background(), start.Add(time.Second))
	repeat()
	facts.CPUs = 8
	repeat()
	repeat()
	want := []string{"", `{"os":"linux","cpus":4}`, "", `{"os":"linux","cpus":8}`, ""}
	if got := strings.Join(room.blocks, "|"); got != strings.Join(want, "|") {
		t.Fatalf("host_facts of each report = %q, want %q", room.blocks, want)
	}
}

func TestHostFactsAreNotSentUnlessAnnounced(t *testing.T) {
	// One that does not know the field refuses it, so it must never get it.
	for name, room := range map[string]*strictRoom{"older": {}, "silent": {knows: true}} {
		_, repeat := factsReporter(t, room, &HostFacts{OS: "linux"})
		for range 3 {
			repeat()
		}
		if room.refused != 0 || len(room.blocks) != 3 || strings.Join(room.blocks, "") != "" {
			t.Errorf("%s: refused %d, blocks %q", name, room.refused, room.blocks)
		}
	}
}

func TestHostFactsStopWhenTheControlPlaneRefusesThem(t *testing.T) {
	room := &strictRoom{knows: true, announce: true}
	facts := &HostFacts{OS: "linux"}
	r, repeat := factsReporter(t, room, facts)
	repeat()
	repeat()
	// The control plane goes back to a version that does not know the field.
	room.knows, room.announce = false, false
	facts.OS = "darwin"
	repeat()
	if room.refused != 1 {
		t.Fatalf("refused %d reports, want 1", room.refused)
	}
	r.mu.Lock()
	r.next = time.Time{} // past the back-off
	r.mu.Unlock()
	repeat()
	repeat()
	if room.refused != 1 || len(room.blocks) != 4 {
		t.Fatalf("refused %d, took %d reports; want 1 and 4", room.refused, len(room.blocks))
	}
}

// A report that fails can still be delivered later, by the resend of its
// sealed batch, so the facts accepted before it are sent again.
func TestHostFactsAreSentAgainAfterAFailedReport(t *testing.T) {
	room := &strictRoom{knows: true, announce: true}
	var fail bool
	facts := &HostFacts{OS: "linux", CPUs: 4}
	r, repeat := factsReporter(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		room.ServeHTTP(w, req)
	}), facts)
	repeat()
	repeat()
	facts.CPUs, fail = 8, true
	repeat()
	facts.CPUs, fail = 4, false
	r.mu.Lock()
	r.next = time.Time{} // past the back-off
	r.mu.Unlock()
	repeat()
	repeat()
	want := []string{"", `{"os":"linux","cpus":4}`, "", `{"os":"linux","cpus":4}`}
	if got := strings.Join(room.blocks, "|"); got != strings.Join(want, "|") {
		t.Fatalf("host_facts of each report = %q, want %q", room.blocks, want)
	}
}

// A control plane that stops asking and asks again is sent the facts again,
// unchanged as they are.
func TestHostFactsAreSentAgainWhenAskedAgain(t *testing.T) {
	room := &strictRoom{knows: true, announce: true}
	_, repeat := factsReporter(t, room, &HostFacts{OS: "linux"})
	repeat()
	repeat()
	room.announce = false
	repeat()
	repeat()
	room.announce = true
	repeat()
	repeat()
	want := []string{"", `{"os":"linux"}`, "", "", "", `{"os":"linux"}`}
	if got := strings.Join(room.blocks, "|"); got != strings.Join(want, "|") {
		t.Fatalf("host_facts of each report = %q, want %q", room.blocks, want)
	}
}

func TestAnUnreadableAnswerAnnouncesNothingAndFailsNothing(t *testing.T) {
	for _, body := range []string{"", "ok", "[]", `{"capabilities":"host_facts"}`} {
		a := reportAnswer{hostFacts: true}
		a.read([]byte(body))
		if a.hostFacts {
			t.Errorf("%q announced host facts", body)
		}
		r, repeat := factsReporter(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}), &HostFacts{OS: "linux"})
		repeat()
		if e := r.Stats().LastError; e != "" {
			t.Errorf("a report answered %q failed: %s", body, e)
		}
	}
}
