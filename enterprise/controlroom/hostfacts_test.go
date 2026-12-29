// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package controlroom

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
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

// A control plane that goes on announcing the capability while it refuses the
// block is sent it less and less often, and every other report goes out.
func TestARefusedHostFactsBlockIsHeldBack(t *testing.T) {
	var (
		refuse = true
		at     time.Duration   // of the tick being made
		sentAt []time.Duration // of each report that carried the block
		events int
	)
	room := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			HostFacts json.RawMessage `json:"host_facts"`
			Events    []Event         `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if r.URL.Path == Base+"/agent/events" {
			events += len(body.Events)
			fmt.Fprintf(w, `{"accepted":%d}`, len(body.Events))
			return
		}
		if body.HostFacts != nil {
			sentAt = append(sentAt, at)
			if refuse {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		_, _ = io.WriteString(w, `{"capabilities":["host_facts"]}`)
	})
	facts := &HostFacts{OS: "linux"}
	r, _ := factsReporter(t, room, facts)
	r.Registry = registry{cid: "brig-ubuntu"}
	r.Sources = []Source{WardenSource()}
	log := filepath.Join(r.Dir, cid+".warden.ndjson")

	start, lines := time.Now(), 0
	// run ticks every snapshotEvery up to until, each tick with a new line
	// and changed facts, and returns when the block went, from the first.
	run := func(until time.Duration) []time.Duration {
		t.Helper()
		sentAt = nil
		for ; at <= until; at += snapshotEvery {
			appendLines(t, log, finding(fmt.Sprint(lines))+"\n")
			lines++
			facts.CPUs++
			sent, before := len(sentAt), events
			r.Tick(context.Background(), start.Add(at))
			// Only the tick of a refusal keeps its events, for the next.
			if refused := refuse && len(sentAt) > sent; !refused && events != lines {
				t.Fatalf("at %s: %d of %d events sent", at, events, lines)
			} else if refused && events != before {
				t.Fatalf("at %s: events went after a refused snapshot", at)
			}
		}
		return slices.Clone(sentAt)
	}
	after := func(got []time.Duration, minutes ...int) {
		t.Helper()
		var from []time.Duration
		for _, g := range got {
			from = append(from, g-got[0])
		}
		var want []time.Duration
		for _, m := range minutes {
			want = append(want, time.Duration(m)*time.Minute)
		}
		if !slices.Equal(from, want) {
			t.Fatalf("the block went after %v, want %v", from, want)
		}
	}

	// The first tick precedes the announcement, so the first block is at the
	// second. The waits are 5, 10, 20, 40, 60 and 60 minutes.
	after(run(snapshotEvery+3*time.Hour), 0, 5, 15, 35, 75, 135)

	// The next one is accepted, and changes then go as they come.
	refuse = false
	accepted := run(snapshotEvery + 195*time.Minute + snapshotEvery)
	if want := []time.Duration{snapshotEvery + 195*time.Minute, 2*snapshotEvery + 195*time.Minute}; !slices.Equal(accepted, want) {
		t.Fatalf("once accepted the block went at %v, want %v", accepted, want)
	}

	// Refused again, the wait starts over.
	refuse = true
	after(run(at+15*time.Minute), 0, 5, 15)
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

// TestIsRefusalLeavesOutTheKeyAndTheRetryableAnswers: only an answer that
// refuses what the report holds starts the host facts backoff. A 401 or a 403
// is about the key, and a 408, 409, 429 or 5xx is not a refusal of the body.
func TestIsRefusalLeavesOutTheKeyAndTheRetryableAnswers(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusBadRequest:          true,
		http.StatusUnauthorized:        false,
		http.StatusForbidden:           false,
		http.StatusRequestTimeout:      false,
		http.StatusConflict:            false,
		http.StatusTooManyRequests:     false,
		http.StatusBadGateway:          false,
		http.StatusUnprocessableEntity: true,
	} {
		if got := isRefusal(&StatusError{Status: status}); got != want {
			t.Errorf("isRefusal(%d) = %v, want %v", status, got, want)
		}
	}
	if isRefusal(fmt.Errorf("no answer")) {
		t.Error("an error with no status is not a refusal")
	}
}
