// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/wrap"
)

const extrasID = "7e1a0000-0000-4000-8000-000000000041"

var extrasNotAfter = time.Date(2026, 11, 29, 12, 30, 0, 0, time.UTC)

// extrasStatement is a lease statement with block as its relaxation, and the
// report capability when report is set.
func extrasStatement(block string, report bool) map[string]any {
	m := statementMap(policyMap("policy:team-egress", 1, docObject))
	if block != "" {
		m["relaxation"] = json.RawMessage(block)
	}
	if report {
		m["capabilities"] = []string{CapabilityReport}
	}
	return m
}

// A run gets the routes and tools of an active relaxation, and nothing of it
// when no agent could end it early or the broker could not hold its deadline.
// The base policy applies in every case.
func TestPolicySourceHandsTheRunTheRoutesAndTools(t *testing.T) {
	for name, tc := range map[string]struct {
		block  string
		report bool
		stop   bool
		now    time.Time
		want   bool
		says   string
	}{
		"active":                 {block: extrasBlock, report: true, now: testNow, want: true},
		"no relaxation":          {report: true, now: testNow},
		"no report capability":   {block: extrasBlock, now: testNow, says: "does not grant the report capability"},
		"agent stopped":          {block: extrasBlock, report: true, stop: true, now: testNow, says: "the reporting agent is stopped (logged out)"},
		"further than a session": {block: strings.Replace(extrasBlock, "2026-11-29T12:30:00Z", "2026-11-29T20:00:01Z", 1), report: true, now: testNow, says: "more than 8h0m0s from now"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			e.r.Now = func() time.Time { return tc.now }
			if tc.stop {
				if err := WriteStopMarker(e.state, e.srv.URL, "logged out", testNow); err != nil {
					t.Fatal(err)
				}
			}
			e.serve(t, extrasStatement(tc.block, tc.report))
			set, err := e.ask(wrap.Normal)
			if err != nil || set == nil || len(set.Docs) != 1 {
				t.Fatalf("set = %+v, err = %v", set, err)
			}
			if !tc.want {
				if set.Relaxation != nil {
					t.Errorf("the run got %+v", set.Relaxation)
				}
				if tc.says == "" && strings.Contains(e.out.String(), "routes and tools") || !strings.Contains(e.out.String(), tc.says) {
					t.Errorf("output = %q, want %q", e.out.String(), tc.says)
				}
				return
			}
			r := set.Relaxation
			if r == nil || r.ID != extrasID || !r.NotAfter.Equal(extrasNotAfter) ||
				!slices.Equal(r.Routes, []string{extrasRouteA, extrasRouteB}) ||
				!slices.Equal(r.Tools, []string{"nofire_list_services", "nofire_search_docs"}) {
				t.Errorf("relaxation = %+v", r)
			}
		})
	}
}

// A relaxation of egress alone hands the run nothing and says nothing.
func TestPolicySourceSaysNothingOfARelaxationOfEgressAlone(t *testing.T) {
	e := newSourceEnv(t, true)
	eg := `{"default":"allow"}`
	e.serve(t, extrasStatement(`{"id":"r1","digest":"`+digestOf(eg)+`","egress":`+eg+`,"not_after":"2026-11-29T12:30:00Z"}`, false))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if set.Relaxation != nil || strings.Contains(e.out.String(), "routes and tools") {
		t.Errorf("relaxation = %+v, output = %q", set.Relaxation, e.out.String())
	}
}

// bootedWith is the record of a boot that got route forge of the relaxation.
func bootedWith(digest string) wrap.BootRecord {
	return wrap.BootRecord{BootedAt: testNow, Relaxation: &wrap.BootRelaxation{ID: extrasID, NotAfter: extrasNotAfter,
		Routes: []wrap.BootRoute{{Name: "forge", Digest: digest}}}}
}

// The routes of a boot are kept while the kept lease holds them and an agent
// can end them. When the relaxation ended or changed while the sandbox booted,
// when the agent was stopped, or when no journal line tells an agent of the
// sandbox, the run ends them itself.
func TestABootEndsTheRoutesARelaxationNoLongerHolds(t *testing.T) {
	const replaced = "7e1a0000-0000-4000-8000-000000000042"
	for name, tc := range map[string]struct {
		kept      string
		report    bool
		digest    string
		stop      bool
		noJournal bool
		ends      bool
	}{
		"held":                 {kept: extrasBlock, report: true, digest: extrasRouteA},
		"ended":                {report: true, digest: extrasRouteA, ends: true},
		"replaced":             {kept: strings.Replace(extrasBlock, extrasID, replaced, 1), report: true, digest: extrasRouteA, ends: true},
		"route not in it":      {kept: extrasBlock, report: true, digest: "sha256:" + strings.Repeat("0", 64), ends: true},
		"no report capability": {kept: extrasBlock, digest: extrasRouteA, ends: true},
		"agent stopped":        {kept: extrasBlock, report: true, digest: extrasRouteA, stop: true, ends: true},
		"no journal":           {kept: extrasBlock, report: true, digest: extrasRouteA, noJournal: true, ends: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSigner(t)
			state := t.TempDir()
			rec, ls := s.record(), NewLeaseStore(state)
			decided := s.verified(t, extrasStatement(extrasBlock, true), testNow, nil)
			if err := ls.Accept(rec.Deployment, s.verified(t, extrasStatement(tc.kept, tc.report), testNow, nil)); err != nil {
				t.Fatal(err)
			}
			if tc.stop {
				if err := WriteStopMarker(state, testDeployment, "logged out", testNow); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noJournal {
				// A directory where the journal goes: no line can be appended.
				if err := os.MkdirAll(filepath.Join(state, HostDirName, JournalName), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			var ended []string
			var out strings.Builder
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
				Runtime:  func() (any, error) { return &fakeSwapper{}, nil },
				Leases:   func() (*LeaseStore, error) { return ls, nil },
				EndRoute: func(sandbox, route string) error { ended = append(ended, sandbox+"/"+route); return nil }, Out: &out}
			r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &decided, record: &rec})
			r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: bootedWith(tc.digest)})
			want := "[]"
			if tc.ends {
				want = "[brig-x/forge]"
			}
			if fmt.Sprint(ended) != want {
				t.Errorf("ended = %v, want %s", ended, want)
			}
			if strings.Contains(out.String(), "ended the route forge") != tc.ends {
				t.Errorf("output = %q", out.String())
			}
			if tc.noJournal {
				return
			}
			// The agent finds the sandbox by the ID in the line, even where the
			// egress of the relaxation was not applied.
			if got := readJournal(t, state); len(got) != 1 || got[0]["relaxation_id"] != extrasID {
				t.Errorf("lines = %v, want one that names the relaxation", got)
			}
		})
	}
}

// The line of a relaxation whose egress was not applied says what this run did
// not apply. Where the routes of the boot stay in force it names the egress
// alone; where the run ends them too it names the whole run.
func TestTheLineOfAnEgressNotAppliedSaysWhatThisRunDidNotApply(t *testing.T) {
	const endedRoute = "brig: ended the route forge of the relaxation 7e1a0000-0000-4000-8000-000000000041 on brig-x, because the relaxation is over or no agent could end it early\n"
	for name, tc := range map[string]struct {
		kept      string
		noReport  bool
		stop      bool
		noJournal bool
		noRuntime bool
		swapErr   error
		// want is the whole output, but for the last line of a journal that
		// could not be written, which holds a path.
		want  string
		ended bool
	}{
		"swap refused": {kept: extrasBlock, swapErr: errors.New("the enforcer refused it"),
			want: "brig: the relaxed egress of 7e1a0000-0000-4000-8000-000000000041 was not applied to brig-x by this run (the enforcer refused it)\n"},
		"no runtime": {kept: extrasBlock, noRuntime: true,
			want: "brig: the relaxed egress of 7e1a0000-0000-4000-8000-000000000041 was not applied to brig-x by this run (no runtime here)\n"},
		"ended before the boot": {ended: true,
			want: "brig: the relaxation 7e1a0000-0000-4000-8000-000000000041 ended before brig-x booted, so it runs under the base policy\n" + endedRoute},
		"no report capability": {kept: extrasBlock, noReport: true, ended: true,
			want: "brig: the relaxation 7e1a0000-0000-4000-8000-000000000041 was not applied to brig-x because the lease does not grant the report capability, so no agent could end it early; it runs under the base policy\n" + endedRoute},
		"agent stopped": {kept: extrasBlock, stop: true, ended: true,
			want: "brig: the relaxation 7e1a0000-0000-4000-8000-000000000041 was not applied to brig-x because the reporting agent is stopped (logged out), so no agent could end it early; it runs under the base policy\n" + endedRoute},
		"no runtime and no journal": {kept: extrasBlock, noRuntime: true, noJournal: true, ended: true,
			want: "brig: the relaxed egress of 7e1a0000-0000-4000-8000-000000000041 was not applied to brig-x by this run (no runtime here)\n" + endedRoute},
		"no journal": {kept: extrasBlock, noJournal: true, ended: true,
			want: "brig: the relaxation 7e1a0000-0000-4000-8000-000000000041 was not applied to brig-x because the run journal could not be written, so it runs under the base policy\n" + endedRoute},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSigner(t)
			state := t.TempDir()
			rec, ls := s.record(), NewLeaseStore(state)
			decided := s.verified(t, extrasStatement(extrasBlock, true), testNow, nil)
			if err := ls.Accept(rec.Deployment, s.verified(t, extrasStatement(tc.kept, !tc.noReport), testNow, nil)); err != nil {
				t.Fatal(err)
			}
			if tc.stop {
				if err := WriteStopMarker(state, testDeployment, "logged out", testNow); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noJournal {
				// A directory where the journal goes: no line can be appended.
				if err := os.MkdirAll(filepath.Join(state, HostDirName, JournalName), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			f := &fakeSwapper{err: tc.swapErr}
			var ended []string
			var out strings.Builder
			r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
				Runtime: func() (any, error) {
					if tc.noRuntime {
						return nil, errors.New("no runtime here")
					}
					return f, nil
				},
				Leases:   func() (*LeaseStore, error) { return ls, nil },
				EndRoute: func(_, route string) error { ended = append(ended, route); return nil }, Out: &out}
			r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &decided, record: &rec})
			r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: bootedWith(extrasRouteA)})
			if len(f.swapped) != 0 {
				t.Errorf("a swap was made: %v", f.swapped)
			}
			if (len(ended) != 0) != tc.ended {
				t.Errorf("ended = %v, want a route ended: %v", ended, tc.ended)
			}
			got := out.String()
			if tc.noJournal {
				got, _, _ = strings.Cut(got, "brig: could not write the run journal: ")
			}
			if got != tc.want {
				t.Errorf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

// An end that failed says when the route ends by itself.
func TestABootThatCannotEndARouteSaysWhenItEnds(t *testing.T) {
	s := newSigner(t)
	state := t.TempDir()
	rec, ls := s.record(), NewLeaseStore(state)
	l := s.verified(t, extrasStatement(extrasBlock, true), testNow, nil)
	var out strings.Builder
	r := &Runner{StateDir: func() (string, error) { return state, nil }, Now: func() time.Time { return testNow },
		Runtime:  func() (any, error) { return &fakeSwapper{}, nil },
		Leases:   func() (*LeaseStore, error) { return ls, nil },
		EndRoute: func(string, string) error { return errors.New("no answer") }, Out: &out}
	r.remember(Decision{Outcome: Current, Deployment: testDeployment, Lease: &l, record: &rec})
	r.RecordBoot(wrap.BootedRun{Sandbox: "brig-x", Boot: bootedWith(extrasRouteA)})
	if !strings.Contains(out.String(), "could not be ended on brig-x (no answer), so it ends at 2026-11-29T12:30:00Z") {
		t.Errorf("output = %q", out.String())
	}
}
