// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/wrap"
)

const (
	routeDigestA = "sha256:3cbe6677fc6c93374b983b240f5c056256d665bea11b594c7a9d239b41f60bb1"
	routeDigestB = "sha256:c02ae8f11b46727596b6dbd3cb4398186ccdd32fe35308af57a92e40b0285952"
	// The digests of the two lists were computed with sha256sum over
	// {"routes":[...]}, not by the code under test.
	bothRoutes     = "sha256:5773c96f35c3c90e5a112d79845bd016cfafe8e0e8315e9e325848842508a30e"
	onlyRouteA     = "sha256:dbfb86830082cb03fab22b74942af47c8e97e84080447d14fe84201b4d7d4f93"
	relaxedMinutes = 30
)

var routesNotAfter = testNow.Add(relaxedMinutes * time.Minute)

// routeBlock is relaxBlock with routes, whose extras digest is extras.
func routeBlock(id string, notAfter time.Time, extras string, routes ...string) map[string]any {
	b := relaxBlock(id, "pypi.org", notAfter)
	b["routes"], b["extras_digest"] = routes, extras
	return b
}

func bothBlock() map[string]any {
	return routeBlock(relaxID, routesNotAfter, bothRoutes, routeDigestA, routeDigestB)
}

// bootedRoutes is a boot at testBoot with the routes forge and tracker.
func bootedRoutes() wrap.BootRelaxation {
	return wrap.BootRelaxation{ID: relaxID, NotAfter: routesNotAfter, Routes: []wrap.BootRoute{
		{Name: "forge", Digest: routeDigestA}, {Name: "tracker", Digest: routeDigestB}}}
}

type routeEnv struct {
	*env
	re     *routeEnder
	booted map[string]relaxedBoot
	// up is the boot of each sandbox the runtime lists.
	up    map[string]time.Time
	err   error
	asked []string
	logs  []string
}

func newRouteEnv(t *testing.T) *routeEnv {
	t.Helper()
	r := &routeEnv{env: newEnv(t),
		booted: map[string]relaxedBoot{"brig-a": {at: testBoot, relax: bootedRoutes()}},
		up:     map[string]time.Time{"brig-a": testBoot}}
	r.re = &routeEnder{leases: r.leases,
		booted: func() map[string]relaxedBoot { return r.booted },
		up:     func(name string, boot time.Time) bool { at, ok := r.up[name]; return ok && at.Equal(boot) },
		end: func(sandbox, route string) error {
			r.asked = append(r.asked, sandbox+"/"+route)
			return r.err
		},
		logf: func(f string, a ...any) { r.logs = append(r.logs, fmt.Sprintf(f, a...)) }}
	return r
}

func at(minutes int) time.Time { return testNow.Add(time.Duration(minutes) * time.Minute) }

// Routes the kept lease still holds are left alone, over a renewal too. When
// the relaxation ends early, is replaced by another or gets another end, each
// route is ended once. When it loses one route, only that one is ended.
func TestTheAgentEndsRoutesTheRelaxationNoLongerHolds(t *testing.T) {
	for name, tc := range map[string]struct {
		next map[string]any
		want string
	}{
		"renewed":         {bothBlock(), "[]"},
		"ended":           {nil, "[brig-a/forge brig-a/tracker]"},
		"egress only":     {relaxBlock(relaxID, "pypi.org", routesNotAfter), "[brig-a/forge brig-a/tracker]"},
		"replaced":        {routeBlock(otherRelaxID, routesNotAfter, bothRoutes, routeDigestA, routeDigestB), "[brig-a/forge brig-a/tracker]"},
		"another end":     {routeBlock(relaxID, at(20), bothRoutes, routeDigestA, routeDigestB), "[brig-a/forge brig-a/tracker]"},
		"one route fewer": {routeBlock(relaxID, routesNotAfter, onlyRouteA, routeDigestA), "[brig-a/tracker]"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRouteEnv(t)
			r.keepRelaxed(t, testNow, bothBlock())
			r.re.step(testNow, r.rec)
			if len(r.asked) != 0 {
				t.Fatalf("ended while held: %v", r.asked)
			}
			r.keepRelaxed(t, at(1), tc.next)
			r.re.step(at(1), r.rec)
			r.re.step(at(2), r.rec)
			if fmt.Sprint(r.asked) != tc.want {
				t.Errorf("asked = %v, want %s", r.asked, tc.want)
			}
		})
	}
}

// An agent that starts after the relaxation ended ends the routes in its
// first step: the boot record says what the sandbox started with.
func TestAnAgentThatStartsLateEndsTheRoutes(t *testing.T) {
	r := newRouteEnv(t)
	r.keepRelaxed(t, testNow, nil)
	r.re.step(testNow, r.rec)
	if fmt.Sprint(r.asked) != "[brig-a/forge brig-a/tracker]" {
		t.Errorf("asked = %v", r.asked)
	}
}

// An end that fails is asked again each step, logged once a reason, and keeps
// the agent from exiting idle until it takes or not_after passes.
func TestAFailedRouteEndIsAskedAgain(t *testing.T) {
	r := newRouteEnv(t)
	one := bootedRoutes()
	one.Routes = one.Routes[:1]
	r.booted = map[string]relaxedBoot{"brig-a": {at: testBoot, relax: one}}
	r.keepRelaxed(t, testNow, nil)
	r.err = errors.New("the broker did not answer")
	r.re.step(testNow, r.rec)
	r.re.step(at(1), r.rec)
	if len(r.asked) != 2 || len(r.logs) != 1 || !strings.Contains(r.logs[0], "2026-11-29T12:30:00Z") {
		t.Fatalf("asked = %v, logs = %q", r.asked, r.logs)
	}
	if !r.re.pending(at(1)) {
		t.Error("nothing pending while an end is owed")
	}
	if r.re.pending(routesNotAfter) {
		t.Error("an end is pending past not_after")
	}
	r.err = nil
	r.re.step(at(2), r.rec)
	r.re.step(at(3), r.rec)
	if len(r.asked) != 3 || r.re.pending(at(3)) {
		t.Errorf("asked = %v, pending = %v", r.asked, r.re.pending(at(3)))
	}
}

// No end is asked past not_after, which the broker holds, for a sandbox that
// stopped, which may boot again under the same relaxation, or for another boot
// of the name.
func TestNoRouteEndIsAskedWhereNoneIsOwed(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(r *routeEnv)
		now    time.Time
	}{
		"past not_after": {func(*routeEnv) {}, routesNotAfter},
		"stopped":        {func(r *routeEnv) { r.booted, r.up = nil, nil }, at(1)},
		"booted again":   {func(r *routeEnv) { r.booted, r.up = nil, map[string]time.Time{"brig-a": at(1)} }, at(1)},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRouteEnv(t)
			r.keepRelaxed(t, testNow, bothBlock())
			r.re.step(testNow, r.rec)
			tc.change(r)
			r.keepRelaxed(t, at(1), nil)
			r.re.step(tc.now, r.rec)
			r.re.release(tc.now)(nil)
			if len(r.asked) != 0 {
				t.Errorf("asked = %v, want none", r.asked)
			}
		})
	}
}

// A sandbox that runs on for another deployment loses its routes while the
// relaxation is still in force: no agent of this deployment would end them.
func TestASandboxThatChangedDeploymentLosesItsRoutes(t *testing.T) {
	r := newRouteEnv(t)
	r.keepRelaxed(t, testNow, bothBlock())
	r.re.step(testNow, r.rec)
	r.booted = nil
	r.re.step(at(1), r.rec)
	r.re.step(at(2), r.rec)
	if fmt.Sprint(r.asked) != "[brig-a/forge brig-a/tracker]" {
		t.Errorf("asked = %v", r.asked)
	}
}

// release gives up when its budget is spent, and says so.
func TestTheReleaseOfRoutesGivesUpAfterItsBudget(t *testing.T) {
	r := newRouteEnv(t)
	block := make(chan struct{})
	defer close(block)
	r.re.end = func(string, string) error { <-block; return nil }
	spent := make(chan time.Time)
	close(spent)
	r.re.release(testNow)(spent)
	if len(r.logs) != 1 || !strings.Contains(r.logs[0], "gave up ending 2 relaxed routes") {
		t.Errorf("logs = %q", r.logs)
	}
}

// The whole agent ends the routes when a stop marker takes it off, though it
// had no egress to put back, and leaves them when the marker only restarts it.
// The boot is read through the run journal and the boot record.
func TestTheAgentEndsTheRoutesWhenItIsStopped(t *testing.T) {
	for reason, want := range map[string]string{
		"logged out":                       "[brig-a/forge brig-a/tracker]",
		hostlease.StopIntrospectionChanged: "[]",
	} {
		t.Run(reason, func(t *testing.T) {
			e, _, srv := startAgentRoom(t)
			defer srv.Close()
			journal(t, e.stateDir, "brig-a", e.deployment)
			e.keepRelaxed(t, testNow, bothBlock())
			rt := &swappingBrig{brigRuntime: func() map[string]bool { return map[string]bool{"brig-a": true} }}
			cfg := e.config(srv, rt.brigRuntime)
			cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
			relax := bootedRoutes()
			cfg.boots = func() map[string]bootInfo {
				return map[string]bootInfo{"brig-a": {BootedAt: testBoot, Relaxation: &relax}}
			}
			var mu sync.Mutex
			asked := []string{}
			cfg.endRoute = func(sandbox, route string) error {
				mu.Lock()
				defer mu.Unlock()
				asked = append(asked, sandbox+"/"+route)
				return nil
			}
			start := time.Now()
			cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
			done := make(chan struct{})
			go func() { cfg.run(context.Background()); close(done) }()
			if !waitFor(t, func() bool { s, _ := rt.seen(); return len(s) > 0 }) {
				t.Fatal("the agent never took a step")
			}
			if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, reason, testNow); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("the agent did not stop after the stop marker")
			}
			mu.Lock()
			defer mu.Unlock()
			if fmt.Sprint(asked) != want {
				t.Errorf("asked = %v, want %s", asked, want)
			}
		})
	}
}

// The view hands on the relaxed routes of a boot only while the run journal
// binds that boot to this deployment and the sandbox runs.
func TestTheViewListsOnlyItsOwnRelaxedBoots(t *testing.T) {
	e := newEnv(t)
	journal(t, e.stateDir, "brig-a", e.deployment)
	journal(t, e.stateDir, "brig-other", "https://other.example.com")
	relax := bootedRoutes()
	listed := map[string]bool{"brig-a": true, "brig-other": true}
	v := newSandboxView(e.stateDir, e.deployment, brigRuntime(func() map[string]bool { return listed }),
		func() map[string]bootInfo {
			b := bootInfo{BootedAt: testBoot, Relaxation: &relax}
			return map[string]bootInfo{"brig-a": b, "brig-other": b}
		})
	v.refresh()
	if got := v.RelaxedBoots(); len(got) != 1 || got["brig-a"].relax.ID != relaxID {
		t.Errorf("relaxed boots = %v", got)
	}
	if !v.Up("brig-other", testBoot) || v.Up("brig-other", testNow) {
		t.Error("Up does not go by the boot the record holds")
	}
	listed = map[string]bool{}
	v.refresh()
	if got := v.RelaxedBoots(); len(got) != 0 || v.Up("brig-a", testBoot) {
		t.Errorf("a stopped sandbox is still listed: %v", got)
	}
}

// The boot record's relaxation reaches the agent under the keys brig writes.
func TestTheBootRecordCarriesTheRelaxation(t *testing.T) {
	var rec wrap.BootRecord
	if err := json.Unmarshal([]byte(`{"relaxation":{"id":"`+relaxID+`","notAfter":"2026-11-29T12:30:00Z","routes":[{"name":"forge","digest":"`+routeDigestA+`"}]}}`), &rec); err != nil {
		t.Fatal(err)
	}
	if r := rec.Relaxation; r == nil || r.ID != relaxID || !r.NotAfter.Equal(routesNotAfter) || len(r.Routes) != 1 || r.Routes[0].Name != "forge" || r.Routes[0].Digest != routeDigestA {
		t.Errorf("relaxation = %+v", rec.Relaxation)
	}
}
