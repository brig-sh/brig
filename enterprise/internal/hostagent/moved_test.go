// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// movedExit is an agent about to take one of the exits that another agent
// follows, with brig-a and brig-b relaxed and given routes.
type movedExit struct {
	*relaxEnv
	cfg   Config
	ctx   context.Context
	ended []string
}

// moveB has a run attach to brig-b for another deployment.
func (m *movedExit) moveB(t *testing.T) {
	journal(t, m.stateDir, "brig-b", "https://other.example.com")
}

// An agent that exits with another one to follow it ends the routes and puts
// back the egress of a sandbox that passed to another deployment, which that
// agent would not know of. The sandbox of this deployment keeps both. In each
// case the exit is the first to see the change: no step of the loop runs
// between the two.
func TestAnExitWithAnAgentToFollowEndsOnlyWhatMoved(t *testing.T) {
	// managed is a managed host's agent whose next gate check is far off.
	managed := func(t *testing.T) (*serveEnv, *movedExit) {
		s := newServeEnv(t)
		m := &movedExit{relaxEnv: newRelaxEnv(t), cfg: s.cfg, ctx: context.Background()}
		m.env = s.env
		m.cfg.GateEvery, m.cfg.ReportInterval = time.Hour, time.Hour
		return s, m
	}
	for name, tc := range map[string]struct {
		// start is the agent before the sandboxes are relaxed, and exit what
		// makes it exit once they are.
		start func(t *testing.T) (m *movedExit, exit func())
		want  error
		log   string
	}{
		"a signal to a managed agent": {func(t *testing.T) (*movedExit, func()) {
			_, m := managed(t)
			ctx, cancel := context.WithCancel(context.Background())
			m.ctx = ctx
			// The context is over before the loop begins, so the request for a
			// lease ends with it, the gate stays closed and no step runs.
			return m, func() { m.moveB(t); cancel() }
		}, nil, "asked to stop; exiting and leaving the sandboxes running"},
		"a signal to a laptop agent": {func(t *testing.T) (*movedExit, func()) {
			m := &movedExit{relaxEnv: newRelaxEnv(t)}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			m.ctx = ctx
			// A laptop agent has no gate to hold back the step of the tick, so
			// brig-b moves and the signal comes at the first request after it.
			var once sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				once.Do(func() { m.moveB(t); cancel() })
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(srv.Close)
			m.env = newEnvAt(t, srv.URL)
			m.cfg = m.config(srv, func() map[string]bool { return nil })
			m.cfg.GateEvery, m.cfg.ReportInterval = time.Hour, time.Hour
			return m, func() {}
		}, nil, "asked to stop; exiting and leaving the sandboxes running"},
		"the gate finds another host key": {func(t *testing.T) (*movedExit, func()) {
			s, m := managed(t)
			// The first pass of the loop checks the gate.
			m.cfg.GateEvery = 0
			return m, func() { m.moveB(t); s.rec.HostKey = newHostKey; s.save(t) }
		}, errReenrolled, "the host was enrolled again since this agent started; exiting"},
		"the lease is refused to a replaced key": {func(t *testing.T) (*movedExit, func()) {
			s, m := managed(t)
			return m, func() { m.moveB(t); s.rec.HostKey = newHostKey; s.save(t); s.refuseTheKey() }
		}, errReenrolled, "the host was enrolled again since this agent started; exiting"},
		"a heartbeat is refused to a replaced key": {func(t *testing.T) (*movedExit, func()) {
			m := &movedExit{relaxEnv: newRelaxEnv(t), ctx: context.Background()}
			// The step of the tick comes before its requests, so brig-b moves
			// at the first of them.
			var once sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				once.Do(func() { m.moveB(t) })
				w.WriteHeader(http.StatusUnauthorized)
			}))
			t.Cleanup(srv.Close)
			m.env = newEnvAt(t, srv.URL)
			m.cfg = m.config(srv, func() map[string]bool { return nil })
			m.cfg.GateEvery, m.cfg.ReportInterval = time.Hour, time.Hour
			return m, func() { m.rec.HostKey = newHostKey; m.save(t) }
		}, nil, "the host was enrolled again since this agent started; exiting"},
	} {
		t.Run(name, func(t *testing.T) {
			m, exit := tc.start(t)
			files := hostlease.ReportFilesFor(m.stateDir, m.deployment)
			journal(t, m.stateDir, "brig-a", m.deployment)
			journal(t, m.stateDir, "brig-b", m.deployment)
			m.keepRelaxed(t, testNow, bothBlock())

			rt := &fakeRuntime{list: []string{"brig-a running", "brig-b running"}}
			relax := bootedRoutes()
			v := newSandboxView(m.stateDir, m.deployment, rt, func() map[string]bootInfo {
				b := bootInfo{BootedAt: testBoot, Relaxation: &relax}
				return map[string]bootInfo{"brig-a": b, "brig-b": b}
			})
			v.refresh()
			m.rx.leases, m.rx.journal = m.leases, files.Relaxations
			m.rx.routes = &routeEnder{leases: m.leases, booted: v.RelaxedBoots, up: v.Up, logf: m.rx.logf,
				end: func(sandbox, route string) error {
					m.ended = append(m.ended, sandbox+"/"+route)
					return nil
				}}
			m.rx.step(testNow, m.rec, v.RunningScopes())
			m.rx.routes.step(testNow, m.rec)
			if len(m.rt.swaps) != 2 || len(m.rt.reverts)+len(m.ended) != 0 {
				t.Fatalf("swaps = %v, reverts = %v, ended = %v, want both sandboxes relaxed", m.rt.swaps, m.rt.reverts, m.ended)
			}

			signer, err := m.rec.Signer(nil)
			if err != nil {
				t.Fatal(err)
			}
			p := pass{rec: m.rec, signer: signer}
			rs, filter, err := m.cfg.build(m.stateDir, m.stateDir, files, p, v, m.rx.logf)
			if err != nil {
				t.Fatal(err)
			}
			var ml *managedLeaser
			if m.rec.Managed {
				ml = m.cfg.managedLeaser(m.leases, m.rx.logf)
			}
			exit()
			err = m.cfg.loop(m.ctx, m.stateDir, m.cfg.gate(m.stateDir), p, rs, filter,
				m.cfg.renewer(m.stateDir, m.leases, m.rx.logf), ml, m.rx, m.rx.logf)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if !strings.Contains(strings.Join(m.logs, "\n"), tc.log) {
				t.Errorf("logs = %q, want %q: another exit was taken", m.logs, tc.log)
			}
			if fmt.Sprint(m.ended) != "[brig-b/forge brig-b/tracker]" {
				t.Errorf("ended = %v, want the routes of brig-b alone", m.ended)
			}
			if fmt.Sprint(m.rt.reverts) != "[brig-b]" {
				t.Errorf("reverts = %v, want brig-b alone", m.rt.reverts)
			}
			if got := sortStrings(m.lines(t)); fmt.Sprint(got) != "[41/brig-a/applied 41/brig-b/applied 41/brig-b/reverted]" {
				t.Errorf("lines = %v, want one reverted line, for brig-b", got)
			}
		})
	}
}
