// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"fmt"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/wrap"
)

// The routes and tools of a relaxation reach a run through wrap.PolicySet,
// and only when it boots its sandbox. The credential broker holds the
// deadline of each route, as the egress enforcer holds that of a swap, so a
// route ends at not_after with no process of brig's alive but the broker's.
// The routes are ended ahead of that by the reporting agent, or here when the
// relaxation ended while the sandbox booted.

// ForRun is what of r a run is handed, or nil when r holds neither a route
// nor a tool, or is nil.
func (r *Relaxation) ForRun() *wrap.Relaxation {
	if r == nil || len(r.Routes)+len(r.MCPTools) == 0 {
		return nil
	}
	return &wrap.Relaxation{ID: r.ID, NotAfter: r.NotAfter, Routes: r.Routes, Tools: r.MCPTools}
}

// StillHolds reports whether r still lets every route of b apply, where b is
// what a sandbox was booted with.
func (r *Relaxation) StillHolds(b wrap.BootRelaxation) bool {
	run := r.ForRun()
	for _, rt := range b.Routes {
		if !run.Holds(b.ID, b.NotAfter, rt.Digest) {
			return false
		}
	}
	return true
}

// EndRelaxedRoute ends one route of sandbox at the credential broker of this
// host. It is one route a call, since the broker ends none of a request that
// names one it cannot end.
func EndRelaxedRoute(sandbox, route, by string) error {
	dir, err := injector.Dir()
	if err != nil {
		return err
	}
	// The directory holds the socket that hands out credentials: one another
	// user can write, or a link, is refused before any request.
	if err := injector.CheckDir(dir); err != nil {
		return err
	}
	return injector.EndRoutes(dir, sandbox, injector.EndRoutesRequest{Routes: []string{route}, By: by,
		Reason: "the relaxation of the host lease ended"})
}

// runRelaxation is what of the lease's relaxation the run may have beside the
// policy, or nil, having said why when there was something. The two gates are
// those of a swap (see relaxation): with no agent that can end a relaxation
// early, nothing of it applies.
func (r *Runner) runRelaxation(d Decision, say func(format string, a ...any)) *wrap.Relaxation {
	rel := d.Lease.ActiveRelaxation(r.now()).ForRun()
	if rel == nil {
		return nil
	}
	not := func(why string) *wrap.Relaxation {
		say("brig: the routes and tools of the relaxation %s do not apply, because %s", nofireauth.CleanLine(rel.ID), why)
		return nil
	}
	if why := r.noAgent(*d.Lease, d.Deployment); why != "" {
		return not(why)
	}
	// The broker refuses a deadline further away than this, and with it the
	// routes registered beside it.
	if rel.NotAfter.After(r.now().Add(RelaxMaxTTL)) {
		return not("it ends more than " + RelaxMaxTTL.String() + " from now, longer than the credential broker holds a deadline")
	}
	return rel
}

// noAgent is why no reporting agent could end a relaxation of l early, or "".
func (r *Runner) noAgent(l Lease, deployment string) string {
	if !l.Grants(CapabilityReport) {
		return "the lease does not grant the report capability, so no agent could end them early"
	}
	dir, err := r.stateDir()
	if err != nil {
		return "brig's state directory could not be found"
	}
	if reason, stopped := ReadStopMarker(dir, deployment); stopped {
		return "the reporting agent is stopped (" + nofireauth.CleanLine(reason) + "), so no agent could end them early"
	}
	return ""
}

// settleRoutes ends the routes sandbox was booted with when the relaxation
// they came from is over by now, or when journaled is false: then no agent
// knows the sandbox as this deployment's. The kept lease is read again for
// it, after the journal line was written: an end the agent takes in later
// than this read, it finds in the line.
func (r *Runner) settleRoutes(sandbox string, d Decision, b wrap.BootRelaxation, journaled bool) {
	if journaled {
		kept, ok := r.keptLease(d)
		if ok && kept.ActiveRelaxation(r.now()).StillHolds(b) && r.noAgent(kept, d.Deployment) == "" {
			return
		}
	}
	end := r.EndRoute
	if end == nil {
		end = func(sandbox, route string) error { return EndRelaxedRoute(sandbox, route, "brig run") }
	}
	for _, rt := range b.Routes {
		if err := end(sandbox, rt.Name); err != nil {
			fmt.Fprintf(r.out(), "brig: the route %s of the relaxation %s could not be ended on %s (%s), so it ends at %s\n",
				nofireauth.CleanLine(rt.Name), nofireauth.CleanLine(b.ID), sandbox, nofireauth.CleanLine(err.Error()),
				b.NotAfter.UTC().Format(time.RFC3339))
			continue
		}
		fmt.Fprintf(r.out(), "brig: ended the route %s of the relaxation %s on %s, because the relaxation is over or no agent could end it early\n",
			nofireauth.CleanLine(rt.Name), nofireauth.CleanLine(b.ID), sandbox)
	}
}
