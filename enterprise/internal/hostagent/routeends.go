// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/wrap"
)

// relaxedBoot is one boot of a sandbox that a relaxation let have routes of
// its Brigfile, from its boot record.
type relaxedBoot struct {
	at    time.Time
	relax wrap.BootRelaxation
	ended map[string]bool
	// failed is why the last end of a route failed, by route, for the ones
	// that are still to be ended. Kept for the boot as a whole, the end of
	// one route hid that another was still served.
	failed map[string]string
}

// routeEnder ends the routes a relaxation let a sandbox start with when the
// kept lease's active relaxation no longer holds them. It never adds one: a
// run applies routes when it boots, and nothing does later.
//
// The credential broker holds each deadline, so nothing here has to act at
// not_after. What a sandbox was started with is read from its boot record,
// so an agent that starts later knows as much as one that saw the boot.
type routeEnder struct {
	leases *hostlease.LeaseStore
	// booted is each running sandbox of this deployment with relaxed routes
	// (see sandboxView.RelaxedBoots), and up whether a boot is still the
	// sandbox's current one and runs, whoever it belongs to now.
	booted func() map[string]relaxedBoot
	up     func(sandbox string, boot time.Time) bool
	// end ends one route at the credential broker.
	end  func(sandbox, route string) error
	logf func(string, ...any)

	known map[string]*relaxedBoot
	// onlyMoved has release end only the routes of the sandboxes that are no
	// longer this deployment's. See keepOurs.
	onlyMoved bool
}

// keepOurs has release leave the routes of this deployment's sandboxes, for
// an agent that exits for a reason that passes, or with another one to follow
// it. The next agent ends the ones its lease no longer holds. It does not know
// of a sandbox that has passed to another deployment, so release still ends the
// routes of those.
func (e *routeEnder) keepOurs() {
	if e != nil {
		e.onlyMoved = true
	}
}

// take adds the boots the view has now and drops the ones that need nothing
// more: past their deadline, replaced by another boot, or no longer up. A
// route of a stopped sandbox is not ended: brig may boot it again under the
// same relaxation, and the broker would hold the end against that boot.
func (e *routeEnder) take(now time.Time) map[string]relaxedBoot {
	if e.known == nil {
		e.known = map[string]*relaxedBoot{}
	}
	mine := e.booted()
	for name, b := range mine {
		if k := e.known[name]; k == nil || !k.at.Equal(b.at) {
			b.ended, b.failed = map[string]bool{}, map[string]string{}
			e.known[name] = &b
		}
	}
	for name, k := range e.known {
		if !now.Before(k.relax.NotAfter) || !e.up(name, k.at) {
			delete(e.known, name)
		}
	}
	return mine
}

// step ends each route the kept lease no longer holds at now. A sandbox that
// runs on but is no longer this deployment's, as when a run attached to it for
// another one, loses its routes too: no agent of this deployment would end
// them later. A route that could not be ended is asked again each step until
// its deadline, and logged when the reason changes.
func (e *routeEnder) step(now time.Time, rec hostlease.HostRecord) {
	if e == nil {
		return
	}
	mine := e.take(now)
	if len(e.known) == 0 {
		return
	}
	kept, err := e.leases.Verified(rec, now)
	if err != nil {
		// As for the relaxer: no lease to act on, and the gate decides what
		// that means for the agent, which ends the routes when it exits.
		return
	}
	held := kept.ActiveRelaxation(now).ForRun()
	for name, k := range e.known {
		_, ours := mine[name]
		var over []string
		for _, r := range k.relax.Routes {
			if !k.ended[r.Name] && (!ours || !held.Holds(k.relax.ID, k.relax.NotAfter, r.Digest)) {
				over = append(over, r.Name)
			}
		}
		for _, route := range over {
			e.settle(name, k, route, e.end(name, route))
		}
	}
}

// settle records the answer to an end. A broker that says it has no such route
// serves none, and asking again changes nothing: the route counts as ended, or
// it would be asked each step and hold off the idle exit until not_after. Any
// other error is asked again, a sandbox the broker does not know among them:
// it registers again with its next run, its routes with it.
func (e *routeEnder) settle(name string, k *relaxedBoot, route string, err error) {
	var ref *injector.RefusedError
	noRoute := errors.As(err, &ref) && ref.Kind == injector.RefusalNoRoute
	if err == nil || noRoute {
		k.ended[route] = true
		delete(k.failed, route)
		if noRoute {
			e.logf("the credential broker serves no route %s of %s, so there is none to end", route, name)
			return
		}
		e.logf("ended the route %s of %s: its relaxation is over", route, name)
		return
	}
	if reason := cleanReason(err); k.failed[route] != reason {
		k.failed[route] = reason
		e.logf("could not end the route %s of %s: %s; trying again, and the credential broker ends it at %s",
			route, name, reason, k.relax.NotAfter.UTC().Format(time.RFC3339))
	}
}

// pending reports whether an end is still being asked again, for the agent
// not to exit for being idle, as relaxer.pending does.
func (e *routeEnder) pending(now time.Time) bool {
	if e == nil {
		return false
	}
	for _, k := range e.known {
		if len(k.failed) > 0 && now.Before(k.relax.NotAfter) {
			return true
		}
	}
	return false
}

// release ends every route known at now, or only those keepOurs leaves to it,
// for an agent that exits with none left to end them early: see
// relaxer.release, which runs under the same budget. The calls start at once,
// and wait returns when they are done or until fires.
func (e *routeEnder) release(now time.Time) (wait func(until <-chan time.Time)) {
	type result struct {
		name, route string
		k           *relaxedBoot
		err         error
	}
	var todo []result
	if e != nil {
		mine := e.take(now)
		for name, k := range e.known {
			if _, ours := mine[name]; ours && e.onlyMoved {
				continue
			}
			for _, r := range k.relax.Routes {
				if !k.ended[r.Name] {
					todo = append(todo, result{name: name, route: r.Name, k: k})
				}
			}
		}
	}
	// The channel holds every result, so the goroutine ends after a timeout.
	results := make(chan result, len(todo))
	go func() {
		for _, r := range todo {
			r.err = e.end(r.name, r.route)
			results <- r
		}
	}()
	return func(until <-chan time.Time) {
		for n := len(todo); n > 0; n-- {
			select {
			case r := <-results:
				e.settle(r.name, r.k, r.route, r.err)
			case <-until:
				e.logf("gave up ending %d relaxed routes on exit; the credential broker ends them at not_after", n)
				return
			}
		}
	}
}
