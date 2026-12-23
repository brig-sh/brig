// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/egress"
)

// KindRelaxation is the event kind of a relaxation line: a relaxation the
// agent applied to a sandbox, or reverted on it.
const KindRelaxation = "relaxation"

// The states a relaxation line reports.
const (
	relaxApplied  = "applied"
	relaxReverted = "reverted"
)

// RelaxationLine is one line of the relaxation journal, sent as written.
type RelaxationLine struct {
	V            int    `json:"v"`
	RelaxationID string `json:"relaxation_id"`
	Sandbox      string `json:"sandbox"`
	State        string `json:"state"`
	At           string `json:"at"`
}

// relaxer puts the relaxation of the kept lease in force on each running
// sandbox of this deployment, and takes it off when the lease loses it before
// its not_after. It reads the kept lease each step, so a lease a run fetched
// counts as much as one the renewer fetched.
//
// The enforcer of each sandbox holds the deadline, so nothing here has to act
// at not_after: a relaxation that ran out reverted by itself, and only one
// that ended early needs a revert from here.
type relaxer struct {
	leases *hostlease.LeaseStore
	// rt is the runtime the agent found, or nil. hostlease.SwapRelaxation
	// asks it for runtime.EgressSwapper.
	rt any
	// journal is the relaxation journal the relaxation source sends.
	journal string
	logf    func(string, ...any)
	// journaled reads the relaxation each running sandbox's run journaled
	// (see sandboxView.RunningRelaxations), or is nil for none.
	journaled func() map[string]journaledRelaxation
	// routes ends the relaxed routes of the sandboxes, at the same steps and
	// on the same exits, or is nil.
	routes *routeEnder

	// applied is the relaxation in force on each sandbox, as this agent put
	// it there.
	applied map[string]*hostlease.Relaxation
	// refused is each sandbox whose enforcer cannot hold a relaxation. It
	// was logged once, and is not asked again while it runs.
	refused map[string]bool
	// foreign is each sandbox left unrelaxed because it did not boot under
	// the lease's policy. It was logged once while it runs.
	foreign map[string]bool
	// settled is each running sandbox whose journaled relaxation this agent
	// has taken over: swapped over, reverted, or set to be reverted. It is
	// not asked again for that boot.
	settled map[string]journaledRelaxation
	// unreverted is each sandbox whose revert failed for a reason that may
	// pass, while a relaxation may still be in force on it. Each step asks
	// again, until a revert returns nil or an error CannotSwap matches.
	unreverted map[string]pendingRevert
	// revertFailed is the reason last logged for each sandbox whose revert
	// failed and is asked again. A failure is logged once, and again only
	// when its reason changes: a sandbox whose gateway has no API socket was
	// logged every tick until its bound, thousands of lines a sandbox.
	revertFailed map[string]string
	// last is the relaxation of the kept lease at the last step.
	last *hostlease.Relaxation
	// stepped is set once a step has read a verified lease. Before that,
	// last says nothing: it is nil on every agent start.
	stepped bool
	// ours, when not nil, has release leave the sandboxes in it. See
	// keepOurs.
	ours map[string]string
}

// pendingRevert is a revert to ask again. rel is the relaxation it ends, or
// nil when it is not known, as for one an earlier agent left; once rel is past
// its not_after the enforcer has put the base back and nothing is asked.
// With rel nil, until bounds the asking instead: no enforcer holds a swap
// longer than egress.MaxSwapSpan, so by then the base is back. line is set
// when this agent applied rel, so a reverted line goes once the revert is
// done.
type pendingRevert struct {
	rel   *hostlease.Relaxation
	until time.Time
	line  bool
	// id is the relaxation the reverted line names when rel is nil: one a
	// run journaled, whose deadline this agent does not know.
	id string
}

// lineID is the relaxation the reverted line of p names.
func (p pendingRevert) lineID() string {
	if p.rel != nil {
		return p.rel.ID
	}
	return p.id
}

// releaseBudget bounds how long release waits for the reverts, so an
// enforcer that does not answer cannot hold an exiting agent. With
// finalSendBudget it stays under the five seconds brig logout waits for the
// agent's lock. A variable so the tests can shorten it.
var releaseBudget = 2 * time.Second

// step brings each sandbox in running to the relaxation the kept lease holds
// at now. running maps each live sandbox of this deployment to the policy
// scope its journaled boot ran under (see sandboxView.RunningScopes). A swap
// or a revert that fails for a reason that may pass is logged and tried again
// at the next step, and sends nothing; a line goes only for a call that
// returned nil.
//
// A relaxation is swapped only into a sandbox that booted under the lease's
// policy. One that booted under no lease policy, or under a local policy, or
// another scope, never ran this base, and an applied line for it would tell
// the deployment otherwise. The revision need not match: the relaxed egress
// is a whole egress section, and a revert puts back the sandbox's own boot
// policy.
func (x *relaxer) step(now time.Time, rec hostlease.HostRecord, running map[string]string) {
	if x.applied == nil {
		x.applied, x.refused, x.foreign = map[string]*hostlease.Relaxation{}, map[string]bool{}, map[string]bool{}
		x.unreverted, x.settled = map[string]pendingRevert{}, map[string]journaledRelaxation{}
		x.revertFailed = map[string]string{}
	}
	for name, cur := range x.applied {
		if _, ok := running[name]; ok {
			continue
		}
		delete(x.applied, name)
		// A sandbox leaves running when it stops, and also when a run
		// attaches to it for another deployment. That one is still up with
		// the relaxation this agent put in force, and no agent of this
		// deployment would end it early, so it is put back below, and asked
		// again until that is done. A sandbox that is gone answers with an
		// error CannotSwap matches and is dropped.
		if cur.Active(now) {
			x.unreverted[name] = pendingRevert{rel: cur, line: true}
		}
	}
	for name := range x.refused {
		if _, ok := running[name]; !ok {
			delete(x.refused, name)
		}
	}
	for name := range x.foreign {
		if _, ok := running[name]; !ok {
			delete(x.foreign, name)
		}
	}
	for name := range x.settled {
		if _, ok := running[name]; !ok {
			delete(x.settled, name)
		}
	}
	var journaled map[string]journaledRelaxation
	if x.journaled != nil {
		journaled = x.journaled()
	}
	kept, err := x.leases.Verified(rec, now)
	if err != nil {
		// No lease to act on. What is in force stays; the gate decides what
		// an unverifiable lease means for the agent.
		return
	}
	want := kept.ActiveRelaxation(now)
	// The kept relaxation ended or changed early. A run may have swapped it
	// into a sandbox this agent has not seen yet; that sandbox is put back too.
	endedEarly := x.last.Active(now) && !x.last.Same(want)
	ended := x.last
	// The first step of an agent knows nothing of what an earlier agent put
	// in force: one that died, and whose relaxation ended early while no
	// agent ran, left the sandboxes relaxed until not_after. With nothing to
	// want, every running sandbox is put back once.
	if !x.stepped && want == nil {
		endedEarly = true
	}
	x.stepped = true
	x.last = want

	for name, p := range x.unreverted {
		switch scope, ok := running[name]; {
		case ok && want != nil && scope == kept.Policy.Scope:
			// The loop below puts the relaxation in force now on it.
			delete(x.unreverted, name)
		case !p.within(now):
			// Past its not_after, or past the longest swap an enforcer
			// holds: the enforcer put the base back itself.
			delete(x.unreverted, name)
			delete(x.revertFailed, name)
			x.logf("stopped asking to put the base back on %s: its enforcer has put the base back by now", name)
		default:
			x.putBack(now, name, p)
		}
	}

	for name, scope := range running {
		cur := x.applied[name]
		// The scope gates only a swap in. A relaxation this agent applied
		// is ended whatever scope the lease has moved to: checked after the
		// scope, a lease of another scope with a relaxation of its own left
		// the old one in force until not_after, and no reverted line went.
		inScope := want != nil && scope == kept.Policy.Scope
		// A relaxation a run journaled for this boot that is not the one the
		// lease holds in force now, and that this agent has not taken over.
		// It is checked every step, not only when the lease loses it: a run
		// that journaled after this agent read its view was missed by the
		// step that saw the relaxation end, and would keep it until
		// not_after.
		j, ran := journaled[name]
		stale := ran && (want == nil || j.ID != want.ID) && x.settled[name] != j
		switch {
		case x.refused[name]:
		case inScope && !cur.Same(want):
			if x.swap(now, name, want) && ran {
				x.settled[name] = j
			}
		case inScope:
		case cur != nil && cur.Active(now):
			if x.revert(now, name, cur) && ran {
				x.settled[name] = j
			}
		case cur != nil:
			// Past its not_after: the enforcer put the base back itself.
			delete(x.applied, name)
			delete(x.revertFailed, name)
		case stale:
			// Put back, and a reverted line names the relaxation: the run's
			// line told the deployment of it. A sandbox whose swap failed
			// holds the base already, and the revert leaves it so. A
			// failure that may pass is asked again until the longest swap
			// an enforcer holds is past.
			x.settled[name] = j
			x.putBack(now, name, pendingRevert{id: j.ID, until: now.Add(egress.MaxSwapSpan), line: true})
		case want != nil:
			if !x.foreign[name] {
				x.foreign[name] = true
				x.logf("not relaxing %s: it did not boot under the lease policy %s", name, nofireauth.CleanLine(kept.Policy.Scope))
			}
		case endedEarly:
			// Not applied by this agent, so no applied line went for it, and
			// no reverted line goes either. A sandbox with no swap in force
			// is put back to what it already has. A failure that may pass is
			// asked again at the next step: endedEarly is not set then, and
			// the sandbox would otherwise keep the relaxation until not_after.
			x.putBack(now, name, pendingRevert{rel: ended, until: now.Add(egress.MaxSwapSpan)})
		}
	}
}

// putBack reverts a sandbox whose relaxation this agent does not hold in
// applied. A failure that may pass keeps it in unreverted, and the next step
// asks again; one that CannotSwap matches is logged and not asked again.
func (x *relaxer) putBack(now time.Time, name string, p pendingRevert) {
	err := hostlease.RevertRelaxation(x.rt, name)
	switch {
	case err == nil:
		delete(x.unreverted, name)
		delete(x.revertFailed, name)
		if p.line {
			x.line(now, p.lineID(), name, relaxReverted)
		}
	case hostlease.CannotSwap(err):
		delete(x.unreverted, name)
		delete(x.revertFailed, name)
		x.logf("could not put the base back on %s: %s; not asking again", name, cleanReason(err))
	default:
		x.unreverted[name] = p
		if x.failedAgain(name, err) {
			x.logf("could not put the base back on %s: %s; trying again", name, cleanReason(err))
		}
	}
}

// failedAgain records that the revert of name failed with err, and reports
// whether to log it: on the first failure, and when the reason changed.
func (x *relaxer) failedAgain(name string, err error) bool {
	reason := cleanReason(err)
	if last, ok := x.revertFailed[name]; ok && last == reason {
		return false
	}
	x.revertFailed[name] = reason
	return true
}

// keepOurs has release leave the egress of the sandboxes in running, which
// are this deployment's, for an agent that exits with another one to follow
// it. See routeEnder.keepOurs for why the others are not left.
func (x *relaxer) keepOurs(running map[string]string) { x.ours = running }

// release puts the base back on each sandbox this agent relaxed whose
// relaxation is still before its not_after, and on each sandbox in
// unreverted while it is inside its retry bound: one that left the running
// set while relaxed, whose journaled relaxation the lease no longer holds, or
// that an earlier agent may have left relaxed. The last owes no reverted
// line, and is put back all the same: this agent is the only one that knows
// to ask if the sandbox has moved. It is for an agent that exits
// because the host was logged out, failed its gate, or was refused or
// revoked: what this agent put in force is known only to it, and no agent is
// left to end it early. It is best effort and waits at most releaseBudget; a
// sandbox it could not put back keeps the relaxation until its enforcer ends
// it at not_after. After keepOurs it leaves the sandboxes of this deployment.
// It returns how many reverted lines it wrote.
func (x *relaxer) release(now time.Time) (written int) {
	type result struct {
		name string
		id   string
		// ends is when the enforcer ends the relaxation, as the log says it.
		ends string
		// pending is set for an entry of unreverted, unset for one of
		// applied.
		pending bool
		// line is whether a reverted line is owed.
		line bool
		err  error
	}
	left := func(name string) bool { _, ok := x.ours[name]; return ok }
	var todo []result
	for name, cur := range x.applied {
		if cur.Active(now) && !left(name) {
			todo = append(todo, result{name: name, id: cur.ID, ends: cur.NotAfter.Format(time.RFC3339), line: true})
		}
	}
	for name, p := range x.unreverted {
		if _, dup := x.applied[name]; dup || left(name) || !p.within(now) {
			continue
		}
		ends := "not_after"
		if p.rel != nil {
			ends = p.rel.NotAfter.Format(time.RFC3339)
		}
		todo = append(todo, result{name: name, id: p.lineID(), ends: ends, pending: true, line: p.line})
	}
	// One at a time: sandboxes on hull's shared network share one gateway.
	// The channel holds every result, so the goroutine ends even after a
	// timeout.
	results := make(chan result, len(todo))
	go func() {
		for _, r := range todo {
			r.err = hostlease.RevertRelaxation(x.rt, r.name)
			results <- r
		}
	}()
	n := len(todo)
	timeout := time.NewTimer(releaseBudget)
	defer timeout.Stop()
	for ; n > 0; n-- {
		select {
		case r := <-results:
			if r.err != nil {
				x.logf("could not end the relaxation of %s on exit: %s; its enforcer ends it at %s",
					r.name, cleanReason(r.err), r.ends)
				continue
			}
			if r.pending {
				delete(x.unreverted, r.name)
			} else {
				delete(x.applied, r.name)
			}
			if r.line {
				x.line(now, r.id, r.name, relaxReverted)
				written++
			}
		case <-timeout.C:
			x.logf("gave up ending %d relaxations on exit after %s; their enforcers end them at not_after", n, releaseBudget)
			return written
		}
	}
	return written
}

// within reports whether p is still inside its retry bound at now: before
// the not_after of its relaxation, or, with that not known, before until.
func (p pendingRevert) within(now time.Time) bool {
	if p.rel != nil {
		return p.rel.Active(now)
	}
	return now.Before(p.until)
}

// pending reports whether a revert is still being asked again inside its
// retry bound. The agent does not exit for being idle while one is: a
// sandbox that left the running set while relaxed would otherwise keep the
// relaxation until not_after with no agent to put the base back.
func (x *relaxer) pending(now time.Time) bool {
	for _, p := range x.unreverted {
		if p.within(now) {
			return true
		}
	}
	return false
}

// swap puts want in force on name, and reports whether it took.
func (x *relaxer) swap(now time.Time, name string, want *hostlease.Relaxation) bool {
	err := hostlease.SwapRelaxation(x.rt, name, want)
	switch {
	case err == nil:
		x.applied[name] = want
		x.line(now, want.ID, name, relaxApplied)
		return true
	case hostlease.CannotSwap(err):
		x.refused[name] = true
		x.logf("not relaxing %s: %s; it stays on the base policy", name, cleanReason(err))
	default:
		x.logf("could not relax %s: %s; trying again", name, cleanReason(err))
	}
	return false
}

// revert puts the base back on name, which holds cur, and reports whether it
// took or cannot take.
func (x *relaxer) revert(now time.Time, name string, cur *hostlease.Relaxation) bool {
	err := hostlease.RevertRelaxation(x.rt, name)
	if hostlease.CannotSwap(err) {
		// Asking again will not help: a sandbox whose resolver is gone was
		// asked every step until not_after. Its enforcer's own deadline ends
		// the relaxation, so it is logged once and not asked again while it
		// runs. No reverted line goes, as nothing was reverted.
		delete(x.applied, name)
		delete(x.revertFailed, name)
		x.refused[name] = true
		x.logf("could not end the relaxation of %s: %s; its enforcer ends it at %s",
			name, cleanReason(err), cur.NotAfter.Format(time.RFC3339))
		return true
	}
	if err != nil {
		if x.failedAgain(name, err) {
			x.logf("could not end the relaxation of %s: %s; trying again, and its enforcer ends it at %s",
				name, cleanReason(err), cur.NotAfter.Format(time.RFC3339))
		}
		return false
	}
	delete(x.applied, name)
	delete(x.revertFailed, name)
	x.line(now, cur.ID, name, relaxReverted)
	return true
}

// line appends one relaxation line to the journal the relaxation source
// sends, so it goes through the batching, the signing and the back-off every
// host line goes through.
func (x *relaxer) line(now time.Time, id, sandbox, state string) {
	b, err := json.Marshal(RelaxationLine{V: 1, RelaxationID: id, Sandbox: sandbox, State: state,
		At: now.UTC().Format(time.RFC3339)})
	if err == nil {
		err = hostlease.AppendLine(x.journal, b)
	}
	if err != nil {
		x.logf("could not write the relaxation journal: %v", err)
	}
}

// relaxationSource sends each line of the deployment's relaxation journal as
// one relaxation event, the line as written. The journal is the deployment's
// own file, so it needs no deployment filter.
func relaxationSource(stateDir, deployment string) controlroom.Source {
	name := filepath.Base(hostlease.ReportFilesFor(stateDir, deployment).Relaxations)
	return controlroom.Source{
		Kind: KindRelaxation, Root: stateDir, Dir: hostlease.HostDirName,
		Match: func(n string) (string, bool) { return "", n == name },
		Parse: func(line, _, _ string) (controlroom.Event, bool) {
			var l RelaxationLine
			if json.Unmarshal([]byte(line), &l) != nil || !controlroom.ValidName(l.Sandbox) {
				return controlroom.Event{}, false
			}
			return controlroom.Event{Kind: KindRelaxation, Sandbox: l.Sandbox, Line: line}, true
		},
	}
}
