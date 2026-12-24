// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// KeychainWait bounds a read or a write of a host record, which a locked
// keychain can hold. Neither a run nor the reporting agent has a terminal to
// answer an unlock prompt here, so neither may wait on one.
const KeychainWait = 5 * time.Second

// LoadRecord reads the host record of deployment from the store open opens,
// within KeychainWait.
func LoadRecord(ctx context.Context, open func(context.Context) (Store, error), deployment string) (HostRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, KeychainWait)
	defer cancel()
	store, err := open(ctx)
	if err != nil {
		return HostRecord{}, err
	}
	return store.Load(deployment)
}

// KeepRevoked writes the revoked marker on the host record of deployment in the
// store open opens, within KeychainWait, after the deployment answered
// host_revoked, so the next run and brig host status know without asking.
func KeepRevoked(ctx context.Context, open func(context.Context) (Store, error), deployment string, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, KeychainWait)
	defer cancel()
	store, err := open(ctx)
	if err != nil {
		return err
	}
	return MarkRevoked(store, deployment, now)
}

// TokenResult is what the sign-in store says about a deployment: the access
// token, or why there is none.
type TokenResult struct {
	Token string
	// Expired says a sign-in is stored and has run out. TimedOut says the
	// keychain did not answer. Unaccepted names a trust-store variable that was
	// not accepted at sign-in. With none of them and no Token, the person is not
	// signed in.
	Expired, TimedOut bool
	Unaccepted        string
	// Err is a failure of the login store itself, such as a remote store that
	// answered 403: whether the person is signed in is not known. It holds no
	// token.
	Err error
}

// Runner makes the decision at the start of a run and keeps its result for the
// run journal. A zero field takes the default of the real host. It is safe for
// concurrent use.
type Runner struct {
	// Deps is what lease requests need from the host.
	Deps Deps
	// Deployment is the deployment the person is signed in to; the default is
	// the one brig login uses with no argument.
	Deployment func() (nofireauth.Deployment, error)
	// OpenStore opens the store of host records; the default is OpenStoreContext.
	OpenStore func(ctx context.Context) (Store, error)
	// Token reads the sign-in. It has no default: a Runner with no Token has no
	// sign-in, so every run is NotEnrolled.
	Token func(d nofireauth.Deployment) TokenResult
	// Leases is where leases and floors live; the default is DefaultLeaseStore.
	Leases func() (*LeaseStore, error)
	// StateDir is the state directory; the default is brig's.
	StateDir func() (string, error)
	// MachineID reads this machine's id; the default is MachineID.
	MachineID func() (string, error)
	// BootDigest is the image digest the sandbox booted, or ""; the default
	// reads brig's boot record. RecordRun reads it; RecordBoot is handed the
	// digest of the boot.
	BootDigest func(sandbox string) string
	// Runtime finds the runtime a relaxation is swapped in through; the
	// default is the one brig ls drives. It is asked only when the lease of
	// the run carries a relaxation in force.
	Runtime func() (any, error)
	// EndRoute ends a route a relaxation let a sandbox start with; the default
	// asks the credential broker of this host.
	EndRoute func(sandbox, route string) error
	// Now is the clock; the default is time.Now.
	Now func() time.Time
	// Out is where lines go; the default is os.Stderr.
	Out io.Writer

	mu   sync.Mutex
	last *Decision
	// booted is each sandbox RecordBoot was told this process booted.
	booted     map[string]bool
	journalErr sync.Once
	// elsewhere keeps the line about other enrollments to one per run.
	elsewhere sync.Once
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) out() io.Writer {
	if r.Out != nil {
		return r.Out
	}
	return os.Stderr
}

func (r *Runner) stateDir() (string, error) {
	if r.StateDir != nil {
		return r.StateDir()
	}
	return wrap.StateDir()
}

func (r *Runner) leases() (*LeaseStore, error) {
	if r.Leases != nil {
		return r.Leases()
	}
	return DefaultLeaseStore()
}

// Decision is the decision of the last PolicySource call, or nil before one.
func (r *Runner) Decision() *Decision {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func (r *Runner) remember(d Decision) {
	r.mu.Lock()
	r.last = &d
	r.mu.Unlock()
}

// MCPDeployment is the deployment the MCP servers of the last decision's lease
// policy sign in at: the one of the host record the lease was verified
// against. It reports false when that lease handed the run no MCP server, so a
// caller that supplies the credential of a lease's server has this deployment
// or none. It is never resolved again from the environment or a login: a
// lease that one deployment signed must not spend the person's sign-in to
// another.
func (r *Runner) MCPDeployment() (string, bool) {
	d := r.Decision()
	if d == nil || (d.Outcome != Current && d.Outcome != Cached) || d.Lease == nil {
		return "", false
	}
	p := d.Lease.Policy
	if p == nil || p.Empty || len(p.Document.Spec.MCP) == 0 || d.Deployment == "" {
		return "", false
	}
	return d.Deployment, true
}

// PolicySource is the wrap.PolicySource of an enrolled host. It asks the
// deployment for a lease, decides (see Decide) and hands the run the policy
// of the lease: a set with the document, the origin lease:<scope>@<revision>
// and the deployment of the host record the lease was verified against.
// The set owns the egress of the run when the document carries one, and each
// MCP preset the document names; the run's own policies stay for the rest,
// but for what a Brigfile asks the broker to reach under that egress (see
// wrap.PolicySource). It returns nil, with no error, when the host is not
// enrolled, when the lease carries no policy or one with nothing a host takes,
// and when an outage left no lease. It returns a *wrap.PolicyRefusal when the
// run must not start.
func (r *Runner) PolicySource(ctx context.Context, run wrap.PolicyRun) (*wrap.PolicySet, error) {
	out := r.out()
	// say prints one notice line at the normal level and above.
	say := func(format string, a ...any) {
		if run.Verbosity >= wrap.Normal {
			fmt.Fprintf(out, format+"\n", a...)
		}
	}
	in, ok := r.gather(ctx, run.Verbosity, say)
	if !ok {
		r.remember(Decision{Outcome: NotEnrolled})
		return nil, nil
	}
	d := Decide(in)
	// The deployment the run reports under, for the journal line, and the host
	// name a recording carries come from the record and not from Decide, which
	// reads only what it is given.
	d.Deployment, d.Host, d.record = in.Record.Deployment, in.Record.Host, in.Record
	if d.Outcome == Current && d.Save {
		r.keep(in.Record.Deployment, *d.Lease, say)
	}
	r.remember(d)

	if d.Notice != "" && run.Verbosity >= wrap.Normal {
		fmt.Fprintln(out, d.Notice)
	}
	if d.Verbose != "" && run.Verbosity >= wrap.Verbose {
		fmt.Fprintln(out, d.Verbose)
	}
	if d.Outcome == Refused {
		return nil, &wrap.PolicyRefusal{Message: d.Refusal}
	}
	if d.Lease == nil || d.Lease.Policy == nil {
		return nil, nil
	}
	p := d.Lease.Policy
	if len(p.Unenforced) > 0 && run.Verbosity >= wrap.Normal {
		// The scope and the key names come from the server.
		fmt.Fprintf(out, "brig: the policy %s has rules this build does not enforce on a host: %s\n",
			nofireauth.CleanLine(p.Origin()), nofireauth.CleanLine(strings.Join(p.Unenforced, ", ")))
	}
	if p.Empty {
		return nil, nil
	}
	// The set names the deployment of the host record the lease was verified
	// against, which MCPDeployment hands the credential hook for the lease's
	// servers. The origin is the scope and the revision, and another
	// deployment can publish the same ones: without the deployment on the
	// set, the approval of a target given under this enrollment would admit
	// the same lease from the next one. It comes from the record, so an
	// outage does not change it.
	return &wrap.PolicySet{Docs: []policy.Policy{p.Document}, Origins: []string{p.Origin()}, Deployment: d.Deployment,
		Relaxation: r.runRelaxation(d, say)}, nil
}

// gather reads what Decide needs. It reports false when the host is not
// enrolled with the deployment the person is signed in to, or the person is
// not signed in: no opinion, and no lease request. It tells say when the host
// record or the machine id could not be read, and when the host is enrolled
// with another deployment only. v is the verbosity of the run: a quiet one
// would drop that last line, so it does not look for other enrollments, which
// can wait on the keychain.
func (r *Runner) gather(ctx context.Context, v wrap.Verbosity, say func(format string, a ...any)) (Input, bool) {
	if r.Token == nil {
		return Input{}, false
	}
	dep := r.Deployment
	if dep == nil {
		dep = func() (nofireauth.Deployment, error) {
			d, _, err := nofireauth.ResolveDeployment("", os.Getenv(nofireauth.EnvURL))
			return d, err
		}
	}
	d, err := dep()
	if err != nil {
		return Input{}, false
	}
	rec, found, rerr := r.loadRecord(ctx, d)
	if !found && rerr == nil {
		if v >= wrap.Normal {
			r.elsewhere.Do(func() { r.sayEnrolledElsewhere(ctx, d, say) })
		}
		return Input{}, false
	}
	if found && rec.Managed {
		// No run serves a managed host yet, and its record holds no policy
		// for a run: a run started by hand goes exactly as on a host with no
		// record, and asks no server.
		return Input{}, false
	}
	tok := r.Token(d)
	if tok.Err != nil {
		// A failing store is not a sign-out, and the line names the store's
		// failure. The run then goes on exactly as for a read of the same
		// store that timed out, through Decide: a store that answered fast
		// with an error must not skip the revoked marker, the machine check
		// and the refusal of an expired lease, which a slow one still gets.
		say("brig: the sign-in for %s could not be read from brig's secret store (%s)",
			d, nofireauth.CleanLine(tok.Err.Error()))
	}
	signedIn := tok.Token != "" || tok.Expired || tok.TimedOut || tok.Unaccepted != "" || tok.Err != nil
	if rerr != nil {
		// Only a record that is not there means not enrolled. One that cannot
		// be read may hold the pinned key, so with no key there is no lease to
		// verify and no refusal to make: the run goes under the local
		// policies, and the person is told once. A person who is not signed in
		// has no lease either way, so this says nothing to them.
		if signedIn {
			say("brig: the host record for %s could not be read (%s), so this run uses your local policies",
				d, nofireauth.CleanLine(rerr.Error()))
		}
		return Input{}, false
	}
	if !signedIn {
		return Input{}, false
	}

	in := Input{Record: &rec, Now: r.now()}
	readID := r.MachineID
	if readID == nil {
		readID = MachineID
	}
	var merr error
	if in.CurrentMachineID, merr = readID(); merr != nil {
		// Only the lease's own machine check applies without it.
		say("brig: this machine's id could not be read (%s), so the lease is not checked against it",
			nofireauth.CleanLine(merr.Error()))
	}
	if ls, err := r.leases(); err == nil {
		in.Floors, in.FloorIssued = ls.Floors(rec.Deployment), ls.FloorIssued(rec.Deployment)
		if s, ok := ls.Load(rec.Deployment); ok {
			in.Stored = &s
		}
	}
	switch {
	case rec.Revoked:
		// The marker decides; nothing is asked of the server.
		in.FetchErr = ErrRevoked
	case tok.Token != "":
		in.Fetched, in.FetchErr = FetchLease(ctx, r.Deps, rec, tok.Token)
		// A contained host keeps no marker, though its answer is host_revoked
		// too: a release lifts it, and the next run must ask the server again
		// to learn that.
		if errors.Is(in.FetchErr, ErrRevoked) {
			r.markRevoked(ctx, rec.Deployment, say)
		}
	case tok.Expired:
		in.FetchErr = fmt.Errorf("%w (%w): the sign-in to %s has expired", ErrUnreachable, ErrSignInUnusable, d)
	default:
		in.FetchErr = fmt.Errorf("%w (%w): the sign-in to %s cannot be read or was not accepted", ErrUnreachable, ErrSignInUnusable, d)
	}
	return in, true
}

// loadRecord reads the host record of d. A record that is not there, or a host
// with no keychain, is found false with no error. Any other failure is the
// error: a locked or denied keychain, an unreadable record, one that names
// another deployment.
func (r *Runner) loadRecord(ctx context.Context, d nofireauth.Deployment) (rec HostRecord, found bool, err error) {
	rec, err = LoadRecord(ctx, r.openStore(), d.String())
	if errors.Is(err, ErrNoKeychain) || errors.Is(err, ErrNotFound) {
		return HostRecord{}, false, nil
	}
	return rec, err == nil, err
}

// sayEnrolledElsewhere prints one line when this host has no record for d and
// is enrolled with another deployment. Without it, a person who signed in to
// that one with a URL argument takes the run as under its lease. It only
// reports: the run never asks the other deployment, since BRIG_NOFIRE_URL and
// the default alone choose where a run sends a token.
func (r *Runner) sayEnrolledElsewhere(ctx context.Context, d nofireauth.Deployment, say func(format string, a ...any)) {
	others := r.enrolledElsewhere(ctx, d)
	if len(others) == 0 {
		return
	}
	say("brig: this host is not enrolled with %s, but it is enrolled with %s. This run asks for no lease and uses your local policies. %s selects the deployment",
		d, strings.Join(others, ", "), nofireauth.EnvURL)
}

// enrolledElsewhere is the deployments other than d whose lease a run on this
// host could ask for. The keychain names a host record by a hash, so the
// records cannot be listed by deployment: the kept leases name the candidates,
// and the host record of each one confirms it. An enrollment that never got a
// lease is therefore missed. A record a run would get no lease with, or would
// be refused with, is left out (HostRecord.Runnable). A failure to read leaves
// a deployment out, and all the reads share one KeychainWait, so a slow
// keychain does not hold the run once for each.
func (r *Runner) enrolledElsewhere(ctx context.Context, d nofireauth.Deployment) []string {
	ls, err := r.leases()
	if err != nil {
		return nil
	}
	readID := r.MachineID
	if readID == nil {
		readID = MachineID
	}
	mid, err := readID()
	if err != nil {
		mid = ""
	}
	ctx, cancel := context.WithTimeout(ctx, KeychainWait)
	defer cancel()
	var others []string
	for _, name := range ls.deployments() {
		other, err := nofireauth.ParseDeployment(name)
		if err != nil || other.String() == d.String() {
			continue
		}
		if rec, found, err := r.loadRecord(ctx, other); err == nil && found && rec.Runnable(mid) {
			others = append(others, nofireauth.CleanLine(rec.Deployment))
		}
	}
	return others
}

func (r *Runner) openStore() func(context.Context) (Store, error) {
	if r.OpenStore != nil {
		return r.OpenStore
	}
	return OpenStoreContext
}

// markRevoked keeps the revoked marker after the deployment answered
// host_revoked to a lease request, so that brig host status and the next run
// know the host is revoked without asking again. A failure is one line: this
// run is refused either way.
func (r *Runner) markRevoked(ctx context.Context, deployment string, say func(format string, a ...any)) {
	if err := KeepRevoked(ctx, r.openStore(), deployment, r.now()); err != nil {
		say("brig: could not keep the revoked marker for this host (%s)", nofireauth.CleanLine(err.Error()))
	}
}

// keep saves a fresh lease and raises its floor. A failure is one line: the run
// goes on, and the next outage finds an older lease or none.
func (r *Runner) keep(deployment string, l Lease, say func(format string, a ...any)) {
	ls, err := r.leases()
	if err == nil {
		err = ls.Accept(deployment, l)
	}
	if err != nil {
		say("brig: could not keep the lease for %s: %v", deployment, err)
	}
}

// bootDigest is the image digest the sandbox booted, from the seam or else
// from brig's boot record.
func (r *Runner) bootDigest(sandbox string) string {
	if r.BootDigest != nil {
		return r.BootDigest(sandbox)
	}
	return wrap.BootRecords()[sandbox].Image.Digest
}

// RunInfo names a run that started.
type RunInfo struct {
	Sandbox string
	// Ref is the agent, or agent@name, as the run names it.
	Ref string
}

// RecordBoot appends the line that binds a boot to the deployment of the last
// decision. The build's Booted hook calls it each time the run boots a
// sandbox, on any runtime, attached or not, and before the guest answers. The
// line carries the boot's booted_at, so a reporting agent takes the sandbox as
// this deployment's only while brig's boot record still holds that boot. The
// hook fires only for a boot this process made, so the line never binds a
// boot another run started.
func (r *Runner) RecordBoot(run wrap.BootedRun) {
	r.mu.Lock()
	if r.booted == nil {
		r.booted = map[string]bool{}
	}
	r.booted[run.Sandbox] = true
	r.mu.Unlock()
	r.record(run.Sandbox, run.Ref, run.Boot.Image.Digest, run.Boot.BootedAt, run.Boot.Relaxation)
}

// RecordManagedBoot appends the run journal line of a sandbox a managed
// host's agent booted for a create. The line is the one brig run writes, so
// the agent reads it back the same way. The agent makes no run decision: the
// sandbox runs under p, the entry the create named, in the managed lease l.
// A managed lease carries no relaxation, so none is looked up. Unlike
// RecordBoot it returns the write error: without the line the agent would
// not know the sandbox as this deployment's and would refuse a kill of it.
func RecordManagedBoot(stateDir string, now time.Time, deployment string, l ManagedLease, p ManagedPolicy, run wrap.BootedRun) error {
	e := NewJournalEntry(now, run.Sandbox, run.Ref, run.Boot.Image.Digest, Decision{
		Outcome: Current, Deployment: deployment, Lease: &Lease{
			ExpiresAt: l.ExpiresAt,
			Policy:    &LeasePolicy{Scope: p.Scope, Revision: p.Revision, Empty: p.Empty},
		}})
	e.BootedAt = FormatBootedAt(run.Boot.BootedAt)
	return AppendJournal(stateDir, e)
}

// RecordRun appends a line for a run about to attach to its sandbox. The line
// has no booted_at: the attach hook is asked as well for a run that found its
// sandbox up, booted earlier for another deployment or for none, and a line
// bound to that boot would hand it to this run's deployment. It binds nothing,
// so it keeps a claim this deployment already holds and ends one another
// deployment holds. It writes nothing for a sandbox this process booted:
// RecordBoot wrote that run's line.
func (r *Runner) RecordRun(run RunInfo) {
	r.mu.Lock()
	booted := r.booted[run.Sandbox]
	r.mu.Unlock()
	if booted {
		return
	}
	r.record(run.Sandbox, run.Ref, r.bootDigest(run.Sandbox), time.Time{}, nil)
}

// record appends the line of a run when the last decision let the run start,
// bound to the boot that started at bootedAt unless that is the zero time. A
// run on a host not enrolled with its deployment is recorded too, with that
// deployment, so the sandbox is no longer attributed to a deployment an
// earlier run of the same name was for: a reporting agent attributes a sandbox
// by the latest line that names it, and then only for the boot that line's
// booted_at binds. relaxed is what a relaxation let the boot have, or nil; its
// routes are live when this is called. It never fails the run: a write error
// is printed once.
func (r *Runner) record(sandbox, ref, digest string, bootedAt time.Time, relaxed *wrap.BootRelaxation) {
	d := r.Decision()
	if d == nil || d.Outcome == Refused {
		return
	}
	dir, err := r.stateDir()
	if err == nil && d.Outcome == NotEnrolled {
		// Only a host that has a journal records an unenrolled run: one that
		// never enrolled has no agent to mislead, and gets no host directory.
		if _, serr := os.Lstat(filepath.Join(dir, HostDirName, JournalName)); serr != nil {
			return
		}
	}
	if err == nil {
		var rel *Relaxation
		var rt any
		e := NewJournalEntry(r.now(), sandbox, ref, digest, *d)
		if !bootedAt.IsZero() {
			e.BootedAt = FormatBootedAt(bootedAt)
			// Only a boot this process made is relaxed. A run that attaches
			// binds nothing: its sandbox booted earlier, maybe under no lease
			// policy or another deployment's, and the agent never lists it as
			// this deployment's, so no early end, logout or revocation would
			// put its base back.
			rel, rt = r.relaxation(dir, sandbox, *d)
			if rel != nil {
				e.RelaxationID = rel.ID
			} else if relaxed != nil && len(relaxed.Routes) > 0 {
				// The sandbox has its routes though its egress is the base.
				e.RelaxationID = relaxed.ID
			}
		}
		err = AppendJournal(dir, e)
		// The line names the relaxation before the swap, so an agent that
		// reads it always knows the sandbox may hold it: one that read its
		// view before the line and then saw the relaxation end is told at
		// its next step, and reverts it. A line that could not be written
		// would leave the swap unknown to every agent, so there is no swap,
		// and settleRoutes ends the routes for the same reason.
		switch {
		case rel != nil && err != nil:
			fmt.Fprintf(r.out(), "brig: the relaxation %s was not applied to %s because the run journal could not be written, so it runs under the base policy\n",
				nofireauth.CleanLine(rel.ID), sandbox)
		case rel != nil:
			if r.swap(rt, sandbox, rel) {
				r.recheck(rt, sandbox, *d, rel)
			}
		}
	}
	if relaxed != nil && len(relaxed.Routes) > 0 {
		r.settleRoutes(sandbox, *d, *relaxed, err == nil)
	}
	if err != nil {
		r.journalErr.Do(func() {
			fmt.Fprintf(r.out(), "brig: could not write the run journal: %v\n", err)
		})
	}
}

// relaxation is the relaxation of the run's lease to put in force on its
// sandbox, and the runtime to swap it in through, or nil when there is none
// to put in force, having said why. record journals it, then swaps it (see
// swap). The sandbox booted under the base policy; the swap gives the
// enforcer the deadline, so the base comes back at not_after with no process
// of brig's alive.
//
// The lease of the decision was read before the image pull and the boot. A
// relaxation ended in that window is gone from the lease kept since, and the
// agent's one revert for the early end may already have run, so a swap made
// from the decision would stay until not_after. The kept lease is read again
// here, and only a relaxation it still holds under the same id is swapped in.
//
// Only the reporting agent ends a relaxation early, or puts the base back at
// logout. A lease that does not grant the report capability, or a stop marker
// that keeps the agent from starting, leaves no agent to do either, and the
// relaxation would hold until not_after whatever the deployment decides. The
// run stays on the base policy then.
//
// Each line says what this run did not apply. settleRoutes makes the same
// checks of the kept lease and the agent, so where one of them fails it ends
// the routes too, and the line names the whole run. It does not ask for the
// runtime, so where only that is missing the routes stay in force, and the
// line names the egress alone.
func (r *Runner) relaxation(stateDir, sandbox string, d Decision) (*Relaxation, any) {
	if d.Lease == nil || d.Lease.ActiveRelaxation(r.now()) == nil {
		return nil, nil
	}
	id := d.Lease.Relaxation.ID
	kept, ok := r.keptLease(d)
	var rel *Relaxation
	if ok {
		rel = kept.ActiveRelaxation(r.now())
	}
	if rel == nil || rel.ID != id {
		fmt.Fprintf(r.out(), "brig: the relaxation %s ended before %s booted, so it runs under the base policy\n",
			nofireauth.CleanLine(id), sandbox)
		return nil, nil
	}
	if !kept.Grants(CapabilityReport) {
		fmt.Fprintf(r.out(), "brig: the relaxation %s was not applied to %s because the lease does not grant the report capability, so no agent could end it early; it runs under the base policy\n",
			nofireauth.CleanLine(rel.ID), sandbox)
		return nil, nil
	}
	if reason, stopped := ReadStopMarker(stateDir, d.Deployment); stopped {
		fmt.Fprintf(r.out(), "brig: the relaxation %s was not applied to %s because the reporting agent is stopped (%s), so no agent could end it early; it runs under the base policy\n",
			nofireauth.CleanLine(rel.ID), sandbox, nofireauth.CleanLine(reason))
		return nil, nil
	}
	find := r.Runtime
	if find == nil {
		find = func() (any, error) { return runtime.Detect() }
	}
	// The runtime is found before the line is written, as finding it runs
	// its binary: the time between the line and the swap stays short.
	rt, err := find()
	if err != nil {
		fmt.Fprintf(r.out(), "brig: the relaxed egress of %s was not applied to %s by this run (%s)\n",
			nofireauth.CleanLine(rel.ID), sandbox, nofireauth.CleanLine(err.Error()))
		return nil, nil
	}
	return rel, rt
}

// swap puts rel in force on sandbox through rt, after its journal line was
// written. A runtime that cannot swap leaves the egress on the base policy and
// says so: a run never gets relaxed egress the host could not revert. The
// routes of rel do not need the swap and stay in force, so what is printed
// names the egress alone. The journal line then names a relaxation whose
// egress the sandbox does not hold, and the agent's revert of it puts back
// the base the sandbox already has.
func (r *Runner) swap(rt any, sandbox string, rel *Relaxation) bool {
	if err := SwapRelaxation(rt, sandbox, rel); err != nil {
		fmt.Fprintf(r.out(), "brig: the relaxed egress of %s was not applied to %s by this run (%s)\n",
			nofireauth.CleanLine(rel.ID), sandbox, nofireauth.CleanLine(err.Error()))
		return false
	}
	return true
}

// recheck reads the kept lease again once rel was swapped in on sandbox, and
// puts the base back when the lease no longer holds rel in force.
//
// The agent stores a renewed lease before it reverts what that lease ended,
// and it takes over the run's journaled relaxation when it reverts it, so it
// does not revert it again. A revert of the agent that fell between this
// run's journal line and its swap would leave the swap in force until
// not_after. Read after the swap, the kept lease is the one the agent stored
// before that revert, so the run sees the end and reverts the sandbox itself.
// A kept lease that cannot be read counts as one without rel.
func (r *Runner) recheck(rt any, sandbox string, d Decision, rel *Relaxation) {
	if kept, ok := r.keptLease(d); ok {
		if now := kept.ActiveRelaxation(r.now()); now != nil && now.ID == rel.ID {
			return
		}
	}
	if err := RevertRelaxation(rt, sandbox); err != nil {
		fmt.Fprintf(r.out(), "brig: the relaxation %s ended while it was applied to %s, and the base policy could not be put back (%s); its enforcer puts it back at %s\n",
			nofireauth.CleanLine(rel.ID), sandbox, nofireauth.CleanLine(err.Error()), rel.NotAfter.UTC().Format(time.RFC3339))
		return
	}
	fmt.Fprintf(r.out(), "brig: the relaxation %s ended while it was applied to %s, so it runs under the base policy\n",
		nofireauth.CleanLine(rel.ID), sandbox)
}

// keptLease is the lease kept for the deployment of d, verified against the
// record d read at now. It reports false when there is none or it does not
// verify.
func (r *Runner) keptLease(d Decision) (Lease, bool) {
	if d.record == nil {
		return Lease{}, false
	}
	ls, err := r.leases()
	if err != nil {
		return Lease{}, false
	}
	kept, err := ls.Verified(*d.record, r.now())
	return kept, err == nil
}
