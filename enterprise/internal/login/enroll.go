// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/wrap"
)

var (
	// openHostStore opens the keychain service that holds host records; tests
	// replace it.
	openHostStore = hostlease.OpenStore
	// hostDeps is what enrollment reads from the host; tests replace it.
	// forgetLeases deletes the stored lease and floors of a deployment; tests
	// replace it, so none of them reads the state directory of whoever runs them.
	forgetLeases = hostlease.ForgetLeases
	// hostStateDir is brig's state directory, where the reporting agent's stop
	// marker lives; tests replace it, so none of them writes the state directory
	// of whoever runs them.
	hostStateDir = wrap.StateDir
	hostDeps     = func() hostlease.Deps {
		return hostlease.Deps{Hostname: hostlease.HostName, Version: buildinfo.Read().Version}
	}
	// containAnswer reads the answer to the contain question; ok is false with
	// no terminal to ask on. Tests replace it.
	containAnswer = func() (line string, ok bool) {
		if !isTerminal() {
			return "", false
		}
		line, _ = cli.ReadAnswer(os.Stdin)
		return line, true
	}
)

// containQuestion is asked at login when the deployment grants contain or
// introspect. Introspection installs a warden that holds and kills sandboxes,
// so the one answer covers both.
const containQuestion = "Your organization can stop sandboxes on this host, revoke their credentials, and watch them with an introspection warden. Accept? [y/N] "

// enrollHost enrolls this host with d after a successful sign-in and keeps the
// record. trust is the SSL_CERT_FILE and SSL_CERT_DIR the person accepted at
// this login, which the record keeps so the reporting agent never reads the
// sign-in to learn them. It never fails the login: every outcome is one line on
// out, and the sign-in stays whatever the server answers, so a server without
// the route does not break brig login. No line holds the token or the host key.
// It reports whether a run can ask d for a lease afterwards: this login enrolled
// the host, or it failed and an earlier usable record is still there.
func enrollHost(ctx context.Context, out io.Writer, d nofireauth.Deployment, token string, trust map[string]string) bool {
	// The reason is a whole message, not one server string: a server string in
	// it was cut on its own already, and the cap of one would cut Brig's own
	// words, such as the advice to revoke a connector that holds the host name.
	skip := func(why string) {
		fmt.Fprintf(out, "Host enrollment skipped: %s. You are still signed in.\n", nofireauth.CleanMessage(why))
	}
	store, err := openHostStore()
	if err != nil {
		skip("the host record needs a keychain: " + err.Error())
		return false
	}
	// brig host enroll made a managed host's record with a one-time token.
	// An enrollment over it would turn the host into a laptop that nobody
	// asked for, so it is left alone, before any request.
	keptManaged := func() {
		skip(fmt.Sprintf("this host is enrolled with %s as a managed host, and brig login does not replace that record. brig host status %s shows it, and brig host leave %s removes it", d, d, d))
	}
	switch managed, err := managedRecord(store, d); {
	case err != nil:
		// A record that cannot be read may be a managed host's. The save
		// would refuse it after the request anyway, so none is sent.
		skip(fmt.Sprintf("cannot read the host record for %s, so brig login did not enroll this host: %s", d, err))
		return false
	case managed:
		keptManaged()
		return false
	}
	rec, err := hostlease.Enroll(ctx, hostDeps(), d, token)
	switch {
	case errors.Is(err, hostlease.ErrRevoked):
		// A revoked enrollment leaves a marker, not a gap: with no record the
		// next run would start as if this host were not enrolled. A managed
		// record saved while the request was out is not this sign-in's to mark.
		merr := hostlease.MarkSignInRevoked(store, d.String(), time.Now())
		var kerr *hostlease.KindError
		switch {
		case errors.As(merr, &kerr):
			keptManaged()
			return false
		case merr != nil:
			fmt.Fprintf(out, "Cannot record the revocation for %s: %s\n", d, nofireauth.CleanLine(merr.Error()))
		}
		fmt.Fprintf(out, "%s revoked this machine's enrollment, so this host does not report to it. You are still signed in, but a run on this host will not start until it is restored. Ask an administrator of %s to restore it.\n", d, d)
		return false
	case errors.Is(err, hostlease.ErrContained):
		// No marker: a release lifts the containment, and the deployment
		// renewed the host key while refusing, so a new login is the way back.
		fmt.Fprintf(out, "%s contained this host, so it was not enrolled. You are still signed in. An administrator of %s can release it; then run brig login %s again.\n", d, d, d)
		return false
	case errors.Is(err, hostlease.ErrKeyOff):
		// No marker: nothing is revoked, and after a reinstate the next login
		// enrolls the host with the new signing key it mints.
		fmt.Fprintf(out, "%s turned this host's key off, so it was not enrolled. You are still signed in. Ask an owner or an administrator of %s to reinstate this host, then run brig login %s again.\n", d, d, d)
		return false
	case errors.Is(err, hostlease.ErrSignInInvalid):
		skip(d.String() + " did not accept the new sign-in for host enrollment")
		return usableRecord(store, d)
	case err != nil:
		skip(err.Error())
		return usableRecord(store, d)
	}
	// The trust store the person accepted is kept with the record, so the agent
	// can refuse to report when the environment's trust store is not this one.
	if len(trust) > 0 {
		rec.Trust = trust
	}
	// The deployment may grant contain in its answer or in the first lease. The
	// person is asked before the record is stored, so no agent takes a command
	// on a host whose person was not asked. Each login asks again, so an answer
	// can be changed.
	first, haveLease := firstLease(ctx, rec, token)
	if offersContain(rec.Offered) || (haveLease && (first.Grants(hostlease.CapabilityContain) || first.Grants(hostlease.CapabilityIntrospect))) {
		rec.Contain = askContain(out, d)
	}
	if err := store.Save(rec); err != nil {
		// brig host enroll saved a managed record since the check above.
		var kerr *hostlease.KindError
		if errors.As(err, &kerr) {
			keptManaged()
			return false
		}
		if errors.Is(err, hostlease.ErrSigningKeyChanged) {
			// The record that stays pins the old key, so no new lease verifies
			// against it and a run would be refused.
			fmt.Fprintf(out, "The server's signing key changed, so the host record for %s was kept as it was. To trust the new key, run brig logout %s, then brig login %s.\n", d, d, d)
			return false
		}
		skip("cannot keep the host record: " + err.Error())
		return usableRecord(store, d)
	}
	// An agent still running with the host key this enrollment replaced would
	// be refused with it and write the stop marker after this login cleared
	// it, leaving the host silent until the next login. It is stopped before
	// the marker is cleared; one slower than the wait sees the record changed
	// and exits without the marker.
	stopRunningAgent(d)
	// A fresh enrollment clears an earlier refusal, so the reporting agent may
	// start again. The stop marker is non-secret state beside the lease files.
	if dir, err := hostStateDir(); err == nil {
		if err := hostlease.RemoveStopMarker(dir, d.String()); err != nil {
			fmt.Fprintf(out, "Could not clear the reporting stop marker for %s: %s\n", d, nofireauth.CleanLine(err.Error()))
		}
		// A fresh enrollment also shows the reporting notice again on the next run.
		_ = hostlease.RemoveAnnounced(dir, d.String())
		// The first lease is kept, so the agent knows what it may do before the
		// next run fetches one. A failure only means that run fetches it.
		if haveLease {
			_ = hostlease.NewLeaseStore(dir).Accept(d.String(), first)
		}
	}
	fmt.Fprintf(out, "Host %s now reports to %s.\n", nofireauth.CleanLine(rec.Host), d)
	return true
}

// usableRecord reports whether store holds a record for d that a run can ask
// for a lease with. A revoked record and a managed host's give a run none, and
// one that cannot be read is not counted on.
func usableRecord(store hostlease.Store, d nofireauth.Deployment) bool {
	rec, err := store.Load(d.String())
	return err == nil && !rec.Revoked && !rec.Managed
}

// offersContain reports whether the enrollment answer offered contain or
// introspect, the two capabilities the contain question covers.
func offersContain(offered []string) bool {
	return slices.Contains(offered, hostlease.CapabilityContain) || slices.Contains(offered, hostlease.CapabilityIntrospect)
}

// askContain asks the person whether the deployment may contain this host's
// sandboxes. Only yes accepts. An empty line declines, as anything else and
// no terminal to ask on do: consent to having sandboxes stopped by someone
// else is given, not taken from a key pressed to get past the question.
func askContain(out io.Writer, d nofireauth.Deployment) string {
	fmt.Fprint(out, containQuestion)
	line, ok := containAnswer()
	if !ok {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "There is no terminal to answer on, so this is declined. Run brig login %s from a terminal to accept.\n", d)
		return hostlease.ContainDeclined
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return hostlease.ContainAccepted
	}
	fmt.Fprintf(out, "Declined: %s cannot stop sandboxes on this host, revoke their credentials or install introspection. brig login %s asks again.\n", d, d)
	return hostlease.ContainDeclined
}

// firstLease fetches and verifies the host's first lease after enrollment. ok
// is false when there is none to use: the deployment did not answer, or the
// lease did not verify against the record just made.
func firstLease(ctx context.Context, rec hostlease.HostRecord, token string) (hostlease.Lease, bool) {
	l, err := hostlease.FetchLease(ctx, hostDeps(), rec, token)
	if err != nil {
		return hostlease.Lease{}, false
	}
	var floors hostlease.Floors
	var issued hostlease.FloorIssued
	if dir, err := hostStateDir(); err == nil {
		ls := hostlease.NewLeaseStore(dir)
		floors, issued = ls.Floors(rec.Deployment), ls.FloorIssued(rec.Deployment)
	}
	now := time.Now()
	l, err = hostlease.VerifyLease(rec, l.Statement, l.Signature, l.KeyID, now, floors, issued)
	if err != nil || l.Expired(now) {
		return hostlease.Lease{}, false
	}
	return l, true
}

// stopLoggedOut is the reason of the stop marker brig logout writes.
const stopLoggedOut = "logged out"

// clearLoggedOut removes a stop marker that brig logout wrote. It writes one
// when it cannot read the host record, and a record that then turns out to be
// a managed host's is not stopped by a logout. A marker with another reason
// stays.
func clearLoggedOut(d nofireauth.Deployment) {
	dir, err := hostStateDir()
	if err != nil {
		return
	}
	if reason, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped && reason == stopLoggedOut {
		_ = hostlease.RemoveStopMarker(dir, d.String())
	}
}

// stopAgent ends a running reporting agent for d: it writes the stop marker, so
// no run starts one, and waits briefly for the lock to free. A marker that
// cannot be written is one line; the agent also stops on its own when the
// record goes.
func stopAgent(out io.Writer, d nofireauth.Deployment) {
	dir, err := hostStateDir()
	if err != nil {
		return
	}
	stopping, err := hostlease.StopAgent(dir, d.String(), stopLoggedOut)
	reportStop(out, d, stopping, err)
}

// reportStop says what stopping the reporting agent for d left undone.
func reportStop(out io.Writer, d nofireauth.Deployment, stopping bool, err error) {
	switch {
	case err != nil:
		fmt.Fprintf(out, "Could not write the reporting stop marker for %s: %s\n", d, nofireauth.CleanLine(err.Error()))
	case stopping:
		fmt.Fprintf(out, "The reporting agent for %s is still stopping; it will exit shortly.\n", d)
	}
}

// stopRunningAgent ends a reporting agent for d that is running, if one is,
// before a new enrollment: it writes the stop marker, waits briefly for the
// agent's lock, and leaves the marker for the enrollment to clear. With no
// agent running it writes nothing.
func stopRunningAgent(d nofireauth.Deployment) {
	dir, err := hostStateDir()
	if err != nil || !hostlease.LockHeld(dir, d.String()) {
		return
	}
	if hostlease.WriteStopMarker(dir, d.String(), hostlease.StopEnrolledAgain, time.Now()) == nil {
		hostlease.WaitForUnlock(dir, d.String(), hostlease.AgentStopWait)
	}
}

// forgetHost stops the reporting agent of d, then deletes its stored lease and
// its host record from store, the one the caller read the record from. A
// record that is not there is fine, and a nil store is a host with no
// keychain, which holds none. The store is not opened again: a remote store
// can fail the second open, and that failure is not a record that is gone.
func forgetHost(out io.Writer, d nofireauth.Deployment, store hostlease.Store) {
	dir, err := hostStateDir()
	if err != nil {
		dir = ""
	}
	f := hostlease.Forget(dir, d.String(), stopLoggedOut, forgetLeases, func() error {
		if store == nil {
			return nil
		}
		return store.Delete(d.String())
	})
	reportStop(out, d, f.Stopping, f.MarkerErr)
	if f.LeasesErr != nil {
		fmt.Fprintf(out, "Cannot remove the stored lease for %s: %s. Delete the files of its deployment from the host directory of brig's state directory yourself.\n", d, nofireauth.CleanLine(f.LeasesErr.Error()))
	}
	if f.RecordErr != nil {
		fmt.Fprintf(out, "Cannot remove the host record for %s from the keychain: %s. Delete the \"brig host\" item for it yourself.\n", d, nofireauth.CleanLine(f.RecordErr.Error()))
	}
}

// managedRecord reports whether store holds a managed host's record for d. A
// record that is not there is not one. Any other error is returned, a damaged
// record or a store that failed (see hostlease.StoreFailed): a record that
// cannot be read may be a managed host's, and is not one to delete or enroll
// over.
func managedRecord(store hostlease.Store, d nofireauth.Deployment) (bool, error) {
	rec, err := store.Load(d.String())
	switch {
	case errors.Is(err, hostlease.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return rec.Managed, nil
}
