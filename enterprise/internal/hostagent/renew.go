// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/recordings"
)

// The renewal back-off: the first retry after a failed renewal waits
// renewRetryMin, each next one twice as long, never more than renewRetryMax.
const (
	renewRetryMin = 30 * time.Second
	renewRetryMax = 10 * time.Minute
)

// leaseToken reads the sign-in the way a run reads it for its lease request,
// through recordings.LeaseToken, so the agent is no new place a token is read.
func leaseToken(deployment string) hostlease.TokenResult {
	d, err := nofireauth.ParseDeployment(deployment)
	if err != nil {
		return hostlease.TokenResult{}
	}
	tok, unaccepted, timedOut, expired, err := recordings.LeaseToken(d)
	return hostlease.TokenResult{Token: tok, Unaccepted: unaccepted, TimedOut: timedOut, Expired: expired, Err: err}
}

// relaxedRenew is the renewal cadence while the kept lease carries a
// relaxation in force or a relaxation filed on this host is pending, so an approval or
// an early end reaches the host within a minute.
const relaxedRenew = time.Minute

// renewer keeps the lease fresh while a sandbox is live. A run refuses to start
// once the kept lease has expired and no fresh one can be fetched, so a host
// that boots a sandbox and then works offline for longer than the lease would
// find its next run refused although the deployment was reachable for most of
// that time. Renewing at half the lifetime leaves the other half to ride out an
// outage. While a relaxation is in the kept lease or pending, it renews every
// relaxedRenew instead.
type renewer struct {
	deployment string
	stateDir   string
	leases     *hostlease.LeaseStore
	deps       hostlease.Deps
	// token reads the sign-in.
	token func() hostlease.TokenResult
	logf  func(string, ...any)

	// off is set once no usable sign-in was found: the agent has no terminal to
	// sign in from, so asking the keychain again each tick would only fill the
	// log. The next agent start tries again. A store that failed to answer is
	// not that, and backs off instead.
	off     bool
	backoff time.Duration
	nextTry time.Time
	// lastFetch is when the last renewal was answered with a lease, on the
	// host's wall clock, and fetched is the statement of that lease. A run can
	// have replaced the kept lease since, and lastFetch is not when the host
	// received that one.
	lastFetch time.Time
	fetched   []byte
}

// halfLife is when kept is renewed: midway between its receipt and its expiry,
// both read on the host's clock, as managedLeaser.halfLife has it. Counted from
// the server's IssuedAt with the host's clock ahead by more than half the
// lifetime, each fresh lease was already past its half life, and the renewer
// asked for another on every tick. A lease this renewer did not fetch has no
// known time of receipt, so IssuedAt stands in until the next renewal.
func (r *renewer) halfLife(kept hostlease.Lease) time.Time {
	from := kept.IssuedAt
	if !r.lastFetch.IsZero() && bytes.Equal(kept.Statement, r.fetched) {
		from = r.lastFetch
	}
	return from.Add(kept.ExpiresAt.Sub(from) / 2)
}

// step renews the kept lease when a sandbox is live and half its lifetime has
// passed, or a minute after the last renewal while a relaxation is in force or
// pending, unless a failed attempt set a later time to try again. It reports
// revoked when the deployment answered host_revoked; the caller stops.
func (r *renewer) step(ctx context.Context, now time.Time, rec hostlease.HostRecord, live bool) (revoked bool) {
	if r.off || !live || now.Before(r.nextTry) {
		return false
	}
	kept, err := r.leases.Verified(rec, now)
	if err != nil || kept.Expired(now) {
		// An expired or unverifiable lease is the gate's to act on: it stops the
		// agent at its next check, and a run fetches its own lease. Past the
		// expiry there is nothing left to keep alive.
		return false
	}
	half := r.halfLife(kept)
	pending, isPending := "", false
	if r.stateDir != "" {
		var aged bool
		pending, isPending, aged = hostlease.PendingRelaxationAt(r.stateDir, r.deployment, now)
		if aged {
			r.logf("forgot a relaxation request still pending %s after it was filed; renewing at half-life again",
				hostlease.RelaxMaxTTL)
		}
	}
	due := half
	// The relaxation in force, as the relaxer reads it: one past its
	// not_after, or beside a policy that binds nothing, has nothing left to
	// end early, and does not hold the minute cadence.
	if isPending || kept.ActiveRelaxation(now) != nil {
		due = minTime(half, r.lastFetch.Add(relaxedRenew))
	}
	if now.Before(due) {
		// Nothing is due yet. The lease is read again each step: a request
		// filed meanwhile, or a lease a run renewed with a relaxation, moves
		// the next renewal to a minute after the last.
		r.backoff = 0
		return false
	}

	tok := r.token()
	if tok.Token == "" && tok.Err == nil {
		r.off = true
		r.logf("not renewing the lease, which expires at %s: %s; a run or brig login fetches a fresh one",
			kept.ExpiresAt.UTC().Format(time.RFC3339), signInReason(tok))
		return false
	}
	var fresh hostlease.Lease
	if tok.Err != nil {
		// The store failed, such as a remote store that answered 5xx, so
		// whether the person is signed in is not known. It is no sign-out:
		// turned off on it, one transient failure stopped renewal until the
		// agent started again. It is retried on the back-off instead.
		err = errors.New(signInReason(tok))
	} else {
		fresh, err = hostlease.FetchLease(ctx, r.deps, rec, tok.Token)
		if err == nil {
			fresh, err = hostlease.VerifyLease(rec, fresh.Statement, fresh.Signature, fresh.KeyID, now, r.leases.Floors(r.deployment), r.leases.FloorIssued(r.deployment))
		}
		if err == nil {
			err = r.leases.Accept(r.deployment, fresh)
		}
	}
	switch {
	case err == nil:
		// Round strips the monotonic reading, which stands still while the
		// host sleeps, so a renewal that came due in a suspend is not late.
		r.backoff, r.nextTry, r.lastFetch, r.fetched = 0, time.Time{}, now.Round(0), fresh.Statement
		r.logf("renewed the lease until %s", fresh.ExpiresAt.UTC().Format(time.RFC3339))
		if isPending {
			r.settlePending(ctx, rec, tok.Token, pending, fresh)
		}
		return false
	case errors.Is(err, hostlease.ErrRevoked):
		return true
	case errors.Is(err, hostlease.ErrSignInInvalid):
		r.off = true
		r.logf("not renewing the lease: %v; a run or brig login fetches a fresh one", err)
		return false
	case errors.Is(err, hostlease.ErrKeyOff):
		// Retrying cannot help while the key is off; a run or brig login asks
		// the deployment again.
		r.off = true
		r.logf("not renewing the lease: %v; a run or brig login asks again", err)
		return false
	}
	if r.backoff == 0 {
		r.backoff = renewRetryMin
	} else {
		r.backoff = min(2*r.backoff, renewRetryMax)
	}
	r.nextTry = now.Add(r.backoff)
	r.logf("could not renew the lease: %s; trying again in %s", cleanReason(err), r.backoff)
	return false
}

// settlePending forgets the pending relaxation once it has reached the host
// or never will: the fresh lease carries it, or the deployment reports it in
// a terminal state, or does not know it. An approved relaxation the fresh
// lease does not carry yet is kept, so the next renewal is a minute on and
// not at half-life. Any other failure keeps it, and the next renewal asks
// again.
func (r *renewer) settlePending(ctx context.Context, rec hostlease.HostRecord, token, id string, fresh hostlease.Lease) {
	decided := fresh.Relaxation != nil && fresh.Relaxation.ID == id
	if !decided {
		got, err := hostlease.GetRelaxation(ctx, r.deps, rec, token, id)
		var re *hostlease.RelaxError
		switch {
		case err == nil:
			decided = hostlease.RelaxTerminal(got.State)
		case errors.As(err, &re) && re.Status == http.StatusNotFound:
			decided = true
		}
	}
	if decided {
		if err := hostlease.RemovePendingRelaxation(r.stateDir, r.deployment, id); err != nil {
			r.logf("could not forget the pending relaxation: %v", err)
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// signInReason says why a sign-in gave no token, in words fit for the log.
func signInReason(tok hostlease.TokenResult) string {
	switch {
	case tok.Err != nil:
		return "the sign-in could not be read from brig's secret store: " + cleanReason(tok.Err)
	case tok.Expired:
		return "the sign-in has expired"
	case tok.TimedOut:
		return "the keychain did not answer"
	case tok.Unaccepted != "":
		return "the trust store " + tok.Unaccepted + " in the environment was not the one accepted at login"
	}
	return "this host is not signed in"
}
