// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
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
	tok, unaccepted, timedOut, expired := recordings.LeaseToken(d)
	return hostlease.TokenResult{Token: tok, Unaccepted: unaccepted, TimedOut: timedOut, Expired: expired}
}

// renewer keeps the lease fresh while a sandbox is live. A run refuses to start
// once the kept lease has expired and no fresh one can be fetched, so a host
// that boots a sandbox and then works offline for longer than the lease would
// find its next run refused although the deployment was reachable for most of
// that time. Renewing at half the lifetime leaves the other half to ride out an
// outage.
type renewer struct {
	deployment string
	leases     *hostlease.LeaseStore
	deps       hostlease.Deps
	// token reads the sign-in.
	token func() hostlease.TokenResult
	logf  func(string, ...any)

	// off is set once no usable sign-in was found: the agent has no terminal to
	// sign in from, so asking the keychain again each tick would only fill the
	// log. The next agent start tries again.
	off     bool
	backoff time.Duration
	nextTry time.Time
}

// step renews the kept lease when a sandbox is live and half its lifetime has
// passed, unless a failed attempt set a later time to try again. It reports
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
	half := kept.IssuedAt.Add(kept.ExpiresAt.Sub(kept.IssuedAt) / 2)
	if now.Before(half) {
		// Nothing is due before half the lifetime, so the lease is not read or
		// verified again until then. A lease a run renews meanwhile is found at
		// that time, and its own half is the next.
		r.backoff, r.nextTry = 0, half
		return false
	}

	tok := r.token()
	if tok.Token == "" {
		r.off = true
		r.logf("not renewing the lease, which expires at %s: %s; a run or brig login fetches a fresh one",
			kept.ExpiresAt.UTC().Format(time.RFC3339), signInReason(tok))
		return false
	}
	fresh, err := hostlease.FetchLease(ctx, r.deps, rec, tok.Token)
	if err == nil {
		fresh, err = hostlease.VerifyLease(rec, fresh.Statement, fresh.Signature, fresh.KeyID, now, r.leases.Floors(r.deployment))
	}
	if err == nil {
		err = r.leases.Accept(r.deployment, fresh)
	}
	switch {
	case err == nil:
		r.backoff, r.nextTry = 0, fresh.IssuedAt.Add(fresh.ExpiresAt.Sub(fresh.IssuedAt)/2)
		r.logf("renewed the lease until %s", fresh.ExpiresAt.UTC().Format(time.RFC3339))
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

// signInReason says why a sign-in gave no token, in words fit for the log.
func signInReason(tok hostlease.TokenResult) string {
	switch {
	case tok.Expired:
		return "the sign-in has expired"
	case tok.TimedOut:
		return "the keychain did not answer"
	case tok.Unaccepted != "":
		return "the trust store " + tok.Unaccepted + " in the environment was not the one accepted at login"
	}
	return "this host is not signed in"
}
