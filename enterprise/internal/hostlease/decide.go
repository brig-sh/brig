// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"fmt"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// Outcome is what a run start decides about the lease of the host.
type Outcome string

const (
	// NotEnrolled: no opinion. The run goes as the stock binary would, and
	// nothing is printed.
	NotEnrolled Outcome = "not_enrolled"
	// Current: a fresh lease verified. Its policy binds the run.
	Current Outcome = "current"
	// Cached: the server was unreachable and the stored lease verified and has
	// not expired. Its policy binds the run.
	Cached Outcome = "cached"
	// NoLease: the server was unreachable and no lease is stored. The run goes
	// under the local policies.
	NoLease Outcome = "no_lease"
	// Refused: the server answered that the host, the sign-in or the policy is
	// revoked, a fresh lease did not verify, or the only lease is expired. The
	// run does not start.
	Refused Outcome = "refused"
)

// Input is everything Decide reads.
type Input struct {
	// Record is the host record of the deployment, or nil when this host is
	// not enrolled with it, or the person is not signed in.
	Record *HostRecord
	// Fetched and FetchErr are the answer of FetchLease. FetchErr is nil for a
	// lease. A FetchErr that is not one of the server's refusals is an outage.
	Fetched  Lease
	FetchErr error
	// Stored is the last lease this host accepted from the deployment, or nil.
	Stored *Signed
	// Floors are the head_seq floors of the deployment, and FloorIssued the
	// issued_at kept beside each.
	Floors      Floors
	FloorIssued FloorIssued
	// CurrentMachineID is the machine id read now, or "" when it could not be
	// read, in which case only the lease's own machine check applies.
	CurrentMachineID string
	Now              time.Time
}

// Decision is the result of Decide.
type Decision struct {
	Outcome Outcome
	// Deployment is the deployment the decision was made for, carried into the
	// run journal. PolicySource sets it; Decide leaves it empty.
	Deployment string
	// Host is the enrolled host name of the record the decision read, carried
	// into a recording of the run. PolicySource sets it with Deployment.
	Host string
	// Lease is the verified lease the run is bound to: set for Current and
	// Cached.
	Lease *Lease
	// Save is true when Lease is a fresh one to keep, and its floor to raise.
	Save bool
	// Notice is the line to print at the normal level, "" for none.
	Notice string
	// Verbose is the line to print only at the verbose level, "" for none.
	Verbose string
	// Refusal is the message for the person when Outcome is Refused.
	Refusal string

	// record is the host record the decision read, set by PolicySource with
	// Deployment. A boot verifies the kept lease against it again before it
	// swaps a relaxation in.
	record *HostRecord
}

// Contain is the person's answer in the host record the decision read (see
// HostRecord.Contain), or "" for a decision made from no record. The decision
// carries it so that a caller after PolicySource does not read the keychain a
// second time: a locked one can hold each read for KeychainWait, and a record
// replaced in between would pair one enrollment's lease with another's consent.
func (d Decision) Contain() string {
	if d.record == nil {
		return ""
	}
	return d.record.Contain
}

// Decide is the decision at the start of a run. It reads no clock, disk or
// network. Its rules:
//
//   - no record: NotEnrolled
//   - a record marked revoked (see MarkRevoked): Refused, with no request sent
//   - the record is of another machine: Refused
//   - the record pinned ed25519, or no algorithm: Refused, whatever the
//     server or the stored lease holds, since no lease verifies with it
//   - a fetched lease: verified, then Current, or Refused when it does not
//     verify or is already expired. It never falls back to the stored lease,
//     whatever that holds.
//   - the server's refusals (revoked, contained, sign-in invalid, policy revoked,
//     unknown host, which is a 404 that carries the code unknown_host): Refused, whatever the stored lease holds
//   - any other fetch error, an outage: the stored lease, re-verified, is
//     Cached, or Refused when expired: a host that stays offline past its
//     lease could otherwise run for ever on rules the deployment may have
//     replaced. One that does not verify, or none, is NoLease. An outage
//     never stops a run that holds an unexpired lease. A 200 whose body is not a valid
//     lease (not JSON, missing a field, bad base64) is an outage too, decided
//     by FetchLease; only a lease that parses and then fails verification is
//     Refused.
func Decide(in Input) Decision {
	if in.Record == nil {
		return Decision{Outcome: NotEnrolled}
	}
	rec := *in.Record
	if rec.Revoked {
		return refuse("%s revoked this host, so this run did not start. Ask an administrator of %s to restore it, then run `brig login %s` again", rec.Deployment, rec.Deployment, rec.Deployment)
	}
	if in.CurrentMachineID != "" {
		if err := CheckMachine(rec.MachineID, in.CurrentMachineID); err != nil {
			return refuse("the host record for %s was made on another machine. Run `brig login %s` again on this one", rec.Deployment, rec.Deployment)
		}
	}
	// Checked before the fetch result: an outage would otherwise run such a
	// host on its local policies, when no lease can ever verify for it.
	if rec.Algorithm() != compsig.Algorithm {
		return refuse("the host record for %s is pinned to a signing algorithm this Brig does not accept, so this run did not start. Run `brig logout %s`, then `brig login %s`", rec.Deployment, rec.Deployment, rec.Deployment)
	}

	switch err := in.FetchErr; {
	case err == nil:
		l, verr := VerifyLease(rec, in.Fetched.Statement, in.Fetched.Signature, in.Fetched.KeyID, in.Now, in.Floors, in.FloorIssued)
		if verr != nil {
			if errors.Is(verr, ErrOlderLease) {
				return refuse("%s sent a lease older than one this host already accepted, so this run did not start. Ask an administrator of %s", rec.Deployment, rec.Deployment)
			}
			return refuse("the lease from %s did not verify (%s), so this run did not start. Run `brig login %s` again, or ask an administrator of %s", rec.Deployment, verr, rec.Deployment, rec.Deployment)
		}
		if l.Expired(in.Now) {
			// Signed, but already past its time, as when the server's clock or
			// this one is wrong. It is not a current lease, and no run starts
			// past a lease.
			return refuse("the lease from %s expired at %s, before it arrived, so this run did not start. Check this host's clock, then try again",
				rec.Deployment, l.ExpiresAt.Format(time.RFC3339))
		}
		return Decision{Outcome: Current, Lease: &l, Save: true}
	case errors.Is(err, ErrRevoked):
		return refuse("%s revoked this host, so this run did not start. Ask an administrator of %s to restore it", rec.Deployment, rec.Deployment)
	case errors.Is(err, ErrContained):
		// Not the revoked text: a containment is lifted by a release, and the
		// person should know whom to ask.
		return refuse("%s contained this host, so this run did not start. An administrator of %s can release it", rec.Deployment, rec.Deployment)
	case errors.Is(err, ErrKeyOff):
		// Not the revoked text either: a revoke is final, while a host whose
		// key is off comes back after a reinstate and a new login.
		return refuse("%s turned this host's key off, so this run did not start. Ask an owner or an administrator of %s to reinstate this host, then run `brig login %s` again", rec.Deployment, rec.Deployment, rec.Deployment)
	case errors.Is(err, ErrSignInInvalid):
		return refuse("%s no longer accepts your sign-in, so this run did not start. Run `brig login %s` again", rec.Deployment, rec.Deployment)
	case errors.Is(err, ErrPolicyRevoked):
		return refuse("the policy that applies to this host was revoked at %s, so this run did not start. Ask an administrator of %s", rec.Deployment, rec.Deployment)
	case errors.Is(err, ErrUnknownHost):
		return refuse("%s does not know this host any more, so this run did not start. Run `brig login %s` again", rec.Deployment, rec.Deployment)
	}

	// An outage, whatever its reason. A sign-in that cannot be used sent no
	// request, and the line says so instead of blaming the network.
	why := "the server could not be reached"
	if errors.Is(in.FetchErr, ErrSignInUnusable) {
		why = "your sign-in could not be used (run `brig login`)"
	}
	if in.Stored != nil {
		l, verr := VerifyLease(rec, in.Stored.Statement, in.Stored.Signature, in.Stored.KeyID, in.Now, in.Floors, in.FloorIssued)
		if verr == nil {
			if l.Expired(in.Now) {
				return refuse("%s", expiredRefusal(rec.Deployment, l, in.FetchErr))
			}
			return Decision{Outcome: Cached, Lease: &l, Verbose: fmt.Sprintf(
				"brig: %s, so this run uses the lease held until %s", why, l.ExpiresAt.Format(time.RFC3339))}
		}
	}
	return Decision{Outcome: NoLease, Notice: fmt.Sprintf(
		"brig: no lease is held for %s and %s, so this run uses your local policies", rec.Deployment, why)}
}

// expiredRefusal is the message of a run refused because the lease it holds
// has expired and no fresh one came. It names both ways out: a host that gets
// online fetches a fresh lease at the next run, and brig login replaces a
// sign-in that can no longer fetch one.
func expiredRefusal(deployment string, l Lease, fetchErr error) string {
	why := "a fresh one could not be fetched"
	if errors.Is(fetchErr, ErrSignInUnusable) {
		why = "your sign-in could not be used to fetch a fresh one"
	}
	return fmt.Sprintf("the lease for %s expired at %s and %s, so this run did not start. Get online, or run `brig login %s`, then try again",
		deployment, l.ExpiresAt.Format(time.RFC3339), why, deployment)
}

func refuse(format string, a ...any) Decision {
	return Decision{Outcome: Refused, Refusal: fmt.Sprintf(format, a...)}
}

// LeaseState is the word the run journal writes for a decision: current or
// none. A cached lease is current. A line an older build wrote may say
// out_of_lease, for a run it started on an expired lease; no run starts so
// now, since Decide refuses it, and the reporting agent sends the line as it
// was written.
func (d Decision) LeaseState() string {
	switch d.Outcome {
	case Current, Cached:
		return "current"
	}
	return "none"
}
