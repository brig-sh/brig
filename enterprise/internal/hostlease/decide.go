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
	// OutOfLease: the server was unreachable and the stored lease verified but
	// has expired. Its policy still binds the run, and the run is reported as
	// out of lease.
	OutOfLease Outcome = "out_of_lease"
	// NoLease: the server was unreachable and no lease is stored. The run goes
	// under the local policies.
	NoLease Outcome = "no_lease"
	// Refused: the server answered that the host, the sign-in or the policy is
	// revoked, or a fresh lease did not verify. The run does not start.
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
	// Floors are the head_seq floors of the deployment.
	Floors Floors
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
	// Lease is the verified lease the run is bound to: set for Current, Cached
	// and OutOfLease.
	Lease *Lease
	// Save is true when Lease is a fresh one to keep, and its floor to raise.
	Save bool
	// Notice is the line to print at the normal level, "" for none.
	Notice string
	// Verbose is the line to print only at the verbose level, "" for none.
	Verbose string
	// Refusal is the message for the person when Outcome is Refused.
	Refusal string
}

// Decide is the decision at the start of a run. It reads no clock, disk or
// network. Its rules:
//
//   - no record: NotEnrolled
//   - a record marked revoked (see MarkRevoked): Refused, with no request sent
//   - the record is of another machine: Refused
//   - the record pinned ed25519, or no algorithm: Refused, whatever the
//     server or the stored lease holds, since no lease verifies with it
//   - a fetched lease: verified, then Current, or OutOfLease when it is
//     already expired (its policy still binds), or Refused when it does not
//     verify. It never falls back to the stored lease, whatever that holds.
//   - the server's refusals (revoked, sign-in invalid, policy revoked,
//     unknown host, which is a 404 that carries the code unknown_host): Refused, whatever the stored lease holds
//   - any other fetch error, an outage: the stored lease, re-verified, is
//     Cached, or OutOfLease when expired. One that does not verify, or none, is
//     NoLease. An outage never stops a run. A 200 whose body is not a valid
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
		l, verr := VerifyLease(rec, in.Fetched.Statement, in.Fetched.Signature, in.Fetched.KeyID, in.Now, in.Floors)
		if verr != nil {
			if errors.Is(verr, ErrOlderLease) {
				return refuse("%s sent a lease older than one this host already accepted, so this run did not start. Ask an administrator of %s", rec.Deployment, rec.Deployment)
			}
			return refuse("the lease from %s did not verify (%s), so this run did not start. Run `brig login %s` again, or ask an administrator of %s", rec.Deployment, verr, rec.Deployment, rec.Deployment)
		}
		if l.Expired(in.Now) {
			// Signed, but already past its time, as when the server's clock or
			// this one is wrong. It is not a current lease.
			return Decision{Outcome: OutOfLease, Lease: &l, Notice: expiredNotice(rec.Deployment, l, "the server sent it already expired")}
		}
		return Decision{Outcome: Current, Lease: &l, Save: true}
	case errors.Is(err, ErrRevoked):
		return refuse("%s revoked this host, so this run did not start. Ask an administrator of %s to restore it", rec.Deployment, rec.Deployment)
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
		l, verr := VerifyLease(rec, in.Stored.Statement, in.Stored.Signature, in.Stored.KeyID, in.Now, in.Floors)
		if verr == nil {
			if l.Expired(in.Now) {
				return Decision{Outcome: OutOfLease, Lease: &l, Notice: expiredNotice(rec.Deployment, l, why)}
			}
			return Decision{Outcome: Cached, Lease: &l, Verbose: fmt.Sprintf(
				"brig: %s, so this run uses the lease held until %s", why, l.ExpiresAt.Format(time.RFC3339))}
		}
	}
	return Decision{Outcome: NoLease, Notice: fmt.Sprintf(
		"brig: no lease is held for %s and %s, so this run uses your local policies", rec.Deployment, why)}
}

func expiredNotice(deployment string, l Lease, why string) string {
	return fmt.Sprintf("brig: the lease for %s expired at %s and %s, so this run is reported as out of lease",
		deployment, l.ExpiresAt.Format(time.RFC3339), why)
}

func refuse(format string, a ...any) Decision {
	return Decision{Outcome: Refused, Refusal: fmt.Sprintf(format, a...)}
}

// LeaseState is the word the run journal writes for a decision: current,
// out_of_lease or none. A cached lease is current.
func (d Decision) LeaseState() string {
	switch d.Outcome {
	case Current, Cached:
		return "current"
	case OutOfLease:
		return "out_of_lease"
	}
	return "none"
}
