// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
)

// gate is everything the agent checks before any request and again every
// minute. Config.gate builds it from a resolved Config, so every field is set.
type gate struct {
	StateDir   string
	Deployment string
	// OpenStore opens the keychain store of host records.
	OpenStore func(ctx context.Context) (hostlease.Store, error)
	// Leases is where leases and floors live.
	Leases *hostlease.LeaseStore
	// MachineID reads this machine's id.
	MachineID func() (string, error)
	// Getenv reads the trust-store variables.
	Getenv func(string) string
	// Now is the clock.
	Now func() time.Time
	// TPM opens a managed host's key when its record keeps it in one.
	TPM hostlease.TPM
	// Serve says the gate is brig host serve's, which serves a managed host's
	// record and no other. Its lease is the managed lease the agent itself
	// keeps fresh, so the gate checks the record alone.
	Serve bool
}

// pass is what a gate that opened returns: the record, which holds the host
// key the agent authenticates with, the signer of its own key, and the
// deployment's key it pinned, which verifies commands and receipts.
type pass struct {
	rec    hostlease.HostRecord
	signer hostlease.HostSigner
	pub    *compsig.PublicKey
	// unread is the store's failure when a recheck could not read the record
	// and checked the one the agent holds instead, or nil.
	unread error
}

// check reads the record and every condition. ok is true only when all hold. A
// reason is returned whether ok or not, so the log can say why the agent did or
// did not run. It reads no network.
func (g gate) check() (p pass, ok bool, reason string) { return g.checkHolding(nil) }

// recheck is check for an agent that is running with held, its record.
//
// A store that fails to answer, such as a remote store that is down, says
// nothing about the record, and the agent does not stop on it: stopped, it
// reverted every relaxation it holds on a transient 503. It checks held
// instead, so a stop marker, an expired lease or another machine still stops
// it, and p.unread says what failed. A record that is not there, or is
// damaged, stops the agent as before: logout deleted it, or it can no longer
// be trusted.
func (g gate) recheck(held hostlease.HostRecord) (p pass, ok bool, reason string) {
	return g.checkHolding(&held)
}

func (g gate) checkHolding(held *hostlease.HostRecord) (p pass, ok bool, reason string) {
	p, ok, reason, _ = g.examine(held)
	return p, ok, reason
}

// unanswered reports whether err, from reading the host record, leaves open
// whether the record is there. For brig host serve that includes a keyring
// that could not be opened: systemd can start the agent before the session bus
// or the keyring is up, and the managed record is kept nowhere else. A run on
// a laptop with no keychain has no record, so its agent takes that as final.
func unanswered(err error, serve bool) bool {
	return hostlease.StoreFailed(err) || (serve && errors.Is(err, hostlease.ErrNoKeychain))
}

// examine is checkHolding that also says whether a failure is transient: a
// store that did not answer, a machine id or a TPM that could not be read,
// or a stop marker written only to restart the agent. Under systemd, brig
// host serve exits so that it is restarted on such a failure, and so that it
// is not on any other.
func (g gate) examine(held *hostlease.HostRecord) (p pass, ok bool, reason string, transient bool) {
	leases, now, readID, getenv := g.Leases, g.Now, g.MachineID, g.Getenv
	// A stop marker from an earlier refusal stands until brig login removes it.
	if why, stopped := hostlease.ReadStopMarker(g.StateDir, g.Deployment); stopped {
		return pass{}, false, "a stop marker stands for this deployment", hostlease.RestartOnly(why)
	}
	rec, err := hostlease.LoadRecord(context.Background(), g.OpenStore, g.Deployment)
	var unread error
	switch {
	case err == nil:
	case held != nil && unanswered(err, g.Serve):
		rec, unread = *held, err
	default:
		return pass{}, false, "the host record could not be read or this host is not enrolled: " + cleanReason(err), unanswered(err, g.Serve)
	}
	switch {
	case rec.Deployment != g.Deployment:
		return pass{}, false, "the host record is for another deployment", false
	case rec.Managed && !g.Serve:
		// brig host enroll made it; this agent serves a laptop's record.
		return pass{}, false, "the host record is a managed host's, which brig host serve serves", false
	case !rec.Managed && g.Serve:
		return pass{}, false, "the host record is not a managed host's: brig login made it, and brig host report, the laptop agent a run starts, serves it", false
	case rec.Revoked:
		return pass{}, false, "the host enrollment is revoked", false
	case rec.HostKey == "":
		return pass{}, false, "the host record holds no host key", false
	case rec.ReportingKeyID == "" || rec.ReportingKey == "":
		return pass{}, false, "the host record holds no signing key", false
	}
	signer, err := rec.Signer(g.TPM)
	if rec.Managed && errors.Is(err, hostlease.ErrTPMOpen) {
		// A TPM that is missing, busy, slow or failing may open the key the
		// next time; one that no longer holds the key, or a key that does not
		// parse, never will.
		return pass{}, false, "the host's signing key could not be opened: " + cleanReason(err), true
	}
	if err != nil || signer.KeyID() != rec.ReportingKeyID {
		return pass{}, false, "the host record's signing key does not parse", false
	}

	gotID, err := readID()
	if err != nil {
		return pass{}, false, "this machine's id could not be read", true
	}
	if err := hostlease.CheckMachine(rec.MachineID, gotID); err != nil {
		return pass{}, false, "the host record was made on another machine", false
	}

	// brig host serve keeps its managed lease fresh itself, and runs on with
	// none, so its gate is the record's alone.
	if !g.Serve {
		l, err := leases.Verified(rec, now())
		if errors.Is(err, hostlease.ErrNoLease) {
			return pass{}, false, "no lease is held for this deployment", false
		}
		if err != nil {
			return pass{}, false, "the kept lease does not verify", false
		}
		// Verified leaves expiry to the caller. Past it the agent stops, as a run
		// would refuse to start: the next run fetches a fresh lease and starts an
		// agent that sends what was written meanwhile, from the offsets kept.
		if l.Expired(now()) {
			return pass{}, false, "the kept lease has expired", false
		}
		if !l.Grants(hostlease.CapabilityReport) {
			return pass{}, false, "the lease does not grant the report capability", false
		}
	}

	if v := login.UnacceptedTrust(rec.Trust, getenv); v != "" {
		at := "login"
		if g.Serve {
			at = "enrollment"
		}
		return pass{}, false, "the trust store " + v + " in the environment was not the one accepted at " + at, false
	}
	// The kept lease verified with this key, so it parses; a managed host's
	// key was checked when it enrolled.
	pub, err := compsig.ParsePublicKey(rec.SigningPublicKey)
	if err != nil {
		return pass{}, false, "the record's pinned signing key does not parse", false
	}
	return pass{rec: rec, signer: signer, pub: pub, unread: unread}, true, "all gate checks passed", false
}

// cleanReason is an error as one short line of printable text, for a detail
// the deployment reads. It is cleaned as server text is, since an error can
// carry the words of whatever answered: cutting it at its first line break
// kept any control character before it.
func cleanReason(err error) string {
	if err == nil {
		return ""
	}
	return nofireauth.CleanLine(err.Error())
}
