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
}

// pass is what a gate that opened returns: the record, which holds the host
// key the agent authenticates with, its parsed signing key, and the
// deployment's key it pinned, which verifies commands and receipts.
type pass struct {
	rec     hostlease.HostRecord
	signKey *compsig.PrivateKey
	pub     *compsig.PublicKey
}

// check reads the record and every condition. ok is true only when all hold. A
// reason is returned whether ok or not, so the log can say why the agent did or
// did not run. It reads no network.
func (g gate) check() (p pass, ok bool, reason string) {
	leases, now, readID, getenv := g.Leases, g.Now, g.MachineID, g.Getenv
	// A stop marker from an earlier refusal stands until brig login removes it.
	if _, stopped := hostlease.ReadStopMarker(g.StateDir, g.Deployment); stopped {
		return pass{}, false, "a stop marker stands for this deployment"
	}
	rec, err := hostlease.LoadRecord(context.Background(), g.OpenStore, g.Deployment)
	if err != nil {
		return pass{}, false, "the host record could not be read or this host is not enrolled: " + cleanReason(err)
	}
	switch {
	case rec.Deployment != g.Deployment:
		return pass{}, false, "the host record is for another deployment"
	case rec.Managed:
		// brig host enroll made it; this agent serves a laptop's record, and
		// nothing serves a managed host yet.
		return pass{}, false, "the host record is a managed host's, and nothing serves a managed host yet"
	case rec.Revoked:
		return pass{}, false, "the host enrollment is revoked"
	case rec.HostKey == "":
		return pass{}, false, "the host record holds no host key"
	case rec.ReportingKeyID == "" || rec.ReportingKey == "":
		return pass{}, false, "the host record holds no signing key"
	}
	signKey, err := compsig.ParsePrivateKeyString(rec.ReportingKey)
	if err != nil || signKey.KeyID() != rec.ReportingKeyID {
		return pass{}, false, "the host record's signing key does not parse"
	}

	gotID, err := readID()
	if err != nil {
		return pass{}, false, "this machine's id could not be read"
	}
	if err := hostlease.CheckMachine(rec.MachineID, gotID); err != nil {
		return pass{}, false, "the host record was made on another machine"
	}

	l, err := leases.Verified(rec, now())
	if errors.Is(err, hostlease.ErrNoLease) {
		return pass{}, false, "no lease is held for this deployment"
	}
	if err != nil {
		return pass{}, false, "the kept lease does not verify"
	}
	// Verified leaves expiry to the caller. Past it the agent stops, as a run
	// would refuse to start: the next run fetches a fresh lease and starts an
	// agent that sends what was written meanwhile, from the offsets kept.
	if l.Expired(now()) {
		return pass{}, false, "the kept lease has expired"
	}
	if !l.Grants(hostlease.CapabilityReport) {
		return pass{}, false, "the lease does not grant the report capability"
	}

	if v := login.UnacceptedTrust(rec.Trust, getenv); v != "" {
		return pass{}, false, "the trust store " + v + " in the environment was not the one accepted at login"
	}
	// The kept lease verified with this key, so it parses.
	pub, err := compsig.ParsePublicKey(rec.SigningPublicKey)
	if err != nil {
		return pass{}, false, "the record's pinned signing key does not parse"
	}
	return pass{rec: rec, signKey: signKey, pub: pub}, true, "all gate checks passed"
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
