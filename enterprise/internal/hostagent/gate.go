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
// minute. A zero field takes the default of the real host.
type gate struct {
	StateDir   string
	Deployment string
	// OpenStore opens the keychain store of host records; the default is
	// hostlease.OpenStoreContext.
	OpenStore func(ctx context.Context) (hostlease.Store, error)
	// Leases is where leases and floors live; the default is the one under
	// StateDir.
	Leases *hostlease.LeaseStore
	// MachineID reads this machine's id; the default is hostlease.MachineID.
	MachineID func() (string, error)
	// Getenv reads the trust-store variables; the default is os.Getenv.
	Getenv func(string) string
	// Now is the clock; the default is time.Now.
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
	leases := g.Leases
	if leases == nil {
		leases = hostlease.NewLeaseStore(g.StateDir)
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	readID := g.MachineID
	if readID == nil {
		readID = hostlease.MachineID
	}
	getenv := g.Getenv
	openStore := g.OpenStore
	if openStore == nil {
		openStore = hostlease.OpenStoreContext
	}

	// A stop marker from an earlier refusal stands until brig login removes it.
	if _, stopped := hostlease.ReadStopMarker(g.StateDir, g.Deployment); stopped {
		return pass{}, false, "a stop marker stands for this deployment"
	}
	rec, err := hostlease.LoadRecord(context.Background(), openStore, g.Deployment)
	if err != nil {
		return pass{}, false, "the host record could not be read or this host is not enrolled: " + cleanReason(err)
	}
	switch {
	case rec.Deployment != g.Deployment:
		return pass{}, false, "the host record is for another deployment"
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
