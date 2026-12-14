// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"errors"
	"time"
)

// Lease states that LeaseStatus reports.
const (
	// StatusCurrent is a stored lease that verifies and has not expired.
	StatusCurrent = "current"
	// StatusExpired is a stored lease that verifies and has expired.
	StatusExpired = "expired"
	// StatusNone is no stored lease, or one that does not verify. A lease that
	// does not verify is never shown.
	StatusNone = "none"
	// StatusRevoked is a host record with a revoked marker.
	StatusRevoked = "revoked"
)

// LeaseStatus is what brig host status says about the lease of a deployment.
type LeaseStatus struct {
	// State is StatusCurrent, StatusExpired, StatusNone or StatusRevoked.
	State string
	// ExpiresAt is set for StatusCurrent and StatusExpired.
	ExpiresAt time.Time
	// Scope and Revision name the policy of the lease; Scope is "" when the
	// lease carries none, or carries one that binds nothing, as one of routes
	// only. A run under that lease goes under the local policies, and the
	// status says so rather than name a policy no run is bound to.
	Scope    string
	Revision int64
}

// StatusOf reads the stored lease of rec's deployment from ls and verifies it
// with the key the record pinned, at now and against the floors, exactly as a
// run does when the server is out of reach. For a managed host it is the kept
// managed lease, verified as brig host serve does at its start; Scope stays ""
// there, as such a lease carries a policy per sandbox and none of the host.
// It reads no network. A nil ls holds no lease.
func StatusOf(rec HostRecord, ls *LeaseStore, now time.Time) LeaseStatus {
	if rec.Revoked {
		return LeaseStatus{State: StatusRevoked}
	}
	if ls == nil {
		return LeaseStatus{State: StatusNone}
	}
	if rec.Managed {
		l, err := ls.VerifiedManaged(rec, now)
		if err != nil {
			return LeaseStatus{State: StatusNone}
		}
		st := LeaseStatus{State: StatusCurrent, ExpiresAt: l.ExpiresAt}
		if l.Expired(now) {
			st.State = StatusExpired
		}
		return st
	}
	l, err := ls.Verified(rec, now)
	if err != nil {
		return LeaseStatus{State: StatusNone}
	}
	st := LeaseStatus{State: StatusCurrent, ExpiresAt: l.ExpiresAt}
	if l.Expired(now) {
		st.State = StatusExpired
	}
	if l.Policy != nil && !l.Policy.Empty {
		st.Scope, st.Revision = l.Policy.Scope, l.Policy.Revision
	}
	return st
}

// ErrNoLease is Verified finding no lease stored for the deployment.
var ErrNoLease = errors.New("no lease is held for this deployment")

// verifiedLease is a lease Verified verified, with what it was verified
// against: the lease and floor files as read, and the parts of the record a
// verification reads.
type verifiedLease struct {
	lease, floors []byte
	rec           HostRecord
	l             Lease
}

func (v *verifiedLease) matches(lease, floors []byte, rec HostRecord) bool {
	return v != nil && bytes.Equal(v.lease, lease) && bytes.Equal(v.floors, floors) &&
		v.rec.Deployment == rec.Deployment && v.rec.ConnectorID == rec.ConnectorID &&
		v.rec.MachineID == rec.MachineID && v.rec.SigningKeyID == rec.SigningKeyID &&
		v.rec.Algorithm() == rec.Algorithm() && bytes.Equal(v.rec.SigningPublicKey, rec.SigningPublicKey)
}

// Verified reads the stored lease of rec's deployment and verifies it with the
// key the record pinned, at now and against the floors, exactly as a run does
// when the server is out of reach. It returns ErrNoLease when none is stored,
// and a lease that has expired as any other: expiry is the caller's to judge.
//
// The reporting agent asks for the lease before every command poll and on
// every report tick, and a composite verification is two signature checks.
// So the last lease that verified is kept with the lease and floor files it
// was read from and the record it was verified against, and is returned
// without a second verification while all of them read the same. A lease
// renewed, a floor raised or another record verifies afresh.
func (s *LeaseStore) Verified(rec HostRecord, now time.Time) (Lease, error) {
	stored, leaseBlob := s.load(rec.Deployment)
	if leaseBlob == nil {
		return Lease{}, ErrNoLease
	}
	floors, issued, floorBlob := s.floors(rec.Deployment)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verified.matches(leaseBlob, floorBlob, rec) {
		return s.verified.l, nil
	}
	l, err := VerifyLease(rec, stored.Statement, stored.Signature, stored.KeyID, now, floors, issued)
	if err != nil {
		return Lease{}, err
	}
	s.verified = &verifiedLease{lease: leaseBlob, floors: floorBlob, rec: rec, l: l}
	return l, nil
}
