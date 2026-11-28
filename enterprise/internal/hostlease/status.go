// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import "time"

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
	// lease carries none.
	Scope    string
	Revision int64
}

// StatusOf reads the stored lease of rec's deployment from ls and verifies it
// with the key the record pinned, at now and against the floors, exactly as a
// run does when the server is out of reach. It reads no network. A nil ls holds
// no lease.
func StatusOf(rec HostRecord, ls *LeaseStore, now time.Time) LeaseStatus {
	if rec.Revoked {
		return LeaseStatus{State: StatusRevoked}
	}
	if ls == nil {
		return LeaseStatus{State: StatusNone}
	}
	stored, ok := ls.Load(rec.Deployment)
	if !ok {
		return LeaseStatus{State: StatusNone}
	}
	l, err := VerifyLease(rec, stored.Statement, stored.Signature, stored.KeyID, now, ls.Floors(rec.Deployment))
	if err != nil {
		return LeaseStatus{State: StatusNone}
	}
	st := LeaseStatus{State: StatusCurrent, ExpiresAt: l.ExpiresAt}
	if l.Expired(now) {
		st.State = StatusExpired
	}
	if l.Policy != nil {
		st.Scope, st.Revision = l.Policy.Scope, l.Policy.Revision
	}
	return st
}
