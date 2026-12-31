// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import (
	"bytes"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The refusals of a grant that is genuine, but not for here and now.
var (
	ErrWrongConnector   = hoststmt.NewRefusal("wrong_connector", "the grant is for another connector")
	ErrWrongSession     = hoststmt.NewRefusal("wrong_session", "the grant is for another session")
	ErrWrongBoot        = hoststmt.NewRefusal("wrong_boot", "the grant is for another boot of the sandbox")
	ErrGrantExpired     = hoststmt.NewRefusal("grant_expired", "the grant has ended")
	ErrGrantNotYetValid = hoststmt.NewRefusal("grant_not_yet_valid", "the grant was issued too far ahead of this clock")
	ErrStaleEpoch       = hoststmt.NewRefusal("stale_epoch", "another attachment has the write grant now")
	ErrBadRenewal       = hoststmt.NewRefusal("bad_renewal", "the grant does not follow the one before it")
)

// The clock rules of a grant. A grant lives a minute at most and is renewed
// every 20 seconds, so a host whose clock is a little off still takes it.
const (
	// GrantLateness is how far past not_after this host's clock may be.
	GrantLateness = 5 * time.Second
	// GrantLead is how far before issued_at this host's clock may be.
	GrantLead = 60 * time.Second
)

// Session is what the host knows of a terminal session when a grant arrives.
type Session struct {
	Connector string
	Sandbox   string // the name of the sandbox the session runs in
	Session   string
	BootID    string
	// LastEpoch and LastWriter are the epoch and the attachment of the last
	// write grant that was accepted, even if that attachment is closed. They
	// are 0 and "" before the first one.
	LastEpoch  uint64
	LastWriter string
}

// CheckFirstGrant judges a verified grant that opens an attachment, by the
// clock now. It checks, in this order:
//
//	wrong_connector     the connector is this host's
//	wrong_session       the session is this one, and in this sandbox
//	wrong_boot          the boot is the one that runs
//	grant_expired       now is no later than not_after plus GrantLateness
//	grant_not_yet_valid now is no earlier than issued_at minus GrantLead
//	stale_epoch         a write grant has a higher epoch than the last one, or
//	                    the same epoch from the same attachment
//	bad_renewal         the serial is 1
//
// It accepts a write grant with a higher epoch while another attachment still
// writes. The new one takes over, and closing the earlier writer, as
// superseded, is the caller's work. So is recording the new LastEpoch and
// LastWriter, and refusing an attachment that is already open.
func CheckFirstGrant(g hoststmt.TerminalGrant, s Session, now time.Time) error {
	if err := s.check(g, now); err != nil {
		return err
	}
	if g.Serial != 1 {
		return ErrBadRenewal
	}
	return nil
}

// CheckRenewal judges a verified grant that renews previous, the last grant
// accepted for the attachment, by the clock now. It makes the checks of
// CheckFirstGrant in the same order, and in place of the last one:
//
//	bad_renewal the serial is one higher than that of previous, and nothing
//	            else but the two times has changed
//
// So a writer that was taken over gets stale_epoch for its next renewal.
func CheckRenewal(g, previous hoststmt.TerminalGrant, s Session, now time.Time) error {
	if err := s.check(g, now); err != nil {
		return err
	}
	if g.TerminalAttachment != previous.TerminalAttachment || g.Serial != previous.Serial+1 ||
		!bytes.Equal(g.ClientShare, previous.ClientShare) {
		return ErrBadRenewal
	}
	return nil
}

// check makes the checks that a first grant and a renewal share.
func (s Session) check(g hoststmt.TerminalGrant, now time.Time) error {
	switch {
	case g.Connector != s.Connector:
		return ErrWrongConnector
	case g.Session != s.Session || g.Sandbox != s.Sandbox:
		return ErrWrongSession
	case g.BootID != s.BootID:
		return ErrWrongBoot
	case now.After(g.NotAfter.Add(GrantLateness)):
		return ErrGrantExpired
	case now.Before(g.IssuedAt.Add(-GrantLead)):
		return ErrGrantNotYetValid
	case g.Role == hoststmt.TerminalRoleWrite &&
		(g.Epoch < s.LastEpoch || g.Epoch == s.LastEpoch && g.Attachment != s.LastWriter):
		return ErrStaleEpoch
	}
	return nil
}
