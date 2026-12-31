// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import "github.com/brig-sh/brig/enterprise/internal/hoststmt"

// Rules holds the frames of one browser to its grant and to the frames before
// them. These are the checks an Opener cannot make, because they take what is
// known of the attachment.
type Rules struct {
	epoch     uint64
	writer    bool
	resumed   bool
	lastInput uint64
}

// NewRules returns the rules of the attachment that g, its first grant, opens.
// They hold for all of its renewals too: a renewal changes neither the role
// nor the epoch.
func NewRules(g hoststmt.TerminalGrant) *Rules {
	return &Rules{epoch: g.Epoch, writer: g.Role == hoststmt.TerminalRoleWrite}
}

// Check judges f, the next frame that the browser's Opener returned. It checks,
// in this order:
//
//	bad_frame       the epoch is the grant's
//	bad_frame       the first frame is a resume, and no other is
//	not_writer      an input, resize, signal or diff_request needs a write grant
//	duplicate_input the number of an input is higher than the last accepted one
//
// A refusal ends the attachment. An input is applied at most once: a browser
// that connects again never sends old input again, and this holds one that
// does. A number may be left out.
func (r *Rules) Check(f Frame) error {
	typ := f.Header.Type
	if f.Header.Epoch != r.epoch || (typ == TypeResume) == r.resumed {
		return ErrBadFrame
	}
	if types[typ].write && !r.writer {
		return ErrNotWriter
	}
	if typ == TypeInput {
		if f.Header.Position <= r.lastInput {
			return ErrDuplicateInput
		}
		r.lastInput = f.Header.Position
	}
	r.resumed = true
	return nil
}
