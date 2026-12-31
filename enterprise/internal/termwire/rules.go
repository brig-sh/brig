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
	// refused is the first refusal, as in Opener.
	refused error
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
// The first refusal ends the attachment: every later call gives the same one,
// whatever it is handed. A number may be left out.
//
// An input is applied at most once. Within a connection the numbers see to it.
// Past it, the caller does: an attachment ends with its connection, and its id is
// refused after that. A caller that forgot the id, since it started again, makes
// new keys for the grant, so no input that was sealed before opens.
func (r *Rules) Check(f Frame) error {
	if r.refused == nil {
		r.refused = r.check(f)
	}
	return r.refused
}

func (r *Rules) check(f Frame) error {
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
