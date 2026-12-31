// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import "github.com/brig-sh/brig/enterprise/internal/hoststmt"

// The refusals of a frame. Each ends the attachment, and its Reason is the
// word that the other side is told. The text is fixed: a refusal reaches logs,
// so it never holds a byte of what was received.
var (
	ErrUnsupportedVersion = hoststmt.NewRefusal("unsupported_version", "the frame is of a version this host does not know")
	ErrBadFrame           = hoststmt.NewRefusal("bad_frame", "the frame has a header that is not allowed here")
	ErrBrokenStream       = hoststmt.NewRefusal("broken_stream", "the frame does not have the next counter")
	ErrBadPayload         = hoststmt.NewRefusal("bad_payload", "the payload of the frame does not open")
	ErrMalformed          = hoststmt.NewRefusal("malformed", "the payload or the share does not have its exact shape")
	ErrNotWriter          = hoststmt.NewRefusal("not_writer", "a reader sent a frame that needs a write grant")
	ErrDuplicateInput     = hoststmt.NewRefusal("duplicate_input", "the input number was seen before")
)
