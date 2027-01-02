// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"fmt"
	"time"
)

// polledKey is the context key of when the poll delivered a command.
type polledKey struct{}

// The outcome words of a create's timing line. An unfinished create was left
// for its next delivery.
const (
	endingConfirmed  = "confirmed"
	endingFailed     = "failed"
	endingUnfinished = "unfinished"
)

func endingOf(res managedResult) string {
	if res.Confirmed {
		return endingConfirmed
	}
	return endingFailed
}

// createTimes are the moments of one create, by the agent's clock, whose
// readings are monotonic. A moment that did not come is zero.
type createTimes struct {
	polled   time.Time // the poll delivered the command
	acting   time.Time // the create held its locks and started to act
	booted   time.Time // the runtime reported the VM process running
	answered time.Time // the guest answered
	posted   time.Time // the result was posted
}

// line is the timing line of the create id, in whole milliseconds. A stage
// lies between two moments, and is left out unless both came. It holds nothing
// of the command but its id: the log is not a place for what a create carries.
func (t *createTimes) line(id, ending string) string {
	s := "create timing: command=" + id + " outcome=" + ending
	for _, stage := range []struct {
		name     string
		from, to time.Time
	}{
		{"wait", t.polled, t.acting},
		{"start", t.acting, t.booted},
		{"ready", t.booted, t.answered},
		{"post", t.answered, t.posted},
	} {
		if !stage.from.IsZero() && !stage.to.IsZero() {
			s += fmt.Sprintf(" %s_ms=%d", stage.name, stage.to.Sub(stage.from).Milliseconds())
		}
	}
	return s
}
