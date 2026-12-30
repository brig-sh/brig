package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// pauseCallTimeout bounds each hull call that a pause or a resume makes: the
// verb, and the `ps` that reads the result back. A variable so that a test can
// shorten it.
var pauseCallTimeout = 10 * time.Second

// hullUnsupportedStatus is the exit status hull gives for something it cannot
// do. It says which on stderr, as `unsupported: <reason>`.
const hullUnsupportedStatus = 7

var _ Pauser = (*hull)(nil)

// Pause runs `hull pause` and reads the state back. Both have to agree. `ps`
// alone is not enough, because hull lists a process whose state it cannot read
// as paused.
//
// An error that says "not confirmed" leaves the state unknown. hull may have
// stopped the guest before it failed or before brig gave up on it.
func (h *hull) Pause(ctx context.Context, name string) error {
	if err := h.pauseVerb(ctx, "pause", name); err != nil {
		return pauseFailure("pause", name, err)
	}
	state, err := h.pauseReadBack(ctx, name)
	if err != nil {
		return pauseFailure("pause", name, err)
	}
	if state != statePaused {
		return pauseFailure("pause", name, fmt.Errorf("%s ps lists it as %q", h.bin, state))
	}
	return nil
}

// Resume runs `hull resume` and reads the state back. After any error the
// sandbox must be treated as still paused.
func (h *hull) Resume(ctx context.Context, name string) error {
	if err := h.pauseVerb(ctx, "resume", name); err != nil {
		return pauseFailure("resume", name, err)
	}
	state, err := h.pauseReadBack(ctx, name)
	if err != nil {
		return pauseFailure("resume", name, err)
	}
	// "running" is the one state in which Paused reads false and Running
	// reads true.
	if state != "running" {
		return pauseFailure("resume", name, fmt.Errorf("%s ps lists it as %q", h.bin, state))
	}
	return nil
}

// pauseVerb runs `hull <verb> <name>`, for pause and resume. A hull that does
// not report that it can is not asked to.
func (h *hull) pauseVerb(ctx context.Context, verb, name string) error {
	if !h.supportsPause() {
		return &UnsupportedError{Reason: "hull version --json does not report capabilities.pause.hvi"}
	}
	ctx, cancel := context.WithTimeout(ctx, pauseCallTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.bin, verb, name)
	cmd.Env = mergeEnv(telemetryEnv(false))
	cmd.WaitDelay = agentCallWaitDelay
	var errb bytes.Buffer
	cmd.Stderr = &errb
	err := cmd.Run()
	if err == nil {
		return nil
	}
	said := strings.TrimSpace(errb.String())
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == hullUnsupportedStatus {
		return &UnsupportedError{Reason: unsupportedReason(said)}
	}
	// "signal: killed" would not say that it was brig that gave up.
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if said != "" {
		return fmt.Errorf("%s %s %s: %w: %s", h.bin, verb, name, err, firstLines(said, 3))
	}
	return fmt.Errorf("%s %s %s: %w", h.bin, verb, name, err)
}

// pauseReadBack is the state Paused and Running read, with the wait bounded.
func (h *hull) pauseReadBack(ctx context.Context, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, pauseCallTimeout)
	defer cancel()
	state, err := h.psStateContext(ctx, name)
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%s ps: %w", h.bin, ctx.Err())
	}
	return state, err
}

// pauseFailure is the error of a pause or a resume. A refusal as unsupported
// goes to the caller as it is. Anything else is not confirmed.
func pauseFailure(verb, name string, err error) error {
	var unsupported *UnsupportedError
	if errors.As(err, &unsupported) {
		return err
	}
	return fmt.Errorf("%s not confirmed for %s: %w", verb, name, err)
}

// unsupportedReason is the reason in hull's `unsupported: <reason>` line.
func unsupportedReason(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if reason, ok := strings.CutPrefix(strings.TrimSpace(line), "unsupported:"); ok {
			return strings.TrimSpace(reason)
		}
	}
	return "hull gave no reason"
}
