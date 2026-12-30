package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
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

// pausePollInterval is how often a pause reads the listing again while hull
// lists the sandbox as pausing.
var pausePollInterval = 100 * time.Millisecond

// Pause runs `hull pause` and reads the state back. Both have to agree. `ps`
// alone is not enough, because hull lists a process whose state it cannot read
// as paused.
//
// The read-back takes the rows as hull wrote them, and not the state Paused
// reads from them. Paused counts a sandbox that is pausing, and one that is
// listed twice with one row paused, as paused, so that nothing replaces a
// sandbox that may be contained. A pause is confirmed only when every row
// with the name that is not stopped says paused, and there is one. While a
// row says pausing the listing is read again, until the bound of one hull
// call has passed since the first read.
//
// An error that says "not confirmed" leaves the state unknown. hull may have
// stopped the guest before it failed or before brig gave up on it.
func (h *hull) Pause(ctx context.Context, name string) error {
	if err := h.pauseVerb(ctx, "pause", name); err != nil {
		return pauseFailure("pause", name, err)
	}
	// One bound for every read of the listing, so that the reads together
	// take no longer than one hull call may.
	ctx, cancel := context.WithTimeout(ctx, pauseCallTimeout)
	defer cancel()
	for {
		rows, err := h.pauseReadBack(ctx, name)
		if err != nil {
			return pauseFailure("pause", name, err)
		}
		if allRows(rows, statePaused) {
			return nil
		}
		if !slices.Contains(rows, "pausing") {
			return pauseFailure("pause", name, fmt.Errorf("%s ps lists it as %s", h.bin, listed(rows)))
		}
		select {
		case <-ctx.Done():
			return pauseFailure("pause", name, fmt.Errorf("%s ps still lists it as %s", h.bin, listed(rows)))
		case <-time.After(pausePollInterval):
		}
	}
}

// Resume runs `hull resume` and reads the state back: every row with the
// name that is not stopped has to say running, and there has to be one. After any error the sandbox must be treated as
// still paused.
func (h *hull) Resume(ctx context.Context, name string) error {
	if err := h.pauseVerb(ctx, "resume", name); err != nil {
		return pauseFailure("resume", name, err)
	}
	rows, err := h.pauseReadBack(ctx, name)
	if err != nil {
		return pauseFailure("resume", name, err)
	}
	if !allRows(rows, "running") {
		return pauseFailure("resume", name, fmt.Errorf("%s ps lists it as %s", h.bin, listed(rows)))
	}
	return nil
}

// allRows reports whether hull listed the sandbox, and every row in state.
// A stopped row listed beside another row is passed over: it is what an
// earlier instance of the name left behind, and says nothing of the one that
// was signalled. A sandbox whose only rows are stopped is not in state.
func allRows(rows []string, state string) bool {
	live := 0
	for _, row := range rows {
		if row == "stopped" {
			continue
		}
		if row != state {
			return false
		}
		live++
	}
	return live > 0
}

// listed is the rows of a sandbox for an error.
func listed(rows []string) string {
	if len(rows) == 0 {
		return "nothing: no row has its name"
	}
	return fmt.Sprintf("%q", rows)
}

// pauseVerb runs `hull <verb> <name>`, for pause and resume. A hull that does
// not report that it can is not asked to.
func (h *hull) pauseVerb(ctx context.Context, verb, name string) error {
	// A hull that could not be asked is not one that cannot pause: the
	// question may be answered the next time, so this is not UnsupportedError.
	report, asked := hullReportWithin(h.bin, runReportTimeout)
	if !asked {
		return fmt.Errorf("%s did not say what it can do", h.bin)
	}
	if report.Pause == nil || !report.Pause.HVI {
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

// pauseReadBack is the rows `hull ps` lists for the sandbox, with the wait
// bounded.
func (h *hull) pauseReadBack(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, pauseCallTimeout)
	defer cancel()
	rows, err := h.psRows(ctx, name)
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%s ps: %w", h.bin, ctx.Err())
	}
	return rows, err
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
