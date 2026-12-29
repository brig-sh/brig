package wrap

import (
	"errors"
	"fmt"

	"github.com/brig-sh/brig/internal/runtime"
)

// ErrSandboxPaused refuses a command that would start, replace or enter a
// paused sandbox. brig never resumes one as a side effect.
var ErrSandboxPaused = errors.New("sandbox is paused: resume it first")

// PausedRefusal is why a command that would start, replace or enter the sandbox
// name must not: ErrSandboxPaused when rt reports it paused, and the read error
// when rt could not say, since replacing a guest on an unknown state is the
// unsafe choice. It is nil when the sandbox is not paused, when rt cannot
// pause, and when the read failed but rt says there is no such sandbox, which
// leaves nothing to protect.
func PausedRefusal(rt runtime.Runtime, name string) error {
	reader, ok := rt.(runtime.PauseReader)
	if !ok {
		return nil
	}
	paused, err := reader.Paused(name)
	if err != nil {
		if exister, ok := rt.(runtime.Exister); ok {
			if exists, eerr := exister.Exists(name); eerr == nil && !exists {
				return nil
			}
		}
		return fmt.Errorf("cannot tell whether the sandbox is paused: %w", err)
	}
	if paused {
		return ErrSandboxPaused
	}
	return nil
}

// KnownPaused is ErrSandboxPaused only when rt reports the sandbox name paused.
// It is the check to make early, ahead of what a run says about a runtime that
// does not answer: a read that fails here is refused by PausedRefusal later,
// before anything is stopped, removed, booted, routed or run.
func KnownPaused(rt runtime.Runtime, name string) error {
	reader, ok := rt.(runtime.PauseReader)
	if !ok {
		return nil
	}
	if paused, err := reader.Paused(name); err == nil && paused {
		return ErrSandboxPaused
	}
	return nil
}
