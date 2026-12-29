package wrap

import (
	"errors"
	"fmt"

	"github.com/brig-sh/brig/internal/runtime"
)

// ErrSandboxPaused refuses a command that would start, replace or enter a
// paused sandbox. brig never resumes one as a side effect.
var ErrSandboxPaused = errors.New("sandbox is paused: resume it first")

// PausedRefusal is ErrSandboxPaused when rt reports the sandbox name paused,
// and nil when it does not or cannot pause. A state that could not be read is
// refused too: replacing a guest on an unknown state is the unsafe choice.
func PausedRefusal(rt runtime.Runtime, name string) error {
	reader, ok := rt.(runtime.PauseReader)
	if !ok {
		return nil
	}
	paused, err := reader.Paused(name)
	if err != nil {
		return fmt.Errorf("%w (whether %s is paused could not be read, so it is treated as paused: %w)",
			ErrSandboxPaused, name, err)
	}
	if paused {
		return ErrSandboxPaused
	}
	return nil
}

// PausedRefusal is PausedRefusal for this run's sandbox, asked by a command
// that would run or enter it. When the state could not be read and Refusal
// refuses the run anyway, both are said, and the exit status stays that of
// Refusal, which names what to fix first.
func (c *Config) PausedRefusal() error {
	err := PausedRefusal(c.Runtime, c.VMName)
	if err == nil || err == ErrSandboxPaused {
		return err
	}
	if refused := c.Refusal(); refused != nil {
		return fmt.Errorf("%w. Also: %w", refused, err)
	}
	return err
}
