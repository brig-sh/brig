package wrap

import (
	"errors"
	"fmt"

	"github.com/brig-sh/brig/internal/runtime"
)

// PreconditionError is a line that required something of the session that does
// not hold, such as `brig run --new` on a session that exists. Nothing was
// done. It is a class of its own, so a script can tell it from a run that
// started and failed.
type PreconditionError struct{ Err error }

func (e *PreconditionError) Error() string { return e.Err.Error() }
func (e *PreconditionError) Unwrap() error { return e.Err }

// ClaimNew takes this session for a run that requires a new one, `brig run
// --new`, and refuses when the session exists. The run holds the sandbox lock
// from here until its sandbox answers, so of several such runs at most one
// boots. EnsureRunning takes the claim over; ReleaseNew ends one it did not.
//
// Call it before BuildEnv, which writes to the guest home: a refused run
// changes nothing.
//
// It does not wait for the lock. A command that holds it is starting, using or
// removing this session, and a wait would mostly end in the same refusal. A
// lock that cannot be taken at all refuses too, unlike lockSandbox: without
// it brig cannot promise what the line asked for.
func (c *Config) ClaimNew() error {
	path, err := sandboxLockPath(c.VMName)
	if err != nil {
		return fmt.Errorf("--new needs a lock on the sandbox %s: %w", c.VMName, err)
	}
	release, err := runtime.TryLock(path, false)
	if errors.Is(err, runtime.ErrLockBusy) {
		return &PreconditionError{fmt.Errorf("--new starts a new session, and another brig command is "+
			"starting, using or removing the sandbox %s", c.VMName)}
	}
	if err != nil {
		return fmt.Errorf("--new needs a lock on the sandbox %s: %w", c.VMName, err)
	}
	exists, err := c.sessionExists()
	if err == nil && exists {
		err = c.existsError()
	}
	if err != nil {
		release()
		return err
	}
	c.mustBeNew = true
	c.lockHeld = true
	c.claim = &sandboxLock{c: c, release: func() {
		c.lockHeld = false
		release()
	}}
	return nil
}

// ReleaseNew ends a claim that EnsureRunning did not take over, for a run that
// stopped before it. It is safe to call when there is none.
func (c *Config) ReleaseNew() {
	if c.claim != nil {
		c.claim.unlock()
		c.claim = nil
	}
}

func (c *Config) existsError() error {
	return &PreconditionError{fmt.Errorf("--new starts a new session, and this one exists, as the sandbox %s; "+
		"drop --new to use it, or remove it first", c.VMName)}
}

// sessionExists reports whether there is a session here: the runtime has its
// sandbox, running or stopped, or brig has a record of it. A guest home with
// neither belongs to no session, and the run deletes it as any run does. See
// reapOrphanHome.
//
// known is what Load found. Load resolves the home, the project and the
// network from the records, so a session removed since is still in this
// Config, and the run would start the new session on what is left of the old.
func (c *Config) sessionExists() (bool, error) {
	if c.known || len(HomesOfSandbox(c.VMName)) > 0 {
		return true, nil
	}
	if IsProjectSandbox(c.VMName) {
		if _, ok := LookupProject(c.VMName); ok {
			return true, nil
		}
	}
	// Both are asked. hull's Exists answers no for an instance whose metadata
	// it cannot read, and a runtime that has no Exists can still say what is
	// running.
	running, err := c.Runtime.Running(c.VMName)
	if err == nil && !running {
		if ex, ok := c.Runtime.(runtime.Exister); ok {
			running, err = ex.Exists(c.VMName)
		}
	}
	if err != nil {
		return false, fmt.Errorf("cannot tell whether the sandbox %s exists, so --new starts nothing: %w",
			c.VMName, err)
	}
	return running, nil
}
