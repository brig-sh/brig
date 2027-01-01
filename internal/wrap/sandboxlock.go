package wrap

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// The sandbox lock: one per sandbox name, held while brig boots a sandbox and
// while it removes one, so that two commands on one session do not do either
// at the same time.
//
// A boot is many steps, and between them the sandbox is on no record: the
// runtime lists it once it has started, and the session index names its home
// only after that. A second run in that time took the home for one nobody
// owned and deleted it under the first, and an rm deleted the records of a
// sandbox that then came up.
//
// A run holds it shared unless it may delete a home, since most runs find the
// sandbox up and only use it, and several may. It trades that for the
// exclusive lock before it boots or replaces anything.
//
// Stopping takes no lock, here or in a host agent's kill: a stop ends a
// sandbox that may be hostile, and a boot can hold the lock through a pull or
// a question to a person. A removal revokes and stops first and waits after,
// for the same reason.
//
// It orders the commands of this build that share a state directory. An older
// brig does not take it, and neither does the runtime's own command line.

// lockSayAfter is how long a command waits before it says what for. Most waits
// are shorter, and a line for each would be noise.
const lockSayAfter = time.Second

// errSayWaiting ends the part of a wait that brig says nothing about.
var errSayWaiting = errors.New("the wait is long enough to say so")

// ErrLockWait ends a wait that reached its LockWait. A sandbox whose removal
// ended with it can still come up, whatever the runtime lists.
var ErrLockWait = errors.New("the wait for it reached its limit")

// sandboxLockPath is the lock file of a sandbox. The name is escaped, since
// BRIG_NAME can hold a slash.
func sandboxLockPath(vmName string) (string, error) {
	return indexPath(filepath.Join("locks", url.PathEscape(vmName)+".lock"))
}

// sandboxLock is the lock as one command holds it.
type sandboxLock struct {
	c       *Config
	shared  bool
	release func()
}

// lockSandbox takes the lock of this sandbox and records on c that it is held,
// so a step inside a held one, such as the Remove of an rm, takes no second
// lock and does not wait for itself. busy, when set, runs once before a wait.
//
// A lock file that cannot be made or locked is said and does not stop the
// command: brig ran without the lock before, and a state directory that
// cannot be written must not make a sandbox impossible to remove.
func (c *Config) lockSandbox(shared bool, busy func()) (*sandboxLock, error) {
	// A run that claimed a new session holds the lock already, and lets it go
	// here once the sandbox is up. See ClaimNew.
	if l := c.claim; l != nil {
		c.claim = nil
		return l, nil
	}
	if c.lockHeld {
		return &sandboxLock{c: c, release: func() {}}, nil
	}
	l := &sandboxLock{c: c, shared: shared}
	if err := l.take(busy); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *sandboxLock) take(busy func()) error {
	c := l.c
	release, err := c.waitSandboxLock(l.shared, busy)
	if err != nil {
		return err
	}
	c.lockHeld = true
	l.release = func() {
		c.lockHeld = false
		release()
	}
	return nil
}

// unlock lets the lock go. It is safe to call twice.
func (l *sandboxLock) unlock() {
	l.release()
	l.release = func() {}
}

// exclusive trades a shared lock for the exclusive one. Another command can
// have the lock in between, so the caller asks again about anything it read
// before. waited is false when the lock was exclusive already.
func (l *sandboxLock) exclusive() (waited bool, err error) {
	if !l.shared {
		return false, nil
	}
	l.unlock()
	l.shared = false
	return true, l.take(nil)
}

func (c *Config) waitSandboxLock(shared bool, busy func()) (func(), error) {
	unlocked := func(err error) (func(), error) {
		// What a line that names an instance asks for holds only under the
		// lock.
		if c.Instance != "" {
			return nil, fmt.Errorf("--instance needs a lock on the sandbox %s: %w", c.VMName, err)
		}
		c.warnf("could not lock the sandbox %s, so another brig command on it is not held back: %v", c.VMName, err)
		return func() {}, nil
	}
	path, err := sandboxLockPath(c.VMName)
	if err != nil {
		return unlocked(err)
	}
	release, err := runtime.TryLock(path, shared)
	if err == nil {
		return release, nil
	}
	if !errors.Is(err, runtime.ErrLockBusy) {
		return unlocked(err)
	}
	if busy != nil {
		busy()
	}
	if c.LockWaiting != nil {
		defer c.LockWaiting()()
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if c.LockWait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, c.LockWait, ErrLockWait)
		defer cancel()
	}
	quiet, cancel := context.WithTimeoutCause(ctx, lockSayAfter, errSayWaiting)
	release, err = runtime.LockWait(quiet, path, shared)
	cancel()
	if errors.Is(err, errSayWaiting) {
		c.warnf("waiting for another brig command that is starting or removing the sandbox %s", c.VMName)
		release, err = runtime.LockWait(ctx, path, shared)
	}
	switch {
	case err == nil:
		return release, nil
	case errors.Is(err, ErrLockWait):
		return nil, fmt.Errorf("another brig command is still starting or removing the sandbox %s: %w", c.VMName, err)
	case ctx.Err() != nil:
		return nil, err
	}
	return unlocked(err)
}

// LockForRemoval takes the lock of this sandbox for a command that removes it,
// and returns the release. Remove takes it by itself; a caller that decides
// from what the runtime lists takes it before it asks.
//
// When another command holds the lock, the session tokens are revoked and the
// sandbox is stopped before the wait, so a removal ends the sandbox no later
// than a stop would. What the runtime says about that stop is dropped: the
// removal stops it again once it has the lock.
//
// A removal that names an instance only waits: until it has the lock it does
// not know whether the sandbox is the one it may stop.
func (c *Config) LockForRemoval() (func(), error) {
	busy := func() {
		c.forgetRoutes()
		_ = c.Runtime.Stop(c.VMName)
	}
	if c.Instance != "" {
		busy = nil
	}
	l, err := c.lockSandbox(false, busy)
	if err == nil {
		if err = c.instanceRefusal(); err != nil {
			l.unlock()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the sandbox was not removed: %w", err)
	}
	return l.unlock, nil
}
