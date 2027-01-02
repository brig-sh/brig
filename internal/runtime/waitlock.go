package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lockPoll is how often a waiting LockWait asks again.
const lockPoll = 50 * time.Millisecond

// ErrLockBusy is the answer of a TryLock on a lock another process holds.
var ErrLockBusy = errors.New("another process holds the lock")

// TryLock takes a lock on path, shared or exclusive, and returns the release.
// It never waits: a lock held elsewhere in a way that excludes this one is
// ErrLockBusy.
//
// path is the lock file itself. It is created and never removed: a file taken
// away under a waiter would leave two processes each holding a lock on a
// file of its own. The lock ends with the process that holds it, however that
// ends, and a child does not inherit it.
func TryLock(path string, shared bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if shared {
		how = syscall.LOCK_SH
	}
	for {
		err = syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLockBusy
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// LockWait is TryLock that asks again until the lock is free or ctx ends, and
// then returns the cause ctx ended for.
//
// It polls, because a flock that blocks cannot be ended by a context.
func LockWait(ctx context.Context, path string, shared bool) (func(), error) {
	tick := time.NewTicker(lockPoll)
	defer tick.Stop()
	for {
		release, err := TryLock(path, shared)
		if !errors.Is(err, ErrLockBusy) {
			return release, err
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-tick.C:
		}
	}
}
