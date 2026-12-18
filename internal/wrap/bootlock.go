package wrap

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// bootLockDir holds one lock file per sandbox name under the state
// directory. See lockBoot.
const bootLockDir = "boot-locks"

// lockBoot takes the boot lock of the sandbox name: exclusive for a run that
// boots a process sandbox, from just before the boot until EnsureRunning
// returns, and shared for every run, around its look at whether the sandbox
// is running.
//
// It is what keeps the teardown of a failed process boot from ending a
// session it did not start. A process boot that fails after the runtime
// started it is stopped and removed again (teardownFailedBoot), and another
// run that found it running in that window would have joined it and lost its
// agent with it. Holding the lock exclusively over the window, while every
// other run looks under the shared one, means a run that sees the sandbox up
// sees it after the boot either finished or was taken down: a join waits for
// the boot to end, and never joins a sandbox about to be removed.
//
// The lock is a file beside the state of this state directory, so two state
// directories driving one hull store do not see each other's lock. The
// files are not removed: one removed under a holder would let the next run
// lock a new file and pass it.
func lockBoot(name string, exclusive bool) (func(), error) {
	dir, err := stateDir()
	if err != nil {
		return nil, err
	}
	dir = filepath.Join(dir, bootLockDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, name+".lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cannot lock %s: %w", p, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
