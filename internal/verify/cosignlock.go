package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Every cosign of one user opens one Sigstore cache, and a cosign that finds
// it open fails at once: it cannot persist its TUF metadata, or cannot open
// tuf.db. Of 48 starts at the same moment 3 to 23 were refused for that, with
// files and a signature that were fine.
//
// So brig runs one cosign at a time for each cache. The others wait for it
// before they start theirs, and the wait is not part of cosignTimeout.

// The limits of that wait, as variables so a test need not take as long.
var (
	// cosignLockWait is how long a check waits for its turn. After it the
	// check ends the way one whose cosign timed out does.
	cosignLockWait = 2 * time.Minute
	// cosignLockQuiet is how long it waits before it says so.
	cosignLockQuiet = time.Second
)

// WaitNotice says that a check waits for another cosign, once however many
// checks it is given to. A nil one says nothing.
type WaitNotice struct {
	once sync.Once
	say  func(what string) (end func())
}

// NewWaitNotice returns a WaitNotice that calls say with what the check waits
// for, and the function say returns when the wait is over.
func NewWaitNotice(say func(what string) (end func())) *WaitNotice {
	return &WaitNotice{say: say}
}

func (n *WaitNotice) waiting(what string) (end func()) {
	end = func() {}
	if n != nil {
		n.once.Do(func() { end = n.say(what) })
	}
	return end
}

// lockTimeoutError is a check that did not get its turn within
// cosignLockWait. It is errTimedOut to a caller: no cosign answered, and no
// signature was read.
type lockTimeoutError struct{ path string }

func (e *lockTimeoutError) Error() string {
	return fmt.Sprintf("cosign was not started, because other cosign runs held the lock %s for %s",
		e.path, cosignLockWait)
}

func (e *lockTimeoutError) Is(target error) bool { return target == errTimedOut }

// sigstoreCache is the directory the next cosign keeps its TUF metadata in:
// TUF_ROOT, else .sigstore/root in the home directory. cosign inherits brig's
// environment, so the two read the same variables.
func sigstoreCache() (string, error) {
	dir := os.Getenv("TUF_ROOT")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".sigstore", "root")
	}
	return filepath.Abs(dir)
}

// cosignLockPath is the lock for the cache the next cosign opens.
//
// Under ~/.brig whatever BRIG_STATE_DIR says: the cache does not follow that
// variable, so two brigs with different state directories still share it. Not
// in the cache itself, which is cosign's to lay out and to delete.
func cosignLockPath() (string, error) {
	cache, err := sigstoreCache()
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(cache))
	return filepath.Join(home, ".brig", "locks", "cosign-"+hex.EncodeToString(sum[:8])+".lock"), nil
}

// lockCosign waits until no other brig runs a cosign on the same Sigstore
// cache, and keeps them out until release is called. The lock goes with its
// process, so a brig that is killed holds nobody up.
//
// A lock that cannot be made is no error. The check goes on as it did before
// there was one, and cosign still decides whether the signature verifies. A
// wait that runs out is an error, because a cosign started then would most
// likely fail on the cache.
func lockCosign(notice *WaitNotice) (release func(), err error) {
	unlocked := func() {}
	path, err := cosignLockPath()
	if err != nil {
		return unlocked, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return unlocked, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return unlocked, nil
	}
	release = func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	err = flockRetry(f, syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return release, nil
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		_ = f.Close()
		return unlocked, nil
	}

	// A blocking flock and not a poll: the kernel hands the lock on in the
	// order the waiters came, so none of them is passed over until its time
	// runs out. Nothing interrupts it, so it waits on a goroutine.
	locked := make(chan error, 1)
	go func() { locked <- flockRetry(f, syscall.LOCK_EX) }()
	quiet, limit := time.NewTimer(cosignLockQuiet), time.NewTimer(cosignLockWait)
	defer quiet.Stop()
	defer limit.Stop()
	end := func() {}
	defer func() { end() }()
	for {
		select {
		case err := <-locked:
			if err != nil {
				_ = f.Close()
				return unlocked, nil
			}
			return release, nil
		case <-quiet.C:
			end = notice.waiting("waiting for another cosign to finish, since only one at a time can use its cache")
		case <-limit.C:
			// The lock may still come. It is given back at once then.
			go func() {
				<-locked
				_ = f.Close()
			}()
			return unlocked, &lockTimeoutError{path: path}
		}
	}
}

func flockRetry(f *os.File, how int) error {
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// runCosign is the one way brig starts cosign: run, with the cache to itself.
func (p Policy) runCosign(env []string, args ...string) (string, error) {
	release, err := lockCosign(p.Waiting)
	if err != nil {
		return "", err
	}
	defer release()
	return run(env, p.Cosign, args...)
}
