//go:build darwin || linux

package wrap

import (
	"os"
	"path/filepath"
	"syscall"
)

// lockIndex takes an exclusive lock on the state file name, and returns the
// release. The lock is a file beside the store, so the atomic rename that
// writeIndex ends with does not swap out the file a holder is locking.
//
// The claim index is a read-modify-write, and two brig processes doing one at
// once is the ordinary case: two `brig rm` run in parallel each read the file
// before either writes it back, and the last rename puts back its own copy,
// so a claim the other one dropped is left behind for good (#431).
func lockIndex(name string) (func(), error) {
	path, err := indexPath(name)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
