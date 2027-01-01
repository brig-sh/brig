package runtime

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/brig-sh/brig/internal/verify"
)

// Every start of a GenericBoot profile on a host reads one kernel and one
// initrd, and oras writes both in place. So a start could find a file another
// start was still writing, take it as present because it was not empty, and
// refuse the boot because its digest was not the one the bundle lists. Of 48
// starts at once with no assets on disk, more than half were refused.
//
// A fetch therefore holds the directory alone, and a start that looks for the
// files or hashes them shares it.

// HoldBootAssets keeps every other brig from fetching into dir, a directory
// brig chose, until release is called. It waits for a fetch that is under way
// and says so on notice. Any number of starts hold the directory at once.
func HoldBootAssets(dir string, notice io.Writer) (release func()) {
	return lockBootAssets(dir, syscall.LOCK_SH, notice)
}

// lockBootAssets takes a lock on dir itself, shared or exclusive as how says.
//
// The directory and not a file beside it, so a directory brig may only read is
// locked too and nothing is left in it. The lock goes with its process, so a
// brig killed in the middle of a fetch holds nobody up.
//
// A directory that is not there or cannot be locked is no error: the start
// goes on as it did before there was a lock, and the digests still decide
// whether the files boot.
func lockBootAssets(dir string, how int, notice io.Writer) (release func()) {
	f, err := os.Open(dir)
	if err != nil {
		return func() {}
	}
	err = flockRetry(f, how|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		// Said, because the wait is as long as the other start's download.
		end := announce(notice, "waiting for another start to finish with the kernel and initrd in "+dir,
			"the other start is done")
		err = flockRetry(f, how)
		end(err == nil)
	}
	if err != nil {
		_ = f.Close()
		return func() {}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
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

// arrived reports whether dir already holds the bundle a replace asks for: the
// record names its digest and the files are the ones it lists. Starts that
// find an older bundle at the same moment each ask for a replace, and the
// first one to hold the directory does it for all of them.
//
// It decides only whether to download. wrap compares the files with the
// verified bundle after this, whatever the record says.
func (b BootFetch) arrived(dir string) bool {
	_, digest, pinned := strings.Cut(b.Ref, "@")
	if !b.Replace || !pinned {
		return false
	}
	recorded, files, err := verify.RecordedBundle(dir)
	if err != nil || recorded != digest {
		return false
	}
	for _, name := range []string{bootKernelName(), bootInitrdName} {
		got, err := verify.FileDigest(filepath.Join(dir, name))
		if err != nil || got != files[name] {
			return false
		}
	}
	return true
}
