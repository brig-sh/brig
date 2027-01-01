package wrap

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/verify"
)

// Another start is writing the kernel while this one gets to the digest check.
// The check waits for it. It used to hash the half-written file and refuse the
// boot with exit 5.
func TestTheDigestCheckWaitsForAnotherStartsFetch(t *testing.T) {
	registryServes(t, published())
	assets := writeBootAssets(t, publishedKernel[:5], publishedInitrd, false)
	c, rr := digestRun(t, verify.Warn, assets)
	dir, err := os.Open(filepath.Dir(assets.Kernel))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		err = c.EnsureRunning(creds.Set{})
	}()
	select {
	case <-done:
		t.Fatalf("the check did not wait for the fetch under way: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := os.WriteFile(assets.Kernel, publishedKernel, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	<-done

	reachedRun(t, "warn", rr)
}
