//go:build darwin || linux

package wrap

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// takeIndexLock holds the claim index's lock the way another brig process
// would: an exclusive flock on the lock file beside the index. It does not call
// lockIndex, so this test compiles on a tree that has no such helper.
func takeIndexLock(t *testing.T) (release func()) {
	t.Helper()
	path, err := indexPath(slugClaimIndexName)
	if err != nil {
		t.Fatalf("could not locate the claim index: %v", err)
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("could not open the index lock file: %v", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		t.Fatalf("could not take the index lock: %v", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

// Two removals in parallel each read the claim index before either writes it,
// and the last rename puts back its own copy, so the other removal's delete is
// lost and the claim stays for good (#431). The removal must wait for the
// index lock, the way the runtime's own stores do.
func TestForgetSlugClaimWaitsForTheIndexLock(t *testing.T) {
	isolateState(t)

	prod := mustLoad(t, Options{Name: "acme-corp-prod"})
	if err := prod.claimSlug(); err != nil {
		t.Fatalf("the first name could not claim: %v", err)
	}

	// Another brig process is mid-write: it holds the lock.
	release := takeIndexLock(t)

	done := make(chan struct{})
	go func() {
		ForgetSlugClaim(prod.VMName)
		close(done)
	}()

	select {
	case <-done:
		release()
		t.Fatal("ForgetSlugClaim returned while another holder had the slug-claim index lock")
	case <-time.After(200 * time.Millisecond):
	}

	release()
	<-done

	retyped := mustLoad(t, Options{Name: "Acme Corp Prod"})
	if err := retyped.claimSlug(); err != nil {
		t.Errorf("the removal did not release the claim once the lock was free: %v", err)
	}
}
