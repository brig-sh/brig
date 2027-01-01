package wrap

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/verify"
)

// holdCosignFor keeps every cosign of this process waiting for d, as another
// brig that runs one does. The first check makes the lock file, so there has
// to have been one.
func holdCosignFor(t *testing.T, d time.Duration) {
	t.Helper()
	locks, err := filepath.Glob(filepath.Join(os.Getenv("HOME"), ".brig", "locks", "cosign-*.lock"))
	if err != nil || len(locks) != 1 {
		t.Fatalf("locks = %v, %v, want one", locks, err)
	}
	f, err := os.OpenFile(locks[0], os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(d, func() { _ = f.Close() })
}

// A run that waits for the cosign of another says so on the line a long
// operation is reported on, and -q keeps it quiet. Both of its checks, the
// image's and the record's, say it through the same notice.
func TestARunSaysThatItWaitsForAnotherCosign(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TUF_ROOT", "")
	for _, tc := range []struct {
		level Verbosity
		want  int
	}{{Normal, 1}, {Quiet, 0}} {
		assets := runtimeBundleDir(t, publishedKernel)
		c, _, _ := bundleRecordRun(t, bundleRuntime{kind: "hull", linuxHull: true}, verify.Warn, assets, "ok")
		progress := &bytes.Buffer{}
		c.Progress, c.Verbosity = progress, tc.level
		if err := c.verifyBootAssets(); err != nil {
			t.Fatal(err)
		}
		if err := c.checkBootDigests(assets); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			holdCosignFor(t, 1100*time.Millisecond)
			if err := c.checkBootDigests(assets); err != nil {
				t.Fatal(err)
			}
		}
		if got := strings.Count(progress.String(), "brig: waiting for another cosign to finish"); got != tc.want {
			t.Errorf("level %v: said %d times, want %d:\n%s", tc.level, got, tc.want, progress)
		}
	}
}

// Every check a run makes carries that notice.
func TestEveryCheckOfARunCanSayThatItWaits(t *testing.T) {
	tag, digest := checkTag, checkDigest
	t.Cleanup(func() { checkTag, checkDigest = tag, digest })
	asked := map[string]bool{}
	note := func(what string, p verify.Policy) verify.Result {
		asked[what] = p.Waiting != nil
		return verify.Result{Policy: p, Outcome: verify.Verified, Digest: testDigest}
	}
	checkTag = func(p verify.Policy, _ string) verify.Result { return note("tag", p) }
	checkDigest = func(p verify.Policy, ref, _ string) verify.Result { return note(ref, p) }
	registryServes(t, published())

	c, _ := digestRun(t, verify.Warn, goodAssets(t))
	_, _, _ = c.verifyTag(), c.verifyDigest(), c.verifyBootAssets()

	if len(asked) != 3 {
		t.Fatalf("asked %v, want three checks", asked)
	}
	for what, ok := range asked {
		if !ok {
			t.Errorf("the check of %s waits without a word", what)
		}
	}
}
