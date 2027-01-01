package wrap

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// bootWorld is one process that starts sandboxes of a genericBoot profile,
// whose image verifies: an empty memory of boot checks, a clock, and a count of
// the checks that reached cosign and of the manifests read.
type bootWorld struct {
	checks, reads atomic.Int32
	mu            sync.Mutex
	now           time.Time
	// answer is what cosign says of the bundle.
	answer verify.Result
	// readErr is why the registry does not hand the manifest out.
	readErr error
	// takes is how long cosign takes.
	takes time.Duration
}

func newBootWorld(t *testing.T) *bootWorld {
	t.Helper()
	w := &bootWorld{now: time.Now(), answer: verify.Result{Outcome: verify.Verified, Digest: testDigest}}
	memo, clock, check, read := bootChecks, bootCheckNow, checkDigest, registryDigests
	t.Cleanup(func() { bootChecks, bootCheckNow, checkDigest, registryDigests = memo, clock, check, read })
	bootChecks = newBootMemo()
	bootCheckNow = func() time.Time {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.now
	}
	checkDigest = func(p verify.Policy, ref, _ string) verify.Result {
		if p.Registry != verify.BootAssetsPolicy().Registry {
			return verify.Result{Policy: p, Image: ref, Outcome: verify.Verified, Digest: testDigest}
		}
		w.checks.Add(1)
		time.Sleep(w.takes)
		res := w.answer
		res.Policy, res.Image = p, ref
		return res
	}
	registryDigests = func(_, digest string) (verify.BootDigests, error) {
		w.reads.Add(1)
		if w.readErr != nil {
			return nil, w.readErr
		}
		return published(), nil
	}
	t.Setenv("BRIG_BOOT_ASSETS", "")
	return w
}

func (w *bootWorld) pass(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

// prepare is a run that is ready for EnsureRunning. Every one has the same
// cosign, as the starts of one process do.
func (w *bootWorld) prepare(t *testing.T, mode verify.Mode, assets runtime.BootAssets) (*Config, *resolvingRuntime) {
	t.Helper()
	ref := os.Getenv("BRIG_BOOT_ASSETS_REF")
	c, rr := digestRun(t, mode, assets)
	t.Setenv("BRIG_BOOT_ASSETS_REF", ref)
	c.VerifyPolicy.Cosign = "cosign"
	return c, rr
}

func (w *bootWorld) start(t *testing.T, mode verify.Mode, assets runtime.BootAssets) (*Config, *resolvingRuntime, error) {
	t.Helper()
	c, rr := w.prepare(t, mode, assets)
	return c, rr, c.EnsureRunning(creds.Set{})
}

func (w *bootWorld) wantChecks(t *testing.T, what string, want int32) {
	t.Helper()
	if got := w.checks.Load(); got != want {
		t.Errorf("%s: %d signature checks so far, want %d", what, got, want)
	}
}

func goodAssets(t *testing.T) runtime.BootAssets {
	t.Helper()
	return writeBootAssets(t, publishedKernel, publishedInitrd, false)
}

// The second start of the same bundle asks neither cosign nor the registry,
// and still says the boot assets verified, because their files were compared.
func TestAVerifiedBootCheckStandsForTheNextStart(t *testing.T) {
	w := newBootWorld(t)
	assets := goodAssets(t)
	for _, what := range []string{"first", "second"} {
		c, rr, _ := w.start(t, verify.Warn, assets)
		reachedRun(t, what, rr)
		if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, "boot assets verified") {
			t.Errorf("%s: the summary does not name the boot assets:\n%s", what, said)
		}
	}
	w.wantChecks(t, "two starts", 1)
	if got := w.reads.Load(); got != 1 {
		t.Errorf("the manifest was read %d times, want once", got)
	}
}

// Negative: every outcome but a signature that verified is asked again by the
// next start, and so is a signature whose manifest could not be read.
func TestOnlyAVerifiedBootCheckIsRemembered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  verify.Result
		readErr error
	}{
		{name: "not ours", answer: verify.Result{Outcome: verify.NotOurs, Digest: testDigest}},
		{name: "no tooling", answer: verify.Result{Outcome: verify.NoTooling, Digest: testDigest}},
		{name: "unresolved", answer: verify.Result{Outcome: verify.Unresolved, Digest: testDigest}},
		{name: "failed", answer: verify.Result{Outcome: verify.Failed, Digest: testDigest}},
		{name: "mismatch", answer: verify.Result{Outcome: verify.Mismatch, Digest: testDigest}},
		{name: "resolve timed out", answer: verify.Result{Outcome: verify.Unresolved, Digest: testDigest, TimedOut: true}},
		{name: "signature timed out", answer: verify.Result{Outcome: verify.Failed, Digest: testDigest, TimedOut: true}},
		{name: "no manifest", answer: verify.Result{Outcome: verify.Verified, Digest: testDigest},
			readErr: errors.New("GET manifest: 503")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newBootWorld(t)
			w.answer, w.readErr = tc.answer, tc.readErr
			assets := goodAssets(t)
			_, _, _ = w.start(t, verify.Warn, assets)
			w.wantChecks(t, "first start", 1)
			_, _, _ = w.start(t, verify.Warn, assets)
			w.wantChecks(t, "second start", 2)
		})
	}
	for name, check := range map[string]bootCheck{
		"timed out": {res: verify.Result{Outcome: verify.Verified, Digest: testDigest, TimedOut: true}},
		"no digest": {res: verify.Result{Outcome: verify.Verified}},
		"no manifest": {res: verify.Result{Outcome: verify.Verified, Digest: testDigest},
			filesErr: errors.New("GET manifest: 503")},
	} {
		if check.holds() {
			t.Errorf("a verified check may be remembered although: %s", name)
		}
	}
}

// Negative: a start that differs from the remembered one in anything the
// answer depends on makes its own check.
func TestABootCheckOfAnotherKeyIsNotUsed(t *testing.T) {
	policy := verify.BootAssetsPolicy()
	base := bootCheckKey{ref: "r:tag", mode: verify.Warn, policy: policy}
	for name, change := range map[string]func(*bootCheckKey){
		"reference": func(k *bootCheckKey) { k.ref = "r:other" },
		"mode":      func(k *bootCheckKey) { k.mode = verify.Require },
		"registry":  func(k *bootCheckKey) { k.policy.Registry += "x" },
		"identity":  func(k *bootCheckKey) { k.policy.Identity += "x" },
		"issuer":    func(k *bootCheckKey) { k.policy.Issuer += "x" },
		"cosign":    func(k *bootCheckKey) { k.policy.Cosign = "/opt/cosign" },
	} {
		m, runs := newBootMemo(), 0
		run := func() bootCheck {
			runs++
			return bootCheck{at: bootCheckNow(), res: verify.Result{Outcome: verify.Verified, Digest: testDigest}}
		}
		m.check(base, false, run)
		if _, remembered := m.check(base, false, run); !remembered || runs != 1 {
			t.Fatalf("%s: the same key was not remembered, so this case proves nothing", name)
		}
		other := base
		change(&other)
		if _, remembered := m.check(other, false, run); remembered || runs != 2 {
			t.Errorf("a check was used for a start with another %s", name)
		}
	}

	m := newBootMemo()
	m.check(base, false, func() bootCheck {
		return bootCheck{at: bootCheckNow(), res: verify.Result{Outcome: verify.Verified, Digest: testDigest}}
	})
	same, other := base, base
	same.digest, other.digest = testDigest, olderDigest
	if _, ok := m.lookup(same); !ok {
		t.Fatal("the digest that verified was not remembered, so the next case proves nothing")
	}
	if _, ok := m.lookup(other); ok {
		t.Error("a check of one digest was used for another")
	}
}

// The key a run uses is made of what that run was given.
func TestARunWithAnotherModeCosignOrReferenceChecksAgain(t *testing.T) {
	w := newBootWorld(t)
	assets := goodAssets(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantChecks(t, "warn", 1)
	_, _, _ = w.start(t, verify.Require, assets)
	w.wantChecks(t, "require", 2)
	c, _ := w.prepare(t, verify.Warn, assets)
	c.VerifyPolicy.Cosign = "/opt/cosign"
	_ = c.EnsureRunning(creds.Set{})
	w.wantChecks(t, "another cosign", 3)
	t.Setenv("BRIG_BOOT_ASSETS_REF", runtime.BootAssetsRepo+":another")
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantChecks(t, "another reference", 4)
}

// The window is counted from the check, not from its last use.
func TestABootCheckEndsAfterFiveMinutes(t *testing.T) {
	w := newBootWorld(t)
	assets := goodAssets(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.pass(5*time.Minute - time.Second)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantChecks(t, "inside five minutes", 1)
	w.pass(time.Second)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantChecks(t, "after five minutes", 2)
	w.pass(-time.Minute)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantChecks(t, "a clock set back to before the check", 3)
}

// slowResolve is a resolve during which something else happens.
type slowResolve struct {
	*resolvingRuntime
	during func()
}

func (s slowResolve) ResolveBootAssets(f runtime.BootFetch, n, p io.Writer) (runtime.BootAssets, error) {
	s.during()
	return s.resolvingRuntime.ResolveBootAssets(f, n, p)
}

// A download between the two halves of the check can outlast the window, and
// then the start makes the whole check.
func TestABootCheckThatEndsDuringTheResolveIsNotUsed(t *testing.T) {
	w := newBootWorld(t)
	assets := goodAssets(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	c, rr := w.prepare(t, verify.Warn, assets)
	c.Runtime = slowResolve{rr, func() { w.pass(6 * time.Minute) }}

	_ = c.EnsureRunning(creds.Set{})

	reachedRun(t, "after a slow resolve", rr)
	w.wantChecks(t, "after a slow resolve", 2)
}

// The files are hashed on a start that uses a remembered check too. A kernel
// that changed ends the entry, and the start makes the whole check, which
// refuses it as a first start would.
func TestAChangedKernelEndsTheRememberedCheck(t *testing.T) {
	w := newBootWorld(t)
	assets := goodAssets(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	if err := os.WriteFile(assets.Kernel, modifiedKernel, 0o644); err != nil {
		t.Fatal(err)
	}

	c, rr, err := w.start(t, verify.Warn, assets)

	refused(t, "changed kernel", err, rr)
	w.wantChecks(t, "changed kernel", 2)
	if said := c.Err.(*bytes.Buffer).String(); strings.Contains(said, "boot assets verified") {
		t.Errorf("the summary claimed a changed kernel verified:\n%s", said)
	}

	// The whole check counts, not only the files: here it fails, and with the
	// kernel put back nothing is left that a later start could use.
	w.answer = verify.Result{Outcome: verify.Failed, Digest: testDigest, Detail: "no matching signatures"}
	_, rr, err = w.start(t, verify.Warn, assets)
	refused(t, "signature withdrawn", err, rr)
	if !strings.Contains(err.Error(), "no matching signatures") {
		t.Errorf("the refusal is not the one of the new check: %v", err)
	}
	if err := os.WriteFile(assets.Kernel, publishedKernel, 0o644); err != nil {
		t.Fatal(err)
	}
	_, rr, err = w.start(t, verify.Warn, assets)
	refused(t, "the dropped entry", err, rr)
	w.wantChecks(t, "the dropped entry", 4)
}

// writerFunc is a writer that hands each write to a function.
type writerFunc func(string)

func (f writerFunc) Write(p []byte) (int, error) { f(string(p)); return len(p), nil }

// The whole check is a new one even when another start left a remembered check
// behind since this one dropped its own.
func TestAChangedKernelIsNotCheckedAgainstAnotherStartsCheck(t *testing.T) {
	w := newBootWorld(t)
	assets := goodAssets(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	if err := os.WriteFile(assets.Kernel, modifiedKernel, 0o644); err != nil {
		t.Fatal(err)
	}
	c, rr := w.prepare(t, verify.Warn, assets)
	c.Verbosity = Verbose
	again := 0
	c.Progress = writerFunc(func(line string) {
		if !strings.Contains(line, "checking again") {
			return
		}
		if again++; again == 1 {
			key := *c.bundleMemo
			key.digest = ""
			bootChecks.check(key, false, func() bootCheck { return checkBootBundle(key.policy, key.ref) })
		}
	})

	err := c.EnsureRunning(creds.Set{})

	refused(t, "changed kernel", err, rr)
	w.wantChecks(t, "the first start, the other one and this one", 3)
	if again != 1 {
		t.Errorf("this start took a remembered check %d times, want once", again)
	}
}

// An older bundle's files are fetched again after a whole check, as on a first
// start.
func TestAnOlderBundleUnderARememberedCheckIsFetchedAgain(t *testing.T) {
	w := newBootWorld(t)
	_, _, _ = w.start(t, verify.Warn, goodAssets(t))
	assets := writeBootAssets(t, olderKernel, olderInitrd, false)
	writeRecord(t, assets, olderDigest, olderBundle())
	c, rr := w.prepare(t, verify.Warn, assets)
	fetchesPublished(t, rr)

	_ = c.EnsureRunning(creds.Set{})

	reachedRun(t, "older bundle", rr)
	w.wantChecks(t, "older bundle", 2)
	if len(rr.fetches) != 2 || !rr.fetches[1].Replace {
		t.Errorf("the older bundle was not fetched over: %+v", rr.fetches)
	}
}

// Negative: a directory named in BRIG_BOOT_ASSETS neither leaves a check
// behind nor uses one.
func TestANamedDirectoryIsNeverRemembered(t *testing.T) {
	w := newBootWorld(t)
	named := writeBootAssets(t, publishedKernel, publishedInitrd, true)
	t.Setenv("BRIG_BOOT_ASSETS", t.TempDir())
	_, rr, _ := w.start(t, verify.Warn, named)
	reachedRun(t, "named", rr)
	_, _, _ = w.start(t, verify.Warn, named)
	w.wantChecks(t, "two starts from a named directory", 2)

	t.Setenv("BRIG_BOOT_ASSETS", "")
	_, _, _ = w.start(t, verify.Warn, goodAssets(t))
	w.wantChecks(t, "brig's own directory after a named one", 3)

	t.Setenv("BRIG_BOOT_ASSETS", t.TempDir())
	_, _, _ = w.start(t, verify.Warn, named)
	w.wantChecks(t, "a named directory after brig's own", 4)
}

// 32 starts that find nothing remembered at the same moment make one check.
func TestStartsAtOnceShareOneBootCheck(t *testing.T) {
	w := newBootWorld(t)
	w.takes = 200 * time.Millisecond
	assets := goodAssets(t)
	type run struct {
		c  *Config
		rr *resolvingRuntime
	}
	runs := make([]run, 32)
	for i := range runs {
		c, rr := w.prepare(t, verify.Warn, assets)
		runs[i] = run{c, rr}
	}
	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Go(func() { _ = r.c.verifyBootAssets(); _ = r.c.checkBootDigests(assets) })
	}
	wg.Wait()
	w.wantChecks(t, "32 starts", 1)
	for i, r := range runs {
		if len(r.c.verified) != 1 {
			t.Errorf("start %d did not verify its boot assets: %q", i, r.c.Err)
		}
	}
}

// 32 starts that wait for one check get its result when it fails, each of
// them, and the next start asks again. A check that panics reads as failed to
// the starts waiting for it, never as the zero Outcome, which is Verified.
func TestAFailedBootCheckReachesEveryWaitingStartAndIsNotKept(t *testing.T) {
	for _, panics := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			m, key := newBootMemo(), bootCheckKey{ref: "r:tag", mode: verify.Warn}
			var runs, failed atomic.Int32
			release := make(chan struct{})
			run := func() bootCheck {
				runs.Add(1)
				<-release
				if panics {
					panic("cosign")
				}
				return bootCheck{at: bootCheckNow(), res: verify.Result{Outcome: verify.Failed, Digest: testDigest}}
			}
			var wg sync.WaitGroup
			for range 32 {
				wg.Go(func() {
					defer func() { _ = recover() }()
					check, remembered := m.check(key, false, run)
					if check.res.Outcome == verify.Failed && !remembered {
						failed.Add(1)
					}
				})
			}
			synctest.Wait()
			close(release)
			wg.Wait()
			if runs.Load() != 1 {
				t.Errorf("panics %v: 32 starts at once ran %d checks, want 1", panics, runs.Load())
			}
			want := int32(32)
			if panics {
				want = 31 // the start that ran it has the panic instead
			}
			if failed.Load() != want {
				t.Errorf("panics %v: %d starts got the failure, want %d", panics, failed.Load(), want)
			}
			if len(m.entries) != 0 || len(m.flights) != 0 {
				t.Errorf("panics %v: a failed check was kept: %v %v", panics, m.entries, m.flights)
			}
		})
	}
}
