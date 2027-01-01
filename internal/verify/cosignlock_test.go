package verify

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestMain points HOME at a scratch directory. The lock on cosign's cache is
// kept under ~/.brig, and a case that runs a stand-in cosign would otherwise
// leave one in the home of whoever runs the tests, and wait for their brig.
func TestMain(m *testing.M) {
	if home := os.Getenv(lockChildHome); home != "" {
		_ = os.Setenv("HOME", home)
		os.Exit(m.Run())
	}
	home, err := os.MkdirTemp("", "brig-verify-home-")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("HOME", home); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

// lockedOut is what cosign 3.1.3 prints when another one has tuf.db open.
const lockedOut = "Error: setting up clients and keys: getting rekor public keys: " +
	"creating cached local store: resource temporarily unavailable"

// exclusiveCosign is a stand-in cosign that fails as the real one does when
// it finds its cache in use by another. It returns the policy that runs it.
func exclusiveCosign(t *testing.T) Policy {
	t.Helper()
	t.Setenv("TUF_ROOT", t.TempDir())
	bin := filepath.Join(t.TempDir(), "cosign")
	script := "#!/bin/sh\n" +
		"mkdir \"$TUF_ROOT/busy\" 2>/dev/null || { echo '" + lockedOut + "' >&2; exit 1; }\n" +
		"sleep 0.05\nrmdir \"$TUF_ROOT/busy\"\necho 'Verified OK' >&2\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	p := RuntimeBundlePolicy()
	p.Cosign = bin
	return p
}

// 12 checks at the same moment in one process each find the cache free.
func TestChecksAtOnceTakeTurnsWithCosign(t *testing.T) {
	p := exclusiveCosign(t)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if res := p.Blob("c.txt", "c.sig", "c.pem"); res.Outcome != Verified {
				t.Errorf("a check found the cache in use: %v (%s)", res.Outcome, res.Detail)
			}
		})
	}
	wg.Wait()
}

// The processes of TestProcessesAtOnceTakeTurnsWithCosign run this one, with
// the cosign to use named.
const (
	lockChildEnv  = "BRIG_TEST_LOCK_CHILD"
	lockChildHome = "BRIG_TEST_LOCK_HOME"
)

func TestCosignLockChild(t *testing.T) {
	bin := os.Getenv(lockChildEnv)
	if bin == "" {
		t.Skip("run by TestProcessesAtOnceTakeTurnsWithCosign")
	}
	p := RuntimeBundlePolicy()
	p.Cosign = bin
	for range 3 {
		if res := p.Blob("c.txt", "c.sig", "c.pem"); res.Outcome != Verified {
			t.Errorf("a check found the cache in use: %v (%s)", res.Outcome, res.Detail)
		}
	}
}

// So do 8 processes, which is what 8 brig runs are. They have state
// directories of their own, because cosign's cache does not follow those.
func TestProcessesAtOnceTakeTurnsWithCosign(t *testing.T) {
	p := exclusiveCosign(t)
	// The children's TestMain gives each a home of its own, so they are told
	// to keep this one.
	home := t.TempDir()
	var wg sync.WaitGroup
	for i := range 8 {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCosignLockChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), lockChildEnv+"="+p.Cosign, lockChildHome+"="+home,
			fmt.Sprintf("BRIG_STATE_DIR=%s/state-%d", home, i))
		wg.Go(func() {
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("process %d: %v\n%s", i, err, out)
			}
		})
	}
	wg.Wait()
}

// holdCosign takes the lock as another brig would, until release is called.
func holdCosign(t *testing.T) (path string, release func()) {
	t.Helper()
	path, err := cosignLockPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = f.Close() }) }
	t.Cleanup(release)
	return path, release
}

func lockLimits(t *testing.T, wait, quiet time.Duration) {
	t.Helper()
	w, q := cosignLockWait, cosignLockQuiet
	t.Cleanup(func() { cosignLockWait, cosignLockQuiet = w, q })
	cosignLockWait, cosignLockQuiet = wait, quiet
}

// Every cosign brig starts waits for its turn, and one that does not get it
// ends as a cosign that timed out at the same step does, naming the lock.
// Negative: none of them starts a cosign.
func TestACheckThatNeverGetsItsTurnReadsAsATimeout(t *testing.T) {
	isolateDocker(t)
	t.Setenv("TUF_ROOT", t.TempDir())
	lockLimits(t, 50*time.Millisecond, time.Minute)
	origLook, origRun := lookPath, run
	t.Cleanup(func() { lookPath, run = origLook, origRun })
	lookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
	const image = "ghcr.io/brig-sh/claude-code:arm64"
	p := DefaultPolicy()

	ran := 0
	run = func([]string, string, ...string) (string, error) { ran++; return "", nil }

	path, _ := holdCosign(t)
	for what, tc := range map[string]struct {
		check func() Result
		want  Outcome
	}{
		"tag":     {func() Result { return p.Image(image) }, Failed},
		"resolve": {func() Result { return p.Verify(image, "") }, Unresolved},
		"blob":    {func() Result { return RuntimeBundlePolicy().Blob("c.txt", "c.sig", "c.pem") }, Unresolved},
	} {
		res := tc.check()
		if res.Outcome != tc.want || !res.TimedOut {
			t.Errorf("%s: %v, timed out %v, want %v and timed out", what, res.Outcome, res.TimedOut, tc.want)
		}
		if !strings.Contains(res.Detail, path) {
			t.Errorf("%s: the detail does not name the lock %s: %s", what, path, res.Detail)
		}
	}
	if ran != 0 {
		t.Errorf("%d cosigns were started without the lock", ran)
	}
}

// The signature check behind a resolve takes its own turn. The resolve gives
// the lock back, and another brig may have it before the check does.
func TestTheSignatureCheckTakesATurnOfItsOwn(t *testing.T) {
	isolateDocker(t)
	t.Setenv("TUF_ROOT", t.TempDir())
	origLook, origRun := lookPath, run
	t.Cleanup(func() { lookPath, run = origLook, origRun })
	lookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
	path, err := cosignLockPath()
	if err != nil {
		t.Fatal(err)
	}
	var held []string
	run = func(_ []string, _ string, args ...string) (string, error) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Errorf("cosign %s ran without the lock", args[0])
		}
		held = append(held, args[0])
		return sigTag("ghcr.io/brig-sh/claude-code"), nil
	}
	if res := DefaultPolicy().Verify("ghcr.io/brig-sh/claude-code:arm64", ""); res.Outcome != Verified {
		t.Fatalf("outcome = %v (%s)", res.Outcome, res.Detail)
	}
	if got := strings.Join(held, " "); got != "triangulate verify" {
		t.Errorf("ran %q, want a resolve and a check", got)
	}
}

// The wait is not part of the time cosign gets to answer.
func TestTheWaitForATurnIsNotPartOfCosignsTime(t *testing.T) {
	p := exclusiveCosign(t)
	orig := cosignTimeout
	t.Cleanup(func() { cosignTimeout = orig })
	cosignTimeout = 500 * time.Millisecond
	_, release := holdCosign(t)
	time.AfterFunc(700*time.Millisecond, release)

	if res := p.Blob("c.txt", "c.sig", "c.pem"); res.Outcome != Verified {
		t.Errorf("a check that waited longer than cosignTimeout is %v (%s)", res.Outcome, res.Detail)
	}
}

// A check says that it waits once it has for cosignLockQuiet, and a run that
// makes several says it once. One that gets its turn sooner says nothing.
func TestAWaitForATurnIsSaidOnce(t *testing.T) {
	p := exclusiveCosign(t)
	var said, ended atomic.Int32
	p.Waiting = NewWaitNotice(func(what string) func() {
		if !strings.Contains(what, "waiting for another cosign") {
			t.Errorf("said %q", what)
		}
		said.Add(1)
		return func() { ended.Add(1) }
	})
	wait := func(quiet time.Duration) {
		lockLimits(t, time.Minute, quiet)
		_, release := holdCosign(t)
		time.AfterFunc(100*time.Millisecond, release)
		if res := p.Blob("c.txt", "c.sig", "c.pem"); res.Outcome != Verified {
			t.Errorf("outcome = %v (%s)", res.Outcome, res.Detail)
		}
	}
	wait(time.Minute)
	if said.Load() != 0 {
		t.Error("a short wait was said")
	}
	wait(10 * time.Millisecond)
	wait(10 * time.Millisecond)
	if said.Load() != 1 || ended.Load() != 1 {
		t.Errorf("said %d times and ended %d, want once each", said.Load(), ended.Load())
	}
}

// The lock is one for each cache: the one in the home directory, or TUF_ROOT,
// by its absolute path. It is under ~/.brig whatever the state directory is,
// and never in the cache.
func TestTheLockIsNamedAfterTheCache(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TUF_ROOT", "")
	path := func() string {
		t.Helper()
		p, err := cosignLockPath()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	usual := path()
	if filepath.Dir(usual) != filepath.Join(home, ".brig", "locks") {
		t.Errorf("the lock is %s, not in brig's directory", usual)
	}
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	if path() != usual {
		t.Error("the lock follows BRIG_STATE_DIR, and the cache does not")
	}
	t.Setenv("TUF_ROOT", filepath.Join(home, ".sigstore", "root"))
	if path() != usual {
		t.Error("the same cache named in TUF_ROOT has another lock")
	}
	t.Setenv("TUF_ROOT", filepath.Join(home, "other"))
	other := path()
	if other == usual {
		t.Error("two caches share a lock")
	}
	t.Chdir(home)
	t.Setenv("TUF_ROOT", "other")
	if path() != other {
		t.Error("a relative TUF_ROOT has another lock than the directory it names")
	}
}

// A home brig cannot write to leaves the check as it was before the lock.
func TestACheckWithNowhereToLockStillRuns(t *testing.T) {
	p := exclusiveCosign(t)
	home := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(home, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if res := p.Blob("c.txt", "c.sig", "c.pem"); res.Outcome != Verified {
		t.Errorf("outcome = %v (%s)", res.Outcome, res.Detail)
	}
}
