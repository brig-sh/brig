package wrap

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// racingRuntime is one runtime that several commands drive at once. It holds
// one sandbox, as hull does for one name: a boot over it is refused, and it is
// neither listed nor found until the boot has returned. onRun, when set, runs
// inside each boot, before the sandbox is there.
type racingRuntime struct {
	runtime.Runtime
	workspace string
	onRun     func()

	mu      sync.Mutex
	up      bool
	held    bool
	booting bool
	boots   int
	stops   int
	// clash is a removal that reached the runtime while it was booting.
	clash bool
}

func (r *racingRuntime) Kind() string                { return "hull" }
func (r *racingRuntime) LogsHint(name string) string { return "hull logs " + name }
func (r *racingRuntime) Probe(runtime.ExecSpec) bool { return true }
func (r *racingRuntime) Running(string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.up, nil
}
func (r *racingRuntime) Exists(string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held, nil
}

func (r *racingRuntime) Stop(string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stops++
	r.up = false
	return nil
}

func (r *racingRuntime) Remove(string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clash = r.clash || r.booting
	if !r.held {
		return errors.New("instance not found")
	}
	r.up, r.held = false, false
	return nil
}

func (r *racingRuntime) Run(runtime.RunSpec) error {
	r.mu.Lock()
	if r.held || r.booting {
		r.mu.Unlock()
		return errors.New("instance already exists")
	}
	r.booting = true
	r.boots++
	r.mu.Unlock()
	if r.onRun != nil {
		r.onRun()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.booting, r.up, r.held = false, true, true
	return nil
}

func (r *racingRuntime) Output(spec runtime.ExecSpec) (string, error) {
	argv := make([]string, len(spec.Cmd))
	for i, arg := range spec.Cmd {
		if strings.HasSuffix(arg, "/"+markerFile) {
			arg = filepath.Join(r.workspace, markerFile)
		}
		argv[i] = arg
	}
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	return string(out), err
}

func (r *racingRuntime) count() (boots, stops int, clash bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.boots, r.stops, r.clash
}

// racing is a runtime whose first boot stops at booting until release is
// closed, and a loader of commands for the one session on it.
func racing(t *testing.T) (rt *racingRuntime, load func() *Config, booting, release chan struct{}) {
	t.Helper()
	isolateHome(t)
	t.Setenv("BRIG_VERIFY", "off")
	rt = &racingRuntime{}
	booting, release = make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	var once sync.Once
	rt.onRun = func() {
		once.Do(func() { close(booting) })
		<-release
	}
	load = func() *Config {
		c := mustLoadAs(t, "ubuntu", Options{})
		c.Runtime = rt
		rt.workspace = c.Workspace
		return c
	}
	return rt, load, booting, release
}

// start runs f in a goroutine and returns where its answer arrives.
func start(f func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

func answer(t *testing.T, what string, c <-chan error) error {
	t.Helper()
	select {
	case err := <-c:
		return err
	case <-time.After(20 * time.Second):
		t.Fatalf("%s did not finish", what)
		return nil
	}
}

// reached waits for the boot to begin, and fails when a run ends without one.
func reached(t *testing.T, booting <-chan struct{}, runs ...<-chan error) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case <-booting:
			return
		case <-deadline:
			t.Fatal("no run reached the boot")
		case <-time.After(10 * time.Millisecond):
		}
		for _, r := range runs {
			select {
			case err := <-r:
				t.Fatalf("a run ended before it booted: %v", err)
			default:
			}
		}
	}
}

// settle is long enough for a command that nothing holds back to have done its
// damage, and is only ever waited for in full by one that is held back.
const settle = 300 * time.Millisecond

// A first boot has no session on record until the runtime has started the
// sandbox, and the runtime does not know the sandbox before that either. A
// second run took the home the first was booting on for one nobody owned, and
// deleted it.
func TestASecondRunLeavesTheHomeOfABootInProgress(t *testing.T) {
	rt, load, booting, release := racing(t)
	first, second := load(), load()

	a := start(func() error { return first.EnsureRunning(creds.Set{}) })
	reached(t, booting, a)
	kept := filepath.Join(first.Workspace, "kept")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	b := start(func() error { return second.EnsureRunning(creds.Set{}) })
	time.Sleep(settle)
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the second run deleted the home the first is booting on: %v", err)
	}
	close(release)

	if err := answer(t, "the first run", a); err != nil {
		t.Errorf("the first run failed: %v", err)
	}
	if err := answer(t, "the second run", b); err != nil {
		t.Errorf("the second run failed: %v", err)
	}
	if boots, _, clash := rt.count(); boots != 1 || clash {
		t.Errorf("boots = %d, a removal during a boot = %v; want one boot and none", boots, clash)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the home did not survive the two runs: %v", err)
	}
}

// Two commands on a session that is on record and stopped: one boots it and
// the other uses what it booted.
func TestTwoRunsOfAStoppedSessionBootItOnce(t *testing.T) {
	rt, load, booting, release := racing(t)
	seed := load()
	bootHome(t, seed)
	seed.recordPosture()
	first, second := load(), load()

	a := start(func() error { return first.EnsureRunning(creds.Set{}) })
	b := start(func() error { return second.EnsureRunning(creds.Set{}) })
	reached(t, booting, a, b)
	time.Sleep(settle)
	close(release)

	for _, c := range []<-chan error{a, b} {
		if err := answer(t, "a run", c); err != nil {
			t.Errorf("a run failed: %v", err)
		}
	}
	if boots, _, clash := rt.count(); boots != 1 || clash {
		t.Errorf("boots = %d, a removal during a boot = %v; want one boot and none", boots, clash)
	}
}

// A removal does not take the instance or the home from under a boot. It does
// stop the sandbox at once, before it waits.
func TestRemoveWaitsForABootAndStopsItFirst(t *testing.T) {
	rt, load, booting, release := racing(t)
	run, rm := load(), load()

	a := start(func() error { return run.EnsureRunning(creds.Set{}) })
	reached(t, booting, a)
	b := start(rm.Remove)
	time.Sleep(settle)
	_, stops, clash := rt.count()
	if clash {
		t.Error("the removal reached the runtime during the boot")
	}
	if stops == 0 {
		t.Error("the removal waited before it stopped the sandbox")
	}
	if _, err := os.Stat(run.Workspace); err != nil {
		t.Errorf("the removal took the home of a boot in progress: %v", err)
	}
	close(release)

	_ = answer(t, "the run", a)
	if err := answer(t, "the removal", b); err != nil {
		t.Errorf("the removal failed: %v", err)
	}
	if held, _ := rt.Exists(rm.VMName); held {
		t.Error("the sandbox is still there after the removal")
	}
	if _, ok := BootRecords()[rm.VMName]; ok {
		t.Error("the removal left the boot record")
	}
	if _, err := os.Stat(rm.Workspace); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the removal left the guest home: %v", err)
	}
}

// brig stop and a host agent's kill end a sandbox that may be hostile. Neither
// may wait for a boot, which can hold a pull or a question to a person.
func TestStopNeverWaitsForABoot(t *testing.T) {
	_, load, booting, release := racing(t)
	run, stop := load(), load()

	a := start(func() error { return run.EnsureRunning(creds.Set{}) })
	reached(t, booting, a)
	select {
	case err := <-start(stop.Stop):
		if err != nil {
			t.Errorf("stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("stop waited for the boot")
	}
	close(release)
	_ = answer(t, "the run", a)
}

// hold takes the lock of c's sandbox as another command would.
func hold(t *testing.T, c *Config, shared bool) (release func()) {
	t.Helper()
	path, err := sandboxLockPath(c.VMName)
	if err != nil {
		t.Fatal(err)
	}
	release, err = runtime.TryLock(path, shared)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

// Runs that find their sandbox up do not hold each other back: a program may
// have many commands in one sandbox.
func TestRunsOfASandboxThatIsUpDoNotWaitForEachOther(t *testing.T) {
	rt, load, _, release := racing(t)
	close(release)
	if err := load().EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	c := load()
	defer hold(t, c, true)()
	c.LockWait = 100 * time.Millisecond
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Errorf("a run waited for another that only uses the sandbox: %v", err)
	}
	if boots, _, _ := rt.count(); boots != 1 {
		t.Errorf("boots = %d, want 1", boots)
	}
}

// A wait ends with the run, and at the limit of a caller nobody can interrupt.
// The sandbox is stopped by then, and nothing of it is removed.
func TestAWaitForTheSandboxLockEnds(t *testing.T) {
	rt, load, _, _ := racing(t)
	c := load()
	bootHome(t, c)
	defer hold(t, c, true)()

	said := &bytes.Buffer{}
	c.Err, c.Verbosity = said, Normal
	c.LockWait = lockSayAfter + 200*time.Millisecond
	if err := c.Remove(); !errors.Is(err, ErrLockWait) {
		t.Errorf("err = %v, want ErrLockWait", err)
	}
	if !strings.Contains(said.String(), "waiting for another brig command") {
		t.Errorf("a long wait was not said:\n%s", said)
	}
	if _, stops, _ := rt.count(); stops != 1 {
		t.Errorf("stops = %d, want the sandbox stopped once before the wait", stops)
	}
	if _, err := os.Stat(c.Workspace); err != nil {
		t.Errorf("a removal that gave up deleted the home: %v", err)
	}

	told := errors.New("told to end")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(told)
	c.ctx, c.LockWait = ctx, 0
	if err := c.Remove(); !errors.Is(err, told) {
		t.Errorf("err = %v, want the reason the run ended for", err)
	}
}

// A run about to replace a sandbox that is up waits to be alone with it. When
// another command replaced it in that time, what this run found wrong was the
// guest before, and the new one has sessions of its own.
func TestARestartThatWaitedLeavesASandboxAnotherRunBooted(t *testing.T) {
	rt, load, _, release := racing(t)
	close(release)
	if err := load().EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	c := load()
	if err := os.WriteFile(filepath.Join(c.Workspace, "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rt.workspace = t.TempDir() // the share went stale, so c restarts it
	free := hold(t, c, true)
	done := start(func() error { return c.EnsureRunning(creds.Set{}) })
	time.Sleep(settle)
	if err := updateBoots(func(all map[string]BootRecord) bool {
		rec := all[c.VMName]
		rec.BootedAt = rec.BootedAt.Add(time.Second)
		all[c.VMName] = rec
		return true
	}); err != nil {
		t.Fatal(err)
	}
	free()
	if err := answer(t, "the run", done); err == nil || !strings.Contains(err.Error(), "run the command again") {
		t.Errorf("err = %v, want a refusal that says to run again", err)
	}
	if boots, stops, _ := rt.count(); boots != 1 || stops != 0 {
		t.Errorf("boots = %d, stops = %d; the new sandbox was touched", boots, stops)
	}
}

// A lock file that cannot be made does not make a sandbox impossible to
// remove. It is said, since another command is then not held back.
func TestAStateDirWithNoLockStillRemoves(t *testing.T) {
	rt, load, _, _ := racing(t)
	c := load()
	rt.held = true
	path, err := sandboxLockPath(c.VMName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Dir(path), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	said := &bytes.Buffer{}
	c.Err, c.Verbosity = said, Normal
	if err := c.Remove(); err != nil {
		t.Errorf("remove: %v", err)
	}
	if !strings.Contains(said.String(), "could not lock the sandbox") {
		t.Errorf("a missing lock was not said:\n%s", said)
	}
}

// Between the home and the boot, a first run holds the lock while its home is
// on no record. A run that may delete such a home waits for it.
func TestAFirstRunWaitsForOneThatHasOnlyMadeItsHome(t *testing.T) {
	_, load, _, release := racing(t)
	close(release)
	c := load()
	if err := os.MkdirAll(c.Workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(c.Workspace, "kept")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer hold(t, c, true)()
	c.LockWait = settle
	if err := c.EnsureRunning(creds.Set{}); !errors.Is(err, ErrLockWait) {
		t.Errorf("err = %v, want the run to wait", err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the home of the other run was deleted: %v", err)
	}
}

// A run that waited looked for its session before the other recorded it. The
// record decides, since hull also says "not found" for a sandbox it cannot
// read.
func TestAHomeRecordedDuringTheWaitIsNotReaped(t *testing.T) {
	_, load, _, _ := racing(t)
	waited, other := load(), load()
	bootHome(t, other)
	waited.reapOrphanHome()
	if _, err := os.Stat(filepath.Join(other.Workspace, ".local", "bin", "claude")); err != nil {
		t.Errorf("the home of a recorded session was deleted: %v", err)
	}
}
