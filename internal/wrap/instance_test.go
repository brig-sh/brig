package wrap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

const otherInstance = "0123456789abcdef"

// handedRuntime is racingRuntime that also takes commands.
type handedRuntime struct {
	*racingRuntime
	handed int
}

func (r *handedRuntime) Replace(runtime.ExecSpec) error       { r.handed++; return nil }
func (r *handedRuntime) Attach(runtime.ExecSpec) (int, error) { r.handed++; return 0, nil }

// bootedOnce is a session whose sandbox one run booted, and a loader of more
// commands for it.
func bootedOnce(t *testing.T) (rt *handedRuntime, load func(instance string) *Config, id string) {
	t.Helper()
	inner, plain, _, release := racing(t)
	close(release)
	rt = &handedRuntime{racingRuntime: inner}
	load = func(instance string) *Config {
		c := plain()
		c.Runtime, c.Instance = rt, instance
		return c
	}
	c := load("")
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	id = c.BootedInstance()
	if !ValidInstance(id) {
		t.Fatalf("the boot has instance %q", id)
	}
	return rt, load, id
}

func otherwise(t *testing.T, what string, err error) {
	t.Helper()
	var pe *PreconditionError
	if !errors.As(err, &pe) {
		t.Errorf("%s: err = %v, want a PreconditionError", what, err)
	}
}

func TestValidInstance(t *testing.T) {
	for _, id := range []string{"", " ", "0123456789abcde", "0123456789abcdef0", "0123456789ABCDEF",
		"0123456789abcdeg", "0123456789abcdef\n"} {
		if ValidInstance(id) {
			t.Errorf("%q is taken for an instance ID", id)
		}
	}
}

// A run that finds the sandbox up reports the boot it found. A new boot has an
// ID of its own, under the name the old one had.
func TestEachBootHasAnInstanceOfItsOwn(t *testing.T) {
	_, load, id := bootedOnce(t)
	again := load("")
	if err := again.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got := again.BootedInstance(); got != id {
		t.Errorf("a run of the same boot reports %q, want %q", got, id)
	}
	if err := load("").Stop(); err != nil {
		t.Fatal(err)
	}
	next := load("")
	if err := next.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got := next.BootedInstance(); got == id || !ValidInstance(got) ||
		BootRecords()[next.VMName].Instance != got {
		t.Errorf("the next boot has instance %q, was %q, recorded %q", got, id,
			BootRecords()[next.VMName].Instance)
	}
}

// An ID nobody can look up is not one to hand out.
func TestABootThatCouldNotBeRecordedHasNoInstance(t *testing.T) {
	_, load, _ := bootedOnce(t)
	c := load("")
	path, err := indexPath(bootRecordName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := c.recordBoot(); rec.Instance != "" || c.BootedInstance() != "" {
		t.Errorf("record %q, run %q, want neither", rec.Instance, c.BootedInstance())
	}
}

// noBootWrites makes boots.json readable and not writable, as on a full disk.
func noBootWrites(t *testing.T) {
	t.Helper()
	path, err := indexPath(bootRecordName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".lock"); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
}

// The ID of one boot must not end up on the next. When it cannot be taken out
// of the record, the sandbox is not started, and one that is up stays up.
func TestARunThatCannotClearTheOldInstanceDoesNotBoot(t *testing.T) {
	for _, up := range []bool{false, true} {
		t.Run(fmt.Sprint("up ", up), func(t *testing.T) {
			rt, load, id := bootedOnce(t)
			if up {
				c := load("")
				if err := os.WriteFile(filepath.Join(c.Workspace, "kept"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := load("").Stop(); err != nil {
				t.Fatal(err)
			}
			_, before, _ := rt.count()
			noBootWrites(t)
			c := load("")
			if up {
				rt.workspace = t.TempDir() // the share went stale, so the run restarts it
			}
			if err := c.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "instance ID") {
				t.Errorf("err = %v, want a refusal that names the instance ID", err)
			}
			if boots, stops, _ := rt.count(); boots != 1 || stops != before {
				t.Errorf("boots = %d, stops = %d, want 1 and %d", boots, stops, before)
			}
			if got := BootRecords()[c.VMName].Instance; got != id {
				t.Errorf("the record names %q, want the boot it is still about, %q", got, id)
			}
		})
	}
}

// The rest of the record outlives the ID: a host agent finds the sandbox by it
// when the start fails.
func TestClearingTheInstanceKeepsTheBootRecord(t *testing.T) {
	_, load, id := bootedOnce(t)
	c := load("")
	if err := c.dropInstance(); err != nil {
		t.Fatal(err)
	}
	if rec, ok := BootRecords()[c.VMName]; !ok || rec.Instance != "" || rec.BootedAt.IsZero() {
		t.Errorf("record = %+v, want it without the instance", rec)
	}
	otherwise(t, "the old instance", load(id).CheckInstance())
}

func TestALineThatNamesTheInstanceActsOnIt(t *testing.T) {
	rt, load, id := bootedOnce(t)
	sh := load(id)
	if err := sh.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if err := sh.Exec(creds.Set{}, []string{"true"}, false); err != nil {
		t.Errorf("exec: %v", err)
	}
	if _, err := sh.ExecAttached(creds.Set{}, []string{"true"}, false); err != nil {
		t.Errorf("attached exec: %v", err)
	}
	if err := load(id).Stop(); err != nil {
		t.Errorf("stop: %v", err)
	}
	// Stopped, it is still that boot: rm takes it, and stop is no error.
	if err := load(id).Stop(); err != nil {
		t.Errorf("a second stop: %v", err)
	}
	if err := load(id).Remove(); err != nil {
		t.Errorf("rm: %v", err)
	}
	if boots, _, _ := rt.count(); boots != 1 || rt.handed != 2 || rt.held {
		t.Errorf("boots = %d, commands = %d, held = %v", boots, rt.handed, rt.held)
	}
}

// A line for another boot touches nothing: not the sandbox, the records or
// the home.
func TestALineForAnotherInstanceDoesNothing(t *testing.T) {
	rt, load, id := bootedOnce(t)
	kept := filepath.Join(load("").Workspace, "kept")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for what, f := range map[string]func(c *Config) error{
		"run":           func(c *Config) error { return c.EnsureRunning(creds.Set{}) },
		"exec":          func(c *Config) error { return c.Exec(creds.Set{}, []string{"true"}, false) },
		"attached exec": func(c *Config) error { _, err := c.ExecAttached(creds.Set{}, []string{"true"}, false); return err },
		"stop":          (*Config).Stop,
		"rm":            (*Config).Remove,
		"check":         (*Config).CheckInstance,
		"check up":      (*Config).CheckInstanceUp,
	} {
		otherwise(t, what, f(load(otherInstance)))
	}
	if boots, stops, _ := rt.count(); boots != 1 || stops != 0 || rt.handed != 0 || !rt.up {
		t.Errorf("boots = %d, stops = %d, commands = %d, up = %v", boots, stops, rt.handed, rt.up)
	}
	if got := BootRecords()[load("").VMName].Instance; got != id {
		t.Errorf("the record holds instance %q, was %q", got, id)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the home was touched: %v", err)
	}
	hold(t, load(""), false)()
}

// A stopped sandbox would come up as another instance, so a line that names
// one does not start it, and writes nothing to its home.
func TestALineThatNamesAnInstanceStartsNothing(t *testing.T) {
	rt, load, id := bootedOnce(t)
	if err := load("").Stop(); err != nil {
		t.Fatal(err)
	}
	c := load(id)
	marker := filepath.Join(c.Workspace, markerFile)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	otherwise(t, "check", c.CheckInstanceUp())
	otherwise(t, "run", c.EnsureRunning(creds.Set{}))
	if boots, _, _ := rt.count(); boots != 1 {
		t.Errorf("boots = %d, want the first alone", boots)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused run wrote to the home: %v", err)
	}
}

// Nor does it restart one that is up, whatever is wrong with it, and it does
// not say that brig restarts it.
func TestALineThatNamesAnInstanceRestartsNothing(t *testing.T) {
	rt, load, id := bootedOnce(t)
	c := load(id)
	said := &strings.Builder{}
	c.Err, c.Verbosity = said, Normal
	if err := os.WriteFile(filepath.Join(c.Workspace, "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rt.workspace = t.TempDir() // the share went stale
	err := c.EnsureRunning(creds.Set{})
	otherwise(t, "run", err)
	if err != nil && !strings.Contains(err.Error(), "share went stale") {
		t.Errorf("the refusal does not say what is wrong: %v", err)
	}
	if strings.Contains(said.String(), "brig restarts it") {
		t.Errorf("a restart that did not happen was said:\n%s", said)
	}
	if boots, stops, _ := rt.count(); boots != 1 || stops != 0 {
		t.Errorf("boots = %d, stops = %d", boots, stops)
	}
}

// stops at the point where the sandbox dies between the first look and the
// decision to boot.
type dyingRuntime struct {
	*handedRuntime
	left int
}

func (r *dyingRuntime) Running(string) (bool, error) { r.left--; return r.left >= 0, nil }

func TestASandboxThatStopsUnderALineIsNotStartedAgain(t *testing.T) {
	rt, load, id := bootedOnce(t)
	c := load(id)
	c.Runtime = &dyingRuntime{rt, 1}
	otherwise(t, "run", c.EnsureRunning(creds.Set{}))
	if boots, _, _ := rt.count(); boots != 1 {
		t.Errorf("boots = %d, want the first alone", boots)
	}
}

// A plain rm stops the sandbox before it waits. One that names an instance
// cannot tell yet whether it may, so it only waits, and then finds the boot
// that was made meanwhile.
func TestAnInstanceIsCheckedAfterTheWait(t *testing.T) {
	for what, f := range map[string]func(c *Config) error{
		"stop": (*Config).Stop, "rm": (*Config).Remove, "check": (*Config).CheckInstance,
	} {
		t.Run(what, func(t *testing.T) {
			rt, load, id := bootedOnce(t)
			c := load(id)
			free := hold(t, c, false)
			done := start(func() error { return f(c) })
			time.Sleep(settle)
			if _, stops, _ := rt.count(); stops != 0 {
				t.Error("it stopped the sandbox before it knew which boot it is")
			}
			if err := updateBoots(func(all map[string]BootRecord) bool {
				rec := all[c.VMName]
				rec.Instance = otherInstance
				all[c.VMName] = rec
				return true
			}); err != nil {
				t.Fatal(err)
			}
			free()
			otherwise(t, what, answer(t, what, done))
			if _, stops, _ := rt.count(); stops != 0 || !rt.held {
				t.Errorf("stops = %d, held = %v; the new boot was touched", stops, rt.held)
			}
		})
	}
}

// Without the lock nothing keeps another boot out between the check and the
// act, so the line is refused where a plain one warns and goes on.
func TestAnInstanceNeedsTheLock(t *testing.T) {
	rt, load, id := bootedOnce(t)
	c := load(id)
	path, err := sandboxLockPath(c.VMName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Dir(path), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err == nil {
		t.Error("stop went on without the lock")
	}
	if err := load(id).Remove(); err == nil {
		t.Error("rm went on without the lock")
	}
	if _, stops, _ := rt.count(); stops != 0 {
		t.Errorf("stops = %d", stops)
	}
}

// Gone and unknown are two answers: a script that cleans up is done with the
// first, and not with the second.
func TestAnInstanceWithNoRecord(t *testing.T) {
	rt, load, id := bootedOnce(t)
	ForgetBoot(load("").VMName)
	otherwise(t, "a sandbox that is up", load(id).CheckInstance())
	rt.up = false
	otherwise(t, "a sandbox that is stopped", load(id).CheckInstance())
	rt.held = false
	var gone *NoSandboxError
	if err := load(id).CheckInstance(); !errors.As(err, &gone) {
		t.Errorf("a sandbox that is not there: err = %v, want a NoSandboxError", err)
	}
	if err := load(id).EnsureRunning(creds.Set{}); !errors.As(err, &gone) {
		t.Errorf("a run: err = %v, want a NoSandboxError", err)
	}
	c := load(id)
	c.Runtime = mute{rt.racingRuntime, errors.New("no answer"), nil}
	otherwise(t, "a runtime that does not answer", c.CheckInstance())
	c.Runtime = mute{rt.racingRuntime, nil, errors.New("no answer")}
	otherwise(t, "a runtime that cannot say whether it exists", c.CheckInstance())
}
