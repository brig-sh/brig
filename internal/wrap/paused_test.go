package wrap

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// pausingRuntime is a livenessRuntime that can pause. It counts execs too.
type pausingRuntime struct {
	*livenessRuntime
	paused    bool
	pausedErr error
	execs     int
}

func (r *pausingRuntime) Paused(string) (bool, error) { return r.paused, r.pausedErr }
func (r *pausingRuntime) Replace(runtime.ExecSpec) error {
	r.execs++
	return nil
}
func (r *pausingRuntime) Attach(runtime.ExecSpec) (int, error) {
	r.execs++
	return 0, nil
}

func pausedConfig(t *testing.T, running bool) (*Config, *pausingRuntime) {
	t.Helper()
	live := &livenessRuntime{running: running}
	c := livenessConfig(t, live)
	rt := &pausingRuntime{livenessRuntime: live, paused: true}
	c.Runtime = rt
	return c, rt
}

func (r *pausingRuntime) untouched(t *testing.T) {
	t.Helper()
	if r.stops != 0 || r.removes != 0 || r.boots != 0 || r.execs != 0 {
		t.Errorf("%d stops, %d removes, %d boots, %d execs, want none", r.stops, r.removes, r.boots, r.execs)
	}
}

func TestEveryWayInRefusesAPausedSandbox(t *testing.T) {
	for name, act := range map[string]func(c *Config) error{
		"run":      func(c *Config) error { return c.EnsureRunning(creds.Set{}) },
		"exec":     func(c *Config) error { return c.Exec(creds.Set{}, []string{"true"}, false) },
		"attached": func(c *Config) error { _, err := c.ExecAttached(creds.Set{}, []string{"true"}, false); return err },
		"sh":       func(c *Config) error { return c.Shell(creds.Set{}, nil, false) },
		"attach to its home": func(c *Config) error {
			_, err := c.attachableHome()
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, rt := pausedConfig(t, true)
			err := act(c)
			if err == nil || err.Error() != "sandbox is paused: resume it first" {
				t.Errorf("err = %v, want the paused refusal", err)
			}
			rt.untouched(t)
		})
	}
}

// Replacing a guest on an unknown state is the unsafe choice. The refusal says
// the state is unknown, not that the sandbox is paused.
func TestAFailedPauseReadRefuses(t *testing.T) {
	c, rt := pausedConfig(t, true)
	rt.paused, rt.pausedErr = false, errors.New("cannot connect to the daemon")

	err := c.EnsureRunning(creds.Set{})
	const want = "cannot tell whether the sandbox is paused: cannot connect to the daemon"
	if err == nil || err.Error() != want || errors.Is(err, ErrSandboxPaused) {
		t.Errorf("err = %v, want %q", err, want)
	}
	rt.untouched(t)
}

// existingRuntime is a pausingRuntime that can say whether a sandbox exists.
type existingRuntime struct {
	*pausingRuntime
	exists    bool
	existsErr error
}

func (r existingRuntime) Exists(string) (bool, error) { return r.exists, r.existsErr }

// With no sandbox there is nothing to protect. Only a positive "not there"
// counts: an existence check that failed still refuses.
func TestAFailedPauseReadRefusesOnlyASandboxThatMayExist(t *testing.T) {
	for _, tc := range []struct {
		name      string
		exists    bool
		existsErr error
		refused   bool
	}{
		{"absent", false, nil, false},
		{"present", true, nil, true},
		{"unknown", false, errors.New("inspect failed"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rt := pausedConfig(t, false)
			rt.paused, rt.pausedErr = false, errors.New("cannot connect to the daemon")
			c.Runtime = existingRuntime{rt, tc.exists, tc.existsErr}

			err := c.EnsureRunning(creds.Set{})
			if tc.refused != (err != nil) || tc.refused == (rt.boots == 1) {
				t.Errorf("err = %v, %d boots, want refused %v", err, rt.boots, tc.refused)
			}
		})
	}
}

// A positive answer is refused before the guest home is prepared.
func TestAPausedSandboxIsRefusedBeforeItsHomeIsWritten(t *testing.T) {
	c, _ := pausedConfig(t, true)
	if err := c.EnsureRunning(creds.Set{}); !errors.Is(err, ErrSandboxPaused) {
		t.Fatalf("err = %v, want the paused refusal", err)
	}
	if entries, err := os.ReadDir(c.Workspace); err != nil || len(entries) != 0 {
		t.Errorf("the guest home holds %v (%v), want nothing", entries, err)
	}
}

// A runtime that cannot reach the bundle's containerd fails the pause read too,
// and that refusal must not take the launcher hint with it.
func TestEnsureRunningWarnsBeforeAFailedPauseReadRefuses(t *testing.T) {
	bundleExecutable(t)
	rr := &resolvingRuntime{assets: givenAssets(t), kind: "nerdctl"}
	c := resolvingConfig(t, verify.Warn, rr)
	c.Runtime = &unreadableRuntime{unreachableRuntime{rr}}

	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.HasPrefix(err.Error(), "cannot tell whether the sandbox is paused: ") {
		t.Fatalf("err = %v, want the failed pause read", err)
	}
	if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, "export PATH=") {
		t.Errorf("the run stopped without the warning:\n%s", said)
	}
}

type unreadableRuntime struct{ unreachableRuntime }

func (*unreadableRuntime) Paused(string) (bool, error) {
	return false, errors.New("cannot connect to containerd")
}

// pausedAsTheGuestIsRead is a sandbox paused after the run began, as its guest
// is asked about its share: the restart a stale one gets must not happen.
type pausedAsTheGuestIsRead struct{ *pausingRuntime }

func (r pausedAsTheGuestIsRead) Output(spec runtime.ExecSpec) (string, error) {
	r.paused = true
	return r.pausingRuntime.Output(spec)
}

func TestASandboxPausedDuringTheRunIsNotRestarted(t *testing.T) {
	c, rt := pausedConfig(t, true)
	rt.paused = false
	// A stale share is a restart brig decides on by itself.
	c.Workspace = t.TempDir()
	c.Runtime = pausedAsTheGuestIsRead{rt}

	if err := c.EnsureRunning(creds.Set{}); !errors.Is(err, ErrSandboxPaused) {
		t.Errorf("err = %v, want the paused refusal", err)
	}
	rt.untouched(t)
}

// pausedListing is a listingRuntime whose sandboxes are paused.
type pausedListing struct{ listingRuntime }

func (*pausedListing) Paused(string) (bool, error) { return true, nil }

func TestRecreateRefusesAPausedSandbox(t *testing.T) {
	digestHost(t)
	c := loadProject(t, "/src/a", "dev", "")
	bootProject(t, c)
	rt := &pausedListing{listingRuntime{names: []string{c.VMName}}}
	c.Runtime = rt

	if err := c.Recreate(); !errors.Is(err, ErrSandboxPaused) {
		t.Errorf("err = %v, want the paused refusal", err)
	}
	if len(rt.removed) != 0 {
		t.Errorf("removed %q, want nothing", rt.removed)
	}
}

func TestStopAndRemoveStillWorkOnAPausedSandbox(t *testing.T) {
	c, rt := pausedConfig(t, true)
	if err := c.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := c.Remove(); err != nil {
		t.Fatalf("rm: %v", err)
	}
	if rt.stops != 2 || rt.removes != 1 {
		t.Errorf("%d stops, %d removes, want 2 and 1", rt.stops, rt.removes)
	}
}
