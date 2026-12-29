package wrap

import (
	"errors"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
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

// Replacing a guest on an unknown state is the unsafe choice.
func TestAFailedPauseReadRefuses(t *testing.T) {
	c, rt := pausedConfig(t, true)
	rt.paused, rt.pausedErr = false, errors.New("cannot connect to the daemon")

	err := c.EnsureRunning(creds.Set{})
	if !errors.Is(err, ErrSandboxPaused) || !strings.Contains(err.Error(), "cannot connect to the daemon") {
		t.Errorf("err = %v, want the refusal with the read error", err)
	}
	rt.untouched(t)
}

// pauseOnSecondAsk is a sandbox paused after the run began, as its guest stops
// answering: the restart that an unanswering guest gets must not happen.
type pauseOnSecondAsk struct {
	*pausingRuntime
	asked int
}

func (r *pauseOnSecondAsk) Paused(string) (bool, error) {
	r.asked++
	return r.asked > 1, nil
}

func TestASandboxPausedDuringTheRunIsNotRestarted(t *testing.T) {
	c, rt := pausedConfig(t, true)
	// A stale share is a restart brig decides on by itself.
	c.Workspace = t.TempDir()
	late := &pauseOnSecondAsk{pausingRuntime: rt}
	c.Runtime = late

	if err := c.EnsureRunning(creds.Set{}); !errors.Is(err, ErrSandboxPaused) {
		t.Errorf("err = %v after %d reads, want the paused refusal", err, late.asked)
	}
	rt.untouched(t)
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
