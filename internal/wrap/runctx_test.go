package wrap

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

var errToldToEnd = errors.New("told to end")

// endingRuntime ends the run's context when the guest is first probed, or
// first answers the read of its marker, and counts what the guest is handed
// after that.
type endingRuntime struct {
	*livenessRuntime
	end     func()
	answers bool
	handed  int
}

func (r *endingRuntime) Probe(runtime.ExecSpec) bool { r.end(); return r.answers }
func (r *endingRuntime) Feed(runtime.ExecSpec) error { r.handed++; return nil }
func (r *endingRuntime) Output(spec runtime.ExecSpec) (string, error) {
	// The marker read asks the guest for its home, and hands it nothing.
	if slices.Contains(spec.Cmd, markerReadScript) {
		if !r.answers {
			return "", errors.New("no answer")
		}
		r.end()
		return r.livenessRuntime.Output(spec)
	}
	r.handed++
	return "", errors.New("no answer")
}

// endingConfig is a run whose profile has a plugin and a tmpfs to deliver to,
// with ten minutes for the guest to answer.
func endingConfig(t *testing.T, running, answers bool) (*Config, *endingRuntime, context.CancelCauseFunc) {
	t.Helper()
	rt := &endingRuntime{livenessRuntime: &livenessRuntime{running: running}, answers: answers}
	c := livenessConfig(t, rt.livenessRuntime)
	c.Runtime = rt
	c.Profile.Volumes = []profile.Volume{{Kind: profile.VolumeTmpfs, Path: ".agent"}}
	c.Profile.PluginInstall, c.Profile.Plugins = "true", []profile.Plugin{{Name: "p", Repo: "o/r"}}
	c.ReadyTimeout = 10 * time.Minute
	ctx, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(nil) })
	c.ctx = ctx
	rt.end = func() { cancel(errToldToEnd) }
	return c, rt, cancel
}

// A run whose context ends while it waits for the guest returns the cause and
// hands the guest nothing, whether or not the guest answered meanwhile. The
// boot is reported all the same, so the caller knows what to remove.
func TestARunToldToEndDuringTheBootHandsTheGuestNothing(t *testing.T) {
	for name, answers := range map[string]bool{"guest answers": true, "guest does not answer": false} {
		t.Run(name, func(t *testing.T) {
			c, rt, _ := endingConfig(t, false, answers)
			h := &bootedHook{}
			c.bootedHook = h.hook
			if err := c.EnsureAgent(creds.Set{}); !errors.Is(err, errToldToEnd) {
				t.Errorf("err = %v, want the cause the context ended with", err)
			}
			if rt.boots != 1 || len(h.runs) != 1 {
				t.Errorf("%d boots, %d reported, want one of each", rt.boots, len(h.runs))
			}
			if rt.handed != 0 {
				t.Errorf("the guest was handed %d things after the run was told to end", rt.handed)
			}
		})
	}
}

// A run whose context ended before the boot boots nothing.
func TestARunToldToEndBeforeTheBootBootsNothing(t *testing.T) {
	c, rt, cancel := endingConfig(t, false, true)
	cancel(errToldToEnd)
	if err := c.EnsureAgent(creds.Set{}); !errors.Is(err, errToldToEnd) {
		t.Errorf("err = %v, want the cause the context ended with", err)
	}
	if rt.boots != 0 || rt.handed != 0 {
		t.Errorf("%d boots, %d things handed to a guest, want none", rt.boots, rt.handed)
	}
}

// Nor is one whose posture would restart it, when the run was told to end
// before it looked: the boot that would replace it is never made.
func TestARunToldToEndRestartsNothing(t *testing.T) {
	c, rt, cancel := endingConfig(t, true, true)
	c.recordedNet, c.askedNetwork = NetShared, NetIsolated
	cancel(errToldToEnd)
	if err := c.EnsureAgent(creds.Set{}); !errors.Is(err, errToldToEnd) {
		t.Errorf("err = %v, want the cause the context ended with", err)
	}
	if rt.stops != 0 || rt.removes != 0 || rt.boots != 0 {
		t.Errorf("%d stops, %d removes, %d boots, want the guest left alone", rt.stops, rt.removes, rt.boots)
	}
}

// A guest found up when the run is told to end is left as it was. One that has
// not answered is not taken for a dead one: it may be another run's, and is not
// restarted. One that has answered is handed no credentials.
func TestARunToldToEndLeavesAGuestItFoundUp(t *testing.T) {
	for name, answers := range map[string]bool{"guest answers": true, "guest does not answer": false} {
		t.Run(name, func(t *testing.T) {
			c, rt, _ := endingConfig(t, true, answers)
			if err := c.EnsureAgent(creds.Set{}); !errors.Is(err, errToldToEnd) {
				t.Errorf("err = %v, want the cause the context ended with", err)
			}
			if rt.stops != 0 || rt.removes != 0 || rt.boots != 0 {
				t.Errorf("%d stops, %d removes, %d boots, want the guest left alone", rt.stops, rt.removes, rt.boots)
			}
			if rt.handed != 0 {
				t.Errorf("the guest was handed %d things after the run was told to end", rt.handed)
			}
		})
	}
}
