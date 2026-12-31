package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// reportingRuntime is a relayRuntime that also answers the isolation row, so
// brig plan and info run against it rather than against no runtime.
type reportingRuntime struct{ *relayRuntime }

func (r *reportingRuntime) Isolation(runtime.RunSpec) runtime.Isolation {
	return runtime.Isolation{Boundary: runtime.BoundaryVM, Detail: "urunc"}
}

// A build's Booted hook is told of the boot of every verb that starts a run,
// on a runtime whose exec it cannot relay, and attached or not: before it, a
// build heard of a run only through the attach hook, which only hull asks,
// and a detached or --json run on any runtime was a sandbox no build knew
// of. The verbs that report or stop boot nothing and never tell it.
func TestTheBootedHookIsToldOfEachBootOnAnyRuntime(t *testing.T) {
	// On hull and on a runtime brig cannot name, since the promise is for any
	// runtime. On hull this build sets no attach hook, so the Booted hook is
	// the only one that hears of the run.
	for _, kind := range []string{"other", "hull"} {
		t.Run(kind, func(t *testing.T) {
			for _, tc := range []struct {
				args  []string
				boots int
			}{
				{[]string{"run", "faker"}, 1},
				{[]string{"sh", "faker"}, 1},
				{[]string{"exec", "faker", "--", "ls"}, 1},
				{[]string{"run", "faker", "-d"}, 1},
				{[]string{"--json", "run", "faker"}, 1},
				{[]string{"plan", "faker"}, 0},
				{[]string{"info", "faker"}, 0},
				{[]string{"stop", "faker"}, 0},
			} {
				t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
					rt := &reportingRuntime{&relayRuntime{kind: kind}}
					var told []wrap.BootedRun
					jsonRunHost(t, rt)
					registerForTest(t, Options{Edition: "enterprise", Booted: func(r wrap.BootedRun) { told = append(told, r) }})
					// Under --json an agent that ran is an error carrying its status,
					// 0 here, so the status is what is checked.
					if _, err := captureStdout(t, func() error { return run(tc.args) }); exitCode(err) != 0 {
						t.Fatalf("brig %v: %v", tc.args, err)
					}
					if len(told) != tc.boots {
						t.Fatalf("brig %v told the hook of %d boots, want %d", tc.args, len(told), tc.boots)
					}
					if tc.boots == 1 && (told[0].Sandbox == "" || told[0].Ref != "faker" || told[0].Boot.BootedAt.IsZero()) {
						t.Errorf("brig %v told the hook %+v", tc.args, told[0])
					}
				})
			}
		})
	}
}

// The hook is told the run as the attach hook is told it, so a build can tell
// that the attached exec it relays and the boot it heard of are the same run.
func TestTheBootedHookIsToldTheRefTheAttachHookIs(t *testing.T) {
	rt := &relayRuntime{kind: "hull"}
	var attached AttachedRun
	var told []wrap.BootedRun
	jsonRunHost(t, rt)
	registerForTest(t, Options{
		Edition: "enterprise",
		Attach: func(r AttachedRun) func(argv, env []string) (int, error) {
			attached = r
			return nil
		},
		Booted: func(r wrap.BootedRun) { told = append(told, r) },
	})
	if _, err := captureStdout(t, func() error { return run([]string{"run", "faker@work"}) }); err != nil {
		t.Fatal(err)
	}
	if len(told) != 1 {
		t.Fatalf("the hook was told of %d boots, want 1", len(told))
	}
	if attached.Ref != "faker@work" || told[0].Ref != attached.Ref || told[0].Sandbox != attached.Sandbox {
		t.Errorf("the boot hook was told %q in %q, the attach hook %q in %q",
			told[0].Ref, told[0].Sandbox, attached.Ref, attached.Sandbox)
	}
}

// A detached run on hull boots a sandbox and hands the terminal to nobody, so
// the attach hook is never asked. The Booted hook is told of the boot all the
// same.
func TestTheBootedHookIsToldOfADetachedRunOnHull(t *testing.T) {
	rt := &relayRuntime{kind: "hull"}
	var told []wrap.BootedRun
	asked := 0
	jsonRunHost(t, rt)
	registerForTest(t, Options{
		Edition: "enterprise",
		Attach: func(AttachedRun) func(argv, env []string) (int, error) {
			asked++
			return nil
		},
		Booted: func(r wrap.BootedRun) { told = append(told, r) },
	})
	if _, err := captureStdout(t, func() error { return run([]string{"run", "faker", "-d"}) }); err != nil {
		t.Fatal(err)
	}
	if asked != 0 {
		t.Fatalf("the attach hook was asked %d times for a detached run, so this case is not the one it is about", asked)
	}
	if len(told) != 1 || told[0].Ref != "faker" || told[0].Boot.BootedAt.IsZero() {
		t.Errorf("the hook was told %+v, want one boot of faker", told)
	}
}

// unhealthyRuntime is a sandbox that is up when the run begins and does not
// answer, until it is stopped and booted again.
type unhealthyRuntime struct {
	*relayRuntime
	running, healthy bool
	stops, boots     int
}

func (r *unhealthyRuntime) Running(string) (bool, error) { return r.running, nil }
func (r *unhealthyRuntime) Probe(runtime.ExecSpec) bool  { return r.healthy }

// A guest that does not answer answers no exec either. An empty answer would
// be one: it is what a guest with no stale mount says of its mounts.
func (r *unhealthyRuntime) Output(spec runtime.ExecSpec) (string, error) {
	if !r.healthy {
		return "", errors.New("the guest agent did not answer")
	}
	return r.relayRuntime.Output(spec)
}
func (r *unhealthyRuntime) Stop(string) error {
	r.stops++
	r.running, r.healthy = false, true
	return nil
}
func (r *unhealthyRuntime) Logs(runtime.LogsSpec) error { return errors.New("no log") }
func (r *unhealthyRuntime) Run(runtime.RunSpec) error {
	r.boots++
	r.running = true
	return nil
}

// A guest that was up and stopped answering is restarted by the run. The
// restart is a boot this run made, and the hook is told of it once.
func TestTheBootedHookIsToldOnceWhenAnUnhealthyGuestIsRestarted(t *testing.T) {
	for _, kind := range []string{"other", "hull"} {
		t.Run(kind, func(t *testing.T) {
			rt := &unhealthyRuntime{relayRuntime: &relayRuntime{kind: kind}, running: true}
			var told []wrap.BootedRun
			jsonRunHost(t, rt)
			// A second for the guest, not the 30 a real one is given.
			t.Setenv("BRIG_READY_TIMEOUT", "1")
			registerForTest(t, Options{Edition: "enterprise", Booted: func(r wrap.BootedRun) { told = append(told, r) }})
			if _, err := captureStdout(t, func() error { return run([]string{"sh", "faker"}) }); exitCode(err) != 0 {
				t.Fatalf("brig sh: %v", err)
			}
			if rt.stops != 1 || rt.boots != 1 {
				t.Fatalf("stopped %d and booted %d times, want the restart this case is about", rt.stops, rt.boots)
			}
			if len(told) != 1 || told[0].Ref != "faker" {
				t.Errorf("the hook was told %+v for one restart, want one call", told)
			}
		})
	}
}

// Budgets answers the envelope's BUDGETS row: none, as every runtime does today.
func (r *reportingRuntime) Budgets(runtime.RunSpec) []runtime.Budget { return nil }
