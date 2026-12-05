package cli

import (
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
			rt := &reportingRuntime{&relayRuntime{kind: "nerdctl"}}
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
