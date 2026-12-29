package report

import (
	"context"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// Nothing is asked of the guest of a paused sandbox, even one that reads as
// running.
func TestAPausedSandboxsGuestIsNotAsked(t *testing.T) {
	in := Input{Running: true, Paused: "sandbox is paused: resume it first"}
	if in.mayRun() {
		t.Error("the guest of a paused sandbox would be probed")
	}
}

// vmRuntime names a VMM process for every sandbox.
type vmRuntime struct {
	runtime.Runtime
	pid int
}

func (r vmRuntime) VM(context.Context, string) (runtime.VM, error) {
	return runtime.VM{PID: r.pid, Status: "running"}, nil
}

// Sampling stops the process and can send it SIGCONT, which would resume it.
func TestAPausedSandboxsVMMIsNotSampled(t *testing.T) {
	vmm := exec.Command("sleep", "60")
	if err := vmm.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vmm.Process.Kill(); _ = vmm.Wait() })

	r := &Report{in: Input{Sandbox: "brig-a", Paused: "sandbox is paused: resume it first"}, progress: io.Discard}
	r.inspect(context.Background(), vmRuntime{pid: vmm.Process.Pid})
	s, _ := r.section("VMM stacks")
	if !strings.HasPrefix(s.Body, "not sampled: sandbox is paused") {
		t.Errorf("VMM stacks = %q", s.Body)
	}
}

func TestTheSummarySaysPaused(t *testing.T) {
	in := Input{Ref: "a", Sandbox: "brig-a", Running: true, Paused: "sandbox is paused: resume it first"}
	got := Report{in: in}.summary()
	if !strings.Contains(got, "brig-a (paused)") || strings.Contains(got, "running: true") {
		t.Errorf("summary:\n%s", got)
	}
}

// statusRuntime answers the guest and names a VMM process in the state status.
type statusRuntime struct {
	*fakeRuntime
	pid    int
	status string
}

func (r statusRuntime) VM(context.Context, string) (runtime.VM, error) {
	return runtime.VM{PID: r.pid, Status: r.status}, nil
}

// sleeper is a process to stand in for a VMM.
func sleeper(t *testing.T) int {
	t.Helper()
	vmm := exec.Command("sleep", "60")
	if err := vmm.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vmm.Process.Kill(); _ = vmm.Wait() })
	return vmm.Process.Pid
}

const unreadPause = "the runtime did not answer within 10s"

// assertHeldBack checks that nothing was asked of the guest, the VMM was not
// sampled, and both sections say why.
func assertHeldBack(t *testing.T, r Report, asked int, why string) {
	t.Helper()
	if asked != 0 {
		t.Errorf("asked the guest %d times", asked)
	}
	probed, _ := r.section("Guest probes")
	if want := "nothing was asked of the guest: " + why; probed.Body != want {
		t.Errorf("Guest probes = %q, want %q", probed.Body, want)
	}
	stacks, _ := r.section("VMM stacks")
	if r.VM.PID > 0 {
		if want := "not sampled: " + why; stacks.Body != want {
			t.Errorf("VMM stacks = %q, want %q", stacks.Body, want)
		}
	}
}

func TestAnUnknownPauseStateWithARunningVMAsksTheGuest(t *testing.T) {
	in := running()
	in.PauseUnknown = unreadPause
	rt := statusRuntime{answering("", nil).fakeRuntime, sleeper(t), "running"}
	r := Collect(context.Background(), rt, in, io.Discard)
	if rt.outputs != len(probes) {
		t.Errorf("asked the guest %d times, want %d", rt.outputs, len(probes))
	}
	if s, _ := r.section("VMM stacks"); strings.HasPrefix(s.Body, "not sampled") {
		t.Errorf("VMM stacks = %q, want a sample", s.Body)
	}
}

// With no status, or one that is not running, the sandbox may be paused.
func TestAnUnknownPauseStateWithNoVMStatusAsksNothing(t *testing.T) {
	in := running()
	in.PauseUnknown = unreadPause
	const why = "pause state unknown, " + unreadPause

	t.Run("no inspector", func(t *testing.T) {
		rt := answering("", nil).fakeRuntime
		r := Collect(context.Background(), rt, in, io.Discard)
		assertHeldBack(t, r, rt.outputs, why)
	})
	for _, status := range []string{"", "paused"} {
		t.Run("status "+status, func(t *testing.T) {
			rt := statusRuntime{answering("", nil).fakeRuntime, sleeper(t), status}
			r := Collect(context.Background(), rt, in, io.Discard)
			assertHeldBack(t, r, rt.outputs, why)
		})
	}
}

// A positive pause answer holds, whatever the VM's status says.
func TestAPausedSandboxIsAskedNothing(t *testing.T) {
	in := running()
	in.Paused = "sandbox is paused: resume it first"
	rt := statusRuntime{answering("", nil).fakeRuntime, sleeper(t), "running"}
	r := Collect(context.Background(), rt, in, io.Discard)
	assertHeldBack(t, r, rt.outputs, in.Paused)
}
