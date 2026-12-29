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
