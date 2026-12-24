package wrap

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// sizedRuntime is a running sandbox whose runtime can say what size it booted
// with, the way hull and nerdctl read it from the VMM's command line.
type sizedRuntime struct {
	*livenessRuntime
	mem, cpus int
}

func (r *sizedRuntime) VM(context.Context, string) (runtime.VM, error) {
	return runtime.VM{MemMiB: r.mem, CPUs: r.cpus, Status: "running"}, nil
}

// sizedPostureRuntime is the same, behind a network the run finds stale, so
// brig restarts the sandbox for a reason that is not its size.
type sizedPostureRuntime struct {
	*postureRuntime
	mem, cpus int
}

func (r *sizedPostureRuntime) VM(context.Context, string) (runtime.VM, error) {
	return runtime.VM{MemMiB: r.mem, CPUs: r.cpus, Status: "running"}, nil
}

// pinHostCPUs fixes the host's CPU count for one test, so a case about the
// vCPU cap does not turn on the machine it runs on.
func pinHostCPUs(t *testing.T, n int) {
	t.Helper()
	was := hostCPUs
	hostCPUs = func() int { return n }
	t.Cleanup(func() { hostCPUs = was })
}

// profileSized gives the run the profile's figures, with the profile as their
// origin, which is what Load does for a run that names no size.
func profileSized(c *Config) {
	c.Mem, c.CPUs = c.Profile.Mem, c.Profile.CPUs
	c.origins.Mem, c.origins.CPUs = "profile", "profile"
}

// sizedConfig is livenessConfig on a runtime that reports a running sandbox of
// mem MB and cpus vCPUs, with what the run prints kept for the case to read.
func sizedConfig(t *testing.T, mem, cpus int) (*Config, *livenessRuntime, *bytes.Buffer) {
	t.Helper()
	live := &livenessRuntime{running: true}
	c := livenessConfig(t, live)
	profileSized(c)
	c.Runtime = &sizedRuntime{livenessRuntime: live, mem: mem, cpus: cpus}
	var errOut bytes.Buffer
	c.Err, c.Verbosity = &errOut, Normal
	return c, live, &errOut
}

// The bug: `brig run -d <ref> --cpus 3` on a sandbox that was up exited 0,
// said nothing and left the guest at the size it booted with. The size is
// fixed at boot, so the run restarts the sandbox and says why, the way a
// changed network does. The figure the run did not name stays what it was.
func TestARunAskingForAnotherSizeRestartsTheRunningSandbox(t *testing.T) {
	pinHostCPUs(t, 16)
	c, live, errOut := sizedConfig(t, 2048, 1)
	c.CPUs, c.origins.CPUs = 3, "flag"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.stops != 1 || live.boots != 1 {
		t.Fatalf("%d stops and %d boots, want one of each: the sandbox kept a size the run did not ask for",
			live.stops, live.boots)
	}
	if live.spec.CPUs != 3 {
		t.Errorf("the new boot has %d vCPUs, want the 3 the run asked for", live.spec.CPUs)
	}
	if live.spec.Mem != 2048 {
		t.Errorf("the new boot has %d MB, want the 2048 the sandbox was running with", live.spec.Mem)
	}
	out := errOut.String()
	if !strings.Contains(out, "the running sandbox has 1 vCPUs, and this run asks for 3 vCPUs") {
		t.Errorf("the warning does not name the size it changes:\n%s", out)
	}
	if strings.Contains(out, "MB") {
		t.Errorf("the warning names a memory the run did not change:\n%s", out)
	}
	if !strings.Contains(out, disconnects) {
		t.Errorf("the warning does not say other sessions are disconnected:\n%s", out)
	}
}

// Both figures named and both different: one restart, one warning naming both.
func TestARunAskingForAnotherMemoryAndVCPUsNamesBoth(t *testing.T) {
	pinHostCPUs(t, 16)
	c, live, errOut := sizedConfig(t, 2048, 2)
	c.CPUs, c.origins.CPUs = 3, "flag"
	c.Mem, c.origins.Mem = 3072, "flag"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.boots != 1 || live.spec.CPUs != 3 || live.spec.Mem != 3072 {
		t.Fatalf("%d boots with %d vCPUs and %d MB, want one with 3 and 3072",
			live.boots, live.spec.CPUs, live.spec.Mem)
	}
	want := "the running sandbox has 2 vCPUs and 2048 MB, and this run asks for 3 vCPUs and 3072 MB"
	if !strings.Contains(errOut.String(), want) {
		t.Errorf("the warning is not %q:\n%s", want, errOut.String())
	}
}

// Asking for the size the sandbox has is not a change. Restarting it would
// disconnect every other session for nothing.
func TestARunAskingForTheSizeItHasLeavesTheSandboxUp(t *testing.T) {
	pinHostCPUs(t, 16)
	c, live, errOut := sizedConfig(t, 3072, 3)
	c.CPUs, c.origins.CPUs = 3, "flag"
	c.Mem, c.origins.Mem = 3072, "flag"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.stops != 0 || live.boots != 0 {
		t.Errorf("a sandbox that has the size asked for was restarted (%d stops, %d boots)", live.stops, live.boots)
	}
	if strings.Contains(errOut.String(), "size") {
		t.Errorf("a run that changes nothing warned about the size:\n%s", errOut.String())
	}
}

// The profile's figures are what a new sandbox boots with. A flagless run on a
// sandbox started with --cpus 3 must not restart it back to the profile's 1.
func TestAProfileSizeDoesNotRestartARunningSandbox(t *testing.T) {
	pinHostCPUs(t, 16)
	c, live, errOut := sizedConfig(t, 3072, 3)
	c.origins.Mem = "target dev"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.stops != 0 || live.boots != 0 {
		t.Errorf("a run that asked for no size restarted the sandbox (%d stops, %d boots)", live.stops, live.boots)
	}
	if strings.Contains(errOut.String(), "size") {
		t.Errorf("a run that asked for no size warned about one:\n%s", errOut.String())
	}
}

// hull gives a guest no more vCPUs than the host has: --cpus 3 on a 2-CPU host
// boots a guest with 2. Read as a difference, every run with the flag would
// restart the sandbox to get the same 2 again.
func TestMoreVCPUsThanTheHostHasDoNotRestartEveryRun(t *testing.T) {
	pinHostCPUs(t, 2)
	c, live, errOut := sizedConfig(t, 2048, 2)
	c.CPUs, c.origins.CPUs = 3, "flag"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.stops != 0 || live.boots != 0 {
		t.Errorf("a sandbox with every vCPU of the host was restarted for more (%d stops, %d boots)",
			live.stops, live.boots)
	}
	if strings.Contains(errOut.String(), "vCPUs") {
		t.Errorf("the run warned about a vCPU count the host caps:\n%s", errOut.String())
	}
}

// A runtime that cannot say what size the sandbox has is no reason to restart
// it, since that would disconnect its other sessions on a guess. But the run
// asked for a size, and returning in silence reads as a guest that has it.
//
// The way on names the sandbox by its ref. RawName is only the session's
// label: `dev` for liveness@dev, which `brig stop dev` reads as an agent, and
// empty for the agent's default session.
func TestASizeThatCannotBeReadIsSaidAndNotRestarted(t *testing.T) {
	for _, tc := range []struct{ label, stop string }{
		{"dev", "brig stop liveness@dev"},
		{"", "brig stop liveness"},
	} {
		t.Run("label="+tc.label, func(t *testing.T) {
			live := &livenessRuntime{running: true}
			c := livenessConfig(t, live)
			profileSized(c)
			// What Load sets for liveness@<label>: the label, the slug the
			// ref is made of, and the sandbox named after both.
			c.RawName, c.Slug = tc.label, tc.label
			if tc.label != "" {
				c.VMName = "brig-liveness-" + tc.label
			}
			// A sandbox that is up was recorded when it booted.
			c.rememberSession()
			var errOut bytes.Buffer
			c.Err, c.Verbosity = &errOut, Normal
			c.Mem, c.origins.Mem = 4096, "flag"

			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if live.stops != 0 || live.boots != 0 {
				t.Errorf("a sandbox of unknown size was restarted on a guess (%d stops, %d boots)",
					live.stops, live.boots)
			}
			out := errOut.String()
			if !strings.Contains(out, "could not read the size of the running sandbox") {
				t.Errorf("the run did not say the size it asked for was not applied:\n%s", out)
			}
			if !strings.Contains(out, "--mem 4096") || !strings.Contains(out, tc.stop) {
				t.Errorf("the warning does not say %q to get the size:\n%s", tc.stop, out)
			}
			if strings.Contains(out, "brig stop ") && !strings.Contains(out, tc.stop) {
				t.Errorf("the warning names a stop that is not the sandbox's ref:\n%s", out)
			}
		})
	}
}

// BRIG_CPUS exported in a shell reaches every verb run from it. A sandbox
// started with --cpus 4 must not be restarted under its agent by a flagless
// `brig sh` from a second terminal that has BRIG_CPUS=2.
func TestASettingDoesNotRestartARunningSandbox(t *testing.T) {
	pinHostCPUs(t, 16)
	c, live, errOut := sizedConfig(t, 4096, 4)
	c.CPUs, c.origins.CPUs = 2, "env BRIG_CPUS"
	c.Mem, c.origins.Mem = 2048, "env BRIG_MEM"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.stops != 0 || live.boots != 0 {
		t.Errorf("a size from a setting restarted the running sandbox (%d stops, %d boots)", live.stops, live.boots)
	}
	if strings.Contains(errOut.String(), "this run asks for") {
		t.Errorf("a size from a setting was put as a request to resize:\n%s", errOut.String())
	}
}

// A restart that keeps the running size must leave the size this run resolved,
// which a Brigfile target's configuration digest is taken from. A target
// configured for 4 vCPUs runs with 2 on a 2-CPU host; recorded with 2, its
// digest would match no later run of the unchanged target, and each would be
// refused as a changed configuration.
func TestARestartKeepingTheSizeLeavesTheConfigDigest(t *testing.T) {
	pinHostCPUs(t, 2)
	live := &livenessRuntime{running: true}
	c := livenessConfig(t, live)
	c.Mem, c.CPUs = 4096, 4
	c.origins.Mem, c.origins.CPUs = "target dev", "target dev"
	c.Runtime = &sizedPostureRuntime{
		postureRuntime: &postureRuntime{livenessRuntime: live, booted: "isolated"},
		mem:            3072,
		cpus:           2,
	}
	c.Network = NetShared
	before := c.ConfigDigest()

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.boots != 1 || live.spec.CPUs != 2 || live.spec.Mem != 3072 {
		t.Fatalf("%d boots with %d vCPUs and %d MB, want the restart with the 2 and 3072 the sandbox had",
			live.boots, live.spec.CPUs, live.spec.Mem)
	}
	if c.Mem != 4096 || c.CPUs != 4 {
		t.Errorf("the run's size is %d MB and %d vCPUs after the restart, want the 4096 and 4 it resolved",
			c.Mem, c.CPUs)
	}
	if after := c.ConfigDigest(); after != before {
		t.Errorf("the configuration digest changed across a restart that kept the size: %s, was %s", after, before)
	}
}

// The other half of the report. brig restarts a running sandbox on its own for
// a changed network, and the new boot took the profile's figures, so a
// sandbox started with --cpus 3 --mem 3072 came back at the profile's size.
func TestARestartForTheNetworkKeepsTheRunningSize(t *testing.T) {
	pinHostCPUs(t, 16)
	live := &livenessRuntime{running: true}
	c := livenessConfig(t, live)
	profileSized(c)
	c.Runtime = &sizedPostureRuntime{
		postureRuntime: &postureRuntime{livenessRuntime: live, booted: "isolated"},
		mem:            3072,
		cpus:           3,
	}
	c.Network = NetShared
	var errOut bytes.Buffer
	c.Err, c.Verbosity = &errOut, Normal

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.boots != 1 {
		t.Fatalf("%d boots, want the restart for the network", live.boots)
	}
	if live.spec.CPUs != 3 || live.spec.Mem != 3072 {
		t.Errorf("the restart booted %d vCPUs and %d MB, want the 3 and 3072 the sandbox had",
			live.spec.CPUs, live.spec.Mem)
	}
	if strings.Contains(errOut.String(), "this run asks for") {
		t.Errorf("a restart for the network was put down to a size:\n%s", errOut.String())
	}
}

// A figure the run names wins over the running one on a restart for another
// reason: keeping the running size is for what the run left out.
func TestARestartForTheNetworkTakesTheSizeTheRunNames(t *testing.T) {
	pinHostCPUs(t, 16)
	live := &livenessRuntime{running: true}
	c := livenessConfig(t, live)
	profileSized(c)
	c.Runtime = &sizedPostureRuntime{
		postureRuntime: &postureRuntime{livenessRuntime: live, booted: "isolated"},
		mem:            3072,
		cpus:           3,
	}
	c.Network = NetShared
	c.Mem, c.origins.Mem = 4096, "flag"

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if live.boots != 1 || live.spec.Mem != 4096 || live.spec.CPUs != 3 {
		t.Errorf("%d boots with %d MB and %d vCPUs, want one with the 4096 asked and the 3 kept",
			live.boots, live.spec.Mem, live.spec.CPUs)
	}
}
