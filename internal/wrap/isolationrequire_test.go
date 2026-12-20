package wrap

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// logStub is a runtime binary that records every command it is given and
// answers none of them. A test reads the log to see whether the run got as far
// as starting anything.
func logStub(t *testing.T, dir, name string) (bin, log string) {
	t.Helper()
	log = filepath.Join(t.TempDir(), name+".log")
	bin = filepath.Join(dir, name)
	script := "#!/bin/sh\necho \"$@\" >> " + log + "\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

// loadRequiringOn resolves a run of the test profile over the runtime rt,
// which the caller has resolved, with isolation as its requirement.
func loadRequiringOn(t *testing.T, rt runtime.Runtime, isolation string) *Config {
	t.Helper()
	c, err := Load(testProfile(t, planProfile), Options{Workspace: t.TempDir(), Isolation: isolation}, rt)
	if err != nil {
		t.Fatal(err)
	}
	c.Out, c.Err, c.Progress = io.Discard, io.Discard, io.Discard
	c.Verify = verify.Off
	return c
}

// boundaryRuntime is a runtime of no driver brig knows whose ISOLATION row
// reports got. hull reports a microVM on every backend, so a rule about a
// boundary short of one needs a runtime that is not hull to hold on.
type boundaryRuntime struct {
	*livenessRuntime
	got runtime.Isolation
}

func (r *boundaryRuntime) Kind() string                                { return "other" }
func (r *boundaryRuntime) Bin() string                                 { return "/usr/local/bin/other" }
func (r *boundaryRuntime) Isolation(runtime.RunSpec) runtime.Isolation { return r.got }

// shortOfAMicroVM is a boundaryRuntime that cannot say what its sandbox
// stands on, as a runtime on a shim brig cannot place would.
func shortOfAMicroVM() *boundaryRuntime {
	return &boundaryRuntime{livenessRuntime: &livenessRuntime{}, got: runtime.Isolation{
		Boundary: runtime.BoundaryUnknown, Detail: "a runtime brig cannot place", Setting: "BRIG_RUNTIME"}}
}

// aMicroVM is the row of a runtime that boots a microVM.
var aMicroVM = runtime.Isolation{Boundary: runtime.BoundaryVM, Detail: "a runtime that boots a microVM"}

// sandboxReader is a boundaryRuntime that can also say what a running sandbox
// stands on, which is what the requirement reads for a run that joins one. It
// answers sandbox, or err, and counts the times it was asked.
type sandboxReader struct {
	*boundaryRuntime
	sandbox runtime.Isolation
	err     error
	asked   int
}

func (r *sandboxReader) SandboxIsolation(string) (runtime.Isolation, error) {
	r.asked++
	return r.sandbox, r.err
}

// joining is a sandboxReader whose boot would be a microVM and whose sandbox
// is up when running is set, standing on sandbox.
func joining(running bool, sandbox runtime.Isolation) *sandboxReader {
	return &sandboxReader{boundaryRuntime: &boundaryRuntime{
		livenessRuntime: &livenessRuntime{running: running}, got: aMicroVM}, sandbox: sandbox}
}

// The requirement is met by what the row establishes, and nothing else gets in
// its way: hull is a microVM on every backend.
func TestARunRequiringAMicroVMThatGetsOneIsNotRefused(t *testing.T) {
	t.Run("hull", func(t *testing.T) {
		c := envelopeConfig()
		c.Runtime = &hullRecorder{}
		c.needMicroVM = true

		if err := c.checkBackend("hvi"); err != nil {
			t.Errorf("a microVM was refused: %v", err)
		}
	})
}

// Nothing in the environment can weaken the requirement: it has one source, the
// command line, and a variable that looks like a way to say otherwise is not
// read. A shell profile that sets one cannot turn a refusal into a boot.
//
// On a runtime of no driver that reports less than a microVM itself.
func TestNoVariableWeakensTheIsolationRequirement(t *testing.T) {
	for _, v := range []string{"BRIG_ISOLATION", "BRIG_REQUIRE_ISOLATION", "BRIG_CLAUDE_CODE_ISOLATION"} {
		t.Run(v+"/another runtime", func(t *testing.T) {
			t.Setenv(v, "container")
			isolateState(t)
			c := loadRequiringOn(t, shortOfAMicroVM(), "microvm")

			var refusal *runtime.IsolationError
			if err := c.checkBackend(c.hypervisor()); !errors.As(err, &refusal) {
				t.Errorf("%s=container lifted the requirement: %v", v, err)
			}
		})
	}
}

// A runtime that cannot be asked is not one that establishes a microVM, so a
// run that requires one and has none in hand is refused rather than waved
// through the way a check on a missing runtime usually is.
func TestARunRequiringAMicroVMWithNoRuntimeIsRefused(t *testing.T) {
	c := envelopeConfig()
	c.Runtime = nil
	c.needMicroVM = true

	var refusal *runtime.IsolationError
	if err := c.checkBackend("hvi"); !errors.As(err, &refusal) {
		t.Fatalf("checkBackend = %v, want the isolation refusal", err)
	}
}

// A value Load does not know is refused, not read as no requirement: a typo in
// a caller that is not the command line, brigd's request, must not boot the
// sandbox the requirement was written to stop.
//
// On hull, over a stub of its binary through the detection a run makes. The
// refusal is Load's, before any runtime is asked anything.
func TestLoadRefusesAnIsolationRequirementItDoesNotKnow(t *testing.T) {
	for _, kind := range []string{"hull"} {
		t.Run(kind, func(t *testing.T) {
			isolateState(t)
			t.Setenv("BRIG_RUNTIME", kind)
			bin, _ := logStub(t, t.TempDir(), kind)
			script, err := os.ReadFile(bin)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bin, []byte(hullstub.Linux(string(script))), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_RUNTIME_BIN", bin)
			rt, err := runtime.Detect()
			if err != nil {
				t.Fatal(err)
			}
			if rt.Kind() != kind {
				t.Fatalf("the stub was taken for %s, want %s", rt.Kind(), kind)
			}
			for _, v := range []string{"container", "microVM", "micro-vm", " microvm", "auto", "true"} {
				_, err := Load(testProfile(t, planProfile), Options{Workspace: t.TempDir(), Isolation: v}, rt)
				if err == nil || !strings.Contains(err.Error(), "microvm") {
					t.Errorf("Isolation %q: Load = %v, want a refusal that names microvm", v, err)
				}
			}
		})
	}
}

// The check a verb that boots nothing can ask for is the check a run makes:
// brig info answers a script's question with this, so it has to refuse on the
// same ground, with the same error, and say nothing when nothing was required.
// The plan carries the same refusal, and the run it refuses boots nothing.
//
// On a runtime of no driver that reports less than a microVM.
func TestIsolationRefusalIsTheCheckARunMakes(t *testing.T) {
	isolateState(t)
	rt := shortOfAMicroVM()
	c := loadRequiringOn(t, rt, "microvm")
	var refusal *runtime.IsolationError
	err := c.IsolationRefusal()
	if !errors.As(err, &refusal) {
		t.Fatalf("IsolationRefusal = %v, want the isolation refusal", err)
	}
	for _, want := range []string{rt.got.Line(), "Change BRIG_RUNTIME"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q:\n%s", want, err)
		}
	}
	if run := c.checkBackend(c.hypervisor()); run == nil || run.Error() != err.Error() {
		t.Errorf("a run says %v, and the check for info says %v: they must be the same", run, err)
	}
	if plan := c.Plan(); plan.Refused == nil || plan.Refused.Reason != err.Error() {
		t.Errorf("the plan does not carry the refusal: %+v", plan.Refused)
	}
	if runErr := c.EnsureRunning(creds.Set{}); !errors.As(runErr, &refusal) {
		t.Fatalf("EnsureRunning = %v, want the isolation refusal", runErr)
	}
	if rt.boots != 0 {
		t.Error("a refused run booted a sandbox")
	}

	if err := loadRequiringOn(t, rt, "").IsolationRefusal(); err != nil {
		t.Errorf("a line that required nothing was refused: %v", err)
	}

	rt.got = aMicroVM
	if err := loadRequiringOn(t, rt, "microvm").IsolationRefusal(); err != nil {
		t.Errorf("a microVM was refused: %v", err)
	}
}

// A run that finds its sandbox already up boots nothing, and that sandbox stands
// on what it was created with, which the environment may no longer name. So
// a run that requires a microVM is checked against the sandbox it joins, read
// off the runtime, as well as against what a new boot would get. Review of #577
// found a sandbox booted on a shim brig cannot place joined with exit 0 once the
// variable that chose it was unset: the requirement said nothing about the guest
// the run used.
//
// On a runtime of no driver whose new boot would be a microVM, so only the
// sandbox itself can show the problem.
func TestARunRequiringAMicroVMIsRefusedWhenItJoinsASandboxThatIsNotOne(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sandbox runtime.Isolation
	}{
		{"a shim brig cannot place", runtime.Isolation{Boundary: runtime.BoundaryUnknown,
			Detail: "io.containerd.kata.v2 shim; brig cannot tell whether that shim boots a kernel of its own"}},
		{"a shared kernel", runtime.Isolation{Boundary: runtime.BoundaryContainer,
			Detail: "io.containerd.runc.v2 shim; the guest shares the host kernel"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateState(t)
			rt := joining(true, tc.sandbox)
			c := loadRequiringOn(t, rt, "microvm")

			err := c.checkBackend(c.hypervisor())
			var refusal *runtime.IsolationError
			if !errors.As(err, &refusal) {
				t.Fatalf("checkBackend = %v, want the isolation refusal", err)
			}
			if refusal.Got != tc.sandbox {
				t.Errorf("the refusal reads %+v, want what the sandbox stands on, %+v", refusal.Got, tc.sandbox)
			}

			// The plan reports the same thing, and a refused run starts nothing.
			if plan := c.Plan(); plan.Refused == nil || plan.Refused.Reason != err.Error() {
				t.Errorf("the plan does not carry the refusal: %+v", plan.Refused)
			}
			if runErr := c.EnsureRunning(creds.Set{}); !errors.As(runErr, &refusal) {
				t.Fatalf("EnsureRunning = %v, want the isolation refusal", runErr)
			}
			if rt.boots != 0 || rt.stops != 0 || rt.removes != 0 {
				t.Errorf("a refused run acted on the sandbox: %d boots, %d stops, %d removes",
					rt.boots, rt.stops, rt.removes)
			}
		})
	}
}

// A sandbox that is a microVM is joined. And the answer for a new boot still
// counts: a sandbox can be recreated, and then the environment as it is now is
// what boots, so a boot short of a microVM refuses the run even over a microVM
// that is up. That is what #577 did before this change.
func TestARunRequiringAMicroVMJoinsASandboxThatIsOne(t *testing.T) {
	isolateState(t)
	rt := joining(true, aMicroVM)
	c := loadRequiringOn(t, rt, "microvm")

	var refusal *runtime.IsolationError
	if err := c.checkBackend(c.hypervisor()); errors.As(err, &refusal) {
		t.Errorf("a microVM that is up was refused: %v", err)
	}

	rt.got = shortOfAMicroVM().got
	c = loadRequiringOn(t, rt, "microvm")
	if err := c.checkBackend(c.hypervisor()); !errors.As(err, &refusal) {
		t.Errorf("a new boot short of a microVM was waved through over a microVM that is up: %v", err)
	}
}

// If what the sandbox stands on cannot be read, the run is refused: a guess here
// is toward the stronger boundary, which is the one mistake the type exists to
// rule out. The runtime's own account of what went wrong is in the message.
func TestARunRequiringAMicroVMIsRefusedWhenTheSandboxCannotBeRead(t *testing.T) {
	isolateState(t)
	rt := joining(true, runtime.Isolation{})
	rt.err = errors.New("cannot connect to the daemon")
	c := loadRequiringOn(t, rt, "microvm")

	err := c.checkBackend(c.hypervisor())
	var refusal *runtime.IsolationError
	if !errors.As(err, &refusal) {
		t.Fatalf("checkBackend = %v, want the isolation refusal", err)
	}
	for _, want := range []string{"could not read what it stands on", "cannot connect to the daemon", c.VMName, "brig rm"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q:\n%s", want, err)
		}
	}
}

// The sandbox is read for a run that joins, and for one that required
// something. A sandbox that is not up is booted fresh and the answer for a
// boot decides; a run that required nothing never asks, so a shell function
// around a sandbox does not gain a command it did not have.
func TestTheSandboxIsOnlyInspectedByARunThatRequiresAMicroVMAndJoins(t *testing.T) {
	for _, tc := range []struct {
		name     string
		required string
		running  bool
		want     bool
	}{
		{"required and up", "microvm", true, true},
		{"required and not up", "microvm", false, false},
		{"nothing required and up", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateState(t)
			rt := joining(tc.running, shortOfAMicroVM().got)
			c := loadRequiringOn(t, rt, tc.required)
			_ = c.checkBackend(c.hypervisor())
			if got := rt.asked > 0; got != tc.want {
				t.Errorf("inspected = %v, want %v", got, tc.want)
			}
		})
	}
}
