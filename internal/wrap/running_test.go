package wrap

import (
	"errors"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// livenessRuntime answers the one question the boot decision turns on, and
// counts the boots so a case can tell "refused" from "started a second
// sandbox". Everything else panics through the embedded nil interface, which
// is louder than a stub quietly answering something it was never asked.
type livenessRuntime struct {
	runtime.Runtime
	running    bool
	runningErr error
	// workspace is the directory the guest is pretending to mount, so Output
	// can read back the marker brig wrote there.
	workspace string
	// spec is the last boot request, for the cases that ask what brig handed
	// the runtime rather than only whether it booted at all.
	spec    runtime.RunSpec
	boots   int
	stops   int
	removes int
	// onRun, when set, runs at the start of each boot.
	onRun func()
	// guest, when set, answers every exec but the marker read: the mounts of
	// a profile that keeps paths, which this machine cannot make.
	guest *guestFake
}

func (r *livenessRuntime) Kind() string                 { return "hull" }
func (r *livenessRuntime) Running(string) (bool, error) { return r.running, r.runningErr }
func (r *livenessRuntime) Stop(string) error            { r.stops++; return nil }
func (r *livenessRuntime) Remove(string) error          { r.removes++; return nil }
func (r *livenessRuntime) Run(spec runtime.RunSpec) error {
	if r.onRun != nil {
		r.onRun()
	}
	r.spec = spec
	r.boots++
	return nil
}
func (r *livenessRuntime) Probe(runtime.ExecSpec) bool { return true }
func (r *livenessRuntime) LogsHint(name string) string { return "hull logs " + name }

// Output stands in for the guest reading its own home. It runs the guest's
// command on this machine, with the guest's path to the marker pointed at the
// directory the guest mounts: a guest that mounts the workspace reads back the
// marker brig put there, and one whose home went empty finds no marker, with
// whatever the command does about that.
func (r *livenessRuntime) Output(spec runtime.ExecSpec) (string, error) {
	// What brig writes into the guest home, and what it asks about it, has
	// no home on this machine to land in. The guest takes it as done.
	if len(spec.Cmd) > 2 && spec.Cmd[0] == "sh" && homeScript(spec.Cmd[2]) {
		return "", nil
	}
	// And its home holds no cloud identity.
	if len(spec.Cmd) > 2 && spec.Cmd[0] == "sh" && spec.Cmd[2] == guestIdentityScript {
		return identityChecked + "\n", nil
	}
	// A guest with volumes answers the mounts as guestFake does.
	if r.guest != nil && !slices.Contains(spec.Cmd, markerReadScript) {
		return r.guest.Output(spec)
	}
	argv := make([]string, len(spec.Cmd))
	for i, arg := range spec.Cmd {
		if strings.HasSuffix(arg, "/"+markerFile) {
			arg = filepath.Join(r.workspace, markerFile)
		}
		argv[i] = arg
	}
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	return string(out), err
}

// livenessConfig is a run with nothing in its way: no secret files to deliver,
// no volumes to mount, and no image check, so what a case observes is the boot
// decision alone.
func livenessConfig(t *testing.T, rt *livenessRuntime) *Config {
	t.Helper()
	isolateState(t)
	ws := t.TempDir()
	c := testConfig(t, ws, ws, profile.Profile{
		Name:      "liveness",
		Image:     "img",
		GuestHome: "/home/liveness",
		Mem:       1024,
		CPUs:      1,
	})
	c.Verify = verify.Off
	// The case names the directory, as a caller that keeps its own does, so
	// the run neither reaps it nor deletes it.
	c.persistGiven = true
	rt.workspace = ws
	c.Runtime = rt
	return c
}

// keptVolumes are the volumes of a profile that keeps one path across boots,
// which is what gives a run a share of its persist directory.
func keptVolumes() []profile.Volume {
	return []profile.Volume{
		{Kind: profile.VolumeTmpfs, Path: ".state"},
		{Kind: profile.VolumeHostMount, Path: ".state/kept"},
	}
}

// livenessKeptConfig is livenessConfig for a profile that keeps a path across
// boots, so the run shares its persist directory and the guest has a marker
// to read back. The mounts are answered by a guestFake.
func livenessKeptConfig(t *testing.T, rt *livenessRuntime) *Config {
	t.Helper()
	c := livenessConfig(t, rt)
	c.Profile.Volumes = keptVolumes()
	rt.guest = newGuestFake()
	rt.guest.sharePersist(".state/kept")
	return c
}

// The bug in #49. Both adapters folded an exec failure into "not running", so a
// runtime brig could not reach read as a workspace with nothing on it, and
// EnsureRunning booted a second sandbox over the first. Failing to answer is
// not answering no, and booting on it is the dangerous direction.
func TestEnsureRunningRefusesWhenTheRuntimeCannotSayIfItIsUp(t *testing.T) {
	rt := &livenessRuntime{runningErr: errors.New("cannot connect to the daemon")}
	c := livenessConfig(t, rt)

	err := c.EnsureRunning(creds.Set{})
	if err == nil {
		t.Fatal("a runtime that could not answer let the run boot a second sandbox")
	}
	if rt.boots != 0 {
		t.Errorf("booted %d sandboxes on an answer the runtime never gave", rt.boots)
	}
	// The refusal has to name the sandbox it is about and carry the runtime's
	// own explanation, which is the only account of what actually broke.
	if !strings.Contains(err.Error(), c.VMName) {
		t.Errorf("the refusal does not name the sandbox: %v", err)
	}
	if !strings.Contains(err.Error(), "cannot connect to the daemon") {
		t.Errorf("the runtime's explanation was dropped: %v", err)
	}
}

// The ordinary first boot. A genuinely absent sandbox is a plain no, and the
// run must still start one -- refusing on every no would be the opposite bug.
func TestEnsureRunningBootsWhenNothingIsRunning(t *testing.T) {
	rt := &livenessRuntime{running: false}
	c := livenessConfig(t, rt)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a first boot was refused: %v", err)
	}
	if rt.boots != 1 {
		t.Errorf("booted %d times, want 1", rt.boots)
	}
}

// And a sandbox that is up is still reused rather than rebooted, which is what
// keeps a second `brig run` from throwing away a live session.
func TestEnsureRunningReusesASandboxThatIsUp(t *testing.T) {
	rt := &livenessRuntime{running: true}
	c := livenessConfig(t, rt)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a running sandbox was not reused: %v", err)
	}
	if rt.boots != 0 {
		t.Errorf("a running sandbox was rebooted %d times", rt.boots)
	}
	if rt.stops != 0 || rt.removes != 0 {
		t.Errorf("a running sandbox mounting this workspace was torn down (%d stops, %d removes)",
			rt.stops, rt.removes)
	}
}
