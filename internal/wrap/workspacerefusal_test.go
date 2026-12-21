package wrap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// identityRuntime is hullRecorder with a sandbox that may be up. Its guest
// reads the marker from the directory it pretends to mount, as
// livenessRuntime's does, and it counts the stops and boots, so a case can
// tell an exec that attached from a recreate.
type identityRuntime struct {
	hullRecorder
	running bool
	// answers, when set, are what Running says in turn before it says
	// running, for a sandbox that stops between two questions.
	answers []bool
	// workspace is the directory the guest mounts: the run's own for a
	// sandbox an exec attaches to, another for one whose share went stale.
	workspace    string
	stops, boots int
}

func (r *identityRuntime) Running(string) (bool, error) {
	if len(r.answers) > 0 {
		up := r.answers[0]
		r.answers = r.answers[1:]
		return up, nil
	}
	return r.running, nil
}
func (r *identityRuntime) Stop(string) error           { r.stops++; return nil }
func (r *identityRuntime) Probe(runtime.ExecSpec) bool { return true }
func (r *identityRuntime) LogsHint(name string) string { return "hull logs " + name }
func (r *identityRuntime) Run(spec runtime.RunSpec) error {
	r.boots++
	return r.hullRecorder.Run(spec)
}

// Output runs the marker read on this machine, pointed at the directory the
// guest mounts. Every other command is a delivery into the guest, which this
// test does not look at, and it succeeds.
func (r *identityRuntime) Output(spec runtime.ExecSpec) (string, error) {
	argv := make([]string, len(spec.Cmd))
	read := false
	for i, arg := range spec.Cmd {
		if strings.HasSuffix(arg, "/"+markerFile) {
			arg, read = filepath.Join(r.workspace, markerFile), true
		}
		argv[i] = arg
	}
	if !read {
		return "", nil
	}
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	return string(out), err
}
func (r *identityRuntime) MaxFeed() int                { return 256 }
func (r *identityRuntime) Feed(runtime.ExecSpec) error { return nil }

// An identity file in the home of a sandbox that is up is one its guest wrote,
// with `aws configure` or `gcloud auth login`, so a later sh or exec attaches
// to that sandbox. A boot on that home is refused, since a new guest's SDK
// reads the file before the route: a first boot, which writes nothing to the
// home, a boot after the sandbox stopped between the run's two questions,
// and the recreate of a sandbox whose share went stale, which leaves the
// running sandbox up for the sessions that use it.
func TestAnIdentityTheGuestWroteDoesNotRefuseAnExec(t *testing.T) {
	for _, route := range []struct{ name, doc, file string }{
		{"aws", awsEndpoint, ".aws/credentials"},
		{"gcp", gcpEndpoint, ".config/gcloud/application_default_credentials.json"},
	} {
		t.Run(route.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", "hvi")
			shortStateDir(t)
			refusal := "holds " + route.file
			// The sandbox booted on a clean home, which the run prepares as
			// any run does, and its guest then wrote an identity there.
			setup := func(running bool) (*Config, *identityRuntime) {
				t.Helper()
				rt := &identityRuntime{running: running}
				cfg := routedConfig(t, route.doc, rt)
				shortStateDir(t)
				cfg.Verify = verify.Off
				// No volumes, so what an attach delivers into the guest is
				// the routes' alone, which identityRuntime takes as done.
				cfg.Profile.Volumes = nil
				cfg.broker = &fakeBroker{running: true, regions: map[string]string{"aws": "eu-west-1"}}
				rt.workspace = cfg.Workspace
				if err := cfg.PrepareWorkspace(); err != nil {
					t.Fatal(err)
				}
				p := filepath.Join(cfg.Workspace, filepath.FromSlash(route.file))
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("[default]\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return cfg, rt
			}

			cfg, rt := setup(true)
			set, err := cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.EnsureRunning(set); err != nil {
				t.Errorf("an exec into a running sandbox whose guest wrote %s was refused: %v", route.file, err)
			}
			if rt.boots != 0 || rt.stops != 0 {
				t.Errorf("the exec booted %d times and stopped %d, want it attached", rt.boots, rt.stops)
			}

			cfg, rt = setup(false)
			if err := os.Remove(filepath.Join(cfg.Workspace, markerFile)); err != nil {
				t.Fatal(err)
			}
			set, err = cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			err = cfg.EnsureRunning(set)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a boot on a home that holds %s: EnsureRunning = %v, want its refusal", route.file, err)
			}
			if rt.boots != 0 {
				t.Errorf("the refused boot reached the runtime %d times", rt.boots)
			}
			if _, err := os.Stat(filepath.Join(cfg.Workspace, markerFile)); !os.IsNotExist(err) {
				t.Errorf("the refused boot wrote its marker: %v", err)
			}

			cfg, rt = setup(false)
			// Up when the workspace is prepared, and gone by the time the
			// run decides to boot.
			rt.answers = []bool{true}
			set, err = cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			err = cfg.EnsureRunning(set)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a boot after the sandbox stopped, on a home that holds %s: EnsureRunning = %v, want its refusal",
					route.file, err)
			}
			if rt.boots != 0 {
				t.Errorf("the refused boot reached the runtime %d times", rt.boots)
			}

			cfg, rt = setup(true)
			// The guest mounts another directory, so brig would recreate it.
			rt.workspace = t.TempDir()
			set, err = cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			err = cfg.EnsureRunning(set)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a recreate on a home that holds %s: EnsureRunning = %v, want its refusal", route.file, err)
			}
			if rt.boots != 0 || rt.stops != 0 {
				t.Errorf("the refused recreate booted %d times and stopped %d, want the running sandbox left up",
					rt.boots, rt.stops)
			}
		})
	}
}
