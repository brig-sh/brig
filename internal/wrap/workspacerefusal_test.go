package wrap

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
// guest mounts, and answers who the image runs as. Every other command is a
// delivery into the guest, which this test does not look at, and it succeeds.
func (r *identityRuntime) Output(spec runtime.ExecSpec) (string, error) {
	if spec.Cmd[len(spec.Cmd)-1] == guestOwnerScript {
		return testGuestOwner + "\n", nil
	}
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

// identityRoutes are the routes whose guest home is checked for a cloud
// identity, with an identity file of each.
var identityRoutes = []struct{ name, doc, file string }{
	{"gcp", gcpEndpoint, ".config/gcloud/application_default_credentials.json"},
	{"aws", awsEndpoint, ".aws/credentials"},
}

// identitySandbox is a run with a route of doc on a home that brig prepared
// as any run does and that then got file, an identity. A sandbox that is up
// has booted on that home only once bootedOn says so.
func identitySandbox(t *testing.T, doc, file string, running bool) (*Config, *identityRuntime) {
	t.Helper()
	rt := &identityRuntime{running: running}
	cfg := routedConfig(t, doc, rt)
	shortStateDir(t)
	cfg.Verify = verify.Off
	// No volumes, so what an attach delivers into the guest is the routes'
	// alone, which identityRuntime takes as done.
	cfg.Profile.Volumes = nil
	cfg.broker = &fakeBroker{running: true, regions: map[string]string{"aws": "eu-west-1"}}
	rt.workspace = cfg.Workspace
	if err := cfg.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	plant(t, cfg.Workspace, file)
	return cfg, rt
}

// plant writes an identity file at rel under home.
func plant(t *testing.T, home, rel string) {
	t.Helper()
	p := filepath.Join(home, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("[default]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// bootedOn records what a boot of cfg's sandbox records: its home, in the
// session index, and the home checks it passed, in its boot record.
func bootedOn(t *testing.T, cfg *Config, checks []string) {
	t.Helper()
	cfg.rememberSession()
	if err := updateBoots(func(all map[string]BootRecord) bool {
		all[cfg.VMName] = BootRecord{BootedAt: time.Now().UTC(), HomeChecks: checks}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}

// treeOf is every path under dir, with its type and, for a file, its bytes,
// so a run that writes anything under dir changes it.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		tree[rel] = info.Mode().String()
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			tree[rel] += " " + string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// ensure runs cfg's EnsureRunning with the set BuildEnv gives it.
func ensure(t *testing.T, cfg *Config) error {
	t.Helper()
	set, err := cfg.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.EnsureRunning(set)
}

// An identity file that appeared in the home of a sandbox after its boot
// passed the home's checks is one its guest wrote, with `aws configure` or
// `gcloud auth login`, so a later sh or exec attaches to that sandbox. A boot
// on that home is refused, since a new guest's SDK reads the file before the
// route: a first boot, which writes nothing to the home, a boot after the
// sandbox stopped between the run's two questions, and the recreate of a
// sandbox whose share went stale, which leaves the running sandbox up for the
// sessions that use it. A run that names another home, such as --home ~,
// finds the sandbox up all the same, and is refused with nothing written to
// that home.
func TestAnIdentityTheGuestWroteDoesNotRefuseAnExec(t *testing.T) {
	for _, route := range identityRoutes {
		t.Run(route.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", "hvi")
			shortStateDir(t)
			refusal := "holds " + route.file

			cfg, rt := identitySandbox(t, route.doc, route.file, true)
			bootedOn(t, cfg, cfg.homeChecks())
			if err := ensure(t, cfg); err != nil {
				t.Errorf("an exec into a running sandbox whose guest wrote %s was refused: %v", route.file, err)
			}
			if rt.boots != 0 || rt.stops != 0 {
				t.Errorf("the exec booted %d times and stopped %d, want it attached", rt.boots, rt.stops)
			}

			cfg, rt = identitySandbox(t, route.doc, route.file, false)
			if err := os.Remove(filepath.Join(cfg.Workspace, markerFile)); err != nil {
				t.Fatal(err)
			}
			err := ensure(t, cfg)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a boot on a home that holds %s: EnsureRunning = %v, want its refusal", route.file, err)
			}
			if rt.boots != 0 {
				t.Errorf("the refused boot reached the runtime %d times", rt.boots)
			}
			if _, err := os.Stat(filepath.Join(cfg.Workspace, markerFile)); !os.IsNotExist(err) {
				t.Errorf("the refused boot wrote its marker: %v", err)
			}

			cfg, rt = identitySandbox(t, route.doc, route.file, false)
			bootedOn(t, cfg, cfg.homeChecks())
			// Up when the workspace is prepared, and gone by the time the
			// run decides to boot.
			rt.answers = []bool{true}
			err = ensure(t, cfg)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a boot after the sandbox stopped, on a home that holds %s: EnsureRunning = %v, want its refusal",
					route.file, err)
			}
			if rt.boots != 0 {
				t.Errorf("the refused boot reached the runtime %d times", rt.boots)
			}

			cfg, rt = identitySandbox(t, route.doc, route.file, true)
			bootedOn(t, cfg, cfg.homeChecks())
			// The guest mounts another directory, so brig would recreate it.
			rt.workspace = t.TempDir()
			err = ensure(t, cfg)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a recreate on a home that holds %s: EnsureRunning = %v, want its refusal", route.file, err)
			}
			if rt.boots != 0 || rt.stops != 0 {
				t.Errorf("the refused recreate booted %d times and stopped %d, want the running sandbox left up",
					rt.boots, rt.stops)
			}

			cfg, rt = identitySandbox(t, route.doc, route.file, true)
			bootedOn(t, cfg, cfg.homeChecks())
			// The run names a home of yours that holds the identity, as
			// --home ~ does, while the sandbox is up on the one it booted on.
			other := t.TempDir()
			plant(t, other, route.file)
			cfg.Workspace, cfg.EphemeralHome = other, false
			before := treeOf(t, other)
			err = ensure(t, cfg)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a run that names another home that holds %s: EnsureRunning = %v, want its refusal",
					route.file, err)
			}
			if after := treeOf(t, other); !maps.Equal(before, after) {
				t.Errorf("the refused run wrote to the home it named:\nbefore %v\nafter  %v", before, after)
			}
			if rt.boots != 0 || rt.stops != 0 {
				t.Errorf("the refused run booted %d times and stopped %d, want the running sandbox left up",
					rt.boots, rt.stops)
			}
		})
	}
}

// A sandbox that booted without a route's home check, and is up, has a home
// that never passed it: an identity there may be one the host left before the
// boot. A policy attached since, such as a gcp route that adds no egress rule
// and so recreates nothing, does not attach past it. Neither does a sandbox
// with no record of its checks, such as one an older release booted. Both are
// refused before anything is written, and the sandbox is left up.
func TestAPolicyAttachedToARunningSandboxStillChecksItsHome(t *testing.T) {
	for _, route := range identityRoutes {
		for name, record := range map[string]bool{"booted without the check": true, "no boot record": false} {
			t.Run(route.name+"/"+name, func(t *testing.T) {
				t.Setenv("BRIG_HYPERVISOR", "hvi")
				shortStateDir(t)
				cfg, rt := identitySandbox(t, route.doc, route.file, true)
				if record {
					bootedOn(t, cfg, nil)
				} else {
					cfg.rememberSession()
				}
				before := treeOf(t, cfg.Workspace)
				err := ensure(t, cfg)
				if err == nil || !strings.Contains(err.Error(), "holds "+route.file) {
					t.Fatalf("EnsureRunning = %v, want the refusal of %s", err, route.file)
				}
				if after := treeOf(t, cfg.Workspace); !maps.Equal(before, after) {
					t.Errorf("the refused run wrote to the home:\nbefore %v\nafter  %v", before, after)
				}
				if rt.boots != 0 || rt.stops != 0 {
					t.Errorf("the refused run booted %d times and stopped %d, want the running sandbox left up",
						rt.boots, rt.stops)
				}
			})
		}
	}
}

// A boot records the home checks of its routes, which attachableHome reads
// back for a sandbox that is up: a vending aws route's, a gcp route's, and
// none for a route with no identity in the home to check.
func TestABootRecordsTheHomeChecksOfItsRoutes(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	for _, c := range []struct {
		doc  string
		want []string
	}{
		{awsEndpoint, []string{"aws"}},
		{gcpEndpoint, []string{"gcp"}},
		{claudeEndpoint, nil},
	} {
		shortStateDir(t)
		cfg := routedConfig(t, c.doc, &hullRecorder{})
		if got := cfg.bootRecord(time.Now()).HomeChecks; !slices.Equal(got, c.want) {
			t.Errorf("the boot record keeps home checks %q, want %q", got, c.want)
		}
	}
}
