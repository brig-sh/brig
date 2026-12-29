package wrap

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// identityRuntime is hullRecorder with a sandbox that may be up, whose guest
// home may hold a cloud identity. It counts the stops and boots, so a case can
// tell an exec that attached from a boot, and the identity checks, so a case
// can tell whether the guest was asked.
type identityRuntime struct {
	hullRecorder
	running bool
	// holds are the paths under the guest home that the guest reports for
	// the identity check, as an image that ships them does.
	holds []string
	// silent makes the identity check come back empty with the exec
	// succeeding, as an exec that lost its output does.
	silent                bool
	stops, boots, checked int
}

func (r *identityRuntime) Running(string) (bool, error) { return r.running, nil }
func (r *identityRuntime) Stop(string) error            { r.stops++; r.running = false; return nil }
func (r *identityRuntime) Probe(runtime.ExecSpec) bool  { return true }
func (r *identityRuntime) LogsHint(name string) string  { return "hull logs " + name }
func (r *identityRuntime) Run(runtime.RunSpec) error {
	r.boots++
	r.running = true
	return nil
}

// Output answers the identity check as the guest's script does: the line
// that says it looked, then the paths the home holds. Every other command is
// a delivery into the guest, which this test does not look at, and it
// succeeds.
func (r *identityRuntime) Output(spec runtime.ExecSpec) (string, error) {
	if len(spec.Cmd) < 3 || spec.Cmd[2] != guestIdentityScript {
		return "", nil
	}
	r.checked++
	if spec.User != guestRootUser {
		return "", errors.New("the identity check did not run as root, so a mode could hide a file")
	}
	if r.silent {
		return "", nil
	}
	found := []string{identityChecked}
	for _, rel := range spec.Cmd[5:] {
		if slices.Contains(r.holds, rel) {
			found = append(found, rel)
		}
	}
	return strings.Join(found, "\n") + "\n", nil
}
func (r *identityRuntime) MaxFeed() int                { return 256 }
func (r *identityRuntime) Feed(runtime.ExecSpec) error { return nil }

// identityRoutes are the routes whose guest home is checked for a cloud
// identity, with an identity file of each.
var identityRoutes = []struct{ name, doc, file string }{
	{"gcp", gcpEndpoint, ".config/gcloud/application_default_credentials.json"},
	{"aws", awsEndpoint, ".aws/credentials"},
}

// identitySandbox is a run with a route of doc whose guest home holds file,
// an identity. A sandbox that is up has passed a check only once bootedOn
// says so.
func identitySandbox(t *testing.T, doc, file string, running bool) (*Config, *identityRuntime) {
	t.Helper()
	rt := &identityRuntime{running: running, holds: []string{file}}
	cfg := routedConfig(t, doc, rt)
	shortStateDir(t)
	cfg.Verify = verify.Off
	// No volumes, so what an attach delivers into the guest is the routes'
	// alone, which identityRuntime takes as done.
	cfg.Profile.Volumes = nil
	cfg.broker = &fakeBroker{running: true, regions: map[string]string{"aws": "eu-west-1"}}
	return cfg, rt
}

// bootedOn records what a boot of cfg's sandbox records: its session, in the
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
// `gcloud auth login`, so a later sh or exec attaches to that sandbox and
// does not ask the guest again. A boot is checked: the home is the image's
// own, and an identity the image ships there is read by the new guest's SDK
// before the route. That boot is refused naming the file, and the sandbox is
// stopped, since a later command would attach to it past the check.
func TestAnIdentityTheGuestWroteDoesNotRefuseAnExec(t *testing.T) {
	for _, route := range identityRoutes {
		t.Run(route.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", "hvi")
			shortStateDir(t)

			cfg, rt := identitySandbox(t, route.doc, route.file, true)
			bootedOn(t, cfg, cfg.homeChecks())
			if err := ensure(t, cfg); err != nil {
				t.Errorf("an exec into a running sandbox whose guest wrote %s was refused: %v", route.file, err)
			}
			if rt.boots != 0 || rt.stops != 0 || rt.checked != 0 {
				t.Errorf("the exec booted %d times, stopped %d and checked %d, want it attached unasked",
					rt.boots, rt.stops, rt.checked)
			}

			cfg, rt = identitySandbox(t, route.doc, route.file, false)
			refusal := "the guest home holds " + path(cfg.Profile.GuestHome, route.file)
			err := ensure(t, cfg)
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("a boot of an image that ships %s: EnsureRunning = %v, want %q", route.file, err, refusal)
			}
			if rt.boots != 1 || rt.stops != 1 {
				t.Errorf("the refused boot booted %d times and stopped %d, want the one sandbox stopped",
					rt.boots, rt.stops)
			}
			if !strings.Contains(err.Error(), "brig stopped the sandbox") {
				t.Errorf("the refusal does not say the sandbox was stopped: %v", err)
			}

			// A guest that does not answer the check has not passed it.
			cfg, rt = identitySandbox(t, route.doc, route.file, false)
			rt.holds, rt.silent = nil, true
			err = ensure(t, cfg)
			if err == nil || !strings.Contains(err.Error(), "could not check the guest home") {
				t.Fatalf("a boot whose guest did not answer the check: EnsureRunning = %v, want a refusal", err)
			}
			if rt.stops != 1 {
				t.Errorf("the unchecked sandbox was stopped %d times, want 1", rt.stops)
			}

			// An image that ships none boots, and the guest was asked.
			cfg, rt = identitySandbox(t, route.doc, route.file, false)
			rt.holds = nil
			if err := ensure(t, cfg); err != nil {
				t.Fatalf("a boot on a home with no identity was refused: %v", err)
			}
			if rt.boots != 1 || rt.stops != 0 || rt.checked == 0 {
				t.Errorf("booted %d times, stopped %d, checked %d", rt.boots, rt.stops, rt.checked)
			}
		})
	}
}

// A sandbox that booted without a route's home check, and is up, has a home
// that never passed it: an identity there may be one the image shipped. A
// policy attached since, such as a gcp route that adds no egress rule and so
// recreates nothing, does not attach past it. Neither does a sandbox with no
// record of its checks, such as one an older release booted. Both are
// refused, the sandbox is left up for the sessions that use it, and the
// refusal says how to get a new home. A home that holds none is attached to.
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
				err := ensure(t, cfg)
				if err == nil || !strings.Contains(err.Error(), "holds "+path(cfg.Profile.GuestHome, route.file)) {
					t.Fatalf("EnsureRunning = %v, want the refusal of %s", err, route.file)
				}
				if !strings.Contains(err.Error(), "Stop the sandbox") {
					t.Errorf("the refusal does not say to stop the sandbox: %v", err)
				}
				if rt.boots != 0 || rt.stops != 0 {
					t.Errorf("the refused run booted %d times and stopped %d, want the running sandbox left up",
						rt.boots, rt.stops)
				}

				rt.holds = nil
				if err := ensure(t, cfg); err != nil {
					t.Errorf("an attach to a home with no identity was refused: %v", err)
				}
				if rt.boots != 0 || rt.stops != 0 {
					t.Errorf("the attach booted %d times and stopped %d", rt.boots, rt.stops)
				}
			})
		}
	}
}

// A boot records the home checks of its routes, which uncheckedAtBoot reads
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
