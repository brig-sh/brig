package wrap

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/routemode"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// relayPolicy binds claude-code to the Claude route in mode relay, which a
// test may register.
const relayPolicy = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: claude-relay}\nspec:\n" +
	"  routes:\n    - name: anthropic\n      preset: claude-code\n      mode: relay\n" +
	"      credential: {secretRef: {name: claude-credentials}}\n"

// listTree names every file and directory under dir, so a test can tell
// whether a refused run wrote anything.
func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return out
}

// A run bound to a route in a mode this build does not serve is refused
// before anything boots or is written, on every runtime kind. The reason
// says the mode is not part of this build, and brig exits 7.
func TestARouteInAModeNotInThisBuildIsRefused(t *testing.T) {
	for _, c := range []struct{ name, kind, hypervisor string }{
		{"hull on vz", "hull", "vz"},
		{"hull on hvi", "hull", "hvi"},
		{"nerdctl", "nerdctl", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "claude-relay.yaml"), []byte(relayPolicy), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_HYPERVISOR", c.hypervisor)
			state := filepath.Join(t.TempDir(), "state")
			t.Setenv("BRIG_STATE_DIR", state)

			cfg := loadWithPolicy(t, "claude-relay")
			rec := &kindRecorder{kind: c.kind}
			cfg.Runtime = rec
			broker := &fakeBroker{}
			cfg.broker = broker
			before := listTree(t, state)
			err := cfg.EnsureRunning(creds.Set{})
			for _, want := range []string{"claude-relay (route anthropic) declares a route in mode relay",
				"route mode relay is not part of this build of brig", "Use mode: endpoint"} {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
			var ce *runtime.CapabilityError
			if !errors.As(err, &ce) {
				t.Errorf("the refusal is not a CapabilityError, so brig would not exit 7: %v", err)
			}
			if len(rec.asked) != 0 {
				t.Errorf("the runtime was asked %v before the refusal", rec.asked)
			}
			if len(broker.registered) != 0 {
				t.Errorf("the broker was asked to serve a refused run: %v", broker.registered)
			}
			if after := listTree(t, state); !slices.Equal(before, after) {
				t.Errorf("the refused run wrote state: %v, was %v", after, before)
			}
			if d := cfg.Plan(); d.Refused == nil || !strings.Contains(d.Refused.Reason, "not part of this build") {
				t.Errorf("the plan does not carry the refusal: %+v", d.Refused)
			}
		})
	}
}

// fakeMode is the run of the route mode relay, which a test registers.
type fakeMode struct {
	refuse    error
	checked   []runtime.RunPath
	forgotten []string
	setup     *fakeSetup
}

func (f *fakeMode) check(_ Env, _ runtime.Runtime, path runtime.RunPath, _ string) error {
	f.checked = append(f.checked, path)
	return f.refuse
}

func (f *fakeMode) unavailable(c *Config) string {
	if c.modeServed("relay") {
		return ""
	}
	return "relay unavailable"
}

func (f *fakeMode) register(c *Config, s *injector.Sandbox) ([]runtime.Setup, error) {
	if s.Modes == nil {
		s.Modes = map[v1alpha1.RouteMode]json.RawMessage{}
	}
	s.Modes["relay"] = json.RawMessage(`{"sandbox":"` + c.VMName + `"}`)
	return []runtime.Setup{f.setup}, nil
}

func (f *fakeMode) forget(vmName string) error {
	f.forgotten = append(f.forgotten, vmName)
	return nil
}

// fakeSetup is the sandbox setup fakeMode hands the boot.
type fakeSetup struct{}

func (*fakeSetup) Check(runtime.RunPath, runtime.RunSpec) error { return nil }
func (*fakeSetup) Args(runtime.RunPath) ([]string, error)       { return []string{"--relay"}, nil }

// registerRelay registers the route mode relay on the claude-code preset,
// served on hull on hvi, with the run f, for the length of a test.
func registerRelay(t *testing.T, f *fakeMode) {
	t.Helper()
	t.Cleanup(routemode.Register(routemode.Mode{Name: "relay", Presets: []v1alpha1.Preset{v1alpha1.PresetClaudeCode}}))
	t.Cleanup(runtime.RegisterModeRecords(
		runtime.ModeRecord{Mode: "relay", Path: runtime.RunPath{Runtime: "hull", Backend: "hvi"},
			State: runtime.Enforced, Why: "the gateway diverts it", Transport: "divert"},
		runtime.ModeRecord{Mode: "relay", Path: runtime.RunPath{Runtime: "hull", Backend: "vz"},
			State: runtime.CannotEnforce, Why: "vz has no gateway brig owns", Remedy: "Use mode: endpoint"},
	))
	t.Cleanup(registerRouteMode("relay", f))
}

// A run with a route in a registered mode goes through the mode's run: its
// check before boot, its registration with the broker, the divert of the
// route's host and port, the setup it hands the runtime, and its cleanup
// when the routes are revoked. The guest gets the token alone.
func TestARegisteredRouteModeRunsThroughItsHooks(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	f := &fakeMode{setup: &fakeSetup{}}
	registerRelay(t, f)
	rec := &hullRecorder{}
	cfg := routedConfig(t, strings.Replace(relayPolicy, "claude-relay", "brokered", 1)+"  egress:\n    default: deny\n", rec)
	shortStateDir(t)
	cfg.Verify = verify.Off
	broker := &fakeBroker{}
	cfg.broker = broker
	set, err := cfg.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.EnsureRunning(set); err == nil || !strings.Contains(err.Error(), "not booting") {
		t.Fatalf("the run did not reach the runtime: %v", err)
	}
	if len(f.checked) == 0 || f.checked[0] != (runtime.RunPath{Runtime: "hull", Backend: "hvi"}) {
		t.Errorf("the mode was checked on %v", f.checked)
	}
	if len(broker.registered) != 1 || string(broker.registered[0].Modes["relay"]) != `{"sandbox":"`+cfg.VMName+`"}` ||
		broker.registered[0].BrigInternal != "" {
		t.Fatalf("registered %+v", broker.registered)
	}
	if rec.spec == nil || len(rec.spec.Setup) != 1 || rec.spec.Setup[0] != f.setup {
		t.Fatalf("the runtime was handed %+v", rec.spec)
	}
	d := rec.spec.Egress.Divert
	dir, _ := injector.Dir()
	sock, _ := injector.DivertSocket(dir, cfg.VMName)
	if d.BrigInternal || d.Socket != sock || len(d.Routes) != 1 ||
		d.Routes[0] != (runtime.DivertRoute{Host: "api.anthropic.com", Port: 443, Mode: "relay"}) {
		t.Errorf("Divert = %+v", d)
	}
	// Under a deny default the guest must still resolve the diverted host.
	if !slices.Contains(rec.spec.Egress.Allow, runtime.Rule{Host: "api.anthropic.com"}) {
		t.Errorf("the deny default does not allow the diverted host: %+v", rec.spec.Egress.Allow)
	}
	env := envOf(cfg.execSpec(set, []string{"claude"}, false).Env)
	if _, ok := env["ANTHROPIC_BASE_URL"]; ok {
		t.Error("the route in mode relay got a route URL")
	}
	if v := env["CLAUDE_CODE_OAUTH_TOKEN"]; v.Value == "" || !v.Secret {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %+v", v)
	}
	if got := cfg.brokerLine(); !strings.HasPrefix(got, "transport divert, routes anthropic") ||
		!strings.Contains(got, "; modes endpoint, host, relay") {
		t.Errorf("BROKER row: %q", got)
	}
	// The stub does not boot, and a run that does not boot forgets its
	// sandbox, the mode's leftovers with it.
	if !onlySandbox(f.forgotten, cfg.VMName) {
		t.Errorf("forgotten %v after a failed boot", f.forgotten)
	}
	f.forgotten = nil
	if err := RevokeRoutes(cfg.VMName); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.forgotten, []string{cfg.VMName}) {
		t.Errorf("forgotten %v", f.forgotten)
	}

	// The mode's own check has the last word where the table answers
	// enforced, and the BROKER row carries what the mode adds.
	f.refuse = &runtime.CapabilityError{Property: runtime.RouteModeProperty("relay"),
		Path: runtime.RunPath{Runtime: "hull", Backend: "hvi"}, State: runtime.CannotEnforce, Why: "relay is off"}
	if err := cfg.routeRefusal(); err == nil || !strings.Contains(err.Error(), "relay is off") {
		t.Errorf("routeRefusal = %v", err)
	}
	if got := cfg.brokerLine(); !strings.Contains(got, "modes endpoint, host; relay unavailable") {
		t.Errorf("BROKER row of a refused relay: %q", got)
	}
	if u := cfg.unavailableModes(); !strings.Contains(u["relay"], "relay is off") {
		t.Errorf("unavailable = %v", u)
	}
	t.Setenv("BRIG_HYPERVISOR", "vz")
	if err := cfg.routeRefusal(); err == nil || !strings.Contains(err.Error(), "vz has no gateway brig owns") {
		t.Errorf("routeRefusal on vz = %v", err)
	}
}

// brig policy check answers a profile with isolation: process for the process
// path of its host, as the run does: on macOS hull on seatbelt serves an
// endpoint route over loopback whatever BRIG_HYPERVISOR says, and refuses a
// route in mode host and a mode this build does not serve; a runtime besides
// hull runs no process sandbox at all. On Linux the answer is hull on runc's,
// which BRIG_HYPERVISOR does not reach either.
func TestPolicyCheckAnswersForTheProcessPath(t *testing.T) {
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	t.Setenv("BRIG_ISOLATION", "")
	if err := os.Unsetenv("BRIG_ISOLATION"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_NETWORK", "")
	process := p
	process.Isolation = profile.IsolationProcess

	t.Run("macOS", func(t *testing.T) {
		rt, _ := processHull(t, hullstub.MacOSProcess)
		// vz serves no endpoint route, so a microVM run of the profile is
		// refused, and the process run must not read it.
		t.Setenv("BRIG_HYPERVISOR", "vz")
		if err := RouteModeServed(p, rt, v1alpha1.ModeEndpoint); err == nil {
			t.Fatal("a microVM on vz was answered as serving an endpoint route")
		}
		if err := RouteModeServed(process, rt, v1alpha1.ModeEndpoint); err != nil {
			t.Errorf("endpoint on a process sandbox on macOS: %v", err)
		}
		// The variable chooses the process as the profile does.
		t.Setenv("BRIG_ISOLATION", "process")
		if err := RouteModeServed(p, rt, v1alpha1.ModeEndpoint); err != nil {
			t.Errorf("endpoint under BRIG_ISOLATION=process: %v", err)
		}
		t.Setenv("BRIG_ISOLATION", "")
		var ce *runtime.CapabilityError
		err := RouteModeServed(process, rt, v1alpha1.ModeHost)
		if !errors.As(err, &ce) || ce.Path != (runtime.RunPath{Runtime: "hull", Backend: "seatbelt"}) ||
			!strings.Contains(err.Error(), "process sandbox on macOS") {
			t.Errorf("host on a process sandbox on macOS: %v", err)
		}
		if err := RouteModeServed(process, rt, "relay"); err == nil {
			t.Error("a mode this build does not serve was answered as served")
		}
		// The loopback port carries neither a route that vends nor one that
		// is passthrough, so check refuses them as the run does, by route.
		routes := []v1alpha1.Route{
			{Name: "ok", Mode: v1alpha1.ModeEndpoint},
			{Name: "pt", Mode: v1alpha1.ModeEndpoint, Passthrough: true},
		}
		err = RoutesServed(process, rt, routes)
		if !errors.As(err, &ce) || !strings.Contains(err.Error(), "route pt is passthrough") {
			t.Errorf("a passthrough route on a process sandbox on macOS: %v", err)
		}
		if err := RoutesServed(process, rt, routes[:1]); err != nil {
			t.Errorf("an endpoint route on a process sandbox on macOS: %v", err)
		}
		if err := RoutesServed(p, rt, routes); err != nil {
			t.Errorf("a microVM run was refused for its routes by the loopback check: %v", err)
		}
		err = RouteModeServed(process, &kindRecorder{kind: "nerdctl"}, v1alpha1.ModeEndpoint)
		if err == nil || !strings.Contains(err.Error(), "runs no process sandbox") {
			t.Errorf("a process run on nerdctl: %v", err)
		}
	})

	t.Run("Linux", func(t *testing.T) {
		if goruntime.GOOS != "linux" {
			t.Skip("brig marks a hull as the Linux one only on a Linux host")
		}
		rt, _ := processHull(t, linuxProcessStub)
		// urunc joins qemu to no gateway, so a microVM run of the profile
		// is refused; a process sandbox joins one whatever is named.
		t.Setenv("BRIG_HYPERVISOR", "qemu")
		if err := RouteModeServed(p, rt, v1alpha1.ModeEndpoint); err == nil {
			t.Fatal("a microVM on qemu was answered as serving an endpoint route")
		}
		for _, m := range []v1alpha1.RouteMode{v1alpha1.ModeEndpoint, v1alpha1.ModeHost} {
			if err := RouteModeServed(process, rt, m); err != nil {
				t.Errorf("%s on a process sandbox on Linux: %v", m, err)
			}
		}
	})
}

// egressOnlyDeny and egressAllowHost are the Claude route under a deny
// default, alone and with an allow rule that names a host.
const (
	egressOnlyDeny  = claudeEndpoint + "  egress:\n    default: deny\n"
	egressAllowHost = claudeEndpoint + "  egress:\n    default: deny\n    allow:\n      - host: example.com\n"
)

// brig policy check and the run come to one answer on the egress of a
// process run: a deny default with routes is taken on both hosts; an allow
// rule that names a host is refused on macOS, where Seatbelt matches
// loopback ports alone, and enforced on Linux, where the process's network
// namespace reaches the host through hull's gateway.
func TestPolicyCheckAndRunAgreeOnEgressForAProcessRun(t *testing.T) {
	for _, host := range []struct {
		name  string
		stub  func(string) string
		linux bool
	}{
		{"macOS", hullstub.MacOSProcess, false},
		{"Linux", linuxProcessStub, true},
	} {
		t.Run(host.name, func(t *testing.T) {
			if host.linux && goruntime.GOOS != "linux" {
				t.Skip("brig marks a hull as the Linux one only on a Linux host")
			}
			for _, c := range []struct {
				name, doc string
				refused   bool
			}{
				{"deny only", egressOnlyDeny, false},
				{"a host allowed", egressAllowHost, !host.linux},
			} {
				t.Run(c.name, func(t *testing.T) {
					cfg, _, _ := processConfig(t, c.doc, host.stub)
					if !cfg.processIsolation() {
						t.Fatal("the run is not a process run")
					}
					skipUnwiredProcess(t, cfg)
					checked := EgressServed(cfg.Profile, cfg.Runtime, []policy.Policy{mustPolicy(t, c.doc)})
					run := cfg.checkBackend(cfg.hypervisor())
					var ce *runtime.CapabilityError
					if errors.As(run, &ce) && ce.Property != runtime.EgressPolicy {
						t.Fatalf("the run was refused for %s, not its egress: %v", ce.Property, run)
					}
					if !c.refused {
						if checked != nil || run != nil {
							t.Errorf("policy check says %v, and the run %v; want both to take it", checked, run)
						}
						return
					}
					if checked == nil || run == nil || checked.Error() != run.Error() {
						t.Fatalf("policy check says %v, and the run %v; want one refusal", checked, run)
					}
					if !errors.As(checked, &ce) || ce.Property != runtime.EgressPolicy ||
						!strings.Contains(ce.Why, "Seatbelt matches loopback ports only") {
						t.Errorf("the refusal does not quote Seatbelt: %v", checked)
					}
				})
			}
		})
	}
}

// skipUnwiredProcess skips a test of what hull's CanRun answers for a
// process run while the runtime's process checks are not built: they land
// beside this test in the change that adds process isolation, and until then
// every process run is refused with errProcessNotWired's words.
func skipUnwiredProcess(t *testing.T, cfg *Config) {
	t.Helper()
	checker, ok := cfg.Runtime.(runtime.RunChecker)
	if !ok {
		return
	}
	err := checker.CanRun(runtime.RunSpec{Name: cfg.VMName, Isolation: IsolationProcess, Net: "none"})
	if err != nil && strings.Contains(err.Error(), "process isolation is not wired yet") {
		t.Skip("hull's process checks are not built in this tree yet")
	}
}
