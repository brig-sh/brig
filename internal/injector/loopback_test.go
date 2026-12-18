package injector

import (
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// A process sandbox on macOS reaches the broker on its loopback port in plain
// HTTP, and that port is the one it must be allowed. Every other sandbox
// reaches brig.internal and needs no loopback port.
func TestLoopbackEndpointIsPlainHTTPOnTheBrokerPort(t *testing.T) {
	ep := EndpointFor(true, 4242)
	if ep.Transport != TransportLoopback || ep.Base() != "http://127.0.0.1:4242" {
		t.Errorf("loopback endpoint %+v has base %q", ep, ep.Base())
	}
	if got := ep.URL("brig-a", "anthropic"); got != "http://127.0.0.1:4242/brig-a/r/anthropic" {
		t.Errorf("loopback URL %q", got)
	}
	if got := ep.LoopbackPorts(); !slices.Equal(got, []int{4242}) {
		t.Errorf("loopback ports %v, want [4242]", got)
	}
	bi := EndpointFor(false, 0)
	if bi.Transport != TransportBrigInternal || bi.Base() != "https://brig.internal" {
		t.Errorf("brig.internal endpoint %+v has base %q", bi, bi.Base())
	}
	if got := bi.LoopbackPorts(); got != nil {
		t.Errorf("brig.internal asks for loopback ports %v", got)
	}
	// A port handed with brig.internal does not move it to loopback.
	if EndpointFor(false, 4242).Base() != "https://brig.internal" {
		t.Error("a port moved brig.internal to loopback")
	}
}

// Over loopback the route URL is plain HTTP, so no brig CA is named for the
// guest: nothing it reaches there is under it.
func TestLoopbackGuestEnvCarriesNoCA(t *testing.T) {
	ep := EndpointFor(true, 4242)
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "c")},
		map[string]string{"anthropic": "tok-a"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if env["ANTHROPIC_BASE_URL"].Value != "http://127.0.0.1:4242/brig-a/r/anthropic" {
		t.Errorf("ANTHROPIC_BASE_URL = %q", env["ANTHROPIC_BASE_URL"].Value)
	}
	if v := env["CLAUDE_CODE_OAUTH_TOKEN"]; v.Value != "tok-a" || !v.Secret {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %+v", v)
	}
	for _, name := range append(slices.Clone(caEnv), v1alpha1.GCPCACertsVar) {
		if v, ok := env[name]; ok {
			t.Errorf("loopback handed the guest %s=%s", name, v.Value)
		}
	}
}

// A route the loopback port cannot carry is refused by name before any
// variable is built: host mode is reached at a name, a vending route at a
// link-local address, and passthrough is bound by where the request came
// from. brig.internal still serves all three.
func TestLoopbackRefusesAVendingHostOrPassthroughRoute(t *testing.T) {
	cases := []struct {
		route v1alpha1.Route
		says  string
	}{
		{v1alpha1.Route{Name: "api", Mode: v1alpha1.ModeHost}, "route api is in mode host"},
		{v1alpha1.Route{Name: "aws", Preset: v1alpha1.PresetAWS}, "route aws vends"},
		{v1alpha1.Route{Name: "pass", Passthrough: true}, "route pass is passthrough"},
	}
	ep := EndpointFor(true, 4242)
	for _, c := range cases {
		routes := []v1alpha1.Route{presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "c"), c.route}
		got, err := ep.GuestEnv("brig-a", routes, map[string]string{"anthropic": "tok", c.route.Name: "tok"}, nil, nil)
		if err == nil {
			t.Errorf("%s: loopback accepted it and built %d variables", c.route.Name, len(got))
			continue
		}
		if !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "process sandbox on macOS") &&
			!strings.Contains(err.Error(), "loopback port") {
			t.Errorf("%s: refused without naming the route and why: %v", c.route.Name, err)
		}
		if got != nil {
			t.Errorf("%s: refused, and still handed %d variables", c.route.Name, len(got))
		}
	}
}

// git is pointed at the loopback URL as it is at brig.internal: the preset's
// prefixes are rewritten to it and its credential helper reads the token
// from the environment.
func TestLoopbackGitHelperPointsAtTheLoopbackURL(t *testing.T) {
	ep := EndpointFor(true, 4242)
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "github", v1alpha1.PresetGitHubToken, "gh")},
		map[string]string{"github": "tok-g"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	want := map[string]string{
		"GIT_CONFIG_COUNT":   "4",
		"GIT_CONFIG_KEY_0":   "url.http://127.0.0.1:4242/brig-a/r/github/.insteadOf",
		"GIT_CONFIG_VALUE_0": "https://github.com/",
		"GIT_CONFIG_KEY_1":   "url.http://127.0.0.1:4242/brig-a/r/github/.insteadOf",
		"GIT_CONFIG_VALUE_1": "git@github.com:",
		"GIT_CONFIG_KEY_2":   "credential.http://127.0.0.1:4242/brig-a/r/github/.helper",
		"GIT_CONFIG_VALUE_2": "",
		"GIT_CONFIG_KEY_3":   "credential.http://127.0.0.1:4242/brig-a/r/github/.helper",
	}
	for name, value := range want {
		if v, ok := env[name]; !ok || v.Value != value {
			t.Errorf("%s = %q (present %v), want %q", name, v.Value, ok, value)
		}
	}
	if helper := env["GIT_CONFIG_VALUE_3"].Value; !strings.Contains(helper, "$BRIG_ROUTE_GITHUB_TOKEN") ||
		strings.Contains(helper, "tok-g") {
		t.Errorf("the credential helper is %q", helper)
	}
	if v := env["BRIG_ROUTE_GITHUB_TOKEN"]; v.Value != "tok-g" || !v.Secret {
		t.Errorf("BRIG_ROUTE_GITHUB_TOKEN = %+v", v)
	}
}

// LoopbackRefusal is what a run asks before anything boots, and GuestEnv
// asks the same: an endpoint route passes, and each route the loopback port
// cannot carry is refused in the words GuestEnv uses for it.
func TestLoopbackRefusalIsTheOneGuestEnvUses(t *testing.T) {
	if err := LoopbackRefusal(presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "c")); err != nil {
		t.Errorf("an endpoint route was refused: %v", err)
	}
	ep := EndpointFor(true, 4242)
	for _, r := range []v1alpha1.Route{
		{Name: "api", Mode: v1alpha1.ModeHost},
		{Name: "aws", Preset: v1alpha1.PresetAWS},
		{Name: "pass", Passthrough: true},
	} {
		want := LoopbackRefusal(r)
		if want == nil {
			t.Errorf("%s: not refused", r.Name)
			continue
		}
		_, got := ep.GuestEnv("brig-a", []v1alpha1.Route{r}, map[string]string{r.Name: "tok"}, nil, nil)
		if got == nil || got.Error() != want.Error() {
			t.Errorf("%s: GuestEnv says %v, the run %v", r.Name, got, want)
		}
	}
}
