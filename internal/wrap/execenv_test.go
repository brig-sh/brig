package wrap

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// lineEnv is a lookup over a fixed environment, in place of brig's own.
func lineEnv(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
}

func specVar(spec runtime.ExecSpec, name string) (runtime.Var, bool) {
	for _, v := range spec.Env {
		if v.Name == name {
			return v, true
		}
	}
	return runtime.Var{}, false
}

// --pass-env of the line reaches the exec with the value brig's environment has,
// on the handover and the child path, beside what the session sets. A line
// without it adds nothing.
func TestExecCarriesTheLinesEnv(t *testing.T) {
	rec := &recordingRuntime{}
	c := &Config{VMName: "vm", Runtime: rec, ExecEnv: []string{"API_URL", "REGION", "API_URL"}}
	c.Profile.GuestHome = "/home/agent"
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_URL": "https://example.test", "REGION": "eu"})); err != nil {
		t.Fatal(err)
	}
	if err := c.Shell(creds.Set{}, []string{"env"}, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"API_URL": "https://example.test", "REGION": "eu", "HOME": "/home/agent"} {
		if v, ok := specVar(rec.spec, name); !ok || v.Value != want {
			t.Errorf("Shell handed the exec %s=%q (set %v), want %q", name, v.Value, ok, want)
		}
	}
	if n := len(rec.spec.Env); n != 3 {
		t.Errorf("the exec got %d variables, want HOME and the two of the line: %+v", n, rec.spec.Env)
	}
	rec = &recordingRuntime{}
	c.Runtime = rec
	if _, err := c.ExecAttached(creds.Set{}, []string{"env"}, false); err != nil {
		t.Fatal(err)
	}
	if v, ok := specVar(rec.spec, "API_URL"); !ok || v.Value != "https://example.test" {
		t.Errorf("ExecAttached handed the exec API_URL=%q (set %v)", v.Value, ok)
	}

	rec = &recordingRuntime{}
	c = &Config{VMName: "vm", Runtime: rec}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_URL": "x"})); err != nil {
		t.Fatal(err)
	}
	if err := c.Shell(creds.Set{}, []string{"env"}, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := specVar(rec.spec, "API_URL"); ok {
		t.Error("a line with no --pass-env handed the exec a variable of brig's environment")
	}
}

// Each of these is a way --pass-env could hand the command what the session keeps
// from it, or a value other than the one the session reports. Every one is
// refused by name, and a refused line carries nothing.
func TestExecEnvRefusesWhatTheSessionDecides(t *testing.T) {
	host := map[string]string{
		"API_URL": "https://example.test", "METERED_KEY": "sk-metered", "BOUND": "from-host",
		"KEPT": "from-host", "GH_TOKEN": "ghp_real", "BRIG_PROJECT": "/elsewhere", "BRIG_IMAGE": "x",
		"HOME": "/Users/me", "PATH": "/usr/bin", "TMPDIR": "/tmp", "XDG_CONFIG_HOME": "/Users/me/.config",
		"VAULT_REF": "op://vault/item/field", "EMPTY": "",
		"HULL_TELEMETRY_SUPPRESS": "0", "HULL_TELEMETRY_VERSION": "x",
	}
	base := func() *Config {
		c := &Config{VMName: "vm"}
		c.Profile.Name = "faker"
		c.Profile.Deny = []string{"METERED_KEY"}
		c.Env = []profile.EnvBinding{{Name: "BOUND", Value: "from-profile"}}
		c.boundEnv = []string{"BOUND", "KEPT"}
		return c
	}
	for _, tc := range []struct {
		name  string
		setup func(*Config)
		want  string
	}{
		{"UNSET", nil, "not set"},
		{"EMPTY", nil, "EMPTY is empty"},
		{"METERED_KEY", nil, "denylist"},
		{"VAULT_REF", nil, "unresolved secret reference"},
		{"BRIG_PROJECT", nil, "brig's own"},
		{"BRIG_IMAGE", nil, "brig's own"},
		{"HULL_TELEMETRY_SUPPRESS", nil, "hull call"},
		{"HULL_TELEMETRY_VERSION", nil, "hull call"},
		{"HOME", nil, "command line"},
		{"PATH", nil, "command line"},
		{"TMPDIR", nil, "command line"},
		{"XDG_CONFIG_HOME", nil, "command line"},
		{"BOUND", nil, "binds BOUND already"},
		{"KEPT", nil, "keeps it on the host"},
		{"GH_TOKEN", func(c *Config) { c.githubKept = "gh" }, "route gh"},
		{"API_URL", func(c *Config) { c.target = &Target{Name: "dev"} }, "target dev"},
		{"API_URL=x", nil, "name of a variable"},
		{"API-URL", nil, "name of an environment variable"},
		{"", nil, "name of an environment variable"},
	} {
		c := base()
		if tc.setup != nil {
			tc.setup(c)
		}
		c.ExecEnv = []string{"API_URL", tc.name}
		err := c.execEnvRefusal(lineEnv(host))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("--pass-env %q: err = %v, want a refusal that says %q", tc.name, err, tc.want)
		}
		// A word that is no variable of brig's environment may be a
		// credential, so only a name brig knows is repeated.
		_, set := host[tc.name]
		if err != nil && set && tc.name != "API_URL" && !strings.Contains(err.Error(), tc.name) {
			t.Errorf("--pass-env %q: the refusal does not name it: %v", tc.name, err)
		}
		for _, secret := range []string{"sk-metered", "ghp_real", "from-host", "op://vault/item/field"} {
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("--pass-env %q: the refusal prints a value: %v", tc.name, err)
			}
		}
		// The line runs nothing, so nothing may be left for an exec to carry.
		if len(c.execVars) != 0 {
			t.Errorf("--pass-env %q was refused and still left %+v for the exec", tc.name, c.execVars)
		}
	}

	// What the same names get when nothing decides against them.
	c := base()
	c.ExecEnv = []string{"API_URL", "GH_TOKEN"}
	if err := c.execEnvRefusal(lineEnv(host)); err != nil {
		t.Errorf("a session with no GitHub route refused --pass-env GH_TOKEN: %v", err)
	}
	c = base()
	c.AllowDenied, c.AllowRefs = true, true
	c.ExecEnv = []string{"METERED_KEY", "VAULT_REF"}
	if err := c.execEnvRefusal(lineEnv(host)); err != nil {
		t.Errorf("BRIG_ALLOW_DENIED and BRIG_ALLOW_REFS did not apply to --pass-env: %v", err)
	}
}

// A variable a route, an MCP server or brig itself hands every exec is the
// session's. Those are known only once the sandbox is up, so the exec refuses
// then, and the runtime is never asked to run the command.
func TestExecRefusesAnEnvNameTheSessionSetsAtExecTime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*Config, *creds.Set)
	}{
		{"ROUTE_TOKEN", func(c *Config, _ *creds.Set) {
			c.routeVars = []runtime.Var{{Name: "ROUTE_TOKEN", Value: "session", Secret: true}}
		}},
		{"MCP_TOKEN", func(c *Config, _ *creds.Set) {
			c.mcpVars = []runtime.Var{{Name: "MCP_TOKEN", Value: "session", Secret: true}}
		}},
		{"GIT_TERMINAL_PROMPT", func(_ *Config, s *creds.Set) { s.AddPlumbing("GIT_TERMINAL_PROMPT", "0") }},
	} {
		rec := &recordingRuntime{}
		c := &Config{VMName: "vm", Runtime: rec, ExecEnv: []string{tc.name}}
		if err := c.execEnvRefusal(lineEnv(map[string]string{tc.name: "from-host"})); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var set creds.Set
		tc.setup(c, &set)
		for _, run := range []func() error{
			func() error { return c.Shell(set, []string{"env"}, false) },
			func() error { _, err := c.ExecAttached(set, []string{"env"}, false); return err },
		} {
			err := run()
			if err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Errorf("--pass-env %s: err = %v, want a refusal that names it", tc.name, err)
			}
			if rec.spec.Name != "" {
				t.Errorf("--pass-env %s: the command ran with %+v", tc.name, rec.spec.Env)
			}
		}
	}
}

// A route to GitHub keeps the real token on the host. --pass-env must not put it
// in the guest beside the route's session token: neither the name the profile
// binds, which the route took out, nor the one it does not bind.
func TestExecEnvCannotBringBackTheGitHubTokenARouteKeeps(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ambient-github-token-value")
	c := routedConfig(t, githubRouteDoc("github-api"), fakeRuntime{})
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		c.ExecEnv = []string{name}
		err := c.ExecEnvRefusal()
		if err == nil || !strings.Contains(err.Error(), "on the host") {
			t.Errorf("--pass-env %s under a GitHub route: err = %v, want a refusal", name, err)
		}
		if len(c.execVars) != 0 {
			t.Errorf("--pass-env %s left %d variables for the exec", name, len(c.execVars))
		}
	}

	// BRIG_FORWARD_GITHUB_TOKEN=1 is the person's own word that the token
	// goes in, and the profile binds GH_TOKEN again, so the session's value
	// is the one the command gets. The unbound name is theirs to add.
	t.Setenv("BRIG_FORWARD_GITHUB_TOKEN", "1")
	c = routedConfig(t, githubRouteDoc("github-api"), fakeRuntime{})
	c.ExecEnv = []string{"GITHUB_TOKEN"}
	if err := c.ExecEnvRefusal(); err != nil {
		t.Errorf("--pass-env GITHUB_TOKEN with BRIG_FORWARD_GITHUB_TOKEN=1: %v", err)
	}
}

// Under a route that vends an AWS or a Google identity, a variable that
// selects another one is refused on --pass-env as it is from the profile.
func TestExecEnvCannotSelectAnotherCloudIdentity(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	t.Setenv("AWS_PROFILE", "admin")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/Users/me/key.json")
	t.Setenv("API_URL", "https://example.test")

	aws := routedConfig(t, awsEndpoint, &hullRecorder{})
	shortStateDir(t)
	aws.ExecEnv = []string{"AWS_PROFILE"}
	if err := aws.ExecEnvRefusal(); err == nil || !strings.Contains(err.Error(), "AWS_PROFILE") {
		t.Errorf("--pass-env AWS_PROFILE on a vending run: err = %v, want a refusal", err)
	}
	aws.ExecEnv = []string{"GOOGLE_APPLICATION_CREDENTIALS", "API_URL"}
	if err := aws.ExecEnvRefusal(); err != nil {
		t.Errorf("a run with no gcp route refused a Google variable: %v", err)
	}

	gcp := routedConfig(t, gcpEndpoint, &hullRecorder{})
	shortStateDir(t)
	gcp.ExecEnv = []string{"GOOGLE_APPLICATION_CREDENTIALS"}
	if err := gcp.ExecEnvRefusal(); err == nil || !strings.Contains(err.Error(), "GOOGLE_APPLICATION_CREDENTIALS") {
		t.Errorf("--pass-env GOOGLE_APPLICATION_CREDENTIALS on a gcp run: err = %v, want a refusal", err)
	}
	gcp.ExecEnv = []string{"AWS_PROFILE"}
	if err := gcp.ExecEnvRefusal(); err != nil {
		t.Errorf("a run with no route that vends refused an AWS variable: %v", err)
	}
}

// The value of an --pass-env variable goes to the runtime in its environment, and
// only its name is on the runtime's command line.
func TestExecEnvValueIsNotOnTheRuntimeCommandLine(t *testing.T) {
	t.Setenv("BRIG_ENV_ARGV", "")
	c := &Config{VMName: "vm", ExecEnv: []string{"API_KEY"}}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_KEY": "value-kept-off-argv"})); err != nil {
		t.Fatal(err)
	}
	spec := c.execSpec(creds.Set{}, []string{"env"}, false)
	if exposed := runtime.ArgvExposed(spec.Env); len(exposed) != 0 {
		t.Errorf("ArgvExposed = %v, want none without BRIG_ENV_ARGV", exposed)
	}
}

// With BRIG_ENV_ARGV=1 the value of a --pass-env variable goes on the
// runtime's command line, as a forwarded one does. The run says so before the
// runtime is asked anything, and names the variable.
func TestEnsureRunningWarnsWhenALinesValueWouldReachArgv(t *testing.T) {
	t.Setenv("BRIG_ENV_ARGV", "1")
	c := bindingConfig(t, "")
	// A space in the workspace makes EnsureRunning refuse before it touches
	// a runtime, after the warning.
	c.Workspace = "/brig warns first/ws"
	c.ExecEnv = []string{"API_KEY"}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_KEY": "value-put-on-argv"})); err != nil {
		t.Fatal(err)
	}
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if exposed := runtime.ArgvExposed(c.execSpec(set, []string{"env"}, false).Env); !slices.Contains(exposed, "API_KEY") {
		t.Fatalf("ArgvExposed = %v, want API_KEY with BRIG_ENV_ARGV=1: there is nothing to warn about", exposed)
	}
	c.Err.(*bytes.Buffer).Reset()
	if err := c.EnsureRunning(set); err == nil {
		t.Fatal("a workspace with a space must refuse")
	}
	var warnings []string
	for _, line := range strings.Split(c.Err.(*bytes.Buffer).String(), "\n") {
		if strings.Contains(line, "BRIG_ENV_ARGV") {
			warnings = append(warnings, line)
		}
	}
	if len(warnings) != 1 {
		t.Fatalf("want one warning, got %d:\n%s", len(warnings), strings.Join(warnings, "\n"))
	}
	if !strings.Contains(warnings[0], "API_KEY") {
		t.Errorf("the warning does not name the variable of the line: %s", warnings[0])
	}
	if strings.Contains(warnings[0], "value-put-on-argv") {
		t.Errorf("the warning printed the value: %s", warnings[0])
	}
}

// A sandbox keeps the environment it booted with, and everything run in it
// later gets that. So a line that starts a stopped sandbox hands its variable to
// the command, and not to the boot.
func TestEnsureRunningKeepsTheLinesEnvOutOfTheBoot(t *testing.T) {
	rt := &livenessRuntime{}
	c := livenessConfig(t, rt)
	c.ExecEnv = []string{"API_KEY"}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_KEY": "value-of-the-line"})); err != nil {
		t.Fatal(err)
	}
	set := creds.Set{Vars: []runtime.Var{{Name: "SESSION_VAR", Value: "kept"}}}
	if err := c.EnsureRunning(set); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 1 {
		t.Fatalf("booted %d times, want 1", rt.boots)
	}
	if got := values(rt.spec.Env, "SESSION_VAR"); !slices.Equal(got, []string{"kept"}) {
		t.Errorf("the boot carried SESSION_VAR %q, want the session's value", got)
	}
	for _, v := range rt.spec.Env {
		if v.Name == "API_KEY" || strings.Contains(v.Value, "value-of-the-line") {
			t.Errorf("the boot carried the variable of the line as %s", v.Name)
		}
	}

	rec := &recordingRuntime{}
	c.Runtime = rec
	if err := c.Shell(set, []string{"env"}, false); err != nil {
		t.Fatal(err)
	}
	if got := values(rec.spec.Env, "API_KEY"); !slices.Equal(got, []string{"value-of-the-line"}) {
		t.Errorf("the command after the boot got API_KEY %q, want the value of the line", got)
	}
}

// A name brig adds to every command is in the resolved set before anything
// boots, and the line is refused there.
func TestExecEnvRefusesANameOfTheResolvedSetBeforeTheBoot(t *testing.T) {
	c := bindingConfig(t, "")
	c.ExecEnv = []string{"GIT_TERMINAL_PROMPT"}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"GIT_TERMINAL_PROMPT": "1"})); err != nil {
		t.Fatalf("Load cannot tell yet, and refused: %v", err)
	}
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ExecEnvSetRefusal(set); err == nil || !strings.Contains(err.Error(), "GIT_TERMINAL_PROMPT") {
		t.Errorf("ExecEnvSetRefusal = %v, want GIT_TERMINAL_PROMPT refused", err)
	}

	c.ExecEnv = []string{"API_URL"}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_URL": "https://example.test"})); err != nil {
		t.Fatal(err)
	}
	if err := c.ExecEnvSetRefusal(set); err != nil {
		t.Errorf("a name the set does not carry was refused: %v", err)
	}
}

// Load records the names the profile binds before a brokered secret takes a
// binding out. A route to another host brokers gh-token, so GH_TOKEN is not
// bound and no route keeps the GitHub token: that record alone refuses the
// line.
func TestLoadRecordsABindingABrokeredSecretTookOut(t *testing.T) {
	const ghe = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: ghe
      preset: github-token
      upstream: https://ghe.example.com
      credential: {secretRef: {name: gh-token}}
`
	c := routedConfig(t, ghe, fakeRuntime{})
	if bindsName(c.Env, "GH_TOKEN") || bindsName(c.Profile.Env, "GH_TOKEN") {
		t.Fatal("GH_TOKEN is still bound beside a route that brokers gh-token: the fixture is wrong")
	}
	if c.githubKept != "" {
		t.Fatalf("route %s keeps the GitHub token: the fixture is wrong", c.githubKept)
	}
	c.ExecEnv = []string{"GH_TOKEN"}
	err := c.ExecEnvRefusal()
	if err == nil || !strings.Contains(err.Error(), "keeps it on the host") {
		t.Errorf("--pass-env GH_TOKEN beside a brokered gh-token: err = %v, want a refusal", err)
	}
	if len(c.execVars) != 0 {
		t.Errorf("the refused line left %d variables for the exec", len(c.execVars))
	}
}

// A line that passes a value where the name goes must not have it printed: the
// message goes to a terminal or a build log. Some of these are spelled like a
// name, so only the lookup tells them apart, and one ends in the = of base64.
func TestExecEnvDoesNotRepeatAWordThatMayBeAValue(t *testing.T) {
	for _, word := range []string{
		"sk-ant-api03-not-a-real-key", "ghp_notARealToken0123456789", "AKIANOTAREALKEY00000",
		"bm90IGEgcmVhbCBrZXk=", "notARealKey==", "user:pass@host", "two words",
		// Spelled like a name that brig refuses by its prefix or its place.
		"BRIG_notARealToken", "HULL_TELEMETRY_notARealToken", "XDG_notARealToken",
		"CLOUDSDK_AUTH_notARealToken", "GCE_METADATA_notARealToken", "keptNotARealToken",
	} {
		for _, line := range [][]string{{word}, {"API_URL", word}} {
			c := &Config{VMName: "vm", ExecEnv: line, boundEnv: []string{"keptNotARealToken"},
				routes: []v1alpha1.Route{{Name: "gcp", Preset: v1alpha1.PresetGCP}}}
			err := c.execEnvRefusal(lineEnv(map[string]string{"API_URL": "https://example.test"}))
			if err == nil {
				t.Errorf("--pass-env %q was admitted", line)
				continue
			}
			if strings.Contains(err.Error(), strings.TrimRight(word, "=")) {
				t.Errorf("--pass-env %q: the refusal repeats the word: %v", line, err)
			}
			if numbered := strings.Contains(err.Error(), "number 2"); numbered != (len(line) == 2) {
				t.Errorf("--pass-env %q: the refusal does not say which one it is about: %v", line, err)
			}
		}
	}

	c := &Config{VMName: "vm", ExecEnv: []string{"API_URL", "UNSET"}}
	err := c.execEnvRefusal(lineEnv(map[string]string{"API_URL": "https://example.test"}))
	if err == nil || !strings.Contains(err.Error(), "number 2") {
		t.Errorf("err = %v, want a refusal that says which --pass-env it is about", err)
	}
}

// A profile can read a credential from a host variable with another name than
// the guest's. When a policy takes the credential out of the guest, that host
// name brings back the same value, so it is refused as the guest's name is.
func TestExecEnvRefusesTheHostNameOfACredentialAPolicyKeeps(t *testing.T) {
	const route = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: git
      preset: github-token
      upstream: %s
      credential: {secretRef: {name: gh-token}}
`
	for _, tc := range []struct {
		name, upstream, body, host, forward string
	}{
		{"a chain that names the brokered secret", "https://ghe.example.com",
			"secrets:\n  - {name: gh-token, required: false}\n" +
				"env:\n  - {name: GH_TOKEN, refs: [env.WORK_TOKEN, secrets.gh-token]}\n", "WORK_TOKEN", ""},
		{"a GitHub token under a route to GitHub", "https://github.com",
			"env:\n  - {name: GH_TOKEN, ref: env.WORK_TOKEN}\n", "WORK_TOKEN", ""},
		{"an env source of the brokered secret", "https://ghe.example.com",
			"secrets:\n  - {name: gh-token, required: false, from: env, var: WORK_TOKEN}\n", "WORK_TOKEN", ""},
		{"a GitHub token from a secret nothing brokers", "https://github.com",
			"secrets:\n  - {name: gh, required: false, from: env, var: WORK_TOKEN}\n" +
				"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n", "WORK_TOKEN", ""},
		{"a second secret in a chain that names the brokered one", "https://ghe.example.com",
			"secrets:\n  - {name: gh-token, required: false}\n" +
				"  - {name: fallback, required: false, from: env, var: WORK_TOKEN}\n" +
				"env:\n  - {name: GH_TOKEN, refs: [secrets.gh-token, secrets.fallback]}\n", "WORK_TOKEN", ""},
		{"a binding that BRIG_FORWARD_ENV replaced", "https://github.com",
			"env:\n  - {name: GH_TOKEN, ref: env.WORK_TOKEN}\n", "WORK_TOKEN", "UNRELATED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
			t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_FORWARD_ENV", tc.forward)
			t.Setenv("WORK_TOKEN", "value-kept-on-the-host")
			t.Setenv("OTHER_TOKEN", "value-nothing-reads")
			doc := fmt.Sprintf(route, tc.upstream)
			if err := os.WriteFile(filepath.Join(dir, "brokered.yaml"), []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			load := func(policies ...string) *Config {
				p := testProfile(t, tc.body)
				p.Policy = policies
				c, err := Load(p, Options{}, fakeRuntime{})
				if err != nil {
					t.Fatal(err)
				}
				return c
			}

			c := load("brokered")
			c.ExecEnv = []string{tc.host}
			err := c.ExecEnvRefusal()
			if err == nil || !strings.Contains(err.Error(), tc.host) || !strings.Contains(err.Error(), "keeps it on the host") {
				t.Errorf("--pass-env %s: err = %v, want a refusal that names it", tc.host, err)
			}
			if err != nil && strings.Contains(err.Error(), "value-kept-on-the-host") {
				t.Errorf("the refusal prints the value: %v", err)
			}
			if len(c.execVars) != 0 {
				t.Errorf("the refused line left %d variables for the exec", len(c.execVars))
			}
			c.ExecEnv = []string{"OTHER_TOKEN"}
			if err := c.ExecEnvRefusal(); err != nil {
				t.Errorf("a variable nothing reads was refused: %v", err)
			}

			// With no policy nothing is withheld, and the name is the caller's.
			c = load()
			c.ExecEnv = []string{tc.host}
			if err := c.ExecEnvRefusal(); err != nil {
				t.Errorf("without the policy --pass-env %s was refused: %v", tc.host, err)
			}
		})
	}
}

// A credential the guest gets under another name is not kept on the host, so
// its host variable is the caller's to pass. Only a binding that is sure to
// deliver it counts.
func TestExecEnvTakesTheHostNameOfACredentialTheGuestStillGets(t *testing.T) {
	const route = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: git
      preset: github-token
      upstream: https://github.com
      credential: {secretRef: {name: gh-token}}
`
	const secret = "secrets:\n  - {name: gh, required: false, from: env, var: WORK_TOKEN}\n"
	for _, tc := range []struct {
		name, body, forward string
		refused             bool
	}{
		{"a secret another binding names", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: PAT, ref: secrets.gh}\n", "", false},
		{"a variable another binding reads",
			"env:\n  - {name: GH_TOKEN, ref: env.WORK_TOKEN}\n  - {name: PAT, ref: env.WORK_TOKEN}\n", "", false},
		{"a secret first in the chain of another binding", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: PAT, refs: [secrets.gh, env.OTHER_TOKEN]}\n", "", false},
		{"a secret later in the chain of another binding", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: PAT, refs: [env.OTHER_TOKEN, secrets.gh]}\n", "", true},
		{"a binding brig drops", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: BRIG_PROJECT, ref: secrets.gh}\n", "", true},
		{"a binding that BRIG_FORWARD_ENV replaced",
			"env:\n  - {name: GH_TOKEN, ref: env.WORK_TOKEN}\n  - {name: PAT, ref: env.WORK_TOKEN}\n", "UNRELATED", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
			t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_FORWARD_ENV", tc.forward)
			t.Setenv("WORK_TOKEN", "value-of-the-credential")
			t.Setenv("OTHER_TOKEN", "value-of-another")
			if err := os.WriteFile(filepath.Join(dir, "brokered.yaml"), []byte(route), 0o600); err != nil {
				t.Fatal(err)
			}
			p := testProfile(t, tc.body)
			p.Policy = []string{"brokered"}
			c, err := Load(p, Options{}, fakeRuntime{})
			if err != nil {
				t.Fatal(err)
			}
			c.OpenStore = func() (creds.SecretReader, error) {
				return fakeStore{"gh": "value-of-the-credential"}, nil
			}
			c.ExecEnv = []string{"WORK_TOKEN"}
			err = passEnvRefusal(t, c)
			if tc.refused && (err == nil || !strings.Contains(err.Error(), "keeps it on the host")) {
				t.Errorf("err = %v, want a refusal: the guest may not get the credential", err)
			}
			if !tc.refused && err != nil {
				t.Errorf("refused what the guest already gets: %v", err)
			}
		})
	}
}

// passEnvRefusal asks both refusals, in the order brig sh does.
func passEnvRefusal(t *testing.T, c *Config) error {
	t.Helper()
	if err := c.ExecEnvRefusal(); err != nil {
		return err
	}
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	return c.ExecEnvSetRefusal(set)
}

// A kept binding that names the credential does not always deliver it. The
// host variable is refused then, and the refusal repeats no value.
func TestExecEnvRefusesTheHostNameOfACredentialNoBindingDelivered(t *testing.T) {
	const route = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: git
      preset: github-token
      upstream: https://github.com
      credential: {secretRef: {name: gh-token}}
`
	const secret = "secrets:\n  - {name: gh, required: false, from: env, var: WORK_TOKEN}\n"
	const host = "value-of-the-host-variable"
	for _, tc := range []struct {
		name, body string
		store      fakeStore
	}{
		{"the secret was never imported", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: PAT, ref: secrets.gh}\n", fakeStore{}},
		{"the chain went on to another ref", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: PAT, refs: [secrets.gh, env.OTHER_TOKEN]}\n", fakeStore{}},
		{"the store holds another value", secret +
			"env:\n  - {name: GH_TOKEN, ref: secrets.gh}\n  - {name: PAT, ref: secrets.gh}\n", fakeStore{"gh": "value-of-the-store"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
			t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_FORWARD_ENV", "")
			t.Setenv("WORK_TOKEN", host)
			t.Setenv("OTHER_TOKEN", "value-of-another")
			if err := os.WriteFile(filepath.Join(dir, "brokered.yaml"), []byte(route), 0o600); err != nil {
				t.Fatal(err)
			}
			p := testProfile(t, tc.body)
			p.Policy = []string{"brokered"}
			c, err := Load(p, Options{}, fakeRuntime{})
			if err != nil {
				t.Fatal(err)
			}
			c.OpenStore = func() (creds.SecretReader, error) { return tc.store, nil }
			c.ExecEnv = []string{"WORK_TOKEN"}
			err = passEnvRefusal(t, c)
			if err == nil || !strings.Contains(err.Error(), "keeps it on the host") {
				t.Fatalf("err = %v, want a refusal: the guest does not get the credential", err)
			}
			if strings.Contains(err.Error(), "value-of") {
				t.Errorf("the refusal repeats a value: %v", err)
			}
		})
	}
}

// A route to GitHub that the caller's policy declares and a supplied set does
// not apply still keeps the token on the host, and Load records it, so the
// name the profile does not bind is refused too.
func TestLoadRecordsAGitHubRouteThatIsNotApplied(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ambient-github-token-value")
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{}}
	c := loadMCP(t, targetLeaseHost(t, nil), Options{
		Policies:     ownSet(t, githubOtherSecret, fromBrigfile),
		PolicySource: leaseSource(leaseSet(true, false)),
	}, rt)
	if c.githubKept != "github" {
		t.Fatalf("githubKept = %q, want the route that is not applied", c.githubKept)
	}
	c.ExecEnv = []string{"GITHUB_TOKEN"}
	if err := c.ExecEnvRefusal(); err == nil || !strings.Contains(err.Error(), "on the host") {
		t.Errorf("--pass-env GITHUB_TOKEN: err = %v, want a refusal", err)
	}
}

// A policy declares what its routes set in the guest, so a line that names one
// of those variables is refused on what Load knows, before anything boots.
func TestExecEnvRefusesAVariableOfARouteBeforeTheBoot(t *testing.T) {
	c := routedConfig(t, githubRouteDoc("github-api"), fakeRuntime{})
	var names []string
	for _, r := range c.routes {
		if r.Guest != nil {
			for name := range r.Guest.Env {
				names = append(names, name)
			}
		}
	}
	// The token names have a refusal of their own.
	names = slices.DeleteFunc(names, func(n string) bool { return slices.Contains(githubTokenVars, n) })
	if len(names) == 0 {
		t.Fatal("the route sets no variable but the token: the fixture is wrong")
	}
	for _, name := range names {
		c.ExecEnv = []string{name}
		err := c.execEnvRefusal(lineEnv(map[string]string{name: "from-host"}))
		if err == nil || !strings.Contains(err.Error(), "route gh sets "+name) {
			t.Errorf("--pass-env %s: err = %v, want the route named", name, err)
		}
	}

	// {route.url} is set only where the guest reaches the route at a URL.
	c = &Config{VMName: "vm", ExecEnv: []string{"API_BASE"}}
	c.routes = []v1alpha1.Route{{Name: "api", Mode: "transparent",
		Guest: &v1alpha1.Guest{Env: map[string]string{"API_BASE": v1alpha1.PlaceholderRouteURL}}}}
	if err := c.execEnvRefusal(lineEnv(map[string]string{"API_BASE": "x"})); err != nil {
		t.Errorf("a variable the route does not set was refused: %v", err)
	}
}
