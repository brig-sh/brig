package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/routemode"
	"sigs.k8s.io/yaml"
)

// reviewedBetas is the reviewed Anthropic-Beta list. A change to it is a
// reviewed change to the claude-code preset, and this test makes it a visible
// one.
var reviewedBetas = []string{
	"oauth-2025-04-20",
	"claude-code-20250219",
	"interleaved-thinking-2025-05-14",
	"fine-grained-tool-streaming-2025-05-14",
	"context-1m-2025-08-07",
	"context-management-2025-06-27",
	"advanced-tool-use-2025-11-20",
	"advisor-tool-2026-03-01",
	"afk-mode-2026-01-31",
	"dangerous-tool-use-2026-09-03",
	"effort-2025-11-24",
	"extended-cache-ttl-2025-04-11",
	"inline-tools-2026-09-15",
	"mid-conversation-system-2026-04-07",
	"mid-conversation-tool-changes-2026-07-01",
	"per-turn-control-2026-07-01",
	"prompt-caching-scope-2026-01-05",
	"thinking-token-count-2026-05-13",
}

func withSecret(name v1alpha1.Preset) v1alpha1.Route {
	r := v1alpha1.Route{
		Name:       "r",
		Preset:     name,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "s"}},
	}
	// The gcp preset has nothing to forward to until a policy names a service.
	if name == v1alpha1.PresetGCP {
		r.Services = []v1alpha1.Service{{Name: "storage"}}
	}
	return r
}

func TestShippedPresetsValidate(t *testing.T) {
	names := PresetNames()
	want := []v1alpha1.Preset{
		v1alpha1.PresetAnthropicAPIKey, v1alpha1.PresetAWS, v1alpha1.PresetClaudeCode,
		v1alpha1.PresetGCP, v1alpha1.PresetGitHubAPI, v1alpha1.PresetGitHubToken,
	}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("PresetNames() = %v, want %v", names, want)
	}
	for _, name := range names {
		t.Run(string(name), func(t *testing.T) {
			if _, err := PresetRoute(name); err != nil {
				t.Fatalf("the preset file does not decode: %v", err)
			}
			if _, err := ExpandRoute(withSecret(name)); err != nil {
				t.Fatalf("the preset does not validate once a policy names its secret: %v", err)
			}
		})
	}
}

func TestClaudeCodePreset(t *testing.T) {
	r, err := ExpandRoute(withSecret(v1alpha1.PresetClaudeCode))
	if err != nil {
		t.Fatal(err)
	}
	wantEnv := map[string]string{
		"ANTHROPIC_BASE_URL":      v1alpha1.PlaceholderRouteURL,
		"CLAUDE_CODE_OAUTH_TOKEN": v1alpha1.PlaceholderSessionToken,
	}
	if !reflect.DeepEqual(r.Guest.Env, wantEnv) {
		t.Errorf("guest.env = %v, want %v", r.Guest.Env, wantEnv)
	}
	if r.Upstream != "https://api.anthropic.com" {
		t.Errorf("upstream = %q", r.Upstream)
	}
	if r.Credential.Lifecycle != v1alpha1.LifecycleAnthropicOAuth || r.Credential.Field != "claudeAiOauth.accessToken" {
		t.Errorf("credential = %+v", r.Credential)
	}
	h := r.Inject.Headers
	if len(h.Set) != 1 || h.Set[0].Name != "Authorization" || h.Set[0].Value != "Bearer {value}" {
		t.Errorf("inject.headers.set = %+v; Claude Code sends the OAuth beta itself, so only the bearer is set", h.Set)
	}
	if !slices.Contains(h.Remove, "X-Api-Key") {
		t.Errorf("inject.headers.remove = %v, want X-Api-Key in it", h.Remove)
	}
	if len(h.Allow) != 1 || h.Allow[0].Name != "Anthropic-Beta" || !reflect.DeepEqual(h.Allow[0].Values, reviewedBetas) {
		t.Errorf("inject.headers.allow = %+v, want the reviewed Anthropic-Beta list", h.Allow)
	}
}

func TestAnthropicAPIKeyPresetLeavesOutTheOAuthBeta(t *testing.T) {
	r, err := ExpandRoute(withSecret(v1alpha1.PresetAnthropicAPIKey))
	if err != nil {
		t.Fatal(err)
	}
	want := slices.DeleteFunc(slices.Clone(reviewedBetas), func(v string) bool { return v == "oauth-2025-04-20" })
	if got := r.Inject.Headers.Allow[0].Values; !reflect.DeepEqual(got, want) {
		t.Errorf("Anthropic-Beta allow = %v, want %v", got, want)
	}
	if r.Credential.Lifecycle != "" {
		t.Errorf("a static key has lifecycle %q", r.Credential.Lifecycle)
	}
	if r.Guest.Env["ANTHROPIC_API_KEY"] != v1alpha1.PlaceholderSessionToken {
		t.Errorf("guest.env = %v", r.Guest.Env)
	}
}

func TestExpandRouteOverridesThePreset(t *testing.T) {
	r := withSecret(v1alpha1.PresetClaudeCode)
	r.Name = "claude"
	r.Guest = &v1alpha1.Guest{Env: map[string]string{"ANTHROPIC_BASE_URL": v1alpha1.PlaceholderRouteURL,
		"EXTRA_URL": v1alpha1.PlaceholderRouteURL}}
	r.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{Remove: []string{"X-Other", "x-api-key"}}}

	got, err := ExpandRoute(r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "claude" || got.Preset != v1alpha1.PresetClaudeCode {
		t.Errorf("name/preset = %q/%q", got.Name, got.Preset)
	}
	if got.Credential.SecretRef.Name != "s" {
		t.Errorf("credential = %+v, want the route's secret", got.Credential)
	}
	// The fields the route leaves out keep the preset's value.
	if got.Credential.Lifecycle != v1alpha1.LifecycleAnthropicOAuth || got.Credential.Field != "claudeAiOauth.accessToken" {
		t.Errorf("credential = %+v, want the preset's lifecycle and field", got.Credential)
	}
	if got.Guest.Env["CLAUDE_CODE_OAUTH_TOKEN"] != v1alpha1.PlaceholderSessionToken ||
		got.Guest.Env["EXTRA_URL"] != v1alpha1.PlaceholderRouteURL {
		t.Errorf("guest.env = %v, want the preset's names and the route's own", got.Guest.Env)
	}
	// inject.headers.remove is the union of both lists, so a route cannot
	// stop the preset from dropping a header.
	if want := []string{"Authorization", "X-Api-Key", "X-Other"}; !reflect.DeepEqual(got.Inject.Headers.Remove, want) {
		t.Errorf("inject.headers.remove = %v, want %v", got.Inject.Headers.Remove, want)
	}
	if got.Mode != v1alpha1.ModeEndpoint {
		t.Errorf("mode = %q, want the endpoint default", got.Mode)
	}

	// A preset with no lifecycle takes another upstream and field.
	key := withSecret(v1alpha1.PresetAnthropicAPIKey)
	key.Upstream = "https://anthropic.proxy.example.com"
	key.Credential.Field = "token"
	got, err = ExpandRoute(key)
	if err != nil {
		t.Fatal(err)
	}
	if got.Upstream != key.Upstream || got.Credential.Field != "token" {
		t.Errorf("upstream/field = %q/%q, want the route's own", got.Upstream, got.Credential.Field)
	}
}

// The refresh a lifecycle runs is for the preset's endpoint and field, so a
// route cannot point it elsewhere. Writing the preset's own value is not a
// change, and passes.
func TestExpandRouteKeepsWhatALifecycleNeeds(t *testing.T) {
	upstream := withSecret(v1alpha1.PresetClaudeCode)
	upstream.Upstream = "https://anthropic.proxy.example.com"
	field := withSecret(v1alpha1.PresetClaudeCode)
	field.Credential.Field = "token"
	for name, r := range map[string]v1alpha1.Route{"upstream": upstream, "credential.field": field} {
		if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), name+" cannot be changed") {
			t.Errorf("ExpandRoute = %v, want %s refused", err, name)
		}
	}
	same := withSecret(v1alpha1.PresetClaudeCode)
	same.Upstream = "https://api.anthropic.com"
	same.Credential.Field = "claudeAiOauth.accessToken"
	if _, err := ExpandRoute(same); err != nil {
		t.Errorf("the preset's own values were refused: %v", err)
	}
}

// A lifecycle is the preset's. A route that carries one without the preset
// having set it is refused by the public Validate, however it got there.
func TestRouteValidateRefusesALifecycleNoPresetSet(t *testing.T) {
	r, err := ExpandRoute(withSecret(v1alpha1.PresetClaudeCode))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("the expanded preset route was refused: %v", err)
	}
	// The same route, as data a document could have produced.
	var written v1alpha1.Route
	if err := v1alpha1.UnmarshalStrict(mustMarshal(t, r), &written); err != nil {
		t.Fatal(err)
	}
	if err := written.Validate(); err == nil || !strings.Contains(err.Error(), "set by a preset") {
		t.Errorf("Validate = %v, want the decoded lifecycle refused", err)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	blob, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// ExpandRoute hands back a route of its own: a caller that changes it must
// not change the policy it came from.
func TestExpandRouteSharesNothingWithItsInput(t *testing.T) {
	in := v1alpha1.Route{
		Name:       "github",
		Preset:     v1alpha1.PresetGitHubToken,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "gh-token"}},
		Inject:     &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{Remove: []string{"X-Other"}}},
		Guest: &v1alpha1.Guest{
			Env: map[string]string{"GH_URL": v1alpha1.PlaceholderRouteURL},
			Git: &v1alpha1.GitGuest{InsteadOf: []string{"https://github.com/"}},
		},
		Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{Repos: []string{"brig-sh/*"}}},
	}
	before := *in.DeepCopy()
	out, err := ExpandRoute(in)
	if err != nil {
		t.Fatal(err)
	}
	out.Credential.SecretRef.Name = "changed"
	out.Inject.Headers.Remove[0] = "changed"
	out.Inject.BasicAuth.Username = "changed"
	out.Guest.Env["GH_URL"] = "changed"
	out.Guest.Git.InsteadOf[0] = "changed"
	out.Request.Allow.Repos[0] = "changed"
	if !reflect.DeepEqual(in, before) {
		t.Errorf("changing the expanded route changed its input:\n got %+v\nwant %+v", in, before)
	}
	again, err := ExpandRoute(before)
	if err != nil {
		t.Fatal(err)
	}
	if again.Inject.BasicAuth.Username != "x-access-token" {
		t.Errorf("changing an expanded route changed the preset: %+v", again.Inject.BasicAuth)
	}

	// request.body rides on the Anthropic presets, and overlay hands the
	// route's Request on whole, so its lists must be copies too.
	claude := withSecret(v1alpha1.PresetClaudeCode)
	claude.Request = &v1alpha1.RequestPolicy{Body: fullBody()}
	beforeBody := *claude.DeepCopy()
	out, err = ExpandRoute(claude)
	if err != nil {
		t.Fatal(err)
	}
	out.Request.Body.Models[0] = "changed"
	out.Request.Body.Tools.Allow[0] = "changed"
	out.Request.Body.Tools.Deny[0] = "changed"
	out.Request.Body.ToolResultDeny[0] = "changed"
	out.Request.Body.ToolUse.Deny[0] = "changed"
	if !reflect.DeepEqual(claude, beforeBody) {
		t.Errorf("changing the expanded route changed its input's body:\n got %+v\nwant %+v",
			claude.Request.Body, beforeBody.Request.Body)
	}
}

// fullBody sets every rule of request.body.
func fullBody() *v1alpha1.RequestBody {
	return &v1alpha1.RequestBody{
		Models:         []string{"claude-sonnet-4-5*"},
		Tools:          &v1alpha1.ToolRules{Allow: []string{"Read", "Bash"}, Deny: []string{"WebFetch"}},
		MaxTokens:      8192,
		ToolResultDeny: []string{`AKIA[0-9A-Z]{16}`},
		ToolUse:        &v1alpha1.ToolUseRules{Deny: []string{"Bash"}, Action: v1alpha1.ToolUseDrop},
	}
}

// The broker reads request.body from the expanded route, so expansion must
// keep it, and must refuse it on a preset that does not speak the Messages
// API.
func TestExpandRouteKeepsRequestBody(t *testing.T) {
	for _, preset := range []v1alpha1.Preset{v1alpha1.PresetClaudeCode, v1alpha1.PresetAnthropicAPIKey} {
		r := withSecret(preset)
		r.Request = &v1alpha1.RequestPolicy{Body: fullBody()}
		out, err := ExpandRoute(r)
		if err != nil {
			t.Fatalf("%s: ExpandRoute: %v", preset, err)
		}
		if out.Request == nil || !reflect.DeepEqual(out.Request.Body, fullBody()) {
			t.Errorf("%s: the expanded route carries request %+v, want body %+v", preset, out.Request, fullBody())
		}
		if out.Request != nil && out.Request.Body == r.Request.Body {
			t.Errorf("%s: the expanded route shares request.body with its input", preset)
		}
	}
	gh := withSecret(v1alpha1.PresetGitHubToken)
	gh.Request = &v1alpha1.RequestPolicy{Body: fullBody()}
	if _, err := ExpandRoute(gh); err == nil || !strings.Contains(err.Error(), "needs preset") {
		t.Errorf("ExpandRoute of request.body on github-token = %v, want a refusal naming the preset", err)
	}
}

// A list the route sets replaces the preset's list whole, so a set that drops
// the bearer leaves no header carrying the credential, and is refused.
func TestExpandRouteRefusesAnOverrideThatDropsTheCredential(t *testing.T) {
	r := withSecret(v1alpha1.PresetClaudeCode)
	r.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
		Set: []v1alpha1.Header{{Name: "X-Extra", Value: "1"}},
	}}
	if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), "never reach upstream") {
		t.Errorf("ExpandRoute = %v, want a refusal naming the missing {value}", err)
	}
	r.Inject = &v1alpha1.Inject{BasicAuth: &v1alpha1.BasicAuth{Username: "u"}}
	if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("ExpandRoute = %v, want the two injects refused", err)
	}
}

// The guest's own Authorization carries a session token. Whatever the route
// writes, it never reaches upstream.
func TestExpandRouteAlwaysRemovesAuthorization(t *testing.T) {
	custom := v1alpha1.Route{
		Name:       "api",
		Upstream:   "https://api.example.com",
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "tok"}},
		Guest:      &v1alpha1.Guest{Env: map[string]string{"API_URL": v1alpha1.PlaceholderRouteURL}},
	}
	headers := custom
	headers.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
		Set:    []v1alpha1.Header{{Name: "X-Api-Key", Value: "{value}"}},
		Remove: []string{"X-Other"},
	}}
	basic := custom
	basic.Inject = &v1alpha1.Inject{BasicAuth: &v1alpha1.BasicAuth{Username: "x"}}
	override := withSecret(v1alpha1.PresetClaudeCode)
	override.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{Remove: []string{"X-Other"}}}

	for name, r := range map[string]v1alpha1.Route{
		"custom headers":                    headers,
		"custom basicAuth":                  basic,
		"preset with its remove overridden": override,
		"claude-code":                       withSecret(v1alpha1.PresetClaudeCode),
		"anthropic-api-key":                 withSecret(v1alpha1.PresetAnthropicAPIKey),
		"github-token":                      withSecret(v1alpha1.PresetGitHubToken),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ExpandRoute(r)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(got.Inject.Headers.Remove, "Authorization") {
				t.Errorf("inject.headers.remove = %v, want Authorization in it", got.Inject.Headers.Remove)
			}
		})
	}
	// The default is added to the expanded copy, never to the caller's route.
	if !reflect.DeepEqual(headers.Inject.Headers.Remove, []string{"X-Other"}) {
		t.Errorf("ExpandRoute changed the route it was given: %v", headers.Inject.Headers.Remove)
	}
	if basic.Inject.Headers != nil {
		t.Errorf("ExpandRoute changed the route it was given: %+v", basic.Inject.Headers)
	}
}

func readExample(t *testing.T, name string) Policy {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("..", "..", "api", "policy", "v1alpha1", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(blob)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return p
}

// Every example of the spec parses, which expands its presets and checks each
// route in full.
func TestSpecExamplesParse(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "api", "policy", "v1alpha1", "testdata", "example*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no examples found: %v", err)
	}
	for _, path := range paths {
		readExample(t, filepath.Base(path))
	}
}

// Example 5 of the spec attaches examples 1 and 3 to one profile. A route in
// either applies to the run, and the egress default is the one example 1
// names.
func TestRoutesMergesExampleFive(t *testing.T) {
	ps := []Policy{readExample(t, "example1-claude-only.yaml"), readExample(t, "example3-github-brig-sh.yaml")}
	routes, err := Routes(ps)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range routes {
		names = append(names, r.Name)
	}
	if !reflect.DeepEqual(names, []string{"anthropic", "github"}) {
		t.Errorf("routes = %v, want anthropic and github", names)
	}
	if got := Merge(ps); got.Default != v1alpha1.EgressDeny {
		t.Errorf("egress default = %q, want deny", got.Default)
	}
}

func TestRoutesRefusesADuplicate(t *testing.T) {
	claudeOnly := readExample(t, "example1-claude-only.yaml")
	apiKey := readExample(t, "example2-claude-api-key.yaml")

	// Examples 1 and 2 both name their route anthropic.
	if _, err := Routes([]Policy{claudeOnly, apiKey}); err == nil ||
		!strings.Contains(err.Error(), "route anthropic is declared by both claude-only and claude-api-key") {
		t.Errorf("Routes = %v, want the duplicate route refused", err)
	}

	// A second route under another name still sets ANTHROPIC_BASE_URL.
	renamed := apiKey
	renamed.Spec.Routes = slices.Clone(apiKey.Spec.Routes)
	renamed.Spec.Routes[0].Name = "anthropic-metered"
	_, err := Routes([]Policy{claudeOnly, renamed})
	if err == nil || !strings.Contains(err.Error(), "guest.env ANTHROPIC_BASE_URL is set by route anthropic of claude-only") {
		t.Errorf("Routes = %v, want the duplicate guest.env name refused", err)
	}
}

// A routes-only policy adds no egress rule, so it does not turn on filtering
// by itself.
func TestMergeIgnoresAPolicyWithNoEgress(t *testing.T) {
	github := readExample(t, "example3-github-brig-sh.yaml")
	if got := Merge([]Policy{github}); got.Default != "" {
		t.Errorf("a routes-only policy produced a rule set: %+v", got)
	}
}

func TestParseRefusesARouteThatDoesNotExpand(t *testing.T) {
	head := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n"
	for _, c := range []struct{ name, route, want string }{
		{"lifecycle", "    - name: anthropic\n      preset: claude-code\n" +
			"      credential: {secretRef: {name: claude-credentials}, lifecycle: anthropic-oauth}\n",
			"set by a preset"},
		{"unknown preset", "    - name: openai\n      preset: openai\n" +
			"      credential: {secretRef: {name: k}}\n", "not one of"},
		{"a mode that is not a name", "    - name: anthropic\n      preset: claude-code\n      mode: Relay\n" +
			"      credential: {secretRef: {name: claude-credentials}}\n", "lowercase"},
		{"two routes on one variable", "    - name: anthropic\n      preset: claude-code\n" +
			"      credential: {secretRef: {name: claude-credentials}}\n" +
			"    - name: metered\n      preset: anthropic-api-key\n" +
			"      credential: {secretRef: {name: anthropic-api-key}}\n", "guest.env ANTHROPIC_BASE_URL"},
		{"override that drops the bearer", "    - name: anthropic\n      preset: claude-code\n" +
			"      credential: {secretRef: {name: claude-credentials}}\n" +
			"      inject: {headers: {set: [{name: X-Extra, value: \"1\"}]}}\n", "never reach upstream"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(head + c.route))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Parse = %v, want an error saying %q", err, c.want)
			}
		})
	}
}

// git rewrites a prefix to one URL, so two github-token routes in two bound
// policies cannot both claim https://github.com/.
func TestRoutesRefusesASharedInsteadOfPrefix(t *testing.T) {
	github := readExample(t, "example3-github-brig-sh.yaml")
	other := github
	other.Metadata.Name = "github-other"
	other.Spec.Routes = []v1alpha1.Route{*github.Spec.Routes[0].DeepCopy()}
	other.Spec.Routes[0].Name = "github-other"
	other.Spec.Routes[0].Credential.SecretRef.Name = "other-token"
	_, err := Routes([]Policy{github, other})
	if err == nil || !strings.Contains(err.Error(), "guest.git.insteadOf https://github.com/ is rewritten by route github of github-brig-sh") {
		t.Errorf("Routes = %v, want the shared prefix refused", err)
	}
}

// relayMode registers a route mode of the claude-code preset alone, for the
// length of a test. check is its Check.
func relayMode(t *testing.T, check func(base, written, expanded v1alpha1.Route) error) {
	t.Helper()
	t.Cleanup(routemode.Register(routemode.Mode{Name: "relay",
		Presets: []v1alpha1.Preset{v1alpha1.PresetClaudeCode}, Check: check}))
}

// Every preset brig ships lists endpoint first, except github-api, which is
// reached by host alone, and a registered mode adds itself to the presets it
// names and to no other.
func TestPresetsListTheirModes(t *testing.T) {
	for _, name := range PresetNames() {
		got, err := PresetModes(name)
		first := v1alpha1.ModeEndpoint
		if name == v1alpha1.PresetGitHubAPI {
			first = v1alpha1.ModeHost
		}
		if err != nil || len(got) == 0 || got[0] != first || slices.Contains(got, "relay") {
			t.Errorf("PresetModes(%s) = %v, %v, want %s first", name, got, err, first)
		}
	}
	if _, err := PresetModes("openai"); err == nil {
		t.Error("PresetModes took a preset brig does not ship")
	}
	relayMode(t, nil)
	if got, _ := PresetModes(v1alpha1.PresetClaudeCode); !slices.Contains(got, "relay") {
		t.Errorf("PresetModes(claude-code) with relay registered = %v", got)
	}
	if got, _ := PresetModes(v1alpha1.PresetGitHubToken); slices.Contains(got, "relay") {
		t.Errorf("PresetModes(github-token) with relay registered = %v", got)
	}
}

// A route is refused in a registered mode its preset does not support, and
// with no preset. It expands in one its preset supports, keeps its mode, and
// is held to the mode's Check. A route in a mode this build does not serve
// expands as written, and the run refuses it.
func TestAPresetRefusesAModeItDoesNotList(t *testing.T) {
	r := withSecret(v1alpha1.PresetClaudeCode)
	r.Mode = "relay"
	got, err := ExpandRoute(r)
	if err != nil || got.Mode != "relay" {
		t.Fatalf("a mode this build does not serve: %+v, %v", got.Mode, err)
	}

	var checked []v1alpha1.Route
	relayMode(t, func(base, written, expanded v1alpha1.Route) error {
		checked = append(checked, base, written, expanded)
		if written.Inject != nil {
			return errors.New("relay keeps the preset's inject")
		}
		return nil
	})
	if got, err := ExpandRoute(r); err != nil || got.Mode != "relay" {
		t.Fatalf("relay on claude-code: %+v, %v", got.Mode, err)
	}
	if len(checked) != 3 || checked[0].Upstream != "https://api.anthropic.com" || checked[1].Upstream != "" ||
		checked[2].Upstream != "https://api.anthropic.com" || checked[2].Mode != "relay" {
		t.Errorf("Check was handed %+v", checked)
	}
	gh := withSecret(v1alpha1.PresetGitHubToken)
	gh.Mode = "relay"
	if _, err := ExpandRoute(gh); err == nil || !strings.Contains(err.Error(), "preset github-token supports mode endpoint, not relay") {
		t.Errorf("relay on github-token: %v", err)
	}
	moved := r
	moved.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{Remove: []string{"X-Extra"}}}
	if _, err := ExpandRoute(moved); err == nil || !strings.Contains(err.Error(), "route r: relay keeps the preset's inject") {
		t.Errorf("a route its mode's Check refuses: %v", err)
	}
	custom := v1alpha1.Route{Name: "inventory", Mode: "relay", Upstream: "https://api.example.com",
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "k"}}}
	if _, err := ExpandRoute(custom); err == nil || !strings.Contains(err.Error(), `mode "relay" needs a preset that lists it`) {
		t.Errorf("relay with no preset: %v", err)
	}
}

// checkModes is what keeps a preset file honest about its modes.
func TestPresetModesAreChecked(t *testing.T) {
	ok := presetFile{Route: v1alpha1.Route{Mode: v1alpha1.ModeEndpoint}, Modes: []v1alpha1.RouteMode{v1alpha1.ModeEndpoint}}
	if err := ok.checkModes(); err != nil {
		t.Fatalf("a good modes list was refused: %v", err)
	}
	for _, c := range []struct {
		name  string
		mode  v1alpha1.RouteMode
		modes []v1alpha1.RouteMode
	}{
		{"no modes", v1alpha1.ModeEndpoint, nil},
		{"a mode not in this build", v1alpha1.ModeEndpoint, []v1alpha1.RouteMode{v1alpha1.ModeEndpoint, "relay"}},
		{"a mode twice", v1alpha1.ModeEndpoint, []v1alpha1.RouteMode{v1alpha1.ModeEndpoint, v1alpha1.ModeEndpoint}},
		{"no endpoint", v1alpha1.ModeEndpoint, []v1alpha1.RouteMode{"relay"}},
		{"a route in another mode", "relay", []v1alpha1.RouteMode{v1alpha1.ModeEndpoint, "relay"}},
	} {
		p := presetFile{Route: v1alpha1.Route{Mode: c.mode}, Modes: c.modes}
		if err := p.checkModes(); err == nil {
			t.Errorf("%s: checkModes accepted %v", c.name, c.modes)
		}
	}
	relayMode(t, nil)
	both := presetFile{Route: v1alpha1.Route{Mode: v1alpha1.ModeEndpoint},
		Modes: []v1alpha1.RouteMode{v1alpha1.ModeEndpoint, "relay"}}
	if err := both.checkModes(); err != nil {
		t.Errorf("a registered mode in the list was refused: %v", err)
	}
}

func TestAWSPresetExpands(t *testing.T) {
	r, err := ExpandRoute(v1alpha1.Route{
		Name:       "aws",
		Preset:     "aws",
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "aws"}},
	})
	if err != nil {
		t.Fatalf("the aws preset does not expand: %v", err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("the expanded aws route does not validate: %v", err)
	}
	want := map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "{route.url}",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":  "{session.token}",
		"AWS_REGION":                         "{route.region}",
		"AWS_DEFAULT_REGION":                 "{route.region}",
	}
	if !reflect.DeepEqual(r.Guest.Env, want) {
		t.Errorf("guest.env = %v, want %v", r.Guest.Env, want)
	}
	if !reflect.DeepEqual(r.Request.Allow.Methods, []string{"GET"}) {
		t.Errorf("request.allow.methods = %v, want [GET]", r.Request.Allow.Methods)
	}
	if r.Upstream != "" || !r.Vends() {
		t.Errorf("upstream = %q, vends = %v", r.Upstream, r.Vends())
	}
}

// The broker expands each route brig sends it again, so ExpandRoute refuses
// an inject on a route that vends as policy validation does. Merged over the
// preset's, a header set with {value} would be one more place the broker
// reads the guest's session token from.
func TestAWSPresetRefusesAnInject(t *testing.T) {
	r := v1alpha1.Route{
		Name:       "aws",
		Preset:     v1alpha1.PresetAWS,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "aws"}},
		Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
			Set: []v1alpha1.Header{{Name: "X-Token", Value: "{value}"}}}},
	}
	if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), "the aws preset vends credentials and takes no inject") {
		t.Fatalf("ExpandRoute of an aws route with an inject: err = %v", err)
	}
}

// brig sends the broker routes that Routes has expanded, the preset's inject
// filled in, and the broker expands each one again. A second expansion must
// accept what the first produced, also after the JSON of the control socket,
// or every registration with an aws route is refused.
func TestAWSPresetExpandsTwice(t *testing.T) {
	first, err := ExpandRoute(v1alpha1.Route{
		Name:       "aws",
		Preset:     v1alpha1.PresetAWS,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "aws"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var sent v1alpha1.Route
	if err := json.Unmarshal(blob, &sent); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]v1alpha1.Route{"as expanded": first, "through JSON": sent} {
		second, err := ExpandRoute(r)
		if err != nil {
			t.Fatalf("%s: a second expansion was refused: %v", name, err)
		}
		if !reflect.DeepEqual(second, first) {
			t.Errorf("%s: a second expansion changed the route:\n got %+v\nwant %+v", name, second, first)
		}
	}
}

// Accepting the preset's own inject on a second expansion must not let an
// altered one through: a header set with {value} would be one more place the
// broker reads the guest's session token from.
func TestAWSPresetRefusesAnAlteredInjectOnAnExpandedRoute(t *testing.T) {
	first, err := ExpandRoute(v1alpha1.Route{
		Name:       "aws",
		Preset:     v1alpha1.PresetAWS,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "aws"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*v1alpha1.Inject){
		"a header added": func(in *v1alpha1.Inject) {
			in.Headers.Set = append(in.Headers.Set, v1alpha1.Header{Name: "X-Token", Value: "{value}"})
		},
		"the header renamed": func(in *v1alpha1.Inject) { in.Headers.Set[0].Name = "X-Token" },
		"basic auth added":   func(in *v1alpha1.Inject) { in.BasicAuth = &v1alpha1.BasicAuth{Username: "x"} },
	} {
		r := *first.DeepCopy()
		edit(r.Inject)
		if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), "takes no inject") {
			t.Errorf("%s: err = %v, want the inject refused", name, err)
		}
	}
}

func gcpRoute(name string) v1alpha1.Route {
	return v1alpha1.Route{
		Name:       name,
		Preset:     v1alpha1.PresetGCP,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "gcp-creds"}},
		Services: []v1alpha1.Service{{
			Name:    "storage",
			Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{Methods: []string{"GET"}}},
		}},
	}
}

func TestGCPPresetExpands(t *testing.T) {
	in := gcpRoute("gcp")
	r, err := ExpandRoute(in)
	if err != nil {
		t.Fatalf("the gcp preset does not expand: %v", err)
	}
	if r.Mode != v1alpha1.ModeEndpoint {
		t.Errorf("mode = %q, want endpoint", r.Mode)
	}
	wantInject := &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
		Set:    []v1alpha1.Header{{Name: "Authorization", Value: "Bearer {value}"}},
		Remove: []string{"Authorization"},
	}}
	if !reflect.DeepEqual(r.Inject, wantInject) {
		t.Errorf("inject = %+v, want %+v", r.Inject, wantInject)
	}
	// The expanded route must still carry a guest block.
	wantEnv := map[string]string{"BRIG_GCP_URL": "{route.url}", "BRIG_GCP_TOKEN": "{session.token}"}
	if r.Guest == nil || !reflect.DeepEqual(r.Guest.Env, wantEnv) {
		t.Errorf("guest = %+v, want env %v", r.Guest, wantEnv)
	}
	if r.Upstream != "" {
		t.Errorf("upstream = %q, want none", r.Upstream)
	}
	if !reflect.DeepEqual(r.Services, in.Services) {
		t.Errorf("services = %+v, want %+v", r.Services, in.Services)
	}
	// Mutating the input afterwards must not reach the expanded route.
	in.Services[0].Name = "mutated"
	in.Services[0].Request.Allow.Methods[0] = "DELETE"
	if r.Services[0].Name != "storage" || r.Services[0].Request.Allow.Methods[0] != "GET" {
		t.Errorf("the expanded services alias the input: %+v", r.Services)
	}
}

func TestGCPPresetExpandsTwice(t *testing.T) {
	first, err := ExpandRoute(gcpRoute("gcp"))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var sent v1alpha1.Route
	if err := json.Unmarshal(blob, &sent); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]v1alpha1.Route{"as expanded": first, "through JSON": sent} {
		second, err := ExpandRoute(r)
		if err != nil {
			t.Fatalf("%s: a second expansion was refused: %v", name, err)
		}
		if !reflect.DeepEqual(second, first) {
			t.Errorf("%s: a second expansion changed the route:\n got %+v\nwant %+v", name, second, first)
		}
	}
}

func TestRoutesRefuseTwoServicesRoutes(t *testing.T) {
	pol := func(name, route string) Policy {
		var p Policy
		p.Metadata.Name = name
		p.Spec.Routes = []v1alpha1.Route{gcpRoute(route)}
		return p
	}
	_, err := Routes([]Policy{pol("one", "gcp-a"), pol("two", "gcp-b")})
	if err == nil || !strings.Contains(err.Error(), "only one route with services per sandbox: gcp-a and gcp-b") {
		t.Errorf("Routes = %v, want the second services route refused", err)
	}
}

// brig writes a gcloud endpoint override for each service of a gcp route,
// and the gcloud CA and token file variables with them. A route of another policy that set
// one of those names in guest.env would leave the guest two values for one
// variable, and either could point gcloud away from the broker.
func TestRoutesRefuseAGuestEnvThatClashesWithAGCPOverride(t *testing.T) {
	gcp := Policy{}
	gcp.Metadata.Name = "gcp-read"
	gcp.Spec.Routes = []v1alpha1.Route{gcpRoute("gcp")}
	custom := func(name string) Policy {
		var p Policy
		p.Metadata.Name = "other"
		p.Spec.Routes = []v1alpha1.Route{{
			Name:       "inventory",
			Upstream:   "https://inventory.example.com",
			Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "inventory-token"}},
			Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
				Set: []v1alpha1.Header{{Name: "X-Api-Key", Value: "{value}"}},
			}},
			Guest: &v1alpha1.Guest{Env: map[string]string{name: "{route.url}"}},
		}}
		return p
	}
	for _, name := range []string{"CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
		"CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"} {
		other := custom(name)
		// The clash is refused whichever policy is bound first.
		for _, ps := range [][]Policy{{gcp, other}, {other, gcp}} {
			_, err := Routes(ps)
			if err == nil || !strings.Contains(err.Error(), "guest.env "+name+" is set by route ") ||
				!strings.Contains(err.Error(), "route gcp of gcp-read") ||
				!strings.Contains(err.Error(), "route inventory of other") {
				t.Errorf("%s, %s first: Routes = %v, want the clash refused", name, ps[0].Metadata.Name, err)
			}
		}
	}
	// An override of a service the gcp route does not list is refused too:
	// it would send gcloud's calls to that service to another route, where
	// the gcp route would refuse them as an unlisted service.
	other := custom("CLOUDSDK_API_ENDPOINT_OVERRIDES_COMPUTE")
	for _, ps := range [][]Policy{{gcp, other}, {other, gcp}} {
		_, err := Routes(ps)
		want := "guest.env CLOUDSDK_API_ENDPOINT_OVERRIDES_COMPUTE is set by route inventory of other; " +
			"brig writes the gcloud endpoint overrides for route gcp of gcp-read"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("unlisted service, %s first: Routes = %v, want %q", ps[0].Metadata.Name, err, want)
		}
	}
	// Without a route with services, an override is an ordinary name.
	if _, err := Routes([]Policy{custom("CLOUDSDK_API_ENDPOINT_OVERRIDES_COMPUTE")}); err != nil {
		t.Errorf("Routes = %v, want an override allowed when no route has services", err)
	}
}

func TestGitHubAPIPresetExpands(t *testing.T) {
	got, err := ExpandRoute(v1alpha1.Route{
		Name: "github-api", Preset: v1alpha1.PresetGitHubAPI,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "brig-gh-token"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != v1alpha1.ModeHost || got.Upstream != "https://api.github.com" {
		t.Errorf("mode %q, upstream %q", got.Mode, got.Upstream)
	}
	if got.Guest == nil || got.Guest.Env["GH_HOST"] != v1alpha1.PlaceholderRouteHost ||
		got.Guest.Env["GH_ENTERPRISE_TOKEN"] != "{session.token}" {
		t.Errorf("guest env = %+v", got.Guest)
	}
	if got.Inject == nil || got.Inject.Headers == nil || len(got.Inject.Headers.Set) != 1 ||
		got.Inject.Headers.Set[0].Name != "Authorization" || got.Inject.Headers.Set[0].Value != "Bearer {value}" {
		t.Errorf("inject = %+v", got.Inject)
	}
}

// request.allow.repos is the github-token preset's alone.
func TestGitHubAPIPresetRefusesRepos(t *testing.T) {
	r := withSecret(v1alpha1.PresetGitHubAPI)
	r.Request = &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{Repos: []string{"o/r"}}}
	if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), "repos") {
		t.Errorf("repos on github-api: %v", err)
	}
}

func TestGitHubAPIPresetRefusesEndpointMode(t *testing.T) {
	r := withSecret(v1alpha1.PresetGitHubAPI)
	r.Mode = v1alpha1.ModeEndpoint
	if _, err := ExpandRoute(r); err == nil || !strings.Contains(err.Error(), "supports mode host") {
		t.Errorf("endpoint on github-api: %v", err)
	}
}
