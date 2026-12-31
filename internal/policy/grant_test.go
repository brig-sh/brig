package policy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// granted is a route on preset name whose credential is granted at run time.
func granted(name v1alpha1.Preset) v1alpha1.Route {
	r := withSecret(name)
	r.Credential = &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}
	return r
}

// The presets that forward one static value take a granted credential, and
// so does a route with no preset. The broker expands what brig sends it, so
// the expanded route expands to itself.
func TestExpandRouteCarriesAGrant(t *testing.T) {
	plain := v1alpha1.Route{
		Name:       "inventory",
		Upstream:   "https://inventory.internal.example.com",
		Credential: &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired},
		Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
			Set: []v1alpha1.Header{{Name: "X-Api-Key", Value: "{value}"}}}},
		Guest: &v1alpha1.Guest{Env: map[string]string{"INVENTORY_URL": "{route.url}", "INVENTORY_TOKEN": "{session.token}"}},
	}
	routes := map[string]v1alpha1.Route{"no preset": plain}
	for _, name := range []v1alpha1.Preset{v1alpha1.PresetAnthropicAPIKey, v1alpha1.PresetGitHubToken,
		v1alpha1.PresetGitHubAPI, v1alpha1.PresetGCP} {
		routes[string(name)] = granted(name)
	}
	for name, r := range routes {
		t.Run(name, func(t *testing.T) {
			e, err := ExpandRoute(r)
			if err != nil {
				t.Fatalf("ExpandRoute refused a granted credential: %v", err)
			}
			if want := (v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}); e.Credential == nil || *e.Credential != want {
				t.Errorf("the expanded credential is %+v, want the grant and nothing beside it", e.Credential)
			}
			again, err := ExpandRoute(e)
			if err != nil {
				t.Fatalf("the expanded route does not expand again: %v", err)
			}
			if !reflect.DeepEqual(again, e) {
				t.Errorf("the second expansion differs:\n%+v\n%+v", again, e)
			}
		})
	}
}

// claude-code refreshes an OAuth pair in the store. A granted credential is
// one value, and there is nothing to refresh or to write back.
func TestExpandRouteRefusesAGrantOnAPresetWithALifecycle(t *testing.T) {
	_, err := ExpandRoute(granted(v1alpha1.PresetClaudeCode))
	if err == nil {
		t.Fatal("credential.grant on the claude-code preset was accepted")
	}
	for _, want := range []string{"route r:", "credential.grant cannot be set on preset claude-code",
		"keeps its credential fresh (anthropic-oauth)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not say %q", err, want)
		}
	}
}

// The aws preset vends keys from a pointer document, which a grant is not.
func TestExpandRouteRefusesAGrantOnAWS(t *testing.T) {
	_, err := ExpandRoute(granted(v1alpha1.PresetAWS))
	if err == nil || !strings.Contains(err.Error(), "credential.grant cannot be set on the aws preset") {
		t.Fatalf("ExpandRoute = %v, want a refusal that names credential.grant and the aws preset", err)
	}
}

// A passthrough route on a preset holds no credential, granted or not.
func TestExpandRouteRefusesAGrantOnAPassthroughRoute(t *testing.T) {
	r := granted(v1alpha1.PresetAnthropicAPIKey)
	r.Passthrough = true
	_, err := ExpandRoute(r)
	if err == nil || !strings.Contains(err.Error(), "credential.grant cannot be set on a passthrough route") {
		t.Fatalf("ExpandRoute = %v, want a refusal that names credential.grant and passthrough", err)
	}
}

// A policy file with a grant where it cannot work does not load, so brig
// policy check and a run both refuse it with the sentence.
func TestParseRefusesAGrantThatCannotWork(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: granted}
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential: {grant: required}
`
	_, err := Parse([]byte(doc))
	if err == nil || !strings.Contains(err.Error(), "credential.grant cannot be set on preset claude-code") {
		t.Fatalf("Parse = %v, want the refusal of the grant", err)
	}
}

func TestExpandMCPCarriesAGrant(t *testing.T) {
	s := v1alpha1.MCPServer{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
		Credential: &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired},
		Tools:      &v1alpha1.MCPTools{Allow: []string{"search"}}}
	e, err := ExpandMCP(s)
	if err != nil {
		t.Fatalf("ExpandMCP refused a granted credential: %v", err)
	}
	if !e.Credential.Granted() || e.Credential.SecretRef.Name != "" || e.Inject == nil {
		t.Errorf("the expanded server is %+v", e)
	}
	s.Credential.Field = "token"
	if _, err := ExpandMCP(s); err == nil || !strings.Contains(err.Error(), "credential.grant cannot be set beside credential.field") {
		t.Errorf("ExpandMCP = %v, want a refusal that names credential.grant and credential.field", err)
	}
}
