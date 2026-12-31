package wrap

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
)

// localMCPPolicy binds the nofire MCP server with a secret the person keeps
// on the host.
const localMCPPolicy = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential: {secretRef: {name: nofire-mcp}}
      tools: {allow: [nofire_list_clusters]}
`

// suppliedEgress is a source that binds the run to an egress-only set, as a
// host lease with no MCP server does.
func suppliedEgress(context.Context, PolicyRun) (*PolicySet, error) {
	return &PolicySet{
		Docs:    []policy.Policy{egressPolicy("supplied", "api.anthropic.com", "github.com")},
		Origins: []string{"the build"},
	}, nil
}

// brokeredRun loads claude-code bound to the local policy doc ("" for none),
// with the source given, and returns the Config and what Load printed.
func brokeredRun(t *testing.T, doc string, source PolicySource) (*Config, string) {
	t.Helper()
	c, out, err := brokeredLoad(t, doc, source, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, out
}

// brokeredLoad is brokeredRun with the profile changed by edit first, and
// Load's error returned.
func brokeredLoad(t *testing.T, doc string, source PolicySource, edit func(*profile.Profile)) (*Config, string, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
	t.Setenv("BRIG_POLICY_DIR", filepath.Join(dir, "policies"))
	t.Setenv("GH_TOKEN", "ambient-gh-token-value")
	if err := os.MkdirAll(filepath.Join(dir, "policies"), 0o700); err != nil {
		t.Fatal(err)
	}
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	if doc != "" {
		if err := os.WriteFile(filepath.Join(dir, "policies", "brokered.yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		p.Policy = []string{"brokered"}
	}
	if edit != nil {
		edit(&p)
	}
	buf := noteOf(t)
	c, err := Load(p, Options{PolicySource: source}, nil)
	return c, buf.String(), err
}

// delivers reports whether the run hands the guest the secret name, as a
// file, as a secret brig reads, or through an env binding that names it.
func delivers(c *Config, name string) bool {
	ref := profile.NamespaceSecrets + "." + name
	for _, f := range c.Profile.Files {
		if f.Ref == ref {
			return true
		}
	}
	for _, d := range c.Profile.Secrets {
		if d.Name == name {
			return true
		}
	}
	for _, b := range append(slices.Clone(c.Profile.Env), c.Env...) {
		if slices.Contains(b.RefList(), ref) {
			return true
		}
	}
	return false
}

// suppliedNofire is a source that binds the run to egress and the nofire MCP
// server with two tools, as a host lease that names the preset does.
func suppliedNofire(context.Context, PolicyRun) (*PolicySet, error) {
	p := egressPolicy("supplied", "api.anthropic.com", "github.com")
	p.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
		Tools: &v1alpha1.MCPTools{Allow: []string{"nofire_search_entities", "nofire_list_clusters"}}}}
	return &PolicySet{Docs: []policy.Policy{p}, Origins: []string{"the build"}}, nil
}

// A secret the person keeps on the host behind a route stays there under a
// supplied set: the set owns the egress, the route is still the person's and
// still brokers the secret, and the guest gets the route and never the
// secret.
func TestASuppliedSetKeepsRoutedSecretsOnTheHost(t *testing.T) {
	plain, _ := brokeredRun(t, claudeAndGitHub, nil)
	for _, name := range []string{"claude-credentials", "gh-token"} {
		if delivers(plain, name) {
			t.Fatalf("without a supplied set %s reached the guest: the fixture is wrong", name)
		}
	}

	c, out := brokeredRun(t, claudeAndGitHub, suppliedEgress)
	if !slices.Equal(c.Policies, []string{"brokered", "supplied"}) {
		t.Fatalf("policies = %v, want the person's routes beside the supplied egress", c.Policies)
	}
	for _, name := range []string{"claude-credentials", "gh-token"} {
		if delivers(c, name) {
			t.Errorf("%s reached the guest under a supplied set", name)
		}
	}
	for _, b := range append(slices.Clone(c.Profile.Env), c.Env...) {
		if b.Name == "GH_TOKEN" {
			t.Errorf("GH_TOKEN is still bound: %+v", b)
		}
	}
	// The routes and what they keep on the host are those of a run with no
	// supplied set.
	if !slices.Equal(c.routeSkipped, plain.routeSkipped) || len(c.routeSkipped) != 2 {
		t.Errorf("kept on the host %v, want %v as without a supplied set", c.routeSkipped, plain.routeSkipped)
	}
	if len(c.routes) != 2 || len(c.routes) != len(plain.routes) {
		t.Errorf("routes = %+v, want the person's two", c.routes)
	}
	if !slices.Equal(c.storeSecrets(), plain.storeSecrets()) {
		t.Errorf("the broker reads %v, want %v as without a supplied set", c.storeSecrets(), plain.storeSecrets())
	}
	var hosts []string
	for _, r := range c.Egress.Allow {
		hosts = append(hosts, r.Host)
	}
	if !slices.Equal(hosts, []string{"api.anthropic.com", "github.com"}) {
		t.Errorf("allowed hosts = %v, want the supplied egress", hosts)
	}
	want := "the build decides the egress of this run, and your policies apply for the rest: brokered\n"
	if !strings.HasSuffix(out, want) || strings.Count(out, "\n") != 1 {
		t.Errorf("output %q, want the one line %q", out, want)
	}
}

// The same holds for the secret an MCP server's credential names, whether
// the person's server still applies or the supplied set stands in for it.
func TestASuppliedSetKeepsMCPCredentialsOnTheHost(t *testing.T) {
	bindMCP := func(p *profile.Profile) {
		p.Env = append(p.Env, profile.EnvBinding{Name: "NOFIRE_TOKEN", Ref: "secrets.nofire-mcp"})
	}
	c, _, err := brokeredLoad(t, localMCPPolicy, nil, bindMCP)
	if err != nil {
		t.Fatal(err)
	}
	if delivers(c, "nofire-mcp") {
		t.Fatal("without a supplied set nofire-mcp reached the guest: the fixture is wrong")
	}
	for name, source := range map[string]PolicySource{
		"a set that leaves the server to the person": suppliedEgress,
		"a set that names the server's preset":       suppliedNofire,
	} {
		t.Run(name, func(t *testing.T) {
			c, out, err := brokeredLoad(t, localMCPPolicy, source, bindMCP)
			if err != nil {
				t.Fatal(err)
			}
			if delivers(c, "nofire-mcp") {
				t.Error("nofire-mcp reached the guest under a supplied set")
			}
			for _, b := range append(slices.Clone(c.Profile.Env), c.Env...) {
				if b.Name == "NOFIRE_TOKEN" {
					t.Errorf("NOFIRE_TOKEN is still bound: %+v", b)
				}
			}
			if !slices.Equal(c.routeSkipped, []string{"nofire-mcp"}) {
				t.Errorf("kept on the host %v, want nofire-mcp", c.routeSkipped)
			}
			if name == "a set that names the server's preset" &&
				!strings.Contains(out, "Not applied: the MCP server nofire of brokered, whose secret nofire-mcp stays on the host") {
				t.Errorf("output %q does not say the person's server is not applied and its secret stays", out)
			}
		})
	}
}

// Negative: with no route or MCP server of their own, a supplied set takes
// nothing from the profile, and nothing is printed about it.
func TestASuppliedSetWithholdsNothingWhenNothingIsRouted(t *testing.T) {
	c, out := brokeredRun(t, "", suppliedEgress)
	if !delivers(c, "claude-credentials") {
		t.Error("the profile's own claude-credentials binding was dropped")
	}
	if len(c.routeSkipped) != 0 || out != "" {
		t.Errorf("kept %v on the host and printed %q with nothing routed", c.routeSkipped, out)
	}
}

// githubOtherSecret routes GitHub with a secret the profile's GH_TOKEN chain
// does not name, so only the GitHub rule keeps the host's token back.
const githubOtherSecret = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: github
      preset: github-token
      credential: {secretRef: {name: github-pat}}
`

// A route that reaches GitHub keeps the host's GitHub token out of the guest
// whatever secret it names, and a supplied set does not let the token in: the
// route stays, and says what it kept as it does without the set.
func TestASuppliedSetKeepsTheGitHubTokenOnTheHost(t *testing.T) {
	ghBound := func(c *Config) bool {
		for _, b := range append(slices.Clone(c.Profile.Env), c.Env...) {
			if b.Name == "GH_TOKEN" || b.Name == "GITHUB_TOKEN" {
				return true
			}
		}
		return false
	}
	plain, _ := brokeredRun(t, githubOtherSecret, nil)
	if ghBound(plain) {
		t.Fatal("without a supplied set GH_TOKEN is bound: the fixture is wrong")
	}
	c, _ := brokeredRun(t, githubOtherSecret, suppliedEgress)
	if ghBound(c) {
		t.Error("GH_TOKEN reached the guest under a supplied set")
	}
	kept := false
	for _, w := range c.envWarnings {
		kept = kept || strings.Contains(w, "not forwarding GH_TOKEN: this sandbox reaches GitHub through route github")
	}
	if !kept || !slices.Equal(c.envWarnings, plain.envWarnings) {
		t.Errorf("warnings %q, want GH_TOKEN named as kept on the host, as without a supplied set: %q",
			c.envWarnings, plain.envWarnings)
	}
}

// A bound policy that does not load refuses the run under a supplied set, as
// it does without one: the set owns the egress, and what else the policy
// would bind, and which secrets it would keep on the host, is not known.
func TestASuppliedSetRefusesARunWhosePolicyDoesNotLoad(t *testing.T) {
	broken := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: brokered}\nspec: {egress: [not, a, map]}\n"
	for name, source := range map[string]PolicySource{"no set": nil, "a supplied set": suppliedEgress} {
		c, _, err := brokeredLoad(t, broken, source, nil)
		if err == nil || c != nil || !strings.Contains(err.Error(), "is attached to claude-code but no document of that name loads") {
			t.Fatalf("%s: Load = %v, %v, want the refusal", name, c, err)
		}
	}
}

// With BRIG_FORWARD_GITHUB_TOKEN set the token is forwarded as the person
// asked, and the run says the real token is in the guest.
func TestASuppliedSetSaysWhenTheGitHubTokenIsForwarded(t *testing.T) {
	t.Setenv("BRIG_FORWARD_GITHUB_TOKEN", "1")
	c, _ := brokeredRun(t, githubOtherSecret, suppliedEgress)
	found := false
	for _, w := range c.envWarnings {
		if strings.Contains(w, "forwarding GH_TOKEN because") && strings.Contains(w, "the real token is in the guest") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning that GH_TOKEN is forwarded; warnings %q", c.envWarnings)
	}
}
