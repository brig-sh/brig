package wrap

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
// host lease does.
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

// A secret the person keeps on the host behind a route stays there when a
// supplied set replaces their policies: the set drops the route, and the
// guest gets neither the route nor the secret.
func TestASuppliedSetKeepsRoutedSecretsOnTheHost(t *testing.T) {
	c, _ := brokeredRun(t, claudeAndGitHub, nil)
	for _, name := range []string{"claude-credentials", "gh-token"} {
		if delivers(c, name) {
			t.Fatalf("without a supplied set %s reached the guest: the fixture is wrong", name)
		}
	}

	c, out := brokeredRun(t, claudeAndGitHub, suppliedEgress)
	if !slices.Equal(c.Policies, []string{"supplied"}) {
		t.Fatalf("policies = %v, want the supplied set alone", c.Policies)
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
	if len(c.routeSkipped) != 0 {
		t.Errorf("routeSkipped = %v: no route of this run reads them", c.routeSkipped)
	}
	want := "kept on the host, and not given to the agent, because the policies that route them are not applied: " +
		"claude-credentials, gh-token"
	if !strings.Contains(out, want) {
		t.Errorf("output %q does not say %q", out, want)
	}
}

// The same holds for the secret an MCP server's credential names.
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
	c, out, err := brokeredLoad(t, localMCPPolicy, suppliedEgress, bindMCP)
	if err != nil {
		t.Fatal(err)
	}
	if delivers(c, "nofire-mcp") {
		t.Error("nofire-mcp reached the guest under a supplied set")
	}
	if !strings.Contains(out, "not applied: nofire-mcp") {
		t.Errorf("output %q does not name nofire-mcp as kept on the host", out)
	}
}

// Negative: with no route or MCP server of their own, a supplied set takes
// nothing from the profile, and nothing is printed about it.
func TestASuppliedSetWithholdsNothingWhenNothingIsRouted(t *testing.T) {
	c, out := brokeredRun(t, "", suppliedEgress)
	if !delivers(c, "claude-credentials") {
		t.Error("the profile's own claude-credentials binding was dropped")
	}
	if strings.Contains(out, "kept on the host") {
		t.Errorf("printed %q with nothing routed", out)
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
// whatever secret it names, and a supplied set that drops the route does not
// let the token in.
func TestASuppliedSetKeepsTheGitHubTokenOnTheHost(t *testing.T) {
	ghBound := func(c *Config) bool {
		for _, b := range append(slices.Clone(c.Profile.Env), c.Env...) {
			if b.Name == "GH_TOKEN" || b.Name == "GITHUB_TOKEN" {
				return true
			}
		}
		return false
	}
	c, _ := brokeredRun(t, githubOtherSecret, nil)
	if ghBound(c) {
		t.Fatal("without a supplied set GH_TOKEN is bound: the fixture is wrong")
	}
	c, out := brokeredRun(t, githubOtherSecret, suppliedEgress)
	if ghBound(c) {
		t.Error("GH_TOKEN reached the guest under a supplied set")
	}
	if !strings.Contains(out, "GH_TOKEN") {
		t.Errorf("output %q does not name GH_TOKEN as kept on the host", out)
	}
}

// A bound policy that does not load refuses the run under a supplied set, as
// it does without one: brig cannot tell which secrets it keeps on the host.
func TestASuppliedSetRefusesARunWhosePolicyDoesNotLoad(t *testing.T) {
	broken := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: brokered}\nspec: {egress: [not, a, map]}\n"
	_, _, err := brokeredLoad(t, broken, suppliedEgress, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot tell which secrets it keeps on the host") {
		t.Fatalf("Load error = %v, want the refusal", err)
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
