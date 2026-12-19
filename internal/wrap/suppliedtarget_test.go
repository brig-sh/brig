package wrap

import (
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
)

// The tests here are of a supplied set over the run of a Brigfile target,
// where a policy can be the repository's and not the person's.

// The origins a caller gives the policies of a target: one a Brigfile
// declares, and one the person attached to the built-in profile on the host.
const (
	fromBrigfile   = "brigfile repo (file:.brig/repo.yaml)"
	fromAttachment = OriginAttachment + "claude-code"
)

// repoRouteAndServer is a policy as a repository could write one: a route
// that is not passthrough, to an upstream the lease's egress does not allow,
// with a secret from the person's store, and an MCP server with an upstream
// and a secret of its own.
const repoRouteAndServer = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: repo}
spec:
  routes:
    - name: forge
      upstream: https://git.example.com
      credential: {secretRef: {name: forge-token}}
      inject: {basicAuth: {username: x-access-token}}
      guest: {git: {insteadOf: ["https://git.example.com/"]}}
  mcp:
    - name: other
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: [lookup]}
`

// targetLeaseRun loads the run of the target dev of /src/a on the
// claude-code brig ships, bound to own as the caller resolved it, under
// source and hook, and returns the Config, the runtime and what Load
// printed. The profile binds each secret the fixtures name into the guest's
// environment, so a secret that is not withheld would be delivered.
func targetLeaseRun(t *testing.T, own *PolicySet, source PolicySource, hook MCPCredential,
	edit func(*profile.Profile)) (*Config, *mcpRuntime, string) {
	t.Helper()
	p, _ := mcpSession(t, "")
	p.Network = "shared"
	for env, name := range map[string]string{"FORGE": "forge-token", "OTHER": "other-mcp", "NOFIRE": "nofire-token"} {
		p.Env = append(p.Env, profile.EnvBinding{Name: env + "_TOKEN", Ref: "secrets." + name})
	}
	if edit != nil {
		edit(&p)
	}
	id := ProjectIdentity("/src/a", "dev", "", "shipped")
	tg := &Target{Name: "dev", Root: "/src/a", Brigfile: "/src/a/Brigfile", ProfileAlias: "shipped",
		ProfileSource: "builtin:claude-code"}
	buf := noteOf(t)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{}}
	c := loadMCP(t, p, Options{Identity: &id, Target: tg, Policies: own, PolicySource: source, MCPCredential: hook}, rt)
	rt.workspace = c.Workspace
	c.OpenStore = func() (creds.SecretReader, error) {
		return fakeSecretStore{"forge-token": "forge-secret-value", "other-mcp": "other-secret-value",
			"nofire-token": nofireSecret}, nil
	}
	return c, rt, buf.String()
}

// admitted approves the run of c as its gate would, and returns the subject.
func admitted(t *testing.T, c *Config) ApprovalSubject {
	t.Helper()
	s := subjectOf(t, c)
	if err := c.Admit(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// ownSet is the one policy doc as the caller resolved it from origin, or
// with no origin at all for "".
func ownSet(t *testing.T, doc, origin string) *PolicySet {
	t.Helper()
	set := &PolicySet{Docs: []policy.Policy{mustPolicy(t, doc)}}
	if origin != "" {
		set.Origins = []string{origin}
	}
	return set
}

// A repository asks for a route in its Brigfile, and the broker would reach
// the route's upstream from the host whatever the guest's egress says. Under
// a lease with egress that ask is not granted: the route and the MCP server
// with a url are in no plan and no registration, the secrets they name stay
// on the host and out of the guest, and one line names each with the policy
// it came from. A policy whose origin the caller did not give is taken for
// the repository's too.
func TestASuppliedEgressBoundsABrigfilesRoutes(t *testing.T) {
	for name, origin := range map[string]string{"a Brigfile's policy": fromBrigfile, "a policy with no origin": ""} {
		t.Run(name, func(t *testing.T) {
			c, rt, out := targetLeaseRun(t, ownSet(t, repoRouteAndServer, origin), leaseSource(leaseSet(true, false)), nil, nil)
			of := "repo"
			if origin != "" {
				of += ", from " + origin
			}
			want := "brig: lease:team@12 decides the egress of this run. Not applied: " +
				"the route forge of " + of + ", whose secret forge-token stays on the host; " +
				"the MCP server other of " + of + ", whose secret other-mcp stays on the host. " +
				"The egress of lease:team@12 bounds what a Brigfile asks the broker to reach; " +
				"a route you want under it goes in a policy of your own on this host\n"
			if out != want {
				t.Errorf("Load printed %q, want the one line %q", out, want)
			}
			if !slices.Equal(c.Policies, []string{"fleet"}) || !slices.Equal(allowedHosts(c), []string{"lease.example"}) {
				t.Errorf("policies %v and hosts %v, want the lease's alone", c.Policies, allowedHosts(c))
			}
			if len(c.routes) != 0 || len(c.planRoutes()) != 0 || len(c.mcp) != 0 || len(c.planMCP()) != 0 {
				t.Errorf("the run has routes %+v and MCP servers %+v, want none", c.planRoutes(), c.planMCP())
			}
			s := admitted(t, c)
			if len(s.Routes) != 0 || len(s.MCP) != 0 {
				t.Errorf("the approval covers routes %+v and MCP servers %+v, want none", s.Routes, s.MCP)
			}
			if b := c.planBroker(c.checkRouteStore()); b != nil {
				t.Errorf("the plan has a broker row for a run with nothing brokered: %+v", b)
			}

			set, err := c.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			servers, broker := registeredMCP(t, c)
			if rt.boots != 1 || len(broker.registered) != 0 || len(servers) != 0 {
				t.Errorf("booted %d times, registered routes %+v and MCP servers %+v, want a boot with neither",
					rt.boots, broker.registered, servers)
			}
			// Withheld, and read by nobody: the broker has no route to send
			// them on.
			if !slices.Equal(c.routeSkipped, []string{"forge-token", "other-mcp"}) || len(c.storeSecrets()) != 0 {
				t.Errorf("kept on the host %v and read by the broker %v, want both kept and none read",
					c.routeSkipped, c.storeSecrets())
			}
			env := envOf(c.execSpec(set, []string{"claude"}, false).Env)
			for secret, bound := range map[string]string{"forge-token": "FORGE_TOKEN", "other-mcp": "OTHER_TOKEN"} {
				if _, ok := env[bound]; ok || delivers(c, secret) {
					t.Errorf("the guest got %s, the secret of what is not applied", secret)
				}
			}
			for _, v := range env {
				if strings.Contains(v.Value, "forge-secret-value") || strings.Contains(v.Value, "other-secret-value") {
					t.Errorf("a secret reached the guest's environment in %s", v.Name)
				}
			}
		})
	}
}

// Two runs keep the route the first loses. A lease with no egress bounds
// nothing, so a Brigfile's route applies under it as with no lease. And a
// policy the person attached on the host is theirs: its route stays under a
// lease with egress, registered with their secret on the host.
func TestASuppliedSetTakesNoRouteItDoesNotBound(t *testing.T) {
	var runs []MCPCredentialRun
	for name, tc := range map[string]struct {
		origin string
		lease  *PolicySet
		hook   MCPCredential
		from   string
	}{
		"a Brigfile's route under a lease with no egress": {fromBrigfile, leaseSet(false, true), buildsCredential(&runs), fromBrigfile},
		"the person's route under a lease with egress":    {fromAttachment, leaseSet(true, false), nil, fromAttachment},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, out := targetLeaseRun(t, ownSet(t, repoRouteAndServer, tc.origin), leaseSource(tc.lease), tc.hook, nil)
			if strings.Contains(out, "Not applied") || strings.Contains(out, "forge") {
				t.Errorf("Load printed %q, and nothing of the policy is taken out", out)
			}
			if got := c.planRoutes(); len(got) != 1 || got[0].Name != "forge" || got[0].Policy != tc.from ||
				!slices.Equal(got[0].Secrets, []string{"forge-token"}) {
				t.Fatalf("the plan's routes are %+v, want forge from %s", got, tc.from)
			}
			admitted(t, c)
			servers, broker := registeredMCP(t, c)
			if len(broker.registered) != 1 || len(broker.registered[0].Routes) != 1 ||
				broker.registered[0].Routes[0].Route.Name != "forge" {
				t.Fatalf("routes registered %+v, want forge", broker.registered)
			}
			if _, ok := servers["other"]; !ok {
				t.Errorf("MCP servers registered %+v, want the policy's own server other", servers)
			}
			// Kept on the host by the route itself, and read by the broker.
			if delivers(c, "forge-token") || !slices.Contains(c.storeSecrets(), "forge-token") {
				t.Errorf("forge-token is delivered, or not read by the broker: %v", c.storeSecrets())
			}
		})
	}
}

// A Brigfile's route to GitHub keeps the host's GitHub token out of the
// guest whatever secret it names. Under a lease with egress the route is not
// applied, and the token still does not reach the guest: the lease that
// bounds the repository's route is not how the real token gets in.
func TestASuppliedEgressKeepsTheGitHubTokenOutWithABrigfilesRoute(t *testing.T) {
	t.Setenv("GH_TOKEN", "ambient-gh-token-value")
	ghBound := func(p *profile.Profile) {
		p.Env = append(p.Env, profile.EnvBinding{Name: "GH_TOKEN", Ref: "env.GH_TOKEN"})
	}
	bound := func(c *Config) bool {
		return slices.ContainsFunc(append(slices.Clone(c.Profile.Env), c.Env...), func(b profile.EnvBinding) bool {
			return b.Name == "GH_TOKEN"
		})
	}
	plain, _, _ := targetLeaseRun(t, &PolicySet{}, nil, nil, ghBound)
	if !bound(plain) {
		t.Fatal("with no policy GH_TOKEN is not bound: the fixture is wrong")
	}
	c, _, out := targetLeaseRun(t, ownSet(t, githubOtherSecret, fromBrigfile), leaseSource(leaseSet(true, false)), nil, ghBound)
	if !strings.Contains(out, "the route github of brokered, from "+fromBrigfile+", whose secret github-pat stays on the host") {
		t.Errorf("Load printed %q, want the route named as not applied", out)
	}
	if bound(c) {
		t.Error("GH_TOKEN reached the guest though the Brigfile's GitHub route is not applied")
	}
	want := "not forwarding GH_TOKEN: route github keeps the token on the host, and it stays there though the route is not applied"
	if !slices.Contains(c.envWarnings, want) {
		t.Errorf("warnings %q, want %q", c.envWarnings, want)
	}
}
