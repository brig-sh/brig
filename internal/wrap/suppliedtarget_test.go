package wrap

import (
	"context"
	"encoding/json"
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
// with a secret from the person's store, and an MCP server. A Brigfile can
// declare a server through a preset alone (refuseMCPWithoutPreset in
// internal/brigfile), so the server is the nofire preset, with every tool
// allowed and a secret from the person's store: it names no url.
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
    - name: nofire
      preset: nofire
      credential: {secretRef: {name: nofire-token}}
      tools: {allow: ["*"]}
`

// ownRouteAndServer is a policy only the person can write, attached on the
// host: the route of repoRouteAndServer, and an MCP server with an upstream
// and a secret of its own, which is not the lease's preset and so stays
// beside the lease's server.
const ownRouteAndServer = `apiVersion: brig.sh/v1alpha1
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
	return targetLeaseLoad(t, targetLeaseHost(t, edit), own, source, hook)
}

// targetLeaseHost is a host of its own for targetLeaseLoad, and the profile
// its runs boot.
func targetLeaseHost(t *testing.T, edit func(*profile.Profile)) profile.Profile {
	t.Helper()
	p, _ := mcpSession(t, "")
	p.Network = "shared"
	for env, name := range map[string]string{"FORGE": "forge-token", "OTHER": "other-mcp", "NOFIRE": "nofire-token"} {
		p.Env = append(p.Env, profile.EnvBinding{Name: env + "_TOKEN", Ref: "secrets." + name})
	}
	if edit != nil {
		edit(&p)
	}
	return p
}

// targetLeaseLoad loads one run of the target on the host p was made for.
// Two loads on one host are two runs of the same session.
func targetLeaseLoad(t *testing.T, p profile.Profile, own *PolicySet, source PolicySource,
	hook MCPCredential) (*Config, *mcpRuntime, string) {
	t.Helper()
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
// are in no plan and no registration, the secrets they name stay on the host
// and out of the guest, and one line names each with the policy it came
// from. The server is a preset server, the only kind a Brigfile can hold,
// and the broker would reach the preset's upstream from the host as it would
// the route's. A policy whose origin the caller did not give is taken for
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
				"the MCP server nofire of " + of + ", whose secret nofire-token stays on the host. " +
				"The egress of lease:team@12 bounds what a Brigfile asks the broker to reach; " +
				"a route or an MCP server you want under it goes in a policy of your own on this host\n"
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
			if !slices.Equal(c.routeSkipped, []string{"forge-token", "nofire-token"}) || len(c.storeSecrets()) != 0 {
				t.Errorf("kept on the host %v and read by the broker %v, want both kept and none read",
					c.routeSkipped, c.storeSecrets())
			}
			env := envOf(c.execSpec(set, []string{"claude"}, false).Env)
			for secret, bound := range map[string]string{"forge-token": "FORGE_TOKEN", "nofire-token": "NOFIRE_TOKEN"} {
				if _, ok := env[bound]; ok || delivers(c, secret) {
					t.Errorf("the guest got %s, the secret of what is not applied", secret)
				}
			}
			for _, v := range env {
				if strings.Contains(v.Value, "forge-secret-value") || strings.Contains(v.Value, nofireSecret) {
					t.Errorf("a secret reached the guest's environment in %s", v.Name)
				}
			}
		})
	}
}

// Two runs keep the route the first loses, and the MCP server with it. A
// lease with no egress bounds nothing, so a Brigfile's route and its server
// apply under it as with no lease. And a policy the person attached on the
// host is theirs: its route and its server stay under a lease with egress,
// registered with their secrets on the host.
func TestASuppliedSetTakesNoRouteItDoesNotBound(t *testing.T) {
	for name, tc := range map[string]struct {
		origin string
		lease  *PolicySet
		hook   MCPCredential
		from   string
	}{
		"a Brigfile's route under a lease with no egress": {fromBrigfile, leaseSet(false, false), nil, fromBrigfile},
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
			if sv, ok := servers["nofire"]; !ok || len(servers) != 1 || sv.Policy != "repo" || sv.Server.Credential == nil ||
				sv.Server.Credential.SecretRef.Name != "nofire-token" || !slices.Equal(sv.Server.Tools.Allow, []string{"*"}) {
				t.Errorf("MCP servers registered %+v, want the policy's own server nofire, with its secret and its tools", servers)
			}
			// Kept on the host by the route itself, and read by the broker.
			if delivers(c, "forge-token") || !slices.Contains(c.storeSecrets(), "forge-token") {
				t.Errorf("forge-token is delivered, or not read by the broker: %v", c.storeSecrets())
			}
		})
	}
}

// repoNofire is the MCP server a repository can ask for in its Brigfile: the
// nofire preset with every tool allowed. It names no credential, so the
// build's hook would serve it with the person's own login, and no url, since
// the preset sets one when it is expanded.
const repoNofire = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: repo}
spec:
  mcp:
    - name: nofire
      preset: nofire
      tools: {allow: ["*"]}
`

// A repository asks for the nofire preset with every tool in its Brigfile.
// The broker would reach the preset's upstream from the host, with the
// person's own login, whatever the lease's egress says of that host. Under a
// lease with egress and no server of its own that ask is not granted: the
// server is in no plan and no approval, the build is not asked for a
// credential for it, nothing registers it with the broker, the guest gets no
// MCP token, and one line names the server and the policy it came from.
func TestASuppliedEgressLeavesOutABrigfilesPresetServer(t *testing.T) {
	for name, origin := range map[string]string{"a Brigfile's policy": fromBrigfile, "a policy with no origin": ""} {
		t.Run(name, func(t *testing.T) {
			var runs []MCPCredentialRun
			c, rt, out := targetLeaseRun(t, ownSet(t, repoNofire, origin), leaseSource(leaseSet(true, false)),
				buildsCredential(&runs), nil)
			of := "repo"
			if origin != "" {
				of += ", from " + origin
			}
			want := "brig: lease:team@12 decides the egress of this run. Not applied: the MCP server nofire of " + of + ". " +
				"The egress of lease:team@12 bounds what a Brigfile asks the broker to reach; " +
				"an MCP server you want under it goes in a policy of your own on this host\n"
			if out != want {
				t.Errorf("Load printed %q, want the one line %q", out, want)
			}
			if len(runs) != 0 {
				t.Errorf("the build was asked for a credential for %+v, want it asked for nothing", runs)
			}
			if len(c.mcp) != 0 || len(c.mcpUnserved) != 0 || len(c.planMCP()) != 0 || c.MCPConfig() != "" ||
				slices.Contains(c.services, mcpKind) {
				t.Errorf("the run has MCP servers %+v, the MCP configuration %q and the services %v, want none",
					c.planMCP(), c.MCPConfig(), c.services)
			}
			if !slices.Equal(c.Policies, []string{"fleet"}) || !slices.Equal(allowedHosts(c), []string{"lease.example"}) {
				t.Errorf("policies %v and hosts %v, want the lease's alone", c.Policies, allowedHosts(c))
			}
			if s := admitted(t, c); len(s.MCP) != 0 {
				t.Errorf("the approval covers MCP servers %+v, want none", s.MCP)
			}
			set, err := c.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			servers, broker := registeredMCP(t, c)
			if rt.boots != 1 || len(servers) != 0 || len(broker.mcpRegistered) != 0 || len(broker.mcpMinted) != 0 {
				t.Errorf("booted %d times, registered %+v and minted %+v, want a boot with no MCP server and no token",
					rt.boots, broker.mcpRegistered, broker.mcpMinted)
			}
			if _, ok := envOf(c.execSpec(set, []string{"claude"}, false).Env)[mcpTokenVar]; ok {
				t.Errorf("the guest got %s for a server that is not applied", mcpTokenVar)
			}
			if body, ok := rt.guestFiles[GuestMCPConfigPath]; ok {
				t.Errorf("the guest has an MCP configuration, %s, and the run has no server", body)
			}
		})
	}
}

// The runs beside it keep the server. A lease with no egress bounds nothing
// a Brigfile asks for, so the repository's server applies under it as with
// no lease, served with the credential the build has for a server of the
// person's. And the same server in a policy the person attached on the host
// is theirs: it stays under a lease with egress.
func TestASuppliedSetTakesNoServerItDoesNotBound(t *testing.T) {
	for name, tc := range map[string]struct {
		origin string
		lease  *PolicySet
	}{
		"a Brigfile's server under a lease with no egress": {fromBrigfile, leaseSet(false, false)},
		"the person's server under a lease with egress":    {fromAttachment, leaseSet(true, false)},
	} {
		t.Run(name, func(t *testing.T) {
			var runs []MCPCredentialRun
			c, _, out := targetLeaseRun(t, ownSet(t, repoNofire, tc.origin), leaseSource(tc.lease), buildsCredential(&runs), nil)
			if strings.Contains(out, "Not applied") || strings.Contains(out, "nofire") {
				t.Errorf("Load printed %q, and nothing of the policy is taken out", out)
			}
			if len(runs) != 1 || len(runs[0].Servers) != 1 || runs[0].Servers[0].Name != "nofire" || runs[0].Servers[0].Supplied {
				t.Errorf("the build was asked about %+v, want the one server, as one that is not the lease's", runs)
			}
			if got := c.planMCP(); len(got) != 1 || got[0].Name != "nofire" || got[0].Policy != tc.origin ||
				!slices.Equal(got[0].Tools, []string{"*"}) || got[0].Deployment != "" {
				t.Fatalf("the plan's MCP servers are %+v, want nofire from %s", got, tc.origin)
			}
			admitted(t, c)
			servers, broker := registeredMCP(t, c)
			if sv, ok := servers["nofire"]; !ok || len(servers) != 1 || sv.Policy != "repo" || sv.Source == nil ||
				!slices.Equal(sv.Server.Tools.Allow, []string{"*"}) {
				t.Errorf("MCP servers registered %+v, want the policy's own server with the build's credential", servers)
			}
			if len(broker.mcpMinted) != 1 {
				t.Errorf("minted %+v, want one MCP token", broker.mcpMinted)
			}
		})
	}
}

// A lease with no egress takes one thing from a Brigfile: the preset it names
// itself. The repository's route applies as with no lease, and its nofire
// server gives way to the lease's, with the lease's tools, as a server of the
// person's does. The secret the repository's server names stays on the host.
func TestASuppliedPresetTakesABrigfilesServerOfThatPreset(t *testing.T) {
	var runs []MCPCredentialRun
	c, _, out := targetLeaseRun(t, ownSet(t, repoRouteAndServer, fromBrigfile), leaseSource(leaseSet(false, true)),
		buildsCredential(&runs), nil)
	want := "brig: lease:team@12 decides the nofire MCP server of this run, and your policies apply for the rest: repo. " +
		"Not applied: the MCP server nofire of repo, whose secret nofire-token stays on the host " +
		"(the name nofire is taken by lease:team@12)\n"
	if out != want {
		t.Errorf("Load printed %q, want the one line %q", out, want)
	}
	if got := c.planRoutes(); len(got) != 1 || got[0].Name != "forge" || got[0].Policy != fromBrigfile {
		t.Errorf("the plan's routes are %+v, want the Brigfile's route forge", got)
	}
	admitted(t, c)
	servers, _ := registeredMCP(t, c)
	if sv, ok := servers["nofire"]; !ok || len(servers) != 1 || sv.Policy != "fleet" || sv.Server.Credential != nil ||
		!slices.Equal(sv.Server.Tools.Allow, leaseTools) {
		t.Errorf("MCP servers registered %+v, want the lease's server alone, with the lease's tools", servers)
	}
	if delivers(c, "nofire-token") || !slices.Contains(c.routeSkipped, "nofire-token") || slices.Contains(c.storeSecrets(), "nofire-token") {
		t.Errorf("nofire-token is delivered, not kept on the host, or read by the broker: kept %v, read %v",
			c.routeSkipped, c.storeSecrets())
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

// unreachable is a build's hook whose deployment does not answer: it has no
// credential for the lease's server, and says why.
func unreachable(context.Context, MCPCredentialRun) (MCPCredentials, error) {
	return MCPCredentials{Unserved: map[string]string{"nofire": "https://lease.example could not be reached"}}, nil
}

// An approval covers what the lease declares, not what a deployment could
// serve at the moment of the run. A target approved with the lease's server
// served has the same digest while the deployment is unreachable, so nothing
// is asked again. That run gets less than was approved: the server is not
// registered with the broker, is not in the guest's MCP configuration, and
// the guest gets no MCP token. Its posture and the agent's arguments are the
// approved ones.
func TestAnApprovalHoldsWhileTheSuppliedServerIsUnserved(t *testing.T) {
	var runs []MCPCredentialRun
	lease := leaseSource(leaseSet(true, true))
	host := targetLeaseHost(t, nil)
	served, _, _ := targetLeaseLoad(t, host, ownSet(t, ownRouteAndServer, fromAttachment), lease, buildsCredential(&runs))
	was := subjectOf(t, served)
	if len(was.MCP) != 2 || was.MCP[0].Name != "nofire" || was.MCP[0].Policy != "lease:team@12" ||
		!slices.Equal(was.MCP[0].Tools, leaseTools) {
		t.Fatalf("the approval of the served run covers %+v, want the lease's server with its tools", was.MCP)
	}
	if err := Approve(served.VMName, was); err != nil {
		t.Fatal(err)
	}

	c, rt, out := targetLeaseLoad(t, host, ownSet(t, ownRouteAndServer, fromAttachment), lease, unreachable)
	if !strings.Contains(out, "the MCP server nofire of lease:team@12 is not applied: https://lease.example could not be reached") {
		t.Errorf("Load printed %q, want the server named as not applied, with why", out)
	}
	now := subjectOf(t, c)
	if ApprovalDigest(now) != ApprovalDigest(was) {
		t.Fatalf("the digest changed with the deployment unreachable:\n%s", strings.Join(ApprovalChanges(was, now), "\n"))
	}
	if stored, ok := Approved(c.VMName); !ok || stored.Digest != ApprovalDigest(now) {
		t.Errorf("the stored approval %+v does not cover the run in the outage", stored)
	}
	if c.MCPConfig() != served.MCPConfig() || c.Network != served.Network {
		t.Errorf("MCP configuration %q on a %s network, and the served run has %q on %s",
			c.MCPConfig(), c.Network, served.MCPConfig(), served.Network)
	}

	if err := c.Admit(now); err != nil {
		t.Fatal(err)
	}
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	servers, _ := registeredMCP(t, c)
	if _, ok := servers["nofire"]; ok || len(servers) != 1 || rt.boots != 1 {
		t.Errorf("booted %d times and registered %+v, want the person's server other alone", rt.boots, servers)
	}
	if body := rt.guestFiles[GuestMCPConfigPath]; strings.Contains(body, "nofire") || !strings.Contains(body, `"other"`) {
		t.Errorf("%s holds %s, want the person's server and not the lease's", GuestMCPConfigPath, body)
	}
	for _, m := range c.planMCP() {
		if m.Name == "nofire" {
			t.Errorf("the plan shows the unserved server as one the run serves: %+v", m)
		}
	}
	if _, ok := envOf(c.execSpec(set, []string{"claude"}, false).Env)[mcpTokenVar]; !ok {
		t.Errorf("the guest got no %s for the server that is served", mcpTokenVar)
	}

	// With the lease's server the only one, the run has no server at all,
	// and still the approved digest.
	host = targetLeaseHost(t, nil)
	alone, _, _ := targetLeaseLoad(t, host, &PolicySet{}, lease, buildsCredential(&runs))
	c, rt, _ = targetLeaseLoad(t, host, &PolicySet{}, lease, unreachable)
	now = subjectOf(t, c)
	if ApprovalDigest(now) != ApprovalDigest(subjectOf(t, alone)) {
		t.Fatalf("the digest changed with the deployment unreachable:\n%s",
			strings.Join(ApprovalChanges(subjectOf(t, alone), now), "\n"))
	}
	if err := c.Admit(now); err != nil {
		t.Fatal(err)
	}
	if servers, broker := registeredMCP(t, c); len(servers) != 0 || len(broker.mcpMinted) != 0 || rt.boots != 1 {
		t.Errorf("booted %d times, registered %+v and minted %+v, want no MCP server and no token",
			rt.boots, servers, broker.mcpMinted)
	}
	if body := rt.guestFiles[GuestMCPConfigPath]; body != `{"mcpServers":{}}` {
		t.Errorf("%s holds %q, want a configuration that names no server", GuestMCPConfigPath, body)
	}
}

// The other direction still asks. A lease whose document adds a tool, or
// adds the server where it had none, is a new approval, named, and that
// holds while the server is unserved too: an outage does not approve what
// the organization changed in the meantime.
func TestAnApprovalAsksAgainWhenTheSuppliedSetDeclaresMore(t *testing.T) {
	var runs []MCPCredentialRun
	host := targetLeaseHost(t, nil)
	subject := func(set *PolicySet, hook MCPCredential) ApprovalSubject {
		c, _, _ := targetLeaseLoad(t, host, &PolicySet{}, leaseSource(set), hook)
		return subjectOf(t, c)
	}
	wider := leaseSet(true, true)
	wider.Docs[0].Spec.MCP[0].Tools.Allow = append(wider.Docs[0].Spec.MCP[0].Tools.Allow, "nofire_delete_cluster")
	was := subject(leaseSet(true, true), buildsCredential(&runs))
	for name, hook := range map[string]MCPCredential{"served": buildsCredential(&runs), "unserved": unreachable} {
		t.Run(name, func(t *testing.T) {
			approvalChangeNamed(t, was, subject(wider, hook),
				"mcp nofire allows tools nofire_search_entities, nofire_list_clusters, nofire_delete_cluster, "+
					"and allowed tools nofire_search_entities, nofire_list_clusters")
			approvalChangeNamed(t, subject(leaseSet(true, false), nil), subject(leaseSet(true, true), hook), "mcp nofire is new")
		})
	}
}

// leaseSetOf is leaseSet as a host enrolled with deployment hands it out:
// the same origin and the same document, and the deployment of the host
// record the lease was verified against.
func leaseSetOf(deployment string, egress, mcp bool) *PolicySet {
	set := leaseSet(egress, mcp)
	set.Deployment = deployment
	return set
}

// An approval of a target names the deployment the lease's server signs in
// at. Two deployments can publish the same scope, revision and document, and
// the person's sign-in is spent at the one the host is enrolled with. A
// target approved under the first is not covered under the second: the
// digest is another one, and the change is named. Nothing else of the
// subject moves, which is why the deployment has to be in it.
//
// The deployment is the set's own word, known offline. So the digest is the
// same while the first deployment is unreachable, and an outage of the
// second does not hide that the host changed hands.
func TestAnApprovalAsksAgainWhenTheSuppliedServerSignsInAtAnotherDeployment(t *testing.T) {
	const a, b = "https://a.example", "https://b.example"
	var runs []MCPCredentialRun
	host := targetLeaseHost(t, nil)
	load := func(deployment string, hook MCPCredential) (*Config, ApprovalSubject) {
		c, _, _ := targetLeaseLoad(t, host, &PolicySet{}, leaseSource(leaseSetOf(deployment, true, true)), hook)
		return c, subjectOf(t, c)
	}
	approved, was := load(a, buildsCredential(&runs))
	if len(was.MCP) != 1 || was.MCP[0].Name != "nofire" || was.MCP[0].Deployment != a {
		t.Errorf("the approval covers %+v, want the lease's server signing in at %s", was.MCP, a)
	}
	if err := Approve(approved.VMName, was); err != nil {
		t.Fatal(err)
	}

	// The outage of the deployment the target was approved under.
	c, now := load(a, unreachable)
	if ApprovalDigest(now) != ApprovalDigest(was) {
		t.Fatalf("the digest changed with the deployment unreachable:\n%s", strings.Join(ApprovalChanges(was, now), "\n"))
	}
	if stored, ok := Approved(c.VMName); !ok || stored.Digest != ApprovalDigest(now) {
		t.Errorf("the stored approval %+v does not cover the run in the outage", stored)
	}

	for name, hook := range map[string]MCPCredential{"served": buildsCredential(&runs), "unserved": unreachable} {
		t.Run(name, func(t *testing.T) {
			c, now := load(b, hook)
			if stored, ok := Approved(c.VMName); !ok || stored.Digest == ApprovalDigest(now) {
				t.Fatalf("the approval given under %s covers the run under %s", a, b)
			}
			approvalChangeNamed(t, was, now, "mcp nofire signs in at "+b+", and signed in at "+a)
			// The lease is the same one by everything else an approval
			// holds: its origin and the hash of its document.
			if !slices.Equal(now.Policies, was.Policies) {
				t.Errorf("the policies are %+v under %s and %+v under %s: the fixture changed more than the deployment",
					now.Policies, b, was.Policies, a)
			}
			if got := ApprovalChanges(was, now); len(got) != 1 {
				t.Errorf("the changes are %q, want the deployment alone", got)
			}
		})
	}

	// A lease with no server spends no sign-in anywhere, so its approval
	// names no deployment and holds across a re-enrollment.
	egressOnly := func(deployment string) ApprovalSubject {
		c, _, _ := targetLeaseLoad(t, host, &PolicySet{}, leaseSource(leaseSetOf(deployment, true, false)), nil)
		return subjectOf(t, c)
	}
	if ApprovalDigest(egressOnly(a)) != ApprovalDigest(egressOnly(b)) {
		t.Error("an egress-only lease has another digest under another deployment, and no server of it signs in")
	}
}

// The deployment is covered for the servers of the set alone. A server of
// the person's, beside the lease's, carries none, so its part of an approval
// is what it was. And a set that names no deployment adds no key to the
// subject: an approval given before approvals covered the deployment reads
// as one that named none, and is asked again once under a set that names one.
func TestOnlyTheSuppliedServerCarriesTheDeployment(t *testing.T) {
	var runs []MCPCredentialRun
	host := targetLeaseHost(t, nil)
	c, _, _ := targetLeaseLoad(t, host, ownSet(t, ownRouteAndServer, fromAttachment),
		leaseSource(leaseSetOf("https://a.example", true, true)), buildsCredential(&runs))
	named := subjectOf(t, c)
	for _, m := range named.MCP {
		if want := map[string]string{"nofire": "https://a.example", "other": ""}[m.Name]; m.Deployment != want {
			t.Errorf("the server %s signs in at %q in the approval, want %q", m.Name, m.Deployment, want)
		}
	}
	for _, m := range c.planMCP() {
		if m.Name == "other" && strings.Contains(mcpText(m), "signing in at") {
			t.Errorf("the row of the person's server names a deployment: %s", mcpText(m))
		}
		if m.Name == "nofire" && !strings.HasSuffix(mcpText(m), ", from lease:team@12, signing in at https://a.example") {
			t.Errorf("the row of the lease's server is %q, want it to end with the deployment", mcpText(m))
		}
	}

	c, _, _ = targetLeaseLoad(t, host, ownSet(t, ownRouteAndServer, fromAttachment),
		leaseSource(leaseSet(true, true)), buildsCredential(&runs))
	before := subjectOf(t, c)
	if blob, err := json.Marshal(before.MCP); err != nil || strings.Contains(string(blob), "deployment") {
		t.Errorf("the subject of a set that names no deployment encodes as %s (%v), want no deployment key", blob, err)
	}
	approvalChangeNamed(t, before, named, "mcp nofire signs in at https://a.example, and signed in at no named deployment")
}
