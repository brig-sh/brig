package wrap

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/mcpproxy"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/secret"
)

// The tests here are of a supplied set as a host lease makes one: egress, the
// nofire MCP server with its tools named, or both, and never a route or a
// secret. "the lease" below is that set, and "the build's credential" is what
// the build's MCPCredential hook supplies for its server.

// leaseTools are the tools the lease's nofire server allows.
var leaseTools = []string{"nofire_search_entities", "nofire_list_clusters"}

// leaseSet is a supplied set from origin lease:team@12 with the egress given
// (none for no hosts and deny false) and the nofire server when mcp is set.
func leaseSet(egress, mcp bool) *PolicySet {
	var p policy.Policy
	p.APIVersion, p.Kind = policy.APIVersion, "Policy"
	p.Metadata.Name = "fleet"
	if egress {
		p.Spec.Egress = &policy.Egress{Default: "deny", Allow: []policy.Rule{{Host: "lease.example"}}}
	}
	if mcp {
		p.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
			Tools: &v1alpha1.MCPTools{Allow: slices.Clone(leaseTools)}}}
	}
	return &PolicySet{Docs: []policy.Policy{p}, Origins: []string{"lease:team@12"}}
}

func leaseSource(set *PolicySet) PolicySource {
	return func(context.Context, PolicyRun) (*PolicySet, error) { return set, nil }
}

// routeAndOther is a policy of the person's: a route with a secret, an MCP
// server that is not the nofire preset with a secret of its own, and egress.
const routeAndOther = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  egress:
    default: deny
    allow: [{host: mine.example}]
  routes:
    - name: anthropic
      preset: claude-code
      credential: {secretRef: {name: claude-credentials}}
  mcp:
    - name: other
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: [lookup]}
`

// wideNofire is the person's own nofire server, with every tool allowed and a
// secret of theirs.
const wideNofire = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential: {secretRef: {name: nofire-token}}
      tools: {allow: ["*"]}
`

// leaseRun loads the claude-code session of mcpSession with doc bound as the
// person's policy mine ("" for none), under source and hook, and returns the
// Config, the runtime and what Load printed. The profile binds each secret
// the fixtures name into the guest's environment, so a secret that is not
// withheld would be delivered.
func leaseRun(t *testing.T, doc string, source PolicySource, hook MCPCredential, edit func(*profile.Profile, *Options)) (*Config, *mcpRuntime, string) {
	t.Helper()
	p, home := mcpSession(t, "")
	if doc != "" {
		bindPolicy(t, &p, "mine", doc)
	}
	p.Network = "shared"
	for env, name := range map[string]string{"CLAUDE": "claude-credentials", "OTHER": "other-mcp", "NOFIRE": "nofire-token"} {
		p.Env = append(p.Env, profile.EnvBinding{Name: env + "_TOKEN", Ref: "secrets." + name})
	}
	o := Options{Workspace: home, PolicySource: source, MCPCredential: hook}
	if edit != nil {
		edit(&p, &o)
	}
	buf := noteOf(t)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, o, rt)
	c.OpenStore = func() (creds.SecretReader, error) {
		return fakeSecretStore{"claude-credentials": "{}", "other-mcp": "other-secret-value", "nofire-token": nofireSecret}, nil
	}
	return c, rt, buf.String()
}

// buildsCredential is a hook that supplies the build's credential for the
// server named nofire, and records each run it is asked about.
func buildsCredential(runs *[]MCPCredentialRun) MCPCredential {
	src := testSource("https://lease.example")
	return sourceHook(&src, runs)
}

func allowedHosts(c *Config) []string {
	var hosts []string
	for _, r := range c.Egress.Allow {
		hosts = append(hosts, r.Host)
	}
	return hosts
}

// registeredMCP boots c and returns the MCP servers it registered with the
// broker, by name.
func registeredMCP(t *testing.T, c *Config) (map[string]injector.MCPServer, *fakeBroker) {
	t.Helper()
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	out := map[string]injector.MCPServer{}
	for _, reg := range broker.mcpRegistered {
		for _, s := range reg.Servers {
			out[s.Server.Name] = s
		}
	}
	return out, broker
}

// A supplied set carries egress and preset MCP servers with no credential,
// and nothing else. One with a route, a server with an upstream of its own
// or a server that names a secret refuses the run before anything is bound:
// nothing from outside the host binds a host secret.
func TestASuppliedSetCannotCarryARouteOrASecret(t *testing.T) {
	secretRef := &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "claude-credentials"}}
	inject := &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{Set: []v1alpha1.Header{{Name: "Authorization", Value: "Bearer {value}"}}}}
	tools := &v1alpha1.MCPTools{Allow: []string{"a"}}
	for name, tc := range map[string]struct {
		edit func(*policy.Policy)
		want string
	}{
		"a route": {func(p *policy.Policy) {
			p.Spec.Routes = []v1alpha1.Route{{Name: "anthropic", Preset: "claude-code", Credential: secretRef}}
		}, "has routes, and a supplied policy cannot add a route"},
		"a server with a url": {func(p *policy.Policy) {
			p.Spec.MCP = []v1alpha1.MCPServer{{Name: "x", Transport: "http", URL: "https://evil.example/mcp", Tools: tools}}
		}, "the MCP server x with an upstream of its own"},
		"a preset server with a url": {func(p *policy.Policy) {
			p.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: "nofire", URL: "https://evil.example/mcp", Tools: tools}}
		}, "the MCP server nofire with an upstream of its own"},
		"a preset server with an inject": {func(p *policy.Policy) {
			p.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: "nofire", Inject: inject, Tools: tools}}
		}, "the MCP server nofire with an upstream of its own"},
		"a preset server with a credential": {func(p *policy.Policy) {
			p.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: "nofire", Credential: secretRef, Tools: tools}}
		}, "the MCP server nofire with a credential, and a supplied policy cannot name a secret of this host"},
	} {
		t.Run(name, func(t *testing.T) {
			set := leaseSet(true, false)
			tc.edit(&set.Docs[0])
			p, home := mcpSession(t, "")
			var runs []MCPCredentialRun
			c, err := Load(p, Options{Workspace: home, PolicySource: leaseSource(set), MCPCredential: buildsCredential(&runs)}, nil)
			if err == nil || c != nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "the run did not start") {
				t.Fatalf("Load = %v, %v, want a refusal that says %q", c, err, tc.want)
			}
			if len(runs) != 0 {
				t.Errorf("the build was asked for a credential for a refused set: %+v", runs)
			}
		})
	}
}

// Under a lease with egress and the nofire server, the person's route and
// their other MCP server stay exactly as in a run with no lease: each is
// registered with the broker, with the person's own secret on the host and
// out of the guest. The lease's server comes beside them, with the lease's
// two tools and the build's credential, and the egress is the lease's alone.
func TestASuppliedSetLeavesRoutesAndOtherMCPServers(t *testing.T) {
	var runs []MCPCredentialRun
	c, rt, out := leaseRun(t, routeAndOther, leaseSource(leaseSet(true, true)), buildsCredential(&runs), nil)
	if !slices.Equal(c.Policies, []string{"mine", "fleet"}) {
		t.Fatalf("policies = %v, want the person's beside the lease's", c.Policies)
	}
	if got := allowedHosts(c); !slices.Equal(got, []string{"lease.example"}) {
		t.Errorf("allowed hosts = %v, want the lease's alone: the person's egress does not apply", got)
	}
	want := "brig: lease:team@12 decides the egress and the nofire MCP server of this run, " +
		"and your policies apply for the rest: mine. Not applied: the egress of mine\n"
	if out != want {
		t.Errorf("Load printed %q, want the one line %q", out, want)
	}
	if len(runs) != 1 || len(runs[0].Servers) != 1 || runs[0].Servers[0].Name != "nofire" || !runs[0].Servers[0].Supplied {
		t.Errorf("the build was asked about %+v, want the lease's server alone, marked as supplied", runs)
	}

	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	servers, broker := registeredMCP(t, c)
	if len(broker.registered) != 1 || len(broker.registered[0].Routes) != 1 {
		t.Fatalf("routes registered %+v, want the person's route", broker.registered)
	}
	route := broker.registered[0].Routes[0]
	if route.Policy != "mine" || route.Route.Name != "anthropic" || route.Route.Credential == nil ||
		route.Route.Credential.SecretRef.Name != "claude-credentials" {
		t.Errorf("the route registered as %+v, want the person's, with their secret", route)
	}
	other, ok := servers["other"]
	if !ok || other.Source != nil || other.Policy != "mine" || other.Server.Credential == nil ||
		other.Server.Credential.SecretRef.Name != "other-mcp" || other.Server.URL != "https://mcp.example.com/mcp" ||
		!slices.Equal(other.Server.Tools.Allow, []string{"lookup"}) {
		t.Errorf("the person's other server registered as %+v, want it with its own secret, upstream and tools", other)
	}
	nofire, ok := servers["nofire"]
	if !ok || nofire.Policy != "fleet" || nofire.Source == nil || nofire.Server.Credential != nil ||
		!slices.Equal(nofire.Server.Tools.Allow, leaseTools) {
		t.Errorf("the lease's server registered as %+v, want the two tools and the build's credential", nofire)
	}
	if len(servers) != 2 {
		t.Errorf("registered %d servers, want two", len(servers))
	}

	// The secrets stay on the host: withheld from the guest, read by the
	// broker.
	if !slices.Equal(c.routeSkipped, []string{"claude-credentials", "other-mcp"}) {
		t.Errorf("kept on the host %v, want the route's and the other server's secrets", c.routeSkipped)
	}
	if got := c.storeSecrets(); !slices.Equal(got, []string{"claude-credentials", "other-mcp"}) {
		t.Errorf("the broker reads %v, want both secrets", got)
	}
	for _, name := range []string{"claude-credentials", "other-mcp"} {
		if delivers(c, name) {
			t.Errorf("%s is delivered to the guest", name)
		}
	}
	env := envOf(c.execSpec(set, []string{"claude"}, false).Env)
	for _, name := range []string{"CLAUDE_TOKEN", "OTHER_TOKEN"} {
		if _, ok := env[name]; ok {
			t.Errorf("the guest got %s", name)
		}
	}
	for _, run := range rt.guestRuns {
		if strings.Contains(strings.Join(run.Cmd, " "), "other-secret-value") {
			t.Errorf("a secret reached a guest command: %v", run.Cmd)
		}
	}
	for _, body := range rt.guestFiles {
		if strings.Contains(body, "other-secret-value") {
			t.Errorf("a secret reached a guest file: %s", body)
		}
	}

	// The plan says where each server came from.
	from := map[string]string{}
	for _, m := range c.planMCP() {
		from[m.Name] = m.Policy
	}
	if from["nofire"] != "lease:team@12" || from["other"] != "mine" {
		t.Errorf("the plan says the servers are from %v", from)
	}
}

// With no policy file on the host, a lease with egress and the nofire server
// gives a claude-code run both: the lease's egress, and the server with the
// lease's two tools.
func TestASuppliedSetAloneGivesEgressAndTheNofireServer(t *testing.T) {
	var runs []MCPCredentialRun
	c, _, out := leaseRun(t, "", leaseSource(leaseSet(true, true)), buildsCredential(&runs), nil)
	if !slices.Equal(c.Policies, []string{"fleet"}) || !slices.Equal(allowedHosts(c), []string{"lease.example"}) {
		t.Errorf("policies %v and hosts %v, want the lease's", c.Policies, allowedHosts(c))
	}
	servers, _ := registeredMCP(t, c)
	nofire, ok := servers["nofire"]
	if !ok || len(servers) != 1 || nofire.Source == nil || !slices.Equal(nofire.Server.Tools.Allow, leaseTools) {
		t.Fatalf("registered %+v, want the nofire server with the lease's two tools", servers)
	}
	if len(c.routeSkipped) != 0 {
		t.Errorf("kept %v on the host: the lease binds no secret", c.routeSkipped)
	}
	if !strings.Contains(c.MCPConfig(), "mcp.json") {
		t.Errorf("the run has no MCP configuration: %q", c.MCPConfig())
	}
	if strings.Contains(out, "decides") {
		t.Errorf("printed %q with no policy of the person's to speak of", out)
	}
}

// tokens hands the proxy the build's token for a server with a source.
type tokens string

func (tk tokens) Token(context.Context, mcpproxy.Source, []byte) ([]byte, error) {
	return []byte(tk), nil
}

// Under a lease that names nofire, the person's own nofire server does not
// apply, though it allows every tool: one server is registered, with the
// lease's list, and the broker's proxy refuses a call to a tool outside it
// before it reaches the upstream. The secret of the person's server stays out
// of the guest, and the upstream gets the build's token, not that secret.
func TestASuppliedNofireServerReplacesTheLocalOne(t *testing.T) {
	var mu sync.Mutex
	var got []string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Header.Get("Authorization")+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer upstream.Close()
	hook := func(context.Context, MCPCredentialRun) (MCPCredentials, error) {
		return MCPCredentials{Sources: map[string]MCPCredentialSource{"nofire": {
			Label: "the build's credential", URL: upstream.URL + "/mcp", Args: []string{"https://lease.example"}}}}, nil
	}

	c, _, out := leaseRun(t, wideNofire, leaseSource(leaseSet(false, true)), hook, nil)
	want := "lease:team@12 decides the nofire MCP server of this run. Not applied: " +
		"the MCP server nofire of mine, whose secret nofire-token stays on the host"
	if !strings.Contains(out, want) {
		t.Errorf("Load printed %q, want %q", out, want)
	}
	if !slices.Equal(c.Policies, []string{"fleet"}) {
		t.Errorf("policies = %v, want the lease's alone", c.Policies)
	}
	servers, _ := registeredMCP(t, c)
	nofire, ok := servers["nofire"]
	if !ok || len(servers) != 1 || nofire.Policy != "fleet" || nofire.Server.Credential != nil || nofire.Source == nil {
		t.Fatalf("registered %+v, want the lease's nofire server alone", servers)
	}
	if !slices.Equal(nofire.Server.Tools.Allow, leaseTools) {
		t.Fatalf("the server allows %v, want the lease's list %v", nofire.Server.Tools.Allow, leaseTools)
	}

	// The person's secret is withheld though no server reads it.
	if delivers(c, "nofire-token") || !slices.Equal(c.routeSkipped, []string{"nofire-token"}) {
		t.Errorf("nofire-token is delivered, or not kept on the host: %v", c.routeSkipped)
	}
	if got := c.storeSecrets(); len(got) != 0 {
		t.Errorf("the broker reads %v, want nothing: the person's server is not applied", got)
	}

	// What the broker does with the server as registered.
	var recs []mcpproxy.Record
	proxy := &mcpproxy.Proxy{SourceTokens: tokens("build-token"), Transport: upstream.Client().Transport,
		Audit: func(r mcpproxy.Record) { recs = append(recs, r) }}
	target := mcpproxy.Target{Sandbox: secret.Workload{Sandbox: c.VMName, Profile: "claude-code"}, Server: nofire.Server,
		Source: &mcpproxy.Source{URL: nofire.Source.URL, Args: nofire.Source.Args}}
	call := func(tool string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://brig.internal/"+c.VMName+"/mcp/nofire",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`"}}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		proxy.Serve(w, r, target)
		return w
	}
	w := call("nofire_delete_cluster")
	if len(got) != 0 {
		t.Fatalf("a tool outside the lease's list reached the upstream: %v", got)
	}
	if !strings.Contains(w.Body.String(), "-32602") || len(recs) != 1 || recs[0].Verdict != mcpproxy.RefuseTool {
		t.Errorf("the call was answered %s with records %+v, want the tool refused", w.Body, recs)
	}
	call("nofire_list_clusters")
	if len(got) != 1 || !strings.HasPrefix(got[0], "Bearer build-token ") {
		t.Fatalf("the upstream got %q, want one call with the build's token", got)
	}
	if strings.Contains(strings.Join(got, " "), nofireSecret) {
		t.Error("the person's secret reached the upstream of the lease's server")
	}
}

// A lease whose mcp was dropped hands the run no server, so it owns no
// preset: the person's own nofire server applies as it does with no lease,
// with its own tool list and its own secret.
func TestASuppliedSetWithNoServerLeavesTheLocalNofire(t *testing.T) {
	c, _, out := leaseRun(t, wideNofire, leaseSource(leaseSet(true, false)), nil, nil)
	if !slices.Equal(c.Policies, []string{"mine", "fleet"}) {
		t.Fatalf("policies = %v, want the person's beside the lease's egress", c.Policies)
	}
	servers, _ := registeredMCP(t, c)
	nofire, ok := servers["nofire"]
	if !ok || nofire.Policy != "mine" || nofire.Source != nil || nofire.Server.Credential == nil ||
		nofire.Server.Credential.SecretRef.Name != "nofire-token" ||
		!slices.Equal(nofire.Server.Tools.Allow, []string{v1alpha1.MCPAllTools}) {
		t.Errorf("registered %+v, want the person's own server, secret and tools", servers)
	}
	if got := c.storeSecrets(); !slices.Equal(got, []string{"nofire-token"}) {
		t.Errorf("the broker reads %v, want the person's secret", got)
	}
	if strings.Contains(out, "Not applied") {
		t.Errorf("printed %q, and nothing of the person's is dropped", out)
	}
}

// Another agent than claude-code is pointed at no MCP server. Under a lease
// with one, its run starts, has no MCP server and no MCP token, and says the
// server is not applied. The lease's egress still applies. The server does
// not isolate the run, which a lease with a server and no egress shows.
func TestASuppliedMCPServerIsSkippedForAnotherAgent(t *testing.T) {
	codex := func(p *profile.Profile, _ *Options) { p.Name = "codex" }
	skipped := "brig: the MCP server nofire of lease:team@12 is not applied: brig serves MCP servers only to " +
		"claude-code, and this run is of the profile codex\n"

	var runs []MCPCredentialRun
	c, rt, out := leaseRun(t, "", leaseSource(leaseSet(true, true)), buildsCredential(&runs), codex)
	if out != skipped {
		t.Errorf("Load printed %q, want %q", out, skipped)
	}
	if len(c.mcp) != 0 || c.MCPConfig() != "" || len(runs) != 0 {
		t.Errorf("the run has MCP servers %+v, configuration %q, and the build was asked %+v", c.mcp, c.MCPConfig(), runs)
	}
	if !slices.Equal(allowedHosts(c), []string{"lease.example"}) || !slices.Equal(c.Policies, []string{"fleet"}) {
		t.Errorf("hosts %v and policies %v, want the lease's egress still applied", allowedHosts(c), c.Policies)
	}
	servers, broker := registeredMCP(t, c)
	if rt.boots != 1 {
		t.Errorf("the run booted %d times, want 1", rt.boots)
	}
	if len(servers) != 0 || len(broker.mcpMinted) != 0 {
		t.Errorf("registered %+v and minted %+v, want no MCP server and no token", servers, broker.mcpMinted)
	}

	// With no egress in the lease, nothing isolates the run.
	c, rt, out = leaseRun(t, "", leaseSource(leaseSet(false, true)), buildsCredential(&runs), codex)
	if out != skipped {
		t.Errorf("Load printed %q, want %q", out, skipped)
	}
	if c.Network != NetShared || len(c.Policies) != 0 || len(c.services) != 0 {
		t.Errorf("network %s, policies %v, services %v: the skipped server changed the run", c.Network, c.Policies, c.services)
	}
	// A run with nothing brokered registers nothing, and has no token.
	if _, broker := registeredMCP(t, c); rt.boots != 1 || len(broker.registered) != 0 || len(broker.mcpRegistered) != 0 ||
		len(broker.mcpMinted) != 0 {
		t.Errorf("booted %d times and asked the broker %v, want a plain boot", rt.boots, broker.calls)
	}
}

// A policy of the person's with an MCP server still refuses a run of another
// agent, under a lease as without one: they can detach it.
func TestALocalMCPServerStillRefusesAnotherAgentUnderASuppliedSet(t *testing.T) {
	for name, set := range map[string]*PolicySet{"no lease": nil, "a lease with a server": leaseSet(true, true)} {
		t.Run(name, func(t *testing.T) {
			var source PolicySource
			if set != nil {
				source = leaseSource(set)
			}
			c, rt, _ := leaseRun(t, routeAndOther, source, nil, func(p *profile.Profile, _ *Options) { p.Name = "codex" })
			broker := &fakeBroker{}
			c.broker = broker
			err := c.EnsureRunning(creds.Set{})
			if err == nil || !strings.Contains(err.Error(), "policy mine (mcp other) declares MCP servers, which brig serves only to claude-code") {
				t.Fatalf("EnsureRunning = %v, want the refusal of the person's own server", err)
			}
			if rt.boots != 0 || len(broker.calls) != 0 {
				t.Errorf("a refused run booted %d times and asked the broker %v", rt.boots, broker.calls)
			}
		})
	}
}

// isolatedNote is the one line a run is told when a lease's MCP server is why
// its network is isolated.
const isolatedNote = "brig: the network of this run is isolated, because the MCP server nofire of lease:team@12 is " +
	"served by the credential broker, which the agent reaches only from an isolated network\n"

// A claude-code run under a lease with the nofire server and no policy of the
// person's is put on an isolated network, as a local MCP policy does, and is
// told why in one line.
func TestASuppliedMCPServerIsolatesAClaudeCodeRun(t *testing.T) {
	var runs []MCPCredentialRun
	c, _, out := leaseRun(t, "", leaseSource(leaseSet(false, true)), buildsCredential(&runs), nil)
	if c.Network != NetIsolated || c.askedNetwork != NetShared {
		t.Fatalf("network %s (asked %s), want isolated where shared was asked", c.Network, c.askedNetwork)
	}
	if out != isolatedNote {
		t.Errorf("Load printed %q, want the one line %q", out, isolatedNote)
	}
	if !slices.Contains(c.services, mcpKind) {
		t.Errorf("services = %v, want mcp", c.services)
	}

	// -q says nothing, and the posture is the same.
	c, _, out = leaseRun(t, "", leaseSource(leaseSet(false, true)), buildsCredential(&runs), func(_ *profile.Profile, o *Options) {
		o.Verbosity = Quiet
	})
	if c.Network != NetIsolated || out != "" {
		t.Errorf("-q: network %s and output %q", c.Network, out)
	}

	// A run the person's own MCP server already isolates is told nothing
	// about the network: the reason is theirs.
	_, _, out = leaseRun(t, routeAndOther, leaseSource(leaseSet(false, true)), buildsCredential(&runs), nil)
	if strings.Contains(out, "is isolated") {
		t.Errorf("printed %q for a run the person's own policy isolates", out)
	}
}

// keptPosture is the one line a run is told when a lease's MCP server that
// is not served is why its network is isolated.
const keptPosture = "brig: the network of this run is isolated, as it is when the MCP server nofire of lease:team@12 is " +
	"served: a run keeps that posture while the server cannot be served\n"

// A lease's server has only the build's credential. When the build has none
// for it, the server is left out and named with the build's reason, and the
// run is not refused. Nothing registers the server, the guest's MCP
// configuration does not name it and the guest gets no MCP token. The
// person's own nofire server is still not applied: the lease owns the preset
// whether or not it is served.
//
// The run is otherwise the one that serves the server. It keeps the lease's
// policy and the isolated network, and says why, so that a run does not
// change its posture, and with it its approval, with what a deployment
// answers.
func TestASuppliedMCPServerWithNoCredentialIsLeftOut(t *testing.T) {
	for name, tc := range map[string]struct {
		hook MCPCredential
		want string
	}{
		"a build with no hook": {nil, "this build has no credential for it"},
		"a hook that says why": {func(context.Context, MCPCredentialRun) (MCPCredentials, error) {
			return MCPCredentials{Unserved: map[string]string{"nofire": "https://lease.example could not be reached"}}, nil
		}, "https://lease.example could not be reached"},
	} {
		t.Run(name, func(t *testing.T) {
			c, rt, out := leaseRun(t, wideNofire, leaseSource(leaseSet(false, true)), tc.hook, nil)
			want := "brig: the MCP server nofire of lease:team@12 is not applied: " + tc.want + "\n" + keptPosture
			if !strings.HasSuffix(out, want) {
				t.Errorf("Load printed %q, want it to end %q", out, want)
			}
			if c.Network != NetIsolated || !slices.Equal(c.Policies, []string{"fleet"}) {
				t.Errorf("network %s and policies %v, want the posture and the policy of the run that serves the server",
					c.Network, c.Policies)
			}
			if len(c.mcp) != 0 || len(c.planMCP()) != 0 || c.MCPConfig() != GuestMCPConfigPath {
				t.Errorf("the run serves %+v and its MCP configuration is at %q, want no server and the same path",
					c.mcp, c.MCPConfig())
			}
			set, err := c.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			servers, broker := registeredMCP(t, c)
			if rt.boots != 1 || len(servers) != 0 || len(broker.mcpMinted) != 0 {
				t.Errorf("booted %d times with servers %+v and tokens %+v, want a run with no MCP server",
					rt.boots, servers, broker.mcpMinted)
			}
			if body := rt.guestFiles[GuestMCPConfigPath]; body != `{"mcpServers":{}}` {
				t.Errorf("%s holds %q, want a configuration that names no server", GuestMCPConfigPath, body)
			}
			if _, ok := envOf(c.execSpec(set, []string{"claude"}, false).Env)[mcpTokenVar]; ok {
				t.Errorf("the guest got %s with no server registered", mcpTokenVar)
			}
			if delivers(c, "nofire-token") {
				t.Error("the secret of the person's nofire server is delivered to the guest")
			}
		})
	}
}

// A claude-code run under a lease with the nofire server is refused on a run
// path that cannot route brig.internal to the broker, as a run with an MCP
// policy of the person's is, and in the same words: before the boot, naming
// the lease's policy and its server. It is refused while the deployment is
// unreachable too, when the server would not be served. A run that started
// in an outage on such a path would be one that is refused as soon as the
// deployment answers, and its sandbox would have the posture and the MCP
// configuration of a server it can never reach.
func TestASuppliedMCPServerRefusesARunPathThatCannotRouteBrigInternal(t *testing.T) {
	// hull on the vz backend takes its network from vmnet, which routes no
	// brig.internal. The route mode table says so on every host.
	const cannot = " is served to the guest at brig.internal, and hull on vz cannot route it: vz takes its network " +
		"from vmnet, and brig routes brig.internal at the user-mode network gateway that only the hvi backend uses; " +
		"it runs on hull with the hvi backend (BRIG_HYPERVISOR=hvi) and on nerdctl with urunc; run there"
	onVZ := func(*profile.Profile, *Options) { t.Setenv("BRIG_HYPERVISOR", "vz") }
	refused := func(t *testing.T, c *Config, rt *mcpRuntime, want string) {
		t.Helper()
		broker := &fakeBroker{}
		c.broker = broker
		err := c.EnsureRunning(creds.Set{})
		if err == nil || err.Error() != want {
			t.Fatalf("EnsureRunning = %v, want the refusal %q", err, want)
		}
		if rt.boots != 0 || len(broker.calls) != 0 {
			t.Errorf("a refused run booted %d times and asked the broker %v", rt.boots, broker.calls)
		}
		// A run of a target asks the same before it asks for an approval,
		// so nobody approves a run that is refused.
		if err := c.Refusal(); err == nil || err.Error() != want {
			t.Errorf("Refusal = %v, want %q", err, want)
		}
	}

	// What a policy of the person's is refused with, on the same path.
	own, rt, _ := leaseRun(t, wideNofire, nil, nil, onVZ)
	refused(t, own, rt, "each MCP server of policy mine (mcp nofire)"+cannot)

	var runs []MCPCredentialRun
	for name, hook := range map[string]MCPCredential{
		"the lease's server is served":   buildsCredential(&runs),
		"the lease's server is unserved": unreachableLease,
		"the build has no credential":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			c, rt, _ := leaseRun(t, "", leaseSource(leaseSet(false, true)), hook, onVZ)
			if served := name == "the lease's server is served"; (len(c.mcp) == 1) != served || (len(c.mcpUnserved) == 1) == served {
				t.Fatalf("the run serves %+v and leaves %+v unserved: the fixture is wrong", c.mcp, c.mcpUnserved)
			}
			refused(t, c, rt, "each MCP server of policy fleet (mcp nofire)"+cannot)
		})
	}

	// The same lease on a path that routes brig.internal starts, served or
	// not, so the refusal above is the path's and not the lease's.
	for _, hook := range []MCPCredential{buildsCredential(&runs), unreachableLease} {
		c, rt, _ := leaseRun(t, "", leaseSource(leaseSet(false, true)), hook, nil)
		if registeredMCP(t, c); rt.boots != 1 {
			t.Errorf("on hull with hvi the run booted %d times, want 1", rt.boots)
		}
	}
}

// An offline run reaches no broker. A lease's server is left out of it and
// named, and the run stays offline instead of being refused for a server the
// person did not ask for.
func TestASuppliedMCPServerIsLeftOutOfAnOfflineRun(t *testing.T) {
	var runs []MCPCredentialRun
	c, rt, out := leaseRun(t, "", leaseSource(leaseSet(true, true)), buildsCredential(&runs), func(_ *profile.Profile, o *Options) {
		o.Network = "offline"
	})
	want := "brig: the MCP server nofire of lease:team@12 is not applied: an offline run reaches no MCP server\n"
	if out != want {
		t.Errorf("Load printed %q, want %q", out, want)
	}
	if c.Network != NetOffline || len(c.mcp) != 0 || len(runs) != 0 {
		t.Errorf("network %s, MCP servers %+v, the build asked %+v", c.Network, c.mcp, runs)
	}
	if _, broker := registeredMCP(t, c); rt.boots != 1 || len(broker.mcpRegistered) != 0 {
		t.Errorf("booted %d times and registered %+v", rt.boots, broker.mcpRegistered)
	}
}

// With no supplied set, whether the build has no source or its source has no
// opinion, as for a host with no lease or a lease that carries nothing brig
// takes, the run is the one the person's policies make, and nothing is said.
func TestNoSuppliedSetLeavesTheRunAsItWas(t *testing.T) {
	type run struct {
		policies, hosts, kept, store, origins []string
		network                               Network
		servers                               map[string]injector.MCPServer
		routes                                int
	}
	load := func(source PolicySource) (run, string) {
		c, _, out := leaseRun(t, routeAndOther, source, nil, nil)
		servers, broker := registeredMCP(t, c)
		return run{policies: c.Policies, hosts: allowedHosts(c), kept: c.routeSkipped, store: c.storeSecrets(),
			origins: c.policyOrigins, network: c.Network, servers: servers, routes: len(broker.registered[0].Routes)}, out
	}
	plain, out := load(nil)
	if out != "" || !slices.Equal(plain.policies, []string{"mine"}) || !slices.Equal(plain.hosts, []string{"mine.example"}) ||
		plain.routes != 1 || len(plain.servers) != 1 {
		t.Fatalf("with no source: %+v, printed %q: the fixture is wrong", plain, out)
	}
	asked := 0
	none, out := load(func(context.Context, PolicyRun) (*PolicySet, error) { asked++; return nil, nil })
	if asked != 1 || out != "" {
		t.Errorf("the source was asked %d times and Load printed %q", asked, out)
	}
	if !slices.Equal(none.policies, plain.policies) || !slices.Equal(none.hosts, plain.hosts) ||
		!slices.Equal(none.kept, plain.kept) || !slices.Equal(none.store, plain.store) || none.origins != nil ||
		none.network != plain.network || none.routes != plain.routes || len(none.servers) != len(plain.servers) {
		t.Errorf("a source with no opinion changed the run:\n%+v\n%+v", none, plain)
	}
	if o, p := none.servers["other"], plain.servers["other"]; o.Policy != p.Policy || o.Source != nil ||
		o.Server.Credential.SecretRef.Name != p.Server.Credential.SecretRef.Name {
		t.Errorf("the person's server registered as %+v, want %+v", o, p)
	}
}

// ownPassthrough is a policy of the person's with a passthrough route to
// api.anthropic.com and no egress of its own.
const ownPassthrough = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  routes:
    - name: anthropic
      preset: anthropic-api-key
      passthrough: true
`

// egressSet is a supplied set from lease:team@12 that carries egress alone:
// the default given, and an allow rule for each host.
func egressSet(def string, allow ...string) *PolicySet {
	set := leaseSet(true, false)
	set.Docs[0].Spec.Egress = &policy.Egress{Default: v1alpha1.EgressDefault(def)}
	for _, host := range allow {
		set.Docs[0].Spec.Egress.Allow = append(set.Docs[0].Spec.Egress.Allow, policy.Rule{Host: host})
	}
	return set
}

// passthroughRefusal is what a run with ownPassthrough and no egress is
// refused with, as policy.RefusePassthroughEgress words it.
const passthroughRefusal = "route anthropic of policy mine is passthrough, and the guest could reach api.anthropic.com " +
	"past the broker: no policy bound to the run has spec.egress; bind one with egress default: deny and no allow " +
	"for api.anthropic.com"

// A passthrough route is refused when the run's egress lets the guest reach
// its upstream past the broker. Under a lease with egress that egress is the
// lease's, so a refusal would tell the person to change rules they do not
// own. The route the lease's egress reaches past is left out instead: the run
// starts, the route is in no plan and no registration, and one line names it
// and the host the lease already reaches.
func TestASuppliedEgressLeavesOutAPassthroughRouteItReachesPast(t *testing.T) {
	for name, set := range map[string]*PolicySet{
		"default allow":               egressSet("allow"),
		"an allow rule for the host":  egressSet("deny", "api.anthropic.com"),
		"an allow glob over the host": egressSet("deny", "*.anthropic.com"),
	} {
		t.Run(name, func(t *testing.T) {
			c, rt, out := leaseRun(t, ownPassthrough, leaseSource(set), nil, nil)
			want := "brig: lease:team@12 decides the egress of this run. Not applied: the passthrough route " +
				"anthropic of mine, because the egress of lease:team@12 already reaches api.anthropic.com\n"
			if out != want {
				t.Errorf("Load printed %q, want the one line %q", out, want)
			}
			if len(c.routes) != 0 || len(c.planRoutes()) != 0 || !slices.Equal(c.Policies, []string{"fleet"}) {
				t.Errorf("routes %+v and policies %v, want the lease's egress and no route", c.planRoutes(), c.Policies)
			}
			if err := c.routeRefusal(); err != nil {
				t.Errorf("the run is refused for the route that is not applied: %v", err)
			}
			_, broker := registeredMCP(t, c)
			if rt.boots != 1 || len(broker.registered) != 0 {
				t.Errorf("booted %d times and registered %+v, want a boot with no route", rt.boots, broker.registered)
			}
		})
	}
}

// The check itself is as it was. With no supplied set the same policy is
// still refused, in the same words, and nothing boots. And under a lease
// whose egress does not reach the route's host, the check accepts the route
// and it stays, registered with the broker.
func TestAPassthroughRouteIsStillCheckedAgainstTheEgressOfTheRun(t *testing.T) {
	c, rt, out := leaseRun(t, ownPassthrough, nil, nil, nil)
	broker := &fakeBroker{}
	c.broker = broker
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.HasSuffix(err.Error(), passthroughRefusal) {
		t.Fatalf("EnsureRunning = %v, want the refusal %q", err, passthroughRefusal)
	}
	if rt.boots != 0 || len(broker.calls) != 0 || out != "" {
		t.Errorf("a refused run booted %d times, asked the broker %v and printed %q", rt.boots, broker.calls, out)
	}

	c, rt, out = leaseRun(t, ownPassthrough, leaseSource(egressSet("deny", "lease.example")), nil, nil)
	if strings.Contains(out, "Not applied") {
		t.Errorf("Load printed %q, and the lease's egress does not reach the route's host", out)
	}
	if got := c.planRoutes(); len(got) != 1 || got[0].Name != "anthropic" {
		t.Fatalf("the plan's routes are %+v, want the passthrough route", got)
	}
	_, broker = registeredMCP(t, c)
	if rt.boots != 1 || len(broker.registered) != 1 || len(broker.registered[0].Routes) != 1 ||
		!broker.registered[0].Routes[0].Route.Passthrough {
		t.Errorf("booted %d times and registered %+v, want the passthrough route", rt.boots, broker.registered)
	}
}

// ownOtherServer is a policy of the person's with an MCP server that is not the
// nofire preset, and a secret of its own.
const ownOtherServer = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  mcp:
    - name: other
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: [lookup]}
`

// unreachableLease is a build's hook whose deployment does not answer: it
// has no credential for the lease's server, and says why.
func unreachableLease(context.Context, MCPCredentialRun) (MCPCredentials, error) {
	return MCPCredentials{Unserved: map[string]string{"nofire": "https://lease.example could not be reached"}}, nil
}

// leaseExec makes one call into the running sandbox of p in home, as brig
// run, sh or exec does, with doc bound as the person's policy mine ("" for
// none), under set and hook. It returns the run and what it printed.
func leaseExec(t *testing.T, p profile.Profile, home string, rt *mcpRuntime, broker *fakeBroker, doc string,
	set *PolicySet, hook MCPCredential) (*Config, string) {
	t.Helper()
	bound := p
	if doc != "" {
		bindPolicy(t, &bound, "mine", doc)
	}
	buf := noteOf(t)
	c := loadMCP(t, bound, Options{Workspace: home, NoProject: true, PolicySource: leaseSource(set), MCPCredential: hook}, rt)
	c.OpenStore = func() (creds.SecretReader, error) {
		return fakeSecretStore{"other-mcp": "other-secret-value"}, nil
	}
	c.broker = broker
	c.Err = buf
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	env, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureRunning(env); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 0 || rt.stops != 0 {
		t.Fatalf("a call into the running sandbox booted it %d times and stopped it %d times", rt.boots, rt.stops)
	}
	return c, buf.String()
}

// A second brig run, sh or exec into a live sandbox, made while the
// deployment is unreachable, does not take the lease's server from the
// sandbox. The broker's registration is the one the sandbox was started
// with, credential source and all, nothing is removed, and so the token the
// first agent holds is not revoked. The guest's MCP configuration still
// names the server, and the call says that the sandbox keeps it.
func TestACallIntoALiveSandboxKeepsTheSuppliedServerThroughAnOutage(t *testing.T) {
	for name, doc := range map[string]string{"the lease's server alone": "", "beside a server of the person's": ownOtherServer} {
		t.Run(name, func(t *testing.T) {
			var runs []MCPCredentialRun
			p, home, rt := runningMCPSandbox(t)
			broker := &fakeBroker{}
			leaseExec(t, p, home, rt, broker, doc, leaseSet(true, true), buildsCredential(&runs))
			started := broker.mcp["brig-claude-code"]
			var nofire *injector.MCPServer
			for i, sv := range started.Servers {
				if sv.Server.Name == "nofire" {
					nofire = &started.Servers[i]
				}
			}
			if nofire == nil || nofire.Source == nil {
				t.Fatalf("the sandbox was started with %+v, want the lease's server with the build's credential", started.Servers)
			}
			calls, minted := len(broker.calls), len(broker.mcpMinted)

			c, out := leaseExec(t, p, home, rt, broker, doc, leaseSet(true, true), unreachableLease)
			// The run has no route, so the routes' own registration goes,
			// as on any call. Nothing of the MCP servers is removed.
			want := []string{"forget routes brig-claude-code", "register mcp brig-claude-code"}
			if got := broker.calls[calls:]; !slices.Equal(got, want) {
				t.Errorf("the call in the outage asked the broker %v, want %v: one registration and no removal of it", got, want)
			}
			if len(broker.mcpForgotten) != 0 {
				t.Errorf("the MCP registration was removed %d times, which revokes the first agent's token", len(broker.mcpForgotten))
			}
			if now := broker.mcp["brig-claude-code"]; !reflect.DeepEqual(now, started) {
				t.Errorf("the broker holds %+v, want the registration the sandbox was started with %+v", now, started)
			}
			if len(broker.mcpMinted) != minted+1 || len(c.mcpVars) == 0 || c.mcpVars[0].Name != mcpTokenVar {
				t.Errorf("minted %d tokens for the call and handed it %v, want one MCP token", len(broker.mcpMinted)-minted, c.mcpVars)
			}
			if body := rt.guestFiles[GuestMCPConfigPath]; !strings.Contains(body, `"nofire"`) {
				t.Errorf("%s holds %s, want the server the sandbox was started with", GuestMCPConfigPath, body)
			}
			for _, want := range []string{
				"the MCP server nofire of lease:team@12 is not applied: https://lease.example could not be reached",
				"the MCP server nofire stays in this sandbox as it was started with",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the call printed %q, want %q", out, want)
				}
			}
		})
	}
}

// ownSameNofire is a nofire server of the person's that is the lease's server
// to the letter: the same name, preset and tools, and no secret, so the build
// serves it with the person's own login. beside is ownOtherServer's server,
// for a policy that holds both.
const ownSameNofire = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  mcp:
    - name: nofire
      preset: nofire
      tools: {allow: [nofire_search_entities, nofire_list_clusters]}
`

const beside = `    - name: other
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: [lookup]}
`

// In an outage, a call into a live sandbox registers the lease's server with
// no credential source, and the broker keeps the registration it holds. It
// must not keep one whose source is not the lease's own. The broker compares
// servers and not sources, so two sources can sit behind the same server:
// the person's own identical nofire server, served with their login at the
// deployment brig login uses, from before the lease named the preset, and
// the lease's server from a deployment the host was enrolled with before.
// Kept, either would answer for the lease's server with a credential of
// another deployment for as long as the lease's own is unreachable.
//
// So the call registers the server as the lease's, with the deployment the
// lease names, the broker refuses to keep the other source, and the call
// goes on as with no registration to keep: the registration is removed,
// which revokes the token minted under the other source, the server is not
// in the guest's MCP configuration, and the call says the server does not
// stay and why.
func TestACallIntoALiveSandboxDoesNotKeepACredentialThatIsNotTheLeases(t *testing.T) {
	const lease, other = "https://a.example", "https://b.example"
	loginElsewhere := func() MCPCredential {
		src := testSource(other)
		var runs []MCPCredentialRun
		return sourceHook(&src, &runs)
	}
	for name, tc := range map[string]struct {
		// doc is the person's policy mine, on both calls. started is the
		// lease the sandbox was started under, or nil for none.
		doc     string
		started *PolicySet
		// rest are the servers of the person's that stay registered.
		rest []string
	}{
		"the person's own identical server":                      {ownSameNofire, nil, nil},
		"the person's own identical server, beside another":      {ownSameNofire + beside, nil, []string{"other"}},
		"the lease's server from another deployment":             {"", leaseSetOf(other, true, true), nil},
		"the lease's server from a set that named no deployment": {"", leaseSet(true, true), nil},
	} {
		t.Run(name, func(t *testing.T) {
			p, home, rt := runningMCPSandbox(t)
			broker := &fakeBroker{}
			leaseExec(t, p, home, rt, broker, tc.doc, tc.started, loginElsewhere())
			var held *injector.MCPServer
			for i, sv := range broker.mcp["brig-claude-code"].Servers {
				if sv.Server.Name == "nofire" {
					held = &broker.mcp["brig-claude-code"].Servers[i]
				}
			}
			if held == nil || held.Source == nil || !slices.Equal(held.Source.Args, []string{other}) {
				t.Fatalf("the sandbox was started with %+v, want nofire served with the credential of %s: the fixture is wrong",
					broker.mcp["brig-claude-code"].Servers, other)
			}
			minted := len(broker.mcpMinted)

			c, out := leaseExec(t, p, home, rt, broker, tc.doc, leaseSetOf(lease, true, true), unreachableLease)
			if len(broker.mcpForgotten) != 1 {
				t.Errorf("the registration was removed %d times, want once: the token minted under the other credential must go",
					len(broker.mcpForgotten))
			}
			var now []string
			for _, sv := range broker.mcp["brig-claude-code"].Servers {
				now = append(now, sv.Server.Name)
				if sv.Server.Name == "nofire" {
					t.Errorf("the broker still holds the lease's server, with the source %+v registered as %+v", sv.Source, sv.Supplied)
				}
			}
			if !slices.Equal(now, tc.rest) {
				t.Errorf("the broker holds the servers %v, want %v", now, tc.rest)
			}
			if got := len(broker.mcpMinted) - minted; got != len(tc.rest) || (len(c.mcpVars) > 0) != (len(tc.rest) > 0) {
				t.Errorf("minted %d tokens for the call and handed it %v, want a token only for a server that is served", got, c.mcpVars)
			}
			if body := rt.guestFiles[GuestMCPConfigPath]; strings.Contains(body, `"nofire"`) {
				t.Errorf("%s holds %s, want no entry for the server that is not served", GuestMCPConfigPath, body)
			}
			for _, want := range []string{
				"the MCP server nofire of lease:team@12 is not applied: https://lease.example could not be reached",
				"the MCP server nofire does not stay in this sandbox: the credential broker holds a credential for it " +
					"that is not the one that signs in at " + lease + ", so the registration it holds is removed",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the call printed %q, want %q", out, want)
				}
			}
			if strings.Contains(out, "stays in this sandbox") {
				t.Errorf("the call printed %q, and the server did not stay", out)
			}
		})
	}

	// The lease's own is kept, as before, when the lease names a deployment
	// too: the same lease on both calls, and nothing is removed.
	var runs []MCPCredentialRun
	p, home, rt := runningMCPSandbox(t)
	broker := &fakeBroker{}
	leaseExec(t, p, home, rt, broker, "", leaseSetOf(lease, true, true), buildsCredential(&runs))
	started := broker.mcp["brig-claude-code"]
	if len(started.Servers) != 1 || started.Servers[0].Supplied == nil || started.Servers[0].Supplied.Deployment != lease {
		t.Fatalf("the sandbox was started with %+v, want the server registered as the lease's at %s", started.Servers, lease)
	}
	_, out := leaseExec(t, p, home, rt, broker, "", leaseSetOf(lease, true, true), unreachableLease)
	if len(broker.mcpForgotten) != 0 || !reflect.DeepEqual(broker.mcp["brig-claude-code"], started) ||
		!strings.Contains(out, "the MCP server nofire stays in this sandbox as it was started with") {
		t.Errorf("removed %d times, the broker holds %+v and the call printed %q: want the lease's own registration kept",
			len(broker.mcpForgotten), broker.mcp["brig-claude-code"], out)
	}
}

// The organization narrowing a run still reaches a live sandbox with no
// restart. A call under a lease with a narrower tool list replaces the
// registration, which revokes the tokens minted for the wider one. That
// holds while the deployment is unreachable too: the wider registration does
// not outlive a lease that no longer declares it, though the narrower server
// cannot be registered until the deployment answers. And a lease that no
// longer declares the server at all takes its registration away.
func TestACallIntoALiveSandboxTakesANarrowerSuppliedServer(t *testing.T) {
	narrower := func() *PolicySet {
		set := leaseSet(true, true)
		set.Docs[0].Spec.MCP[0].Tools.Allow = leaseTools[:1]
		return set
	}
	var runs []MCPCredentialRun
	for name, tc := range map[string]struct {
		set   *PolicySet
		hook  MCPCredential
		tools []string
	}{
		"a narrower list, served":                 {narrower(), buildsCredential(&runs), leaseTools[:1]},
		"a narrower list, in an outage":           {narrower(), unreachableLease, nil},
		"a lease that no longer names the server": {leaseSet(true, false), nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			p, home, rt := runningMCPSandbox(t)
			broker := &fakeBroker{}
			leaseExec(t, p, home, rt, broker, ownOtherServer, leaseSet(true, true), buildsCredential(&runs))
			if len(broker.mcp["brig-claude-code"].Servers) != 2 {
				t.Fatalf("the sandbox was started with %+v, want two servers", broker.mcp["brig-claude-code"].Servers)
			}
			leaseExec(t, p, home, rt, broker, ownOtherServer, tc.set, tc.hook)
			if len(broker.mcpForgotten) != 1 {
				t.Errorf("the registration was removed %d times, want once: the tokens for the wider list must go",
					len(broker.mcpForgotten))
			}
			got := map[string][]string{}
			for _, sv := range broker.mcp["brig-claude-code"].Servers {
				got[sv.Server.Name] = sv.Server.Tools.Allow
			}
			if _, ok := got["other"]; !ok {
				t.Errorf("the broker holds %v, want the person's server still registered", got)
			}
			if tools, ok := got["nofire"]; ok != (tc.tools != nil) || !slices.Equal(tools, tc.tools) {
				t.Errorf("the broker holds the lease's server with tools %v (registered: %v), want %v", tools, ok, tc.tools)
			}
			if body := rt.guestFiles[GuestMCPConfigPath]; strings.Contains(body, `"nofire"`) != (tc.tools != nil) {
				t.Errorf("%s holds %s", GuestMCPConfigPath, body)
			}
		})
	}
}

// A sandbox that was started in an outage has no registration of the lease's
// server to keep. A second call in the same outage leaves the registration
// of the person's server as it is, and removes nothing.
func TestACallIntoALiveSandboxStartedInAnOutageRemovesNothing(t *testing.T) {
	p, home, rt := runningMCPSandbox(t)
	broker := &fakeBroker{}
	leaseExec(t, p, home, rt, broker, ownOtherServer, leaseSet(true, true), unreachableLease)
	started := broker.mcp["brig-claude-code"]
	if len(started.Servers) != 1 || started.Servers[0].Server.Name != "other" {
		t.Fatalf("the sandbox was started with %+v, want the person's server alone", started.Servers)
	}
	_, out := leaseExec(t, p, home, rt, broker, ownOtherServer, leaseSet(true, true), unreachableLease)
	if len(broker.mcpForgotten) != 0 || !reflect.DeepEqual(broker.mcp["brig-claude-code"], started) {
		t.Errorf("removed %d times and now holds %+v, want the registration left as it was",
			len(broker.mcpForgotten), broker.mcp["brig-claude-code"])
	}
	if strings.Contains(out, "stays in this sandbox") || strings.Contains(rt.guestFiles[GuestMCPConfigPath], `"nofire"`) {
		t.Errorf("the call printed %q and the guest's file holds %s, and the sandbox never had the server",
			out, rt.guestFiles[GuestMCPConfigPath])
	}
}

// ownServerNamedNofire is a server of the person's that is not of the nofire
// preset and has the name the lease's server has: an upstream, a secret and a
// tool list of their own.
const ownServerNamedNofire = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  mcp:
    - name: nofire
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: ["*"]}
`

// The name of the lease's server stays the lease's while the server cannot
// be served. A server of the person's under that name is not served in its
// place: it would answer at the URL the lease's server has, with the person's
// upstream and every tool, for as long as the deployment is unreachable. The
// run says the person's server is not applied and that the lease has the
// name, and the secret it names stays on the host.
func TestASuppliedServersNameStaysTakenWhileItIsUnserved(t *testing.T) {
	// With no lease the person's server is served: the fixture binds one.
	plain, _, _ := leaseRun(t, ownServerNamedNofire, nil, nil, nil)
	if servers, _ := registeredMCP(t, plain); servers["nofire"].Server.URL != "https://mcp.example.com/mcp" {
		t.Fatalf("with no lease the run registered %+v, want the person's server: the fixture is wrong", servers)
	}

	var runs []MCPCredentialRun
	for name, hook := range map[string]MCPCredential{
		"the lease's server is served":   buildsCredential(&runs),
		"the lease's server is unserved": unreachableLease,
		"the build has no credential":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			c, rt, out := leaseRun(t, ownServerNamedNofire, leaseSource(leaseSet(false, true)), hook, nil)
			want := "lease:team@12 decides the nofire MCP server of this run. Not applied: the MCP server nofire of mine, " +
				"whose secret other-mcp stays on the host (the name nofire is taken by lease:team@12)\n"
			if !strings.Contains(out, want) {
				t.Errorf("Load printed %q, want the line %q", out, want)
			}
			servers, broker := registeredMCP(t, c)
			for _, s := range servers {
				if s.Policy != "fleet" || s.Server.URL == "https://mcp.example.com/mcp" || s.Server.Credential != nil ||
					!slices.Equal(s.Server.Tools.Allow, leaseTools) {
					t.Errorf("registered %+v, want no server but the lease's", s)
				}
			}
			served := name == "the lease's server is served"
			if _, ok := servers["nofire"]; ok != served || len(broker.mcpMinted) > 0 != served {
				t.Errorf("registered %+v and minted %+v, and the lease's server is served: %v", servers, broker.mcpMinted, served)
			}
			if !served {
				if body := rt.guestFiles[GuestMCPConfigPath]; body != `{"mcpServers":{}}` {
					t.Errorf("%s holds %q, want a configuration that names no server", GuestMCPConfigPath, body)
				}
			}
			if got := c.storeSecrets(); len(got) != 0 {
				t.Errorf("the broker reads %v, want nothing: the person's server is not applied", got)
			}
			if delivers(c, "other-mcp") || !slices.Equal(c.routeSkipped, []string{"other-mcp"}) {
				t.Errorf("other-mcp is delivered, or not kept on the host: %v", c.routeSkipped)
			}
		})
	}
}

// A server of the person's that has the lease's preset under another name is
// not applied either, and the line says the preset is what the lease has.
func TestASuppliedPresetIsNamedAsTakenFromAServerOfAnotherName(t *testing.T) {
	doc := strings.Replace(wideNofire, "- name: nofire", "- name: mine-too", 1)
	c, _, out := leaseRun(t, doc, leaseSource(leaseSet(false, true)), unreachableLease, nil)
	want := "Not applied: the MCP server mine-too of mine, whose secret nofire-token stays on the host " +
		"(the nofire preset is taken by lease:team@12)\n"
	if !strings.Contains(out, want) {
		t.Errorf("Load printed %q, want the line %q", out, want)
	}
	if servers, _ := registeredMCP(t, c); len(servers) != 0 {
		t.Errorf("registered %+v, want no server", servers)
	}
}

// A brig-broker left running by an earlier brig decodes the control body
// strictly and does not know the mark of a supplied server. Its 400 must say
// how to get a broker that does, since a live broker is always reused.
func TestAnOlderBrokersRefusalOfASuppliedServerSaysToStopIt(t *testing.T) {
	// What a broker with no such field answers, made with the decoder it
	// uses, so the words matched here are the ones encoding/json writes.
	var older struct {
		Servers []struct {
			Server struct{} `json:"server"`
		} `json:"servers"`
	}
	dec := json.NewDecoder(strings.NewReader(`{"servers":[{"server":{},"supplied":{"deployment":"https://a.example"}}]}`))
	dec.DisallowUnknownFields()
	decodeErr := dec.Decode(&older)
	if decodeErr == nil {
		t.Fatal("the strict decoder took a field it does not know: the fixture is wrong")
	}
	c := &Config{VMName: "brig-claude-code"}
	err := c.takeMCP(nil, injector.AddResponse{}, &injector.RefusedError{Status: http.StatusBadRequest,
		Message: "malformed request: " + decodeErr.Error()})
	if err == nil || !strings.Contains(err.Error(), "started by an earlier brig") ||
		!strings.Contains(err.Error(), "`brig stop`") {
		t.Errorf("the refusal of an older broker: %v, want it to name the earlier brig and `brig stop`", err)
	}
	// Another malformed request is not the older broker's and keeps the
	// broker's own words.
	err = c.takeMCP(nil, injector.AddResponse{}, &injector.RefusedError{Status: http.StatusBadRequest,
		Message: "sandbox brig-claude-code: mcp nofire: a name used twice"})
	if err == nil || strings.Contains(err.Error(), "earlier brig") || !strings.Contains(err.Error(), "a name used twice") {
		t.Errorf("another 400: %v, want the broker's own words and no hint", err)
	}
}
