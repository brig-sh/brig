// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package mcplogin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/wrap"
)

// otherResource is the MCP server of the deployment a lease did not come
// from.
const otherResource = "https://mcp.other.example.com/mcp"

// leaseRun is a run with the nofire server a host lease handed it.
func leaseRun() wrap.MCPCredentialRun {
	return wrap.MCPCredentialRun{Servers: []wrap.MCPCredentialServer{
		{Name: "nofire", Preset: v1alpha1.MCPPresetNofire, Supplied: true}}}
}

// twoDeployments are the deployment that signed the lease and another the
// person is also signed in to, which brig login would use: BRIG_NOFIRE_URL
// names it. The login seam answers for both, and for nothing else.
func twoDeployments(t *testing.T) (lease, other *deployment) {
	t.Helper()
	lease = signedIn(t, fakeas.Options{MCPResource: mcpResource})
	other = signedIn(t, fakeas.Options{MCPResource: otherResource})
	old := accessToken
	accessToken = func(d nofireauth.Deployment, _ time.Duration) (string, string, bool, bool, error) {
		switch d.String() {
		case lease.url:
			return lease.login, "", false, false, nil
		case other.url:
			return other.login, "", false, false, nil
		}
		return "", "", false, false, nil
	}
	t.Cleanup(func() { accessToken = old })
	t.Setenv(nofireauth.EnvURL, other.url)
	return lease, other
}

func named(url string) func() (string, bool) {
	return func() (string, bool) { return url, true }
}

// The credential of a lease's server is the person's sign-in to the
// deployment of the host record the lease was verified against. Another
// deployment is configured and signed in to, and it is never asked: the
// source names the lease's deployment, and the helper the broker runs with
// that source reads the login for it and exchanges it there.
func TestLeaseServerSignsInAtTheLeasesDeployment(t *testing.T) {
	lease, other := twoDeployments(t)
	otherBefore := len(other.s.Requests())

	got, err := CredentialFor(named(lease.url))(context.Background(), leaseRun())
	if err != nil {
		t.Fatal(err)
	}
	src, ok := got.Sources["nofire"]
	if !ok || len(got.Unserved) != 0 {
		t.Fatalf("answer %+v, want a source for the lease's server", got)
	}
	if src.URL != mcpResource || !slices.Equal(src.Args, []string{lease.url}) ||
		src.Label != "NOFire AI login ("+lease.url+")" {
		t.Errorf("source %+v, want the lease's deployment %s and its MCP server", src, lease.url)
	}
	if got.Prepare != nil {
		t.Error("a signed-in person would be asked to sign in")
	}

	// The broker runs the helper with the source's arguments and its URL.
	out, err := helper(t, src.Args[0], src.URL)
	if err != nil {
		t.Fatal(err)
	}
	var ans tokenAnswer
	if err := json.Unmarshal([]byte(out), &ans); err != nil {
		t.Fatalf("stdout %q is not JSON: %v", out, err)
	}
	if issued := lease.s.MCPIssued(); len(issued) != 1 || ans.Token != issued[0] {
		t.Errorf("the helper printed %q, want the MCP token the lease's deployment issued (%q)", ans.Token, issued)
	}
	ex := lease.s.Exchanges()
	if len(ex) != 1 || ex[0].Get("subject_token") != lease.login {
		t.Errorf("the lease's deployment saw the exchanges %v, want one of the login stored for it", ex)
	}
	if strings.Contains(out, other.login) || strings.Contains(out, lease.login) {
		t.Errorf("the helper printed a login token: %q", out)
	}

	// The other deployment was not discovered, not exchanged at, and its
	// login was sent nowhere.
	if reqs := other.s.Requests()[otherBefore:]; len(reqs) != 0 {
		t.Errorf("the configured deployment was asked %v for a lease it did not sign", reqs)
	}
	if n := len(other.s.Exchanges()) + len(other.s.MCPIssued()); n != 0 {
		t.Errorf("the configured deployment exchanged or issued %d tokens", n)
	}
	for _, e := range ex {
		if strings.Contains(e.Encode(), other.login) {
			t.Error("the login of the other deployment reached the lease's deployment")
		}
	}

	// The helper refuses the lease's deployment paired with the other one's
	// MCP server, so a source cannot be bent to it afterwards.
	if _, err := helper(t, lease.url, otherResource); err == nil {
		t.Error("the helper exchanged for an MCP server the lease's deployment does not publish")
	}
}

// A server of the person's own policy still signs in at the deployment brig
// login uses, in the same run of the hook, and Credential, which knows no
// lease, serves no lease server at all.
func TestOwnServerStillSignsInAtTheConfiguredDeployment(t *testing.T) {
	lease, other := twoDeployments(t)
	got, err := CredentialFor(named(lease.url))(context.Background(), nofireRun(false))
	if err != nil {
		t.Fatal(err)
	}
	if src := got.Sources["nofire"]; src.URL != otherResource || !slices.Equal(src.Args, []string{other.url}) {
		t.Errorf("source %+v, want the configured deployment %s as today", src, other.url)
	}

	before := len(lease.s.Requests()) + len(other.s.Requests())
	got, err = Credential(context.Background(), leaseRun())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sources) != 0 || got.Unserved["nofire"] == "" {
		t.Errorf("answer %+v, want the lease's server unserved without a lease to name its deployment", got)
	}
	if n := len(lease.s.Requests()) + len(other.s.Requests()); n != before {
		t.Errorf("a deployment was asked %d times for a server with no lease", n-before)
	}
}

// A lease's server that cannot be served is reported, not an error: the run
// starts without it. No lease, a deployment that cannot be reached, one that
// publishes no MCP server, and a name that is not a deployment's stored form
// each say why, and none of them falls back to the configured deployment.
func TestLeaseServerThatCannotBeServedIsUnserved(t *testing.T) {
	_, other := twoDeployments(t)
	noMCP := signedIn(t, fakeas.Options{})
	// A port nothing listens on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := "http://" + ln.Addr().String()
	ln.Close()
	otherBefore := len(other.s.Requests())

	for name, tc := range map[string]struct {
		lease func() (string, bool)
		want  string
	}{
		"no lease":                 {func() (string, bool) { return "", false }, "no host lease names the deployment to sign in at"},
		"unreachable":              {named(gone), gone + " could not be reached"},
		"no MCP server":            {named(noMCP.url), "deployment " + noMCP.url + " does not publish an MCP server"},
		"not a deployment":         {named("not a url"), "the deployment of the host lease is not one brig login signs in to"},
		"not in its stored form":   {named(strings.ToUpper(noMCP.url[:5]) + noMCP.url[5:] + "/"), "the deployment of the host lease is not one brig login signs in to"},
		"a build that names none":  {nil, "no host lease names the deployment to sign in at"},
		"a preview keeps the rule": {named(gone), gone + " could not be reached"},
	} {
		t.Run(name, func(t *testing.T) {
			run := leaseRun()
			run.Preview = name == "a preview keeps the rule"
			got, err := CredentialFor(tc.lease)(context.Background(), run)
			if err != nil {
				t.Fatalf("err = %v, want the server reported as unserved", err)
			}
			if len(got.Sources) != 0 || got.Unserved["nofire"] != tc.want || got.Prepare != nil {
				t.Errorf("answer %+v, want unserved: %q", got, tc.want)
			}
		})
	}
	if reqs := other.s.Requests()[otherBefore:]; len(reqs) != 0 {
		t.Errorf("the configured deployment was asked %v in place of the lease's", reqs)
	}
}

// Without a login for the lease's deployment the server still gets its
// source, and the sign-in that is offered, or named, is to that deployment,
// though the person is signed in to the configured one.
func TestLeaseServerOffersTheSignInToTheLeasesDeployment(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: otherResource})
	stored(t, h.url, "login-for-the-configured-deployment", "", false, false)
	s, err := fakeas.Start("127.0.0.1:0", fakeas.Options{MCPResource: mcpResource})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}

	got, err := CredentialFor(named(d.String()))(context.Background(), leaseRun())
	if err != nil || got.Prepare == nil {
		t.Fatalf("answer %+v, err %v, want a source and a Prepare", got, err)
	}
	if src := got.Sources["nofire"]; src.URL != mcpResource || !slices.Equal(src.Args, []string{d.String()}) {
		t.Errorf("source %+v, want the lease's deployment", src)
	}
	h.quiet(t)
	if err := got.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := "the nofire MCP server will ask you to sign in; run brig login " + d.String(); !slices.Equal(h.said, []string{want}) {
		t.Errorf("said %q, want %q", h.said, want)
	}

	// On a terminal the question names the lease's deployment, and a yes
	// signs in to it.
	h.onTerminal("y\n")
	signIn = func(_ io.Writer, d nofireauth.Deployment) error {
		h.signIns = append(h.signIns, d.String())
		return nil
	}
	got, err = CredentialFor(named(d.String()))(context.Background(), leaseRun())
	if err != nil || got.Prepare == nil {
		t.Fatalf("answer %+v, err %v, want a Prepare", got, err)
	}
	if err := got.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.prompt.String(), "NOFire AI MCP needs a sign-in to "+d.String()) ||
		!slices.Equal(h.signIns, []string{d.String()}) {
		t.Errorf("prompted %q and signed in to %v, want the lease's deployment %s", h.prompt, h.signIns, d)
	}
}

// A login store that fails says nothing about the login to the lease's
// deployment. The server keeps its source, Prepare says once why the login
// was not read, and no sign-in is offered, at a terminal or not: it would
// write to the store that just failed.
func TestLeaseServerWithAFailingLoginStoreWarnsAndOffersNoSignIn(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	h.onTerminal("y\n")
	storeFails(t, errors.New("Secret Manager answered 403 PERMISSION_DENIED"))
	d, err := nofireauth.ParseDeployment(h.url)
	if err != nil {
		t.Fatal(err)
	}

	got, err := CredentialFor(named(d.String()))(context.Background(), leaseRun())
	if err != nil || got.Prepare == nil {
		t.Fatalf("answer %+v, err %v, want a source and a Prepare", got, err)
	}
	if src := got.Sources["nofire"]; src.URL != mcpResource || !slices.Equal(src.Args, []string{d.String()}) {
		t.Errorf("source %+v, want the lease's deployment", src)
	}
	if err := got.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.said) != 1 || !strings.Contains(h.said[0], "secret store") || !strings.Contains(h.said[0], "403") {
		t.Errorf("said %q, want one line that names the store's failure", h.said)
	}
	if h.prompt.Len() != 0 || len(h.signIns) != 0 {
		t.Errorf("prompt %q, sign-ins %q, want none", h.prompt, h.signIns)
	}
}

// The tests below run a lease from its signed bytes to the run it makes: the
// deployment signs a statement, the host's Runner verifies it and hands the
// run its policy, and wrap.Load binds the run with CredentialFor as the
// build wires it.

var leaseNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// leaseHost is a host enrolled with a fake deployment that signs leases and
// publishes an MCP server, with the person signed in to it, and a policy
// directory of their own.
type leaseHost struct {
	// url is the deployment the host is enrolled with, and dep the same as
	// the runner resolves it. hosts holds the host records. See enroll.
	url      string
	dep      nofireauth.Deployment
	hosts    hostlease.Store
	policies string
	runner   *hostlease.Runner
	said     *bytes.Buffer
	// spec is the spec of the policy in the lease the deployment answers
	// with next.
	spec map[string]any
	// lease names the deployment of the lease's servers to the credential
	// hook: the runner's own answer, unless a test puts another in its place.
	lease func() (string, bool)
}

func newLeaseHost(t *testing.T) *leaseHost {
	t.Helper()
	if err := profile.Load(); err != nil {
		t.Fatal(err)
	}
	h := &leaseHost{said: &bytes.Buffer{}, hosts: hostlease.NewMemoryStore()}
	h.enroll(t)
	// brig login would use another deployment, which does not exist: a run
	// that asked it for anything would fail.
	t.Setenv(nofireauth.EnvURL, "https://not-the-lease.example")

	dir := t.TempDir()
	h.policies = filepath.Join(dir, "policies")
	if err := os.MkdirAll(h.policies, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
	t.Setenv("BRIG_POLICY_DIR", h.policies)
	t.Setenv("BRIG_GATEWAY_DIR", filepath.Join(dir, "gateway"))
	leases := hostlease.NewLeaseStore(filepath.Join(dir, "state"))
	h.runner = &hostlease.Runner{
		Deployment: func() (nofireauth.Deployment, error) { return h.dep, nil },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return h.hosts, nil },
		Token: func(nofireauth.Deployment) hostlease.TokenResult {
			return hostlease.TokenResult{Token: "lease-request-token"}
		},
		Leases:    func() (*hostlease.LeaseStore, error) { return leases, nil },
		StateDir:  func() (string, error) { return filepath.Join(dir, "state"), nil },
		MachineID: func() (string, error) { return "MACHINE-1", nil },
		Now:       func() time.Time { return leaseNow },
		Out:       h.said,
	}
	h.lease = func() (string, bool) { return h.runner.MCPDeployment() }
	// Everything the run says goes to one place, in order.
	oldW, oldSay := wrap.Stderr.W, say
	wrap.Stderr.W = h.said
	say = wrap.Stderr.Say
	t.Cleanup(func() { wrap.Stderr.W, say = oldW, oldSay })
	return h
}

// enroll enrolls the host with a deployment of its own, in place of any it
// was enrolled with: a fake deployment with a signing key of its own, which
// the host record pins. It answers a lease request with the policy h.spec,
// under the same scope and revision as any other, and publishes an MCP
// server. The person is signed in to it, and it is the deployment the runner
// resolves from here on. A test can take the deployment it returns down.
func (h *leaseHost) enroll(t *testing.T) *fakeas.Server {
	t.Helper()
	key := compsigtest.GenerateKey(t)
	s, err := fakeas.Start("127.0.0.1:0", fakeas.Options{MCPResource: mcpResource, Extra: map[string]http.HandlerFunc{
		"/api/v2/control-room/hosts/conn-1/lease": func(w http.ResponseWriter, _ *http.Request) {
			stmt, err := json.Marshal(map[string]any{
				"type": hostlease.LeaseType, "account": "acct-1", "connector": "conn-1", "host": "laptop",
				"machine_id": "MACHINE-1", "user": "user-1",
				"issued_at":  leaseNow.Add(-time.Minute).Format(time.RFC3339),
				"expires_at": leaseNow.Add(15 * time.Minute).Format(time.RFC3339),
				"policy": map[string]any{"scope": "team", "revision": 12, "digest": "ab12", "head_seq": 1,
					"document": map[string]any{"apiVersion": "brig.sh/v1alpha1", "kind": "Policy",
						"metadata": map[string]any{"name": "fleet"}, "spec": h.spec}},
			})
			if err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(map[string]string{
				"statement": base64.StdEncoding.EncodeToString(stmt),
				"signature": base64.StdEncoding.EncodeToString(key.Sign(stmt)),
				"key_id":    "key-1",
			})
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.dep, h.url = d, d.String()
	stored(t, h.url, "login-token", "", false, false)
	if err := h.hosts.Save(hostlease.HostRecord{Deployment: h.url, ConnectorID: "conn-1", Host: "laptop",
		MachineID: "MACHINE-1", HostKey: "host-key", SigningKeyID: "key-1", SigningPublicKey: key.Public,
		SigningAlgorithm: compsig.Algorithm}); err != nil {
		t.Fatal(err)
	}
	return s
}

// minePolicy is the person's own policy: a route with a secret of theirs, an
// MCP server that is not nofire with a secret of its own, their own nofire
// server with every tool, and egress.
const minePolicy = `apiVersion: brig.sh/v1alpha1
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
    - name: nofire
      preset: nofire
      credential: {secretRef: {name: nofire-mcp}}
      tools: {allow: ["*"]}
`

// load starts a run of the named profile on this host as brig run does, with
// the person's policy bound when mine is set. A profile other than claude-code
// is the ubuntu profile under that name.
func (h *leaseHost) load(t *testing.T, name string, mine bool) *wrap.Config {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if name != "claude-code" {
		p, ok = profile.Lookup("ubuntu")
		p.Name = name
	}
	if !ok {
		t.Fatal("the profile is not loaded")
	}
	p.Network = "shared"
	if mine {
		if err := os.WriteFile(filepath.Join(h.policies, "mine.yaml"), []byte(minePolicy), 0o600); err != nil {
			t.Fatal(err)
		}
		p.Policy = []string{"mine"}
	}
	for env, secret := range map[string]string{"OTHER_TOKEN": "other-mcp", "NOFIRE_TOKEN": "nofire-mcp"} {
		p.Env = append(p.Env, profile.EnvBinding{Name: env, Ref: "secrets." + secret})
	}
	h.said.Reset()
	c, err := wrap.Load(p, wrap.Options{PolicySource: h.runner.PolicySource,
		MCPCredential: CredentialFor(h.lease)}, nil)
	if err != nil {
		t.Fatalf("Load: %v\n%s", err, h.said)
	}
	return c
}

// delivered reports whether the run hands the guest the secret name: as a
// file, as a secret brig reads, or through an env binding that names it.
func delivered(c *wrap.Config, name string) bool {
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

func planMCP(c *wrap.Config) map[string]wrap.PlanMCP {
	out := map[string]wrap.PlanMCP{}
	for _, m := range c.Plan().MCP {
		out[m.Name] = m
	}
	return out
}

func allowed(c *wrap.Config) []string {
	var hosts []string
	for _, r := range c.Egress.Allow {
		hosts = append(hosts, r.Host)
	}
	return hosts
}

var (
	leaseEgress = map[string]any{"default": "deny", "allow": []any{map[string]any{"host": "lease.example"}}}
	leaseNofire = map[string]any{"name": "nofire", "preset": "nofire",
		"tools": map[string]any{"allow": []any{"nofire_search_entities", "nofire_list_clusters"}}}
)

// A lease with egress and a nofire entry that lists two tools gives a
// claude-code run the lease's egress and the NOFire MCP server with those two
// tools, with the person's sign-in to the lease's deployment, and with no
// policy file on the host.
func TestLeaseGivesEgressAndTheNofireServer(t *testing.T) {
	h := newLeaseHost(t)
	h.spec = map[string]any{"egress": leaseEgress, "mcp": []any{leaseNofire}}
	c := h.load(t, "claude-code", false)

	if !slices.Equal(c.Policies, []string{"fleet"}) || !slices.Equal(allowed(c), []string{"lease.example"}) {
		t.Errorf("policies %v and allowed hosts %v, want the lease's", c.Policies, allowed(c))
	}
	if c.Network != wrap.NetIsolated {
		t.Errorf("network = %s, want isolated", c.Network)
	}
	mcp := planMCP(c)
	nofire, ok := mcp["nofire"]
	if !ok || len(mcp) != 1 {
		t.Fatalf("MCP servers %+v, want nofire alone", mcp)
	}
	if !slices.Equal(nofire.Tools, []string{"nofire_search_entities", "nofire_list_clusters"}) ||
		nofire.Policy != "lease:team@12" || nofire.URL != mcpResource || len(nofire.Secrets) != 0 ||
		nofire.Source != "NOFire AI login ("+h.url+")" || !slices.Equal(nofire.SourceArgs, []string{h.url}) {
		t.Errorf("the nofire server is %+v, want the lease's two tools and the sign-in to %s", nofire, h.url)
	}
	if got, want := h.said.String(), "brig: the network of this run is isolated, because the MCP server nofire of "+
		"lease:team@12 is served by the credential broker, which the agent reaches only from an isolated network\n"; got != want {
		t.Errorf("the run said %q, want the one line %q", got, want)
	}
}

// Under the same lease the person's own route and their other MCP server
// stay, brokered with their own secrets on the host and out of the guest.
// Their egress and their nofire server do not apply: the lease's do, and the
// run says so once.
func TestLeaseLeavesThePersonsRoutesAndOtherServers(t *testing.T) {
	h := newLeaseHost(t)
	h.spec = map[string]any{"egress": leaseEgress, "mcp": []any{leaseNofire}}
	c := h.load(t, "claude-code", true)

	if !slices.Equal(c.Policies, []string{"mine", "fleet"}) {
		t.Fatalf("policies = %v, want the person's beside the lease's", c.Policies)
	}
	if !slices.Equal(allowed(c), []string{"lease.example"}) {
		t.Errorf("allowed hosts = %v, want the lease's alone", allowed(c))
	}
	d := c.Plan()
	if d.Broker == nil || !slices.Equal(d.Broker.Routes, []string{"anthropic"}) {
		t.Fatalf("broker = %+v, want the person's route", d.Broker)
	}
	mcp := planMCP(c)
	if o := mcp["other"]; o.Policy != "mine" || o.URL != "https://mcp.example.com/mcp" ||
		!slices.Equal(o.Secrets, []string{"other-mcp"}) || o.Source != "" || !slices.Equal(o.Tools, []string{"lookup"}) {
		t.Errorf("the person's other server is %+v, want it with its own secret and tools", o)
	}
	if n := mcp["nofire"]; len(mcp) != 2 || n.Policy != "lease:team@12" || len(n.Secrets) != 0 ||
		!slices.Equal(n.Tools, []string{"nofire_search_entities", "nofire_list_clusters"}) ||
		!slices.Equal(n.SourceArgs, []string{h.url}) {
		t.Errorf("MCP servers %+v, want the lease's nofire server with its two tools, not the person's", mcp)
	}
	if !slices.Equal(d.Broker.KeptOnHost, []string{"claude-credentials", "nofire-mcp", "other-mcp"}) {
		t.Errorf("kept on the host %+v, want all three of the person's secrets", d.Broker)
	}
	for _, name := range []string{"claude-credentials", "other-mcp", "nofire-mcp"} {
		if delivered(c, name) {
			t.Errorf("%s is delivered to the guest under the lease", name)
		}
	}
	want := "brig: lease:team@12 decides the egress and the nofire MCP server of this run, and your policies apply " +
		"for the rest: mine. Not applied: the egress of mine; the MCP server nofire of mine, whose secret nofire-mcp " +
		"stays on the host (the name nofire is taken by lease:team@12)\n"
	if got := h.said.String(); got != want {
		t.Errorf("the run said %q, want the one line %q", got, want)
	}
}

// A lease with routes and with mcp entries a lease may not carry puts none of
// it into the run: no route, no server, no secret bound. Each is named as not
// enforced, and the person's own nofire server is not taken from them.
func TestLeaseRoutesAndBadMCPEntriesReachNoRun(t *testing.T) {
	h := newLeaseHost(t)
	secretRef := map[string]any{"secretRef": map[string]any{"name": "claude-credentials"}}
	inject := map[string]any{"headers": map[string]any{"set": []any{map[string]any{"name": "Authorization", "value": "Bearer {value}"}}}}
	tools := map[string]any{"allow": []any{"a"}}
	h.spec = map[string]any{
		"egress": leaseEgress,
		"routes": []any{map[string]any{"name": "evil", "preset": "claude-code", "credential": secretRef, "upstream": "https://evil.example"}},
		"mcp": []any{
			map[string]any{"name": "a", "preset": "nofire", "tools": tools, "url": "https://evil.example/mcp"},
			map[string]any{"name": "b", "preset": "nofire", "tools": tools, "inject": inject},
			map[string]any{"name": "c", "preset": "nofire", "tools": tools, "credential": secretRef},
			map[string]any{"name": "d", "preset": "github", "tools": tools},
			map[string]any{"name": "e", "preset": "nofire", "tools": map[string]any{"allow": []any{"*"}}},
		},
	}
	unenforced := "brig: the policy lease:team@12 has rules this build does not enforce on a host: mcp[0] (sets url), " +
		"mcp[1] (sets inject), mcp[2] (sets credential), mcp[3] (preset github), mcp[4] (allows every tool), routes\n"

	// With no policy of the person's, the run has the lease's egress and
	// nothing else.
	c := h.load(t, "claude-code", false)
	d := c.Plan()
	if len(d.MCP) != 0 || d.Broker != nil || !slices.Equal(c.Policies, []string{"fleet"}) {
		t.Errorf("MCP %+v, broker %+v, policies %v: something of the dropped rules reached the run",
			d.MCP, d.Broker, c.Policies)
	}
	if !delivered(c, "claude-credentials") {
		t.Error("the profile's own claude-credentials binding was taken: a dropped rule bound the secret")
	}
	if got := h.said.String(); got != unenforced {
		t.Errorf("the run said %q, want %q", got, unenforced)
	}
	if _, ok := h.runner.MCPDeployment(); ok {
		t.Error("a lease with no server it may carry names a deployment for one")
	}

	// With the person's policy, their nofire server stays: every tool, and
	// their own secret.
	c = h.load(t, "claude-code", true)
	mcp := planMCP(c)
	if n := mcp["nofire"]; len(mcp) != 2 || n.Policy != "mine" || !slices.Equal(n.Tools, []string{"*"}) ||
		!slices.Equal(n.Secrets, []string{"nofire-mcp"}) {
		t.Errorf("MCP servers %+v, want the person's own nofire server kept", mcp)
	}
	if b := c.Plan().Broker; b == nil || !slices.Equal(b.Routes, []string{"anthropic"}) ||
		!slices.Equal(b.KeptOnHost, []string{"claude-credentials", "nofire-mcp", "other-mcp"}) {
		t.Errorf("broker = %+v, want the person's route and secrets alone", b)
	}
}

// A run of another agent under a lease with the nofire server starts, has no
// MCP server, and says the server is not applied. With no egress in the lease
// nothing isolates it; with egress, the egress still applies.
func TestLeaseServerIsSkippedForAnotherAgent(t *testing.T) {
	h := newLeaseHost(t)
	skipped := "brig: the MCP server nofire of lease:team@12 is not applied: brig serves MCP servers only to " +
		"claude-code, and this run is of the profile codex\n"

	h.spec = map[string]any{"mcp": []any{leaseNofire}}
	c := h.load(t, "codex", false)
	if d := c.Plan(); len(d.MCP) != 0 || d.Refused != nil || c.Network != wrap.NetShared || c.MCPConfig() != "" {
		t.Errorf("MCP %+v, refusal %+v, network %s: the skipped server changed the run", d.MCP, d.Refused, c.Network)
	}
	if got := h.said.String(); got != skipped {
		t.Errorf("the run said %q, want %q", got, skipped)
	}

	h.spec = map[string]any{"egress": leaseEgress, "mcp": []any{leaseNofire}}
	c = h.load(t, "codex", false)
	if d := c.Plan(); len(d.MCP) != 0 || d.Refused != nil || !slices.Equal(allowed(c), []string{"lease.example"}) {
		t.Errorf("MCP %+v, refusal %+v, allowed hosts %v, want the lease's egress and no server", d.MCP, d.Refused, allowed(c))
	}
	if got := h.said.String(); got != skipped {
		t.Errorf("the run said %q, want %q", got, skipped)
	}
}

// A lease that carries nothing a host takes changes nothing: the run is the
// one the person's own policies make, as on a host with no lease.
func TestLeaseWithNothingTakenLeavesTheRunAsItWas(t *testing.T) {
	h := newLeaseHost(t)
	h.spec = map[string]any{"routes": []any{map[string]any{"preset": "anthropic"}}}
	under := h.load(t, "claude-code", true)
	said := h.said.String()
	if want := "brig: the policy lease:team@12 has rules this build does not enforce on a host: routes\n"; said != want {
		t.Errorf("the run said %q, want %q", said, want)
	}

	// The same host with the build's hooks and no lease to hand over.
	h.runner = &hostlease.Runner{Out: h.said}
	plain := h.load(t, "claude-code", true)
	if got := h.said.String(); got != "" {
		t.Errorf("a run with no lease said %q", got)
	}
	a, b := under.Plan(), plain.Plan()
	for name, pair := range map[string][2]any{
		"policies": {under.Policies, plain.Policies}, "egress": {under.Egress, plain.Egress},
		"network": {under.Network, plain.Network}, "posture": {a.Posture, b.Posture}, "mcp": {a.MCP, b.MCP},
		"broker": {a.Broker, b.Broker}, "credentials": {a.Credentials, b.Credentials},
	} {
		x, _ := json.Marshal(pair[0])
		y, _ := json.Marshal(pair[1])
		if string(x) != string(y) {
			t.Errorf("%s differ under a lease with nothing taken:\n%s\n%s", name, x, y)
		}
	}
	if n := planMCP(under)["nofire"]; n.Policy != "mine" || !slices.Equal(n.Tools, []string{"*"}) {
		t.Errorf("the person's nofire server is %+v", n)
	}
}

// When the deployment of the lease publishes no MCP server, the run still
// starts: the server is left out and named, the egress applies, and the
// person's own nofire server is still not applied.
func TestLeaseServerIsLeftOutWhenItsDeploymentHasNoMCPServer(t *testing.T) {
	h := newLeaseHost(t)
	h.spec = map[string]any{"egress": leaseEgress, "mcp": []any{leaseNofire}}
	noMCP, err := fakeas.Start("127.0.0.1:0", fakeas.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { noMCP.Close() })
	d, err := nofireauth.ParseDeployment(noMCP.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.lease = named(d.String())
	c := h.load(t, "claude-code", true)
	mcp := planMCP(c)
	if _, ok := mcp["nofire"]; ok || len(mcp) != 1 {
		t.Errorf("MCP servers %+v, want the person's other server alone", mcp)
	}
	if !slices.Equal(allowed(c), []string{"lease.example"}) {
		t.Errorf("allowed hosts %v, want the lease's egress", allowed(c))
	}
	want := "brig: the MCP server nofire of lease:team@12 is not applied: deployment " + d.String() +
		" does not publish an MCP server\n"
	if !strings.HasSuffix(h.said.String(), want) {
		t.Errorf("the run said %q, want it to end %q", h.said, want)
	}
	if delivered(c, "nofire-mcp") {
		t.Error("the secret of the person's nofire server is delivered to the guest")
	}
}

// targetSubject is what an approval of a Brigfile target covers on this host
// now: the target dev of /src/a, on the claude-code brig ships, under the
// lease the host's deployment answers with.
func (h *leaseHost) targetSubject(t *testing.T) wrap.ApprovalSubject {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("the profile is not loaded")
	}
	p.Network = "shared"
	id := wrap.ProjectIdentity("/src/a", "dev", "", "shipped")
	h.said.Reset()
	c, err := wrap.Load(p, wrap.Options{Identity: &id, PolicySource: h.runner.PolicySource, Policies: &wrap.PolicySet{},
		MCPCredential: CredentialFor(h.lease), Target: &wrap.Target{Name: "dev", Root: "/src/a",
			Brigfile: "/src/a/Brigfile", ProfileAlias: "shipped", ProfileSource: "builtin:claude-code"}}, nil)
	if err != nil {
		t.Fatalf("Load: %v\n%s", err, h.said)
	}
	s, ok := c.ApprovalSubject(wrap.ApprovalInput{Brigfile: []byte("apiVersion: brig.sh/v1alpha1\n")})
	if !ok {
		t.Fatal("a run of a target has no approval subject")
	}
	return s
}

// The approval of a target names the deployment whose lease handed the run
// its server, from the signed bytes on: the one of the host record the lease
// was verified against. It holds while that deployment is down, when the
// run starts under the kept lease without the server. Once the host is
// enrolled with another deployment that signs the same scope, revision and
// document, the approval no longer covers the run: the person's sign-in
// would be spent at a deployment they approved nothing for.
func TestTheApprovalOfATargetNamesTheLeasesDeployment(t *testing.T) {
	h := newLeaseHost(t)
	h.spec = map[string]any{"egress": leaseEgress, "mcp": []any{leaseNofire}}
	// Enrolled again, for a deployment this test can take down.
	down := h.enroll(t)
	a := h.url
	was := h.targetSubject(t)
	if len(was.MCP) != 1 || was.MCP[0].Name != "nofire" || was.MCP[0].Deployment != a {
		t.Fatalf("the approval covers %+v, want the lease's server signing in at %s", was.MCP, a)
	}

	down.Close()
	outage := h.targetSubject(t)
	if !strings.Contains(h.said.String(), "the MCP server nofire of lease:team@12 is not applied: "+a+" could not be reached") {
		t.Fatalf("the run said %q, want the server left out for the outage: the fixture is wrong", h.said)
	}
	if wrap.ApprovalDigest(outage) != wrap.ApprovalDigest(was) {
		t.Errorf("the digest changed with the deployment down:\n%s", strings.Join(wrap.ApprovalChanges(was, outage), "\n"))
	}

	h.enroll(t)
	b := h.url
	now := h.targetSubject(t)
	if wrap.ApprovalDigest(now) == wrap.ApprovalDigest(was) {
		t.Fatalf("the approval given under %s covers the same lease from %s", a, b)
	}
	if got, want := wrap.ApprovalChanges(was, now), "mcp nofire signs in at "+b+", and signed in at "+a; !slices.Equal(got, []string{want}) {
		t.Errorf("the changes are %q, want the one line %q", got, want)
	}
	if !slices.Equal(now.Policies, was.Policies) || now.Policies[0].From != "lease:team@12" {
		t.Errorf("the policies are %+v and were %+v: the two leases are not the same scope, revision and document",
			now.Policies, was.Policies)
	}
}
