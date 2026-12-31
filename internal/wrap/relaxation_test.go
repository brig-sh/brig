package wrap

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
)

// The digests of the routes forge, aws, extra and rules of the fixtures below,
// declared by fromBrigfile. Computed with SHA-256 over the row written out by
// hand, whose routeDigest is that of the expanded route written out by hand,
// and not by the code under test.
const (
	forgeDigest = "sha256:e06f53311c083948534f223d2f5eb4e3de9c1f335524b55e63e7e9b88b9ae95d"
	awsDigest   = "sha256:7db1ea422911b347bb479d4fd666000bb392864c6987dbeb8700b274e52d86dc"
	extraDigest = "sha256:717b9127a528b0f95bbe0b2e5d0d3cc31f6b4ca3b8099d2cf5049ea1c4053211"
	rulesDigest = "sha256:e5ec42f1ca926bce6160f2de6d62147309803f86f9d0d953840b294b401a3a40"
)

const relaxedID = "7e1a0000-0000-4000-8000-000000000041"

var relaxedUntil = time.Now().Add(time.Hour).UTC().Truncate(time.Second)

// vendingRoute is a Brigfile's policy with a route that hands out cloud keys.
const vendingRoute = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: repo}
spec:
  routes:
    - name: aws
      preset: aws
      credential: {secretRef: {name: aws-ptr}}
`

// relaxedSet is the lease's set, with egress and the nofire server when mcp
// is set, and a relaxation with routes and tools beside it.
func relaxedSet(mcp bool, routes, tools []string) *PolicySet {
	set := leaseSet(true, mcp)
	set.Relaxation = &Relaxation{ID: relaxedID, NotAfter: relaxedUntil, Routes: routes, Tools: tools}
	return set
}

func appliedRoutes(c *Config) []string {
	var names []string
	for _, r := range c.routes {
		names = append(names, r.Name)
	}
	return names
}

// A route whose row hashes to an approved digest applies: it is registered
// with the relaxation's deadline, its secret stays on the host, the boot
// record names it, and the run says until when. The Brigfile's MCP server is
// still left out.
func TestARelaxationAppliesTheApprovedRoute(t *testing.T) {
	c, rt, out := targetLeaseRun(t, ownSet(t, repoRouteAndServer, fromBrigfile),
		leaseSource(relaxedSet(false, []string{forgeDigest}, nil)), nil, nil)
	if !slices.Equal(appliedRoutes(c), []string{"forge"}) || len(c.mcp) != 0 {
		t.Fatalf("routes %v and MCP servers %v, want the approved route alone", appliedRoutes(c), c.mcp)
	}
	for _, want := range []string{"until " + relaxedUntil.Format(time.RFC3339), "the Brigfile route forge",
		"Not applied: the MCP server nofire of repo"} {
		if !strings.Contains(out, want) {
			t.Errorf("Load printed %q, want %q in it", out, want)
		}
	}
	if strings.Contains(out, "the route forge of repo") {
		t.Errorf("Load printed %q, which names the applied route as not applied", out)
	}
	admitted(t, c)
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	_, broker := registeredMCP(t, c)
	if rt.boots != 1 || len(broker.registered) != 1 || len(broker.registered[0].Routes) != 1 {
		t.Fatalf("booted %d times and registered %+v", rt.boots, broker.registered)
	}
	if at := broker.registered[0].Routes[0].NotAfter; at == nil || !at.Equal(relaxedUntil) {
		t.Errorf("registered with deadline %v, want %v", at, relaxedUntil)
	}
	if !slices.Contains(c.routeSkipped, "forge-token") {
		t.Errorf("kept on the host %v, want forge-token", c.routeSkipped)
	}
	for _, v := range envOf(c.execSpec(set, []string{"claude"}, false).Env) {
		if strings.Contains(v.Value, "forge-secret-value") {
			t.Errorf("the secret reached the guest in %s", v.Name)
		}
	}
	got := BootRecords()[c.VMName].Relaxation
	if got == nil || got.ID != relaxedID || !got.NotAfter.Equal(relaxedUntil) ||
		!slices.Equal(got.Routes, []BootRoute{{Name: "forge", Digest: forgeDigest}}) {
		t.Errorf("the boot record holds %+v", got)
	}
}

// Only the route that was approved applies. An edit to its upstream, its
// secret or its git rewrite makes it another route, which is dropped and
// named, and a second route that was approved beside it stays.
func TestAnEditDropsOnlyTheEditedRoute(t *testing.T) {
	const extra = `    - name: extra
      upstream: https://extra.example.com
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      guest: {env: {EXTRA_URL: "{route.url}"}}
`
	both := strings.Replace(repoRouteAndServer, "  mcp:\n", extra+"  mcp:\n", 1)
	for name, tc := range map[string]struct {
		old, new string
		want     []string
	}{
		"no edit":     {"", "", []string{"forge", "extra"}},
		"upstream":    {"https://git.example.com\n", "https://evil.example.com\n", []string{"extra"}},
		"secret":      {"forge-token", "nofire-token", []string{"extra"}},
		"git rewrite": {`"https://git.example.com/"`, `"https://git.example.com/org/"`, []string{"extra"}},
	} {
		t.Run(name, func(t *testing.T) {
			doc := both
			if tc.old != "" {
				if doc = strings.Replace(both, tc.old, tc.new, 1); doc == both {
					t.Fatal("the edit changed nothing")
				}
			}
			c, _, out := targetLeaseRun(t, ownSet(t, doc, fromBrigfile),
				leaseSource(relaxedSet(false, []string{forgeDigest, extraDigest}, nil)), nil, nil)
			if got := appliedRoutes(c); !slices.Equal(got, tc.want) {
				t.Errorf("routes = %v, want %v", got, tc.want)
			}
			if tc.old != "" && !strings.Contains(out, "the route forge of repo, from "+fromBrigfile) {
				t.Errorf("Load printed %q, want the edited route named as not applied", out)
			}
		})
	}
}

// An edit to a part of the route that no other key of the row holds drops the
// route too: how the credential is sent, a request rule, the value of a guest
// variable. The rest of the row is checked to be unchanged, so the digest of
// the whole route is what drops it.
func TestAnEditOutsideTheRowsOtherKeysDropsTheRoute(t *testing.T) {
	const doc = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: repo}
spec:
  routes:
    - name: rules
      upstream: https://rules.example.com
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      guest: {env: {RULES_URL: "{route.url}"}}
      request: {allow: {methods: [GET], paths: ["/a&b/*"]}}
`
	rowOfDoc := func(t *testing.T, doc string) RouteRow {
		t.Helper()
		rows, err := BoundedRoutes(*ownSet(t, doc, fromBrigfile))
		if err != nil || len(rows) != 1 {
			t.Fatalf("BoundedRoutes = %+v, %v", rows, err)
		}
		return rows[0]
	}
	for name, tc := range map[string]struct {
		old, new string
		want     []string
	}{
		"no edit":         {"", "", []string{"rules"}},
		"inject":          {"Bearer {value}", "token {value}", nil},
		"request rule":    {"methods: [GET]", "methods: [GET, DELETE]", nil},
		"guest.env value": {"{route.url}", "{session.token}", nil},
	} {
		t.Run(name, func(t *testing.T) {
			edited := doc
			if tc.old != "" {
				if edited = strings.Replace(doc, tc.old, tc.new, 1); edited == doc {
					t.Fatal("the edit changed nothing")
				}
			}
			was, now := rowOfDoc(t, doc), rowOfDoc(t, edited)
			was.RouteDigest, now.RouteDigest = "", ""
			if !reflect.DeepEqual(was, now) {
				t.Fatalf("the edit changed the row beside its routeDigest: %+v, was %+v", now, was)
			}
			c, _, out := targetLeaseRun(t, ownSet(t, edited, fromBrigfile),
				leaseSource(relaxedSet(false, []string{rulesDigest}, nil)), nil, nil)
			if got := appliedRoutes(c); !slices.Equal(got, tc.want) {
				t.Errorf("routes = %v, want %v", got, tc.want)
			}
			if dropped := strings.Contains(out, "the route rules of repo, from "+fromBrigfile); dropped != (tc.want == nil) {
				t.Errorf("Load printed %q, want the route named as not applied only after an edit", out)
			}
		})
	}
}

// A route that vends never applies, though its digest is listed. The digest
// is checked to be the route's, or the test would pass for another reason.
func TestAVendingRouteNeverApplies(t *testing.T) {
	own := ownSet(t, vendingRoute, fromBrigfile)
	r, err := policy.ExpandRoute(own.Docs[0].Spec.Routes[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := rowOf(r, fromBrigfile).Digest(); got != awsDigest {
		t.Fatalf("the route's digest is %s, want %s", got, awsDigest)
	}
	c, _, out := targetLeaseRun(t, own, leaseSource(relaxedSet(false, []string{awsDigest}, nil)), nil, nil)
	if len(c.routes) != 0 || !strings.Contains(out, "Not applied: the route aws of repo") {
		t.Errorf("routes %v, and Load printed %q", appliedRoutes(c), out)
	}
	if _, err := BoundedRoutes(*own); err == nil || !strings.Contains(err.Error(), "route aws cannot be asked for: it vends cloud keys") {
		t.Errorf("BoundedRoutes = %v, want the vending route refused", err)
	}
}

// What is asked for is every route of the Brigfile and none of the person's
// own, with the digest the run compares.
func TestBoundedRoutesAreTheBrigfiles(t *testing.T) {
	set := ownSet(t, repoRouteAndServer, fromBrigfile)
	mine := mustPolicy(t, strings.Replace(ownRouteAndServer, "name: forge\n      upstream: https://git.example.com",
		"name: mine\n      upstream: https://mine.example.com", 1))
	mine.Spec.Routes[0].Guest.Git.InsteadOf = []string{"https://mine.example.com/"}
	set.Docs, set.Origins = append(set.Docs, mine), append(set.Origins, fromAttachment)
	rows, err := BoundedRoutes(*set)
	if err != nil || len(rows) != 1 || rows[0].Name != "forge" || rows[0].Digest() != forgeDigest {
		t.Errorf("BoundedRoutes = %+v, %v, want forge alone", rows, err)
	}
}

// recordRelaxed writes a boot at bootedAt under rec to the boot record of
// sandbox.
func recordRelaxed(t *testing.T, sandbox string, bootedAt time.Time, rec *BootRelaxation) {
	t.Helper()
	if err := updateBoots(func(all map[string]BootRecord) bool {
		all[sandbox] = BootRecord{BootedAt: bootedAt.UTC(), Policies: []BootPolicy{}, Relaxation: rec}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}

// staleRuntime is mcpRuntime whose running sandbox has a stale network when
// stale is set, so a run restarts it.
type staleRuntime struct {
	*mcpRuntime
	stale bool
}

func (r *staleRuntime) NetworkStale(string, string, string, runtime.Egress) bool { return r.stale }

// joiningRun is a running sandbox of the target with rec in its boot record,
// and one more run of the target into it under set, loaded and approved. A
// case sets what the run finds when it gets to the sandbox.
func joiningRun(t *testing.T, rec *BootRelaxation, set *PolicySet, hook MCPCredential,
	edit func(*Options)) (*Config, *staleRuntime, *fakeBroker, *bytes.Buffer) {
	t.Helper()
	p := targetLeaseHost(t, nil)
	id := ProjectIdentity("/src/a", "dev", "", "shipped")
	recordRelaxed(t, id.Sandbox, time.Now(), rec)
	if err := runtime.RecordBootedNet(id.Sandbox, NetIsolated.RuntimeNet()); err != nil {
		t.Fatal(err)
	}
	own := ownSet(t, repoRouteAndServer, fromBrigfile)
	mine := mustPolicy(t, `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: mine}
spec:
  routes:
    - name: mine
      upstream: https://mine.example.com
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      guest: {env: {MINE_TOKEN: "{session.token}"}}
`)
	own.Docs, own.Origins = append(own.Docs, mine), append(own.Origins, fromAttachment)
	tg := &Target{Name: "dev", Root: "/src/a", Brigfile: "/src/a/Brigfile", ProfileAlias: "shipped",
		ProfileSource: "builtin:claude-code"}
	buf := noteOf(t)
	rt := &staleRuntime{mcpRuntime: &mcpRuntime{livenessRuntime: &livenessRuntime{running: true}}}
	o := Options{Identity: &id, Target: tg, Policies: own, PolicySource: leaseSource(set), MCPCredential: hook}
	if edit != nil {
		edit(&o)
	}
	c := loadMCP(t, p, o, rt)
	rt.workspace = c.Workspace
	c.OpenStore = func() (creds.SecretReader, error) {
		return fakeSecretStore{"forge-token": "f", "other-mcp": "o", "nofire-token": nofireSecret}, nil
	}
	broker := &fakeBroker{}
	c.broker = broker
	admitted(t, c)
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	return c, rt, broker, buf
}

// relaxedSandbox is joiningRun, and has the run join the sandbox.
func relaxedSandbox(t *testing.T, rec *BootRelaxation, set *PolicySet, hook MCPCredential) (*Config, *fakeBroker, string) {
	t.Helper()
	c, rt, broker, buf := joiningRun(t, rec, set, hook, nil)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 0 {
		t.Fatal("the run booted the sandbox again")
	}
	return c, broker, buf.String()
}

// deadlines are the routes of the last registration with their deadlines.
func deadlines(b *fakeBroker) map[string]*time.Time {
	out := map[string]*time.Time{}
	if len(b.registered) > 0 {
		for _, r := range b.registered[len(b.registered)-1].Routes {
			out[r.Route.Name] = r.NotAfter
		}
	}
	return out
}

func mintedFor(b *fakeBroker) []string {
	var names []string
	for _, m := range b.minted {
		names = append(names, m.Route)
	}
	return names
}

// A sandbox started before the relaxation was approved gains neither a route
// nor a tool from it, and the run says why.
func TestARelaxationIsNotAppliedToARunningSandbox(t *testing.T) {
	var runs []MCPCredentialRun
	for name, rec := range map[string]*BootRelaxation{
		"started under none": nil,
		"started under another": {ID: "earlier", NotAfter: relaxedUntil.Add(-30 * time.Minute),
			Tools: []string{"nofire_old"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, broker, out := relaxedSandbox(t, rec, relaxedSet(true, []string{forgeDigest}, []string{"nofire_new"}),
				buildsCredential(&runs))
			if got := appliedRoutes(c); !slices.Equal(got, []string{"mine"}) {
				t.Errorf("routes = %v, want the person's own alone", got)
			}
			if tools := broker.mcp[c.VMName].Servers[0].Server.Tools.Allow; !slices.Equal(tools, leaseTools) {
				t.Errorf("tools = %v, want the lease's", tools)
			}
			if !strings.Contains(out, "came after "+c.VMName+" started") {
				t.Errorf("printed %q", out)
			}
		})
	}
}

// A target's run that joins a sandbox booted under the same relaxation, which
// got only a part of it, leaves an approved route out and says how to get it.
// It says nothing when the sandbox has every approved route of the Brigfile.
func TestAJoiningTargetSaysWhichRoutesItLeavesOut(t *testing.T) {
	const leftOut = " runs without the Brigfile routes that the relaxation 7e1a0000-0000-4000-8000-000000000041 " +
		"allows and this run left out. Stop the sandbox with `brig stop` and run again to start with them"
	for name, tc := range map[string]struct {
		rec    *BootRelaxation
		routes []string
		want   []string
		says   bool
	}{
		"tools alone": {&BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Tools: []string{"nofire_new"}},
			[]string{forgeDigest}, []string{"mine"}, true},
		"another route": {&BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Routes: []BootRoute{{Name: "extra", Digest: extraDigest}}},
			[]string{forgeDigest, extraDigest}, []string{"mine"}, true},
		"started with it": {forgeBoot(relaxedID), []string{forgeDigest}, []string{"forge", "mine"}, false},
		"not declared here": {&BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Tools: []string{"nofire_new"}},
			[]string{extraDigest}, []string{"mine"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var runs []MCPCredentialRun
			c, _, out := relaxedSandbox(t, tc.rec, relaxedSet(true, tc.routes, []string{"nofire_new"}), buildsCredential(&runs))
			if got := appliedRoutes(c); !slices.Equal(got, tc.want) {
				t.Errorf("routes = %v, want %v", got, tc.want)
			}
			if got := strings.Contains(out, c.VMName+leftOut); got != tc.says {
				t.Errorf("printed %q, want the routes said: %v", out, tc.says)
			}
			if strings.Contains(out, "came after") || strings.Contains(out, "got none") {
				t.Errorf("printed %q of a sandbox the relaxation gave a part of itself", out)
			}
		})
	}
}

// Once the relaxation is over, a call into the sandbox it was booted under
// keeps the registration as it was, deadline included: another set of routes
// would revoke the tokens of the agent already running. The route gets no
// token, and the person's own does.
func TestAnEndedRelaxationKeepsThePersonsRoutes(t *testing.T) {
	rec := &BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Routes: []BootRoute{{Name: "forge", Digest: forgeDigest}}}
	for name, tc := range map[string]struct {
		set    *PolicySet
		minted []string
	}{
		"still held": {relaxedSet(false, []string{forgeDigest}, nil), []string{"forge", "mine"}},
		"ended":      {leaseSet(true, false), []string{"mine"}},
		"changed": {func() *PolicySet {
			s := relaxedSet(false, []string{forgeDigest}, nil)
			s.Relaxation.NotAfter = relaxedUntil.Add(time.Minute)
			return s
		}(), []string{"mine"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, broker, _ := relaxedSandbox(t, rec, tc.set, nil)
			got := deadlines(broker)
			if at := got["forge"]; at == nil || !at.Equal(relaxedUntil) || len(got) != 2 || got["mine"] != nil {
				t.Errorf("registered %v, want forge with its deadline and mine with none", got)
			}
			minted := mintedFor(broker)
			slices.Sort(minted)
			if !slices.Equal(minted, tc.minted) {
				t.Errorf("minted for %v, want %v", minted, tc.minted)
			}
			if len(broker.forgotten) != 0 || len(broker.routesForgotten) != 0 {
				t.Error("the registration was removed")
			}
			if v := envOf(c.routeVars)["MINE_TOKEN"].Value; v == "" {
				t.Error("the person's own route got no token")
			}
		})
	}
}

// A run that joins a sandbox after the relaxation ended gets no token for the
// route, so the store need not hold a secret that only this route names. The
// secret stays out of the guest. It is still needed while the route holds,
// when another route or an MCP server names it, and when the relaxation active
// now lists the route again, since a restart would bring the route back.
func TestAJoiningRunNeedsNoSecretOfAnEndedRoute(t *testing.T) {
	for name, tc := range map[string]struct {
		set   *PolicySet
		edit  func(*Options)
		needs bool
	}{
		"ended":      {leaseSet(true, false), nil, false},
		"still held": {relaxedSet(false, []string{forgeDigest}, nil), nil, true},
		"listed by another": {func() *PolicySet {
			s := relaxedSet(false, []string{forgeDigest}, nil)
			s.Relaxation.ID = "another"
			return s
		}(), nil, true},
		"named by another route": {leaseSet(true, false), func(o *Options) {
			o.Policies.Docs[1].Spec.Routes[0].Credential.SecretRef.Name = "forge-token"
		}, true},
		"named by an MCP server": {leaseSet(true, false), func(o *Options) {
			server := mustPolicy(t, ownRouteAndServer).Spec.MCP[0]
			server.Credential.SecretRef.Name = "forge-token"
			o.Policies.Docs[1].Spec.MCP = []v1alpha1.MCPServer{server}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			c, rt, broker, _ := joiningRun(t, forgeBoot(relaxedID), tc.set, nil, tc.edit)
			c.OpenStore = func() (creds.SecretReader, error) { return fakeSecretStore{"other-mcp": "o"}, nil }
			err := c.routeStoreRefusal(c.checkRouteStore())
			if (err != nil) != tc.needs || (err != nil && !strings.Contains(err.Error(), "forge-token")) {
				t.Errorf("the store check = %v, want a refusal for forge-token: %v", err, tc.needs)
			}
			if delivers(c, "forge-token") || !slices.Contains(c.routeSkipped, "forge-token") {
				t.Errorf("forge-token is not withheld from the guest: %v", c.routeSkipped)
			}
			if tc.needs {
				return
			}
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if got := mintedFor(broker); rt.boots != 0 || !slices.Equal(got, []string{"mine"}) {
				t.Errorf("booted %d times and minted for %v, want the person's own route alone", rt.boots, got)
			}
		})
	}
}

// A run started while the relaxation is active gets the lease's tools and the
// added ones, and the lease's own document is not changed by it.
func TestARelaxationAddsTools(t *testing.T) {
	var runs []MCPCredentialRun
	set := relaxedSet(true, nil, []string{"nofire_new", leaseTools[0]})
	c, _, out := leaseRun(t, "", leaseSource(set), buildsCredential(&runs), nil)
	servers, _ := registeredMCP(t, c)
	want := append(slices.Clone(leaseTools), "nofire_new")
	if got := servers["nofire"].Server.Tools.Allow; !slices.Equal(got, want) {
		t.Errorf("tools = %v, want %v", got, want)
	}
	if got := set.Docs[0].Spec.MCP[0].Tools.Allow; !slices.Equal(got, leaseTools) {
		t.Errorf("the lease's document was changed to %v", got)
	}
	if !strings.Contains(out, "nofire_new") || !strings.Contains(out, relaxedUntil.Format(time.RFC3339)) {
		t.Errorf("Load printed %q, want the tools and the end", out)
	}
	if rec := BootRecords()[c.VMName].Relaxation; rec == nil || len(rec.Tools) != 2 {
		t.Errorf("the boot record holds %+v", rec)
	}
}

// A nofire server that cannot be served brings no tools, so the run does not
// say it has them. The boot record holds them, as the run declared them. The
// route approved beside them still applies, is named and is recorded.
func TestARelaxationGivesNoToolsOfAnUnservedServer(t *testing.T) {
	c, rt, out := targetLeaseRun(t, ownSet(t, repoRouteAndServer, fromBrigfile),
		leaseSource(relaxedSet(true, []string{forgeDigest}, []string{"nofire_new"})), unreachableLease, nil)
	if len(c.mcp) != 0 || len(c.mcpUnserved) != 1 {
		t.Fatalf("the run serves %+v and leaves %+v unserved: the fixture is wrong", c.mcp, c.mcpUnserved)
	}
	if strings.Contains(out, "nofire_new") || !strings.Contains(out, "lets this run have the Brigfile route forge, until") {
		t.Errorf("Load printed %q, want the route granted and no tool", out)
	}
	admitted(t, c)
	registeredMCP(t, c)
	rec := BootRecords()[c.VMName].Relaxation
	if rt.boots != 1 || rec == nil || !slices.Equal(rec.Tools, []string{"nofire_new"}) ||
		!slices.Equal(rec.Routes, []BootRoute{{Name: "forge", Digest: forgeDigest}}) {
		t.Errorf("booted %d times and the boot record holds %+v, want the route and the declared tool", rt.boots, rec)
	}
}

// A set with no nofire server gains none, and a relaxation that would open
// every tool stops the run.
func TestARelaxationCannotAddAServerOrAWildcard(t *testing.T) {
	c, _, out := leaseRun(t, "", leaseSource(relaxedSet(false, nil, []string{"nofire_new"})), nil, nil)
	if len(c.mcp)+len(c.mcpUnserved) != 0 || strings.Contains(out, "nofire_new") {
		t.Errorf("servers %v, and Load printed %q", c.mcp, out)
	}
	p, home := mcpSession(t, "")
	_, err := Load(p, Options{Workspace: home, PolicySource: leaseSource(relaxedSet(true, nil, []string{"*"}))}, nil)
	if err == nil || !strings.Contains(err.Error(), "allows every tool") {
		t.Errorf("Load = %v, want a refusal", err)
	}
}

// A run that expected to boot the sandbox and finds one another run booted
// meanwhile, with no relaxation, does not register its routes there.
func TestARelaxationIsNotCarriedIntoAnotherRunsBoot(t *testing.T) {
	c, rt, _ := targetLeaseRun(t, ownSet(t, repoRouteAndServer, fromBrigfile),
		leaseSource(relaxedSet(false, []string{forgeDigest}, nil)), nil, nil)
	admitted(t, c)
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	if err := runtime.RecordBootedNet(c.VMName, NetIsolated.RuntimeNet()); err != nil {
		t.Fatal(err)
	}
	rt.running, c.netRecovery = true, networkNoRecovery
	broker := &fakeBroker{}
	c.broker = broker
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "another run started the sandbox") || len(broker.registered) != 0 {
		t.Errorf("EnsureRunning = %v, registered %+v", err, broker.registered)
	}
}

// Without a boot record no agent could end the routes early, so a boot that
// cannot be recorded ends them itself.
func TestABootThatCannotBeRecordedEndsTheRelaxedRoutes(t *testing.T) {
	c, rt, _ := targetLeaseRun(t, ownSet(t, repoRouteAndServer, fromBrigfile),
		leaseSource(relaxedSet(false, []string{forgeDigest}, nil)), nil, nil)
	admitted(t, c)
	dir, err := StateDir()
	if err != nil {
		t.Fatal(err)
	}
	// From the boot on: a run finds a file that is bad before it, and refuses.
	rt.onRun = func() {
		if err := os.WriteFile(filepath.Join(dir, bootRecordName), []byte("not json"), 0o600); err != nil {
			t.Error(err)
		}
	}
	var out bytes.Buffer
	c.Err = &out
	_, broker := registeredMCP(t, c)
	if !slices.Equal(broker.routesEnded, []string{"forge"}) {
		t.Errorf("ended %v, want forge", broker.routesEnded)
	}
}

// forgeBoot is the boot record of a sandbox that relaxation id gave the route
// forge.
func forgeBoot(id string) *BootRelaxation {
	return &BootRelaxation{ID: id, NotAfter: relaxedUntil, Routes: []BootRoute{{Name: "forge", Digest: forgeDigest}}}
}

// A run that Load took to join a sandbox, and that has to boot one after all,
// goes by the relaxation active now and not by the old boot's. A route that
// ended is not registered again. One that the relaxation of now lists too
// applies with its deadline. One that came after the sandbox started was not
// in what the target was approved with, so it is not added, and the run says
// how to get it. It says so too when the old boot was under the same relaxation
// and did not have the route.
func TestARestartDecidesTheRelaxationAgain(t *testing.T) {
	r1 := relaxedSet(false, []string{forgeDigest}, nil)
	for name, tc := range map[string]struct {
		rec  *BootRelaxation
		set  *PolicySet
		want []string
		id   string
		says string
	}{
		"still held": {forgeBoot(relaxedID), r1, []string{"forge", "mine"}, relaxedID, ""},
		"ended":      {forgeBoot(relaxedID), leaseSet(true, false), []string{"mine"}, "", ""},
		"replaced":   {forgeBoot("earlier"), r1, []string{"forge", "mine"}, relaxedID, "lets this run have the Brigfile route forge"},
		"came after": {nil, r1, []string{"mine"}, relaxedID, "run again to be asked for it"},
		"left out": {&BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Routes: []BootRoute{{Name: "extra", Digest: extraDigest}}},
			r1, []string{"mine"}, relaxedID, "run again to be asked for it"},
	} {
		for how, find := range map[string]func(*staleRuntime){
			"restarted":         func(rt *staleRuntime) { rt.stale = true },
			"stopped meanwhile": func(rt *staleRuntime) { rt.running = false },
		} {
			t.Run(name+"/"+how, func(t *testing.T) {
				c, rt, broker, buf := joiningRun(t, tc.rec, tc.set, nil, nil)
				loaded := buf.Len()
				find(rt)
				if err := c.EnsureRunning(creds.Set{}); err != nil {
					t.Fatal(err)
				}
				got := deadlines(broker)
				var names []string
				for n := range got {
					names = append(names, n)
				}
				slices.Sort(names)
				minted := mintedFor(broker)
				slices.Sort(minted)
				if rt.boots != 1 || !slices.Equal(names, tc.want) || !slices.Equal(minted, tc.want) {
					t.Errorf("booted %d times, registered %v and minted for %v, want %v", rt.boots, names, minted, tc.want)
				}
				if at := got["forge"]; slices.Contains(tc.want, "forge") && (at == nil || !at.Equal(relaxedUntil)) {
					t.Errorf("forge ends at %v, want %v", at, relaxedUntil)
				}
				rec := BootRecords()[c.VMName].Relaxation
				if (rec == nil) != (tc.id == "") || (rec != nil && (rec.ID != tc.id || len(rec.Routes) != len(tc.want)-1)) {
					t.Errorf("the boot record holds %+v, want the relaxation %q with its routes", rec, tc.id)
				}
				if out := buf.String()[loaded:]; (tc.says == "") != (out == "") || !strings.Contains(out, tc.says) {
					t.Errorf("the restart printed %q, want %q in it", out, tc.says)
				}
			})
		}
	}
}

// Nobody is asked to approve the run of a profile, so its restart gets the
// tools of a relaxation that came after the old boot, and says so.
func TestARestartOfAProfileGetsTheToolsActiveNow(t *testing.T) {
	var runs []MCPCredentialRun
	p, home, up := runningMCPSandbox(t)
	rt := &staleRuntime{mcpRuntime: up, stale: true}
	set := relaxedSet(true, nil, []string{"nofire_new"})
	buf := noteOf(t)
	c := loadMCP(t, p, Options{Workspace: home, NoProject: true, PolicySource: leaseSource(set),
		MCPCredential: buildsCredential(&runs)}, rt)
	loaded := buf.Len()
	servers, _ := registeredMCP(t, c)
	want := append(slices.Clone(leaseTools), "nofire_new")
	if got := servers["nofire"].Server.Tools.Allow; rt.boots != 1 || !slices.Equal(got, want) {
		t.Errorf("booted %d times with the tools %v, want %v", rt.boots, got, want)
	}
	if out := buf.String()[loaded:]; !strings.Contains(out, "lets this run have the nofire tool nofire_new") {
		t.Errorf("the restart printed %q, want the tool named", out)
	}
	if rec := BootRecords()[c.VMName].Relaxation; rec == nil || !slices.Equal(rec.Tools, []string{"nofire_new"}) {
		t.Errorf("the boot record holds %+v", rec)
	}
	if got := set.Docs[0].Spec.MCP[0].Tools.Allow; !slices.Equal(got, leaseTools) {
		t.Errorf("the lease's document was changed to %v", got)
	}
}

// The restart of a run with no target adds the tools and no route, since Load
// left the routes out. It says so when the Brigfile declares one of them, also
// when the old boot was under the same relaxation. The boot record names only
// what applied.
func TestARestartSaysWhichRoutesItLeavesOut(t *testing.T) {
	for name, tc := range map[string]struct {
		rec    *BootRelaxation
		digest string
		says   bool
	}{
		"came after":         {nil, forgeDigest, true},
		"tools alone before": {&BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Tools: []string{"nofire_new"}}, forgeDigest, true},
		"not declared here":  {nil, extraDigest, false},
	} {
		t.Run(name, func(t *testing.T) {
			var runs []MCPCredentialRun
			p, home, up := runningMCPSandbox(t)
			recordRelaxed(t, "brig-claude-code", time.Now(), tc.rec)
			rt := &staleRuntime{mcpRuntime: up, stale: true}
			buf := noteOf(t)
			c := loadMCP(t, p, Options{Workspace: home, NoProject: true, Policies: ownSet(t, repoRouteAndServer, fromBrigfile),
				PolicySource:  leaseSource(relaxedSet(true, []string{tc.digest}, []string{"nofire_new"})),
				MCPCredential: buildsCredential(&runs)}, rt)
			loaded := buf.Len()
			servers, broker := registeredMCP(t, c)
			if got := servers["nofire"].Server.Tools.Allow; rt.boots != 1 || !slices.Contains(got, "nofire_new") {
				t.Fatalf("booted %d times with the tools %v, want one boot with the added tool", rt.boots, got)
			}
			if len(broker.registered) != 0 {
				t.Errorf("registered %+v, want no route", broker.registered)
			}
			out := buf.String()[loaded:]
			if got := strings.Contains(out, "again without the Brigfile routes that the relaxation "+relaxedID); got != tc.says {
				t.Errorf("the restart printed %q, want the routes said: %v", out, tc.says)
			}
			if rec := BootRecords()[c.VMName].Relaxation; rec == nil || rec.ID != relaxedID || len(rec.Routes) != 0 {
				t.Errorf("the boot record holds %+v, want the relaxation with no route", rec)
			}
		})
	}
}

// A run that asks for another network restarts the sandbox, which Load knows.
// The relaxation active now is then laid out before the approval, so the
// approval covers it and the new boot has it.
func TestAChangedNetworkGetsTheRelaxationActiveNow(t *testing.T) {
	c, rt, broker, buf := joiningRun(t, nil, relaxedSet(false, []string{forgeDigest}, nil), nil,
		func(o *Options) {
			o.Network = "shared"
			// The posture of the old boot is read for a session of the index.
			if err := writeSessionIndex(map[string]sessionEntry{o.Identity.Key: {Home: t.TempDir(), Sandbox: o.Identity.Sandbox}}); err != nil {
				t.Fatal(err)
			}
		})
	if s := subjectOf(t, c); len(s.Routes) != 2 {
		t.Errorf("the approval covers %+v, want forge and mine", s.Routes)
	}
	if strings.Contains(buf.String(), "came after") {
		t.Errorf("Load printed %q of a sandbox this run restarts", buf)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if at := deadlines(broker)["forge"]; rt.boots != 1 || at == nil || !at.Equal(relaxedUntil) {
		t.Errorf("booted %d times with forge until %v, want one boot until %v", rt.boots, at, relaxedUntil)
	}
}

// A boot under a relaxation of which nothing applies records its id, so the
// next run does not say that the relaxation came after the sandbox started.
func TestARelaxationThatGaveNothingIsRecorded(t *testing.T) {
	set := relaxedSet(false, []string{extraDigest}, nil)
	c, rt, _ := targetLeaseRun(t, ownSet(t, repoRouteAndServer, fromBrigfile), leaseSource(set), nil, nil)
	admitted(t, c)
	registeredMCP(t, c)
	rec := BootRecords()[c.VMName].Relaxation
	if rt.boots != 1 || rec == nil || rec.ID != relaxedID || len(rec.Routes)+len(rec.Tools) != 0 {
		t.Fatalf("booted %d times and the boot record holds %+v, want the id alone", rt.boots, rec)
	}
	_, broker, out := relaxedSandbox(t, rec, set, nil)
	if strings.Contains(out, "came after") || !strings.Contains(out, "was started under the relaxation "+relaxedID+" and got none") {
		t.Errorf("the next run printed %q", out)
	}
	if got := deadlines(broker); len(got) != 1 {
		t.Errorf("registered %v, want the person's own route alone", got)
	}
}

// While a relaxation holds, a run into the sandbox it added tools to has the
// digest the target was approved with. Once it is over the run declares fewer
// tools, so it is asked again, once.
func TestAnEndedRelaxationOfToolsAsksAgain(t *testing.T) {
	var runs []MCPCredentialRun
	rec := &BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil, Tools: []string{"nofire_new"}}
	digest := func(rec *BootRelaxation, set *PolicySet, edit func(*Options)) string {
		c, _, _, _ := joiningRun(t, rec, set, buildsCredential(&runs), edit)
		s := subjectOf(t, c)
		// Each run is on a host of its own here, and its home is not what is
		// compared.
		s.Mounts = nil
		return ApprovalDigest(s)
	}
	held := relaxedSet(true, nil, []string{"nofire_new"})
	before, again := digest(rec, held, nil), digest(rec, held, nil)
	after, next := digest(rec, leaseSet(true, true), nil), digest(rec, leaseSet(true, true), nil)
	if before != again {
		t.Error("the digest changed while the relaxation holds")
	}
	if before == after {
		t.Error("the digest did not change with the end of the relaxation")
	}
	if after != next {
		t.Error("the digest changed again after the end")
	}
	// A route stays registered in the sandbox after its end, so a run that
	// joins it declares the same.
	routed := digest(forgeBoot(relaxedID), relaxedSet(false, []string{forgeDigest}, nil), nil)
	if routed != digest(forgeBoot(relaxedID), leaseSet(true, false), nil) {
		t.Error("the end of a relaxation of routes changed the digest of a run that joins")
	}
}

// A sandbox that starts while the nofire server cannot be served is started
// with the tools declared. The next run into it, with the server back, has the
// same approval digest and the tools, and does not say that the relaxation
// came late.
func TestAnOutageAtTheBootKeepsTheApproval(t *testing.T) {
	var runs []MCPCredentialRun
	host := targetLeaseHost(t, nil)
	source := leaseSource(relaxedSet(true, nil, []string{"nofire_new"}))
	own := func() *PolicySet { return ownSet(t, repoRouteAndServer, fromBrigfile) }
	boot, rt, out := targetLeaseLoad(t, host, own(), source, unreachableLease)
	if strings.Contains(out, "nofire_new") {
		t.Errorf("Load printed %q in the outage, want no tool", out)
	}
	was := admitted(t, boot)
	registeredMCP(t, boot)
	if rt.boots != 1 {
		t.Fatalf("booted %d times", rt.boots)
	}

	id := ProjectIdentity("/src/a", "dev", "", "shipped")
	tg := &Target{Name: "dev", Root: "/src/a", Brigfile: "/src/a/Brigfile", ProfileAlias: "shipped",
		ProfileSource: "builtin:claude-code"}
	buf := noteOf(t)
	rt.running = true
	next := loadMCP(t, host, Options{Identity: &id, Target: tg, Policies: own(), PolicySource: source,
		MCPCredential: buildsCredential(&runs)}, rt)
	if now := admitted(t, next); ApprovalDigest(now) != ApprovalDigest(was) {
		t.Errorf("the digest changed after the outage:\n%s", strings.Join(ApprovalChanges(was, now), "\n"))
	}
	if strings.Contains(buf.String(), "came after") || !strings.Contains(buf.String(), "the nofire tool nofire_new") {
		t.Errorf("Load printed %q, want the tool named and no late relaxation", buf)
	}
	servers, _ := registeredMCP(t, next)
	if got := servers["nofire"].Server.Tools; rt.boots != 1 || got == nil || !slices.Contains(got.Allow, "nofire_new") {
		t.Errorf("booted %d times and registered %+v, want the running sandbox to have the tool", rt.boots, servers)
	}
}

// Another run stopped the sandbox and booted it again while this one waited at
// a prompt. This run goes by the old boot, so it registers nothing unless the
// new boot has the same routes. That holds for a run that joins a relaxed
// sandbox and for one that wants no relaxation, whose smaller set of routes
// would revoke the tokens of the agent running there.
func TestAJoinedRunIsRefusedInAnotherRunsBoot(t *testing.T) {
	held := relaxedSet(false, []string{forgeDigest}, nil)
	for name, tc := range map[string]struct {
		was, now *BootRelaxation
		set      *PolicySet
		refused  bool
	}{
		"rebooted without the relaxation":      {forgeBoot(relaxedID), nil, held, true},
		"rebooted under another":               {forgeBoot(relaxedID), forgeBoot("another"), held, true},
		"rebooted under the same":              {forgeBoot(relaxedID), forgeBoot(relaxedID), held, false},
		"wants none, rebooted under one":       {nil, forgeBoot(relaxedID), leaseSet(true, false), true},
		"no lease, rebooted under one":         {nil, forgeBoot(relaxedID), nil, true},
		"wants none, rebooted under none":      {nil, nil, leaseSet(true, false), false},
		"wants none, one that gave it nothing": {nil, &BootRelaxation{ID: relaxedID, NotAfter: relaxedUntil}, leaseSet(true, false), false},
	} {
		t.Run(name, func(t *testing.T) {
			c, rt, broker, _ := joiningRun(t, tc.was, tc.set, nil, nil)
			recordRelaxed(t, c.VMName, time.Now().Add(time.Second), tc.now)
			err := c.EnsureRunning(creds.Set{})
			if !tc.refused {
				if err != nil || len(broker.registered) != 1 {
					t.Errorf("EnsureRunning = %v, registered %+v, want the run to go on", err, broker.registered)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "another run started the sandbox") {
				t.Errorf("EnsureRunning = %v, want a refusal", err)
			}
			if rt.boots != 0 || len(broker.calls) != 0 || len(broker.minted) != 0 {
				t.Errorf("booted %d times, and the broker was asked %v", rt.boots, broker.calls)
			}
		})
	}
}

// With no lease a run into a sandbox that was up under a relaxation at Load
// goes on: nobody booted it since, and running again would change nothing.
func TestARunWithNoLeaseJoinsARelaxedSandbox(t *testing.T) {
	c, _, broker, _ := joiningRun(t, forgeBoot(relaxedID), nil, nil, nil)
	if err := c.EnsureRunning(creds.Set{}); err != nil || len(broker.registered) != 1 {
		t.Errorf("EnsureRunning = %v, registered %+v", err, broker.registered)
	}
}
