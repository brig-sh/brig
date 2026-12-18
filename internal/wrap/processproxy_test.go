package wrap

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
)

// proxyCaps is what a hull that joins a process sandbox on macOS to a
// gateway of its own as a proxy member reports.
var proxyCaps = runtime.ProcessCaps{Init: true, Proxy: true}

// macOSProxyHull is the macOS process hull stub that reports processInit and
// processProxy, and whose inspect record names the proxy.
func macOSProxyHull(script string) string {
	return hullstub.MacOSProcessWith(script, hullstub.Caps{Init: true, Proxy: true,
		Inspect: `"init":"hull","proxyAddr":"127.0.0.1:5000"`})
}

// hostRules is an egress that names a host, which Seatbelt alone cannot
// enforce and a proxy member's gateway does.
var hostRules = policy.Egress{Default: "deny", Allow: []policy.Rule{{Host: "api.example.com"}}}

// hostRulesPolicy is claudeAndGitHub with an allow rule that names a host.
const hostRulesPolicy = claudeAndGitHub + "  egress: {default: deny, allow: [{host: api.example.com}]}\n"

// A proxy member keeps the posture it asked for: an isolated run is handed
// to hull as isolated, with the policy's host rules, so hull starts the
// gateway it joins with them. An offline run stays offline. On a hull
// without the proxy both are handed over as no network, as before.
func TestAProxyCapableMacOSProcessRunKeepsItsPosture(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "")
	rt := newProcessRuntime(t)
	rt.caps = proxyCaps
	c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "isolated"}, rt)
	if !c.macProxy() {
		t.Fatal("the run is not a proxy member")
	}
	c.Egress = hostRules
	spec := c.backendSpec(c.hypervisor())
	if spec.Net != "isolated" {
		t.Errorf("a proxy member's isolated run is handed to hull as %q", spec.Net)
	}
	if !slices.Contains(spec.Egress.Allow, runtime.Rule{Host: "api.example.com"}) {
		t.Errorf("the spec does not carry the policy's host rule: %+v", spec.Egress)
	}
	off := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "offline"}, rt)
	if got := off.backendSpec("").Net; got != "none" {
		t.Errorf("a proxy member's offline run is handed to hull as %q", got)
	}

	plain := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "isolated"}, newProcessRuntime(t))
	if plain.macProxy() {
		t.Fatal("a hull that reports no proxy made the run a proxy member")
	}
	if got := plain.backendSpec("").Net; got != "none" {
		t.Errorf("an isolated run on a hull without the proxy is handed to hull as %q", got)
	}
}

// A policy with an allow rule that names a host passes the backend check on
// a hull that reports processProxy, whose gateway enforces it, and is
// refused on one that does not, as a CapabilityError, so brig exits 7.
func TestAPolicyWithHostRulesRunsOnAProxyMemberAndNotWithoutOne(t *testing.T) {
	cfg, _, _ := processConfig(t, hostRulesPolicy, macOSProxyHull)
	if !cfg.macProxy() {
		t.Fatalf("the run is not a proxy member: caps %+v", cfg.processCaps())
	}
	spec := cfg.backendSpec(cfg.hypervisor())
	if spec.Net != "isolated" || !slices.Contains(spec.Egress.Allow, runtime.Rule{Host: "api.example.com"}) {
		t.Errorf("the spec asks for %q with %+v", spec.Net, spec.Egress)
	}
	if err := cfg.checkBackend(cfg.hypervisor()); err != nil {
		t.Errorf("a proxy member refused a policy with host rules: %v", err)
	}

	plain, _, _ := processConfig(t, hostRulesPolicy, hullstub.MacOSProcess)
	if plain.macProxy() {
		t.Fatal("a hull that reports no proxy made the run a proxy member")
	}
	err := plain.checkBackend(plain.hypervisor())
	var ce *runtime.CapabilityError
	if !errors.As(err, &ce) {
		t.Fatalf("a policy with host rules on a hull without the proxy: %v", err)
	}
	if ce.State != runtime.CannotEnforce {
		t.Errorf("the refusal says %s", ce.State)
	}
}

// staleProcessRuntime is a processRuntime that answers NetworkStale, and
// counts the times it is asked.
type staleProcessRuntime struct {
	*processRuntime
	asked int
}

func (r *staleProcessRuntime) NetworkStale(string, string, string, runtime.Egress) bool {
	r.asked++
	return true
}

// A proxy member's rules are on a gateway of its own, so a run asks the
// runtime whether that gateway is stale. A process sandbox on a hull without
// the proxy has no gateway, and the runtime is not asked.
func TestAProxyMemberIsCheckedForAStaleNetwork(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "")
	proxied := &staleProcessRuntime{processRuntime: newProcessRuntime(t)}
	proxied.caps = proxyCaps
	c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "isolated"}, proxied)
	if !c.networkStale() || proxied.asked != 1 {
		t.Errorf("a proxy member was not asked for a stale network: stale %v, asked %d", c.networkStale(),
			proxied.asked)
	}

	plain := &staleProcessRuntime{processRuntime: newProcessRuntime(t)}
	n := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "isolated"}, plain)
	if n.networkStale() || plain.asked != 0 {
		t.Errorf("a process sandbox without the proxy was asked: asked %d", plain.asked)
	}
}

// gatewayRuntime is a processRuntime that keeps a proxy member's gateway as
// hull's runProcess does: an isolated process boot on a hull with the proxy
// starts its gateway with runtime.ProxyMemberEgress of the egress it is
// handed, and its record then names the proxy. NetworkStale compares that
// gateway's egress with the one it is asked about, as hull compares the
// recorded spec, and counts the times it is asked.
type gatewayRuntime struct {
	*processRuntime
	gateway *runtime.Egress
	asked   int
}

func (r *gatewayRuntime) Run(spec runtime.RunSpec) error {
	r.gateway, r.rec.ProxyAddr = nil, ""
	if spec.Isolation == runtime.IsolationModeProcess && spec.Net == "isolated" && r.caps.Proxy {
		e := runtime.ProxyMemberEgress(spec.Egress)
		r.gateway, r.rec.ProxyAddr = &e, "127.0.0.1:5000"
	}
	return r.processRuntime.Run(spec)
}

func (r *gatewayRuntime) NetworkStale(_, _, net string, e runtime.Egress) bool {
	r.asked++
	if net != "isolated" {
		return r.gateway != nil
	}
	return r.gateway == nil || !reflect.DeepEqual(*r.gateway, e)
}

// The egress a proxy member's boot records on its gateway is the egress the
// next run of it compares against, so a policy with no egress default, which
// the gateway starts as deny, does not restart the sandbox on every run, and
// a changed one does. The answer comes from the sandbox's own record: with
// hull's report gone, as when `hull version` fails or is late, the running
// proxy member is still asked about, and a changed policy still restarts it.
func TestAProxyMemberIsComparedWithTheEgressItsBootRecorded(t *testing.T) {
	isolateHome(t)
	rt := &gatewayRuntime{processRuntime: newProcessRuntime(t)}
	rt.caps = proxyCaps
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess, Network: "isolated"}, rt)
	c.Egress = policy.Egress{Allow: []policy.Rule{{Host: "api.example.com"}}}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.gateway == nil || rt.gateway.Default != "deny" {
		t.Fatalf("the boot started its gateway with %+v", rt.gateway)
	}
	rt.running = true
	if c.networkStale() {
		t.Error("a proxy member reads stale against the egress its own boot recorded")
	}
	rt.caps = runtime.ProcessCaps{}
	if c.macProxy() {
		t.Fatal("the run is still a proxy member with no report")
	}
	if c.networkStale() {
		t.Error("with no report, the proxy member reads stale against the egress its boot recorded")
	}
	asked := rt.asked
	c.Egress = hostRules
	if !c.networkStale() || rt.asked != asked+1 {
		t.Errorf("with no report, a changed policy does not restart the proxy member: asked %d", rt.asked-asked)
	}
	rt.rec.ProxyAddr = ""
	if c.networkStale() {
		t.Error("a sandbox whose record names no proxy, on a hull with none, reads stale")
	}
}

// A record that cannot be read leaves brig unable to confirm the rules a
// running process sandbox is under on a hull that reports the proxy, so it is
// asked about as a proxy member. On a hull without the proxy a process
// sandbox has no rules to confirm, and a failed `hull inspect` does not
// restart it.
func TestAnUnreadableProcessRecordIsCheckedForAStaleNetwork(t *testing.T) {
	isolateHome(t)
	rt := &inspectedRuntime{processRuntime: newProcessRuntime(t), err: errors.New("hull inspect: exit status 1")}
	rt.caps = proxyCaps
	stale := &staleInspectedRuntime{inspectedRuntime: rt}
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess, Network: "isolated"}, stale)
	if !c.networkStale() || stale.asked != 1 {
		t.Errorf("an unreadable record was not asked about: asked %d", stale.asked)
	}

	plain := &inspectedRuntime{processRuntime: newProcessRuntime(t), err: errors.New("hull inspect: exit status 1")}
	kept := &staleInspectedRuntime{inspectedRuntime: plain}
	n := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess, Network: "isolated"}, kept)
	if n.networkStale() || kept.asked != 0 {
		t.Errorf("an unreadable record on a hull without the proxy reads stale: asked %d", kept.asked)
	}
}

// staleInspectedRuntime is an inspectedRuntime that says every network is
// stale, and counts the times it is asked.
type staleInspectedRuntime struct {
	*inspectedRuntime
	asked int
}

func (r *staleInspectedRuntime) NetworkStale(string, string, string, runtime.Egress) bool {
	r.asked++
	return true
}

// The NETWORK row of a running macOS process sandbox says the posture it
// runs with, from its record, and the next boot's when the two differ, as it
// does for a microVM. A proxy member stays one on the row while hull's report
// is gone.
func TestTheNetworkRowOfARunningProcessSandboxNamesItsNextBoot(t *testing.T) {
	const (
		proxied = "isolated (a gateway of this sandbox's own, reached through its HTTP proxy; a connection " +
			"that skips the proxy is refused)"
		noIP = "isolated (no IP network: the sandbox reaches only the broker's loopback port)"
	)
	isolateHome(t)
	p := testProfile(t, "")
	rt := newProcessRuntime(t)
	rt.caps, rt.running = proxyCaps, true
	load := func(net string, recorded Network, proxyAddr string) *Config {
		t.Helper()
		c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: net}, rt)
		c.recordedNet, rt.rec.ProxyAddr = recorded, proxyAddr
		return c
	}
	offline := NetOffline.Line()
	for name, tc := range map[string]struct {
		c    func() *Config
		caps runtime.ProcessCaps
		want string
	}{
		"offline, isolated next": {func() *Config { return load("isolated", NetOffline, "") }, proxyCaps,
			offline + "; isolated from its next boot"},
		"a proxy member, offline next": {func() *Config { return load("offline", NetIsolated, "127.0.0.1:5000") },
			proxyCaps, proxied + "; offline from its next boot"},
		"a proxy member, as it was": {func() *Config { return load("isolated", NetIsolated, "127.0.0.1:5000") },
			proxyCaps, proxied},
		"a proxy member, no report": {func() *Config { return load("isolated", NetIsolated, "127.0.0.1:5000") },
			runtime.ProcessCaps{}, proxied + "; from its next boot " + noIP},
		"no proxy, the proxy next": {func() *Config { return load("isolated", NetIsolated, "") }, proxyCaps,
			noIP + "; from its next boot " + proxied},
	} {
		t.Run(name, func(t *testing.T) {
			rt.caps = proxyCaps
			c := tc.c()
			rt.caps = tc.caps
			if got := c.networkLine(); got != tc.want {
				t.Errorf("NETWORK %q, want %q", got, tc.want)
			}
		})
	}
	rt.caps, rt.running = proxyCaps, false
	c := load("isolated", NetOffline, "")
	if got := c.networkLine(); got != proxied {
		t.Errorf("a sandbox that is not up reads %q, want the next boot's %q", got, proxied)
	}
}

// The NETWORK row of an isolated proxy member names the gateway's proxy, and
// the one on a hull without it still says the sandbox has no IP network.
// Neither names an address or a port.
func TestTheNetworkRowOfAProxyMemberNamesTheProxy(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "")
	rt := newProcessRuntime(t)
	rt.caps = proxyCaps
	c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "isolated"}, rt)
	want := "isolated (a gateway of this sandbox's own, reached through its HTTP proxy; a connection that " +
		"skips the proxy is refused)"
	if got := c.networkLine(); got != want {
		t.Errorf("NETWORK %q, want %q", got, want)
	}
	if got := rowsOf(c.envelope(creds.Set{}))["NETWORK"]; got != want {
		t.Errorf("the envelope's NETWORK %q, want %q", got, want)
	}
	plain := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Network: "isolated"}, newProcessRuntime(t))
	if got := plain.networkLine(); !strings.Contains(got, "no IP network") || strings.Contains(got, "proxy") {
		t.Errorf("NETWORK without the proxy: %q", got)
	}
	for _, got := range []string{c.networkLine(), plain.networkLine()} {
		if strings.Contains(got, "127.0.0.1") || strings.ContainsAny(got, "0123456789") {
			t.Errorf("the NETWORK row names an address or a port: %q", got)
		}
	}
}

// A proxy member's routes stay on the broker's loopback port, which hull
// keeps out of the proxy: the route URLs are http://127.0.0.1:<port>/..., and
// that port is the one hull is told to allow, with the proxy and without it.
func TestAProxyMemberKeepsItsRoutesOnTheLoopbackPort(t *testing.T) {
	for _, c := range []struct {
		name  string
		stub  func(string) string
		proxy bool
	}{
		{"proxy", macOSProxyHull, true},
		{"no proxy", hullstub.MacOSProcess, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, _, _ := processConfig(t, claudeAndGitHub, c.stub)
			if cfg.macProxy() != c.proxy {
				t.Fatalf("macProxy %v, want %v", cfg.macProxy(), c.proxy)
			}
			if err := cfg.routeRefusal(); err != nil {
				t.Fatalf("the run was refused: %v", err)
			}
			if got := cfg.endpointWhere(); got != "on the broker's loopback port" {
				t.Errorf("the routes are reached %s", got)
			}
			if cfg.brigInternal() || cfg.routeTransport() != injector.TransportLoopback {
				t.Errorf("brig.internal %v, transport %s", cfg.brigInternal(), cfg.routeTransport())
			}
			set, err := cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.serveRoutes(set); err != nil {
				t.Fatal(err)
			}
			base := "http://127.0.0.1:" + strconv.Itoa(fakeBrokerPort) + "/" + cfg.VMName + "/r/"
			if got := envOf(cfg.routeVars)["ANTHROPIC_BASE_URL"].Value; got != base+"anthropic" {
				t.Errorf("ANTHROPIC_BASE_URL = %q, want %q", got, base+"anthropic")
			}
			if got := cfg.backendSpec("").LoopbackPorts; !slices.Equal(got, []int{fakeBrokerPort}) {
				t.Errorf("hull is asked to allow loopback ports %v", got)
			}
			if d := cfg.backendSpec("").Egress.Divert; d.BrigInternal || len(d.Routes) > 0 {
				t.Errorf("the gateway is asked to divert %+v", d)
			}
		})
	}
}

// A proxy member joins a gateway of its own and never the shared network, so
// shared is refused naming that and what asked for it. On a hull without the
// proxy the refusal says the sandbox has no IP network, as before.
func TestAProxyMemberRefusesASharedNetworkByName(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "")
	rt := newProcessRuntime(t)
	rt.caps = proxyCaps
	err := refusedProcess(t, p, Options{Isolation: IsolationProcess, Network: "shared"}, rt)
	for _, want := range []string{"--network", "joins a gateway of its own, never the shared network",
		"use isolated or offline"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("shared on a proxy member does not say %q: %v", want, err)
		}
	}
	if err != nil && strings.Contains(err.Error(), "no IP network") {
		t.Errorf("a proxy member's refusal says it has no IP network: %v", err)
	}
	for _, n := range []string{"isolated", "offline"} {
		if err := refusedProcess(t, p, Options{Isolation: IsolationProcess, Network: n}, rt); err != nil {
			t.Errorf("%s on a proxy member: %v", n, err)
		}
	}
	plain := refusedProcess(t, p, Options{Isolation: IsolationProcess, Network: "shared"}, newProcessRuntime(t))
	if plain == nil || !strings.Contains(plain.Error(), "has no IP network") {
		t.Errorf("shared without the proxy: %v", plain)
	}
}

// A proxy member's gateway answers no brig.internal, so a guest service, an
// MCP server and a route in mode host are still refused by name, in words
// that say where the sandbox reaches its routes and not that it has no
// network.
func TestAProxyMemberStillRefusesBrigInternalAndMCP(t *testing.T) {
	doc := strings.Replace(nofireMCP, "{name: nofire}", "{name: brokered}", 1)
	cfg, broker, _ := processConfig(t, doc, macOSProxyHull)
	if !cfg.macProxy() {
		t.Fatal("the run is not a proxy member")
	}
	err := cfg.EnsureRunning(creds.Set{})
	for _, want := range []string{"the MCP servers of this run are served at brig.internal, which a process " +
		"sandbox on macOS does not reach", "only on its loopback port", "run it as a microVM"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the MCP refusal does not say %q: %v", want, err)
		}
	}
	if len(broker.mcpRegistered) != 0 || len(broker.registered) != 0 {
		t.Errorf("the broker was asked to serve a refused run: %+v %+v", broker.mcpRegistered, broker.registered)
	}
	svc := cfg.brigInternalRefusal("the test service")
	if svc == nil || !strings.Contains(svc.Error(), "a guest service is served at brig.internal, which a "+
		"process sandbox on macOS does not reach") || !strings.Contains(svc.Error(), "only on its loopback port") {
		t.Errorf("a guest service: %v", svc)
	}

	host, _, _ := processConfig(t, hostPolicy, macOSProxyHull)
	herr := host.routeRefusal()
	var ce *runtime.CapabilityError
	if !errors.As(herr, &ce) || !strings.Contains(herr.Error(), "route api is in mode host") ||
		!strings.Contains(herr.Error(), "only on the broker's loopback port") {
		t.Errorf("a host route on a proxy member: %v", herr)
	}
	if slices.Contains(host.servedModes(), "host") {
		t.Errorf("the BROKER row serves mode host on a proxy member: %v", host.servedModes())
	}
	for _, e := range []error{err, svc, herr, errors.New(hostOverLoopbackWhy)} {
		if e != nil && (strings.Contains(e.Error(), "no network") || strings.Contains(e.Error(), "no IP network")) {
			t.Errorf("a refusal says the sandbox has no network: %v", e)
		}
	}
}

// The note brig prints beside a binding says a process sandbox on macOS
// enforces host and cidr rules through its gateway's proxy where hull
// reports processProxy, and refuses them otherwise. It no longer says the
// sandbox reaches no network.
func TestTheEnforcementNoteNamesTheProxy(t *testing.T) {
	for _, want := range []string{"process sandbox on macOS", "through its gateway's proxy", "processProxy",
		"refuses one otherwise"} {
		if !strings.Contains(policy.EnforcementNote, want) {
			t.Errorf("the note does not say %q: %s", want, policy.EnforcementNote)
		}
	}
	if strings.Contains(policy.EnforcementNote, "no network") {
		t.Errorf("the note still says a sandbox reaches no network: %s", policy.EnforcementNote)
	}
}
