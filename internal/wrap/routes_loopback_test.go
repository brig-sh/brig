package wrap

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// processHull detects the hull of script, a stub, as the runtime of a run,
// and returns it with the file the stub logs every command it is asked to.
// The log leaves out what the stub answers ahead of script: --version, and
// for the macOS process hull its version report and inspect.
func processHull(t *testing.T, stub func(string) string) (runtime.Runtime, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "hull")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\nexit 99\n"
	if err := os.WriteFile(bin, []byte(stub(script)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	rt, err := runtime.Detect()
	if err != nil {
		t.Fatal(err)
	}
	return rt, log
}

// linuxProcessStub is script behind the --version of hull on Linux and a
// version report that says its run takes --isolation and its gateway diverts.
func linuxProcessStub(script string) string {
	shebang, rest, _ := strings.Cut(script, "\n")
	return shebang + "\n" +
		`[ "$1" = --version ] && { echo 'hull dev (go1.26.8, linux/amd64)'; exit 0; }` + "\n" +
		`[ "$1" = version ] && [ "$2" = --json ] && { echo '{"version":"v0.4.0","capabilities":{"gateway":` +
		`{"api":true,"egressDefault":true,"divert":true,"divertLinkLocal":true},"run":{"hostname":true,` +
		`"isolation":true,"processShares":true}}}'; exit 0; }` + "\n" + rest
}

// processConfig loads claude-code, whose profile says isolation: process,
// bound to doc, on the hull stub, with a broker that records what it is
// asked.
func processConfig(t *testing.T, doc string, stub func(string) string) (*Config, *fakeBroker, string) {
	t.Helper()
	rt, log := processHull(t, stub)
	shortStateDir(t)
	cfg := processRoutedConfig(t, doc, rt)
	shortStateDir(t)
	cfg.Verify = verify.Off
	broker := &fakeBroker{}
	cfg.broker = broker
	return cfg, broker, log
}

// processRoutedConfig is routedConfig for a claude-code whose profile says
// isolation: process.
func processRoutedConfig(t *testing.T, doc string, rt runtime.Runtime) *Config {
	t.Helper()
	t.Setenv("BRIG_ISOLATION", "")
	if err := os.Unsetenv("BRIG_ISOLATION"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
	t.Setenv("BRIG_POLICY_DIR", filepath.Join(dir, "policies"))
	if err := os.MkdirAll(filepath.Join(dir, "policies"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policies", "brokered.yaml"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	p.Policy = []string{"brokered"}
	p.Isolation = profile.IsolationProcess
	c, err := Load(p, Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	c.Err, c.Out = &bytes.Buffer{}, &bytes.Buffer{}
	held := fakeSecretStore{}
	for _, name := range c.routeSkipped {
		held[name] = "{}"
	}
	c.OpenStore = func() (creds.SecretReader, error) { return held, nil }
	return c
}

// loggedCalls are the commands the stub hull was asked, one per line.
func loggedCalls(t *testing.T, log string) []string {
	t.Helper()
	b, err := os.ReadFile(log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// A process sandbox on macOS reaches no IP address but the broker's loopback
// port, so the broker serves its routes there in plain HTTP: claude-code's
// route URL and token, and git pointed at the GitHub route through
// GIT_CONFIG_*, all name http://127.0.0.1:<port>. The port is the one the
// broker answered the registration with, and the run hands it to hull to
// allow.
func TestServeRoutesDeliversLoopbackURLsOnAMacOSProcessSandbox(t *testing.T) {
	cfg, broker, _ := processConfig(t, claudeAndGitHub, hullstub.MacOSProcess)
	if !cfg.macProcess() {
		t.Fatalf("the run is not a process sandbox on macOS: isolation %q on %s", cfg.isolationMode,
			cfg.Runtime.Kind())
	}
	if got := cfg.routePath(); got != (runtime.RunPath{Runtime: "hull", Backend: "seatbelt"}) {
		t.Errorf("the routes are answered for %s", got)
	}
	if err := cfg.routeRefusal(); err != nil {
		t.Fatalf("a claude-code and github run was refused: %v", err)
	}
	set, err := cfg.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.serveRoutes(set); err != nil {
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + strconv.Itoa(fakeBrokerPort) + "/" + cfg.VMName + "/r/"
	env := envOf(cfg.routeVars)
	if got := env["ANTHROPIC_BASE_URL"].Value; got != base+"anthropic" {
		t.Errorf("ANTHROPIC_BASE_URL = %q, want %q", got, base+"anthropic")
	}
	if v := env["CLAUDE_CODE_OAUTH_TOKEN"]; v.Value != "session-token-"+cfg.VMName+"-anthropic" || !v.Secret {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %+v, want the session token, marked Secret", v)
	}
	if v := env["BRIG_ROUTE_GITHUB_TOKEN"]; v.Value != "session-token-"+cfg.VMName+"-github" || !v.Secret {
		t.Errorf("BRIG_ROUTE_GITHUB_TOKEN = %+v", v)
	}
	count, err := strconv.Atoi(env["GIT_CONFIG_COUNT"].Value)
	if err != nil || count == 0 {
		t.Fatalf("GIT_CONFIG_COUNT = %q", env["GIT_CONFIG_COUNT"].Value)
	}
	git := map[string][]string{}
	for i := range count {
		n := strconv.Itoa(i)
		git[env["GIT_CONFIG_KEY_"+n].Value] = append(git[env["GIT_CONFIG_KEY_"+n].Value],
			env["GIT_CONFIG_VALUE_"+n].Value)
	}
	if got := git["url."+base+"github/.insteadOf"]; !slices.Contains(got, "https://github.com/") {
		t.Errorf("git does not rewrite github.com to the loopback URL: %v", git)
	}
	helpers := git["credential."+base+"github/.helper"]
	if len(helpers) != 2 || helpers[0] != "" || !strings.Contains(helpers[1], "$BRIG_ROUTE_GITHUB_TOKEN") {
		t.Errorf("the credential helper of the loopback URL is %q", helpers)
	}
	for key := range git {
		if strings.Contains(key, injector.BrigInternal) {
			t.Errorf("git is still pointed at %s: %s", injector.BrigInternal, key)
		}
	}
	if !slices.Equal(cfg.routePorts, []int{fakeBrokerPort}) {
		t.Errorf("routePorts = %v, want the broker's port %d", cfg.routePorts, fakeBrokerPort)
	}
	if got := cfg.backendSpec("").LoopbackPorts; !slices.Equal(got, []int{fakeBrokerPort}) {
		t.Errorf("hull is asked to allow loopback ports %v", got)
	}
	if len(broker.registered) != 1 {
		t.Fatalf("registered %+v", broker.registered)
	}
}

// Over loopback there is no brig.internal: the sandbox is registered with
// no address of it, nothing is diverted, the broker hands over no CA and the
// guest is pointed at none.
func TestLoopbackRoutesCarryNoBrigInternalAddressOrCA(t *testing.T) {
	cfg, broker, _ := processConfig(t, claudeAndGitHub, hullstub.MacOSProcess)
	set, err := cfg.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.serveRoutes(set); err != nil {
		t.Fatal(err)
	}
	if cfg.brigInternal() {
		t.Error("a process sandbox on macOS is taken to reach brig.internal")
	}
	if len(broker.registered) != 1 {
		t.Fatalf("registered %+v", broker.registered)
	}
	if reg := broker.registered[0]; reg.BrigInternal != "" || len(reg.Modes) != 0 {
		t.Errorf("registered %s at brig.internal %q with modes %v", reg.ID, reg.BrigInternal, reg.Modes)
	}
	if d := cfg.backendSpec("").Egress.Divert; d.Requested() || d.Socket != "" {
		t.Errorf("hull is asked to divert %+v", d)
	}
	if cfg.brigCA != "" {
		t.Error("a brig CA is held for delivery to a sandbox that reaches no brig.internal")
	}
	env := envOf(cfg.routeVars)
	for _, name := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO",
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"} {
		if v, ok := env[name]; ok {
			t.Errorf("the guest is pointed at a CA: %s=%s", name, v.Value)
		}
	}
	for _, v := range cfg.routeVars {
		if strings.Contains(v.Value, injector.BrigInternal) {
			t.Errorf("%s names %s: %q", v.Name, injector.BrigInternal, v.Value)
		}
	}
}

// The BROKER row says how the guest reaches the broker: over loopback on a
// process sandbox on macOS, on the port brig-broker answers on, and with
// endpoint the one mode served there. brig info --json and brig plan say
// the same transport.
func TestTheBrokerRowNamesTheLoopbackTransport(t *testing.T) {
	cfg, _, _ := processConfig(t, claudeAndGitHub, hullstub.MacOSProcess)
	if got := cfg.brokerLine(); !strings.HasPrefix(got, "transport loopback, routes anthropic, github; "+
		"brig-broker not running") {
		t.Errorf("BROKER row before the run: %q", got)
	}
	set, err := cfg.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.serveRoutes(set); err != nil {
		t.Fatal(err)
	}
	got := cfg.brokerLine()
	if !strings.HasPrefix(got, "transport loopback, routes anthropic, github; brig-broker pid 4242 on 127.0.0.1:"+
		strconv.Itoa(fakeBrokerPort)) {
		t.Errorf("BROKER row: %q", got)
	}
	if !strings.HasSuffix(got, "; modes endpoint") {
		t.Errorf("the BROKER row names other modes than endpoint: %q", got)
	}
	if b := cfg.infoBroker(); b == nil || b.Transport != string(injector.TransportLoopback) || b.Refused != "" ||
		!slices.Equal(b.Modes, []string{"endpoint"}) {
		t.Errorf("brig info --json says %+v", b)
	}
	if p := cfg.Plan(); p.Broker == nil || p.Broker.Transport != "loopback" {
		t.Errorf("brig plan says %+v", p.Broker)
	}
}

// vendingPolicy, hostPolicy and passthroughDenyPolicy each bind claude-code
// to its route and to one route the broker's loopback port cannot carry.
const (
	vendingPolicy = awsBesideClaude
	hostPolicy    = claudeEndpoint + "    - name: api\n      mode: host\n      upstream: https://api.github.com\n" +
		"      credential: {secretRef: {name: gh-token}}\n      inject:\n        headers:\n" +
		"          set: [{name: Authorization, value: \"Bearer {value}\"}]\n" +
		"      guest:\n        env: {GH_API_URL: \"{route.url}\"}\n"
)

// passthroughDenyPolicy is a passthrough route under a deny default, which
// a run takes on every path but this one.
var passthroughDenyPolicy = passthroughPolicy("  egress:\n    default: deny\n")

// A route the broker's loopback port cannot carry is refused by name before
// anything boots, and before the broker is asked to serve it: a route that
// vends is fetched at a link-local address, one in mode host at a name under
// brig.internal, and a passthrough route is bound to the sandbox by where
// the request arrives. The refusal is a CapabilityError, so brig exits 7.
func TestAVendingHostOrPassthroughRouteIsRefusedOnAMacOSProcessSandbox(t *testing.T) {
	for _, c := range []struct{ name, doc, says string }{
		{"vending", vendingPolicy, "route aws vends, and the link-local address it is fetched from is not " +
			"reachable from a process sandbox on macOS"},
		{"host", hostPolicy, "route api is in mode host, which a process sandbox on macOS cannot reach"},
		{"passthrough", passthroughDenyPolicy, "route anthropic is passthrough, which the broker binds to the " +
			"sandbox by where the request arrived"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, broker, log := processConfig(t, c.doc, hullstub.MacOSProcess)
			err := cfg.EnsureRunning(creds.Set{})
			for _, want := range []string{c.says, "on the broker's loopback port", "hull on seatbelt",
				"drop --isolation process"} {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
			var ce *runtime.CapabilityError
			if !errors.As(err, &ce) {
				t.Errorf("the refusal is not a CapabilityError, so brig would not exit 7: %v", err)
			}
			if len(broker.registered) != 0 {
				t.Errorf("the broker was asked to serve a refused run: %+v", broker.registered)
			}
			for _, call := range loggedCalls(t, log) {
				if strings.HasPrefix(call, "run") || strings.HasPrefix(call, "pull") {
					t.Errorf("hull was asked to %q before the refusal", call)
				}
			}
			if d := cfg.Plan(); d.Refused == nil || !strings.Contains(d.Refused.Reason, c.says) {
				t.Errorf("the plan does not carry the refusal: %+v", d.Refused)
			}
		})
	}
}

// MCP servers and guest services are served at brig.internal, which a
// process sandbox on macOS does not reach, so a run with one is refused by
// name before anything boots, and brig policy check says the same.
func TestMCPServersAndServicesAreRefusedOnAMacOSProcessSandbox(t *testing.T) {
	doc := strings.Replace(nofireMCP, "{name: nofire}", "{name: brokered}", 1)
	cfg, broker, log := processConfig(t, doc, hullstub.MacOSProcess)
	err := cfg.EnsureRunning(creds.Set{})
	for _, want := range []string{"nofire", "the MCP servers of this run are served at brig.internal, which a " +
		"process sandbox on macOS does not reach", "run it as a microVM"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if len(broker.mcpRegistered) != 0 || len(broker.registered) != 0 {
		t.Errorf("the broker was asked to serve a refused run: %+v %+v", broker.mcpRegistered, broker.registered)
	}
	for _, call := range loggedCalls(t, log) {
		if strings.HasPrefix(call, "run") {
			t.Errorf("hull was asked to %q before the refusal", call)
		}
	}
	if !strings.Contains(cfg.brokerLine(), "refused: this run cannot serve its MCP servers") {
		t.Errorf("BROKER row: %q", cfg.brokerLine())
	}
	served := MCPServed(cfg.Profile, cfg.Runtime, cfg.mcp, false)
	if served == nil || served.Error() != err.Error() {
		t.Errorf("brig policy check says %v, and the run %v", served, err)
	}

	svc := cfg.brigInternalRefusal("the test service")
	if svc == nil || !strings.Contains(svc.Error(), "the test service: a guest service is served at brig.internal, "+
		"which a process sandbox on macOS does not reach") {
		t.Errorf("a guest service: %v", svc)
	}
}

// hull on Linux joins a process sandbox to its gateway through a tap, so its
// routes stay at brig.internal, as for a microVM there: the gateway's
// address registered, the CA handed over and named to the guest, no
// loopback port. The routes a process sandbox on macOS refuses pass the
// endpoint check there, through the row of hull on runc.
func TestALinuxProcessSandboxKeepsBrigInternal(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("brig marks a hull as the Linux one only on a Linux host")
	}
	t.Setenv("BRIG_HYPERVISOR", "qemu")
	cfg, broker, _ := processConfig(t, claudeAndGitHub, linuxProcessStub)
	if !cfg.linuxProcess() {
		t.Fatalf("the run is not a process sandbox on Linux: isolation %q", cfg.isolationMode)
	}
	if got := cfg.routePath(); got != (runtime.RunPath{Runtime: "hull", Backend: "runc"}) {
		t.Errorf("the routes are answered for %s", got)
	}
	if err := cfg.routeRefusal(); err != nil {
		t.Fatalf("refused: %v", err)
	}
	set, err := cfg.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.serveRoutes(set); err != nil {
		t.Fatal(err)
	}
	if len(broker.registered) != 1 || broker.registered[0].BrigInternal == "" {
		t.Fatalf("registered %+v, want brig.internal at the gateway's address", broker.registered)
	}
	env := envOf(cfg.routeVars)
	if got := env["ANTHROPIC_BASE_URL"].Value; got != "https://brig.internal/"+cfg.VMName+"/r/anthropic" {
		t.Errorf("ANTHROPIC_BASE_URL = %q", got)
	}
	if env["NODE_EXTRA_CA_CERTS"].Value != injector.GuestCAPath {
		t.Errorf("the guest is not pointed at the brig CA: %+v", env["NODE_EXTRA_CA_CERTS"])
	}
	if len(cfg.routePorts) != 0 {
		t.Errorf("a Linux process sandbox asks for loopback ports %v", cfg.routePorts)
	}
	if got := cfg.brokerLine(); !strings.HasPrefix(got, "transport brig.internal, routes anthropic, github") {
		t.Errorf("BROKER row: %q", got)
	}
	for _, doc := range []string{vendingPolicy, hostPolicy, passthroughDenyPolicy} {
		c, _, _ := processConfig(t, doc, linuxProcessStub)
		if err := c.endpointCheck(); err != nil {
			t.Errorf("%s: %v", c.routeList(), err)
		}
	}
}

// An offline run is refused when the policy has routes, on a macOS process
// sandbox too: the broker's loopback port would be a way out of it.
func TestAnOfflineMacOSProcessRunWithRoutesIsRefused(t *testing.T) {
	cfg, _, _ := processConfig(t, claudeAndGitHub, hullstub.MacOSProcess)
	cfg.Network = NetOffline
	err := cfg.routeRefusal()
	if err == nil || !strings.Contains(err.Error(), "has no network") {
		t.Fatalf("an offline run with routes was not refused: %v", err)
	}
	// An offline posture read back off hull, which runs every process
	// sandbox on macOS with no network, is not a run that asked for none.
	cfg.netRecovery = networkRecovered
	if err := cfg.routeRefusal(); err != nil {
		t.Errorf("a join whose offline posture was read back off hull is refused: %v", err)
	}
	cfg.netExplicit = true
	if err := cfg.routeRefusal(); err == nil {
		t.Error("an explicit offline run with routes was not refused")
	}
}
