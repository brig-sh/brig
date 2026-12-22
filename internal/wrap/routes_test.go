package wrap

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// fakeBroker is a routeServer that records what a run asked of it.
type fakeBroker struct {
	registered []injector.Sandbox
	minted     []injector.MintRequest
	forgotten  []string
	running    bool
	// stuck is a broker whose process is alive and does not answer.
	stuck bool
	// extra is what Status reports besides the pid and the port.
	extra injector.Status
	// ca is the CA it hands a brig.internal sandbox, or "" for testBrigCA.
	ca string
	// calls are the registrations and removals, in order.
	calls []string
	// registerErr is what Register answers, or nil.
	registerErr error
	// mintErr is what Mint answers for a route, by name.
	mintErr map[string]error
	// routesEnded are the routes EndRoutes was asked to end, in order.
	routesEnded []string
	// regions and vends are what Register reports of the vending routes.
	regions map[string]string
	vends   map[string]injector.VendInfo
	// routesForgotten are the sandboxes whose routes alone were removed.
	routesForgotten []string
	// mcp are the MCP registrations it holds, by sandbox. mcpRegistered,
	// mcpMinted and mcpForgotten are the registrations, the MCP tokens and
	// the removals of MCP alone asked for, in order.
	mcp           map[string]injector.MCPSandbox
	mcpRegistered []injector.MCPSandbox
	mcpMinted     []injector.MCPMintRequest
	mcpForgotten  []string
	// bootLifts are the sandboxes whose boot-scoped revocation was lifted,
	// in order. onBootLift, when set, runs on each lift.
	bootLifts  []string
	onBootLift func(id string)
	// bootRevoked are the revocations scoped to a boot it holds, by sandbox.
	// It refuses their registration with 403 revoked, and a lift removes one
	// recorded at or before the lift's time. bootLiftTimes are the times the
	// lifts carried, in order.
	bootRevoked   map[string]injector.Revocation
	bootLiftTimes []time.Time
}

const fakeBrokerPort = 47821

func (f *fakeBroker) Register(s injector.Sandbox) (int, injector.AddResponse, error) {
	if f.registerErr != nil {
		return 0, injector.AddResponse{}, f.registerErr
	}
	if err := f.refuseRevoked(s.ID); err != nil {
		return 0, injector.AddResponse{}, err
	}
	f.registered = append(f.registered, s)
	f.calls = append(f.calls, "register "+s.ID)
	f.running = true
	var added injector.AddResponse
	if s.BrigInternal != "" || len(s.Modes) > 0 {
		dir, err := injector.Dir()
		if err != nil {
			return 0, added, err
		}
		if added.DivertSocket, err = injector.DivertSocket(dir, s.ID); err != nil {
			return 0, added, err
		}
	}
	if s.BrigInternal != "" {
		added.CA = f.ca
		if added.CA == "" {
			added.CA = testBrigCA()
		}
	}
	added.Regions, added.Vends = f.regions, f.vends
	return fakeBrokerPort, added, nil
}

func (f *fakeBroker) Mint(r injector.MintRequest) (string, error) {
	f.minted = append(f.minted, r)
	if err := f.mintErr[r.Route]; err != nil {
		return "", err
	}
	return "session-token-" + r.Sandbox + "-" + r.Route, nil
}

func (f *fakeBroker) Forget(id string) error {
	f.forgotten = append(f.forgotten, id)
	f.calls = append(f.calls, "forget "+id)
	delete(f.mcp, id)
	return nil
}

func (f *fakeBroker) ForgetRoutes(id string) error {
	f.routesForgotten = append(f.routesForgotten, id)
	f.calls = append(f.calls, "forget routes "+id)
	return nil
}

func (f *fakeBroker) ForgetService(kind, id string) error {
	f.calls = append(f.calls, "forget service "+kind+" "+id)
	if kind == "mcp" {
		f.mcpForgotten = append(f.mcpForgotten, id)
		delete(f.mcp, id)
	}
	return nil
}

func (f *fakeBroker) EndRoutes(id string, r injector.EndRoutesRequest) error {
	f.routesEnded = append(f.routesEnded, r.Routes...)
	return nil
}

func (f *fakeBroker) ReinstateBoot(id string, before time.Time) (bool, error) {
	f.bootLifts = append(f.bootLifts, id)
	f.bootLiftTimes = append(f.bootLiftTimes, before)
	if f.onBootLift != nil {
		f.onBootLift(id)
	}
	rev, ok := f.bootRevoked[id]
	if !ok || rev.At.After(before) {
		return false, nil
	}
	delete(f.bootRevoked, id)
	return true, nil
}

func (f *fakeBroker) BootRevocation(id string) (injector.Revocation, bool, error) {
	rev, ok := f.bootRevoked[id]
	return rev, ok, nil
}

// refuseRevoked is the broker's 403 for a sandbox it holds revoked.
func (f *fakeBroker) refuseRevoked(id string) error {
	if rev, ok := f.bootRevoked[id]; ok {
		return &injector.RefusedError{Status: http.StatusForbidden, Kind: injector.RefusalRevoked,
			Message: "sandbox " + id + ": " + bootRevocationText(rev)}
	}
	return nil
}

// RegisterMCP refuses other servers for a sandbox it holds with 409, as the
// broker does: the sandbox's tokens would reach them.
//
// A credential source is not part of what makes servers the same, as in the
// broker (sameMCP in cmd/brig-broker): the same servers with a source take
// it in place, and without one keep the source held. Neither is the policy
// that declares a server, which the broker does not hold, nor whether the
// server is of a supplied set. A first registration with a preset server
// that has neither a credential nor a source is refused, as freshMCP refuses
// it there.
//
// A server registered as a supplied set's, with no source, keeps the source
// held only when that source was registered as the same set's, as keepMCP
// decides there. Any other is refused with RefusalMCPSource, and the
// registration held stays as it was.
func (f *fakeBroker) RegisterMCP(s injector.MCPSandbox) (injector.AddResponse, error) {
	if f.registerErr != nil {
		return injector.AddResponse{}, f.registerErr
	}
	if err := f.refuseRevoked(s.ID); err != nil {
		return injector.AddResponse{}, err
	}
	f.calls = append(f.calls, "register mcp "+s.ID)
	// bare is a registration as sameMCP compares it: the workload, and the
	// servers by name, in no order.
	bare := func(in injector.MCPSandbox) injector.MCPSandbox {
		out := in
		out.Servers = slices.Clone(in.Servers)
		for i := range out.Servers {
			out.Servers[i].Source, out.Servers[i].Supplied, out.Servers[i].Policy = nil, nil, ""
		}
		slices.SortFunc(out.Servers, func(a, b injector.MCPServer) int { return cmp.Compare(a.Server.Name, b.Server.Name) })
		return out
	}
	old, held := f.mcp[s.ID]
	if held && !reflect.DeepEqual(bare(old), bare(s)) {
		return injector.AddResponse{}, &injector.RefusedError{Status: http.StatusConflict,
			Message: "sandbox " + s.ID + " is registered for mcp with other settings"}
	}
	if held {
		was := map[string]injector.MCPServer{}
		for _, sv := range old.Servers {
			was[sv.Server.Name] = sv
		}
		for _, sv := range s.Servers {
			had := was[sv.Server.Name]
			if sv.Supplied == nil || sv.Source != nil || had.Source == nil {
				continue
			}
			if had.Supplied == nil || *had.Supplied != *sv.Supplied {
				return injector.AddResponse{}, &injector.RefusedError{Status: http.StatusConflict,
					Kind:    injector.RefusalMCPSource,
					Message: "mcp " + sv.Server.Name + ": the source held for it is not of the supplied policy the registration names"}
			}
		}
		s.Servers = slices.Clone(s.Servers)
		for i := range s.Servers {
			if s.Servers[i].Source == nil {
				had := was[s.Servers[i].Server.Name]
				s.Servers[i].Source, s.Servers[i].Supplied = had.Source, had.Supplied
			}
		}
	}
	for _, sv := range s.Servers {
		if !held && sv.Server.Preset != "" && sv.Server.Credential == nil && sv.Source == nil {
			return injector.AddResponse{}, &injector.RefusedError{Status: http.StatusBadRequest,
				Message: "mcp " + sv.Server.Name + ": the server names no credential and the registration carries no " +
					"credential source"}
		}
	}
	f.mcpRegistered = append(f.mcpRegistered, s)
	f.running = true
	if f.mcp == nil {
		f.mcp = map[string]injector.MCPSandbox{}
	}
	f.mcp[s.ID] = s
	var added injector.AddResponse
	dir, err := injector.Dir()
	if err != nil {
		return added, err
	}
	if added.DivertSocket, err = injector.DivertSocket(dir, s.ID); err != nil {
		return added, err
	}
	added.CA = cmp.Or(f.ca, testBrigCA())
	return added, nil
}

// MintMCP mints only for a sandbox it holds, as the broker does.
func (f *fakeBroker) MintMCP(r injector.MCPMintRequest) (string, error) {
	if _, ok := f.mcp[r.Sandbox]; !ok {
		return "", errors.New("the credential broker refused: sandbox " + r.Sandbox + " is not registered for mcp")
	}
	f.mcpMinted = append(f.mcpMinted, r)
	return "mcp-token-" + r.Sandbox, nil
}

func (f *fakeBroker) Status() (injector.Status, bool) {
	if f.stuck {
		return injector.Status{PID: 4242}, false
	}
	if !f.running {
		return injector.Status{}, false
	}
	st := f.extra
	st.PID, st.Port = 4242, fakeBrokerPort
	return st, true
}

// claudeAndGitHub binds claude-code to the Claude route and the GitHub route.
const claudeAndGitHub = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential: {secretRef: {name: claude-credentials}}
    - name: github
      preset: github-token
      credential: {secretRef: {name: gh-token}}
`

// routedConfig loads claude-code bound to doc, on rt, with every directory
// brig writes in a fresh temporary one.
func routedConfig(t *testing.T, doc string, rt runtime.Runtime) *Config {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
	t.Setenv("BRIG_POLICY_DIR", filepath.Join(dir, "policies"))
	t.Setenv("GH_TOKEN", "ambient-gh-token-value")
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
	c, err := Load(p, Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	c.Err, c.Out = &bytes.Buffer{}, &bytes.Buffer{}
	// The store holds every routed secret, so the run goes on to the broker.
	// The host's own store is never opened.
	held := fakeSecretStore{}
	for _, name := range c.routeSkipped {
		held[name] = "{}"
	}
	c.OpenStore = func() (creds.SecretReader, error) { return held, nil }
	return c
}

func envOf(vars []runtime.Var) map[string]runtime.Var {
	out := map[string]runtime.Var{}
	for _, v := range vars {
		out[v.Name] = v
	}
	return out
}

// A secret a route injects stays on the host: its files: binding and every
// env binding that names it are dropped, and brig does not read it. The
// tmpfs that held the file stays, and CLAUDE_CONFIG_DIR with it.
func TestABrokeredSecretIsNeverDelivered(t *testing.T) {
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	routes, _, err := routesOf([]policy.Policy{mustPolicy(t, claudeAndGitHub)})
	if err != nil {
		t.Fatal(err)
	}
	got, bindings, skipped := withBrokered(p, p.Env, brokeredSecrets(routes))
	if !slices.Equal(skipped, []string{"claude-credentials", "gh-token"}) {
		t.Errorf("skipped %v", skipped)
	}
	if len(got.Files) != 0 {
		t.Errorf("files still delivered: %+v", got.Files)
	}
	for _, d := range got.Secrets {
		if d.Name == "claude-credentials" || d.Name == "gh-token" {
			t.Errorf("brig still reads %s", d.Name)
		}
	}
	for _, b := range append(slices.Clone(got.Env), bindings...) {
		if b.Name == "GH_TOKEN" {
			t.Errorf("GH_TOKEN is still bound: %+v", b)
		}
	}
	dir := ""
	for _, b := range bindings {
		if b.Name == "CLAUDE_CONFIG_DIR" {
			dir = b.Value
		}
	}
	if len(got.Tmpfs()) != 1 || dir != "/brig/claude" {
		t.Errorf("a microVM lost its tmpfs (%d) or its config dir %q", len(got.Tmpfs()), dir)
	}
	// The profile the caller holds is not changed.
	if len(p.Files) == 0 || len(p.Volumes) == 0 {
		t.Error("withBrokered changed the caller's profile")
	}
}

func mustPolicy(t *testing.T, doc string) policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Stopping or removing a sandbox revokes its tokens, whether or not the run
// that stops it still has the policy.
func TestStopAndRemoveRevokeTheSandboxTokens(t *testing.T) {
	rec := &livenessRuntime{}
	c := routedConfig(t, claudeAndGitHub, rec)
	broker := &fakeBroker{}
	c.broker = broker
	c.routes = nil
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	_ = c.Remove()
	if !slices.Equal(broker.forgotten, []string{c.VMName, c.VMName}) {
		t.Errorf("forgotten %v, want the sandbox on stop and on rm", broker.forgotten)
	}
}

// The envelope names the broker, its transport and the routes it serves, and
// the credentials row names each session token by its route, never a value.
func TestEnvelopeHasABrokerRow(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	c := routedConfig(t, claudeAndGitHub, &hullRecorder{})
	c.broker = &fakeBroker{running: true}
	block := &bytes.Buffer{}
	c.renderEnvelope(block, creds.Set{})
	got := block.String()
	for _, want := range []string{
		"BROKER       transport brig.internal, routes anthropic, github; brig-broker pid 4242 on 127.0.0.1:47821; " +
			"kept on the host: claude-credentials, gh-token",
		"CLAUDE_CODE_OAUTH_TOKEN(route: anthropic)",
		"BRIG_ROUTE_GITHUB_TOKEN(route: github)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the block does not carry %q:\n%s", want, got)
		}
	}
	d := c.InfoData(creds.Set{})
	if d.Broker == nil || d.Broker.Transport != "brig.internal" || !d.Broker.Running || d.Broker.Port != fakeBrokerPort {
		t.Errorf("info --json broker = %+v", d.Broker)
	}
	var broker []InfoCredential
	for _, cr := range d.Credentials {
		if cr.Source == "broker" {
			broker = append(broker, cr)
		}
	}
	if len(broker) != 2 || broker[0].Route != "anthropic" || broker[1].Route != "github" {
		t.Errorf("info --json credentials from the broker = %+v", broker)
	}
	// On a microVM whose runtime cannot route brig.internal, the row says
	// the run is refused, and where to read why.
	c.Runtime = fakeRuntime{}
	if got := c.brokerLine(); !strings.Contains(got, "transport brig.internal") ||
		!strings.Contains(got, "refused: this run cannot route brig.internal to the broker; brig info --json says why") {
		t.Errorf("the BROKER row on hull is %q", got)
	}
}

// The BROKER row and info --json name the route modes the run path serves.
// hull on hvi serves endpoint and host routes, and hull on vz serves none.
func TestTheBrokerRowNamesTheModes(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	c := routedConfig(t, claudeAndGitHub, &hullRecorder{})
	c.broker = &fakeBroker{running: true}
	if got := c.brokerLine(); !strings.Contains(got, "; modes endpoint, host") {
		t.Errorf("the BROKER row on hvi is %q", got)
	}
	d := c.InfoData(creds.Set{})
	if d.Broker == nil || !slices.Equal(d.Broker.Modes, []string{"endpoint", "host"}) {
		t.Errorf("info --json broker on hvi = %+v", d.Broker)
	}

	t.Setenv("BRIG_HYPERVISOR", "vz")
	c.Runtime = fakeRuntime{}
	if got := c.brokerLine(); !strings.Contains(got, "; modes none") {
		t.Errorf("the BROKER row on vz is %q", got)
	}
	blob, err := json.Marshal(c.InfoData(creds.Set{}).Broker)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"modes":[]`) {
		t.Errorf("info --json broker on vz = %s", blob)
	}
}

// The BROKER row names every secret a route injects, also one the profile
// never delivers, such as the key of an anthropic-api-key route.
func TestTheBrokerRowNamesEveryRoutedSecret(t *testing.T) {
	const apiKey = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: anthropic
      preset: anthropic-api-key
      credential: {secretRef: {name: brigtest-key}}
`
	c := routedConfig(t, apiKey, fakeRuntime{})
	c.broker = &fakeBroker{running: true}
	if got := c.brokerLine(); !strings.Contains(got, "; kept on the host: brigtest-key") {
		t.Errorf("the BROKER row is %q", got)
	}
	d := c.InfoData(creds.Set{})
	if d.Broker == nil || !slices.Equal(d.Broker.KeptOnHost, []string{"brigtest-key"}) {
		t.Errorf("info --json broker = %+v", d.Broker)
	}
}

// A guest booted after another one is a new guest. The one before it was
// stopped through the runtime, and the broker still holds its registration,
// so the run removes it before the boot: the same registration again would
// keep the old guest's tokens valid, and a run whose policy was detached
// registers nothing that would replace it. A first boot clears a
// registration a guest that died without a stop left behind.
func TestABootForgetsTheGuestBeforeIt(t *testing.T) {
	for name, running := range map[string]bool{"restart": true, "first boot": false} {
		t.Run(name, func(t *testing.T) {
			rt := &livenessRuntime{running: running}
			c := livenessConfig(t, rt)
			// The running guest no longer mounts this workspace, so brig
			// restarts it.
			rt.workspace = t.TempDir()
			broker := &fakeBroker{}
			c.broker = broker
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if rt.boots != 1 || (running && rt.stops != 1) {
				t.Fatalf("booted %d times and stopped %d, want one boot after one stop", rt.boots, rt.stops)
			}
			if !slices.Contains(broker.forgotten, c.VMName) {
				t.Errorf("forgotten %v, want %s removed from the broker before the boot", broker.forgotten, c.VMName)
			}
			if len(broker.registered) != 0 {
				t.Errorf("a run with no route registered %+v", broker.registered)
			}
		})
	}
}

// A policy detached from a sandbox that keeps running leaves no route. The
// next exec removes the registration, so the agent's tokens are refused from
// then on rather than until a stop.
func TestAnExecWithNoRouteLeftForgetsTheSandbox(t *testing.T) {
	rt := &livenessRuntime{running: true}
	c := livenessConfig(t, rt)
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 0 {
		t.Fatalf("a running sandbox was rebooted %d times", rt.boots)
	}
	if !slices.Equal(broker.forgotten, []string{c.VMName}) {
		t.Errorf("forgotten %v, want [%s]", broker.forgotten, c.VMName)
	}
}

// The BROKER row and info --json name the AWS role and session policies of
// this sandbox's running routes, as the run line does. Another sandbox's role
// is not this run's to report, and a sandbox the broker does not serve shows
// none.
func TestTheBrokerRowNamesThisSandboxsAWSRole(t *testing.T) {
	c := routedConfig(t, claudeAndGitHub, nil)
	const role, policy = "arn:aws:iam::111122223333:role/brig-sandbox", "arn:aws:iam::111122223333:policy/brig-read"
	other := map[string]injector.VendInfo{"aws": {Mode: "role", AWSProfile: "prod",
		RoleARN: "arn:aws:iam::444455556666:role/other"}}
	fb := &fakeBroker{running: true, extra: injector.Status{Vends: map[string]map[string]injector.VendInfo{
		c.VMName: {
			"aws":  {Mode: "role", AWSProfile: "dev", RoleARN: role, PolicyARNs: []string{policy}},
			"mine": {Mode: "self", AWSProfile: "dev"},
		},
		"brig-other": other,
	}}}
	c.broker = fb
	line := c.brokerLine()
	for _, want := range []string{
		"route aws: AWS role " + role + " with session policies " + policy + ", assumed from your profile dev",
		"route mine: AWS as your own identity (profile dev)",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the BROKER row %q does not carry %q", line, want)
		}
	}
	if strings.Contains(line, "444455556666") || strings.Contains(line, "prod") {
		t.Errorf("the BROKER row %q names another sandbox's role", line)
	}
	d := c.InfoData(creds.Set{})
	if d.Broker == nil || !reflect.DeepEqual(d.Broker.Vends, fb.extra.Vends[c.VMName]) {
		t.Errorf("info --json broker = %+v", d.Broker)
	}

	fb.extra = injector.Status{Vends: map[string]map[string]injector.VendInfo{"brig-other": other}}
	if line := c.brokerLine(); strings.Contains(line, "AWS") {
		t.Errorf("the BROKER row of a sandbox with no running AWS route is %q", line)
	}
	blob, err := json.Marshal(c.InfoData(creds.Set{}).Broker)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "vends") || strings.Contains(string(blob), "444455556666") {
		t.Errorf("info --json broker of a sandbox with no running AWS route is %s", blob)
	}
}

// The BROKER row and info --json name a secret whose renewal journal is not
// settled, and the placeholder refusals of this sandbox alone. Another
// sandbox's count is not this run's to report, and a sandbox with none
// shows nothing.
func TestTheBrokerRowNamesRecoveryAndThisSandboxsRefusals(t *testing.T) {
	c := routedConfig(t, claudeAndGitHub, nil)
	fb := &fakeBroker{running: true, extra: injector.Status{
		Recovering:  []string{"claude-credentials"},
		Placeholder: map[string]int64{c.VMName: 3, "brig-other": 9},
	}}
	c.broker = fb
	line := c.brokerLine()
	// The semicolon ends the count, so a sum of both sandboxes' counts
	// does not match.
	for _, want := range []string{"refresh recovering: claude-credentials;", "placeholder refusals: 3;"} {
		if !strings.Contains(line, want) {
			t.Errorf("the BROKER row %q does not carry %q", line, want)
		}
	}
	d := c.InfoData(creds.Set{})
	if d.Broker == nil || !slices.Equal(d.Broker.Recovering, []string{"claude-credentials"}) || d.Broker.Placeholder != 3 {
		t.Errorf("info --json broker = %+v", d.Broker)
	}

	fb.extra = injector.Status{Placeholder: map[string]int64{"brig-other": 9}}
	if line := c.brokerLine(); strings.Contains(line, "placeholder") || strings.Contains(line, "recovering") {
		t.Errorf("the BROKER row of a sandbox with no refusal and nothing recovering is %q", line)
	}
	blob, err := json.Marshal(c.InfoData(creds.Set{}).Broker)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "placeholder") || strings.Contains(string(blob), "recovering") {
		t.Errorf("info --json broker of a sandbox with neither is %s", blob)
	}
}

// A broker whose process is alive and does not answer on its control socket
// is named by its pid. It is not reported as "not running", which would say
// that the next run starts a broker, and the next run fails to.
func TestABrokerThatDoesNotAnswerIsNamed(t *testing.T) {
	c := routedConfig(t, claudeAndGitHub, nil)
	c.broker = &fakeBroker{stuck: true}
	if line := c.brokerLine(); !strings.Contains(line, "brig-broker pid 4242 is not answering on its control socket") ||
		strings.Contains(line, "the run starts it") {
		t.Errorf("the BROKER row of a broker that does not answer is %q", line)
	}
	c.broker = &fakeBroker{}
	if line := c.brokerLine(); !strings.Contains(line, "brig-broker not running; the run starts it") {
		t.Errorf("the BROKER row with no broker is %q", line)
	}

	// brig-broker as a run finds it: a pid file that names this process,
	// with its start time, and no control socket.
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	dir, err := injector.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, ok := (&brokerProcess{}).Status(); ok || st.PID != 0 {
		t.Errorf("with no pid file, Status = %+v, %v", st, ok)
	}
	start, err := injector.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, injector.PIDName), []byte(injector.PIDLine(os.Getpid(), start)), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, ok := (&brokerProcess{}).Status(); ok || st.PID != os.Getpid() {
		t.Errorf("with a live pid and no socket, Status = %+v, %v, want pid %d and false", st, ok, os.Getpid())
	}
}

// info --json tells a broker that does not answer from no broker, as the
// BROKER row does: running is false in both, and only the first has a pid.
func TestInfoJSONNamesABrokerThatDoesNotAnswer(t *testing.T) {
	c := routedConfig(t, claudeAndGitHub, nil)
	c.broker = &fakeBroker{stuck: true}
	if b := c.InfoData(creds.Set{}).Broker; b == nil || b.Running || b.PID != 4242 || b.Port != 0 {
		t.Errorf("info --json broker of a broker that does not answer = %+v, want running false and pid 4242", b)
	}
	c.broker = &fakeBroker{}
	if b := c.InfoData(creds.Set{}).Broker; b == nil || b.Running || b.PID != 0 {
		t.Errorf("info --json broker with no broker = %+v, want running false and no pid", b)
	}
}

// A credential the broker refused to vend, such as an expired AWS login, is a
// credential failure with the broker's words, so it exits 6 with the fix.
func TestServeRoutesMapsCredentialRefusal(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	c := routedConfig(t, claudeEndpoint, &hullRecorder{})
	// routedConfig points BRIG_STATE_DIR at a long path again, and the divert
	// socket under it must fit a unix socket path.
	shortStateDir(t)
	msg := "route aws: the AWS login for profile p has expired; run: aws sso login --profile p"
	c.broker = &fakeBroker{registerErr: &injector.RefusedError{Status: 424, Kind: injector.RefusalCredential, Message: msg}}
	err := c.serveRoutes(creds.Set{})
	var ce creds.CredentialError
	if !errors.As(err, &ce) {
		t.Fatalf("serveRoutes = %v, want a creds.CredentialError", err)
	}
	if !strings.Contains(err.Error(), "aws sso login --profile p") {
		t.Errorf("the error lost the fix: %v", err)
	}
	var bce *creds.BrokerCredentialError
	if !errors.As(err, &bce) || bce.Route != "aws" || bce.Sandbox != c.VMName {
		t.Errorf("error = %+v", bce)
	}
	// A refusal that is not marked as a credential stays an ordinary failure.
	c.broker = &fakeBroker{registerErr: &injector.RefusedError{Status: 424, Message: msg}}
	if err := c.serveRoutes(creds.Set{}); err == nil || errors.As(err, &ce) {
		t.Errorf("an unmarked refusal became a credential failure: %v", err)
	}
}

// A sandbox whose broker access is revoked gets no token, and the error
// carries the broker's words, which name the way to reinstate it.
func TestServeRoutesRefusesARevokedSandbox(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	c := routedConfig(t, claudeEndpoint, &hullRecorder{})
	shortStateDir(t)
	msg := "sandbox " + c.VMName + ": its broker access was revoked at 2026-01-02T03:04:05Z, and stays revoked " +
		"until `brig broker reinstate " + c.VMName + "`"
	f := &fakeBroker{registerErr: &injector.RefusedError{Status: 403, Kind: injector.RefusalRevoked, Message: msg}}
	c.broker = f
	err := c.serveRoutes(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "brig broker reinstate "+c.VMName) {
		t.Fatalf("serveRoutes = %v, want the broker's refusal with the reinstate command", err)
	}
	var ce creds.CredentialError
	if errors.As(err, &ce) {
		t.Errorf("a revocation became a credential failure: %v", err)
	}
	if len(f.minted) != 0 {
		t.Errorf("a revoked sandbox was minted %d tokens", len(f.minted))
	}
}

// Each vending route is named once, with the identity the sandbox gets.
func TestServeRoutesSaysWhoseAWSIdentity(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	c := routedConfig(t, claudeEndpoint, &hullRecorder{})
	// routedConfig points BRIG_STATE_DIR at a long path again, and the divert
	// socket under it must fit a unix socket path.
	shortStateDir(t)
	c.broker = &fakeBroker{vends: map[string]injector.VendInfo{
		"aws":  {Mode: "role", AWSProfile: "p", RoleARN: "arn:aws:iam::111122223333:role/r"},
		"aws2": {Mode: "self", AWSProfile: "q"},
	}}
	if err := c.serveRoutes(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	got := c.Err.(*bytes.Buffer).String()
	for _, want := range []string{
		"route aws: AWS role arn:aws:iam::111122223333:role/r, assumed from your profile p",
		"route aws2: AWS as your own identity (profile q); the sandbox can do what you can",
	} {
		if strings.Count(got, want) != 1 {
			t.Errorf("want %q once in:\n%s", want, got)
		}
	}
}

// A scoped route is your own identity, narrowed. The line says so, and does
// not claim the sandbox can do what you can.
func TestServeRoutesScopedDoesNotClaimYourWholeIdentity(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	c := routedConfig(t, claudeEndpoint, &hullRecorder{})
	shortStateDir(t)
	c.broker = &fakeBroker{vends: map[string]injector.VendInfo{
		"aws": {Mode: "scoped", AWSProfile: "p"},
	}}
	if err := c.serveRoutes(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	got := c.Err.(*bytes.Buffer).String()
	want := "route aws: AWS as your own identity, narrowed by the scope policy in the secret (profile p)"
	if strings.Count(got, want) != 1 {
		t.Errorf("want %q once in:\n%s", want, got)
	}
	if strings.Contains(got, "the sandbox can do what you can") {
		t.Errorf("a scoped route claims your whole identity:\n%s", got)
	}
}

// A role narrowed by session policies is named with them. Without them the
// line would claim more than the sandbox can do.
func TestServeRoutesNamesSessionPolicies(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	c := routedConfig(t, claudeEndpoint, &hullRecorder{})
	shortStateDir(t)
	c.broker = &fakeBroker{vends: map[string]injector.VendInfo{
		"aws": {Mode: "role", AWSProfile: "p", RoleARN: "arn:aws:iam::111122223333:role/r",
			PolicyARNs: []string{"arn:aws:iam::111122223333:policy/a", "arn:aws:iam::111122223333:policy/b"}},
	}}
	if err := c.serveRoutes(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	got := c.Err.(*bytes.Buffer).String()
	want := "route aws: AWS role arn:aws:iam::111122223333:role/r with session policies " +
		"arn:aws:iam::111122223333:policy/a, arn:aws:iam::111122223333:policy/b, assumed from your profile p"
	if strings.Count(got, want) != 1 {
		t.Errorf("want %q once in:\n%s", want, got)
	}
}

// awsEndpoint binds claude-code to the aws preset, whose guest env names
// {route.region}.
const awsEndpoint = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: aws
      preset: aws
      credential: {secretRef: {name: aws-credentials}}
`

// The region the broker reports for a vending route reaches the guest as
// AWS_REGION and AWS_DEFAULT_REGION: boto3 reads the second alone. Every
// other wrap test routes a preset with no {route.region}, so without this
// one, dropping the regions from serveRoutes would keep them green while a
// real aws run fails with "named no AWS region". The SDKs' container provider
// ignores AWS_CA_BUNDLE, so the guest is not handed one.
func TestServeRoutesHandsTheAWSRegionToTheGuest(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	c := routedConfig(t, awsEndpoint, &hullRecorder{})
	// routedConfig points BRIG_STATE_DIR at a long path again, and the divert
	// socket under it must fit a unix socket path.
	shortStateDir(t)
	c.broker = &fakeBroker{regions: map[string]string{"aws": "eu-west-1"}}
	if err := c.serveRoutes(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	vars := envOf(c.routeVars)
	for _, name := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		if got := vars[name].Value; got != "eu-west-1" {
			t.Errorf("%s = %q, want eu-west-1", name, got)
		}
	}
	if v, ok := vars["AWS_CA_BUNDLE"]; ok {
		t.Errorf("AWS_CA_BUNDLE = %q, want it unset", v.Value)
	}
}

func certRoutes() []v1alpha1.Route {
	ref := func(n string) *v1alpha1.CertificateRef {
		return &v1alpha1.CertificateRef{SecretRef: v1alpha1.SecretRef{Name: n}}
	}
	return []v1alpha1.Route{
		{Name: "inventory", Inject: &v1alpha1.Inject{TLS: &v1alpha1.TLSInject{
			ClientCertificate: ref("inv-client"), CA: ref("inv-ca")}}},
		{Name: "rootonly", Inject: &v1alpha1.Inject{TLS: &v1alpha1.TLSInject{CA: ref("only-ca")}}},
		{Name: "plain", Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "tok"}}},
	}
}

func TestBrokeredSecretsIncludeCertificates(t *testing.T) {
	got := brokeredSecrets(certRoutes())
	want := map[string]string{"inv-client": "inventory", "inv-ca": "inventory", "only-ca": "rootonly", "tok": "plain"}
	if !maps.Equal(got, want) {
		t.Fatalf("brokeredSecrets = %v, want %v", got, want)
	}
	prof := profile.Profile{Files: []profile.FileBinding{{Ref: "secrets.inv-client"}}}
	out, _, skipped := withBrokered(prof, nil, brokeredSecrets(certRoutes()))
	if len(out.Files) != 0 {
		t.Errorf("the certificate file binding stays: %+v", out.Files)
	}
	if !slices.Equal(skipped, []string{"inv-ca", "inv-client", "only-ca", "tok"}) {
		t.Errorf("skipped = %v", skipped)
	}
}

// A missing certificate secret is hinted with the --type that checks it. A
// plain "brig secret create" would store a value the run cannot use, and the
// first request would find out.
func TestMissingCertificateSecretsAreHintedWithTheirType(t *testing.T) {
	c := &Config{routes: certRoutes(), routePolicy: map[string]string{"inventory": "pol", "rootonly": "pol"}}
	for name, want := range map[string]string{
		"inv-client": "brig secret create inv-client --type tls -f <file>",
		"inv-ca":     "brig secret create inv-ca --type ca -f <file>",
		"only-ca":    "brig secret create only-ca --type ca -f <file>",
		"tok":        "brig secret create tok",
	} {
		if got := c.routeSecretFix([]string{name}); got != want {
			t.Errorf("routeSecretFix(%s) = %q, want %q", name, got, want)
		}
	}
	err := c.routeStoreRefusal(routeStore{missing: []string{"inv-client", "only-ca"}})
	if err == nil || !strings.Contains(err.Error(), "create it first with: brig secret create inv-client --type tls -f <file>") ||
		!strings.Contains(err.Error(), "create it first with: brig secret create only-ca --type ca -f <file>") {
		t.Errorf("the refusal does not give the typed commands: %v", err)
	}
}

func TestRoutedByNamesACertificateRoute(t *testing.T) {
	c := &Config{routes: certRoutes(), routePolicy: map[string]string{"inventory": "pol", "rootonly": "pol"}}
	if got := c.routedBy([]string{"inv-client"}); got != "pol (route inventory)" {
		t.Errorf("client certificate: %q", got)
	}
	if got := c.routedBy([]string{"only-ca"}); got != "pol (route rootonly)" {
		t.Errorf("ca: %q", got)
	}
}

// A route that has ended, by its deadline or ahead of it, does not refuse the
// run. The guest gets no variable and no token for it, and the person's own
// route beside it gets both. Any other refusal of a mint still stops the run.
func TestServeRoutesSkipsARouteThatHasEnded(t *testing.T) {
	route := func(name string) v1alpha1.Route {
		return v1alpha1.Route{Name: name, Upstream: "https://" + name + ".example",
			Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: name}},
			Guest:      &v1alpha1.Guest{Env: map[string]string{strings.ToUpper(name) + "_TOKEN": "{session.token}"}}}
	}
	ended := &injector.RefusedError{Status: http.StatusForbidden, Kind: injector.RefusalRouteEnded, Message: "ended"}
	broker := &fakeBroker{mintErr: map[string]error{"forge": ended}}
	shortStateDir(t)
	var out bytes.Buffer
	c := &Config{VMName: "brig-claude", Runtime: &mcpRuntime{livenessRuntime: &livenessRuntime{}}, broker: broker,
		Err: &out, routes: []v1alpha1.Route{route("forge"), route("mine")}, routePolicy: map[string]string{}}
	if err := c.serveRoutes(creds.Set{}); err != nil {
		t.Fatalf("serveRoutes = %v, want the run to go on without the ended route", err)
	}
	env := envOf(c.routeVars)
	if _, ok := env["FORGE_TOKEN"]; ok {
		t.Error("the guest is pointed at the route that ended")
	}
	if got := env["MINE_TOKEN"].Value; got != "session-token-brig-claude-mine" {
		t.Errorf("the person's own route got token %q", got)
	}
	if !strings.Contains(out.String(), "route forge has ended") {
		t.Errorf("printed %q, want a line that names the route", out.String())
	}

	broker.mintErr["forge"] = &injector.RefusedError{Status: http.StatusForbidden, Message: "no"}
	if err := c.serveRoutes(creds.Set{}); err == nil {
		t.Error("another refusal of a mint did not stop the run")
	}
}
