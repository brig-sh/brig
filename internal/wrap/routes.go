package wrap

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/routemode"
	"github.com/brig-sh/brig/internal/runtime"
)

// routeServer registers a sandbox's routes and mints the session tokens of
// one exec. brig-broker is the one a run uses; a test passes its own.
type routeServer interface {
	// Register registers s, starting the broker when none is running, and
	// returns the loopback port the broker serves routes on, with its answer.
	Register(s injector.Sandbox) (int, injector.AddResponse, error)
	// Mint returns a session token for one route of a registered sandbox.
	Mint(r injector.MintRequest) (string, error)
	// Forget removes a sandbox, which refuses its tokens from then on, and
	// stops the broker when no sandbox is left. It starts nothing.
	Forget(id string) error
	// ForgetRoutes removes a sandbox's routes and leaves its services, and
	// stops the broker when nothing is left. It starts nothing.
	ForgetRoutes(id string) error
	// ForgetService removes one service of a sandbox, and stops the broker
	// when nothing is left. A broker that does not hold it is nothing to
	// remove. It starts nothing.
	ForgetService(kind, id string) error
	// ReinstateBoot lifts a revocation of a sandbox that is scoped to a
	// boot and recorded at or before before, the time the old boot ended,
	// and leaves a lasting one. It reports whether it lifted
	// one. It starts no broker when none runs and no revocation is
	// recorded.
	ReinstateBoot(id string, before time.Time) (bool, error)
	// BootRevocation is the revocation of a sandbox scoped to a boot, and
	// false when the sandbox has none, or has a lasting one. It starts no
	// broker when none runs and no revocation is recorded.
	BootRevocation(id string) (injector.Revocation, bool, error)
	// RegisterMCP registers the MCP servers of s, starting the broker when
	// none is running, and returns its answer. Other servers than the ones
	// registered are refused, with 409.
	RegisterMCP(s injector.MCPSandbox) (injector.AddResponse, error)
	// MintMCP returns an MCP token for a sandbox registered for MCP servers.
	MintMCP(r injector.MCPMintRequest) (string, error)
	// Status is what a running broker reports, and false when none answers.
	// A broker whose process is alive and does not answer reports its PID
	// alone, with false. It starts nothing.
	Status() (injector.Status, bool)
}

// brokerProcess is the routeServer of a run: brig-broker, in the broker
// directory under ~/.brig/host.
type brokerProcess struct {
	client *injector.Client
}

func (b *brokerProcess) Register(s injector.Sandbox) (int, injector.AddResponse, error) {
	dir, err := injector.Dir()
	if err != nil {
		return 0, injector.AddResponse{}, err
	}
	running, err := injector.Register(dir, s)
	if err != nil {
		return 0, injector.AddResponse{}, err
	}
	b.client = &running.Client
	return running.Status.Port, running.Added, nil
}

func (b *brokerProcess) Mint(r injector.MintRequest) (string, error) {
	if b.client == nil {
		return "", injector.ErrNotRunning
	}
	return b.client.Mint(r)
}

func (b *brokerProcess) Forget(id string) error {
	dir, err := injector.Dir()
	if err != nil {
		return err
	}
	return injector.Forget(dir, id)
}

func (b *brokerProcess) ForgetRoutes(id string) error {
	dir, err := injector.Dir()
	if err != nil {
		return err
	}
	return injector.ForgetRoutes(dir, id)
}

func (b *brokerProcess) ForgetService(kind, id string) error {
	dir, err := injector.Dir()
	if err != nil {
		return err
	}
	return injector.ForgetService(dir, kind, id)
}

func (b *brokerProcess) ReinstateBoot(id string, before time.Time) (bool, error) {
	dir, err := injector.Dir()
	if err != nil {
		return false, err
	}
	got, err := injector.ReinstateBoot(dir, id, before)
	return got.Reinstated, err
}

func (b *brokerProcess) BootRevocation(id string) (injector.Revocation, bool, error) {
	dir, err := injector.Dir()
	if err != nil {
		return injector.Revocation{}, false, err
	}
	list, err := injector.Revocations(dir)
	if err != nil {
		return injector.Revocation{}, false, err
	}
	for _, r := range list {
		if r.ID == id && r.Scope == injector.ScopeBoot {
			return r, true, nil
		}
	}
	return injector.Revocation{}, false, nil
}

func (b *brokerProcess) Status() (injector.Status, bool) {
	dir, err := injector.Dir()
	if err != nil {
		return injector.Status{}, false
	}
	running, ok := injector.Running(dir)
	if !ok {
		pid, _ := injector.LivePID(dir)
		return injector.Status{PID: pid}, false
	}
	return running.Status, true
}

// routeBroker is c.broker, or brig-broker.
func (c *Config) routeBroker() routeServer {
	if c.broker == nil {
		c.broker = &brokerProcess{}
	}
	return c.broker
}

// routesOf merges the routes of the bound policies, and names the policy that
// declares each.
func routesOf(bound []policy.Policy) ([]v1alpha1.Route, map[string]string, error) {
	routes, err := policy.Routes(bound)
	if err != nil {
		return nil, nil, err
	}
	owner := map[string]string{}
	for _, p := range bound {
		for _, r := range p.Spec.Routes {
			owner[r.Name] = p.Metadata.Name
		}
	}
	return routes, owner, nil
}

// routeRefusal is why this run cannot serve its routes, or nil. A route in a
// mode besides endpoint is checked first (see modeRefusal). A microVM or a
// container reaches an endpoint route at brig.internal, which hull on hvi and
// nerdctl route to the broker, and a process sandbox on macOS reaches it on
// the broker's loopback port; on any other run path, a run with a route is
// refused rather than booted without the routes its policy names (see
// endpointCheck).
//
// Read-only, like sessionRefusal, which returns it.
func (c *Config) routeRefusal() error {
	if c.routesErr != nil {
		return fmt.Errorf("the policies bound to %s cannot apply together: %w", c.subject(), c.routesErr)
	}
	if err := c.modeRefusal(); err != nil {
		return err
	}
	// Ahead of the runtime: the egress the policies merge to is the same on
	// every run path, and a passthrough route's rules hold only under it.
	if err := policy.RefusePassthroughEgress(c.policyDocs); err != nil {
		return err
	}
	if len(c.routes) == 0 || c.Runtime == nil {
		return nil
	}
	// A run with a service reaches brig.internal too, and its routes are
	// registered there, but brigInternalRefusal refuses it in the service's
	// words: this refusal names the endpoint routes, and needs one.
	if len(c.endpointRoutes()) > 0 {
		if err := c.endpointCheck(); err != nil {
			return fmt.Errorf("policy %s declares a route in mode endpoint or host, which the guest reaches %s: %w",
				c.endpointList(), c.endpointWhere(), err)
		}
	}
	if err := c.awsShadowRefusal(); err != nil {
		return err
	}
	if err := c.awsHomeRefusal(); err != nil {
		return err
	}
	if err := c.gcpShadowRefusal(); err != nil {
		return err
	}
	if err := c.gcpHomeRefusal(); err != nil {
		return err
	}
	// A process sandbox on macOS would reach its routes on the broker's
	// loopback port, which leaves an offline run a way out. It is refused
	// like any other offline run with routes. A hull without run.processProxy
	// runs every process sandbox there with no network, isolated or offline
	// alike, so an offline posture read back off it says nothing about which
	// the run asked for, and refuses nothing: the loopback ports the boot
	// allowed decide, see loopbackStale. A proxy member's record names its
	// proxy, so offline read back off it is offline.
	readBack := c.macProcess() && !c.macProxy() && c.netRecovery == networkRecovered && !c.netExplicit
	if c.Network == NetOffline && !readBack {
		return fmt.Errorf("policy %s declares routes, and this run has no network (BRIG_NETWORK=none) to "+
			"reach them on; refusing the run rather than booting without them", c.routeList())
	}
	// After the network, so an offline run is refused for that first. A
	// route that vends is reached on the link-local address, which an older
	// hull's gateway refuses to divert only once the sandbox's gateway
	// starts.
	if p, ok := c.Runtime.(runtime.LinkLocalProber); ok && c.vends() {
		if err := p.ProbeLinkLocal(); err != nil {
			return fmt.Errorf("policy %s declares a route that vends, which the guest reaches at %s: %w",
				c.vendList(), injector.LinkLocalAddr, err)
		}
	}
	return nil
}

// brigInternal reports whether this run's guest reaches the broker at
// brig.internal: a run with a route in mode endpoint, or with a service. A
// run with a service registers its routes at the brig.internal address
// whatever their modes, because the broker refuses routes at no address
// beside a service that holds the divert socket at one. A process sandbox on
// macOS never does: it reaches its routes on the broker's loopback port, and
// a proxy member's gateway answers no name for it.
func (c *Config) brigInternal() bool {
	return c.Runtime != nil && !c.macProcess() && (len(c.endpointRoutes()) > 0 || len(c.services) > 0)
}

// awsShadowVars are the variables an AWS SDK reads before the container
// credential provider, or that point it elsewhere. A guest that gets one
// runs as that identity while the run prints the route's.
var awsShadowVars = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
}

// awsShadowRefusal refuses a run with a route that vends when the guest
// would also get a variable from awsShadowVars, from the profile or
// BRIG_FORWARD_ENV.
func (c *Config) awsShadowRefusal() error {
	if !c.vends() {
		return nil
	}
	var shadow []string
	for _, name := range bindingNames(c.Env) {
		if slices.Contains(awsShadowVars, name) && !slices.Contains(shadow, name) {
			shadow = append(shadow, name)
		}
	}
	if len(shadow) == 0 {
		return nil
	}
	return fmt.Errorf("policy %s declares a route that vends AWS keys, and %s also hands the guest %s, "+
		"which the AWS SDKs read before the route; remove it from the profile and BRIG_FORWARD_ENV, "+
		"or detach the policy", c.vendList(), c.subject(), strings.Join(shadow, ", "))
}

// vends reports whether this run has a route that vends.
func (c *Config) vends() bool {
	return slices.ContainsFunc(c.routes, func(r v1alpha1.Route) bool { return r.Vends() })
}

// vendList names each route that vends, with the policy that declares it.
func (c *Config) vendList() string {
	var names []string
	for _, r := range c.routes {
		if r.Vends() {
			names = append(names, fmt.Sprintf("%s (route %s)", c.routePolicy[r.Name], r.Name))
		}
	}
	return strings.Join(names, ", ")
}

// endpointRoutes are this run's routes in mode endpoint or host.
func (c *Config) endpointRoutes() []v1alpha1.Route {
	var out []v1alpha1.Route
	for _, r := range c.routes {
		if r.Mode.AtBrigInternal() {
			out = append(out, r)
		}
	}
	return out
}

// endpointCheck is why this run's runtime cannot route brig.internal from its
// guest to the broker, or nil.
//
// A process sandbox on macOS reaches no brig.internal: the broker serves its
// endpoint routes over loopback, on the host port its Seatbelt profile
// allows. A proxy member too: hull keeps 127.0.0.1 in its NO_PROXY, so its
// gateway never sees broker traffic. The route mode table answers for that
// path, and then each route the loopback port cannot carry is refused by
// name (see injector.LoopbackRefusal), before anything is pulled or booted.
// Nothing is probed: no gateway of hull's stands between that sandbox and
// the broker.
func (c *Config) endpointCheck() error {
	if !c.macProcess() {
		return runtime.CheckBrigInternal(c.Runtime, c.routePath(), c.Network.RuntimeNet())
	}
	if err := runtime.RequireRouteMode(v1alpha1.ModeEndpoint, c.routePath()); err != nil {
		return err
	}
	return c.loopbackRefusal()
}

// loopbackRefusal refuses the first route of this run, in name order, that
// the broker's loopback port cannot carry to a process sandbox on macOS. It
// is a CapabilityError of the route's mode on this run's path, so brig exits
// 7, as for any route a run path cannot serve.
func (c *Config) loopbackRefusal() error {
	routes := slices.Clone(c.routes)
	slices.SortFunc(routes, func(a, b v1alpha1.Route) int { return strings.Compare(a.Name, b.Name) })
	for _, r := range routes {
		err := injector.LoopbackRefusal(r)
		if err == nil {
			continue
		}
		mode := r.Mode
		if mode == "" {
			mode = v1alpha1.ModeEndpoint
		}
		return &runtime.CapabilityError{Property: runtime.RouteModeProperty(mode), Path: c.routePath(),
			State: runtime.CannotEnforce, Why: err.Error(), Remedy: loopbackRemedy}
	}
	return nil
}

// loopbackRemedy is what to do about a route a process sandbox on macOS
// cannot reach.
const loopbackRemedy = "Run it as a microVM (drop --isolation process), or detach the policy"

// endpointWhere is where this run's guest reaches its endpoint routes, as a
// refusal says it: on the broker's loopback port for a process sandbox on
// macOS, a proxy member among them, and at brig.internal for every other.
func (c *Config) endpointWhere() string {
	if c.macProcess() {
		return "on the broker's loopback port"
	}
	return "at " + injector.BrigInternal
}

// endpointList names each route in mode endpoint, with the policy that
// declares it, the way a refusal does.
func (c *Config) endpointList() string {
	var names []string
	for _, r := range c.endpointRoutes() {
		names = append(names, fmt.Sprintf("%s (route %s)", c.routePolicy[r.Name], r.Name))
	}
	return strings.Join(names, ", ")
}

// routePath is the run path this run's route modes are answered for. A
// process run on hull is answered for the process path of its host, whatever
// hypervisor is named.
func (c *Config) routePath() runtime.RunPath {
	return runtime.RoutePathFor(c.Runtime, c.hypervisor(), c.isolationMode)
}

// routeList names each policy with its routes, the way a refusal does.
func (c *Config) routeList() string {
	byPolicy := map[string][]string{}
	var order []string
	for _, r := range c.routes {
		p := c.routePolicy[r.Name]
		if _, ok := byPolicy[p]; !ok {
			order = append(order, p)
		}
		byPolicy[p] = append(byPolicy[p], r.Name)
	}
	var out []string
	for _, p := range order {
		out = append(out, fmt.Sprintf("%s (route %s)", p, strings.Join(byPolicy[p], ", ")))
	}
	return strings.Join(out, ", ")
}

// serveRoutes registers this sandbox's routes with the broker, mints a
// session token per route for this exec, and records what the guest is
// handed. Called on every exec: a token is minted per exec, and the same
// registration again keeps the tokens of an agent already running valid.
func (c *Config) serveRoutes(set creds.Set) error {
	if len(c.routes) == 0 {
		return nil
	}
	b := c.routeBroker()
	s := injector.Sandbox{ID: c.VMName, Profile: c.brokerProfile()}
	for _, r := range c.routes {
		s.Routes = append(s.Routes, injector.Route{Policy: c.routePolicy[r.Name], Route: r})
	}
	// The guest's brig.internal is its own gateway's address, which the
	// runtime diverts to the broker. The broker serves brig.internal on
	// connections to that address alone.
	if c.brigInternal() {
		router, ok := c.Runtime.(runtime.BrigInternalRouter)
		if !ok {
			return fmt.Errorf("the runtime %s cannot say where its guest reaches %s", c.Runtime.Kind(),
				injector.BrigInternal)
		}
		addr, err := router.BrigInternalAddr(c.VMName)
		if err != nil {
			return fmt.Errorf("could not find where the guest of %s reaches %s: %w", c.VMName,
				injector.BrigInternal, err)
		}
		s.BrigInternal = addr.String()
	}
	// Each route mode besides endpoint adds what the broker needs, and the
	// setup the boot hands the runtime.
	c.routeSetup = nil
	for _, m := range c.otherModes() {
		h := routeModeOf(m)
		if h == nil {
			return fmt.Errorf("the routes of %s: %s", c.VMName, routemode.NotInBuild(m))
		}
		setup, err := h.register(c, &s)
		if err != nil {
			return err
		}
		c.routeSetup = append(c.routeSetup, setup...)
	}
	// The broker may have to start first.
	end := c.phase("registering " + c.VMName + " with the credential broker")
	port, added, err := b.Register(s)
	end()
	if err != nil {
		// A credential the broker could not vend is the user's to fix on
		// the host, so it exits as a credential failure and keeps the
		// broker's words, which carry the fix.
		var ref *injector.RefusedError
		if errors.As(err, &ref) && ref.Kind == injector.RefusalCredential {
			return creds.NewBrokerCredentialError(c.VMName, ref.Message)
		}
		// A revoked sandbox is not run without its routes: the agent would
		// boot pointed at routes that refuse it. The broker's words say
		// who revoked it and how to reinstate it.
		if errors.As(err, &ref) && ref.Kind == injector.RefusalRevoked {
			return fmt.Errorf("the credential broker refuses the routes of %s: %s", c.VMName, ref.Message)
		}
		return fmt.Errorf("could not register the routes of %s with the credential broker: %w", c.VMName, err)
	}
	c.sayVends(added.Vends)
	// The gateway is handed the socket before the broker answers, from the
	// same function. A broker that listens elsewhere would leave the route's
	// connections reset.
	if s.BrigInternal != "" || len(s.Modes) > 0 {
		want := c.diverts()
		if !want.Requested() || added.DivertSocket != want.Socket {
			return fmt.Errorf("the credential broker listens for the diverted connections of %s on %q, "+
				"and brig expected %q; stop the broker with `brig stop` on every sandbox and run again",
				c.VMName, added.DivertSocket, want.Socket)
		}
	}
	if s.BrigInternal != "" {
		ca, err := checkBrigCA(added.CA)
		if err != nil {
			return fmt.Errorf("the credential broker handed over a brig CA that brig will not put in the "+
				"guest: %w", err)
		}
		c.brigCA = ca
	}
	tokens := map[string]string{}
	for _, r := range c.routes {
		token, err := b.Mint(injector.MintRequest{
			Sandbox:    c.VMName,
			Session:    c.RawName,
			Route:      r.Name,
			TTLSeconds: int64(injector.TokenTTL / time.Second),
		})
		if err != nil {
			return fmt.Errorf("could not mint a session token for route %s: %w", r.Name, err)
		}
		tokens[r.Name] = token
	}
	// A process sandbox on macOS reaches the broker on the port it serves
	// routes on, which hull is told to allow; every other guest reaches
	// brig.internal. A proxy member stays on that port: hull keeps 127.0.0.1
	// in its NO_PROXY, so route traffic never goes through its gateway.
	ep := injector.EndpointFor(c.macProcess(), port)
	vars, err := ep.GuestEnv(c.VMName, c.routes, tokens, added.Regions, set.Vars)
	if err != nil {
		return err
	}
	c.routeVars = vars
	c.routePorts = ep.LoopbackPorts()
	return nil
}

// sayVends names the AWS identity each vending route hands the sandbox, so
// the user sees whose power it gets before the agent runs. Sorted, so the
// lines do not move between runs.
func (c *Config) sayVends(vends map[string]injector.VendInfo) {
	for _, line := range vendLines(vends) {
		c.warnf("%s", line)
	}
}

// vendLines describe each route that vends, sorted by route: whose
// credentials the sandbox gets. The run line and the BROKER row share them,
// so the two never disagree on what the sandbox can do.
func vendLines(vends map[string]injector.VendInfo) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(vends)) {
		v := vends[name]
		if v.RoleARN != "" {
			role := v.RoleARN
			if len(v.PolicyARNs) > 0 {
				role += " with session policies " + strings.Join(v.PolicyARNs, ", ")
			}
			out = append(out, fmt.Sprintf("route %s: AWS role %s, assumed from your profile %s", name, role,
				v.AWSProfile))
			continue
		}
		// The policy stays in the broker: it can be 2048 characters, which
		// is no line to print on every run.
		if v.Mode == "scoped" {
			out = append(out, fmt.Sprintf("route %s: AWS as your own identity, narrowed by the scope policy "+
				"in the secret (profile %s)", name, v.AWSProfile))
			continue
		}
		// A mode this brig does not know falls through to this line, which
		// claims too much and never too little.
		out = append(out, fmt.Sprintf("route %s: AWS as your own identity (profile %s); "+
			"the sandbox can do what you can", name, v.AWSProfile))
	}
	return out
}

// forgetRoutes revokes this sandbox's session tokens: the broker stops
// serving it, and stops itself when no sandbox is left. A failure is said
// and does not fail the stop.
func (c *Config) forgetRoutes() {
	if err := c.routeBroker().Forget(c.VMName); err != nil {
		c.warnf("the credential broker could not revoke the session tokens of %s: %v", c.VMName, err)
	}
	if err := forgetModes(c.VMName); err != nil {
		c.warnf("could not remove what the routes of %s left on the host: %v", c.VMName, err)
	}
}

// forgetRoutesOnly revokes this sandbox's session tokens and keeps its guest
// services registered, so the tokens of an agent another exec started for
// them stay valid. A failure is said and does not fail the exec.
func (c *Config) forgetRoutesOnly() {
	if err := c.routeBroker().ForgetRoutes(c.VMName); err != nil {
		c.warnf("the credential broker could not revoke the session tokens of %s: %v", c.VMName, err)
	}
	if err := forgetModes(c.VMName); err != nil {
		c.warnf("could not remove what the routes of %s left on the host: %v", c.VMName, err)
	}
}

// RevokeRoutes removes the sandbox vmName from the credential broker, which
// refuses its session tokens from the next request on, and stops the broker
// when no sandbox is left. It starts nothing. brig rm --all and brig reset
// call it for each sandbox they remove, beside ForgetSandbox, because they
// remove sandboxes without a Config.
func RevokeRoutes(vmName string) error {
	return errors.Join((&brokerProcess{}).Forget(vmName), forgetModes(vmName))
}

// forgetModes removes what each route mode besides endpoint left on the host
// for sandbox vmName.
func forgetModes(vmName string) error {
	var errs []error
	for _, m := range registeredModes() {
		errs = append(errs, routeModeOf(m).forget(vmName))
	}
	return errors.Join(errs...)
}

// RevokeAllRoutes removes every sandbox the credential broker still has
// registered, and stops it. It returns the ids it removed. brig rm --all
// and brig reset call it after their own removals, for the registrations no
// runtime list reaches. It starts nothing.
func RevokeAllRoutes() ([]string, error) {
	dir, err := injector.Dir()
	if err != nil {
		return nil, err
	}
	return injector.ForgetAll(dir)
}

// routeSecretNames are the secrets a route names: its credential and the
// client certificate and CA of inject.tls.
func routeSecretNames(r v1alpha1.Route) []string {
	var out []string
	if r.Credential != nil && r.Credential.SecretRef.Name != "" {
		out = append(out, r.Credential.SecretRef.Name)
	}
	if r.Inject != nil && r.Inject.TLS != nil {
		for _, ref := range []*v1alpha1.CertificateRef{r.Inject.TLS.ClientCertificate, r.Inject.TLS.CA} {
			if ref != nil && ref.SecretRef.Name != "" {
				out = append(out, ref.SecretRef.Name)
			}
		}
	}
	return out
}

// brokeredSecrets are the secrets the routes inject, with the certificate
// and CA secrets of inject.tls. Each stays on the host, whatever the
// profile binds it to: a private key in the guest would defeat the broker.
func brokeredSecrets(routes []v1alpha1.Route) map[string]string {
	out := map[string]string{}
	for _, r := range routes {
		for _, name := range routeSecretNames(r) {
			out[name] = r.Name
		}
	}
	return out
}

// namesBrokered reports whether a binding's chain names a brokered secret.
func namesBrokered(refs []string, brokered map[string]string) bool {
	for _, raw := range refs {
		r, err := profile.ParseRef(raw)
		if err == nil && r.Namespace == profile.NamespaceSecrets {
			if _, ok := brokered[r.Name]; ok {
				return true
			}
		}
	}
	return false
}

// withBrokered returns the profile and the env bindings a run delivers when
// the broker holds the secrets brokered names: the ones the routes inject and
// the ones the MCP servers' credentials name. Such a secret is never
// delivered to the guest: a files: binding of it is dropped, an env binding
// whose chain names it is dropped whole, so an ambient value cannot stand in
// for it either, and it leaves the profile's secrets list, so brig does not
// read it. The broker reads it on the host. skipped names each brokered
// secret, whether or not the profile delivers it.
func withBrokered(t profile.Profile, bindings []profile.EnvBinding, brokered map[string]string) (
	profile.Profile, []profile.EnvBinding, []string) {
	if len(brokered) == 0 {
		return t, bindings, nil
	}
	var files []profile.FileBinding
	for _, b := range t.Files {
		if namesBrokered([]string{b.Ref}, brokered) {
			continue
		}
		files = append(files, b)
	}
	keepBinding := func(in []profile.EnvBinding) []profile.EnvBinding {
		var out []profile.EnvBinding
		for _, b := range in {
			if namesBrokered(b.RefList(), brokered) {
				continue
			}
			out = append(out, b)
		}
		return out
	}
	var secrets []profile.SecretDecl
	for _, d := range t.Secrets {
		if _, ok := brokered[d.Name]; !ok {
			secrets = append(secrets, d)
		}
	}
	t.Files, t.Secrets = files, secrets
	t.Env = keepBinding(t.Env)
	bindings = keepBinding(bindings)
	return t, bindings, slices.Sorted(maps.Keys(brokered))
}

// githubTokenVars are the variables gh and git read a GitHub token from.
var githubTokenVars = []string{"GH_TOKEN", "GITHUB_TOKEN"}

// githubRoutes returns the names of the first github-api and github-token
// routes whose upstream is the preset's own, or "". A preset route moved to
// another host does not reach github.com, so it does not count.
func githubRoutes(routes []v1alpha1.Route) (api, git string) {
	for _, r := range routes {
		switch {
		case api == "" && r.Preset == v1alpha1.PresetGitHubAPI && r.Upstream == "https://api.github.com":
			api = r.Name
		case git == "" && r.Preset == v1alpha1.PresetGitHubToken && r.Upstream == "https://github.com":
			git = r.Name
		}
	}
	return api, git
}

// withoutGitHubToken drops GH_TOKEN and GITHUB_TOKEN when a route reaches
// GitHub. The route keeps the token on the host, and forwarding it as well
// would put the real token in the guest beside the route's session token.
// withBrokered drops them only when the route brokers the same secret. With
// forward set, both stay, and the warning says where the token is. forward
// is its own setting, not BRIG_ALLOW_DENIED: the billing denylist is a
// separate decision. override is the setting to quote, such as
// BRIG_FORWARD_GITHUB_TOKEN=1. Without a
// github-token route, the notice says that git has no token: the guest's git
// credential helper reads GH_TOKEN.
func withoutGitHubToken(t profile.Profile, bindings []profile.EnvBinding, routes []v1alpha1.Route,
	forward bool, override string) (profile.Profile, []profile.EnvBinding, []string) {
	api, git := githubRoutes(routes)
	route := firstNonEmpty(git, api)
	if route == "" {
		return t, bindings, nil
	}
	gitNote := ""
	if git == "" {
		gitNote = "; git over HTTPS to github.com needs a github-token route"
	}
	var warnings []string
	for _, b := range bindings {
		if !slices.Contains(githubTokenVars, b.Name) {
			continue
		}
		if forward {
			warnings = append(warnings, fmt.Sprintf("forwarding %s because %s is set: the real token is in the guest beside route %s", b.Name, override, route))
		} else {
			warnings = append(warnings, fmt.Sprintf("not forwarding %s: this sandbox reaches GitHub through route %s, which keeps the token on the host%s", b.Name, route, gitNote))
		}
	}
	if forward {
		return t, bindings, warnings
	}
	drop := func(in []profile.EnvBinding) []profile.EnvBinding {
		return slices.DeleteFunc(slices.Clone(in), func(b profile.EnvBinding) bool {
			return slices.Contains(githubTokenVars, b.Name)
		})
	}
	t.Env = drop(t.Env)
	return t, drop(bindings), warnings
}
