package wrap

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/routemode"
	"github.com/brig-sh/brig/internal/runtime"
)

// routeMode is how a run serves its routes in a route mode besides endpoint.
// A build that registers such a mode (see internal/routemode) adds one with
// registerRouteMode from an init function. The runtime diverts the host and
// port of each such route's upstream URL to the broker (see diverts).
type routeMode interface {
	// check returns why a run on rt and path, with settings env and network
	// net, cannot serve routes in the mode, or nil. The route mode table
	// has answered enforced for path.
	check(env Env, rt runtime.Runtime, path runtime.RunPath, net string) error
	// unavailable returns what the BROKER row adds after the served modes
	// when c's run path does not serve the mode, or "" when it does.
	unavailable(c *Config) string
	// register adds what the broker needs to serve c's routes in the mode to
	// s, and returns the setup the boot hands the runtime.
	register(c *Config, s *injector.Sandbox) ([]runtime.Setup, error)
	// forget removes what register left on the host for sandbox vmName.
	forget(vmName string) error
}

var (
	routeModesMu sync.RWMutex
	routeModes   = map[v1alpha1.RouteMode]routeMode{}
)

// registerRouteMode adds h as the run of mode m, and returns a function that
// removes it again, for a test.
func registerRouteMode(m v1alpha1.RouteMode, h routeMode) (unregister func()) {
	routeModesMu.Lock()
	defer routeModesMu.Unlock()
	routeModes[m] = h
	return func() {
		routeModesMu.Lock()
		defer routeModesMu.Unlock()
		delete(routeModes, m)
	}
}

// routeModeOf returns the run of mode m, or nil when this build has none.
func routeModeOf(m v1alpha1.RouteMode) routeMode {
	routeModesMu.RLock()
	defer routeModesMu.RUnlock()
	if !routemode.Served(m) {
		return nil
	}
	return routeModes[m]
}

// registeredModes returns the modes besides endpoint that this build runs, in
// name order.
func registeredModes() []v1alpha1.RouteMode {
	var out []v1alpha1.RouteMode
	for _, m := range routemode.Names() {
		if routeModeOf(m) != nil {
			out = append(out, m)
		}
	}
	return out
}

// otherModes returns the modes besides endpoint and host that this run's routes name,
// in name order, whether this build serves them or not.
func (c *Config) otherModes() []v1alpha1.RouteMode {
	var out []v1alpha1.RouteMode
	for _, r := range c.routes {
		if !r.Mode.AtBrigInternal() && !slices.Contains(out, r.Mode) {
			out = append(out, r.Mode)
		}
	}
	slices.Sort(out)
	return out
}

// modeRoutes are this run's routes in mode m.
func (c *Config) modeRoutes(m v1alpha1.RouteMode) []v1alpha1.Route {
	var out []v1alpha1.Route
	for _, r := range c.routes {
		if r.Mode == m {
			out = append(out, r)
		}
	}
	return out
}

// modeRefusal is why this run cannot serve its routes besides endpoint, or
// nil when it has none. It comes ahead of every other route check. The route
// mode table answers first, and the mode's own check then has the last word.
// A mode this build does not serve is refused on every run path.
func (c *Config) modeRefusal() error {
	for _, m := range c.otherModes() {
		var names []string
		for _, r := range c.modeRoutes(m) {
			names = append(names, fmt.Sprintf("%s (route %s)", c.routePolicy[r.Name], r.Name))
		}
		head := fmt.Sprintf("policy %s declares a route in mode %s", strings.Join(names, ", "), m)
		if c.Runtime == nil {
			why := "and there is no runtime here to serve it"
			if !routemode.Served(m) {
				why = "and " + routemode.NotInBuild(m)
			}
			return fmt.Errorf("%s, %s. Use mode: endpoint, or detach the policy", head, why)
		}
		if err := checkMode(m, c.env, c.Runtime, c.routePath(), c.Network.RuntimeNet()); err != nil {
			return fmt.Errorf("%s: %w", head, err)
		}
	}
	return nil
}

// checkMode returns why a run on rt and path, with settings env and network
// net, cannot serve a route in mode m besides endpoint, or nil.
func checkMode(m v1alpha1.RouteMode, env Env, rt runtime.Runtime, path runtime.RunPath, net string) error {
	if err := runtime.RequireRouteMode(m, path); err != nil {
		return err
	}
	h := routeModeOf(m)
	if h == nil {
		return &runtime.CapabilityError{Property: runtime.RouteModeProperty(m), Path: path,
			State: runtime.CannotEnforce, Why: routemode.NotInBuild(m), Remedy: "Use mode: endpoint, or detach the policy"}
	}
	return h.check(env, rt, path, net)
}

// RouteModeServed returns why a run of p on rt cannot serve a route in mode m,
// or nil. It is the check a boot makes, for brig policy check: the runtime
// and hypervisor the run would use, and the network a route takes.
//
// The isolation is the run's: BRIG_ISOLATION, then the profile's isolation:.
// A process run is answered for the process path of its host, and names no
// hypervisor, which hull does not read for one. On macOS the broker serves
// an endpoint route over loopback and nothing is probed, and a route in mode
// host, which is reached at a name under brig.internal, is refused there.
func RouteModeServed(p profile.Profile, rt runtime.Runtime, m v1alpha1.RouteMode) error {
	env := NewEnv(p.Name, nil)
	isolation, _, _, err := resolveIsolation("", env, p, "")
	if err != nil {
		return err
	}
	// A route takes the isolated posture, unless the run is offline.
	net := NetIsolated.RuntimeNet()
	if env.String("NETWORK", p.Network) == string(NetOffline) {
		net = NetOffline.RuntimeNet()
	}
	hypervisor := servedHypervisor(env, p, isolation)
	path := runtime.RoutePathFor(rt, hypervisor, isolation)
	if err := runtime.RequireGatewayMonitor(runtime.RouteModeProperty(m), rt, hypervisor, net); err != nil {
		return err
	}
	// A runtime besides hull runs no process sandbox. runtime.EgressServed
	// refuses one in the words the run's CanRun uses, and asks nothing
	// else of a spec that carries no rule.
	if isolation == IsolationProcess {
		if err := runtime.EgressServed(rt, "", runtime.RunSpec{Isolation: isolation}); err != nil {
			return err
		}
	}
	loopback := isolation == IsolationProcess && !runtime.IsLinuxHull(rt)
	switch {
	case loopback && m == v1alpha1.ModeHost:
		return &runtime.CapabilityError{Property: runtime.RouteModeProperty(m), Path: path,
			State: runtime.CannotEnforce, Why: hostOverLoopbackWhy, Remedy: loopbackRemedy}
	case loopback && m.AtBrigInternal():
		return runtime.RequireRouteMode(m, path)
	case m.AtBrigInternal():
		return runtime.CheckBrigInternal(rt, path, net)
	default:
		return checkMode(m, env, rt, path, net)
	}
}

// RoutesServed returns why a run of p on rt cannot carry the routes the bound
// policies declare, beyond what their modes allow: on macOS a process sandbox
// reaches the broker over its loopback port alone, which cannot carry a route
// that vends or is passthrough. It is the check the run's endpointCheck makes
// route by route, for brig policy check, or nil.
func RoutesServed(p profile.Profile, rt runtime.Runtime, routes []v1alpha1.Route) error {
	env := NewEnv(p.Name, nil)
	isolation, _, _, err := resolveIsolation("", env, p, "")
	if err != nil {
		return err
	}
	if isolation != IsolationProcess || runtime.IsLinuxHull(rt) {
		return nil
	}
	routes = slices.Clone(routes)
	slices.SortFunc(routes, func(a, b v1alpha1.Route) int { return strings.Compare(a.Name, b.Name) })
	path := runtime.RoutePathFor(rt, "", isolation)
	for _, r := range routes {
		rerr := injector.LoopbackRefusal(r)
		if rerr == nil {
			continue
		}
		mode := r.Mode
		if mode == "" {
			mode = v1alpha1.ModeEndpoint
		}
		return &runtime.CapabilityError{Property: runtime.RouteModeProperty(mode), Path: path,
			State: runtime.CannotEnforce, Why: rerr.Error(), Remedy: loopbackRemedy}
	}
	return nil
}

// hostOverLoopbackWhy is why a process sandbox on macOS cannot reach a route
// in mode host, in the words injector.LoopbackRefusal uses for one route.
const hostOverLoopbackWhy = "a route in mode host is reached at a name of its own under brig.internal, which " +
	"a process sandbox on macOS cannot reach: it reaches its routes only on the broker's loopback port"

// servedHypervisor is the hypervisor brig policy check answers a run of p
// for: BRIG_HYPERVISOR, then the profile's, and none for a process run, which
// hull runs on no hypervisor.
func servedHypervisor(env Env, p profile.Profile, isolation string) string {
	if isolation == IsolationProcess {
		return ""
	}
	return env.String("HYPERVISOR", p.Hypervisor)
}

// EgressServed returns why a run of p on rt would be refused for the egress
// rules of the policies bound, or nil when they carry none or the run's path
// enforces them. It is the check a boot makes, for brig policy check, which
// otherwise printed its general note and exited 0 for a policy the run then
// refused with exit 7. A policy takes the isolated posture, unless the run is
// offline, which reaches no network and so satisfies any rules.
//
// A process run is answered for the process path of its host, as the run's
// CanRun answers it: on macOS a proxy member's gateway enforces a rule that
// names a host or a range, and Seatbelt alone, on a hull without
// run.processProxy, admits none; on Linux the gateway the process joins
// enforces them.
func EgressServed(p profile.Profile, rt runtime.Runtime, bound []policy.Policy) error {
	env := NewEnv(p.Name, nil)
	isolation, _, _, err := resolveIsolation("", env, p, "")
	if err != nil {
		return err
	}
	net := NetIsolated.RuntimeNet()
	if env.String("NETWORK", p.Network) == string(NetOffline) {
		net = NetOffline.RuntimeNet()
	}
	spec := runtime.RunSpec{Net: net, Egress: runtimeEgress(policy.Merge(bound)), Isolation: isolation}
	return runtime.EgressServed(rt, servedHypervisor(env, p, isolation), spec)
}

// MCPServed returns why a run of p on rt would be refused for the MCP servers
// of the policies bound, or nil when they declare none or the run can have
// them. It is mcpRefusal, with the same words, for brig policy check. A run
// with MCP servers takes the isolated posture, unless it is offline. A nil rt
// skips the run path check, as a run with no runtime does.
//
// hooked says that the build has an MCPCredential. A run asks it for the
// credential of a preset server that names none, and check does not, so with
// hooked such a server is not refused for its missing credential.
func MCPServed(p profile.Profile, rt runtime.Runtime, servers []policy.MCPEntry, hooked bool) error {
	env := NewEnv(p.Name, nil)
	isolation, setting, _, err := resolveIsolation("", env, p, "")
	if err != nil {
		return err
	}
	net := NetIsolated
	if env.String("NETWORK", p.Network) == string(NetOffline) {
		net = NetOffline
	}
	c := &Config{Profile: p, Runtime: rt, Network: net, env: env, mcp: servers,
		isolationMode: isolation, isolationSetting: setting}
	if hooked {
		c.mcpSources = map[string]MCPCredentialSource{}
		for _, e := range servers {
			if e.Server.Preset != "" && e.Server.Credential == nil {
				c.mcpSources[e.Server.Name] = MCPCredentialSource{}
			}
		}
	}
	return c.mcpRefusal()
}

// modeServed returns whether this run's path serves mode m besides endpoint.
func (c *Config) modeServed(m v1alpha1.RouteMode) bool {
	return c.Runtime != nil && checkMode(m, c.env, c.Runtime, c.routePath(), c.Network.RuntimeNet()) == nil
}
