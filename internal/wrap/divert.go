package wrap

import (
	"net/url"
	"slices"
	"strconv"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/egress"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/runtime"
)

// diverts is the divert of this run, to the sandbox's divert socket: for
// each route in a mode besides endpoint and host that this build serves, the host and
// port of its upstream URL, whose connections the mode's divert handler in
// the broker gets; brig.internal, and each host route's name under it, for a guest that reaches an endpoint route
// there; and the link-local address for a run with a route that vends, which
// the guest reaches there in plain HTTP. The socket path depends on the
// sandbox alone, so a run that finds the sandbox up compares the same divert
// its gateway was started with.
func (c *Config) diverts() runtime.Divert {
	var routes []runtime.DivertRoute
	for _, m := range c.otherModes() {
		if routeModeOf(m) == nil {
			continue
		}
		for _, r := range c.modeRoutes(m) {
			u, err := url.Parse(r.Upstream)
			if err != nil {
				continue
			}
			port := 443
			if p, err := strconv.Atoi(u.Port()); err == nil {
				port = p
			}
			routes = append(routes, runtime.DivertRoute{Host: u.Hostname(), Port: port, Mode: m})
		}
	}
	internal := c.brigInternal()
	// A route that vends is in mode endpoint, so a run with one routes
	// brig.internal too.
	if internal && c.vends() {
		routes = append(routes, runtime.LinkLocalDivert)
	}
	if len(routes) == 0 && !internal {
		return runtime.Divert{}
	}
	dir, err := injector.Dir()
	if err != nil {
		return runtime.Divert{}
	}
	sock, err := injector.DivertSocket(dir, c.VMName)
	if err != nil {
		return runtime.Divert{}
	}
	var hosts []string
	if internal {
		for _, r := range c.modeRoutes(v1alpha1.ModeHost) {
			hosts = append(hosts, v1alpha1.HostName(r.Name))
		}
		slices.Sort(hosts)
	}
	return runtime.Divert{Routes: routes, Socket: sock, BrigInternal: internal, Hosts: hosts}
}

// runtimeEgress is the egress the runtime is handed: the rules of the bound
// policies, and the divert.
//
// Under a deny default, the host of each diverted route is allowed too. The
// divert learns a host's addresses from the answers the guest gets, so a
// refused name would leave nothing to divert. A deny rule that names the
// host still wins.
func (c *Config) runtimeEgress() runtime.Egress {
	e := runtimeEgress(c.Egress)
	e.Divert = c.diverts()
	if c.targetStack() != nil {
		// Before the stack is up there is no way to its services yet, and a
		// backend that cannot carry one is refused all the same.
		e.Divert.Stack = &runtime.StackRoutes{}
		if c.stackUp != nil {
			e.Divert.Stack = c.stackUp.Routes
		}
	}
	if e.Default == "deny" {
		e.Allow = allowDiverted(e.Allow, e.Divert)
	}
	return e
}

// allowDiverted returns allow with a rule for the host of each route of d
// that it lacks: a host rule for a name, and a /32 for an IPv4 address.
//
// A link-local address gets none. Its divert names the address and learns
// nothing from DNS, and an allow would cover every port of it, in the range
// the cloud metadata service lives in.
//
// egress.DivertAllow derives each rule. These rules hold for the policy a
// sandbox boots with. A swap does not carry them, and hull's gateway does not
// add them (see runtime.EgressSwapper).
func allowDiverted(allow []runtime.Rule, d runtime.Divert) []runtime.Rule {
	for _, r := range d.Routes {
		name, cidr, ok := egress.DivertAllow(r.Host)
		if !ok {
			continue
		}
		rule := runtime.Rule{Host: name}
		if cidr.IsValid() {
			rule = runtime.Rule{CIDR: cidr.String()}
		}
		if !slices.Contains(allow, rule) {
			allow = append(allow, rule)
		}
	}
	return allow
}
