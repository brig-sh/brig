package injector

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/runtime"
)

// Transport is how a guest reaches the broker.
type Transport string

const (
	// TransportBrigInternal is TLS to brig.internal, with a brig CA that
	// signs only that name trusted in the guest. It serves a microVM or a
	// container, which reaches the host through a gateway.
	TransportBrigInternal Transport = "brig.internal"
	// TransportDivert is a guest connection that the runtime diverts to the
	// broker's divert socket by its destination, for the divert handler of
	// a route mode a build registers besides endpoint.
	TransportDivert Transport = "divert"
	// TransportLoopback is plain HTTP to the broker's loopback port. It
	// serves a process sandbox on macOS, whose Seatbelt profile allows that
	// one host port and no other address, so there is no brig.internal to
	// reach and no CA to hand it.
	TransportLoopback Transport = "loopback"
)

// BrigInternal is the name a microVM guest reaches the broker by.
const BrigInternal = runtime.BrigInternalName

// BrigInternalPort is the port a guest reaches brig.internal on. The runtime
// diverts this port of the brig.internal address alone.
const BrigInternalPort = runtime.BrigInternalPort

// LinkLocalAddr is the address and port a guest reaches the routes that vend
// at, in plain HTTP: the ECS container credentials address. The AWS SDKs'
// container provider ignores AWS_CA_BUNDLE, so it cannot verify brig.internal,
// and takes plain HTTP from loopback and a few link-local addresses alone. The
// runtime diverts this destination to the sandbox's divert socket, and the
// broker serves routes that vend on it and no other route.
const LinkLocalAddr = "169.254.170.2:80"

// GuestCAPath is where a guest that reaches brig.internal finds the brig CA,
// and nothing else.
const GuestCAPath = "/brig/ca/brig.pem"

// GuestCABundlePath is where it finds the image's own roots followed by the
// brig CA, for a client that takes one file in place of its roots.
const GuestCABundlePath = "/brig/ca/bundle.pem"

// HostEndpoint is where the guests of one runtime reach the broker, and what
// a guest is handed to use a route.
type HostEndpoint struct {
	Transport Transport
	// Port is the broker's loopback port, for the loopback transport.
	Port int
}

// EndpointFor returns where a sandbox reaches the broker: over loopback on
// port, for a process sandbox on macOS, a proxy member among them, and
// through brig.internal for every other sandbox.
func EndpointFor(loopback bool, port int) HostEndpoint {
	if loopback {
		return HostEndpoint{Transport: TransportLoopback, Port: port}
	}
	return HostEndpoint{Transport: TransportBrigInternal}
}

// Base is the origin a route URL starts with.
func (e HostEndpoint) Base() string {
	if e.Transport == TransportLoopback {
		return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(e.Port))
	}
	return "https://" + BrigInternal
}

// LoopbackPorts are the host loopback ports a sandbox of this endpoint must
// be allowed to reach: the broker's on loopback, and none through
// brig.internal, which the gateway serves.
func (e HostEndpoint) LoopbackPorts() []int {
	if e.Transport == TransportLoopback {
		return []int{e.Port}
	}
	return nil
}

// LoopbackRefusal refuses a route a process sandbox on macOS cannot use over
// the loopback port, or returns nil. Only an endpoint route is served there:
// the loopback port carries the sandbox and the route in its path, and the
// sandbox reaches the broker at no other address, through its gateway's
// proxy or otherwise. GuestEnv asks it on loopback, and a run asks it before anything
// boots, so the two refuse the same routes.
func LoopbackRefusal(r v1alpha1.Route) error {
	switch {
	case r.Mode == v1alpha1.ModeHost:
		return fmt.Errorf("route %s is in mode host, which a process sandbox on macOS cannot reach: it "+
			"reaches its routes only on the broker's loopback port", r.Name)
	case r.Vends():
		return fmt.Errorf("route %s vends, and the link-local address it is fetched from is not reachable "+
			"from a process sandbox on macOS", r.Name)
	case r.Passthrough:
		return fmt.Errorf("route %s is passthrough, which the broker binds to the sandbox by where the "+
			"request arrived; the loopback port names no sandbox, so it is not served there", r.Name)
	}
	return nil
}

// URL is the URL of one route of one sandbox.
func (e HostEndpoint) URL(sandbox, route string) string {
	return e.Base() + "/" + sandbox + "/r/" + route
}

// LinkLocalURL is the URL of one route that vends, on LinkLocalAddr. Its port
// is HTTP's own, so the URL names none.
func LinkLocalURL(sandbox, route string) string {
	host, _, _ := strings.Cut(LinkLocalAddr, ":")
	return "http://" + host + "/" + sandbox + "/r/" + route
}

// shellQuote quotes s for sh as one word.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// gitConfigCount is the GIT_CONFIG_COUNT the guest already gets, or 0. The
// routes' entries are numbered after it, so they add to the guest's own
// instead of replacing them.
func gitConfigCount(forwarded []runtime.Var) (int, error) {
	count := ""
	for _, v := range forwarded {
		if v.Name == "GIT_CONFIG_COUNT" {
			count = v.Value
		}
	}
	if count == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("the guest is handed GIT_CONFIG_COUNT=%q, which is not a count, and a git route "+
			"adds its own entries after it", count)
	}
	return n, nil
}

// caEnv names the variables that point a guest's TLS clients at the brig CA,
// and the file each one names: OpenSSL and Go, Node, Python requests and
// git. Node adds NODE_EXTRA_CA_CERTS to its roots, so it gets the CA alone.
// The others read their one file in place of their roots, so they get the
// bundle, and every other site still verifies for them.
var caEnv = []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO"}

// caFile is the file the CA variable name points at.
func caFile(name string) string {
	if name == "NODE_EXTRA_CA_CERTS" {
		return GuestCAPath
	}
	return GuestCABundlePath
}

// CAVars are the variables that point a guest's TLS clients at the brig CA,
// for a guest that reaches brig.internal for a service and no endpoint
// route. GuestEnv adds the same for a run with an endpoint route.
func CAVars() []runtime.Var {
	vars := make([]runtime.Var, 0, len(caEnv))
	for _, name := range caEnv {
		vars = append(vars, runtime.Var{Name: name, Value: caFile(name)})
	}
	return vars
}

// TokenVar is the variable that holds the session token of a git route, which
// the credential helper answers with. - reads as _, so the name maps to one
// variable only for a route name v1alpha1.CheckRouteName accepts, and
// GuestEnv refuses any other.
func TokenVar(route string) string {
	return "BRIG_ROUTE_" + strings.ToUpper(strings.ReplaceAll(route, "-", "_")) + "_TOKEN"
}

// GuestEnv is what the guest is handed to use routes: each route's guest.env
// with {route.url} and {session.token} filled in, and for a route with
// guest.git, git configuration through GIT_CONFIG_COUNT that rewrites the
// route's prefixes to it and answers its credential prompt with the token.
//
// A route in a mode other than endpoint is not reached at a route URL, so it
// gets its session token alone: no route URL, no git configuration and no
// brig CA.
//
// A route that vends is reached on LinkLocalAddr in plain HTTP, so its
// {route.url} is LinkLocalURL. The AWS SDKs' container provider takes no CA
// of brig's, so nothing names the brig CA for it.
//
// regions maps a route name to the region {route.region} stands for; a route
// that uses it and has none is refused.
//
// Over loopback, the transport of a process sandbox on macOS, {route.url} is
// the broker's loopback URL and no CA is named, since the URL is plain HTTP.
// A route in mode host, one that vends and one that is passthrough are
// refused by name before any variable is built: none of them is reachable
// on the loopback port.
//
// Nothing is written into the guest home. A session token is marked Secret,
// so it never goes on a command line. tokens maps a route name to its token.
// forwarded is what the guest already gets: git entries of its own through
// GIT_CONFIG_COUNT are kept, and the routes' entries follow them.
func (e HostEndpoint) GuestEnv(sandbox string, routes []v1alpha1.Route, tokens map[string]string,
	regions map[string]string, forwarded []runtime.Var) ([]runtime.Var, error) {
	var vars []runtime.Var
	var git [][2]string
	endpoints := 0
	gcloud := false
	sorted := append([]v1alpha1.Route(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	if e.Transport == TransportLoopback {
		for _, r := range sorted {
			if err := LoopbackRefusal(r); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range sorted {
		// The name goes into a URL path and a shell variable name. The
		// policy grammar refuses one that maps to another route's
		// variable, or that ends the variable early for the shell, and so
		// does this.
		if err := v1alpha1.CheckRouteName(r.Name); err != nil {
			return nil, err
		}
		token, ok := tokens[r.Name]
		if !ok || token == "" {
			return nil, fmt.Errorf("no session token for route %s", r.Name)
		}
		url := e.URL(sandbox, r.Name)
		if r.Vends() {
			url = LinkLocalURL(sandbox, r.Name)
		}
		// A host route is reached at its own name, so {route.url} names that
		// host and the path carries no sandbox or route.
		if r.Mode == v1alpha1.ModeHost {
			url = "https://" + v1alpha1.HostName(r.Name)
		}
		endpoint := r.Mode.AtBrigInternal()
		if endpoint {
			endpoints++
		}
		// gcloud reads one endpoint override per service, and it joins
		// request paths onto the value, so each ends in a slash. Without
		// them it would call the public endpoints, which hold no
		// credential and are not on the route. They come from the
		// services, not from guest.env, so a route without a guest block
		// still gets them.
		if endpoint {
			for _, svc := range r.Services {
				path, ok := v1alpha1.GCPServicePath(svc.Name)
				if !ok {
					return nil, fmt.Errorf("route %s: service %q is not one brig wires", r.Name, svc.Name)
				}
				vars = append(vars, runtime.Var{
					Name:  v1alpha1.GCPEndpointOverrideName(svc.Name),
					Value: url + "/" + svc.Name + "/" + path})
				gcloud = true
			}
		}
		if r.Guest == nil {
			continue
		}
		names := make([]string, 0, len(r.Guest.Env))
		for name := range r.Guest.Env {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			switch v := r.Guest.Env[name]; v {
			case v1alpha1.PlaceholderRouteURL:
				if endpoint {
					vars = append(vars, runtime.Var{Name: name, Value: url})
				}
			case v1alpha1.PlaceholderSessionToken:
				vars = append(vars, runtime.Var{Name: name, Value: token, Secret: true})
			case v1alpha1.PlaceholderRouteRegion:
				// The SDKs refuse a pointer with no region late and
				// obscurely, so the run stops here instead.
				if regions[r.Name] == "" {
					return nil, fmt.Errorf("route %s: the credential broker named no AWS region", r.Name)
				}
				vars = append(vars, runtime.Var{Name: name, Value: regions[r.Name]})
			case v1alpha1.PlaceholderRouteHost:
				vars = append(vars, runtime.Var{Name: name, Value: v1alpha1.HostName(r.Name)})
			default:
				// Validate refuses a literal; one here was not expanded.
				return nil, fmt.Errorf("route %s: guest.env %s is %q, not a placeholder", r.Name, name, v)
			}
		}
		if !endpoint || r.Guest.Git == nil || len(r.Guest.Git.InsteadOf) == 0 {
			continue
		}
		tokenVar := TokenVar(r.Name)
		vars = append(vars, runtime.Var{Name: tokenVar, Value: token, Secret: true})
		user := "x-access-token"
		if r.Inject != nil && r.Inject.BasicAuth != nil && r.Inject.BasicAuth.Username != "" {
			user = r.Inject.BasicAuth.Username
		}
		prefix := url + "/"
		for _, from := range r.Guest.Git.InsteadOf {
			git = append(git, [2]string{"url." + prefix + ".insteadOf", from})
		}
		// The empty helper resets the list for the route's URL, so a helper
		// from the host's own git config, such as osxkeychain, is not asked
		// first. The token is read from the environment when git asks, and
		// is never in the configuration.
		// The username comes from the policy, and the helper is a shell
		// function, so it is quoted.
		git = append(git,
			[2]string{"credential." + prefix + ".helper", ""},
			[2]string{"credential." + prefix + ".helper", "!f() { test \"$1\" = get || exit 0; " +
				"printf '%s\\n' " + shellQuote("username="+user) + " \"password=$" + tokenVar + "\"; }; f"})
	}
	if len(git) > 0 {
		base, err := gitConfigCount(forwarded)
		if err != nil {
			return nil, err
		}
		vars = append(vars, runtime.Var{Name: "GIT_CONFIG_COUNT", Value: strconv.Itoa(base + len(git))})
		for i, kv := range git {
			n := strconv.Itoa(base + i)
			vars = append(vars,
				runtime.Var{Name: "GIT_CONFIG_KEY_" + n, Value: kv[0]},
				runtime.Var{Name: "GIT_CONFIG_VALUE_" + n, Value: kv[1]})
		}
	}
	if e.Transport == TransportBrigInternal && endpoints > 0 {
		for _, name := range caEnv {
			vars = append(vars, runtime.Var{Name: name, Value: caFile(name)})
		}
		// gcloud reads none of the variables above. Written once here, so
		// a second route with services does not repeat it.
		if gcloud {
			vars = append(vars, runtime.Var{Name: v1alpha1.GCPCACertsVar, Value: GuestCABundlePath})
		}
	}
	return vars, nil
}
