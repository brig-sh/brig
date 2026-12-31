package policy

import (
	"embed"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/routemode"
)

// presetFiles holds the presets brig ships. Each file is one route written in
// full, with the modes the preset supports, and decodes strictly into a
// presetFile.
//
//go:embed presets/*.yaml
var presetFiles embed.FS

// presetFile is one preset as its file writes it.
type presetFile struct {
	v1alpha1.Route
	// Modes lists the route modes the file says the preset supports. It
	// holds the mode of the route, which is endpoint. A mode registered in
	// this build adds itself to the presets it names (see PresetModes).
	Modes []v1alpha1.RouteMode `json:"modes"`
	// presetName is the preset the file holds.
	presetName v1alpha1.Preset
}

// PresetNames lists the presets brig ships, sorted.
func PresetNames() []v1alpha1.Preset {
	entries, err := presetFiles.ReadDir("presets")
	if err != nil {
		return nil
	}
	var names []v1alpha1.Preset
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".yaml"); ok {
			names = append(names, v1alpha1.Preset(name))
		}
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	return names
}

// PresetRoute returns the route that a preset expands to, with the defaults
// applied. It has no credential.secretRef, which only a policy names, so it
// is not a complete route on its own.
func PresetRoute(name v1alpha1.Preset) (v1alpha1.Route, error) {
	p, err := decodePreset(name)
	if err != nil {
		return v1alpha1.Route{}, err
	}
	setDefaults(&p.Route)
	return p.Route, nil
}

// PresetModes returns the route modes a preset supports in this build: the
// modes its file lists, in that order, then each registered mode that names
// the preset, in name order.
func PresetModes(name v1alpha1.Preset) ([]v1alpha1.RouteMode, error) {
	p, err := decodePreset(name)
	if err != nil {
		return nil, err
	}
	return p.modes(), nil
}

func (p presetFile) modes() []v1alpha1.RouteMode {
	out := slices.Clone(p.Modes)
	for _, name := range routemode.Names() {
		m, _ := routemode.Lookup(name)
		if slices.Contains(m.Presets, p.presetName) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// decodePreset reads one preset file. Each call decodes the file again, so a
// caller can change the result without reaching the next one.
func decodePreset(name v1alpha1.Preset) (presetFile, error) {
	blob, err := presetFiles.ReadFile("presets/" + string(name) + ".yaml")
	if err != nil {
		return presetFile{}, fmt.Errorf("preset %q is not one brig ships (%s)", name, presetList())
	}
	var p presetFile
	if err := v1alpha1.UnmarshalStrict(blob, &p); err != nil {
		return presetFile{}, fmt.Errorf("preset %s: %w", name, err)
	}
	if err := p.checkModes(); err != nil {
		return presetFile{}, fmt.Errorf("preset %s: %w", name, err)
	}
	p.presetName = name
	// A lifecycle is the preset's to set, and Route.Validate accepts it only
	// when it was set this way.
	if p.Credential != nil {
		p.SetLifecycleFromPreset(p.Credential.Lifecycle)
	}
	return p, nil
}

// checkModes refuses a modes list that is empty, names a mode twice or a mode
// this build does not serve, or leaves out the mode of the preset's own
// route.
func (p presetFile) checkModes() error {
	if p.Mode != v1alpha1.ModeEndpoint && p.Mode != v1alpha1.ModeHost {
		return fmt.Errorf("mode is %q; a preset's route must be endpoint or host", p.Mode)
	}
	if len(p.Modes) == 0 {
		return fmt.Errorf("modes lists nothing")
	}
	for i, m := range p.Modes {
		if !routemode.Served(m) {
			return fmt.Errorf("modes names %q: %s", m, routemode.NotInBuild(m))
		}
		if slices.Contains(p.Modes[:i], m) {
			return fmt.Errorf("modes names %s twice", m)
		}
	}
	if !slices.Contains(p.Modes, p.Mode) {
		return fmt.Errorf("modes leaves out %s, the mode of the preset's route", p.Mode)
	}
	return nil
}

func presetList() string {
	var names []string
	for _, n := range PresetNames() {
		names = append(names, string(n))
	}
	return strings.Join(names, ", ")
}

// ExpandRoute fills r from its preset, applies the defaults, and validates
// the result with Route.Validate. The result shares no map, slice or pointer
// with r.
//
// A field that r sets overrides the value of the preset. A struct is merged
// field by field, guest.env name by name, and inject.headers.remove is the
// union of both lists. Any other list is replaced whole. credential.lifecycle
// comes from the preset alone, and credential.grant from r alone: a preset
// with a lifecycle refuses it. A preset with a lifecycle keeps its upstream
// and its credential.field, since the refresh it runs is for that endpoint and
// that field.
//
// A route in a mode its preset does not support is refused. So is a route in
// a registered mode that names no preset, or that the mode's Check refuses.
// A route in a mode this build does not serve expands as written, and the
// run refuses it (see internal/routemode).
func ExpandRoute(r v1alpha1.Route) (v1alpha1.Route, error) {
	out := *r.DeepCopy()
	var base presetFile
	mode, registered := routemode.Lookup(r.Mode)
	// Validate sees the route after the overlay, where the preset's inject
	// is set, so the inject the route arrives with is checked here: the
	// broker expands what brig sends it and does not rely on brig's policy
	// check. What brig sends is already expanded, so the preset's own inject
	// is accepted and only one that differs is refused; refusing every
	// inject refused every registration with a route that vends.
	if r.Vends() && r.Inject != nil {
		bare := *r.DeepCopy()
		bare.Inject = nil
		e, err := ExpandRoute(bare)
		if err != nil {
			return v1alpha1.Route{}, err
		}
		if !reflect.DeepEqual(r.Inject, e.Inject) {
			return v1alpha1.Route{}, fmt.Errorf("route %s: the %s preset vends credentials and takes no inject", r.Name, r.Preset)
		}
		return e, nil
	}
	if r.Preset != "" {
		var err error
		if base, err = decodePreset(r.Preset); err != nil {
			return v1alpha1.Route{}, fmt.Errorf("route %s: %w", r.Name, err)
		}
		if r.Passthrough {
			dropBrokerCredential(&base.Route)
		}
		if out, err = overlay(base.Route, out); err != nil {
			return v1alpha1.Route{}, fmt.Errorf("route %s: %w", r.Name, err)
		}
		if modes := base.modes(); routemode.Served(out.Mode) && !slices.Contains(modes, out.Mode) {
			return v1alpha1.Route{}, fmt.Errorf("route %s: preset %s supports mode %s, not %s",
				r.Name, r.Preset, joinModes(modes), out.Mode)
		}
	} else if registered {
		return v1alpha1.Route{}, fmt.Errorf("route %s: mode %q needs a preset that lists it", r.Name, r.Mode)
	}
	// The mode's own rules come ahead of the general ones, so a route that
	// breaks both is refused for the mode.
	if registered && mode.Check != nil {
		if err := mode.Check(base.Route, r, out); err != nil {
			return v1alpha1.Route{}, fmt.Errorf("route %s: %w", r.Name, err)
		}
	}
	setDefaults(&out)
	if err := out.Validate(); err != nil {
		return v1alpha1.Route{}, err
	}
	return out, nil
}

// dropBrokerCredential removes from a preset's route what carries the
// broker's credential, for a passthrough route: the credential with its
// lifecycle, inject.headers.set and remove, basicAuth and tls, and each
// guest.env variable that holds the session token. The upstream, the mode
// and the rest of guest.env stay. base is the caller's own copy, decoded for
// this expansion.
//
// inject.headers.allow stays. It is a request rule, not a credential: the
// Anthropic-Beta list keeps out the betas, such as mcp-client, that would let
// the upstream reach hosts that request.body does not read.
func dropBrokerCredential(base *v1alpha1.Route) {
	base.Credential = nil
	if in := base.Inject; in != nil && in.Headers != nil && len(in.Headers.Allow) > 0 {
		base.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{Allow: in.Headers.Allow}}
	} else {
		base.Inject = nil
	}
	if base.Guest == nil {
		return
	}
	g := *base.Guest
	g.Env = map[string]string{}
	for name, value := range base.Guest.Env {
		if value != v1alpha1.PlaceholderSessionToken {
			g.Env[name] = value
		}
	}
	base.Guest = &g
}

// joinModes names modes the way an error lists them.
func joinModes(modes []v1alpha1.RouteMode) string {
	names := make([]string, 0, len(modes))
	for _, m := range modes {
		names = append(names, string(m))
	}
	return strings.Join(names, " and ")
}

// overlay returns base with every field that r sets taking r's value. Both
// are the caller's own copies.
func overlay(base, r v1alpha1.Route) (v1alpha1.Route, error) {
	if base.Credential != nil && base.Credential.Lifecycle != "" {
		lifecycle := base.Credential.Lifecycle
		if r.Upstream != "" && r.Upstream != base.Upstream {
			return v1alpha1.Route{}, fmt.Errorf("preset %s keeps its credential fresh (%s) against %s, "+
				"so upstream cannot be changed", r.Preset, lifecycle, base.Upstream)
		}
		if r.Credential != nil && r.Credential.Field != "" && r.Credential.Field != base.Credential.Field {
			return v1alpha1.Route{}, fmt.Errorf("preset %s keeps its credential fresh (%s) in field %s, "+
				"so credential.field cannot be changed", r.Preset, lifecycle, base.Credential.Field)
		}
		// The refresh reads a pair from the store and writes the new one
		// back. A granted credential is one value in the broker's memory:
		// there is no pair to refresh and no store to write to.
		if r.Credential.Granted() {
			return v1alpha1.Route{}, fmt.Errorf("credential.grant cannot be set on preset %s: the preset keeps "+
				"its credential fresh (%s) from a document in the store, and a granted credential is one value "+
				"that the broker does not refresh", r.Preset, lifecycle)
		}
	}
	out := base
	out.Name = r.Name
	out.Preset = r.Preset
	out.Passthrough = r.Passthrough
	if r.Mode != "" {
		out.Mode = r.Mode
	}
	if r.Upstream != "" {
		out.Upstream = r.Upstream
	}
	if r.Credential != nil {
		c := v1alpha1.CredentialRef{}
		if base.Credential != nil {
			c = *base.Credential
		}
		if r.Credential.SecretRef.Name != "" {
			c.SecretRef.Name = r.Credential.SecretRef.Name
		}
		if r.Credential.Field != "" {
			c.Field = r.Credential.Field
		}
		c.Grant = r.Credential.Grant
		out.Credential = &c
	}
	if r.Inject != nil {
		in := v1alpha1.Inject{}
		if base.Inject != nil {
			in = *base.Inject
		}
		if r.Inject.Headers != nil {
			h := v1alpha1.HeaderInject{}
			if in.Headers != nil {
				h = *in.Headers
			}
			if r.Inject.Headers.Set != nil {
				h.Set = r.Inject.Headers.Set
			}
			for _, name := range r.Inject.Headers.Remove {
				if !slices.ContainsFunc(h.Remove, func(n string) bool { return strings.EqualFold(n, name) }) {
					h.Remove = append(h.Remove, name)
				}
			}
			if r.Inject.Headers.Allow != nil {
				h.Allow = r.Inject.Headers.Allow
			}
			in.Headers = &h
		}
		if r.Inject.BasicAuth != nil {
			in.BasicAuth = r.Inject.BasicAuth
		}
		out.Inject = &in
	}
	if r.Guest != nil {
		g := v1alpha1.Guest{}
		if base.Guest != nil {
			g = *base.Guest
		}
		if len(r.Guest.Env) > 0 {
			env := map[string]string{}
			for k, v := range g.Env {
				env[k] = v
			}
			for k, v := range r.Guest.Env {
				env[k] = v
			}
			g.Env = env
		}
		if r.Guest.Git != nil {
			g.Git = r.Guest.Git
		}
		out.Guest = &g
	}
	if r.Request != nil {
		out.Request = r.Request
	}
	if r.Services != nil {
		out.Services = r.Services
	}
	// A preset's git rewrites name its upstream: github-token rewrites the
	// two forms of a github.com URL. A route that moves the upstream and
	// says nothing about git gets the same two forms for the new host, so
	// that git to that host is what goes through the route. Leaving the
	// preset's own would send git for github.com to the other host, which
	// nobody who names a GitHub Enterprise host means. A route that wants
	// that, to put a mirror in front of github.com, writes the rewrites out.
	if out.Upstream != base.Upstream && base.Guest != nil && base.Guest.Git != nil &&
		(r.Guest == nil || r.Guest.Git == nil) {
		g := *out.Guest
		g.Git = &v1alpha1.GitGuest{InsteadOf: followUpstream(base.Guest.Git.InsteadOf, base.Upstream, out.Upstream)}
		out.Guest = &g
	}
	return out, nil
}

// followUpstream returns the git prefixes of a preset with the preset's own
// host replaced by the host of another upstream: the https form by origin,
// port included, and the git@host: form by host name alone, since SSH has a
// port of its own. A prefix that names neither is kept as it is. Both
// upstreams are bare https origins, which Route.Validate holds them to.
func followUpstream(prefixes []string, from, to string) []string {
	fromHost, toHost := hostName(from), hostName(to)
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		switch {
		case p == from+"/":
			p = to + "/"
		case p == "git@"+fromHost+":":
			p = "git@" + toHost + ":"
		}
		out = append(out, p)
	}
	return out
}

// hostName is the host of a bare https origin, without its port.
func hostName(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// setDefaults fills the fields that a route may leave out: mode, which is
// endpoint, and Authorization in inject.headers.remove. The guest's own
// Authorization carries a session token, which upstream must never see.
func setDefaults(r *v1alpha1.Route) {
	if r.Mode == "" {
		r.Mode = v1alpha1.ModeEndpoint
	}
	// On a passthrough route the guest's Authorization carries its own
	// credential, which goes upstream.
	if r.Inject == nil || r.Passthrough {
		return
	}
	// Copied before the change, because r can share these structs with the
	// policy that the caller loaded.
	in := *r.Inject
	h := v1alpha1.HeaderInject{}
	if in.Headers != nil {
		h = *in.Headers
	}
	if !slices.ContainsFunc(h.Remove, func(name string) bool { return strings.EqualFold(name, "Authorization") }) {
		h.Remove = append([]string{"Authorization"}, h.Remove...)
	}
	in.Headers = &h
	r.Inject = &in
}

// Expand returns p with every route expanded by ExpandRoute and every MCP
// server by ExpandMCP.
func Expand(p Policy) (Policy, error) {
	if len(p.Spec.Routes) > 0 {
		routes := make([]v1alpha1.Route, 0, len(p.Spec.Routes))
		for _, r := range p.Spec.Routes {
			e, err := ExpandRoute(r)
			if err != nil {
				return Policy{}, err
			}
			routes = append(routes, e)
		}
		p.Spec.Routes = routes
	}
	if len(p.Spec.MCP) > 0 {
		servers := make([]v1alpha1.MCPServer, 0, len(p.Spec.MCP))
		for _, s := range p.Spec.MCP {
			e, err := ExpandMCP(s)
			if err != nil {
				return Policy{}, err
			}
			servers = append(servers, e)
		}
		p.Spec.MCP = servers
	}
	return p, nil
}

// Routes expands the routes of every policy in ps, in order, and refuses two
// routes that share a name, a guest.env name or a guest.git.insteadOf prefix.
//
// Every route of every bound policy applies to the run, as every egress rule
// does. A route name is the path of the route URL, a guest.env name is one
// variable in the guest, and git rewrites a prefix to one URL, so two routes
// cannot share any of the three.
func Routes(ps []Policy) ([]v1alpha1.Route, error) {
	type owner struct{ policy, route string }
	routeOwner := map[string]string{}
	envOwner := map[string]owner{}
	prefixOwner := map[string]owner{}
	var servicesRoute owner
	var out []v1alpha1.Route
	for _, p := range ps {
		for _, r := range p.Spec.Routes {
			e, err := ExpandRoute(r)
			if err != nil {
				return nil, fmt.Errorf("policy %s: %w", p.Metadata.Name, err)
			}
			if prev, ok := routeOwner[e.Name]; ok {
				return nil, fmt.Errorf("route %s is declared by both %s and %s; a route name is "+
					"unique across the policies bound to a run", e.Name, prev, p.Metadata.Name)
			}
			routeOwner[e.Name] = p.Metadata.Name
			// The guest finds a service by one BRIG_GCP_URL and a client
			// library takes one endpoint per service, so a second route
			// with services would leave the guest with two sets to choose from.
			if len(e.Services) > 0 {
				if servicesRoute.route != "" {
					return nil, fmt.Errorf("only one route with services per sandbox: %s and %s",
						servicesRoute.route, e.Name)
				}
				servicesRoute = owner{p.Metadata.Name, e.Name}
			}
			var env []string
			if e.Guest != nil {
				env = sortedKeys(e.Guest.Env)
			}
			// brig writes the gcloud variables of a route with services
			// itself, so they are names of the route as much as its
			// guest.env is. A route of another policy that set one would
			// leave the guest two values, either of which could point
			// gcloud away from the broker.
			if len(e.Services) > 0 {
				env = append(env, v1alpha1.GCPGuestVars(e.Services)...)
			}
			for _, name := range env {
				if prev, ok := envOwner[name]; ok {
					return nil, fmt.Errorf("guest.env %s is set by route %s of %s and by route %s "+
						"of %s; a guest.env name is unique across the policies bound to a run",
						name, prev.route, prev.policy, e.Name, p.Metadata.Name)
				}
				envOwner[name] = owner{p.Metadata.Name, e.Name}
			}
			if e.Guest != nil {
				if e.Guest.Git != nil {
					for _, prefix := range e.Guest.Git.InsteadOf {
						if prev, ok := prefixOwner[prefix]; ok {
							return nil, fmt.Errorf("guest.git.insteadOf %s is rewritten by route %s of %s "+
								"and by route %s of %s; git sends a prefix to one route",
								prefix, prev.route, prev.policy, e.Name, p.Metadata.Name)
						}
						prefixOwner[prefix] = owner{p.Metadata.Name, e.Name}
					}
				}
			}
			out = append(out, e)
		}
	}
	// With a route with services bound, gcloud's endpoint overrides belong
	// to it, also for a service it does not list: one on another route would
	// send gcloud's calls to that service past the gcp route, which refuses
	// an unlisted service.
	if servicesRoute.route != "" {
		for _, name := range slices.Sorted(maps.Keys(envOwner)) {
			o := envOwner[name]
			if o.route != servicesRoute.route && strings.HasPrefix(name, v1alpha1.GCPEndpointOverridePrefix) {
				return nil, fmt.Errorf("guest.env %s is set by route %s of %s; brig writes the gcloud "+
					"endpoint overrides for route %s of %s", name, o.route, o.policy,
					servicesRoute.route, servicesRoute.policy)
			}
		}
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
