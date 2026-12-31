package v1alpha1

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Validate checks a complete route, as it is after preset expansion: every
// required field is set, the mode is a mode name, and Authorization is in
// inject.headers.remove. A credential lifecycle passes
// only when SetLifecycleFromPreset set it.
func (r *Route) Validate() error {
	return r.wrap(r.validate(true))
}

// validateWritten checks a route as a policy document writes it.
func (r *Route) validateWritten() error {
	return r.wrap(r.validate(false))
}

// wrap names the route in an error, so a policy with several routes says
// which one is wrong.
func (r *Route) wrap(err error) error {
	if err == nil {
		return nil
	}
	if r.Name == "" {
		return fmt.Errorf("route: %w", err)
	}
	return fmt.Errorf("route %s: %w", r.Name, err)
}

// validate checks r. expanded is true for a route after preset expansion and
// defaulting. It is false for a route as written, where a preset may still
// fill the required fields.
func (r *Route) validate(expanded bool) error {
	if r.Name == "" {
		return fmt.Errorf("name is required")
	}
	if err := CheckRouteName(r.Name); err != nil {
		return err
	}
	switch r.Preset {
	case "", PresetClaudeCode, PresetAnthropicAPIKey, PresetGitHubToken, PresetGitHubAPI, PresetAWS, PresetGCP:
	default:
		return fmt.Errorf("preset %q is not one of %s, %s, %s, %s, %s or %s",
			r.Preset, PresetClaudeCode, PresetAnthropicAPIKey, PresetGitHubToken, PresetGitHubAPI, PresetAWS, PresetGCP)
	}
	if r.Passthrough {
		if err := r.validatePassthrough(); err != nil {
			return err
		}
	}
	// Services are what the gcp preset forwards to. On another route they
	// would read as a restriction that nothing enforces.
	if len(r.Services) > 0 && r.Preset != PresetGCP {
		return fmt.Errorf("services needs preset: %s", PresetGCP)
	}
	// The name becomes a DNS label of the host the guest reaches the route at.
	if r.Mode == ModeHost {
		if len(r.Name) > 63 {
			return fmt.Errorf("route name %q is %d characters; a host route name must be 63 or fewer",
				r.Name, len(r.Name))
		}
		if strings.HasSuffix(r.Name, "-") {
			return fmt.Errorf("route name %q ends with a dash; a host route name must end with a letter or digit",
				r.Name)
		}
	}
	// Whether this build serves a mode other than endpoint is the run's to
	// say, so a policy reads the same in every build.
	if r.Mode != "" && r.Mode != ModeEndpoint {
		if err := CheckName(string(r.Mode)); err != nil {
			return fmt.Errorf("mode: %w", err)
		}
	}
	// A preset fills the route's inject, so a document cannot add a client
	// certificate to it.
	if r.Preset != "" && r.Inject != nil && r.Inject.TLS != nil {
		return fmt.Errorf("a route with inject.tls takes no preset")
	}
	// A route as written without a preset has nothing to fill it, so it is
	// held to the required fields too.
	complete := expanded || r.Preset == ""

	if r.Vends() {
		// The route answers locally, so an upstream would be a host the
		// broker never dials and a reader would take it to be one it does.
		if r.Upstream != "" {
			return fmt.Errorf("the %s preset vends credentials and takes no upstream", r.Preset)
		}
		// The route puts no credential on a request; the preset's inject
		// only says where the broker reads the session token. One written
		// in a policy would read as a credential that goes somewhere, and a
		// header set with {value} would be one more place the token is read.
		if !expanded && r.Inject != nil {
			return fmt.Errorf("the %s preset vends credentials and takes no inject", r.Preset)
		}
	} else if r.Preset == PresetGCP {
		// Each service has its own host, so one upstream would be a second
		// destination that the services never use.
		if r.Upstream != "" {
			return fmt.Errorf("the %s preset takes no upstream; each service is forwarded to <service>.googleapis.com",
				r.Preset)
		}
		if err := r.validateServices(); err != nil {
			return err
		}
	} else if r.Upstream != "" {
		if err := checkOrigin(r.Upstream); err != nil {
			return err
		}
	} else if complete {
		return fmt.Errorf("upstream is required")
	}

	// inject.tls is checked first, so an empty block is named as such
	// rather than as a missing credential.
	if r.Inject != nil && r.Inject.TLS != nil {
		if err := r.Inject.TLS.validate(); err != nil {
			return err
		}
	}
	// A route that injects only a client certificate has no credential to
	// resolve, and neither has a passthrough route; every other route needs
	// one.
	if r.Credential == nil {
		if !r.Passthrough && (r.Inject == nil || !r.Inject.CertificateOnly()) {
			return fmt.Errorf("credential.secretRef.name is required")
		}
	} else {
		// Ahead of the lifecycle check, so a grant beside a lifecycle is
		// refused as a grant and the sentence names both fields.
		if err := r.validateGrant(); err != nil {
			return err
		}
		if r.Credential.Lifecycle != "" && !r.lifecycleFromPreset {
			return fmt.Errorf("credential.lifecycle is set by a preset, and a policy does not name it")
		}
		if err := r.Credential.validate(); err != nil {
			return err
		}
		// A client certificate authenticates the connection; it does not
		// carry the credential. Whatever inject.tls says, the credential
		// needs a header or basicAuth, or it is resolved and never sent.
		if complete && r.Inject != nil && !r.Inject.carriesCredential() {
			switch {
			case r.Inject.TLS != nil && r.Inject.TLS.ClientCertificate != nil:
				return fmt.Errorf("credential is set, and inject.tls.clientCertificate does not carry it; "+
					"add inject.headers.set with %s or inject.basicAuth, or drop credential", PlaceholderValue)
			case r.Inject.TLS != nil:
				return fmt.Errorf("credential is set, and inject.tls with only ca does not carry it; "+
					"add inject.headers.set with %s or inject.basicAuth", PlaceholderValue)
			}
		}
	}

	if r.Passthrough && r.Inject != nil {
		// validatePassthrough left only headers.allow, which carries nothing.
		if err := r.Inject.Headers.validate(false); err != nil {
			return err
		}
	} else if r.Inject != nil {
		if err := r.Inject.validate(complete, expanded); err != nil {
			return err
		}
	} else if complete && !r.Passthrough {
		return fmt.Errorf("inject is required: headers.set, basicAuth or tls")
	}

	if r.Guest != nil {
		if err := r.Guest.validate(complete, r.Preset, r.Mode); err != nil {
			return err
		}
	} else if complete {
		return fmt.Errorf("guest is required: env, git or both")
	}

	if r.Request != nil && r.Request.Allow != nil {
		if err := r.Request.Allow.validate(r.Preset); err != nil {
			return err
		}
	}
	if r.Request != nil && r.Request.Body != nil {
		if err := r.Request.Body.validate(r.Preset); err != nil {
			return err
		}
	}
	return nil
}

// validatePassthrough checks a route that forwards the guest's own
// credential. The broker holds nothing for such a route. A credential or an
// inject would name a secret that is never sent. A session token in the guest
// would take the place of the credential the guest sends. The presets it
// takes are the ones whose requests the broker can check without a
// credential: the aws and gcp presets fetch one, and github-api reads
// GitHub with one to check request.allow.graphql.repos.
func (r *Route) validatePassthrough() error {
	switch r.Preset {
	case "", PresetClaudeCode, PresetAnthropicAPIKey:
	default:
		return fmt.Errorf("passthrough takes preset %s or %s, or none, not %s",
			PresetAnthropicAPIKey, PresetClaudeCode, r.Preset)
	}
	if r.Credential.Granted() {
		return fmt.Errorf("credential.grant cannot be set on a passthrough route: the guest sends its own " +
			"credential, and the broker holds none that a grant could stand for")
	}
	if r.Credential != nil {
		return fmt.Errorf("a passthrough route takes no credential; the guest sends its own")
	}
	// headers.allow is a request rule, and stays. The rest of inject says
	// where the broker's credential goes.
	if in := r.Inject; in != nil && (in.Headers == nil || len(in.Headers.Set) > 0 || len(in.Headers.Remove) > 0 ||
		in.BasicAuth != nil || in.TLS != nil) {
		return fmt.Errorf("a passthrough route takes no inject but inject.headers.allow; " +
			"the guest's credential goes upstream as sent")
	}
	if r.Guest != nil {
		for name, value := range r.Guest.Env {
			if value == PlaceholderSessionToken {
				return fmt.Errorf("guest.env %s is %s, and a passthrough route has no session token",
					name, PlaceholderSessionToken)
			}
		}
		// brig answers git's credential helper with the session token.
		if r.Guest.Git != nil {
			return fmt.Errorf("a passthrough route takes no guest.git; git would send a session token, not its own credential")
		}
	}
	return nil
}

// validateGrant refuses credential.grant where a granted credential cannot
// work. A grant is one value that the broker sends as it is, and it reads
// nothing from the store for it. A route that vends makes keys from a pointer
// document through the host's aws CLI. A route with inject.tls reads its
// certificate or its CA from the store, and its upstream connections belong
// to the certificate, not to the grant that would have to close them. A
// preset with a credential lifecycle is refused where the preset is known,
// in the expansion (internal/policy). What stands beside the grant on the
// credential itself is refused first, so a grant beside a lifecycle is
// refused as a grant, and not as a lifecycle that a policy named.
func (r *Route) validateGrant() error {
	if !r.Credential.Granted() {
		return nil
	}
	if err := r.Credential.validateGrant(); err != nil {
		return err
	}
	switch {
	case r.Vends():
		return fmt.Errorf("credential.grant cannot be set on the %s preset: the route vends keys that the "+
			"host's aws CLI makes from a pointer document in the store, and a granted credential is one value "+
			"sent as it is", r.Preset)
	case r.Inject != nil && r.Inject.TLS != nil && r.Inject.CertificateOnly():
		return fmt.Errorf("credential.grant cannot be set on a route that presents only a client certificate: " +
			"inject.tls.clientCertificate is the route's identity, and no header or basicAuth carries a " +
			"granted credential")
	case r.Inject != nil && r.Inject.TLS != nil:
		return fmt.Errorf("credential.grant cannot be set on a route with inject.tls: the certificate and the " +
			"CA are secrets of the store, and a route with a granted credential reads none")
	}
	return nil
}

// validateServices checks the services of a gcp route.
func (r *Route) validateServices() error {
	if len(r.Services) == 0 {
		return fmt.Errorf("the %s preset needs at least one service", PresetGCP)
	}
	// The allow list of a service is the only one that binds, because the
	// broker routes by service. A route-level list would read as covering
	// every service while covering none.
	if r.Request != nil && r.Request.Allow != nil {
		return fmt.Errorf("request.allow belongs to each service on a %s route", PresetGCP)
	}
	seen := map[string]bool{}
	for _, svc := range r.Services {
		if _, ok := GCPServicePath(svc.Name); !ok {
			return fmt.Errorf("service %q is not one brig wires; known: %s",
				svc.Name, strings.Join(GCPServiceNames(), ", "))
		}
		if seen[svc.Name] {
			return fmt.Errorf("service %q is listed twice", svc.Name)
		}
		seen[svc.Name] = true
		if svc.Request != nil && svc.Request.Allow != nil {
			// No preset is passed, so repos is refused as it is on a custom route.
			if err := svc.Request.Allow.validate(""); err != nil {
				return fmt.Errorf("service %s: %w", svc.Name, err)
			}
		}
	}
	return nil
}

// checkOrigin refuses anything but a bare https:// origin in canonical form.
// The route path is the guest's, so an upstream path would be a second path
// the broker has to join to it. The canonical form makes the string the
// broker dials the string a reviewer reads.
func checkOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("upstream %q is not a URL: %w", origin, err)
	}
	host := u.Host
	switch {
	case !strings.HasPrefix(origin, "https://"):
		return fmt.Errorf("upstream %q is not an https:// origin", origin)
	case u.Opaque != "" || u.Hostname() == "":
		return fmt.Errorf("upstream %q has no host", origin)
	case u.User != nil:
		return fmt.Errorf("upstream %q holds a user name or password; the credential goes in credential:", origin)
	case u.Path != "" || u.RawPath != "":
		return fmt.Errorf("upstream %q has a path; write the bare origin, https://host[:port]", origin)
	case u.RawQuery != "" || u.ForceQuery:
		return fmt.Errorf("upstream %q has a query; write the bare origin, https://host[:port]", origin)
	case u.Fragment != "" || strings.Contains(origin, "#"):
		return fmt.Errorf("upstream %q has a fragment; write the bare origin, https://host[:port]", origin)
	case host != strings.ToLower(host):
		return fmt.Errorf("upstream %q has upper case in its host; write it in lower case", origin)
	case strings.Contains(host, "*"):
		return fmt.Errorf("upstream %q has a wildcard; an upstream is one host", origin)
	case strings.Contains(host, "%"):
		return fmt.Errorf("upstream %q has an IPv6 zone", origin)
	case strings.HasSuffix(u.Hostname(), "."):
		return fmt.Errorf("upstream %q ends its host with a dot", origin)
	case strings.HasSuffix(host, ":"):
		return fmt.Errorf("upstream %q has an empty port", origin)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port[0] == '0' {
			return fmt.Errorf("upstream %q has port %q; a port is 1-65535", origin, port)
		}
	}
	if strings.HasPrefix(host, "[") {
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil || !addr.Is6() {
			return fmt.Errorf("upstream %q has an address that is not IPv6 in brackets", origin)
		}
	} else if !isDNSName(u.Hostname()) {
		return fmt.Errorf("upstream %q has a host that is not a DNS name or an IP address", origin)
	}
	if canonical := (&url.URL{Scheme: "https", Host: host}).String(); origin != canonical {
		return fmt.Errorf("upstream %q is not in canonical form; write %q", origin, canonical)
	}
	return nil
}

func (c *CredentialRef) validate() error {
	if c.Grant != "" {
		return c.validateGrant()
	}
	if c.SecretRef.Name == "" {
		return fmt.Errorf("credential.secretRef.name is required")
	}
	if err := checkSecretName("credential.secretRef.name", c.SecretRef.Name); err != nil {
		return err
	}
	if strings.TrimSpace(c.Field) != c.Field {
		return fmt.Errorf("credential.field %q has leading or trailing space", c.Field)
	}
	switch c.Lifecycle {
	case "", LifecycleAnthropicOAuth:
	default:
		return fmt.Errorf("credential.lifecycle %q is not %q", c.Lifecycle, LifecycleAnthropicOAuth)
	}
	return nil
}

// validateGrant checks a credential that is granted at run time. It names no
// secret, so nothing that reads one stands beside it: a field is read from a
// document in the store, and a lifecycle refreshes a pair and writes it back
// there. Each refusal names credential.grant and the field beside it.
func (c *CredentialRef) validateGrant() error {
	switch {
	case c.Grant != GrantRequired:
		return fmt.Errorf("credential.grant %q is not %q, its only value", c.Grant, GrantRequired)
	case c.SecretRef.Name != "":
		return fmt.Errorf("credential.grant cannot be set beside credential.secretRef: a granted credential " +
			"is placed with the broker at run time and names no secret; remove one of the two")
	case c.Field != "":
		return fmt.Errorf("credential.grant cannot be set beside credential.field: a granted credential is " +
			"one value sent as it is, not a document with fields")
	case c.Lifecycle != "":
		return fmt.Errorf("credential.grant cannot be set beside credential.lifecycle: the broker refreshes " +
			"nothing it was granted, and whoever placed the grant replaces it")
	}
	return nil
}

// maxSecretName is the longest secret name brig stores.
const maxSecretName = 128

// checkSecretName applies the grammar of a secret name. It is a copy of
// internal/secret.ValidName, because a package under api/ does not import
// internal/.
func checkSecretName(field, name string) error {
	if len(name) > maxSecretName {
		return fmt.Errorf("%s %q is longer than %d characters", field, name, maxSecretName)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case (c >= '0' && c <= '9' || c == '_' || c == '-') && i > 0:
		default:
			return fmt.Errorf("%s %q may use only letters, digits, - and _, "+
				"and must start with a letter", field, name)
		}
	}
	return nil
}

// carriesCredential reports whether a header or basicAuth is there to send
// the route's credential upstream.
func (in *Inject) carriesCredential() bool {
	return (in.Headers != nil && len(in.Headers.Set) > 0) || in.BasicAuth != nil
}

// validate checks where the credential goes. complete requires that
// something carries it. expanded requires Authorization in headers.remove.
func (in *Inject) validate(complete, expanded bool) error {
	h := in.Headers
	setsHeaders := h != nil && len(h.Set) > 0
	hasCert := in.TLS != nil && in.TLS.ClientCertificate != nil
	switch {
	case setsHeaders && in.BasicAuth != nil:
		return fmt.Errorf("inject takes headers.set or basicAuth, not both")
	case !setsHeaders && in.BasicAuth == nil && !hasCert && complete:
		return fmt.Errorf("inject needs headers.set, basicAuth or tls")
	}
	if in.TLS != nil {
		if err := in.TLS.validate(); err != nil {
			return err
		}
	}
	if in.BasicAuth != nil {
		u := in.BasicAuth.Username
		if u == "" {
			return fmt.Errorf("inject.basicAuth.username is required")
		}
		if strings.ContainsAny(u, ":\r\n") {
			return fmt.Errorf("inject.basicAuth.username %q holds a colon or a line break", u)
		}
	}
	if h != nil {
		if err := h.validate(complete && setsHeaders); err != nil {
			return err
		}
	}
	if expanded && (h == nil || !containsFold(h.Remove, "Authorization")) {
		return fmt.Errorf("inject.headers.remove must hold Authorization")
	}
	return nil
}

// validate checks the secrets inject.tls names. Either one alone is enough
// for the block to say something, and the names follow the grammar of every
// secret name.
func (t *TLSInject) validate() error {
	if t.ClientCertificate == nil && t.CA == nil {
		return fmt.Errorf("inject.tls needs clientCertificate or ca")
	}
	for _, ref := range []struct {
		field string
		ref   *CertificateRef
	}{{"clientCertificate", t.ClientCertificate}, {"ca", t.CA}} {
		if ref.ref == nil {
			continue
		}
		field := "inject.tls." + ref.field + ".secretRef.name"
		if ref.ref.SecretRef.Name == "" {
			return fmt.Errorf("%s is required", field)
		}
		if err := checkSecretName(field, ref.ref.SecretRef.Name); err != nil {
			return err
		}
	}
	return nil
}

// validate checks the header edits. needsValue requires that a set header
// carries the credential, so a route never forwards without it.
func (h *HeaderInject) validate(needsValue bool) error {
	removed := map[string]bool{}
	for _, name := range h.Remove {
		if err := checkHeaderName("inject.headers.remove", name); err != nil {
			return err
		}
		removed[strings.ToLower(name)] = true
	}
	set := map[string]bool{}
	carries := false
	for _, hd := range h.Set {
		if err := checkHeaderName("inject.headers.set", hd.Name); err != nil {
			return err
		}
		// Remove applies first, so a header in both lists is either a
		// mistake or a set written twice. Authorization is the exception:
		// it is always removed, and a route may set its own.
		if removed[strings.ToLower(hd.Name)] && !strings.EqualFold(hd.Name, "Authorization") {
			return fmt.Errorf("inject.headers.set names %s, which inject.headers.remove drops first; "+
				"name it in one list", hd.Name)
		}
		for _, p := range []string{PlaceholderRouteURL, PlaceholderSessionToken, PlaceholderRouteRegion, PlaceholderRouteHost} {
			if strings.Contains(hd.Value, p) {
				return fmt.Errorf("inject.headers.set %s holds %s, which only guest.env takes", hd.Name, p)
			}
		}
		key := strings.ToLower(hd.Name)
		if set[key] {
			return fmt.Errorf("inject.headers.set names %s twice", hd.Name)
		}
		set[key] = true
		if strings.ContainsAny(hd.Value, "\r\n") {
			return fmt.Errorf("inject.headers.set %s has a line break in its value", hd.Name)
		}
		switch strings.Count(hd.Value, PlaceholderValue) {
		case 0:
		case 1:
			carries = true
		default:
			return fmt.Errorf("inject.headers.set %s holds %s more than once", hd.Name, PlaceholderValue)
		}
	}
	if needsValue && !carries {
		return fmt.Errorf("no inject.headers.set value holds %s, so the credential would never reach upstream",
			PlaceholderValue)
	}
	allowed := map[string]bool{}
	for _, a := range h.Allow {
		if err := checkHeaderName("inject.headers.allow", a.Name); err != nil {
			return err
		}
		key := strings.ToLower(a.Name)
		switch {
		case key == "authorization":
			return fmt.Errorf("inject.headers.allow cannot name Authorization, which is always removed")
		case set[key] || removed[key]:
			return fmt.Errorf("inject.headers.allow names %s, which set or remove already names", a.Name)
		case allowed[key]:
			return fmt.Errorf("inject.headers.allow names %s twice", a.Name)
		case len(a.Values) == 0:
			return fmt.Errorf("inject.headers.allow %s lists no values; remove it instead", a.Name)
		}
		allowed[key] = true
		for _, v := range a.Values {
			if v == "" || strings.ContainsAny(v, ", \t\r\n") {
				return fmt.Errorf("inject.headers.allow %s value %q is empty or holds a comma or a space", a.Name, v)
			}
		}
	}
	return nil
}

func (g *Guest) validate(complete bool, preset Preset, mode RouteMode) error {
	if complete && len(g.Env) == 0 && g.Git == nil {
		return fmt.Errorf("guest needs env, git or both")
	}
	for name, value := range g.Env {
		if !isEnvName(name) {
			return fmt.Errorf("guest.env name %q is not an environment variable name", name)
		}
		// brig writes one override for each service. One written here would
		// point an API at the route without the service's request policy.
		if preset == PresetGCP && strings.HasPrefix(name, GCPEndpointOverridePrefix) {
			return fmt.Errorf("guest.env %s: brig writes the gcloud endpoint overrides itself", name)
		}
		// brig writes the CA variable beside the overrides. One written here
		// would name a second bundle for gcloud to trust.
		if preset == PresetGCP && name == GCPCACertsVar {
			return fmt.Errorf("guest.env %s: brig writes the gcloud CA variable itself", name)
		}
		// And the token file variable, beside the file it names. One written
		// here would point gcloud at a file brig did not write.
		if preset == PresetGCP && name == GCPTokenFileVar {
			return fmt.Errorf("guest.env %s: brig writes the gcloud token file variable itself", name)
		}
		switch value {
		case PlaceholderRouteURL, PlaceholderSessionToken:
		case PlaceholderRouteRegion:
			if preset != PresetAWS {
				return fmt.Errorf("guest.env %s: %s needs preset: %s",
					name, PlaceholderRouteRegion, PresetAWS)
			}
		case PlaceholderRouteHost:
			if mode != ModeHost {
				return fmt.Errorf("guest.env %s: %s requires mode: %s", name, PlaceholderRouteHost, ModeHost)
			}
		default:
			// The value is left out: a literal here is most often a pasted
			// credential, and the error goes to a terminal or a CI log.
			return fmt.Errorf("guest.env %s is a literal; a value is %s, %s, %s or %s, never a literal",
				name, PlaceholderRouteURL, PlaceholderSessionToken, PlaceholderRouteRegion, PlaceholderRouteHost)
		}
	}
	if g.Git != nil {
		if len(g.Git.InsteadOf) == 0 {
			return fmt.Errorf("guest.git.insteadOf is required when guest.git is set")
		}
		for _, prefix := range g.Git.InsteadOf {
			if prefix == "" || strings.IndexFunc(prefix, unicode.IsSpace) >= 0 {
				return fmt.Errorf("guest.git.insteadOf %q is empty or holds a space", prefix)
			}
		}
	}
	return nil
}

func (a *RequestAllow) validate(preset Preset) error {
	// A list that is set must match, and an empty one would count as unset
	// and allow everything, while a reader takes it to allow nothing.
	for _, l := range []struct {
		field string
		list  []string
	}{{"methods", a.Methods}, {"paths", a.Paths}, {"repos", a.Repos}} {
		if l.list != nil && len(l.list) == 0 {
			return fmt.Errorf("request.allow.%s is empty; list at least one, or leave the key out", l.field)
		}
	}
	if a.Rules != nil && len(a.Rules) == 0 {
		return fmt.Errorf("request.allow.rules is empty; list at least one, or leave the key out")
	}
	if len(a.Methods) == 0 && len(a.Paths) == 0 && len(a.Rules) == 0 && len(a.Repos) == 0 && a.GraphQL == nil {
		return fmt.Errorf("request.allow lists nothing; leave it out to allow every request")
	}
	// Methods beside rules would read as a default for each rule to one
	// reader and as a further list every request must match to another.
	if len(a.Rules) > 0 && (a.Methods != nil || a.Paths != nil) {
		return fmt.Errorf("request.allow sets rules and methods or paths; move methods and paths into the rules")
	}
	if err := validateMethodsPaths("request.allow", a.Methods, a.Paths); err != nil {
		return err
	}
	for i, rule := range a.Rules {
		field := fmt.Sprintf("request.allow.rules[%d]", i)
		for _, l := range []struct {
			field string
			list  []string
		}{{"methods", rule.Methods}, {"paths", rule.Paths}} {
			if l.list != nil && len(l.list) == 0 {
				return fmt.Errorf("%s.%s is empty; list at least one, or leave the key out", field, l.field)
			}
		}
		// A rule with no list would match every request, and so open every
		// other rule's paths to every method.
		if len(rule.Methods) == 0 && len(rule.Paths) == 0 {
			return fmt.Errorf("%s lists no methods and no paths; list at least one", field)
		}
		if err := validateMethodsPaths(field, rule.Methods, rule.Paths); err != nil {
			return err
		}
	}
	if len(a.Repos) > 0 && preset != PresetGitHubToken {
		return fmt.Errorf("request.allow.repos needs preset: %s", PresetGitHubToken)
	}
	for _, repo := range a.Repos {
		owner, name, ok := strings.Cut(repo, "/")
		if !ok || owner == "" || name == "" || strings.Contains(name, "/") ||
			strings.IndexFunc(repo, unicode.IsSpace) >= 0 {
			return fmt.Errorf("request.allow.repos %q is not owner/name", repo)
		}
	}
	if g := a.GraphQL; g != nil {
		if preset != PresetGitHubAPI {
			return fmt.Errorf("request.allow.graphql needs preset: %s", PresetGitHubAPI)
		}
		if len(g.Queries) == 0 && len(g.Mutations) == 0 {
			return fmt.Errorf("request.allow.graphql lists no queries and no mutations; list at least one")
		}
		for _, l := range []struct {
			field string
			list  []string
		}{{"queries", g.Queries}, {"mutations", g.Mutations}} {
			for _, f := range l.list {
				if f != "*" && !isGraphQLName(f) {
					return fmt.Errorf("request.allow.graphql.%s %q is not a GraphQL field name; use a name such as addComment, or *", l.field, f)
				}
			}
		}
		// An empty repos would count as unset and open every repository the
		// credential reaches, while a reader takes it to allow none.
		if g.Repos != nil && len(g.Repos) == 0 {
			return fmt.Errorf("request.allow.graphql.repos is empty; list at least one, or leave the key out")
		}
		for _, repo := range g.Repos {
			owner, name, ok := strings.Cut(repo, "/")
			if !ok || owner == "" || name == "" || strings.Contains(name, "/") || !isASCIIPrint(repo) {
				return fmt.Errorf("request.allow.graphql.repos %q must be owner/name in ASCII", repo)
			}
		}
		// Any other root field reaches a repository by a node ID, a search,
		// a URL or an owner, which repos cannot check.
		if len(g.Repos) > 0 {
			for _, f := range g.Queries {
				if f != "repository" && f != "rateLimit" {
					return fmt.Errorf("request.allow.graphql.queries %q bypasses repos; with repos, list only repository and rateLimit", f)
				}
			}
		}
	}
	return nil
}

// validateMethodsPaths checks the methods and paths of field, a request.allow
// or one of its rules.
func validateMethodsPaths(field string, methods, paths []string) error {
	for _, m := range methods {
		if m == "" || strings.ToUpper(m) != m || !isToken(m) {
			return fmt.Errorf("%s.methods %q is not an HTTP method in upper case", field, m)
		}
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") || strings.IndexFunc(p, unicode.IsSpace) >= 0 {
			return fmt.Errorf("%s.paths %q does not start with / or holds a space", field, p)
		}
	}
	return nil
}

// isASCIIPrint reports whether s is printable ASCII with no space.
func isASCIIPrint(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// isGraphQLName reports whether s is a GraphQL name.
func isGraphQLName(s string) bool {
	for i, c := range s {
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}

// validate checks the body rules of a route. They read the Anthropic
// Messages API, so only the two presets that speak it take them.
func (b *RequestBody) validate(preset Preset) error {
	if preset != PresetClaudeCode && preset != PresetAnthropicAPIKey {
		return fmt.Errorf("request.body needs preset: %s or %s", PresetClaudeCode, PresetAnthropicAPIKey)
	}
	// As under request.allow, an empty list would count as unset and let
	// everything through, while a reader takes it to let nothing through.
	type list struct {
		field string
		list  []string
	}
	lists := []list{{"models", b.Models}, {"toolResultDeny", b.ToolResultDeny}}
	if b.Tools != nil {
		lists = append(lists, list{"tools.allow", b.Tools.Allow}, list{"tools.deny", b.Tools.Deny})
	}
	if b.ToolUse != nil {
		lists = append(lists, list{"toolUse.deny", b.ToolUse.Deny})
	}
	for _, l := range lists {
		if l.list != nil && len(l.list) == 0 {
			return fmt.Errorf("request.body.%s is empty; list at least one, or leave the key out", l.field)
		}
	}
	if b.Models == nil && b.Tools == nil && b.MaxTokens == 0 && b.ToolResultDeny == nil && b.ToolUse == nil {
		return fmt.Errorf("request.body sets nothing; leave it out to forward every body")
	}
	for _, m := range b.Models {
		if m == "" || strings.IndexFunc(m, unicode.IsSpace) >= 0 {
			return fmt.Errorf("request.body.models %q is not a model name", m)
		}
		// * is the one wildcard, so a model name never needs escaping and
		// a pattern means the same to the broker and to a reader.
		if strings.ContainsAny(m, "?[]\\") {
			return fmt.Errorf("request.body.models %q holds a glob character other than *", m)
		}
	}
	if b.Tools != nil {
		if b.Tools.Allow == nil && b.Tools.Deny == nil {
			return fmt.Errorf("request.body.tools sets neither allow nor deny")
		}
		if err := checkToolNames("tools.allow", b.Tools.Allow); err != nil {
			return err
		}
		if err := checkToolNames("tools.deny", b.Tools.Deny); err != nil {
			return err
		}
	}
	if b.ToolUse != nil {
		if err := checkToolNames("toolUse.deny", b.ToolUse.Deny); err != nil {
			return err
		}
	}
	if b.MaxTokens < 0 {
		return fmt.Errorf("request.body.maxTokens %d is negative", b.MaxTokens)
	}
	// The broker compiles each pattern for every request it checks, so a
	// pattern that does not compile is refused here, before boot.
	for _, p := range b.ToolResultDeny {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("request.body.toolResultDeny %q is not an RE2 pattern: %w", p, err)
		}
	}
	if b.ToolUse != nil {
		if b.ToolUse.Deny == nil {
			return fmt.Errorf("request.body.toolUse.deny is required when request.body.toolUse is set")
		}
		switch b.ToolUse.Action {
		case "", ToolUseRefuse, ToolUseDrop:
		default:
			return fmt.Errorf("request.body.toolUse.action %q is not %s or %s", b.ToolUse.Action, ToolUseRefuse, ToolUseDrop)
		}
	}
	return nil
}

// checkToolNames refuses a tool name that is empty or holds a space. A tool
// name is matched exactly, so a space there is most often a typo that would
// never match.
func checkToolNames(field string, names []string) error {
	for _, n := range names {
		if n == "" || strings.IndexFunc(n, unicode.IsSpace) >= 0 {
			return fmt.Errorf("request.body.%s %q is not a tool name", field, n)
		}
	}
	return nil
}

// checkHeaderName refuses a name that is not an HTTP header name, and a header
// that the broker owns: the ones that frame the request, route it, or speak
// to a proxy, and the other hop-by-hop headers, which never reach upstream.
func checkHeaderName(field, name string) error {
	if name == "" || !isToken(name) {
		return fmt.Errorf("%s name %q is not an HTTP header name", field, name)
	}
	lower := strings.ToLower(name)
	switch {
	case lower == "host", lower == "connection", lower == "content-length",
		lower == "transfer-encoding", lower == "upgrade", lower == "keep-alive",
		lower == "te", lower == "trailer", strings.HasPrefix(lower, "proxy-"):
		return fmt.Errorf("%s names %s, which the broker sets itself", field, name)
	}
	return nil
}

// isToken reports whether s is an HTTP token, the grammar of a header name
// and a method (RFC 9110, section 5.6.2).
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return s != ""
}

// isDNSName reports whether s is a host name of letters, digits and dashes:
// labels of 1-63 characters that neither start nor end with a dash, and 253
// characters at most. An IPv4 address passes as such a name. s has no
// trailing dot; checkOrigin refuses one first.
func isDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isEnvName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
