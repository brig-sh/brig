// Package broker is the credential broker of brokered routes: it verifies the
// session token a guest sends, refuses a request that holds a token anywhere
// but its carrier, applies the route's request.allow, injects the credential
// and forwards the request to the route's upstream. A gcp route has no
// upstream: the first segment of its path names a service, and the request
// goes to that service's host. A route that vends answers the guest with
// credentials from a Vendor instead of forwarding.
//
// A guest holds a session token per route and no credential. A request names
// its sandbox and route in the path, /<sandbox-id>/r/<route>/<rest>, and the
// token proves both. A request to a host route, and a Cloud Storage download
// or upload that gcloud sends without the prefix, take the sandbox from where
// the request arrived instead, and the token still proves the route. The
// credential is resolved on the host through a secret.Broker for every
// request that passes, and never reaches the guest.
// docs/broker.md has the request pipeline, the error table, the token format
// and the audit line.
//
// The package serves HTTP. Terminating TLS for brig.internal, binding the
// sandbox gateway addresses and minting a token per exec belong to the
// process that hosts the Handler. That process also bounds what a guest can
// hold open: it sets ReadHeaderTimeout and IdleTimeout on its http.Server and
// limits the connections per sandbox. The upstream transport has no
// ResponseHeaderTimeout, because a model can take minutes before the first
// byte of an event stream. It checks an HTTP/2 connection with a PING
// instead, so an upstream that vanished does not hold a route.
package broker

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/secret"
)

// Renewer is a secret.Broker that renews a credential the upstream refused.
// *renew.Cache implements it.
//
// It is optional. With it, an upstream 401 on a route with a credential
// lifecycle is answered by one renewal and one retry. Without it, the 401
// goes back to the guest.
type Renewer interface {
	// ForceRenew renews name once after the upstream refused stale, and
	// returns the document that replaces it.
	ForceRenew(ctx context.Context, name string, w secret.Workload, stale []byte) ([]byte, error)
}

// Config is what a Handler is built from.
type Config struct {
	// HostKey is required, and is at least 32 bytes. Each sandbox key is
	// derived from it, and it is kept in memory only.
	HostKey []byte
	// Credentials is required. It resolves the secret of a route for every
	// request that passes the checks.
	Credentials secret.Broker
	// Audit is optional. It takes one line per request. Without it, the
	// lines are dropped.
	Audit *slog.Logger
	// Now is optional, and defaults to time.Now.
	Now func() time.Time
	// Transport is optional. It carries the upstream requests, and defaults
	// to one that verifies upstream TLS with the system roots and uses no
	// proxy. When it is an *http.Transport it is also the base that a route
	// with inject.tls clones its own transport from.
	Transport http.RoundTripper
	// ArrivalCheck is optional. It reports whether a request for sandbox
	// that arrived from remoteAddr came in where that sandbox reaches the
	// broker, and names the sandbox remoteAddr belongs to, or "" when it
	// names none. A request that fails it is answered as one for a sandbox
	// the broker does not serve. It defaults to accepting every address,
	// which fits a runtime where all sandboxes share one gateway.
	ArrivalCheck func(sandbox, remoteAddr string) (arrived string, ok bool)
	// Sandboxes is optional. Each one is added as by AddSandbox.
	Sandboxes []Sandbox
	// ReplayBudget is optional, and defaults to 64 MiB. It bounds the bytes
	// of request bodies held at once, across all requests, for the
	// placeholder scan and a retry after an upstream 401. Each sandbox holds
	// at most its share: the budget over the registered sandboxes, and never
	// less than one whole body.
	ReplayBudget int64
	// BodyTimeout is optional, and defaults to 60 seconds. It bounds the time
	// a request may take to send the part of its body the broker holds. A
	// body waits a tenth of it for the budget to hold it.
	BodyTimeout time.Duration
	// Vendor is optional. It answers a route that vends. Without it such a
	// route gets 502.
	Vendor Vendor
	// VendOnly is optional. It reports whether the request came in clear
	// text, where only a route that vends is served. Any other route's token
	// there would cross the link readable, so such a request is answered as
	// one for a route the sandbox does not have, before its token is checked
	// or its credential read. The host process decides from the connection
	// the request arrived on, not from its remote address string.
	VendOnly func(r *http.Request) bool
	// VendDoc is optional. It reports whether a secret document is one only
	// a route that vends takes, such as an AWS pointer. A route that does not
	// vend would send it upstream as a header, which names the user's AWS
	// profile and role, so such a route answers 502 and sends nothing.
	VendDoc func(doc []byte) bool
	// Minter is optional. It turns a secret that MintDoc reports into the
	// token a gcp route injects. It and MintDoc are set together or not at
	// all.
	Minter Minter
	// MintDoc is optional. It reports whether a secret document is one the
	// Minter takes, such as a gcloud pointer, valid or not. A route without
	// services would send it upstream as a header, which names the user's
	// account and service account, so such a route answers 502 and sends
	// nothing. A malformed pointer still counts, so that it reaches the
	// Minter and is refused there instead of being sent as a token.
	MintDoc func(doc []byte) bool
	// Grants is optional. It holds the credential of each route with
	// credential.grant: required. Without it such a route is refused on every
	// request, and the secret store is not read for it.
	Grants Grants

	// serviceUpstream returns the origin a service of a gcp route is
	// forwarded to. It is nil outside tests, where every service goes to
	// https://<service>.googleapis.com. A test points it at its own server.
	serviceUpstream func(name string) string
}

// DefaultReplayBudget is the default of Config.ReplayBudget.
const DefaultReplayBudget = 64 << 20

// DefaultBodyTimeout is the default of Config.BodyTimeout.
const DefaultBodyTimeout = 60 * time.Second

// renewInterval is the shortest time between two renewals of one secret that
// upstream 401s force. Each renewal rotates the refresh token, and one that
// fails at the provider leaves the secret spent for every sandbox that shares
// it. An upstream that keeps answering 401 would otherwise force one per
// request. A document near its expiry needs no forced renewal: Resolve renews
// it ahead of time.
const renewInterval = time.Minute

// Sandbox is one sandbox that the broker serves, with its routes.
type Sandbox struct {
	// ID is required. It is the runtime's instance name, the first segment of
	// the request path.
	ID string
	// Profile is the canonical profile name of the sandbox, carried to the
	// secret.Broker and the audit line.
	Profile string
	// Routes is the route table of the sandbox. Route names are unique.
	Routes []Route
	// Modes are the route modes besides endpoint that the host process
	// serves for the sandbox. ServeHTTP serves endpoint routes alone, and a
	// route in a mode not listed here is refused.
	Modes []v1alpha1.RouteMode
}

// Route is one route of a sandbox.
//
// Route must be a route that policy.ExpandRoute returned, and the broker does
// not validate it again. It depends on what Route.Validate guarantees: the
// upstream is a canonical https:// origin, or the route is a gcp route with
// no upstream and at least one service, a credential is named (a route
// whose inject.tls has a clientCertificate and sets no header needs none),
// inject carries the credential in headers.set or basicAuth or names the
// secrets of inject.tls, Authorization is in
// headers.remove, no header list names a header the broker owns,
// request.allow.repos appears only on a github-token route, and a gcp route
// has no request of its own, only one per service. AddSandbox still checks
// each service name, since it becomes part of a host name.
type Route struct {
	// Policy is the name of the policy that declares the route. A refusal
	// names it.
	Policy string
	// Route is the expanded route.
	Route v1alpha1.Route
	// End is when the route ends, or the zero value for a route with no end.
	// It is not part of what the route is: the same route with another end
	// is not a new registration, so it is left out of the JSON form that a
	// host process compares registrations by.
	End RouteEnd `json:"-"`
}

// Handler is the broker, an http.Handler for the paths of every sandbox it
// serves. It is safe for concurrent use.
type Handler struct {
	hostKey   []byte
	creds     secret.Broker
	renewer   Renewer
	audit     *slog.Logger
	now       func() time.Time
	transport http.RoundTripper
	arrival   func(sandbox, remoteAddr string) (string, bool)
	replay    *budget
	bodyWait  time.Duration
	vendor    Vendor
	vendOnly  func(r *http.Request) bool
	vendDoc   func(doc []byte) bool
	minter    Minter
	mintDoc   func(doc []byte) bool
	grants    Grants
	// serviceUpstream is Config.serviceUpstream, defaulted.
	serviceUpstream func(name string) string

	mu        sync.RWMutex
	sandboxes map[string]*sandbox
	// registrations counts the registrations AddSandbox has taken, and
	// numbers each: see sandbox.registration.
	registrations uint64

	renewMu sync.Mutex
	// forced is when an upstream 401 last forced a renewal, per secret.
	forced map[string]time.Time

	certMu sync.Mutex
	// certs and cas are the parsed client certificates and CA bundles of the
	// routes with inject.tls, by secret name, with the digest of the bytes
	// they were parsed from.
	certs map[string]*certEntry
	cas   map[string]*caEntry
}

// sandbox is a registered sandbox, ready to serve.
type sandbox struct {
	id      string
	profile string
	key     []byte
	routes  map[string]*route
	// registration numbers this registration among all the Handler has
	// taken, from 1. A registration that replaces this one, or follows its
	// removal, has another number, so the number tells a request that was
	// authorized here from one authorized under the registration after it. A
	// request can outlive its registration: it keeps the sandbox and the
	// route it looked up while the guest holds its body back. What is placed
	// for one registration, such as a granted credential, is checked against
	// the number before such a request may use it.
	registration uint64
	// services is the name of the sandbox's route with services, or "". A
	// Cloud Storage request without the route prefix is served on it, so a
	// sandbox has at most one.
	services string

	// placeholders counts the requests refused for a session token outside
	// its carrier.
	placeholders atomic.Int64

	liveMu sync.Mutex
	// live are the session tokens of the sandbox that the placeholder scan
	// looks for, oldest first, and match finds them. A nil match is built
	// again on the next request.
	live  []liveToken
	match *matcher
}

// route is a registered route with its upstream parsed, or nil for a route
// that vends.
type route struct {
	policy   string
	spec     v1alpha1.Route
	upstream *url.URL
	// services is the origin of each service of a gcp route, by name, and
	// nil on any other route. Such a route has no upstream.
	services map[string]*url.URL
	// serviceNames are the keys of services, sorted, for a refusal to list.
	serviceNames []string

	// end is when the route ends. SetRouteEnd replaces it while requests are
	// served.
	end atomic.Pointer[RouteEnd]

	// cur is the transport of a route with inject.tls, built on first use for
	// this sandbox alone and replaced when the CA bundle or the certificate
	// it was built for changes. closed is set when the sandbox goes, and no
	// transport is built after it. tlsMu guards both.
	tlsMu  sync.Mutex
	cur    *tlsTransport
	closed bool

	// repoOK is the ID of each owner/name, in lower case, and when it was
	// looked up; nodeOK is the repository of each node ID a mutation named.
	// Both are for request.allow.graphql.repos, and repoMu guards them.
	repoMu sync.Mutex
	repoOK map[string]repoSeen
	nodeOK map[string]repoSeen
}

// New returns a Handler built from cfg.
func New(cfg Config) (*Handler, error) {
	if len(cfg.HostKey) < minHostKey {
		return nil, fmt.Errorf("the broker host key is %d bytes; it needs at least %d", len(cfg.HostKey), minHostKey)
	}
	if cfg.Credentials == nil {
		return nil, errors.New("the broker needs a secret.Broker to resolve credentials")
	}
	// One without the other would mint nothing, or send a pointer upstream
	// as the token.
	if (cfg.Minter == nil) != (cfg.MintDoc == nil) {
		return nil, errors.New("the broker needs both a Minter and a MintDoc, or neither")
	}
	h := &Handler{
		hostKey:   append([]byte(nil), cfg.HostKey...),
		creds:     cfg.Credentials,
		audit:     cfg.Audit,
		now:       cfg.Now,
		transport: cfg.Transport,
		arrival:   cfg.ArrivalCheck,
		sandboxes: map[string]*sandbox{},
		forced:    map[string]time.Time{},
		vendor:    cfg.Vendor,
		vendOnly:  cfg.VendOnly,
		vendDoc:   cfg.VendDoc,
		minter:    cfg.Minter,
		mintDoc:   cfg.MintDoc,
		grants:    cfg.Grants,
		// The default names the host from a service brig wires, and
		// AddSandbox refuses any other, so a route cannot name a host.
		serviceUpstream: cfg.serviceUpstream,
		certs:           map[string]*certEntry{},
		cas:             map[string]*caEntry{},
	}
	if cfg.ReplayBudget < 0 {
		return nil, fmt.Errorf("the broker replay budget is %d bytes; it cannot be negative", cfg.ReplayBudget)
	}
	if cfg.ReplayBudget == 0 {
		cfg.ReplayBudget = DefaultReplayBudget
	}
	h.replay = newBudget(cfg.ReplayBudget)
	if cfg.BodyTimeout < 0 {
		return nil, fmt.Errorf("the broker body timeout is %s; it cannot be negative", cfg.BodyTimeout)
	}
	h.bodyWait = cfg.BodyTimeout
	if h.bodyWait == 0 {
		h.bodyWait = DefaultBodyTimeout
	}
	h.renewer, _ = cfg.Credentials.(Renewer)
	if h.audit == nil {
		h.audit = slog.New(slog.DiscardHandler)
	}
	if h.now == nil {
		h.now = time.Now
	}
	if h.transport == nil {
		h.transport = defaultTransport()
	}
	if h.arrival == nil {
		h.arrival = func(string, string) (string, bool) { return "", true }
	}
	if h.serviceUpstream == nil {
		h.serviceUpstream = func(name string) string { return "https://" + name + ".googleapis.com" }
	}
	for _, s := range cfg.Sandboxes {
		if err := h.AddSandbox(s); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// defaultTransport returns the upstream transport: system roots, full
// verification, and no proxy from the environment. An HTTPS_PROXY set on the
// host would otherwise see every upstream request the broker makes.
func defaultTransport() http.RoundTripper {
	return defaultHTTPTransport()
}

// AddSandbox registers s, or replaces the sandbox registered under s.ID.
//
// Each registration takes a new sandbox key. A replaced sandbox refuses the
// tokens minted for the one it replaces, so the caller mints again.
func (h *Handler) AddSandbox(s Sandbox) error {
	if err := ValidID(s.ID); err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	key, err := sandboxKey(h.hostKey, s.ID, nonce)
	if err != nil {
		return err
	}
	sb := &sandbox{id: s.ID, profile: s.Profile, key: key, routes: map[string]*route{}}
	for _, r := range s.Routes {
		name := r.Route.Name
		if _, dup := sb.routes[name]; dup {
			return fmt.Errorf("sandbox %s: route %s is registered twice", s.ID, name)
		}
		if !r.Route.Passthrough &&
			(r.Route.Inject == nil || (r.Route.Credential == nil && !r.Route.Inject.CertificateOnly())) {
			return fmt.Errorf("sandbox %s: route %s is not expanded; pass it through policy.ExpandRoute", s.ID, name)
		}
		if m := r.Route.Mode; !m.AtBrigInternal() && !slices.Contains(s.Modes, m) {
			return fmt.Errorf("sandbox %s: route %s is mode %q, and the sandbox was registered with nothing "+
				"to serve it", s.ID, name, m)
		}
		// A route that vends answers the guest itself and has no upstream,
		// and a route with services has one per service instead.
		var (
			u        *url.URL
			services map[string]*url.URL
			names    []string
		)
		if len(r.Route.Services) > 0 {
			// policy.Routes already refuses a second route with services
			// across the policies bound to a run, so this fires only for a
			// caller that registers routes without it. It is checked here
			// too because a request without the prefix names no route: with
			// a second one, the broker would have to pick which one serves it.
			if sb.services != "" {
				return fmt.Errorf("sandbox %s has two routes with services, %s and %s; "+
					"register only one route with services per sandbox", s.ID, sb.services, name)
			}
			sb.services = name
			var err error
			if services, names, err = h.serviceUpstreams(r.Route); err != nil {
				return fmt.Errorf("sandbox %s: route %s: %w", s.ID, name, err)
			}
		} else if r.Route.Vends() {
			// checkDivertedRoutes reads the upstream of every route not in
			// endpoint mode.
			if m := r.Route.Mode; m != "" && m != v1alpha1.ModeEndpoint {
				return fmt.Errorf("sandbox %s: route %s vends credentials and cannot be mode %q", s.ID, name, m)
			}
		} else {
			var err error
			u, err = url.Parse(r.Route.Upstream)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return fmt.Errorf("sandbox %s: route %s: upstream %q is not an https:// origin", s.ID, name, r.Route.Upstream)
			}
		}
		rt := &route{policy: r.Policy, spec: *r.Route.DeepCopy(), upstream: u,
			services: services, serviceNames: names}
		// Set before the sandbox is served, so no request of a route that
		// has ended gets in between.
		rt.end.Store(&r.End)
		sb.routes[name] = rt
	}
	if err := checkDivertedRoutes(sb.routes); err != nil {
		return fmt.Errorf("sandbox %s: %w", s.ID, err)
	}
	h.mu.Lock()
	old := h.sandboxes[s.ID]
	h.registrations++
	sb.registration = h.registrations
	h.sandboxes[s.ID] = sb
	h.mu.Unlock()
	if old != nil {
		old.closeTransports()
		h.pruneCerts()
	}
	return nil
}

// Registration returns the number of the registration that sandbox id is
// served under now, or false when it is not registered. Every registration
// AddSandbox takes has a number of its own, the same sandbox registered again
// included, and none is zero. The owner of a grant records it when the grant
// is placed, and Grants.Use is handed the one a request was authorized under.
func (h *Handler) Registration(id string) (uint64, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	sb := h.sandboxes[id]
	if sb == nil {
		return 0, false
	}
	return sb.registration, true
}

// serviceUpstreams returns the origin of each service of r, and their names
// sorted. Route.Validate already holds a gcp route to the services brig wires,
// in endpoint mode. They are checked again because the name becomes part of
// a host name, and because checkDivertedRoutes reads the upstream of a route
// in any other mode, which a route with services does not have.
func (h *Handler) serviceUpstreams(r v1alpha1.Route) (map[string]*url.URL, []string, error) {
	if m := r.Mode; m != "" && m != v1alpha1.ModeEndpoint {
		return nil, nil, fmt.Errorf("a route with services cannot be mode %q", m)
	}
	if r.Upstream != "" {
		return nil, nil, fmt.Errorf("a route with services takes no upstream")
	}
	services := make(map[string]*url.URL, len(r.Services))
	names := make([]string, 0, len(r.Services))
	for _, svc := range r.Services {
		if _, ok := v1alpha1.GCPServicePath(svc.Name); !ok {
			return nil, nil, fmt.Errorf("service %q is not one brig wires", svc.Name)
		}
		if _, dup := services[svc.Name]; dup {
			return nil, nil, fmt.Errorf("service %s is listed twice", svc.Name)
		}
		raw := h.serviceUpstream(svc.Name)
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, nil, fmt.Errorf("service %s: upstream %q is not an https:// origin", svc.Name, raw)
		}
		services[svc.Name] = u
		names = append(names, svc.Name)
	}
	slices.Sort(names)
	return services, names, nil
}

// maxID is the longest sandbox id the broker takes. A sandbox id is the
// sandbox's name, which brig does not shorten, and a name brig keeps state
// under is a directory name, at most 255 bytes.
const maxID = 255

// ValidID refuses a sandbox id that is not 1 to 255 letters, digits, dots,
// dashes and underscores, or that is "." or "..". The id is a path segment of
// every route URL and a field of the audit line.
func ValidID(id string) error {
	if id == "" || id == "." || id == ".." || len(id) > maxID || strings.ContainsFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.')
	}) {
		return fmt.Errorf("sandbox id %q is not 1 to %d letters, digits, dots, dashes and underscores", id, maxID)
	}
	return nil
}

// RemoveSandbox stops serving the sandbox id. Its tokens are refused from the
// next request on: with 404 while the id is not registered, and with 401
// after a sandbox is added again under the same id. Its live tokens and its
// placeholder count go with it.
func (h *Handler) RemoveSandbox(id string) {
	h.mu.Lock()
	old := h.sandboxes[id]
	delete(h.sandboxes, id)
	h.mu.Unlock()
	if old != nil {
		old.closeTransports()
		h.pruneCerts()
	}
}

func (h *Handler) sandbox(id string) *sandbox {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.sandboxes[id]
}

// workload returns the identity of a request for the audit line and the
// secret.Broker.
func (sb *sandbox) workload(session string) secret.Workload {
	return secret.Workload{Sandbox: sb.id, Profile: sb.profile, Session: session}
}

// workloadID renders w as the SPIFFE ID that names it on the audit line. The
// default session has no session segment.
func workloadID(w secret.Workload) string {
	id := "spiffe://brig.local/brig/profile/" + w.Profile
	if w.Session != "" {
		id += "/session/" + w.Session
	}
	return id
}

// mayForceRenew reports whether an upstream 401 may force a renewal of secret
// now, and records the attempt when it may.
func (h *Handler) mayForceRenew(secret string) bool {
	now := h.now()
	h.renewMu.Lock()
	defer h.renewMu.Unlock()
	if last, ok := h.forced[secret]; ok && now.Sub(last) < renewInterval {
		return false
	}
	h.forced[secret] = now
	return true
}

// budget is a count of bytes that callers take and give back, in all and per
// sandbox.
type budget struct {
	mu    sync.Mutex
	left  int64
	total int64
	held  map[string]int64
	// freed is closed, and replaced, each time bytes come back.
	freed chan struct{}
}

func newBudget(n int64) *budget {
	return &budget{left: n, total: n, held: map[string]int64{}, freed: make(chan struct{})}
}

// take takes n bytes for sandbox when n are left and the sandbox holds no
// more than share with them. Otherwise it returns a channel that is closed
// when bytes come back.
func (b *budget) take(sandbox string, n, share int64) (bool, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.left || b.held[sandbox]+n > share {
		return false, b.freed
	}
	b.left -= n
	b.held[sandbox] += n
	return true, nil
}

func (b *budget) give(sandbox string, n int64) {
	if n == 0 {
		return
	}
	b.mu.Lock()
	b.left += n
	if b.held[sandbox] -= n; b.held[sandbox] <= 0 {
		delete(b.held, sandbox)
	}
	close(b.freed)
	b.freed = make(chan struct{})
	b.mu.Unlock()
}

// share is what one sandbox may hold of the replay budget: the budget over
// the registered sandboxes, and never less than one whole body.
func (h *Handler) share() int64 {
	h.mu.RLock()
	n := int64(max(len(h.sandboxes), 1))
	h.mu.RUnlock()
	return max(h.replay.total/n, maxHeld)
}
