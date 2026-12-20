package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/broker"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/mcpproxy"
	"github.com/brig-sh/brig/internal/pointerkind"
)

// A grant is a credential that something on the host places with the broker
// for one route or one MCP server of one registered sandbox, in place of a
// secret of the store. The target's policy asks for it with
// credential.grant: required, and such a target resolves from a live grant
// and from nothing else.
//
// The value lives in this process's memory and nowhere else. Nothing in this
// file writes it: not to a file, the store, a log, the audit log, an error or
// an answer. A grant ends when it is revoked, when it expires, when another
// one replaces it, when its sandbox's registration is dropped or replaced,
// and when the broker stops. Ending a grant ends the requests that use it and
// closes the upstream connections opened for it.

// The kinds of a grant's target.
const (
	grantOfRoute = "route"
	grantOfMCP   = "mcp"
)

// Why a grant ended, as the audit line says it.
const (
	causeCall     = "call"     // the revoke call
	causeReplaced = "replaced" // another grant took its target
	causeSandbox  = "sandbox"  // its sandbox's registration was dropped or replaced
	causeStop     = "stop"     // the broker stopped
)

// maxGrantBody bounds the body of a grant. The value is at most
// injector.GrantMaxValue bytes, and JSON may spell each as six.
const maxGrantBody = 128 << 10

// grantDrain is how long the revoke call waits for the requests that used
// the grant to end, after their contexts ended and their connections were
// closed. It is a backstop under the client's own bound on a control call: a
// request that is still running then is said to be, instead of the call
// hanging or answering that everything ended.
const grantDrain = 5 * time.Second

// errGrantEnded is the dial of a grant that has ended.
var errGrantEnded = errors.New("the grant has ended")

// grantTarget is what a grant is for.
type grantTarget struct {
	kind    string // grantOfRoute or grantOfMCP
	sandbox string
	name    string // the route, or the MCP server
}

// attrs are the fields that name the target on an audit line, as the line of
// a route request and the line of an MCP call name theirs.
func (t grantTarget) attrs() []any {
	if t.kind == grantOfMCP {
		return []any{"sandbox", t.sandbox, "kind", mcpKind, "server", t.name}
	}
	return []any{"sandbox", t.sandbox, "route", t.name}
}

// grant is one live grant.
type grant struct {
	id     string
	target grantTarget
	// registration numbers the registration the grant was placed for: the
	// Handler's number of the sandbox's routes, or the number of its MCP
	// registration. A request that was authorized under another one does not
	// use the grant. The table drops a grant with its registration, but a
	// request can outlive its own: the guest holds its body back while the
	// sandbox is registered again and a grant is placed for the target of the
	// same name. That request still has the upstream of the old registration
	// in hand, and the new grant's value is not for it.
	registration uint64
	expires      time.Time
	// value is the credential. It is cleared once the last request that
	// holds it is done, so it is read only by a request counted in uses.
	value []byte
	// ctx is done when the grant ends, and the requests that use it end
	// with it.
	ctx    context.Context
	cancel context.CancelFunc
	// tr carries the grant's upstream requests, or is nil when the broker
	// runs on a transport it cannot clone.
	tr    *grantTransport
	timer *time.Timer
	// uses counts the requests that hold the grant. Nothing is added once
	// the grant is out of the table, so a wait that starts after that ends.
	uses sync.WaitGroup
	// drained is closed when uses reached zero after the grant ended.
	drained chan struct{}
}

// grantTable holds the live grants. Its lock is taken after s.mu when both
// are held, and never the other way.
type grantTable struct {
	now   func() time.Time
	audit func(msg string, args ...any)
	// routeBase and mcpBase are what the transport of a grant is cloned
	// from, per kind. Nil means the broker was handed a transport that is
	// not an *http.Transport, which a grant then uses as it is.
	routeBase, mcpBase *http.Transport
	shared             http.RoundTripper

	mu   sync.Mutex
	live map[grantTarget]*grant
}

// newGrantTable returns an empty table. transport is the broker's upstream
// transport, or nil for its own.
func newGrantTable(transport http.RoundTripper, now func() time.Time, audit func(msg string, args ...any)) *grantTable {
	t := &grantTable{now: now, audit: audit, live: map[grantTarget]*grant{}}
	switch base := transport.(type) {
	case nil:
		t.routeBase, t.mcpBase = broker.DefaultTransport(), mcpproxy.DefaultTransport()
	case *http.Transport:
		t.routeBase, t.mcpBase = base, base
	default:
		t.shared = transport
	}
	return t
}

// errGrantID is a grant id that is live for another target of the sandbox.
var errGrantID = errors.New("the grant id is in use")

// put makes a grant live for target, in place of the one that was, and
// returns that one for the caller to end. registration is the registration of
// the target it is placed for. The swap is one step under the lock: a request
// finds the old grant or the new one, never neither. An id that is live for
// another target of the same sandbox is refused, since the revoke call names
// a grant by its sandbox and id alone.
func (t *grantTable) put(target grantTarget, registration uint64, id string, value []byte,
	expires time.Time) (old *grant, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for other, g := range t.live {
		if other != target && other.sandbox == target.sandbox && g.id == id {
			return nil, errGrantID
		}
	}
	g := &grant{id: id, target: target, registration: registration, expires: expires, value: value,
		drained: make(chan struct{})}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	base := t.routeBase
	if target.kind == grantOfMCP {
		base = t.mcpBase
	}
	if base != nil {
		g.tr = newGrantTransport(base)
	}
	// The timer does at the expiry what a revoke does, with no call. A
	// request is refused from the expiry on by the clock, whether or not
	// the timer has run yet.
	g.timer = time.AfterFunc(expires.Sub(t.now()), func() { t.expire(g) })
	old = t.live[target]
	t.live[target] = g
	return old, nil
}

// use returns the live grant of target, counted as in use, for a request
// that was authorized under registration. With none it returns
// broker.ErrNoGrant. A grant past its expiry is not returned, and is ended
// here if its timer has not done so yet. A grant that was placed for another
// registration is not returned either, with broker.ErrGrantRegistration: it
// stays live for the requests of its own.
func (t *grantTable) use(target grantTarget, registration uint64) (*grant, error) {
	t.mu.Lock()
	g := t.live[target]
	if g == nil {
		t.mu.Unlock()
		return nil, broker.ErrNoGrant
	}
	if !t.now().Before(g.expires) {
		delete(t.live, target)
		t.mu.Unlock()
		t.end(g, "grant.expire", "")
		return nil, broker.ErrNoGrant
	}
	if g.registration != registration {
		t.mu.Unlock()
		return nil, broker.ErrGrantRegistration
	}
	g.uses.Add(1)
	t.mu.Unlock()
	return g, nil
}

// expire ends g at its expiry, unless something ended it first.
func (t *grantTable) expire(g *grant) {
	t.mu.Lock()
	if t.live[g.target] != g {
		t.mu.Unlock()
		return
	}
	delete(t.live, g.target)
	t.mu.Unlock()
	t.end(g, "grant.expire", "")
}

// take removes the grant id of sandbox from the table and returns it, or
// nil.
func (t *grantTable) take(sandbox, id string) *grant {
	t.mu.Lock()
	defer t.mu.Unlock()
	for target, g := range t.live {
		if target.sandbox == sandbox && g.id == id {
			delete(t.live, target)
			return g
		}
	}
	return nil
}

// drop ends every grant of sandbox of the kinds given, or of every sandbox
// when sandbox is "". It does not wait for their requests: the caller holds
// s.mu, and the requests end on their own once their contexts are done.
func (t *grantTable) drop(sandbox, cause string, kinds ...string) {
	t.mu.Lock()
	var gone []*grant
	for target, g := range t.live {
		if (sandbox == "" || target.sandbox == sandbox) && slices.Contains(kinds, target.kind) {
			delete(t.live, target)
			gone = append(gone, g)
		}
	}
	t.mu.Unlock()
	for _, g := range gone {
		t.end(g, "grant.revoke", cause)
	}
}

// end ends a grant that is out of the table: its timer stops, the requests
// that use it lose their context, and every upstream connection opened for it
// is closed, the ones in use included. The value is cleared when the last of
// those requests is done, and g.drained closes then. One audit line records
// it. An expiry is its own event; every other end is a revoke, with its
// cause.
func (t *grantTable) end(g *grant, event, cause string) {
	g.timer.Stop()
	g.cancel()
	if g.tr != nil {
		g.tr.close()
	}
	args := append(g.target.attrs(), "grant", g.id, "expires", g.expires.UTC().Format(time.RFC3339))
	if cause != "" {
		args = append(args, "cause", cause)
	}
	t.audit(event, args...)
	go func() {
		g.uses.Wait()
		clear(g.value)
		close(g.drained)
	}()
}

// list names the live grants per sandbox, sorted by id, without a value.
func (t *grantTable) list() map[string][]injector.GrantInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	var out map[string][]injector.GrantInfo
	for target, g := range t.live {
		// One past its expiry is not live, even before its timer has run.
		if !now.Before(g.expires) {
			continue
		}
		info := injector.GrantInfo{GrantID: g.id, ExpiresAt: g.expires.UTC()}
		if target.kind == grantOfMCP {
			info.MCP = target.name
		} else {
			info.Route = target.name
		}
		if out == nil {
			out = map[string][]injector.GrantInfo{}
		}
		out[target.sandbox] = append(out[target.sandbox], info)
	}
	for _, infos := range out {
		slices.SortFunc(infos, func(a, b injector.GrantInfo) int { return strings.Compare(a.GrantID, b.GrantID) })
	}
	return out
}

// Use is broker.Grants: the live grant of a route, for one request that was
// authorized under registration.
func (t *grantTable) Use(sandbox, route string, registration uint64) (*broker.GrantUse, error) {
	g, err := t.use(grantTarget{kind: grantOfRoute, sandbox: sandbox, name: route}, registration)
	if err != nil {
		return nil, err
	}
	use := &broker.GrantUse{ID: g.id, Value: g.value, Context: g.ctx, Done: sync.OnceFunc(g.uses.Done)}
	if g.tr != nil {
		use.Transport = g.tr.tr
	} else {
		use.Transport = t.shared
	}
	return use, nil
}

// grantTransport is the upstream transport of one grant. Every connection it
// dials is kept, so that the end of the grant closes them all: the idle
// ones, and the ones a request or a stream still holds.
type grantTransport struct {
	tr *http.Transport

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// newGrantTransport returns a transport with base's settings and no
// connection of its own yet. Nothing is shared with base's pool: a
// connection the credential went out on is one the grant can close.
func newGrantTransport(base *http.Transport) *grantTransport {
	gt := &grantTransport{tr: base.Clone(), conns: map[net.Conn]struct{}{}}
	dial := gt.tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	gt.tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := &grantConn{Conn: c, gt: gt}
		if !gt.keep(tc) {
			_ = c.Close()
			return nil, errGrantEnded
		}
		return tc, nil
	}
	// A base that dials TLS itself hands back the connection the transport
	// reads the handshake from, so that one is kept as it is and not
	// wrapped. The broker's own transports dial through DialContext.
	if dialTLS := gt.tr.DialTLSContext; dialTLS != nil {
		gt.tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialTLS(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if !gt.keep(c) {
				_ = c.Close()
				return nil, errGrantEnded
			}
			return c, nil
		}
	}
	return gt
}

// keep records c, or reports false when the grant has ended. A dial that
// finishes after the end must not leave a connection nobody closes.
func (gt *grantTransport) keep(c net.Conn) bool {
	gt.mu.Lock()
	defer gt.mu.Unlock()
	if gt.closed {
		return false
	}
	gt.conns[c] = struct{}{}
	return true
}

// close closes every connection of the grant, and refuses any dial after.
func (gt *grantTransport) close() {
	gt.mu.Lock()
	gt.closed = true
	conns := gt.conns
	gt.conns = nil
	gt.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
	gt.tr.CloseIdleConnections()
}

// grantConn is a connection of a grant that forgets itself when the
// transport closes it, so a grant that lives a day does not keep every
// connection it ever had.
type grantConn struct {
	net.Conn
	gt *grantTransport
}

func (c *grantConn) Close() error {
	c.gt.mu.Lock()
	delete(c.gt.conns, c)
	c.gt.mu.Unlock()
	return c.Conn.Close()
}

// grantBody is the body of a grant, as the control socket takes it. It is
// decoded apart from injector.GrantRequest so that a time that does not
// parse is refused in the broker's words, which never repeat the body.
type grantBody struct {
	GrantID   string `json:"grantId"`
	Value     string `json:"value"`
	ExpiresAt string `json:"expiresAt"`
}

// malformedGrant is the one refusal of a grant body that does not decode.
// The decoder's own error can quote the bytes around where it stopped, and
// those can be the value.
const malformedGrant = "malformed grant: the body is one JSON object with grantId, value and expiresAt, and nothing else"

// decodeGrant reads a grant body strictly: one object, the three fields, no
// other field and nothing after it.
func decodeGrant(w http.ResponseWriter, r *http.Request) (grantBody, bool) {
	var body grantBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGrantBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		http.Error(w, malformedGrant, http.StatusBadRequest)
		return grantBody{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		http.Error(w, malformedGrant, http.StatusBadRequest)
		return grantBody{}, false
	}
	return body, true
}

// checkGrantValue refuses a value the broker could not send as the
// credential it is. Each refusal names what is wrong and never the value.
func checkGrantValue(v string) error {
	switch {
	case v == "":
		return errors.New("the value of a grant is empty")
	case len(v) > injector.GrantMaxValue:
		return fmt.Errorf("the value of a grant is more than %d bytes", injector.GrantMaxValue)
	}
	// It goes out as one header value. A line break would end the header
	// and start one of the value's choosing, and net/http drops white space
	// at either end, so the upstream would get another value than the one
	// redacted from its answers.
	if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) ||
		strings.TrimSpace(v) != v {
		return errors.New("the value of a grant is one line, with no control character and no white space " +
			"at either end")
	}
	// A body whose value was not valid UTF-8 decodes with U+FFFD in place of
	// each such byte, raw or as an escaped lone surrogate, and the decoder
	// reports no error. Sending that would give the upstream a credential
	// nobody placed, with nothing to tell the caller why it was rejected. So
	// the character is refused, a literal one too.
	if strings.ContainsRune(v, utf8.RuneError) {
		return errors.New("the value of a grant is not valid UTF-8, or holds the replacement character U+FFFD")
	}
	// A document is a secret of the store with fields, or a pointer at a
	// login of the host, and a granted credential is neither: it is sent
	// whole. The request path finds a document behind a byte order mark or
	// another format character, through pointerkind.Trim, and refuses to send
	// it. So the look here is through the same trim: a value that hid its
	// document behind one would be placed and answered as active, and every
	// request on it would then fail with check=grant.value.
	if t := pointerkind.Trim([]byte(v)); len(t) > 0 && t[0] == '{' {
		return errors.New("the value of a grant is a JSON document, and a granted credential is one value " +
			"sent as it is")
	}
	return nil
}

// grantRoute places a grant for a route of a sandbox.
func (s *server) grantRoute(w http.ResponseWriter, r *http.Request) {
	s.placeGrant(w, r, grantTarget{kind: grantOfRoute, sandbox: r.PathValue("id"), name: r.PathValue("route")})
}

// grantMCP places a grant for an MCP server of a sandbox.
func (s *server) grantMCP(w http.ResponseWriter, r *http.Request) {
	s.placeGrant(w, r, grantTarget{kind: grantOfMCP, sandbox: r.PathValue("id"), name: r.PathValue("server")})
}

// placeGrant takes a grant for target. The registration is checked and the
// grant made live under s.mu, so a removal of the sandbox cannot land
// between the two: a grant placed for a registration that was just dropped
// would wait under its name for the next sandbox that takes it.
func (s *server) placeGrant(w http.ResponseWriter, r *http.Request, target grantTarget) {
	if err := broker.ValidID(target.sandbox); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := v1alpha1.CheckRouteName(target.name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body, ok := decodeGrant(w, r)
	if !ok {
		return
	}
	if err := injector.ValidGrantID(body.GrantID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := checkGrantValue(body.Value); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	expires, err := time.Parse(time.RFC3339, body.ExpiresAt)
	if err != nil {
		http.Error(w, "the expiresAt of a grant is not an RFC 3339 time", http.StatusBadRequest)
		return
	}
	now := s.clock()
	switch {
	case !expires.After(now):
		http.Error(w, fmt.Sprintf("the expiresAt of a grant, %s, is not after now, %s",
			expires.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)), http.StatusBadRequest)
		return
	case expires.After(now.Add(injector.GrantMaxTTL)):
		http.Error(w, fmt.Sprintf("the expiresAt of a grant, %s, is more than %s ahead",
			expires.UTC().Format(time.RFC3339), injector.GrantMaxTTL), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuseStopping(w) {
		return
	}
	// The registration is read under s.mu too, which every registration and
	// removal holds, so the grant is recorded for the one that was checked.
	registration, status, err := s.grantable(target)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	old, err := s.grants.put(target, registration, body.GrantID, []byte(body.Value), expires)
	if err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: grant %s is live for another target, and a grant id names one "+
			"grant of a sandbox; revoke it first, or pick another id", target.sandbox, body.GrantID),
			http.StatusConflict)
		return
	}
	s.auditLog.Info("grant", append(target.attrs(), "grant", body.GrantID,
		"expires", expires.UTC().Format(time.RFC3339))...)
	if old != nil {
		// The new grant is live already, so the target was never without
		// one. The old one ends as a revoke ends it: its requests in flight
		// stop, and its connections close.
		s.grants.end(old, "grant.revoke", causeReplaced)
	}
	reply(w, injector.GrantResponse{GrantID: body.GrantID, State: injector.GrantActive, ExpiresAt: expires.UTC()})
}

// grantable reports whether target is one a grant can be placed for: a
// registered sandbox, a route or MCP server it has, and a policy that asks
// for a grant there. It returns the number of the registration the grant
// would be for: the Handler's for a route, and the MCP registration's for an
// MCP server. Its error is the refusal, with its status. s.mu is held.
func (s *server) grantable(target grantTarget) (registration uint64, status int, err error) {
	if target.kind == grantOfMCP {
		reg, ok := s.serviceRegs[mcpKind][target.sandbox]
		if !ok {
			return 0, http.StatusNotFound, errors.New(injector.NotRegisteredMessage(mcpKind, target.sandbox))
		}
		data := reg.data.(mcpServers)
		srv, ok := data.servers[target.name]
		if !ok {
			return 0, http.StatusNotFound, fmt.Errorf("sandbox %s has no mcp server %s", target.sandbox, target.name)
		}
		if !srv.server.Credential.Granted() {
			return 0, http.StatusConflict, fmt.Errorf("mcp server %s of sandbox %s takes no granted credential: "+
				"its policy does not set credential.grant: required", target.name, target.sandbox)
		}
		return data.registration, 0, nil
	}
	routes, ok := s.grantRoutes[target.sandbox]
	// The Handler serves the sandbox whenever s.sandboxes names it, and
	// only s.mu changes either. A sandbox it does not serve takes no grant.
	registration, served := s.handler.Registration(target.sandbox)
	if _, registered := s.sandboxes[target.sandbox]; !registered || !ok || !served {
		return 0, http.StatusNotFound, fmt.Errorf("sandbox %s is not registered", target.sandbox)
	}
	required, ok := routes[target.name]
	if !ok {
		return 0, http.StatusNotFound, fmt.Errorf("sandbox %s has no route %s", target.sandbox, target.name)
	}
	if !required {
		return 0, http.StatusConflict, fmt.Errorf("route %s of sandbox %s takes no granted credential: "+
			"its policy does not set credential.grant: required", target.name, target.sandbox)
	}
	return registration, 0, nil
}

// revokeGrant ends the grant the path names, whichever target it is for,
// and answers once the requests that used it have ended and its upstream
// connections are closed.
func (s *server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	id, grantID := r.PathValue("id"), r.PathValue("grant")
	if err := broker.ValidID(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := injector.ValidGrantID(grantID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	g := s.grants.take(id, grantID)
	if g == nil {
		http.Error(w, fmt.Sprintf("sandbox %s has no grant %s", id, grantID), http.StatusNotFound)
		return
	}
	s.grants.end(g, "grant.revoke", causeCall)
	select {
	case <-g.drained:
	case <-time.After(grantDrain):
		// The grant is gone and no new request finds it. What the answer
		// cannot say is that every request that used it has ended.
		http.Error(w, fmt.Sprintf("sandbox %s: grant %s is revoked and its upstream connections are closed, but a "+
			"request that used it had not ended after %s", id, grantID, grantDrain), http.StatusGatewayTimeout)
		return
	}
	reply(w, injector.UngrantResponse{State: injector.GrantRevoked})
}

// setGrantRoutes records which routes of sandbox id take a granted
// credential, for placeGrant to check a target against. s.mu is held.
func (s *server) setGrantRoutes(id string, routes []broker.Route) {
	names := make(map[string]bool, len(routes))
	for _, rt := range routes {
		names[rt.Route.Name] = rt.Route.Credential.Granted()
	}
	s.grantRoutes[id] = names
}

// mcpGrant returns the grant of an MCP server for one call that was
// authorized under the MCP registration numbered registration, and what ends
// the call's hold on it. Its error is the table's: broker.ErrNoGrant when
// none is live, and broker.ErrGrantRegistration when the live one was placed
// for another registration.
func (s *server) mcpGrant(id, server string, registration uint64) (*grant, func(), error) {
	g, err := s.grants.use(grantTarget{kind: grantOfMCP, sandbox: id, name: server}, registration)
	if err != nil {
		return nil, nil, err
	}
	return g, sync.OnceFunc(g.uses.Done), nil
}

// proxyGrant is g as the MCP proxy takes it.
func (t *grantTable) proxyGrant(g *grant) *mcpproxy.Grant {
	out := &mcpproxy.Grant{ID: g.id, Value: g.value, Transport: t.shared}
	if g.tr != nil {
		out.Transport = g.tr.tr
	}
	return out
}
