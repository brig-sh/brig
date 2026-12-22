package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/broker"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/mcpproxy"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/secret"
)

// The MCP servers are the guest service of kind mcp, served at
// brig.internal/<sandbox>/mcp/<server>. The registry in services.go checks
// where a request arrived and its token, with a key of MCP's own, so a route
// token is refused here and an MCP token on a route. What is MCP's alone is
// below: the registration, the gate, the deadlines and the proxy.
const (
	mcpKind = "mcp"
	// mcpTokenType is the typ claim of an MCP token. A route checks for
	// brig-route, so an MCP token is refused there, and a route's here.
	mcpTokenType = "brig-mcp"
	// mcpLabel is the key-derivation label of an MCP token.
	mcpLabel = "brig-mcp"
)

// maxMCPPerSandbox bounds the MCP calls of one sandbox in flight at once.
// A slot is held while the answer streams, for as long as a tool runs, so
// there is no bound over all sandboxes: a few busy sandboxes would hold it
// and refuse every other. A call past the bound gets 503 at once and is not
// queued.
const maxMCPPerSandbox = 8

// mcpCallTimeout bounds one MCP call, the streamed answer included, so a
// tool that never finishes, or a guest that stops reading, cannot hold a
// slot and a broker goroutine for ever. A variable so a test can shorten it.
var mcpCallTimeout = 10 * time.Minute

// mcpReadTimeout bounds the read of one MCP request's body, which happens
// before a slot is taken: a guest that trickles its body must not hold a
// connection open for ever. A variable so a test can shorten it.
var mcpReadTimeout = 10 * time.Second

// beforeMCPRead runs as serveMCP starts to read a request's body. A test
// waits on it to know the request is past the token check.
var beforeMCPRead = func() {}

// mcpGate counts the MCP calls in flight per sandbox. It has no total.
type mcpGate struct {
	mu  sync.Mutex
	per map[string]int
}

// acquire takes a slot for sandbox id, and reports false at the bound.
func (g *mcpGate) acquire(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.per[id] >= maxMCPPerSandbox {
		return false
	}
	if g.per == nil {
		g.per = map[string]int{}
	}
	g.per[id]++
	return true
}

// release gives back a slot acquire took.
func (g *mcpGate) release(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.per[id] == 0 {
		return
	}
	if g.per[id]--; g.per[id] == 0 {
		delete(g.per, id)
	}
}

// mcpServers is the data of one sandbox's MCP registration.
type mcpServers struct {
	// workload is who the credentials are resolved for.
	workload secret.Workload
	// servers are the sandbox's servers, expanded, by name.
	servers map[string]mcpServer
	// registration numbers this registration among the MCP registrations the
	// broker was sent, from 1. It is not part of what sameMCP compares: the
	// same servers again keep the stored data, and so the number, as they
	// keep the tokens. A registration after a removal has another. A grant
	// records the number it was placed for, and a call that was authorized
	// under another one does not use it.
	registration uint64
}

// mcpServer is one registered MCP server. source is not part of its
// identity: brig asks the build for it on each run, sh and exec, and brigd
// never does, so the same servers can arrive with another source or none. A
// registration of the same servers with a source replaces the stored one in
// place, and one without keeps it, so neither revokes the running agent's
// token. source holds nil for a server with no source. sendSandboxName
// follows from the server's preset, so sameMCP need not compare it.
//
// supplied is what the registration that carried the stored source said of
// the server: the injector.MCPSupplied of a server of a supplied set, or nil
// for a server of the person's. It says whose credential source holds, which
// the source alone does not: its arguments mean nothing to the broker. It is
// stored with source and read by keepMCP, both under s.mu. On the data of a
// registration that is being judged, it is what that registration names.
type mcpServer struct {
	server          v1alpha1.MCPServer
	source          *atomic.Pointer[mcpproxy.Source]
	supplied        *atomic.Pointer[injector.MCPSupplied]
	sendSandboxName bool
}

// sameMCP reports whether two registrations name the same workload and the
// same servers, whatever their sources.
func sameMCP(prev, next any) bool {
	p, n := prev.(mcpServers), next.(mcpServers)
	if p.workload != n.workload || len(p.servers) != len(n.servers) {
		return false
	}
	for name, ps := range p.servers {
		ns, ok := n.servers[name]
		if !ok || !reflect.DeepEqual(ps.server, ns.server) {
			return false
		}
	}
	return true
}

// foreignSourceError refuses a registration that would keep a credential
// source that is not its own. See keepMCP.
type foreignSourceError struct{ server, want, held string }

func (e foreignSourceError) Error() string {
	return fmt.Sprintf("mcp %s: the registration names it a server of %s and carries no credential source, and "+
		"the source held for it is of %s", e.server, e.want, e.held)
}

// suppliedBy names whose credential source a server's is, for a refusal:
// the supplied set by the deployment it signs in at, or a policy of the
// person's. A deployment comes from the control socket and is quoted, so it
// cannot make the refusal read as something else.
func suppliedBy(sup *injector.MCPSupplied) string {
	switch {
	case sup == nil:
		return "a policy on this host"
	case sup.Deployment == "":
		return "a supplied policy that names no deployment"
	}
	return fmt.Sprintf("a supplied policy that signs in at %q", sup.Deployment)
}

// keepMCP refuses a registration sameMCP accepted that would keep, for a
// server of a supplied set, a credential source that is not that set's own.
//
// brig registers the servers of a supplied set with no source when the
// deployment that names their address does not answer, so that the source
// held, and the token of the agent already running, outlive the outage. But
// sameMCP compares servers, not sources, and the source held can be another
// one for the same server: the person's own nofire server at the deployment
// brig login uses, registered before the set named the preset, or the set's
// own from a deployment the host was enrolled with before. Kept, it would
// answer for the set's server with a credential of another deployment until
// a run reached the set's own.
//
// So a registration that names a supplied set for a server and carries no
// source keeps the source held only when that source was registered for the
// same: a supplied set that signs in at the same deployment. A registration
// that names no set keeps the source held as it always did, which is how
// brigd registers. One that carries a source replaces the one held, and has
// nothing to keep. s.mu is held.
func keepMCP(prev, next any) error {
	p, n := prev.(mcpServers), next.(mcpServers)
	for name, ns := range n.servers {
		want := ns.supplied.Load()
		held := p.servers[name]
		// A server with no source held is served with the secret it names,
		// and sameMCP found the two servers equal, the secret included.
		if want == nil || ns.source.Load() != nil || held.source.Load() == nil {
			continue
		}
		if by := held.supplied.Load(); by == nil || *by != *want {
			return foreignSourceError{server: name, want: suppliedBy(want), held: suppliedBy(by)}
		}
	}
	return nil
}

// updateMCP takes into prev each source next carries, with what next says of
// whose it is, for a registration sameMCP accepted and keepMCP did not
// refuse, and drops the cached token of a source no registration uses any
// more. s.mu is held.
func (s *server) updateMCP(prev, next any) {
	p, n := prev.(mcpServers), next.(mcpServers)
	var replaced []mcpproxy.Source
	for name, ns := range n.servers {
		src := ns.source.Load()
		if src == nil {
			continue
		}
		p.servers[name].supplied.Store(ns.supplied.Load())
		if old := p.servers[name].source.Swap(src); old != nil {
			replaced = append(replaced, *old)
		}
	}
	s.forgetUnusedSources(replaced)
}

// freshMCP refuses a first registration with a preset server that has
// neither a credential nor a source: every call to it would fail. A
// registration of servers already registered may leave the source out, as
// brigd's does, and keeps the stored one.
func freshMCP(next any) error {
	for _, sv := range next.(mcpServers).servers {
		if sv.server.Credential == nil && sv.source.Load() == nil && sv.server.Preset != "" {
			return fmt.Errorf("mcp %s: the server names no credential and the registration carries no "+
				"credential source", sv.server.Name)
		}
	}
	return nil
}

// droppedMCP drops the cached token of each source of a dropped
// registration that no other registration uses, so a removed or revoked
// sandbox leaves no token behind. s.mu is held.
func (s *server) droppedMCP(data any) {
	// The grants placed for its servers go with the registration, as the
	// grants of a route go with the routes.
	s.grants.drop(data.(mcpServers).workload.Sandbox, causeSandbox, grantOfMCP)
	var srcs []mcpproxy.Source
	for _, sv := range data.(mcpServers).servers {
		if src := sv.source.Load(); src != nil {
			srcs = append(srcs, *src)
		}
	}
	s.forgetUnusedSources(srcs)
}

// forgetUnusedSources drops the cached token and the pinned helper of each of
// srcs that no registered MCP server uses. s.mu is held.
func (s *server) forgetUnusedSources(srcs []mcpproxy.Source) {
	if len(srcs) == 0 {
		return
	}
	used := map[string]bool{}
	for _, reg := range s.serviceRegs[mcpKind] {
		for _, sv := range reg.data.(mcpServers).servers {
			if src := sv.source.Load(); src != nil {
				used[sourceKey(*src)] = true
			}
		}
	}
	for _, src := range srcs {
		if !used[sourceKey(src)] {
			s.helperTokens.forget(src)
			s.helperTokens.unpin(src)
		}
	}
}

// mcpService is the guest service of the MCP servers, signing with hostKey,
// the MCP key.
func (s *server) mcpService(hostKey []byte) *guestService {
	return &guestService{
		kind:      mcpKind,
		label:     mcpLabel,
		tokenType: mcpTokenType,
		hostKey:   hostKey,
		same:      sameMCP,
		keeps:     keepMCP,
		update:    s.updateMCP,
		fresh:     freshMCP,
		dropped:   s.droppedMCP,
		serve:     s.serveMCP,
		// A probe of another sandbox, a request off brig.internal and a bad
		// or replayed token each leave a line, as a refusal of serveMCP does.
		refused: func(arrived, id, rest, check string, status int) {
			s.writeMCPAudit(arrived, id, rest, check, status)
		},
	}
}

// newMCPProxy is the proxy of every MCP server of the broker. transport is
// the test's upstream, or nil for the proxy's own. The proxy never follows a
// redirect: it sends one round trip, and a redirect would carry the
// credential to wherever the upstream named.
//
// The transport has no ResponseHeaderTimeout, as for routes: a tools/call
// answered as application/json sends its headers only when the tool is done.
// mcpCallTimeout bounds a stalled upstream instead.
func (s *server) newMCPProxy(transport http.RoundTripper) *mcpproxy.Proxy {
	if transport == nil {
		transport = mcpproxy.DefaultTransport()
	}
	return &mcpproxy.Proxy{
		Credentials:  s.creds,
		SourceTokens: s.helperTokens,
		Transport:    transport,
		Audit:        s.writeMCPRecord,
		// The guest is told the server is unreachable or its credential
		// failed, and the reason, which can name host addresses or a host
		// secret, goes to the broker log alone.
		Log: func(server string, err error) {
			s.logger.Printf("mcp server %s: %v", clip(server, maxAuditServer), err)
		},
	}
}

// expandRegistered expands a server a registration carries. brig sends it
// expanded, and a preset server then carries the preset's url and inject,
// which ExpandMCP refuses as the policy's own. They are dropped and the
// preset applied again; a url or inject that is not the preset's is refused,
// so a registration cannot send a preset's credential anywhere else.
func expandRegistered(s v1alpha1.MCPServer) (v1alpha1.MCPServer, error) {
	if s.Preset == "" {
		return policy.ExpandMCP(s)
	}
	bare := *s.DeepCopy()
	bare.URL, bare.Inject = "", nil
	e, err := policy.ExpandMCP(bare)
	if err != nil {
		return v1alpha1.MCPServer{}, err
	}
	if (s.URL != "" && s.URL != e.URL) || (s.Inject != nil && !reflect.DeepEqual(s.Inject, e.Inject)) {
		return v1alpha1.MCPServer{}, fmt.Errorf("mcp %s: the %s preset sets url and inject, and the registration "+
			"names others", s.Name, s.Preset)
	}
	return e, nil
}

// addMCP registers the MCP servers of a sandbox. Each server is expanded
// again here, as routes are: the broker does not rely on brig's policy
// check.
func (s *server) addMCP(w http.ResponseWriter, r *http.Request) {
	var req injector.MCPSandbox
	if !decode(w, r, &req) {
		return
	}
	if err := broker.ValidID(req.ID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Refused before anything is checked or registered, as a route
	// registration is.
	if s.refuseOtherStore(w, r) {
		return
	}
	internal, err := brigInternalAddr(req.BrigInternal)
	if err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
		return
	}
	// The loopback port names no sandbox and the link-local address is
	// clear text, so MCP is served on brig.internal or not at all.
	if !internal.IsValid() {
		http.Error(w, fmt.Sprintf("sandbox %s: mcp servers are served on brig.internal alone, and the sandbox "+
			"does not reach it", req.ID), http.StatusBadRequest)
		return
	}
	if len(req.Servers) == 0 {
		http.Error(w, fmt.Sprintf("sandbox %s: no mcp servers to register", req.ID), http.StatusBadRequest)
		return
	}
	servers := map[string]mcpServer{}
	var sources []mcpproxy.Source
	// copies are the private copies of the helper, one per source, which
	// are pinned once the registration succeeds and removed if it fails.
	var copies []string
	defer func() { s.helperTokens.release(copies) }()
	for _, sv := range req.Servers {
		e, err := expandRegistered(sv.Server)
		if err != nil {
			http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
			return
		}
		if _, dup := servers[e.Name]; dup {
			http.Error(w, fmt.Sprintf("sandbox %s: mcp server %s is registered twice", req.ID, e.Name),
				http.StatusBadRequest)
			return
		}
		// The preset is checked on the expanded server, so the supplied token
		// goes to the source's URL alone, never to one a policy wrote.
		source := new(atomic.Pointer[mcpproxy.Source])
		if src := sv.Source; src != nil {
			// A server whose credential is granted takes it from the grant
			// alone. A source beside it would be a second credential for the
			// same server, from the build and not from whoever grants.
			if e.Credential.Granted() {
				http.Error(w, fmt.Sprintf("sandbox %s: mcp %s: the server's credential is granted at run time "+
					"(credential.grant), and the registration carries a credential source for it", req.ID, e.Name),
					http.StatusBadRequest)
				return
			}
			if flags := s.nodeFlags(); flags != "" {
				// A node broker runs no brig of the host's: the helper would
				// run with the node daemon's environment.
				http.Error(w, fmt.Sprintf("sandbox %s: mcp %s: a broker started with %s does not take a "+
					"credential source", req.ID, e.Name, flags), http.StatusBadRequest)
				return
			}
			helperCopy, err := checkMCPSource(e, src, s.helperTokens.copyHelper)
			if err != nil {
				http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
				return
			}
			copies = append(copies, helperCopy)
			source.Store(&mcpproxy.Source{URL: src.URL, Args: slices.Clone(src.Args)})
			sources = append(sources, *source.Load())
		}
		// Copied, so the registration holds nothing of the request.
		supplied := new(atomic.Pointer[injector.MCPSupplied])
		if sup := sv.Supplied; sup != nil {
			supplied.Store(&injector.MCPSupplied{Deployment: sup.Deployment})
		}
		// sendSandboxName is read from the preset the broker expanded, not
		// from the registration, so neither brig nor a policy turns it on.
		servers[e.Name] = mcpServer{server: e, source: source, supplied: supplied,
			sendSandboxName: policy.MCPPresetSendsSandboxName(e.Preset)}
	}
	// The number is drawn for every registration that is sent. One the
	// registry refuses, or takes as the same servers again, leaves its number
	// unused.
	data := mcpServers{workload: secret.Workload{Sandbox: req.ID, Profile: req.Profile}, servers: servers,
		registration: s.mcpRegistrations.Add(1)}
	resp, status, err := s.registerService(mcpKind, req.ID, internal, data)
	if err != nil {
		serviceRefusal(w, err, status)
		return
	}
	// A registration that carries a source runs the copy of the helper it
	// verified, and asks it anew, so a token cached before the person's
	// credential changed is not handed out.
	for i, src := range sources {
		s.helperTokens.pin(src, copies[i])
		s.helperTokens.forget(src)
	}
	reply(w, resp)
}

// mintMCP returns an MCP token for a sandbox registered for MCP servers.
func (s *server) mintMCP(w http.ResponseWriter, r *http.Request) {
	var req injector.MCPMintRequest
	if !decode(w, r, &req) {
		return
	}
	if err := broker.ValidID(req.Sandbox); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.refuseStopping(w) {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	token, err := s.mintService(mcpKind, req.Sandbox, req.Session, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		serviceRefusal(w, err, http.StatusNotFound)
		return
	}
	reply(w, injector.MintResponse{Token: token})
}

// serviceRefusal answers a refused registration or mint with status. A
// revoked sandbox is a 403 with the revoked refusal header, so brig names
// the revocation as it does for a refused registration of routes. A
// registration keepMCP refused carries the mcp-source header on its 409, so
// brig can tell the person why a server left a running sandbox, where any
// other 409 is a set of servers that changed.
func serviceRefusal(w http.ResponseWriter, err error, status int) {
	var rev revokedError
	if errors.As(err, &rev) {
		w.Header().Set(injector.RefusalHeader, injector.RefusalRevoked)
		status = http.StatusForbidden
	}
	if errors.As(err, new(foreignSourceError)) {
		w.Header().Set(injector.RefusalHeader, injector.RefusalMCPSource)
	}
	http.Error(w, err.Error(), status)
}

// The bounds of the guest's words on an MCP audit line.
const (
	maxAuditServer    = 64
	maxAuditPath      = 64
	maxAuditRPCMethod = 64
	maxAuditTool      = 64
)

// clip cuts s to n bytes.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// serveMCP serves the MCP server name of sandbox id, whose request has
// passed the registry's checks: it arrived on the sandbox's own socket over
// brig.internal, and carries an MCP token of the sandbox. data is the
// sandbox's mcpServers. The proxy answers it, and writes its own audit line.
//
// Nothing here recovers a panic: the proxy aborts a stream it can no longer
// judge with http.ErrAbortHandler, and net/http must see it to break the
// guest's connection rather than end the stream cleanly.
func (s *server) serveMCP(w http.ResponseWriter, r *http.Request, id, session, name string, data any) {
	start := time.Now()
	reg := data.(mcpServers)
	refuse := func(check string, status int) {
		s.writeMCPAudit(id, id, name, check, status, slog.Duration("dur", time.Since(start)))
	}
	// The name is looked up after the token, so a guest without one cannot
	// learn which servers the sandbox has. Everything under /<id>/mcp/ is
	// MCP's, so a name with a slash is an unknown server.
	srv, ok := reg.servers[name]
	if !ok {
		http.NotFound(w, r)
		refuse("server", http.StatusNotFound)
		return
	}
	// The body is read before a slot is taken, under mcpReadTimeout, so a
	// guest that trickles its body holds no slot; the deadline is cleared
	// after a read within the bound, so the next request on a kept-alive
	// connection, and a long upstream answer, are not cut by it. One byte
	// past the bound lets the proxy answer 413.
	beforeMCPRead()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(mcpReadTimeout))
	body, err := io.ReadAll(io.LimitReader(r.Body, mcpproxy.MaxRequest+1))
	if err != nil {
		// The deadline stays: the server would otherwise wait on the rest
		// of the body before it sends this answer.
		http.Error(w, "cannot read request", http.StatusBadRequest)
		refuse("read", http.StatusBadRequest)
		return
	}
	if len(body) <= mcpproxy.MaxRequest {
		_ = rc.SetReadDeadline(time.Time{})
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	// The slot is held while the proxy streams the answer, and given back as
	// an aborted stream unwinds.
	if !s.mcpGate.acquire(id) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many mcp requests at once; retry", http.StatusServiceUnavailable)
		refuse("busy", http.StatusServiceUnavailable)
		return
	}
	defer s.mcpGate.release(id)
	target := mcpproxy.Target{Server: srv.server, Source: srv.source.Load(),
		SendSandboxName: srv.sendSandboxName}
	// A server with a granted credential is served from a live grant and from
	// nothing else. The grant is taken after the body is read and the slot is
	// held, so a guest that trickles its body does not hold a grant that a
	// revoke then waits for.
	//
	// The grant is asked for under the registration this call was authorized
	// under. The body read above is the guest's to stretch, and the MCP
	// servers can be removed and registered again meanwhile, with another url
	// under the same name and a grant placed for it. This call still has the
	// server of the old registration in srv, so that grant is not its grant.
	// The end of the old registration also ends the call's context, and a
	// transport that honours a context sends nothing for it. The check does
	// not rest on that: the value never leaves the table for such a call, and
	// the call gets an answer and an audit line instead of a cut connection.
	var g *grant
	if srv.server.Credential.Granted() {
		var done func()
		g, done, err = s.mcpGrant(id, name, reg.registration)
		if errors.Is(err, broker.ErrGrantRegistration) {
			http.Error(w, "brig broker: the credential granted to mcp server "+name+" was placed for another "+
				"registration of the sandbox than the one this call was sent under", http.StatusForbidden)
			refuse("grant.registration", http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, "brig broker: mcp server "+name+" takes a credential granted at run time, and none is "+
				"granted to it now", http.StatusForbidden)
			refuse("grant.missing", http.StatusForbidden)
			return
		}
		defer done()
		target.Grant, target.Source = s.grants.proxyGrant(g), nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), mcpCallTimeout)
	defer cancel()
	if g != nil {
		// The end of the grant ends the call: the upstream request loses
		// its context, and a write to a guest that stopped reading is cut.
		over := broker.EndWithGrant(g.ctx, w, cancel)
		defer over()
	}
	// The context stops the upstream, and not a write to a guest that
	// stopped reading: once the socket is full that write blocks until the
	// guest closes. The write deadline cuts it at the same time, and
	// guestConn keeps the close that follows from blocking on the same
	// socket. Its error is ignored, as for the read deadline: the
	// brig.internal server's connections support it.
	_ = rc.SetWriteDeadline(time.Now().Add(mcpCallTimeout))
	// A revoke ends the request's context, which stops the upstream but not
	// a write already blocked on a guest that stopped reading. With routes
	// holding the divert socket, nothing else closes the connection, so the
	// call would keep its slot until the deadline. The deadline is moved to
	// now when the context ends, which cuts the write at once.
	stop := context.AfterFunc(r.Context(), func() { _ = rc.SetWriteDeadline(time.Now()) })
	defer stop()
	// The session comes from the verified token, so the credential is
	// resolved for it, as a route of that session resolves.
	wl := reg.workload
	wl.Session = session
	target.Sandbox = wl
	s.mcpProxy.Serve(w, r.WithContext(ctx), target)
}

// writeMCPAudit writes the line of one MCP request refused before the proxy.
// sandbox is the sandbox whose socket it arrived on, or "", and id the one
// its path names, clipped: the path comes from the guest. server is the name
// the path gave, clipped, and check names why it was refused: upgrade,
// arrival, sandbox or token by the registry, server, read or busy here. The
// token and the body are never on it.
func (s *server) writeMCPAudit(sandbox, id, server, check string, status int, extra ...slog.Attr) {
	attrs := []slog.Attr{slog.String("sandbox", sandbox), slog.String("path", clip(id, maxAuditPath)),
		slog.String("kind", mcpKind), slog.String("server", clip(server, maxAuditServer)),
		slog.Int("status", status)}
	attrs = append(attrs, extra...)
	attrs = append(attrs, slog.String("check", check))
	s.auditLog.LogAttrs(context.Background(), slog.LevelInfo, "broker", attrs...)
}

// writeMCPRecord writes the line of one exchange the proxy answered. It
// never holds arguments, results, header values or the credential.
//
// The method and the tool come from the guest, and the server from the
// policy. The text handler quotes any value with a space, a quote, an equals
// sign or a control character, so none of them can end the line or add a
// field to it; each is clipped, so none can grow it.
func (s *server) writeMCPRecord(rec mcpproxy.Record) {
	attrs := []slog.Attr{slog.String("sandbox", rec.Sandbox), slog.String("path", clip(rec.Sandbox, maxAuditPath)),
		slog.String("kind", mcpKind), slog.String("server", clip(rec.Server, maxAuditServer)),
		slog.String("method", clip(rec.Method, maxAuditRPCMethod))}
	if rec.Tool != "" {
		attrs = append(attrs, slog.String("tool", clip(rec.Tool, maxAuditTool)))
	}
	attrs = append(attrs, slog.String("verdict", string(rec.Verdict)), slog.Int("status", rec.Status),
		slog.Duration("dur", rec.Duration))
	// The id of the grant the call used, as on the line of a route request.
	if rec.Grant != "" {
		attrs = append(attrs, slog.String("grant", rec.Grant))
	}
	s.auditLog.LogAttrs(context.Background(), slog.LevelInfo, "broker", attrs...)
}
