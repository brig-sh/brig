package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/broker"
	"github.com/brig-sh/brig/internal/gcpcred"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/mcpproxy"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/renew"
	"github.com/brig-sh/brig/internal/routemode"
	"github.com/brig-sh/brig/internal/secret"
)

// The bounds the broker sets on what a guest can hold open. A request header
// that takes longer than readHeaderTimeout, or a connection idle longer than
// idleTimeout, is closed. The upstream response has no such bound: a model
// can take minutes before the first byte of an event stream.
const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 90 * time.Second
	// maxHeaderBytes bounds the request line and the headers. A larger one
	// is answered 431 by the server, before the handler or the audit log.
	maxHeaderBytes = 16 << 10
	// maxLog is the size at which the audit log and the broker log are
	// rotated. One previous file is kept, so each takes at most twice this.
	maxLog = 64 << 20
	// sockaddrUnMax is what a unix socket path fits in on macOS, counting
	// the trailing NUL.
	sockaddrUnMax = 103
	// maxConns bounds the connections open at once on the route port. A
	// loopback connection names no sandbox until its request is read, so
	// the bound is for the host, not per sandbox.
	maxConns = 256
	// maxControlBody bounds a control request. The largest is a sandbox
	// with its routes.
	maxControlBody = 1 << 20
)

// errAlreadyRunning is a broker started while another holds the lock.
var errAlreadyRunning = errors.New("another broker is running")

// serverConfig is what a server is built from. Tests replace the store, the
// upstream transport and the lifecycles.
type serverConfig struct {
	dir string
	// openStore opens brig's secret store, the keychain on macOS.
	openStore func() (secret.Store, error)
	// secretDir, when set, is a directory with one file per secret, and the
	// broker reads its credentials from it instead of from openStore. It is
	// the mounted Secret of a broker on a Kubernetes node. The directory is
	// read-only, and a directory that does not open stops the broker.
	secretDir string
	// listen, when set, is the host:port the routes are served on, with
	// TLS, instead of the loopback port. It is the address a pod of a
	// Kubernetes node reaches the broker at. No port file is read or
	// written, and the divert sockets keep working beside it.
	listen string
	// transport carries the upstream requests. nil is the broker's own,
	// with the system roots.
	transport http.RoundTripper
	// renewerFor returns the Renewer of a lifecycle. nil is lifecycleRenewer.
	renewerFor func(v1alpha1.Lifecycle) (secret.Renewer, error)
	// logTo takes the broker's own lines. nil is broker.log, rotated at
	// logMax.
	logTo io.Writer
	// logMax is the size at which the logs rotate. Zero is maxLog.
	logMax int64
	// resolve resolves a host name for a divert handler. nil is the host's
	// resolver.
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// dial dials an address from the host for a divert handler. nil dials
	// TCP.
	dial func(ctx context.Context, addr string) (net.Conn, error)
	// awsBin is the aws binary the routes that vend run. "" looks up aws on
	// PATH.
	awsBin string
	// gcloudBin is the gcloud binary that mints the token of a gcp route
	// whose secret is a pointer. "" looks up gcloud on PATH.
	gcloudBin string
	// tokenInfoURL is where the minter asks how long a token lives. "" is
	// Google's tokeninfo; tests point it at a local server.
	tokenInfoURL string
	// now is the clock of the session tokens and the route deadlines, of the
	// vended credentials and of the cache of minted tokens. nil is time.Now.
	// A minted token's expiry comes from the host's clock, not from now.
	now func() time.Time
	// loopbackAddresses lets a test register a sandbox with a loopback
	// address, because a test can dial from no other. run never sets it. See
	// canonicalAddr.
	loopbackAddresses bool
	// helper returns the checked path of the credential helper. nil is
	// findHelper, the brig beside the broker's executable; tests point it at
	// a temporary directory.
	helper func() (string, error)
}

// lifecycleRenewer returns the Renewer that keeps a credential of lifecycle
// l current.
func lifecycleRenewer(l v1alpha1.Lifecycle) (secret.Renewer, error) {
	switch l {
	case v1alpha1.LifecycleAnthropicOAuth:
		return renew.AnthropicOAuth{}, nil
	}
	return nil, fmt.Errorf("lifecycle %q is not one this broker runs", l)
}

// server is one broker: the route handler on the loopback port and the
// control API on the unix socket.
type server struct {
	cfg     serverConfig
	handler *broker.Handler
	creds   *credentials
	ca      *authority
	lock    *os.File
	audit   *rotatingFile
	// auditLog writes the audit lines of the handler and of the divert
	// sockets.
	auditLog *slog.Logger
	log      *rotatingFile
	// logger writes the broker's own lines, to log or to cfg.logTo.
	logger  *log.Logger
	routes  net.Listener
	control net.Listener
	// aws vends the credentials of the aws routes.
	aws *awsVendor
	// gcp mints the tokens of the gcp routes whose secret is a gcloud
	// pointer.
	gcp *gcpMinter
	// internal takes the brig.internal connections of every divert socket,
	// through TLS, and the link-local ones in plain HTTP, for the route
	// server that serves them.
	internal *connListener
	// port is the loopback port of the routes, or 0 when they are served on
	// cfg.listen.
	port int
	// storeErr is why brig's secret store did not open at start.
	storeErr error

	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, addr string) (net.Conn, error)

	mu        sync.Mutex
	sandboxes map[string]string // id -> the registration, as canonical JSON
	// diverts are the divert sockets, by sandbox id.
	diverts map[string]*divertSandbox
	// addrs are the registered addresses of the sandboxes, by sandbox id,
	// and byAddr is the same map the other way. A request on the address
	// listener is bound to the sandbox registered with its peer IP.
	addrs  map[string]string
	byAddr map[string]string
	// uids are the pod UIDs of the sandboxes registered with an address and
	// a UID, by sandbox id.
	uids map[string]string
	// vends are the routes that vend of each sandbox, by sandbox id and
	// route name, as the last registration checked them.
	vends map[string]map[string]vendRoute
	// revoked are the sandboxes whose broker access is revoked, by id, as
	// revoked.json records them. A registration of one is refused.
	revoked map[string]injector.Revocation
	// routeEnds is when the routes that end do so, by sandbox id, as
	// routeends.json records it. See routeends.go.
	routeEnds map[string]map[routeKey]injector.RouteEnd
	stopping  bool
	stop      chan struct{}

	// services are the guest services the broker serves, by kind, and
	// serviceRegs their registrations, by kind and sandbox id, under mu.
	// See services.go.
	services    map[string]*guestService
	serviceRegs map[string]map[string]*serviceReg

	// mcpProxy forwards the requests of every sandbox's MCP servers, and
	// mcpGate bounds the MCP calls in flight per sandbox. See mcp.go.
	mcpProxy *mcpproxy.Proxy
	mcpGate  mcpGate
	// mcpRegistrations numbers the MCP registrations. See
	// mcpServers.registration.
	mcpRegistrations atomic.Uint64
	// helperTokens gets the token of a server with a credential source from
	// the helper, and caches it. See mcpsource.go.
	helperTokens *helperTokens

	// secretStore is the secret store settings the broker was started with,
	// read once, as the store is opened once. The status carries them, so
	// brig refuses this broker to a run that chose another store.
	secretStore map[string]string

	// grants holds the credentials placed for the targets with
	// credential.grant: required, in memory alone, and grantRoutes says, per
	// sandbox id and route name, whether the route takes one, under mu. See
	// grants.go.
	grants      *grantTable
	grantRoutes map[string]map[string]bool
}

// newServer takes the lock, the keys and both listeners. It returns
// errAlreadyRunning when another broker serves dir.
func newServer(cfg serverConfig) (_ *server, err error) {
	if err := os.MkdirAll(cfg.dir, 0o700); err != nil {
		return nil, err
	}
	if err := injector.CheckDir(cfg.dir); err != nil {
		return nil, err
	}
	s := &server{cfg: cfg, sandboxes: map[string]string{}, diverts: map[string]*divertSandbox{},
		addrs: map[string]string{}, byAddr: map[string]string{}, uids: map[string]string{},
		vends: map[string]map[string]vendRoute{}, stop: make(chan struct{}), internal: newConnListener(),
		resolve: cfg.resolve, dial: cfg.dial, services: map[string]*guestService{},
		serviceRegs: map[string]map[string]*serviceReg{}, secretStore: injector.SecretStoreSettings(os.Getenv),
		grantRoutes: map[string]map[string]bool{}}
	if s.resolve == nil {
		s.resolve = lookupHost
	}
	if s.dial == nil {
		s.dial = dialUpstream
	}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	if s.lock, err = takeLock(filepath.Join(cfg.dir, injector.LockName)); err != nil {
		return nil, err
	}
	// Read under the lock: the broker that held it may have written it.
	if s.revoked, err = loadRevoked(cfg.dir); err != nil {
		return nil, err
	}
	if s.routeEnds, err = loadRouteEnds(cfg.dir, s.clock()); err != nil {
		return nil, err
	}
	hostKey, err := loadOrCreateHostKey(filepath.Join(cfg.dir, injector.HostKeyName))
	if err != nil {
		return nil, err
	}
	// The MCP key is neither the host key nor any other service's, so the
	// MCP servers can move to their own process with no other key.
	mcpKey, err := loadOrCreateKey(filepath.Join(cfg.dir, injector.MCPKeyName), "mcp key")
	if err != nil {
		return nil, err
	}
	if s.ca, err = loadOrCreateCA(cfg.dir); err != nil {
		return nil, err
	}
	logMax := cfg.logMax
	if logMax == 0 {
		logMax = maxLog
	}
	if s.audit, err = openRotating(filepath.Join(cfg.dir, injector.AuditName), logMax); err != nil {
		return nil, err
	}
	if cfg.logTo == nil {
		if s.log, err = openRotating(filepath.Join(cfg.dir, injector.LogName), logMax); err != nil {
			return nil, err
		}
	}
	var out io.Writer = s.log
	if cfg.logTo != nil {
		out = cfg.logTo
	}
	s.logger = log.New(out, "brig-broker: ", log.LstdFlags)
	s.aws = newAWSVendor(cfg.awsBin, cfg.now, s.logger)
	s.gcp = newGCPMinter(cfg.gcloudBin, cfg.tokenInfoURL, cfg.now, s.logger)
	s.gcp.node = s.nodeFlags()
	var store secret.Store
	if cfg.secretDir != "" {
		// The operator chose this directory, so a file in it that cannot be
		// served is a mistake to stop on and not a store to retry.
		files, err := secret.OpenFiles(cfg.secretDir)
		if err != nil {
			return nil, err
		}
		if skipped := files.Skipped(); len(skipped) > 0 {
			s.logger.Printf("the secret directory %s holds %q, which are not brig secret names or not files, "+
				"and brig does not serve them", cfg.secretDir, skipped)
		}
		store = files
	} else {
		// A store that does not open fails the routes that read it, not the
		// broker: a host with no keyring still registers sandboxes and mints
		// their tokens.
		store, err = cfg.openStore()
		if err != nil {
			s.storeErr = err
			store = newLazyStore(cfg.openStore)
		}
	}
	renewerFor := cfg.renewerFor
	if renewerFor == nil {
		renewerFor = lifecycleRenewer
	}
	s.creds = newCredentials(store, renewerFor, s.logger.Printf)
	s.auditLog = slog.New(slog.NewTextHandler(s.audit, nil))
	s.helperTokens = newHelperTokens(cfg.helper, cfg.now, filepath.Join(cfg.dir, helperCopyDir))
	s.grants = newGrantTable(cfg.transport, s.clock, s.auditLog.Info)
	s.mcpProxy = s.newMCPProxy(cfg.transport)
	s.addService(s.mcpService(mcpKey))
	s.handler, err = broker.New(broker.Config{
		HostKey:      hostKey,
		Credentials:  s.creds,
		Audit:        s.auditLog,
		Now:          cfg.now,
		Transport:    cfg.transport,
		ArrivalCheck: s.arrival,
		Vendor:       s.aws,
		VendOnly:     vendOnly,
		VendDoc:      awsPointerDoc,
		Minter:       s.gcp,
		MintDoc:      gcpcred.IsPointer,
		Grants:       s.grants,
	})
	clear(hostKey)
	if err != nil {
		return nil, err
	}
	if cfg.listen != "" {
		// The port file is the loopback listener's. A node broker neither
		// reads nor writes it, so a stale one stays as it is.
		if s.routes, err = listenAddress(cfg.listen, s.ca, s.registeredAddr); err != nil {
			return nil, err
		}
	} else {
		ln, err := listenRoutes(cfg.dir)
		if err != nil {
			return nil, err
		}
		s.routes = newLimitListener(ln, maxConns)
		s.port = ln.Addr().(*net.TCPAddr).Port
	}
	// The lock is held, so a socket file here was left by a broker that did
	// not exit cleanly.
	sock := filepath.Join(cfg.dir, injector.SocketName)
	if len(sock) > sockaddrUnMax {
		return nil, fmt.Errorf("the control socket %s is %d bytes, and a unix socket path is at most %d; "+
			"point BRIG_STATE_DIR at a shorter directory", sock, len(sock), sockaddrUnMax)
	}
	if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.control, err = net.Listen("unix", sock); err != nil {
		return nil, fmt.Errorf("cannot open the control socket %s: %w", sock, err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return nil, err
	}
	if err := s.writePID(); err != nil {
		return nil, err
	}
	return s, nil
}

// serve serves routes and control requests until ctx ends or stop is asked
// for, then closes both listeners and removes the socket and the pid file.
func (s *server) serve(ctx context.Context) error {
	logger := s.logger
	// The routes are on the loopback port, or on the address listener with
	// TLS. Each marks its connections, and the handler's clear-text check
	// reads the mark.
	connContext, where := loopbackContext, fmt.Sprintf("127.0.0.1:%d", s.port)
	if s.cfg.listen != "" {
		connContext, where = addressContext, s.routes.Addr().String()+" with TLS"
	}
	routes := &http.Server{
		Handler:           s.handler,
		ConnContext:       connContext,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          logger,
	}
	// brig.internal is the same route handler, behind the guest services
	// (services.go), on the connections the divert sockets hand over, and
	// so is the link-local address of the routes that vend. Each request's
	// remote address names the socket it arrived on, and its context marks
	// whether it came in clear text. See briginternal.go and linklocal.go.
	internal := &http.Server{
		Handler:           s.internalMux(),
		ConnContext:       divertContext,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          logger,
	}
	control := &http.Server{
		Handler:           s.controlMux(),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          logger,
	}
	errs := make(chan error, 3)
	go func() { errs <- routes.Serve(s.routes) }()
	go func() { errs <- internal.Serve(s.internal) }()
	go func() { errs <- control.Serve(s.control) }()
	logger.Printf("serving routes on %s, control on %s", where, s.control.Addr())
	if s.storeErr != nil {
		logger.Printf("brig's secret store did not open, and every route answers 502 until it does: %v", s.storeErr)
	}

	var err error
	select {
	case <-ctx.Done():
	case <-s.stop:
	case err = <-errs:
	}
	s.mu.Lock()
	s.stopping = true
	// No grant outlives the broker, and none is taken from here on. Dropped
	// before the servers shut down, so the requests that use one end now and
	// do not hold the shutdown for its five seconds.
	s.grants.drop("", causeStop, grantOfRoute, grantOfMCP)
	s.mu.Unlock()
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = control.Shutdown(shut)
	_ = routes.Shutdown(shut)
	_ = internal.Shutdown(shut)
	logger.Printf("stopped")
	s.close()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// close releases what newServer took. The pid file and the socket go only
// while the lock is held, so a broker that lost the race removes nothing of
// the one that won.
func (s *server) close() {
	s.mu.Lock()
	for id, l := range s.diverts {
		l.close()
		delete(s.diverts, id)
	}
	s.mu.Unlock()
	if s.control != nil {
		_ = s.control.Close()
	}
	if s.routes != nil {
		_ = s.routes.Close()
	}
	if s.internal != nil {
		_ = s.internal.Close()
	}
	if s.lock != nil {
		_ = os.Remove(filepath.Join(s.cfg.dir, injector.SocketName))
		_ = os.Remove(filepath.Join(s.cfg.dir, injector.PIDName))
		_ = s.lock.Close()
	}
	if s.audit != nil {
		_ = s.audit.Close()
	}
	if s.log != nil {
		_ = s.log.Close()
	}
}

// writePID records this process and its start time, written whole through a
// rename so brig never reads half a line.
func (s *server) writePID() error {
	start, err := injector.ProcessStart(os.Getpid())
	if err != nil {
		return err
	}
	path := filepath.Join(s.cfg.dir, injector.PIDName)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, injector.PIDLine(os.Getpid(), start)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// controlMux is the control API. docs/broker.md lists it.
func (s *server) controlMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sandboxes", s.addSandbox)
	mux.HandleFunc("DELETE /sandboxes/{id}", s.removeSandbox)
	mux.HandleFunc("POST /sandboxes/{id}/revoke", s.revokeSandbox)
	mux.HandleFunc("POST /sandboxes/{id}/routes/end", s.endRoutes)
	mux.HandleFunc("DELETE /revocations/{id}", s.reinstateSandbox)
	// A path of its own, not a query: a broker older than the scope would
	// ignore the query and lift a lasting revocation.
	mux.HandleFunc("DELETE /revocations/{id}/boot", s.reinstateBoot)
	mux.HandleFunc("DELETE /services/sandboxes/{id}", s.removeServices)
	mux.HandleFunc("DELETE /services/{kind}/sandboxes/{id}", s.removeService)
	mux.HandleFunc("POST /tokens", s.mint)
	mux.HandleFunc("POST /mcp/sandboxes", s.addMCP)
	mux.HandleFunc("POST /mcp/tokens", s.mintMCP)
	mux.HandleFunc("PUT /sandboxes/{id}/grants/{route}", s.grantRoute)
	mux.HandleFunc("PUT /mcp/sandboxes/{id}/grants/{server}", s.grantMCP)
	// One path for a grant of either kind: a grant id names one grant of a
	// sandbox, whatever it is for.
	mux.HandleFunc("DELETE /sandboxes/{id}/grants/{grant}", s.revokeGrant)
	mux.HandleFunc("GET /status", s.status)
	mux.HandleFunc("POST /stop", s.stopRequest)
	return mux
}

// decode reads a JSON body strictly into v.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		http.Error(w, "malformed request: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// refuseStopping answers a request a stopping broker cannot take, and
// reports whether it did. brig waits for the broker to exit and starts
// another.
func (s *server) refuseStopping(w http.ResponseWriter) bool {
	if s.stopping {
		http.Error(w, injector.StoppingMessage, http.StatusServiceUnavailable)
		return true
	}
	return false
}

// addSandbox registers a sandbox's routes. Each route is expanded again, so
// a credential lifecycle comes only from a preset brig ships. The same
// registration again changes nothing, and the tokens minted for it stay
// valid.
func (s *server) addSandbox(w http.ResponseWriter, r *http.Request) {
	var req injector.Sandbox
	if !decode(w, r, &req) {
		return
	}
	if err := broker.ValidID(req.ID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Refused before any check: a check of a route that vends runs aws
	// with the host's credentials, for a sandbox that is not to have them.
	if s.refuseRevoked(w, req.ID) || s.refuseOtherStore(w, r) {
		return
	}
	sb := broker.Sandbox{ID: req.ID, Profile: req.Profile}
	internal, err := brigInternalAddr(req.BrigInternal)
	if err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
		return
	}
	addr, uid, err := s.sandboxAddr(req)
	if err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
		return
	}
	// The settings of each route mode besides endpoint go to that mode's
	// divert handler, which checks them before anything is registered.
	for _, m := range slices.Sorted(maps.Keys(req.Modes)) {
		dm, ok := divertModes[m]
		if !ok {
			http.Error(w, fmt.Sprintf("sandbox %s: %s", req.ID, routemode.NotInBuild(m)), http.StatusBadRequest)
			return
		}
		if err := dm.check(req.ID, req.Modes[m]); err != nil {
			http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
			return
		}
		sb.Modes = append(sb.Modes, m)
	}
	for _, rt := range req.Routes {
		expanded, err := policy.ExpandRoute(rt.Route)
		if err != nil {
			http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
			return
		}
		if err := checkNotAfter(rt, expanded, s.clock()); err != nil {
			http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
			return
		}
		// A route with an end on record that has moved to a mode a divert
		// handler serves would be served past that end: refused. This one is
		// refused before the slow checks, and the check under the lock below
		// decides.
		if !expanded.Mode.AtBrigInternal() {
			if end, ok := s.routeEnd(req.ID, routeKey{rt.Policy, expanded.Name}); ok {
				http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, errEndOnRecord(expanded, end)), http.StatusBadRequest)
				return
			}
		}
		sb.Routes = append(sb.Routes, broker.Route{Policy: rt.Policy, Route: expanded})
	}
	if err := s.refuseHostRoutes(r.Context(), sb); err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
		return
	}
	if err := refuseUnboundPassthrough(sb, addr, internal); err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusBadRequest)
		return
	}
	key, err := json.Marshal(struct {
		broker.Sandbox
		BrigInternal string
		Address      string
		UID          string
		Settings     map[v1alpha1.RouteMode]json.RawMessage
	}{sb, req.BrigInternal, addr, uid, req.Modes})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The routes that vend are checked on every registration, the same one
	// again included, so a run on a lapsed login is refused at its start.
	// So are the gcp routes whose secret is a pointer. The checks run aws
	// and gcloud, so s.mu is not held: one slow profile would hold every
	// control call behind it.
	// A route that has ended is not checked: it needs no credential, and one
	// that lapsed must not refuse the routes beside it.
	live := s.liveRoutes(sb, req.Routes)
	vends, err := s.checkVends(r.Context(), live)
	if err == nil {
		err = s.checkMints(r.Context(), live)
	}
	if err != nil {
		s.mu.Lock()
		// A sandbox that was never registered leaves nothing behind. One
		// that is keeps its routes, and status names the route that failed.
		if _, ok := s.sandboxes[req.ID]; !ok {
			s.aws.forget(req.ID)
			s.gcp.forget(req.ID)
		}
		s.mu.Unlock()
		w.Header().Set(injector.RefusalHeader, injector.RefusalCredential)
		http.Error(w, err.Error(), http.StatusFailedDependency)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuseStopping(w) {
		if _, ok := s.sandboxes[req.ID]; !ok {
			s.aws.forget(req.ID)
			s.gcp.forget(req.ID)
		}
		return
	}
	// Again under the lock: a revoke may have landed during the checks.
	if rev, ok := s.revoked[req.ID]; ok {
		if _, ok := s.sandboxes[req.ID]; !ok {
			s.aws.forget(req.ID)
			s.gcp.forget(req.ID)
		}
		s.refuseRevocation(w, rev)
		return
	}
	// The routes and the guest services of a sandbox share its divert
	// socket, which serves one brig.internal address.
	if old := s.diverts[req.ID]; old != nil && old.internal != internal {
		if kinds := old.serviceKinds(); len(kinds) > 0 {
			if _, ok := s.sandboxes[req.ID]; !ok {
				s.aws.forget(req.ID)
				s.gcp.forget(req.ID)
			}
			http.Error(w, fmt.Sprintf("sandbox %s: the routes reach brig.internal at %s, and its %s at %s; "+
				"both must name the same address", req.ID, addrName(internal), kinds[0], addrName(old.internal)),
				http.StatusConflict)
			return
		}
	}
	// One address binds the requests of one sandbox. The same sandbox
	// registered again keeps its own. Pod IPs are reused, so a sandbox whose
	// pod has another UID than the one registering now held the address for
	// a pod that is gone, and the new registration replaces it. Without both
	// UIDs the broker cannot tell a stale registration from a live one.
	var stale string
	if other, ok := s.byAddr[addr]; addr != "" && ok && other != req.ID {
		if uid == "" || s.uids[other] == "" || s.uids[other] == uid {
			// refuseHostRoutes keeps a route that mints on the host off a
			// broker that takes addresses, so there is nothing to forget
			// today. This refusal does not rely on that check.
			if _, ok := s.sandboxes[req.ID]; !ok {
				s.aws.forget(req.ID)
				s.gcp.forget(req.ID)
			}
			http.Error(w, fmt.Sprintf("sandbox %s: the address %s is registered by another sandbox", req.ID, addr),
				http.StatusConflict)
			return
		}
		stale = other
	}
	ends := s.nextRouteEnds(req.ID, req.Routes)
	// Again under the lock: another registration of the sandbox may have
	// recorded an end during the checks, and a divert handler would serve the
	// route past it.
	for _, rt := range sb.Routes {
		end, ok := ends[keyOf(rt)]
		if !ok || rt.Route.Mode.AtBrigInternal() {
			continue
		}
		if _, ok := s.sandboxes[req.ID]; !ok {
			s.aws.forget(req.ID)
			s.gcp.forget(req.ID)
		}
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, errEndOnRecord(rt.Route, end)), http.StatusBadRequest)
		return
	}
	if s.sandboxes[req.ID] == string(key) {
		// The same routes with another deadline keep the key, so the tokens of
		// a running agent stay valid and only the deadline changes.
		if _, err := s.setRouteEnds(req.ID, ends); err != nil {
			http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusInternalServerError)
			return
		}
		for _, rt := range sb.Routes {
			s.handler.SetRouteEnd(req.ID, rt.Route.Name, brokerEnd(ends[keyOf(rt)]))
		}
		s.setVends(req.ID, vends)
		reply(w, s.added(req.ID))
		return
	}
	// A secret tracked for this registration alone is dropped again when
	// the registration fails, so no cache is left for a route nobody serves.
	var tracked []string
	untrack := func() {
		for _, name := range tracked {
			s.creds.untrack(name)
		}
	}
	// A refusal after the checks passed is still a refusal: a sandbox that
	// was not registered before leaves no keys or tokens behind, or a later
	// sandbox of the same id is served ones fetched for one that never ran.
	refused := func() {
		untrack()
		if _, ok := s.sandboxes[req.ID]; !ok {
			s.aws.forget(req.ID)
			s.gcp.forget(req.ID)
		}
	}
	for _, rt := range sb.Routes {
		if rt.Route.Credential == nil {
			// A certificate-only route has no lifecycle to track.
			continue
		}
		if rt.Route.Credential.Granted() {
			// A granted credential names no secret, and nothing refreshes it.
			continue
		}
		name := rt.Route.Credential.SecretRef.Name
		created, err := s.creds.track(name, rt.Route.Credential.Lifecycle)
		if err != nil {
			refused()
			http.Error(w, fmt.Sprintf("sandbox %s: route %s: %v", req.ID, rt.Route.Name, err), http.StatusBadRequest)
			return
		}
		if created {
			tracked = append(tracked, name)
		}
	}
	// Recorded before a route is served, so no broker serves one whose
	// deadline the next would not know.
	undoEnds, err := s.setRouteEnds(req.ID, ends)
	if err != nil {
		refused()
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusInternalServerError)
		return
	}
	for i, rt := range sb.Routes {
		sb.Routes[i].End = brokerEnd(ends[keyOf(rt)])
	}
	if err := s.handler.AddSandbox(sb); err != nil {
		// A registration the Handler refuses changes nothing: the one before
		// it keeps serving, and keeps its grants. Dropping them before this
		// call revoked the grants of a sandbox whose routes did not change,
		// its requests were refused with grant.missing, and whoever placed
		// the grants was not told.
		undoEnds()
		refused()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// This registration has replaced the one before it, with a new key, so
	// the grants placed for that one go: a grant is for the registration it
	// was placed on, and must not be found under the next one. The same
	// registration again returned above and kept them, as it keeps the
	// tokens.
	//
	// They go after the Handler took the registration, and not before, so
	// that a refusal above keeps them. A request of the new registration can
	// therefore arrive before this line runs. It is not served a grant of the
	// old one: the grant records the registration it was placed for, and the
	// table refuses it to any other (see grantTable.use). No grant is placed
	// for the new registration in between either, since placeGrant takes
	// s.mu, which is held here.
	s.grants.drop(req.ID, causeSandbox, grantOfRoute)
	// One socket for brig.internal and every route mode besides endpoint.
	// The socket path is the sandbox's, so the listener of a registration
	// this one replaces goes first. A socket that guest services hold stays,
	// at the address checked above, and only what the routes serve on it
	// changes: closing it would cut the guest's open connections to those
	// services on every change of routes.
	routesHold := internal.IsValid() || len(sb.Modes) > 0
	old := s.diverts[req.ID]
	if old != nil && len(old.serviceKinds()) == 0 {
		old.close()
		delete(s.diverts, req.ID)
		old = nil
	}
	if old != nil || routesHold {
		var err error
		if old != nil {
			// The old handlers close before the new open, as when the
			// socket is replaced.
			old.setRoutes(false, nil)
			var handlers []divertHandler
			if handlers, err = s.openHandlers(req.ID, sb.Modes, req.Modes); err == nil {
				old.setRoutes(routesHold, handlers)
			}
		} else {
			var l *divertSandbox
			if l, err = s.openDivert(req.ID, internal, true, sb.Modes, req.Modes); err == nil {
				s.diverts[req.ID] = l
			}
		}
		if err != nil {
			// The Handler took this registration and the route grants of the
			// one before it are already dropped, so nothing is left to keep:
			// the routes go, and whoever registers them again places new
			// grants. A grant of an MCP server goes with its own registration.
			undoEnds()
			s.handler.RemoveSandbox(req.ID)
			delete(s.sandboxes, req.ID)
			delete(s.grantRoutes, req.ID)
			delete(s.vends, req.ID)
			s.setAddress(req.ID, "", "")
			s.aws.forget(req.ID)
			s.gcp.forget(req.ID)
			untrack()
			http.Error(w, fmt.Sprintf("sandbox %s: %v", req.ID, err), http.StatusInternalServerError)
			return
		}
	}
	if stale != "" {
		// Its key goes with it, so its tokens stop working, and a request
		// from the address is bound to the new sandbox from here on.
		s.logger.Printf("sandbox %s: the address %s is now pod %s, so sandbox %s of pod %s is removed",
			req.ID, addr, uid, stale, s.uids[stale])
		s.forget(stale)
	}
	s.sandboxes[req.ID] = string(key)
	s.setGrantRoutes(req.ID, sb.Routes)
	s.setAddress(req.ID, addr, uid)
	s.setVends(req.ID, vends)
	for _, name := range tracked {
		s.creds.recover(name)
	}
	reply(w, s.added(req.ID))
}

// added is the answer to a registration of sandbox id. s.mu is held. A
// sandbox that reaches brig.internal is handed the CA certificate to trust
// it by, and never its key.
func (s *server) added(id string) injector.AddResponse {
	var resp injector.AddResponse
	if s.addrs[id] != "" {
		resp.CA = string(s.ca.certPEM())
	}
	if l := s.diverts[id]; l != nil {
		resp.DivertSocket = l.path
		if l.internal.IsValid() {
			resp.CA = string(s.ca.certPEM())
		}
	}
	for name, v := range s.vends[id] {
		if resp.Regions == nil {
			resp.Regions, resp.Vends = map[string]string{}, map[string]injector.VendInfo{}
		}
		resp.Regions[name] = v.region
		resp.Vends[name] = v.info
	}
	return resp
}

// vendRoute is what a registration's check learned of a route that vends.
type vendRoute struct {
	region string
	info   injector.VendInfo
}

// checkVends checks each route of sb that vends, and returns what the
// registration answers with. Its error is the refusal's text and names the
// route. Nothing is registered here, and s.mu is not held.
func (s *server) checkVends(ctx context.Context, sb broker.Sandbox) (map[string]vendRoute, error) {
	var vends map[string]vendRoute
	wl := secret.Workload{Sandbox: sb.ID, Profile: sb.Profile}
	for _, rt := range sb.Routes {
		if !rt.Route.Vends() {
			continue
		}
		name := rt.Route.Name
		// The aws preset sets no lifecycle, so the pointer's secret is never
		// tracked, and Resolve reads the store as the handler does. Nothing
		// is tracked before the check for that reason. A route that vends
		// never has a granted credential: the policy refuses one.
		doc, err := s.creds.Resolve(ctx, rt.Route.Credential.SecretRef.Name, wl)
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", name, err)
		}
		region, info, err := s.aws.check(ctx, sb.ID, name, doc)
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", name, err)
		}
		if vends == nil {
			vends = map[string]vendRoute{}
		}
		vends[name] = vendRoute{region: region, info: info}
	}
	return vends, nil
}

// setVends records the routes that vend of sandbox id. s.mu is held.
func (s *server) setVends(id string, vends map[string]vendRoute) {
	if len(vends) == 0 {
		delete(s.vends, id)
		return
	}
	s.vends[id] = vends
}

// nodeFlags names the flags that make the broker a node daemon, or "" for a
// broker on a workstation.
func (s *server) nodeFlags() string {
	switch {
	case s.cfg.listen != "" && s.cfg.secretDir != "":
		return "--listen and --secret-dir"
	case s.cfg.listen != "":
		return "--listen"
	case s.cfg.secretDir != "":
		return "--secret-dir"
	}
	return ""
}

// refuseHostRoutes refuses a registration whose routes need the host, when
// the broker runs as a node daemon. A route that vends runs the host's aws
// CLI against a profile there, and a node has neither. A gcp route whose
// secret is a gcloud pointer runs the host's gcloud. A node has no user login
// for it, and on GKE gcloud falls back to the node's own service account, an
// identity nobody named for the sandbox. The error names the route and says
// where the credential comes from instead.
func (s *server) refuseHostRoutes(ctx context.Context, sb broker.Sandbox) error {
	flags := s.nodeFlags()
	if flags == "" {
		return nil
	}
	for _, rt := range sb.Routes {
		if rt.Route.Vends() {
			return fmt.Errorf("route %s vends AWS keys through the host's aws CLI and profile, and a broker "+
				"started with %s has neither. Use the platform's own credential vending for this workload",
				rt.Route.Name, flags)
		}
	}
	wl := secret.Workload{Sandbox: sb.ID, Profile: sb.Profile}
	for _, rt := range sb.Routes {
		// A granted credential names no secret to read, and is never a
		// pointer: the grant refuses a document.
		if len(rt.Route.Services) == 0 || rt.Route.Credential == nil || rt.Route.Credential.Granted() {
			continue
		}
		// A secret that does not resolve is left to the request, as
		// checkMints leaves it. gcpMinter refuses a pointer on a node too, so
		// a file that becomes one later still never reaches gcloud.
		doc, err := s.creds.Resolve(ctx, rt.Route.Credential.SecretRef.Name, wl)
		if err == nil && gcpcred.IsPointer(doc) {
			return gcloudOnNode(rt.Route.Name, flags)
		}
	}
	return nil
}

// gcloudOnNode is the refusal of a gcp route whose secret is a gcloud
// pointer, on a broker started with flags.
func gcloudOnNode(route, flags string) error {
	return fmt.Errorf("route %s mints Google tokens through the host's gcloud CLI and login, and a broker "+
		"started with %s has neither. On a node, gcloud would mint as the node's own service account. "+
		"Store a token the platform mints for this workload instead of a gcloud pointer", route, flags)
}

// refuseUnboundPassthrough refuses a passthrough route of a sandbox that is
// bound neither by an address nor by a brig.internal address. A passthrough
// request carries no session token, so the connection it arrives on is all
// that ties it to the sandbox. Such a sandbox would reach the route only on
// the loopback port, where the handler refuses it.
func refuseUnboundPassthrough(sb broker.Sandbox, addr string, internal netip.Addr) error {
	if addr != "" || internal.IsValid() {
		return nil
	}
	for _, rt := range sb.Routes {
		if rt.Route.Passthrough {
			return fmt.Errorf("route %s is passthrough, and the sandbox has no address and no brig.internal "+
				"address to bind its requests to", rt.Route.Name)
		}
	}
	return nil
}

// sandboxAddr reads the address of a registration and the UID of its pod:
// "" for none, or the canonical spelling of one IP. A broker without --listen
// has no listener a pod could reach, and a sandbox is bound by its address or
// by a divert socket and not by both, so the registration is refused in those
// cases. A UID names the pod that has the address, so it needs one.
func (s *server) sandboxAddr(req injector.Sandbox) (addr, uid string, err error) {
	addr, err = canonicalAddr(req.Address, s.cfg.loopbackAddresses)
	if err != nil {
		return "", "", err
	}
	switch {
	case addr == "":
		if req.UID != "" {
			return "", "", errors.New("it has a pod UID and no address")
		}
	case s.cfg.listen == "":
		return "", "", errors.New("it has an address, and this broker runs without --listen, so no pod can reach it")
	case req.BrigInternal != "" || len(req.Modes) > 0:
		return "", "", errors.New("it has an address, and a sandbox on the address listener has no brig.internal " +
			"address and no route mode besides endpoint")
	}
	if !validUID(req.UID) {
		return "", "", fmt.Errorf("the pod UID %q is not letters, digits and dashes, at most %d of them", req.UID, maxUID)
	}
	return addr, req.UID, nil
}

// maxUID bounds a pod UID. Kubernetes gives a pod a 36-character UUID.
const maxUID = 64

// validUID reports whether uid is "" or letters, digits and dashes, at most
// maxUID of them. The broker log names the UID, so nothing else gets in.
func validUID(uid string) bool {
	if len(uid) > maxUID {
		return false
	}
	for _, c := range uid {
		if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// setAddress records the address of sandbox id and the UID of its pod, or
// none, and releases the address it had. s.mu is held.
func (s *server) setAddress(id, addr, uid string) {
	if old := s.addrs[id]; old != "" {
		delete(s.byAddr, old)
	}
	delete(s.addrs, id)
	delete(s.uids, id)
	if addr != "" {
		s.addrs[id], s.byAddr[addr] = addr, id
		if uid != "" {
			s.uids[id] = uid
		}
	}
}

// registeredAddr reports whether a sandbox is registered with ip.
func (s *server) registeredAddr(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.byAddr[ip]
	return ok
}

// brigInternalAddr reads the brig.internal address of a registration: "" for
// none, or one IP address in its canonical spelling, never unspecified,
// loopback or multicast. The broker serves brig.internal on connections to
// it, and never dials it.
func brigInternalAddr(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.String() != s || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("the brig.internal address %q is not one IP address a guest can reach", s)
	}
	return a.Unmap(), nil
}

// addrName spells a brig.internal address in a refusal.
func addrName(a netip.Addr) string {
	if !a.IsValid() {
		return "none"
	}
	return a.String()
}

func (s *server) removeSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := broker.ValidID(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	// The records of when its routes end stay. See routeends.go.
	removed, remaining := s.forget(id)
	s.mu.Unlock()
	reply(w, injector.RemoveResponse{Removed: removed, Remaining: remaining})
}

// forget drops the registration of sandbox id and what the broker holds for
// it, so the tokens minted for it are refused from the next request on, and
// reports whether it had one and how many are left. s.mu is held.
func (s *server) forget(id string) (bool, int) {
	_, removed := s.sandboxes[id]
	s.handler.RemoveSandbox(id)
	delete(s.sandboxes, id)
	// The grants placed for its routes go with the registration: the next
	// sandbox of this name starts with none.
	s.grants.drop(id, causeSandbox, grantOfRoute)
	delete(s.grantRoutes, id)
	s.setAddress(id, "", "")
	delete(s.vends, id)
	s.aws.forget(id)
	s.gcp.forget(id)
	if l := s.diverts[id]; l != nil {
		// A socket that guest services hold stays for them.
		if len(l.serviceKinds()) > 0 {
			l.setRoutes(false, nil)
		} else {
			l.close()
			delete(s.diverts, id)
		}
	}
	return removed, s.registered()
}

// refuseRevoked answers a registration of a revoked sandbox, and reports
// whether it did.
func (s *server) refuseRevoked(w http.ResponseWriter, id string) bool {
	s.mu.Lock()
	rev, ok := s.revoked[id]
	s.mu.Unlock()
	if ok {
		s.refuseRevocation(w, rev)
	}
	return ok
}

// refuseOtherStore refuses a registration whose secret store settings select
// another store than the one this broker opened at start, and reports
// whether it did. brig compares the settings with a status it read before
// the registration, and another broker can take the socket between the two
// requests, so the registration carries them and the check is made again
// here, with the same function. A registration from a brig older than the
// header carries none and is accepted, as it was.
func (s *server) refuseOtherStore(w http.ResponseWriter, r *http.Request) bool {
	vals := r.Header.Values(injector.SecretStoreHeader)
	if len(vals) == 0 {
		return false
	}
	want, err := injector.ParseSecretStore(vals[0])
	if err == nil {
		err = injector.SecretStoreMismatch(os.Getpid(), s.secretStore, want)
		if err == nil {
			return false
		}
		w.Header().Set(injector.RefusalHeader, injector.RefusalStore)
		http.Error(w, err.Error(), http.StatusConflict)
		return true
	}
	http.Error(w, err.Error(), http.StatusBadRequest)
	return true
}

// refuseRevocation answers 403 with the revocation, and writes the refusal
// to the audit log: a revoked sandbox that tries to register again is what
// whoever revoked it wants to know about.
func (s *server) refuseRevocation(w http.ResponseWriter, rev injector.Revocation) {
	s.auditLog.Warn("register", "sandbox", rev.ID, "status", http.StatusForbidden, "check", "revoked",
		"by", rev.By, "reason", rev.Reason)
	w.Header().Set(injector.RefusalHeader, injector.RefusalRevoked)
	http.Error(w, revokedRefusal(rev), http.StatusForbidden)
}

func (s *server) mint(w http.ResponseWriter, r *http.Request) {
	var req injector.MintRequest
	if !decode(w, r, &req) {
		return
	}
	if err := broker.ValidID(req.Sandbox); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 || ttl > injector.TokenTTL {
		ttl = injector.TokenTTL
	}
	s.mu.Lock()
	if s.refuseStopping(w) {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	token, err := s.handler.Mint(req.Sandbox, req.Session, req.Route, ttl)
	var ended *broker.RouteEndedError
	if errors.As(err, &ended) {
		w.Header().Set(injector.RefusalHeader, injector.RefusalRouteEnded)
		http.Error(w, fmt.Sprintf("sandbox %s: %v", req.Sandbox, ended), http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	reply(w, injector.MintResponse{Token: token})
}

func (s *server) status(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	ids := make([]string, 0, len(s.sandboxes))
	for id := range s.sandboxes {
		ids = append(ids, id)
	}
	revoked := s.revocations()
	var vends map[string]map[string]injector.VendInfo
	for id, routes := range s.vends {
		if vends == nil {
			vends = map[string]map[string]injector.VendInfo{}
		}
		vends[id] = map[string]injector.VendInfo{}
		for name, v := range routes {
			vends[id][name] = v.info
		}
	}
	services := s.serviceIDs()
	s.mu.Unlock()
	grants := s.grants.list()
	sort.Strings(ids)
	pending, failing, recovering := s.creds.report()
	st := injector.Status{PID: os.Getpid(), Port: s.port, Sandboxes: ids,
		Pending: pending, Failing: failing, Recovering: recovering, Vends: vends, Services: services,
		SecretStore: s.secretStore, Grants: grants}
	if n := s.handler.Placeholders(); len(n) > 0 {
		st.Placeholder = n
	}
	if len(revoked) > 0 {
		st.Revoked = revoked
	}
	// A route that vends and a gcp route that mints are named apart: their
	// names are the routes of one sandbox, which are unique.
	if v := slices.Sorted(slices.Values(append(s.aws.report(), s.gcp.report()...))); len(v) > 0 {
		st.Vending = v
	}
	reply(w, st)
}

// stopRequest stops the broker. With ifIdle it stops only when no sandbox
// is registered, for routes or for a guest service, and from then on refuses
// a new one.
func (s *server) stopRequest(w http.ResponseWriter, r *http.Request) {
	var req injector.StopRequest
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	ok := !req.IfIdle || s.registered() == 0
	first := ok && !s.stopping
	if ok {
		s.stopping = true
	}
	s.mu.Unlock()
	reply(w, injector.StopResponse{Stopping: ok})
	if first {
		close(s.stop)
	}
}

// credentials is the secret.Broker the handler reads through. A secret with
// a lifecycle has a renew.Cache of its own, the one owner of its refresh in
// this process. Every other secret is read from the store on each request.
type credentials struct {
	store      secret.Store
	base       secret.Broker
	renewerFor func(v1alpha1.Lifecycle) (secret.Renewer, error)
	// logf takes the lines of the caches, such as the one that says a
	// renewed credential cannot be written back to a read-only store.
	logf func(format string, args ...any)

	mu     sync.Mutex
	caches map[string]*renew.Cache

	// spawn starts background work. It is nil outside tests, which means a
	// goroutine. A test sets it to hold the work back and run it at a moment
	// of its choosing, since nothing else can say when a goroutine runs. It
	// is read without mu, so a test sets it before the first registration.
	spawn func(func())
}

var _ broker.Renewer = (*credentials)(nil)

func newCredentials(store secret.Store, renewerFor func(v1alpha1.Lifecycle) (secret.Renewer, error),
	logf func(format string, args ...any)) *credentials {
	return &credentials{
		store:      store,
		base:       secret.StoreBroker(store),
		renewerFor: renewerFor,
		logf:       logf,
		caches:     map[string]*renew.Cache{},
	}
}

// track gives the secret name the cache of lifecycle l, and reports whether
// it created one. A secret already tracked keeps its cache, so two sandboxes
// that share a credential share its refresh.
func (c *credentials) track(name string, l v1alpha1.Lifecycle) (bool, error) {
	if l == "" {
		return false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.caches[name]; ok {
		return false, nil
	}
	r, err := c.renewerFor(l)
	if err != nil {
		return false, err
	}
	cache := renew.NewCache(c.base, c.store, map[string]secret.Renewer{name: r})
	cache.Logf = c.logf
	c.caches[name] = cache
	return true, nil
}

// recover settles, in the background, the renewal journal a broker that
// stopped left for the secret name. The first request for it waits on the
// same turn, so it is served only once that is done. Registration does not
// wait: a keychain that hangs would hold it, and the control socket behind
// it, for as long.
func (c *credentials) recover(name string) {
	if cache := c.cache(name); cache != nil {
		work := func() { _ = cache.Recover(context.Background(), name) }
		if c.spawn != nil {
			c.spawn(work)
			return
		}
		go work()
	}
}

// untrack drops the cache of the secret name.
func (c *credentials) untrack(name string) {
	c.mu.Lock()
	delete(c.caches, name)
	c.mu.Unlock()
}

func (c *credentials) cache(name string) *renew.Cache {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.caches[name]
}

func (c *credentials) Resolve(ctx context.Context, name string, w secret.Workload) ([]byte, error) {
	if cache := c.cache(name); cache != nil {
		return cache.Resolve(ctx, name, w)
	}
	return c.base.Resolve(ctx, name, w)
}

func (c *credentials) ForceRenew(ctx context.Context, name string, w secret.Workload, stale []byte) ([]byte, error) {
	cache := c.cache(name)
	if cache == nil {
		return nil, fmt.Errorf("%q has no lifecycle and cannot be renewed", name)
	}
	return cache.ForceRenew(ctx, name, w, stale)
}

// report returns the secrets with a write-back pending, those whose last
// refresh failed, and those with a renewal journal still to settle. Names
// only.
func (c *credentials) report() (pending, failing, recovering []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cache := range c.caches {
		pending = append(pending, cache.Pending()...)
		failing = append(failing, cache.Failing()...)
		recovering = append(recovering, cache.Recovering()...)
	}
	slices.Sort(pending)
	slices.Sort(failing)
	slices.Sort(recovering)
	return pending, failing, recovering
}

// takeLock opens and locks path for the life of the broker.
func takeLock(path string) (*os.File, error) {
	f, err := openPrivate(path, os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errAlreadyRunning
		}
		return nil, err
	}
	return f, nil
}

// openPrivate opens a file of the broker's own, creating it 0600. A link is
// refused, and so is a file someone else can read.
func openPrivate(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %w", path, err)
	}
	if err := checkPrivate(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// checkPrivate refuses an open file that is not a regular file, or that
// someone other than its owner can read or write.
func checkPrivate(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing %s: it is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing %s: its mode is %#o, and only its owner may read it", path, info.Mode().Perm())
	}
	return nil
}

// limitListener holds at most n connections open, and makes the next
// Accept wait for one to close.
type limitListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func newLimitListener(l net.Listener, n int) *limitListener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
