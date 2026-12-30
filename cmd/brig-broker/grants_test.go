package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/broker"
	"github.com/brig-sh/brig/internal/injector"
)

// fakeGrantValue and otherGrantValue are the credentials the grant tests
// place. They are in no store, so finding one in a file, a log or an answer
// is a leak, and finding one upstream is the grant at work.
const (
	fakeGrantValue  = "fake-granted-value-for-the-broker-tests"
	otherGrantValue = "fake-second-granted-value-for-the-broker-tests"
)

// grantUpstream is the upstream of the grant tests. It records the headers
// of each request and the host it was sent to, counts the connections it
// holds open, keeps a request whose path ends in /hang until the test lets it
// go, and answers an MCP call for "flood" with a stream that never ends.
type grantUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	seen []http.Header
	// hosts is the Host of each request of seen. The broker's transport dials
	// this server whatever the upstream of a route is, so the Host is what
	// tells one upstream from another.
	hosts   []string
	open    atomic.Int64
	arrived chan struct{}
	release chan struct{}
}

func newGrantUpstream(t *testing.T) *grantUpstream {
	t.Helper()
	u := &grantUpstream{arrived: make(chan struct{}, 16), release: make(chan struct{})}
	u.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.seen = append(u.seen, r.Header.Clone())
		u.hosts = append(u.hosts, r.Host)
		u.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/hang") || strings.Contains(string(body), `"hang"`) {
			u.arrived <- struct{}{}
			select {
			case <-u.release:
			case <-r.Context().Done():
				return
			}
		}
		if strings.Contains(string(body), `"flood"`) {
			r.Body = io.NopCloser(strings.NewReader(""))
			floodingUpstream()(w, r)
			return
		}
		if strings.Contains(string(body), `"jsonrpc"`) {
			mcpResult(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	u.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			u.open.Add(1)
		case http.StateClosed, http.StateHijacked:
			u.open.Add(-1)
		}
	}
	u.StartTLS()
	// The held requests go before the server closes, or Close waits on them.
	t.Cleanup(func() {
		close(u.release)
		u.Close()
	})
	return u
}

func (u *grantUpstream) requests() []http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.seen)
}

// sentTo is the host each request was sent to, in the order of requests.
func (u *grantUpstream) sentTo() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.hosts)
}

// grantRig is a broker with the grant upstream behind every route and MCP
// server, and its own lines in broker.log, as a broker brig starts has them.
type grantRig struct {
	*running
	up *grantUpstream
}

func newGrantRig(t *testing.T) *grantRig {
	t.Helper()
	return newGrantRigIn(t, shortDir(t), newGrantUpstream(t))
}

func newGrantRigIn(t *testing.T, dir string, up *grantUpstream) *grantRig {
	t.Helper()
	rig := &grantRig{up: up}
	rig.running = startBrokerWith(t, serverConfig{dir: dir, transport: transportTo(up.Server)}, nil)
	return rig
}

// stop stops the broker before the test ends, and leaves the cleanup of
// startBrokerWith something to read.
func (r *grantRig) stop() {
	r.cancel()
	err := <-r.done
	r.done <- err
}

// grantedRoute is a route written in full whose credential is granted at run
// time. It names no secret.
func grantedRoute() injector.Route {
	return injector.Route{Policy: "granted", Route: v1alpha1.Route{
		Name:       "inventory",
		Upstream:   "https://inventory.example.com",
		Credential: &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired},
		Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
			Set: []v1alpha1.Header{{Name: "X-Api-Key", Value: "{value}"}},
		}},
		Guest: &v1alpha1.Guest{Env: map[string]string{
			"INVENTORY_URL":   "{route.url}",
			"INVENTORY_TOKEN": "{session.token}",
		}},
	}}
}

// grantedPresetRoute is a preset route that forwards one static value, with
// that value granted.
func grantedPresetRoute() injector.Route {
	return injector.Route{Policy: "granted", Route: v1alpha1.Route{Name: "anthropic",
		Preset: v1alpha1.PresetAnthropicAPIKey, Credential: &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}}}
}

// grantedMCP is nofireMCP with its credential granted at run time.
func grantedMCP() injector.MCPServer {
	sv := nofireMCP()
	sv.Server.Credential = &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}
	return sv
}

// register registers brig-a with a granted route and a route that reads the
// store.
func (r *grantRig) register(t *testing.T, routes ...injector.Route) {
	t.Helper()
	if len(routes) == 0 {
		routes = []injector.Route{grantedRoute(), githubRoute()}
	}
	if err := r.client.AddSandbox(injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: routes}); err != nil {
		t.Fatal(err)
	}
}

// in is a grant that expires in d.
func in(id, value string, d time.Duration) injector.GrantRequest {
	return injector.GrantRequest{GrantID: id, Value: value, ExpiresAt: time.Now().Add(d)}
}

func (r *grantRig) grant(t *testing.T, route string, g injector.GrantRequest) injector.GrantResponse {
	t.Helper()
	got, err := r.client.GrantRoute("brig-a", route, g)
	if err != nil {
		t.Fatalf("grant %s for route %s: %v", g.GrantID, route, err)
	}
	if got.GrantID != g.GrantID || got.State != injector.GrantActive || !got.ExpiresAt.Equal(g.ExpiresAt) {
		t.Fatalf("the answer to grant %s = %+v, want it active until %s", g.GrantID, got, g.ExpiresAt)
	}
	return got
}

// grantsOf is what status lists for sandbox id.
func (r *running) grantsOf(t *testing.T, id string) []injector.GrantInfo {
	t.Helper()
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	return st.Grants[id]
}

// storeReads is how often the broker read the secret store.
func (r *running) storeReads() int {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	return r.store.reads
}

// control sends one raw request to the control socket and returns the status
// and the body, for a request the client would not send.
func (r *running) control(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", r.client.Socket)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequest(method, "http://broker"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(blob)
}

// refusedWithin sends requests on route until one is answered 403, and fails
// when none is within d: the bound a revoke and an expiry promise.
func (r *grantRig) refusedWithin(t *testing.T, d time.Duration, route, token string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		got := r.send(t, "brig-a", route, token, "/v2/items")
		if got == http.StatusForbidden {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a request on route %s was still answered %d, %s after its grant ended", route, got, d)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A route with credential.grant: required and no grant is refused with
// check=grant.missing, and the secret store is not read: nothing in it can
// stand in for the grant, not even a secret under the empty name the route's
// secretRef has.
func TestAGrantRequiredRouteWithoutAGrantIsRefusedAndReadsNoSecret(t *testing.T) {
	rig := newGrantRig(t)
	if err := rig.store.Create("", []byte("fake-secret-under-the-empty-name")); err != nil {
		t.Fatal(err)
	}
	rig.register(t, grantedRoute(), grantedPresetRoute())
	for _, route := range []string{"inventory", "anthropic"} {
		token := rig.mint(t, "brig-a", route)
		if got := rig.send(t, "brig-a", route, token, "/v2/items"); got != http.StatusForbidden {
			t.Fatalf("route %s without a grant got %d, want 403", route, got)
		}
		if lines := auditWith(t, rig.dir, "sandbox=brig-a", "route="+route, "status=403", "check=grant.missing"); len(lines) != 1 {
			t.Errorf("the audit lines of the refusal on %s: %q", route, lines)
		}
	}
	if n := rig.storeReads(); n != 0 {
		t.Errorf("the secret store was read %d times for routes whose credential is granted", n)
	}
	if n := len(rig.up.requests()); n != 0 {
		t.Errorf("the upstream saw %d requests without a grant", n)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Errorf("status lists grants nobody placed: %+v", got)
	}
}

// A grant is forwarded as the route's credential, listed by status without
// its value and named on the audit line by its id. After the revoke the
// next request is refused within a second and the upstream connection the
// credential went out on is closed, before the revoke is answered.
func TestAGrantIsForwardedThenRevoked(t *testing.T) {
	rig := newGrantRig(t)
	rig.register(t)
	g := in("g-1", fakeGrantValue, time.Hour)
	rig.grant(t, "inventory", g)
	token := rig.mint(t, "brig-a", "inventory")
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request with a live grant got %d", got)
	}
	seen := rig.up.requests()
	if len(seen) != 1 || seen[0].Get("X-Api-Key") != fakeGrantValue {
		t.Fatalf("the upstream saw %v, want one request with the granted value", seen)
	}
	if n := rig.storeReads(); n != 0 {
		t.Errorf("the secret store was read %d times on a route with a live grant", n)
	}
	if lines := auditWith(t, rig.dir, "route=inventory", "status=200", "grant=g-1"); len(lines) != 1 {
		t.Errorf("the audit lines of the granted request: %q", lines)
	}
	if lines := auditWith(t, rig.dir, "msg=grant ", "sandbox=brig-a", "route=inventory", "grant=g-1",
		"expires="+g.ExpiresAt.UTC().Format(time.RFC3339)); len(lines) != 1 {
		t.Errorf("the audit lines of the grant: %q", lines)
	}
	want := []injector.GrantInfo{{GrantID: "g-1", Route: "inventory", ExpiresAt: g.ExpiresAt.UTC()}}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != want[0].GrantID ||
		got[0].Route != "inventory" || got[0].MCP != "" || !got[0].ExpiresAt.Equal(g.ExpiresAt) {
		t.Errorf("status lists %+v, want %+v", got, want)
	}
	if _, body := rig.control(t, http.MethodGet, "/status", ""); strings.Contains(body, fakeGrantValue) {
		t.Errorf("status holds the granted value: %s", body)
	}
	// The connection the credential went out on is kept alive, so there is
	// one for the revoke to close.
	if n := rig.up.open.Load(); n != 1 {
		t.Fatalf("the upstream holds %d connections after one request, want the 1 kept alive", n)
	}

	revoked := time.Now()
	got, err := rig.client.Ungrant("brig-a", "g-1")
	if err != nil || got.State != injector.GrantRevoked {
		t.Fatalf("ungrant = %+v, %v", got, err)
	}
	waitWithin(t, time.Until(revoked.Add(time.Second)), "the upstream connection of the revoked grant to close",
		func() bool { return rig.up.open.Load() == 0 })
	rig.refusedWithin(t, time.Until(revoked.Add(time.Second)), "inventory", token)
	if lines := auditWith(t, rig.dir, "route=inventory", "status=403", "check=grant.missing"); len(lines) != 1 {
		t.Errorf("the audit lines of the request after the revoke: %q", lines)
	}
	if lines := auditWith(t, rig.dir, "msg=grant.revoke", "sandbox=brig-a", "route=inventory", "grant=g-1",
		"cause=call", "expires="+g.ExpiresAt.UTC().Format(time.RFC3339)); len(lines) != 1 {
		t.Errorf("the audit lines of the revoke: %q", lines)
	}
	if n := len(rig.up.requests()); n != 1 {
		t.Errorf("the upstream saw %d requests, want the one before the revoke", n)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Errorf("status still lists %+v after the revoke", got)
	}
	// A grant that is gone cannot be revoked twice.
	var refused *injector.RefusedError
	if _, err := rig.client.Ungrant("brig-a", "g-1"); !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("a second ungrant = %v, want a 404 refusal", err)
	}
}

// An expiry does what a revoke does, with no call: within a second of it
// the next request is refused and the open upstream connection is closed.
func TestAGrantExpiresByItself(t *testing.T) {
	var (
		rig   *grantRig
		g     injector.GrantRequest
		token string
	)
	// The request before the expiry has to be answered before the grant's
	// timer runs. Under the race detector on a loaded machine it can take
	// longer than the grant lives, and is then refused or cut as it should
	// be. That says nothing of the expiry, so the test starts again with a
	// grant that lives twice as long. A wrong answer that came before the
	// expiry still fails it.
	for ttl := 700 * time.Millisecond; ; ttl *= 2 {
		rig = newGrantRig(t)
		rig.register(t)
		g = in("g-1", fakeGrantValue, ttl)
		rig.grant(t, "inventory", g)
		token = rig.mint(t, "brig-a", "inventory")
		got := rig.send(t, "brig-a", "inventory", token, "/v2/items")
		open := rig.up.open.Load()
		if time.Now().After(g.ExpiresAt) && ttl < 10*time.Second {
			t.Logf("the request before the expiry was answered after it, with a grant of %s; again with one of %s",
				ttl, 2*ttl)
			continue
		}
		if got != http.StatusOK {
			t.Fatalf("a request before the expiry got %d", got)
		}
		if open != 1 {
			t.Fatalf("the upstream holds %d connections before the expiry, want 1", open)
		}
		break
	}
	time.Sleep(time.Until(g.ExpiresAt))
	// Before any request is sent: the expiry closes the connection by
	// itself, and does not wait for a request to find the grant expired.
	waitWithin(t, time.Until(g.ExpiresAt.Add(time.Second)), "the upstream connection of the expired grant to close",
		func() bool { return rig.up.open.Load() == 0 })
	rig.refusedWithin(t, time.Until(g.ExpiresAt.Add(time.Second)), "inventory", token)
	if lines := auditWith(t, rig.dir, "msg=grant.expire", "sandbox=brig-a", "route=inventory", "grant=g-1",
		"expires="+g.ExpiresAt.UTC().Format(time.RFC3339)); len(lines) != 1 {
		t.Errorf("the audit lines of the expiry: %q", lines)
	}
	// Read once the expiry's line is there: auditWith waits for a line, and
	// this one must not come.
	if blob, err := os.ReadFile(filepath.Join(rig.dir, injector.AuditName)); err != nil ||
		strings.Contains(string(blob), "msg=grant.revoke") {
		t.Errorf("an expiry was recorded as a revoke (%v):\n%s", err, blob)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Errorf("status lists %+v after the expiry", got)
	}
	if n := len(rig.up.requests()); n != 1 {
		t.Errorf("the upstream saw %d requests, want the one before the expiry", n)
	}
}

// A grant past its expiry is refused by the clock, whether or not its timer
// has run: a host that slept through the expiry wakes with the timer still
// pending, and the first request must not ride the expired grant.
func TestAGrantPastItsExpiryIsRefusedBeforeItsTimerRuns(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	up := newGrantUpstream(t)
	rig := &grantRig{up: up}
	rig.running = startBrokerWith(t, serverConfig{dir: shortDir(t), transport: transportTo(up.Server), now: clock}, nil)
	rig.register(t)
	rig.grant(t, "inventory", injector.GrantRequest{GrantID: "g-1", Value: fakeGrantValue, ExpiresAt: clock().Add(time.Hour)})
	token := rig.mint(t, "brig-a", "inventory")
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request before the expiry got %d", got)
	}
	// The clock passes the expiry. The timer, set for an hour, has not run.
	mu.Lock()
	now = now.Add(time.Hour)
	mu.Unlock()
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Errorf("status lists %+v at the expiry", got)
	}
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusForbidden {
		t.Fatalf("a request at the expiry got %d, want 403", got)
	}
	if lines := auditWith(t, rig.dir, "msg=grant.expire", "grant=g-1"); len(lines) != 1 {
		t.Errorf("the audit lines of the expiry: %q", lines)
	}
	waitFor(t, "the upstream connection of the expired grant to close", func() bool { return up.open.Load() == 0 })
	if n := len(up.requests()); n != 1 {
		t.Errorf("the upstream saw %d requests, want the one before the expiry", n)
	}
}

// A request that is upstream when its grant is revoked is ended, and the
// revoke is answered only after it has.
func TestRevokingAGrantEndsARequestInFlight(t *testing.T) {
	rig := newGrantRig(t)
	rig.register(t)
	rig.grant(t, "inventory", in("g-1", fakeGrantValue, time.Hour))
	token := rig.mint(t, "brig-a", "inventory")
	var ended atomic.Bool
	done := make(chan int, 1)
	go func() {
		got := rig.send(t, "brig-a", "inventory", token, "/v2/hang")
		ended.Store(true)
		done <- got
	}()
	<-rig.up.arrived
	start := time.Now()
	if _, err := rig.client.Ungrant("brig-a", "g-1"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the revoke took %s with one request in flight", took)
	}
	// The broker's handler has returned by now. The guest's client reads
	// the answer a moment later.
	select {
	case got := <-done:
		if got != http.StatusBadGateway {
			t.Errorf("the request its grant's revoke ended got %d, want 502", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the request still runs after its grant was revoked")
	}
	if lines := auditWith(t, rig.dir, "route=inventory", "check=grant.ended", "grant=g-1"); len(lines) != 1 {
		t.Errorf("the audit lines of the request the revoke ended: %q", lines)
	}
	waitFor(t, "the upstream connection to close", func() bool { return rig.up.open.Load() == 0 })
}

// A grant is refused for a sandbox nobody registered, for a route the
// sandbox does not have, and for a route whose policy does not ask for one.
// That route still resolves from the store afterwards.
func TestAGrantIsRefusedWhereNoneIsAskedFor(t *testing.T) {
	rig := newGrantRig(t)
	rig.register(t)
	var refused *injector.RefusedError
	_, err := rig.client.GrantRoute("brig-none", "inventory", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("a grant for an unregistered sandbox = %v, want a 404 refusal", err)
	}
	_, err = rig.client.GrantRoute("brig-a", "nowhere", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("a grant for a route the sandbox does not have = %v, want a 404 refusal", err)
	}
	_, err = rig.client.GrantRoute("brig-a", "github", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusConflict ||
		!strings.Contains(refused.Message, "credential.grant: required") {
		t.Errorf("a grant for a route that names a secret = %v, want a 409 that names credential.grant", err)
	}
	// An MCP grant needs the MCP registration, which this sandbox lacks.
	_, err = rig.client.GrantMCP("brig-a", "nofire", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("an mcp grant for a sandbox without mcp servers = %v, want a 404 refusal", err)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Fatalf("a refused grant is live: %+v", got)
	}
	token := rig.mint(t, "brig-a", "github")
	if got := rig.send(t, "brig-a", "github", token, "/brig-sh/brig.git/info/refs"); got != http.StatusOK {
		t.Fatalf("the route that names a secret got %d after the refused grant", got)
	}
	seen := rig.up.requests()
	if len(seen) != 1 {
		t.Fatalf("the upstream saw %d requests, want 1", len(seen))
	}
	for name, values := range seen[0] {
		for _, v := range values {
			if strings.Contains(v, fakeGrantValue) {
				t.Errorf("the refused grant's value reached the upstream in %s", name)
			}
		}
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+fakeGitHub))
	if got := seen[0].Get("Authorization"); got != want {
		t.Errorf("the route that names a secret sent %q, want the secret of the store", got)
	}
	if n := rig.storeReads(); n == 0 {
		t.Error("the route that names a secret did not read the store")
	}
}

// A grant body is checked before anything is held: its expiry, its value and
// its id. No refusal repeats the value, and none leaves a grant behind.
func TestAMalformedGrantIsRefused(t *testing.T) {
	rig := newGrantRig(t)
	rig.register(t)
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	body := func(id, value, expires string) string {
		return `{"grantId":"` + id + `","value":"` + value + `","expiresAt":"` + expires + `"}`
	}
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"expired":           {body("g-1", fakeGrantValue, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)), "is not after now"},
		"too far ahead":     {body("g-1", fakeGrantValue, time.Now().Add(25*time.Hour).UTC().Format(time.RFC3339)), "is more than 24h0m0s ahead"},
		"not a time":        {body("g-1", fakeGrantValue, "tomorrow"), "is not an RFC 3339 time"},
		"no expiry":         {`{"grantId":"g-1","value":"` + fakeGrantValue + `"}`, "is not an RFC 3339 time"},
		"empty value":       {body("g-1", "", soon), "the value of a grant is empty"},
		"value too large":   {body("g-1", fakeGrantValue+strings.Repeat("a", injector.GrantMaxValue), soon), "is more than 16384 bytes"},
		"value with a line": {body("g-1", fakeGrantValue+`\nX-Other: 1`, soon), "is one line"},
		"value with spaces": {body("g-1", " "+fakeGrantValue, soon), "no white space at either end"},
		"value a document":  {body("g-1", `{\"token\":\"`+fakeGrantValue+`\"}`, soon), "is a JSON document"},
		// The request path reads past a byte order mark, and any other format
		// character, to find the document. Placed, such a value would be
		// answered as active and then fail every request with grant.value.
		"BOM then document": {body("g-1", "\ufeff"+`{\"token\":\"`+fakeGrantValue+`\"}`, soon), "is a JSON document"},
		"ZWSP, a document":  {body("g-1", "\u200b"+`{\"token\":\"`+fakeGrantValue+`\"}`, soon), "is a JSON document"},
		"value not UTF-8":   {body("g-1", fakeGrantValue+"\xff", soon), "is not valid UTF-8"},
		"value a surrogate": {body("g-1", fakeGrantValue+`\udc80`, soon), "is not valid UTF-8"},
		"value with U+FFFD": {body("g-1", fakeGrantValue+"\ufffd", soon), "is not valid UTF-8"},
		"no id":             {body("", fakeGrantValue, soon), "the grant id is not"},
		"id with a slash":   {body("a/b", fakeGrantValue, soon), "the grant id is not"},
		"id is dots":        {body("..", fakeGrantValue, soon), "the grant id is not"},
		"id too long":       {body(strings.Repeat("g", injector.GrantMaxID+1), fakeGrantValue, soon), "the grant id is not"},
		"value in the id":   {body(fakeGrantValue+" x", fakeGrantValue, soon), "the grant id is not"},
		"unknown field":     {`{"grantId":"g-1","value":"` + fakeGrantValue + `","expiresAt":"` + soon + `","note":"x"}`, "malformed grant"},
		"not an object":     {`"` + fakeGrantValue + `"`, "malformed grant"},
		"cut short":         {`{"grantId":"g-1","value":"` + fakeGrantValue, "malformed grant"},
		"two objects":       {body("g-1", fakeGrantValue, soon) + body("g-2", fakeGrantValue, soon), "malformed grant"},
		"value not a text":  {`{"grantId":"g-1","value":12345,"expiresAt":"` + soon + `"}`, "malformed grant"},
	} {
		t.Run(name, func(t *testing.T) {
			status, answer := rig.control(t, http.MethodPut, "/sandboxes/brig-a/grants/inventory", tc.body)
			if status != http.StatusBadRequest || !strings.Contains(answer, tc.want) {
				t.Errorf("answered %d %q, want 400 with %q", status, answer, tc.want)
			}
			if strings.Contains(answer, fakeGrantValue) {
				t.Errorf("the refusal repeats the value: %q", answer)
			}
		})
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Errorf("a refused grant is live: %+v", got)
	}
	token := rig.mint(t, "brig-a", "inventory")
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusForbidden {
		t.Errorf("a request after only refused grants got %d, want 403", got)
	}
}

// A second grant for the same target replaces the first in one step: the
// next request carries the new value, only the new grant is listed, and
// while grants replace one another no request finds the target without one.
func TestASecondGrantReplacesTheFirst(t *testing.T) {
	rig := newGrantRig(t)
	rig.register(t)
	rig.grant(t, "inventory", in("g-1", fakeGrantValue, time.Hour))
	token := rig.mint(t, "brig-a", "inventory")
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request with the first grant got %d", got)
	}
	rig.grant(t, "inventory", in("g-2", otherGrantValue, time.Hour))
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request with the second grant got %d", got)
	}
	seen := rig.up.requests()
	if len(seen) != 2 || seen[0].Get("X-Api-Key") != fakeGrantValue || seen[1].Get("X-Api-Key") != otherGrantValue {
		t.Fatalf("the upstream saw %v, want the first value and then the second", seen)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != "g-2" {
		t.Errorf("status lists %+v, want g-2 alone", got)
	}
	if lines := auditWith(t, rig.dir, "msg=grant.revoke", "grant=g-1", "cause=replaced"); len(lines) != 1 {
		t.Errorf("the audit lines of the replaced grant: %q", lines)
	}
	var refused *injector.RefusedError
	if _, err := rig.client.Ungrant("brig-a", "g-1"); !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("ungrant of the replaced grant = %v, want a 404 refusal", err)
	}
	// An id names one grant of the sandbox: the same id on another target
	// is refused, and replacing a grant under its own id is not.
	rig.register(t, grantedRoute(), grantedPresetRoute())
	rig.grant(t, "inventory", in("g-2", otherGrantValue, time.Hour))
	if _, err := rig.client.GrantRoute("brig-a", "anthropic", in("g-2", fakeGrantValue, time.Hour)); !errors.As(err, &refused) ||
		refused.Status != http.StatusConflict {
		t.Errorf("a grant id live on another target = %v, want a 409 refusal", err)
	}
	rig.grant(t, "inventory", in("g-2", fakeGrantValue, time.Hour))

	// While grants replace one another, a request is served or cut with the
	// grant it rode, and never told that there is none. A replacement cuts
	// the requests on the grant it replaces, and under the race detector a
	// request takes longer than a replacement, so every request of the storm
	// may be cut: none is required to be served while it lasts. Each answer
	// is counted, and one that is neither a 200 nor the cut of its grant
	// fails the test.
	token = rig.mint(t, "brig-a", "inventory")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	outcomes := map[string]int{}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				outcome := stormOutcome(rig, token)
				mu.Lock()
				outcomes[outcome]++
				mu.Unlock()
			}
		}()
	}
	for i := range 40 {
		value := fakeGrantValue
		if i%2 == 1 {
			value = otherGrantValue
		}
		rig.grant(t, "inventory", in("g-2", value, time.Hour))
	}
	close(stop)
	wg.Wait()
	ran := 0
	for outcome, n := range outcomes {
		ran += n
		switch outcome {
		case "served", "cut":
		case "missing":
			t.Errorf("%d requests found no grant while one replaced another", n)
		default:
			t.Errorf("%d requests while grants replaced one another were answered %s", n, outcome)
		}
	}
	if ran == 0 {
		t.Error("no request ran while grants replaced one another")
	}
	// Once the grants stop changing, a request is served with the value of
	// the grant that stands, the last one placed. It is marked, since a
	// request the storm cut can still reach the upstream after it.
	req := stormRequest(rig, token)
	req.Header.Set("X-Storm-Test", "after-the-storm")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a request after the grants stopped changing got %d, want 200", resp.StatusCode)
	}
	var after []string
	for _, h := range rig.up.requests() {
		if h.Get("X-Storm-Test") == "after-the-storm" {
			after = append(after, h.Get("X-Api-Key"))
		}
	}
	switch {
	case len(after) != 1:
		t.Errorf("the request after the grants stopped changing went upstream %d times, want once", len(after))
	case after[0] != otherGrantValue:
		t.Error("the request after the grants stopped changing carried another value than the last grant's")
	}
}

// stormRequest is a request on the granted route of brig-a with token.
func stormRequest(rig *grantRig, token string) *http.Request {
	url := fmt.Sprintf("http://127.0.0.1:%d/brig-a/r/inventory/v2/items", rig.srv.port)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(`{}`))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

// stormOutcome sends one request on the granted route of brig-a and names
// its answer: served, cut by the end of the grant it rode, missing a grant,
// or what else it was. It runs off the test's goroutine, so a transport
// error is an outcome and not a t.Fatal.
func stormOutcome(rig *grantRig, token string) string {
	resp, err := http.DefaultClient.Do(stormRequest(rig, token))
	if err != nil {
		return "with a transport error: " + err.Error()
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		return "served"
	case resp.StatusCode == http.StatusForbidden:
		return "missing"
	// Only the grant.ended refusal says this, and it names no value.
	case resp.StatusCode == http.StatusBadGateway &&
		strings.Contains(string(body), "was revoked or expired while the request was in flight"):
		return "cut"
	}
	return fmt.Sprintf("%d %q", resp.StatusCode, strings.TrimSpace(string(body)))
}

// The grants of a sandbox go with its registration: when another
// registration replaces it, when it is removed, and when it is revoked. The
// same registration again changes nothing, as for its tokens, and keeps
// them.
func TestGrantsGoWithTheRegistration(t *testing.T) {
	for name, drop := range map[string]func(t *testing.T, rig *grantRig){
		"registered again with other routes": func(t *testing.T, rig *grantRig) {
			rig.register(t, grantedRoute())
		},
		"removed": func(t *testing.T, rig *grantRig) {
			if _, err := rig.client.RemoveSandbox("brig-a"); err != nil {
				t.Fatal(err)
			}
		},
		"revoked": func(t *testing.T, rig *grantRig) {
			if _, err := rig.client.Revoke("brig-a", injector.RevokeRequest{By: "test"}); err != nil {
				t.Fatal(err)
			}
			if _, err := rig.client.Reinstate("brig-a"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newGrantRig(t)
			rig.register(t)
			rig.grant(t, "inventory", in("g-1", fakeGrantValue, time.Hour))
			token := rig.mint(t, "brig-a", "inventory")
			if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
				t.Fatalf("a request with the grant got %d", got)
			}
			// The same registration again is the one every exec sends.
			rig.register(t)
			if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
				t.Fatalf("a request after the same registration again got %d, want the grant kept", got)
			}

			// The grant goes at the drop itself, and not when the name is
			// registered next: until then it would sit in memory under a
			// name no sandbox has.
			drop(t, rig)
			if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
				t.Fatalf("status lists %+v once the registration was dropped", got)
			}
			if lines := auditWith(t, rig.dir, "msg=grant.revoke", "grant=g-1", "cause=sandbox"); len(lines) != 1 {
				t.Errorf("the audit lines of the dropped grant: %q", lines)
			}
			waitFor(t, "the upstream connection of the dropped grant to close",
				func() bool { return rig.up.open.Load() == 0 })
			rig.register(t, grantedRoute())
			if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
				t.Fatalf("status lists %+v for the registration that followed", got)
			}
			token = rig.mint(t, "brig-a", "inventory")
			if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusForbidden {
				t.Errorf("a request of the registration that followed got %d, want 403", got)
			}
			if n := len(rig.up.requests()); n != 2 {
				t.Errorf("the upstream saw %d requests, want the two before the drop", n)
			}
		})
	}
}

// A registration the broker refuses changes nothing: the registration before
// it keeps serving, and so do its grants. The grants of a sandbox go when a
// changed registration is taken, and not when one is sent.
//
// Measured before the drop moved behind the registration: each of these
// refused registrations revoked the grant with cause=sandbox, the request
// through the old registration was answered 403 with check=grant.missing,
// and whoever placed the grant was not told.
func TestARefusedRegistrationKeepsTheGrants(t *testing.T) {
	plain := grantedRoute()
	plain.Route.Upstream = "http://inventory.example.com"
	relayed := grantedRoute()
	relayed.Route.Mode = "relay"
	for name, routes := range map[string][]injector.Route{
		// The Handler refuses these two, after every check of the server.
		"a route name twice":           {grantedRoute(), grantedRoute()},
		"a mode with nothing to serve": {relayed},
		// The expansion of the route refuses this one, before the Handler
		// sees it. It kept the grants before the drop moved, too.
		"an upstream that is not https": {plain},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newGrantRig(t)
			rig.register(t)
			g := in("g-1", fakeGrantValue, time.Hour)
			rig.grant(t, "inventory", g)
			token := rig.mint(t, "brig-a", "inventory")

			var refused *injector.RefusedError
			err := rig.client.AddSandbox(injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: routes})
			if !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
				t.Fatalf("the changed registration = %v, want a 400 refusal", err)
			}

			if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != "g-1" ||
				got[0].Route != "inventory" || !got[0].ExpiresAt.Equal(g.ExpiresAt) {
				t.Errorf("status lists %+v after the refused registration, want g-1 as it was placed", got)
			}
			// The token of the old registration is still good, and its request
			// still carries the granted value to the old upstream.
			if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
				t.Errorf("a request through the old registration got %d, want 200", got)
			}
			seen, hosts := rig.up.requests(), rig.up.sentTo()
			if len(seen) != 1 || seen[0].Get("X-Api-Key") != fakeGrantValue || hosts[0] != "inventory.example.com" {
				t.Errorf("the upstream saw %d requests, to %q, want one to the old upstream with the granted value",
					len(seen), hosts)
			}
			// The request's own line is the last one written. Once it is there,
			// a line of a revoke would be there too.
			if lines := auditWith(t, rig.dir, "sandbox=brig-a", "route=inventory", "status="); len(lines) != 1 ||
				!strings.Contains(lines[0], "status=200") || !strings.Contains(lines[0], "grant=g-1") {
				t.Errorf("the audit lines of the request through the old registration: %q", lines)
			}
			blob, err := os.ReadFile(filepath.Join(rig.dir, injector.AuditName))
			if err != nil {
				t.Fatal(err)
			}
			for _, gone := range []string{"msg=grant.revoke", "msg=grant.expire", "check=grant.missing"} {
				if strings.Contains(string(blob), gone) {
					t.Errorf("the audit log holds %s after a registration that was refused:\n%s", gone, blob)
				}
			}
			// The grant is still one that a revoke finds, and ends.
			if got, err := rig.client.Ungrant("brig-a", "g-1"); err != nil || got.State != injector.GrantRevoked {
				t.Errorf("ungrant after the refused registration = %+v, %v", got, err)
			}
		})
	}
}

// A changed registration is taken before the grants of the one it replaces
// are dropped, so a request of the new registration can find a grant of the
// old one in the table. The table refuses it: the grant is for the
// registration it was placed for, and that one alone is handed its value.
func TestAGrantOfTheRegistrationBeforeIsRefusedToTheNext(t *testing.T) {
	var lines []string
	table := newGrantTable(nil, time.Now, func(msg string, _ ...any) { lines = append(lines, msg) })
	target := grantTarget{kind: grantOfRoute, sandbox: "brig-a", name: "inventory"}
	if _, err := table.put(target, 7, "g-1", []byte(fakeGrantValue), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, next := range []uint64{8, 6, 0} {
		if use, err := table.Use("brig-a", "inventory", next); !errors.Is(err, broker.ErrGrantRegistration) || use != nil {
			t.Errorf("a request under registration %d was handed a grant placed for 7 (%t), with the error %v, "+
				"want ErrGrantRegistration and no grant", next, use != nil, err)
		}
		if g, err := table.use(target, next); !errors.Is(err, broker.ErrGrantRegistration) || g != nil {
			t.Errorf("use, which an MCP call goes through, under registration %d was handed a grant placed for 7 (%t), with the error %v",
				next, g != nil, err)
		}
	}
	// The refusals ended nothing, and its own registration is still served.
	use, err := table.Use("brig-a", "inventory", 7)
	if err != nil || use.ID != "g-1" || string(use.Value) != fakeGrantValue {
		t.Fatalf("a use under the grant's own registration failed or carried another grant: %v", err)
	}
	use.Done()
	if len(lines) != 0 {
		t.Errorf("the refusals wrote the audit lines %q, want the grant left as it was", lines)
	}
	table.drop("brig-a", causeSandbox, grantOfRoute)
	if _, err := table.Use("brig-a", "inventory", 7); !errors.Is(err, broker.ErrNoGrant) {
		t.Errorf("a use after the drop = %v, want ErrNoGrant", err)
	}
}

// A broker that stops holds no grant when it starts again: nothing was
// written that the next one could read.
func TestABrokerRestartLeavesNoGrant(t *testing.T) {
	dir, up := shortDir(t), newGrantUpstream(t)
	rig := newGrantRigIn(t, dir, up)
	rig.register(t)
	rig.grant(t, "inventory", in("g-1", fakeGrantValue, time.Hour))
	if got := rig.send(t, "brig-a", "inventory", rig.mint(t, "brig-a", "inventory"), "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request with the grant got %d", got)
	}
	rig.stop()
	if lines := auditWith(t, dir, "msg=grant.revoke", "grant=g-1", "cause=stop"); len(lines) != 1 {
		t.Errorf("the audit lines of the grant a stop dropped: %q", lines)
	}
	// The upstream sees the close a moment after the broker made it.
	waitFor(t, "the stopped broker's upstream connections to close", func() bool { return up.open.Load() == 0 })
	assertNowhere(t, dir, fakeGrantValue)

	next := newGrantRigIn(t, dir, up)
	if got := next.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Fatalf("the broker started again with grants: %+v", got)
	}
	next.register(t)
	if got := next.send(t, "brig-a", "inventory", next.mint(t, "brig-a", "inventory"), "/v2/items"); got != http.StatusForbidden {
		t.Errorf("a request after the restart got %d, want 403", got)
	}
	if n := len(up.requests()); n != 1 {
		t.Errorf("the upstream saw %d requests, want the one before the restart", n)
	}
}

// assertNowhere fails when any file under dir holds value, as it is or in
// base64.
func assertNowhere(t *testing.T, dir, value string) {
	t.Helper()
	spellings := []string{value, base64.StdEncoding.EncodeToString([]byte(value)),
		base64.RawURLEncoding.EncodeToString([]byte(value))}
	files := 0
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, s := range spellings {
			if strings.Contains(string(blob), s) {
				t.Errorf("%s holds the granted value", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatalf("no file under %s was read", dir)
	}
}

// The granted value is in the broker's memory and nowhere else: after
// grants were placed, used, refused, replaced, revoked and left to expire,
// on a route and on an MCP server, no file under the broker's directory
// holds it, neither log does, and no answer or error of a control call does.
func TestTheGrantedValueIsWrittenNowhere(t *testing.T) {
	rig := newGrantRig(t)
	added, err := rig.client.Add(injector.Sandbox{ID: "brig-a", Profile: "claude-code",
		Routes: []injector.Route{grantedRoute(), githubRoute()}, BrigInternal: internalA})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.client.AddMCP(injector.MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []injector.MCPServer{grantedMCP()}, BrigInternal: internalA}); err != nil {
		t.Fatal(err)
	}
	guest := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	// said collects every answer and error a control call gave.
	var said []string
	say := func(v any, err error) {
		said = append(said, strings.TrimSpace(strings.Join([]string{toText(v), toText(err)}, " ")))
	}
	raw := func(method, path, body string) {
		status, answer := rig.control(t, method, path, body)
		said = append(said, http.StatusText(status)+" "+answer)
	}
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	grantBody := `{"grantId":"g-raw","value":"` + fakeGrantValue + `","expiresAt":"` + soon + `"}`

	// Every refusal a grant can meet, each with the value in its body.
	say(rig.client.GrantRoute("brig-none", "inventory", in("g-1", fakeGrantValue, time.Hour)))
	say(rig.client.GrantRoute("brig-a", "github", in("g-1", fakeGrantValue, time.Hour)))
	say(rig.client.GrantRoute("brig-a", "inventory", in("g-1", fakeGrantValue, -time.Hour)))
	say(rig.client.GrantRoute("brig-a", "inventory", in("g-1", fakeGrantValue+"\n", time.Hour)))
	say(rig.client.GrantRoute("brig-a", "inventory", in("g-1", `{"token":"`+fakeGrantValue+`"}`, time.Hour)))
	say(rig.client.GrantRoute("brig-a", "inventory", in(fakeGrantValue+"/", fakeGrantValue, time.Hour)))
	say(rig.client.GrantMCP("brig-a", "nowhere", in("g-1", fakeGrantValue, time.Hour)))
	raw(http.MethodPut, "/sandboxes/brig-a/grants/inventory", grantBody[:len(grantBody)-9])
	raw(http.MethodPut, "/sandboxes/brig-a/grants/inventory", strings.Replace(grantBody, `"value"`, `"valve"`, 1))
	raw(http.MethodPut, "/sandboxes/brig-a/grants/inventory", `{"grantId":"`+fakeGrantValue+` ","value":"x","expiresAt":"`+soon+`"}`)
	raw(http.MethodPut, "/sandboxes/brig-a/grants/inventory", `{"grantId":"g","value":"x","expiresAt":"`+fakeGrantValue+`"}`)
	raw(http.MethodPost, "/sandboxes/brig-a/grants/inventory", grantBody)
	raw(http.MethodPut, "/sandboxes/brig-a/grants/in%20ventory", grantBody)

	// The grants at work, on the route and on the MCP server.
	say(rig.client.GrantRoute("brig-a", "inventory", in("g-route", fakeGrantValue, time.Hour)))
	say(rig.client.GrantMCP("brig-a", "nofire", in("g-mcp", fakeGrantValue, time.Hour)))
	say(rig.client.GrantMCP("brig-a", "nofire", in("g-route", fakeGrantValue, time.Hour)))
	// The sandbox reaches brig.internal, so its routes are served there and
	// not on the loopback port.
	token := rig.mint(t, "brig-a", "inventory")
	if got, err := post(guest, "/brig-a/r/inventory/v2/items", token); err != nil || got != http.StatusOK {
		t.Fatalf("a request on the granted route: %d %v", got, err)
	}
	mcpToken, err := rig.client.MintMCP(injector.MCPMintRequest{Sandbox: "brig-a"})
	if err != nil {
		t.Fatal(err)
	}
	status, answer, err := rpc(guest, "/brig-a/mcp/nofire", mcpToken, rpcCallSearch)
	if err != nil || status != http.StatusOK {
		t.Fatalf("a call on the granted mcp server: %d %q %v", status, answer, err)
	}
	if strings.Contains(answer, fakeGrantValue) {
		t.Errorf("the guest's answer holds the granted value: %q", answer)
	}
	sent := 0
	for _, h := range rig.up.requests() {
		if h.Get("X-Api-Key") == fakeGrantValue || h.Get("Authorization") == "Bearer "+fakeGrantValue {
			sent++
		}
	}
	if sent != 2 {
		t.Fatalf("the upstream got the granted value on %d requests, want the route's and the server's", sent)
	}
	say(rig.client.Status())
	raw(http.MethodGet, "/status", "")

	// Replaced, revoked, left to expire, and dropped with the registration.
	say(rig.client.GrantRoute("brig-a", "inventory", in("g-route-2", fakeGrantValue, time.Hour)))
	say(rig.client.Ungrant("brig-a", "g-route-2"))
	say(rig.client.Ungrant("brig-a", "g-route-2"))
	raw(http.MethodDelete, "/sandboxes/brig-a/grants/"+fakeGrantValue+"%20", "")
	short := in("g-short", fakeGrantValue, 300*time.Millisecond)
	say(rig.client.GrantRoute("brig-a", "inventory", short))
	time.Sleep(time.Until(short.ExpiresAt.Add(100 * time.Millisecond)))
	if got, err := post(guest, "/brig-a/r/inventory/v2/items", token); err != nil || got != http.StatusForbidden {
		t.Errorf("a request after the expiry: %d %v, want 403", got, err)
	}
	say(rig.client.RemoveService(mcpKind, "brig-a"))
	say(rig.client.Status())
	say(rig.client.RemoveSandbox("brig-a"))

	for _, s := range said {
		if strings.Contains(s, fakeGrantValue) {
			t.Errorf("a control call answered with the granted value: %q", s)
		}
	}
	// The lines the test looks for are there, so the grep below reads logs
	// that recorded the grants.
	for _, want := range [][]string{
		{"msg=grant ", "grant=g-route", "route=inventory"},
		{"msg=grant ", "grant=g-mcp", "kind=mcp", "server=nofire"},
		{"route=inventory", "status=200", "grant=g-route"},
		{"kind=mcp", "verdict=forwarded", "grant=g-mcp"},
		{"msg=grant.revoke", "grant=g-route-2", "cause=call"},
		{"msg=grant.expire", "grant=g-short"},
		{"msg=grant.revoke", "grant=g-mcp", "cause=sandbox"},
	} {
		if lines := auditWith(t, rig.dir, want...); len(lines) == 0 {
			t.Errorf("no audit line holds %q", want)
		}
	}
	rig.stop()
	for _, name := range []string{injector.AuditName, injector.LogName} {
		blob, err := os.ReadFile(filepath.Join(rig.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(blob) == 0 {
			t.Errorf("%s is empty, so it proves nothing", name)
		}
		if strings.Contains(string(blob), fakeGrantValue) {
			t.Errorf("%s holds the granted value", name)
		}
	}
	assertNowhere(t, rig.dir, fakeGrantValue)
}

// toText spells a control answer or its error, as a caller that prints
// either would.
func toText(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case error:
		return v.Error()
	}
	return strings.NewReplacer("\n", " ").Replace(strings.TrimSpace(fmt.Sprintf("%+v", v)))
}

// The calls brig broker grant and ungrant make reach a running broker by its
// directory, and neither starts nor stops one: a broker started for a grant
// would have no sandbox to grant to, and one stopped after it would take the
// grant with it.
func TestTheCLICallsNeitherStartNorStopABroker(t *testing.T) {
	rig := newGrantRig(t)
	rig.register(t)
	g := in("g-1", fakeGrantValue, time.Hour)
	if got, err := injector.GrantRoute(rig.dir, "brig-a", "inventory", g); err != nil || got.State != injector.GrantActive {
		t.Fatalf("GrantRoute = %+v, %v", got, err)
	}
	if got := rig.send(t, "brig-a", "inventory", rig.mint(t, "brig-a", "inventory"), "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request after the grant got %d: the broker did not keep it", got)
	}
	if got, err := injector.Ungrant(rig.dir, "brig-a", "g-1"); err != nil || got.State != injector.GrantRevoked {
		t.Fatalf("Ungrant = %+v, %v", got, err)
	}
	var refused *injector.RefusedError
	if _, err := injector.GrantMCP(rig.dir, "brig-a", "nofire", g); !errors.As(err, &refused) ||
		refused.Status != http.StatusNotFound {
		t.Errorf("GrantMCP for a sandbox without mcp servers = %v, want a 404 refusal", err)
	}
	if _, err := rig.client.Status(); err != nil {
		t.Errorf("the broker does not answer after the calls: %v", err)
	}

	empty := shortDir(t)
	if _, err := injector.GrantRoute(empty, "brig-a", "inventory", g); !errors.Is(err, injector.ErrNotRunning) {
		t.Errorf("GrantRoute with no broker = %v, want ErrNotRunning", err)
	}
	if _, err := injector.GrantMCP(empty, "brig-a", "nofire", g); !errors.Is(err, injector.ErrNotRunning) {
		t.Errorf("GrantMCP with no broker = %v, want ErrNotRunning", err)
	}
	if _, err := injector.Ungrant(empty, "brig-a", "g-1"); !errors.Is(err, injector.ErrNotRunning) {
		t.Errorf("Ungrant with no broker = %v, want ErrNotRunning", err)
	}
	if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
		t.Errorf("the calls left %d entries in a directory with no broker (%v): one was started", len(entries), err)
	}
}

// heldRequest is a request on a route that the broker has authorized and
// whose body it waits for.
type heldRequest struct {
	conn net.Conn
	br   *bufio.Reader
}

// hold sends the head of a request on route of sandbox to the loopback port,
// and returns once the broker reads its body. The request asks for 100
// Continue, which the server sends when the handler first reads the body, and
// the handler reads it only after it has verified the token. So the request
// is authorized under the registration of this moment, and held.
func (r *running) hold(t *testing.T, sandbox, route, token, path string) *heldRequest {
	t.Helper()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.srv.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "POST /%s/r/%s%s HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\n"+
		"Expect: 100-continue\r\nContent-Length: 2\r\n\r\n", sandbox, route, path, token); err != nil {
		t.Fatal(err)
	}
	h := &heldRequest{conn: conn, br: bufio.NewReader(conn)}
	if line, err := h.br.ReadString('\n'); err != nil || !strings.Contains(line, "100 Continue") {
		t.Fatalf("the held request was answered %q, %v, want 100 Continue", line, err)
	}
	if _, err := h.br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	return h
}

// release sends the body the broker waits for, and returns the status and
// the body of the answer.
func (h *heldRequest) release(t *testing.T) (int, string) {
	t.Helper()
	if _, err := io.WriteString(h.conn, "{}"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(h.br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(body)
}

// A grant is used only by the registration it was placed for. The guest
// holds a request on its body, for up to the body timeout, after its token
// was checked. Meanwhile the sandbox is registered again with another
// upstream for the same route name, and a grant is placed for that
// registration. The held request still forwards to the old upstream, so the
// new grant is refused to it, and the value reaches the new upstream alone.
//
// Measured before the grant recorded its registration: the held request was
// answered 200, and the old upstream got the value of the new grant.
func TestAGrantIsUsedOnlyByTheRegistrationItWasPlacedFor(t *testing.T) {
	const oldHost, newHost = "inventory.example.com", "inventory.other.example"
	rig := newGrantRig(t)
	rig.register(t, grantedRoute())
	rig.grant(t, "inventory", in("g-1", fakeGrantValue, time.Hour))
	held := rig.hold(t, "brig-a", "inventory", rig.mint(t, "brig-a", "inventory"), "/v2/items")

	moved := grantedRoute()
	moved.Route.Upstream = "https://" + newHost
	rig.register(t, moved)
	if lines := auditWith(t, rig.dir, "msg=grant.revoke", "grant=g-1", "cause=sandbox"); len(lines) != 1 {
		t.Fatalf("the audit lines of the grant of the old registration: %q", lines)
	}
	rig.grant(t, "inventory", in("g-2", otherGrantValue, time.Hour))

	status, body := held.release(t)
	if status != http.StatusForbidden {
		t.Errorf("the request held across the registration got %d %q, want 403", status, body)
	}
	if strings.Contains(body, otherGrantValue) || strings.Contains(body, fakeGrantValue) {
		t.Errorf("the refusal holds a granted value: %q", body)
	}
	lines := auditWith(t, rig.dir, "sandbox=brig-a", "route=inventory", "status=403", "check=grant.registration")
	if len(lines) != 1 {
		t.Errorf("the audit lines of the refused request: %q", lines)
	}
	for _, l := range lines {
		if strings.Contains(l, "grant=") {
			t.Errorf("the line of a request that was refused a grant names one: %s", l)
		}
	}
	// Nothing was sent: not to the old upstream, and not anywhere else.
	if seen := rig.up.requests(); len(seen) != 0 {
		t.Fatalf("the upstream saw %d requests for a request that was refused, to %q, with X-Api-Key %q",
			len(seen), rig.up.sentTo(), seen[0].Get("X-Api-Key"))
	}
	// The refusal did not end the grant. It is live for its own registration.
	if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != "g-2" {
		t.Errorf("status lists %+v after the refusal, want g-2 alone", got)
	}

	token := rig.mint(t, "brig-a", "inventory")
	if got := rig.send(t, "brig-a", "inventory", token, "/v2/items"); got != http.StatusOK {
		t.Fatalf("a request of the new registration got %d, want 200", got)
	}
	seen, hosts := rig.up.requests(), rig.up.sentTo()
	if len(seen) != 1 || hosts[0] != newHost || seen[0].Get("X-Api-Key") != otherGrantValue {
		t.Fatalf("the upstream saw %d requests, to %q, want one to %s with the value granted to it",
			len(seen), hosts, newHost)
	}
	if slices.Contains(hosts, oldHost) {
		t.Errorf("the old upstream %s was sent a request: %q", oldHost, hosts)
	}
	if lines := auditWith(t, rig.dir, "route=inventory", "status=200", "grant=g-2"); len(lines) != 1 {
		t.Errorf("the audit lines of the request of the new registration: %q", lines)
	}
}

// twoSandboxes is a broker with brig-a and brig-b registered, each with the
// same two granted routes, inventory and anthropic. Whatever the tests below
// place, they place under the same grant id and the same route name in both,
// so the sandbox is all that tells one grant from the other.
func twoSandboxes(t *testing.T) *grantRig {
	t.Helper()
	rig := newGrantRig(t)
	for _, id := range []string{"brig-a", "brig-b"} {
		if err := rig.client.AddSandbox(injector.Sandbox{ID: id, Profile: "claude-code",
			Routes: []injector.Route{grantedRoute(), grantedPresetRoute()}}); err != nil {
			t.Fatal(err)
		}
	}
	return rig
}

// place places a grant for route of sandbox, and fails the test on a refusal.
func (r *grantRig) place(t *testing.T, sandbox, route, id, value string) {
	t.Helper()
	if _, err := r.client.GrantRoute(sandbox, route, in(id, value, time.Hour)); err != nil {
		t.Fatalf("grant %s for route %s of %s: %v", id, route, sandbox, err)
	}
}

// apiKeys is the X-Api-Key of each request the upstream saw, in order.
func (u *grantUpstream) apiKeys() []string {
	var keys []string
	for _, h := range u.requests() {
		keys = append(keys, h.Get("X-Api-Key"))
	}
	return keys
}

// auditNow returns the audit lines that hold every one of want, as the file
// is now. auditWith waits for a line, so a line that must not be there is
// looked for with this, after a line written later has been waited for.
func auditNow(t *testing.T, dir string, want ...string) []string {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(dir, injector.AuditName))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(blob), "\n") {
		hit := l != ""
		for _, w := range want {
			hit = hit && strings.Contains(l, w)
		}
		if hit {
			out = append(out, l)
		}
	}
	return out
}

// The grant table keeps sandboxes apart. Two sandboxes hold grants under the
// same grant id for a route of the same name, and nothing done in one reaches
// the other: not a lookup, not a drop, not a revoke by id, not a replacement,
// and not the check that an id names one grant of a sandbox. Each case names
// the line of the table it guards. With one sandbox registered, as in every
// other grant test, the sandbox term of each of those lines can go and no
// test notices.
func TestTheGrantTableKeepsSandboxesApart(t *testing.T) {
	const thirdGrantValue = "fake-third-granted-value-for-the-broker-tests"

	// Guards the lookup of grantTable.use, t.live[target]: its key holds the
	// sandbox, so the grant of brig-b is not the grant of brig-a's route of
	// the same name.
	t.Run("a request never gets the grant of another sandbox", func(t *testing.T) {
		rig := twoSandboxes(t)
		rig.place(t, "brig-b", "inventory", "g-1", otherGrantValue)
		tokenA, tokenB := rig.mint(t, "brig-a", "inventory"), rig.mint(t, "brig-b", "inventory")
		// Only brig-b has a grant. brig-a has none, and is told so.
		if got := rig.send(t, "brig-a", "inventory", tokenA, "/v2/items"); got != http.StatusForbidden {
			t.Errorf("a request of brig-a, which has no grant, got %d, want 403", got)
		}
		if lines := auditWith(t, rig.dir, "sandbox=brig-a", "route=inventory", "status=403", "check=grant.missing"); len(lines) != 1 {
			t.Errorf("the audit lines of the request of brig-a, want one with check=grant.missing: %q",
				auditNow(t, rig.dir, "sandbox=brig-a", "route=inventory"))
		}
		if keys := rig.up.apiKeys(); len(keys) != 0 {
			t.Fatalf("the upstream saw %d requests for a sandbox without a grant; with the value of brig-b: %t",
				len(keys), slices.Contains(keys, otherGrantValue))
		}
		// Both have one, under the same id. Each request carries its own.
		rig.place(t, "brig-a", "inventory", "g-1", fakeGrantValue)
		for range 3 {
			if got := rig.send(t, "brig-a", "inventory", tokenA, "/v2/items"); got != http.StatusOK {
				t.Fatalf("a request of brig-a got %d", got)
			}
			if got := rig.send(t, "brig-b", "inventory", tokenB, "/v2/items"); got != http.StatusOK {
				t.Fatalf("a request of brig-b got %d", got)
			}
		}
		want := []string{fakeGrantValue, otherGrantValue, fakeGrantValue, otherGrantValue, fakeGrantValue, otherGrantValue}
		keys := rig.up.apiKeys()
		if len(keys) != len(want) {
			t.Fatalf("the upstream saw %d requests, want %d", len(keys), len(want))
		}
		for i := range want {
			if keys[i] != want[i] {
				t.Errorf("request %d did not carry the value granted to its own sandbox", i+1)
			}
		}
		for _, id := range []string{"brig-a", "brig-b"} {
			if got := rig.grantsOf(t, id); len(got) != 1 || got[0].GrantID != "g-1" || got[0].Route != "inventory" {
				t.Errorf("status lists %+v for %s, want its own g-1", got, id)
			}
		}
	})

	// Guards the id check of grantTable.put, other.sandbox == target.sandbox:
	// an id names one grant of a sandbox, and is free in every other.
	t.Run("a grant id of one sandbox is free in another", func(t *testing.T) {
		rig := twoSandboxes(t)
		rig.place(t, "brig-a", "inventory", "g-1", fakeGrantValue)
		// The same id for the same route name, and for another route.
		if _, err := rig.client.GrantRoute("brig-b", "inventory", in("g-1", otherGrantValue, time.Hour)); err != nil {
			t.Errorf("grant g-1 for inventory of brig-b, with g-1 live in brig-a: %v", err)
		}
		if _, err := rig.client.GrantRoute("brig-b", "anthropic", in("g-2", otherGrantValue, time.Hour)); err != nil {
			t.Errorf("grant g-2 for anthropic of brig-b: %v", err)
		}
		if _, err := rig.client.GrantRoute("brig-a", "anthropic", in("g-2", fakeGrantValue, time.Hour)); err != nil {
			t.Errorf("grant g-2 for anthropic of brig-a, with g-2 live in brig-b: %v", err)
		}
		// Inside one sandbox the id is still taken.
		var refused *injector.RefusedError
		if _, err := rig.client.GrantRoute("brig-b", "anthropic", in("g-1", otherGrantValue, time.Hour)); !errors.As(err, &refused) ||
			refused.Status != http.StatusConflict {
			t.Errorf("grant g-1 for a second target of brig-b = %v, want a 409 refusal", err)
		}
		for _, id := range []string{"brig-a", "brig-b"} {
			if got := rig.grantsOf(t, id); len(got) != 2 || got[0].GrantID != "g-1" || got[0].Route != "inventory" ||
				got[1].GrantID != "g-2" || got[1].Route != "anthropic" {
				t.Errorf("status lists %+v for %s, want g-1 for inventory and g-2 for anthropic", got, id)
			}
		}
	})

	// Guards the filter of grantTable.drop, target.sandbox == sandbox: the
	// grants of a sandbox go with its registration, and no others do.
	for name, drop := range map[string]func(t *testing.T, rig *grantRig){
		"removed": func(t *testing.T, rig *grantRig) {
			if _, err := rig.client.RemoveSandbox("brig-a"); err != nil {
				t.Fatal(err)
			}
		},
		"registered again with other routes": func(t *testing.T, rig *grantRig) {
			if err := rig.client.AddSandbox(injector.Sandbox{ID: "brig-a", Profile: "claude-code",
				Routes: []injector.Route{grantedRoute()}}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run("dropping the grants of one sandbox leaves the other's/"+name, func(t *testing.T) {
			rig := twoSandboxes(t)
			rig.place(t, "brig-a", "inventory", "g-1", fakeGrantValue)
			rig.place(t, "brig-b", "inventory", "g-1", otherGrantValue)
			tokenB := rig.mint(t, "brig-b", "inventory")
			drop(t, rig)
			if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
				t.Errorf("status lists %+v for brig-a after its registration went", got)
			}
			if got := rig.grantsOf(t, "brig-b"); len(got) != 1 || got[0].GrantID != "g-1" {
				t.Errorf("status lists %+v for brig-b after brig-a's registration went, want its g-1", got)
			}
			if got := rig.send(t, "brig-b", "inventory", tokenB, "/v2/items"); got != http.StatusOK {
				t.Errorf("a request of brig-b got %d after brig-a's registration went, want 200", got)
			}
			if keys := rig.up.apiKeys(); !slices.Equal(keys, []string{otherGrantValue}) {
				t.Errorf("the upstream saw %d requests, want the one of brig-b with its own value", len(keys))
			}
			if lines := auditWith(t, rig.dir, "msg=grant.revoke", "sandbox=brig-a", "grant=g-1", "cause=sandbox"); len(lines) != 1 {
				t.Errorf("the audit lines of the dropped grant of brig-a: %q", lines)
			}
			// brig-b's request line is written after the drop's lines.
			auditWith(t, rig.dir, "sandbox=brig-b", "route=inventory", "status=")
			if lines := auditNow(t, rig.dir, "msg=grant.revoke", "sandbox=brig-b"); len(lines) != 0 {
				t.Errorf("a grant of brig-b was revoked when brig-a's registration went: %q", lines)
			}
		})
	}

	// Guards the match of grantTable.take, target.sandbox == sandbox: the
	// revoke call names a grant by its sandbox and its id, and ends that one.
	t.Run("revoking by id in one sandbox leaves the other's", func(t *testing.T) {
		rig := twoSandboxes(t)
		rig.place(t, "brig-a", "inventory", "g-1", fakeGrantValue)
		rig.place(t, "brig-b", "inventory", "g-1", otherGrantValue)
		tokenA, tokenB := rig.mint(t, "brig-a", "inventory"), rig.mint(t, "brig-b", "inventory")
		if got, err := rig.client.Ungrant("brig-a", "g-1"); err != nil || got.State != injector.GrantRevoked {
			t.Fatalf("ungrant of g-1 of brig-a = %+v, %v", got, err)
		}
		// brig-a has no g-1 left. A second revoke must not find brig-b's.
		var refused *injector.RefusedError
		if _, err := rig.client.Ungrant("brig-a", "g-1"); !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
			t.Errorf("a second ungrant of g-1 of brig-a = %v, want a 404 refusal", err)
		}
		if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
			t.Errorf("status lists %+v for brig-a after the revoke", got)
		}
		if got := rig.grantsOf(t, "brig-b"); len(got) != 1 || got[0].GrantID != "g-1" {
			t.Errorf("status lists %+v for brig-b after the revoke in brig-a, want its g-1", got)
		}
		if got := rig.send(t, "brig-a", "inventory", tokenA, "/v2/items"); got != http.StatusForbidden {
			t.Errorf("a request of brig-a after its revoke got %d, want 403", got)
		}
		if got := rig.send(t, "brig-b", "inventory", tokenB, "/v2/items"); got != http.StatusOK {
			t.Errorf("a request of brig-b after the revoke in brig-a got %d, want 200", got)
		}
		if keys := rig.up.apiKeys(); !slices.Equal(keys, []string{otherGrantValue}) {
			t.Errorf("the upstream saw %d requests, want the one of brig-b with its own value", len(keys))
		}
		auditWith(t, rig.dir, "sandbox=brig-b", "route=inventory", "status=")
		if lines := auditNow(t, rig.dir, "msg=grant.revoke", "sandbox=brig-a", "cause=call"); len(lines) != 1 {
			t.Errorf("the audit lines of the revoke in brig-a: %q", lines)
		}
		if lines := auditNow(t, rig.dir, "msg=grant.revoke", "sandbox=brig-b"); len(lines) != 0 {
			t.Errorf("a grant of brig-b was revoked by a call that named brig-a: %q", lines)
		}
	})

	// Guards the swap of grantTable.put, old = t.live[target]: a grant takes
	// the place of the one for its own target, sandbox included.
	t.Run("replacing in one sandbox leaves the other's", func(t *testing.T) {
		rig := twoSandboxes(t)
		rig.place(t, "brig-a", "inventory", "g-1", fakeGrantValue)
		rig.place(t, "brig-b", "inventory", "g-1", otherGrantValue)
		tokenA, tokenB := rig.mint(t, "brig-a", "inventory"), rig.mint(t, "brig-b", "inventory")
		// Under its own id, and then under another.
		rig.place(t, "brig-a", "inventory", "g-1", thirdGrantValue)
		rig.place(t, "brig-a", "inventory", "g-2", thirdGrantValue)
		if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != "g-2" {
			t.Errorf("status lists %+v for brig-a, want g-2 alone", got)
		}
		if got := rig.grantsOf(t, "brig-b"); len(got) != 1 || got[0].GrantID != "g-1" {
			t.Errorf("status lists %+v for brig-b after the replacements in brig-a, want its g-1", got)
		}
		if got := rig.send(t, "brig-b", "inventory", tokenB, "/v2/items"); got != http.StatusOK {
			t.Errorf("a request of brig-b after the replacements in brig-a got %d, want 200", got)
		}
		if got := rig.send(t, "brig-a", "inventory", tokenA, "/v2/items"); got != http.StatusOK {
			t.Errorf("a request of brig-a after its replacements got %d, want 200", got)
		}
		if keys := rig.up.apiKeys(); !slices.Equal(keys, []string{otherGrantValue, thirdGrantValue}) {
			t.Errorf("the upstream saw %d requests, want brig-b's with its own value and then brig-a's with the "+
				"value that replaced its first", len(keys))
		}
		auditWith(t, rig.dir, "sandbox=brig-a", "route=inventory", "status=")
		if lines := auditNow(t, rig.dir, "msg=grant.revoke", "sandbox=brig-a", "cause=replaced"); len(lines) != 2 {
			t.Errorf("the audit lines of the two replaced grants of brig-a: %q", lines)
		}
		if lines := auditNow(t, rig.dir, "msg=grant.revoke", "sandbox=brig-b"); len(lines) != 0 {
			t.Errorf("a grant of brig-b was revoked by a replacement in brig-a: %q", lines)
		}
	})
}

// The revoke of a route's grant is not held by a guest that stopped reading
// either, on the divert socket and on the address listener: the blocked write
// is cut, and the close of the connection does not block on the same full
// socket. Measured before guestConn: the close waited up to 5 s to send
// close_notify, and the revoke was answered 504, on every run over the divert
// socket and on 6 of 144 over the address listener.
func TestRevokingAGrantCutsARouteCallTheGuestStoppedReading(t *testing.T) {
	for name, start := range map[string]func(t *testing.T) (*grantRig, *http.Client){
		"divert socket": func(t *testing.T) (*grantRig, *http.Client) {
			rig := newGrantRig(t)
			added, err := rig.client.Add(injector.Sandbox{ID: "brig-a", Profile: "claude-code",
				Routes: []injector.Route{grantedRoute()}, BrigInternal: internalA})
			if err != nil {
				t.Fatal(err)
			}
			return rig, guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
		},
		"address listener": func(t *testing.T) (*grantRig, *http.Client) {
			rig := &grantRig{up: newGrantUpstream(t)}
			cfg := nodeConfig(t, io.Discard)
			cfg.transport = transportTo(rig.up.Server)
			rig.running = startBrokerWith(t, cfg, nil)
			added, err := rig.client.Add(nodeSandbox("brig-a", "127.0.0.1", grantedRoute()))
			if err != nil {
				t.Fatal(err)
			}
			return rig, nodeClient(listenAddr(rig.running), caPool(t, added), nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig, c := start(t)
			rig.grant(t, "inventory", in("g-1", fakeGrantValue, time.Hour))
			req, err := http.NewRequest(http.MethodPost, "https://"+injector.BrigInternal+"/brig-a/r/inventory/v2/items",
				strings.NewReader(rpcCallFlood))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+rig.mint(t, "brig-a", "inventory"))
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			// The guest reads no more than the headers, so the broker's
			// writes fill the socket and block.
			t.Cleanup(func() { _ = resp.Body.Close() })
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("the request was answered %s, want 200", resp.Status)
			}
			time.Sleep(500 * time.Millisecond)

			begin := time.Now()
			got, err := rig.client.Ungrant("brig-a", "g-1")
			if err != nil || got.State != injector.GrantRevoked {
				t.Fatalf("ungrant = %+v, %v", got, err)
			}
			if took := time.Since(begin); took > 3*time.Second {
				t.Errorf("the revoke took %s to cut a request whose guest stopped reading", took)
			}
		})
	}
}

// A connection the address listener accepts refuses every write that follows
// a failed one. The revoke over that listener was held on few runs only
// without it, so the test above alone would let the wrapper go unnoticed.
func TestAnAcceptedConnectionRefusesWritesAfterAFailedOne(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	guest, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	c, err := registeredListener{Listener: ln, registered: func(string) bool { return true }}.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("cut")); err == nil {
		t.Fatal("a write past its deadline did not fail")
	}
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("alert")); !errors.Is(err, errGuestCut) {
		t.Errorf("a write after a failed one = %v, want it refused at once", err)
	}
}
