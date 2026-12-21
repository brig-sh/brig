package main

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
)

// addGrantedMCP registers brig-a for the granted MCP server at internalA,
// and returns a guest's client for it.
func (r *grantRig) addGrantedMCP(t *testing.T, servers ...injector.MCPServer) *http.Client {
	t.Helper()
	if len(servers) == 0 {
		servers = []injector.MCPServer{grantedMCP()}
	}
	added, err := r.client.AddMCP(injector.MCPSandbox{ID: "brig-a", Profile: "claude-code", Servers: servers,
		BrigInternal: internalA})
	if err != nil {
		t.Fatal(err)
	}
	return guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
}

func (r *grantRig) mcpToken(t *testing.T) string {
	t.Helper()
	tok, err := r.client.MintMCP(injector.MCPMintRequest{Sandbox: "brig-a"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (r *grantRig) grantMCP(t *testing.T, g injector.GrantRequest) {
	t.Helper()
	got, err := r.client.GrantMCP("brig-a", "nofire", g)
	if err != nil {
		t.Fatalf("grant %s for mcp server nofire: %v", g.GrantID, err)
	}
	if got.GrantID != g.GrantID || got.State != injector.GrantActive || !got.ExpiresAt.Equal(g.ExpiresAt) {
		t.Fatalf("the answer to grant %s = %+v, want it active until %s", g.GrantID, got, g.ExpiresAt)
	}
}

// mcpRefusedWithin calls the server until a call is answered 403, and fails
// when none is within d.
func mcpRefusedWithin(t *testing.T, d time.Duration, c *http.Client, token string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		got, _, err := rpc(c, "/brig-a/mcp/nofire", token, rpcCallSearch)
		if err == nil && got == http.StatusForbidden {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("an mcp call was still answered %d (%v), %s after its grant ended", got, err, d)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An MCP server with credential.grant: required and no grant is refused as
// the broker refuses any other MCP call, with check=grant.missing, and the
// secret store is not read.
func TestAGrantRequiredMCPServerWithoutAGrantIsRefusedAndReadsNoSecret(t *testing.T) {
	rig := newGrantRig(t)
	if err := rig.store.Create("", []byte("fake-secret-under-the-empty-name")); err != nil {
		t.Fatal(err)
	}
	c := rig.addGrantedMCP(t)
	got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch)
	if err != nil || got != http.StatusForbidden || !strings.Contains(body, "none is granted to it now") {
		t.Fatalf("a call without a grant: %d %q %v, want 403 that says no grant is live", got, body, err)
	}
	if lines := auditWith(t, rig.dir, "sandbox=brig-a", "kind=mcp", "server=nofire", "status=403",
		"check=grant.missing"); len(lines) != 1 {
		t.Errorf("the audit lines of the refusal: %q", lines)
	}
	if n := rig.storeReads(); n != 0 {
		t.Errorf("the secret store was read %d times for a server whose credential is granted", n)
	}
	if n := len(rig.up.requests()); n != 0 {
		t.Errorf("the upstream saw %d requests without a grant", n)
	}
	if n := rig.inFlight("brig-a"); n != 0 {
		t.Errorf("the refused call still holds %d slots", n)
	}
}

// A grant is sent as the server's credential and named on the audit line by
// its id. After the revoke the next call is refused within a second, and the
// upstream connection the credential went out on is closed.
func TestAnMCPGrantIsForwardedThenRevoked(t *testing.T) {
	rig := newGrantRig(t)
	c := rig.addGrantedMCP(t)
	token := rig.mcpToken(t)
	g := in("g-1", fakeGrantValue, time.Hour)
	rig.grantMCP(t, g)
	got, body, err := rpc(c, "/brig-a/mcp/nofire", token, rpcCallSearch)
	if err != nil || got != http.StatusOK || !strings.Contains(body, "found it") {
		t.Fatalf("a call with a live grant: %d %q %v", got, body, err)
	}
	seen := rig.up.requests()
	if len(seen) != 1 || seen[0].Get("Authorization") != "Bearer "+fakeGrantValue {
		t.Fatalf("the upstream saw %v, want one call with the granted value", seen)
	}
	if n := rig.storeReads(); n != 0 {
		t.Errorf("the secret store was read %d times with a live grant", n)
	}
	if lines := auditWith(t, rig.dir, "kind=mcp", "server=nofire", "verdict=forwarded", "status=200",
		"grant=g-1"); len(lines) != 1 {
		t.Errorf("the audit lines of the granted call: %q", lines)
	}
	if lines := auditWith(t, rig.dir, "msg=grant ", "sandbox=brig-a", "kind=mcp", "server=nofire", "grant=g-1",
		"expires="+g.ExpiresAt.UTC().Format(time.RFC3339)); len(lines) != 1 {
		t.Errorf("the audit lines of the grant: %q", lines)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != "g-1" || got[0].MCP != "nofire" ||
		got[0].Route != "" || !got[0].ExpiresAt.Equal(g.ExpiresAt) {
		t.Errorf("status lists %+v, want g-1 for mcp server nofire", got)
	}
	if n := rig.up.open.Load(); n != 1 {
		t.Fatalf("the upstream holds %d connections after one call, want the 1 kept alive", n)
	}

	revoked := time.Now()
	if got, err := rig.client.Ungrant("brig-a", "g-1"); err != nil || got.State != injector.GrantRevoked {
		t.Fatalf("ungrant = %+v, %v", got, err)
	}
	waitWithin(t, time.Until(revoked.Add(time.Second)), "the upstream connection of the revoked grant to close",
		func() bool { return rig.up.open.Load() == 0 })
	mcpRefusedWithin(t, time.Until(revoked.Add(time.Second)), c, token)
	if lines := auditWith(t, rig.dir, "msg=grant.revoke", "kind=mcp", "server=nofire", "grant=g-1",
		"cause=call"); len(lines) != 1 {
		t.Errorf("the audit lines of the revoke: %q", lines)
	}
	if n := len(rig.up.requests()); n != 1 {
		t.Errorf("the upstream saw %d calls, want the one before the revoke", n)
	}
}

// An MCP grant expires by itself, as a route's does: within a second of the
// expiry the next call is refused and the upstream connection is closed.
func TestAnMCPGrantExpiresByItself(t *testing.T) {
	var (
		rig   *grantRig
		c     *http.Client
		token string
		g     injector.GrantRequest
	)
	// The call before the expiry has to be answered before the grant's
	// timer runs, and under the race detector on a loaded machine it can
	// take longer than the grant lives. That says nothing of the expiry, so
	// the test starts again with a grant that lives twice as long. A wrong
	// answer that came before the expiry still fails it.
	for ttl := 700 * time.Millisecond; ; ttl *= 2 {
		rig = newGrantRig(t)
		c = rig.addGrantedMCP(t)
		token = rig.mcpToken(t)
		g = in("g-1", fakeGrantValue, ttl)
		rig.grantMCP(t, g)
		got, body, err := rpc(c, "/brig-a/mcp/nofire", token, rpcCallSearch)
		if time.Now().After(g.ExpiresAt) && ttl < 10*time.Second {
			t.Logf("the call before the expiry was answered after it, with a grant of %s; again with one of %s",
				ttl, 2*ttl)
			continue
		}
		if err != nil || got != http.StatusOK {
			t.Fatalf("a call before the expiry: %d %q %v", got, body, err)
		}
		break
	}
	time.Sleep(time.Until(g.ExpiresAt))
	mcpRefusedWithin(t, time.Until(g.ExpiresAt.Add(time.Second)), c, token)
	waitWithin(t, time.Until(g.ExpiresAt.Add(time.Second)), "the upstream connection of the expired grant to close",
		func() bool { return rig.up.open.Load() == 0 })
	if lines := auditWith(t, rig.dir, "msg=grant.expire", "kind=mcp", "server=nofire", "grant=g-1"); len(lines) != 1 {
		t.Errorf("the audit lines of the expiry: %q", lines)
	}
	if blob, err := os.ReadFile(filepath.Join(rig.dir, injector.AuditName)); err != nil ||
		strings.Contains(string(blob), "msg=grant.revoke") {
		t.Errorf("an expiry was recorded as a revoke (%v):\n%s", err, blob)
	}
	if n := len(rig.up.requests()); n != 1 {
		t.Errorf("the upstream saw %d calls, want the one before the expiry", n)
	}
}

// A call that is upstream when its grant is revoked is ended, the revoke is
// answered only after it has, and its slot is given back.
func TestRevokingAGrantCutsAnMCPCallInFlight(t *testing.T) {
	rig := newGrantRig(t)
	c := rig.addGrantedMCP(t)
	token := rig.mcpToken(t)
	rig.grantMCP(t, in("g-1", fakeGrantValue, time.Hour))
	type result struct {
		code int
		body string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, body, err := rpc(c, "/brig-a/mcp/nofire", token, rpcCallHang)
		done <- result{code, body, err}
	}()
	<-rig.up.arrived
	start := time.Now()
	if _, err := rig.client.Ungrant("brig-a", "g-1"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the revoke took %s with one call in flight", took)
	}
	// The broker's handler has returned, so the slot is free already.
	if n := rig.inFlight("brig-a"); n != 0 {
		t.Errorf("the call the revoke ended still holds %d slots when the revoke is answered", n)
	}
	select {
	case got := <-done:
		if got.err == nil && got.code == http.StatusOK && strings.Contains(got.body, "found it") {
			t.Errorf("the call whose grant was revoked was answered: %d %q", got.code, got.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the call still runs after its grant was revoked")
	}
	if lines := auditWith(t, rig.dir, "kind=mcp", "server=nofire", "verdict=error", "grant=g-1"); len(lines) != 1 {
		t.Errorf("the audit lines of the call the revoke ended: %q", lines)
	}
	waitFor(t, "the upstream connection to close", func() bool { return rig.up.open.Load() == 0 })
}

// rpcCallFlood is a call the grant upstream answers with a stream that never
// ends.
const rpcCallFlood = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"flood"}}}`

// The revoke is answered only once the calls that used the grant have
// ended. A call whose guest stopped reading does not end with its context:
// the broker's write to the guest is blocked on a full socket, and is cut a
// moment later. The revoke waits for that, so its answer is true when it
// comes: the slot is free and nothing of the call still runs.
func TestRevokingAGrantWaitsForACallTheGuestStoppedReading(t *testing.T) {
	rig := newGrantRig(t)
	c := rig.addGrantedMCP(t)
	token := rig.mcpToken(t)
	rig.grantMCP(t, in("g-1", fakeGrantValue, time.Hour))
	req, err := http.NewRequest(http.MethodPost, "https://"+injector.BrigInternal+"/brig-a/mcp/nofire",
		strings.NewReader(rpcCallFlood))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	// The guest reads no more than the headers, so the broker's writes fill
	// the socket and block.
	t.Cleanup(func() { _ = resp.Body.Close() })
	waitFor(t, "the call to take its slot", func() bool { return rig.inFlight("brig-a") == 1 })
	time.Sleep(500 * time.Millisecond)

	start := time.Now()
	got, err := rig.client.Ungrant("brig-a", "g-1")
	if err != nil || got.State != injector.GrantRevoked {
		t.Fatalf("ungrant = %+v, %v", got, err)
	}
	if n := rig.inFlight("brig-a"); n != 0 {
		t.Errorf("the revoke was answered after %s with %d calls of the grant still running",
			time.Since(start), n)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the revoke took %s to cut a call whose guest stopped reading", took)
	}
	waitFor(t, "the upstream connection to close", func() bool { return rig.up.open.Load() == 0 })
}

// An MCP grant goes with the MCP registration it was placed on: removing
// the sandbox's MCP servers drops it, and so does revoking the sandbox.
// Removing its routes alone leaves the MCP registration, and its grant.
func TestMCPGrantsGoWithTheMCPRegistration(t *testing.T) {
	for name, drop := range map[string]func(t *testing.T, rig *grantRig){
		"mcp servers removed": func(t *testing.T, rig *grantRig) {
			if _, err := rig.client.RemoveService(mcpKind, "brig-a"); err != nil {
				t.Fatal(err)
			}
		},
		"every service removed": func(t *testing.T, rig *grantRig) {
			if _, err := rig.client.RemoveServices("brig-a"); err != nil {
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
			if _, err := rig.client.Add(injector.Sandbox{ID: "brig-a", Profile: "claude-code",
				Routes: []injector.Route{githubRoute()}, BrigInternal: internalA}); err != nil {
				t.Fatal(err)
			}
			c := rig.addGrantedMCP(t)
			rig.grantMCP(t, in("g-1", fakeGrantValue, time.Hour))
			if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
				t.Fatalf("a call with the grant: %d %q %v", got, body, err)
			}
			// The same servers again are what every exec registers.
			c = rig.addGrantedMCP(t)
			if got := rig.grantsOf(t, "brig-a"); len(got) != 1 {
				t.Fatalf("the same registration again left %+v, want the grant kept", got)
			}
			// The status alone does not show that the grant still serves:
			// a grant that took the number of the registration sent again
			// would be listed and refused on every call.
			if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
				t.Fatalf("a call with the grant after the same registration again: %d %q %v", got, body, err)
			}

			drop(t, rig)
			if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
				t.Fatalf("status lists %+v after the registration was dropped", got)
			}
			if lines := auditWith(t, rig.dir, "msg=grant.revoke", "kind=mcp", "grant=g-1", "cause=sandbox"); len(lines) != 1 {
				t.Errorf("the audit lines of the dropped grant: %q", lines)
			}
			c = rig.addGrantedMCP(t)
			if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil ||
				got != http.StatusForbidden {
				t.Errorf("a call of the registration that followed: %d %q %v, want 403", got, body, err)
			}
			if n := len(rig.up.requests()); n != 2 {
				t.Errorf("the upstream saw %d calls, want the two before the drop", n)
			}
		})
	}

	t.Run("routes removed", func(t *testing.T) {
		rig := newGrantRig(t)
		if _, err := rig.client.Add(injector.Sandbox{ID: "brig-a", Profile: "claude-code",
			Routes: []injector.Route{githubRoute()}, BrigInternal: internalA}); err != nil {
			t.Fatal(err)
		}
		c := rig.addGrantedMCP(t)
		rig.grantMCP(t, in("g-1", fakeGrantValue, time.Hour))
		if _, err := rig.client.RemoveSandbox("brig-a"); err != nil {
			t.Fatal(err)
		}
		// The MCP token is still good, so the server is still served, with
		// the grant placed on that registration.
		if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
			t.Errorf("a call after the routes alone were removed: %d %q %v, want it served", got, body, err)
		}
	})
}

// A grant is refused for an MCP server whose policy names a secret, and
// that server still resolves from the store.
func TestAnMCPGrantIsRefusedWhereNoneIsAskedFor(t *testing.T) {
	rig := newGrantRig(t)
	if err := rig.store.Create(mcpSecretName, []byte(mcpSecretValue)); err != nil {
		t.Fatal(err)
	}
	c := rig.addGrantedMCP(t, nofireMCP())
	var refused *injector.RefusedError
	_, err := rig.client.GrantMCP("brig-a", "nofire", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusConflict ||
		!strings.Contains(refused.Message, "credential.grant: required") {
		t.Errorf("a grant for a server that names a secret = %v, want a 409 that names credential.grant", err)
	}
	_, err = rig.client.GrantMCP("brig-a", "other", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("a grant for a server the sandbox does not have = %v, want a 404 refusal", err)
	}
	_, err = rig.client.GrantMCP("brig-none", "nofire", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("a grant for a sandbox with no mcp registration = %v, want a 404 refusal", err)
	}
	// A route grant needs the routes' registration, which this sandbox lacks.
	_, err = rig.client.GrantRoute("brig-a", "nofire", in("g-1", fakeGrantValue, time.Hour))
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound {
		t.Errorf("a route grant for a sandbox without routes = %v, want a 404 refusal", err)
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 0 {
		t.Fatalf("a refused grant is live: %+v", got)
	}
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("the server that names a secret after the refused grant: %d %q %v", got, body, err)
	}
	seen := rig.up.requests()
	if len(seen) != 1 || seen[0].Get("Authorization") != "Bearer "+mcpSecretValue {
		t.Errorf("the upstream saw %v, want one call with the secret of the store", seen)
	}
}

// A server whose credential is granted takes no credential source from a
// registration: the source would be a second credential for it, from the
// build and not from whoever grants.
func TestAGrantedMCPServerIsRefusedACredentialSource(t *testing.T) {
	rig := newGrantRig(t)
	sv := nofirePreset()
	sv.Server.Credential = &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}
	_, err := rig.client.AddMCP(injector.MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []injector.MCPServer{sv}, BrigInternal: internalA})
	var refused *injector.RefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusBadRequest ||
		!strings.Contains(refused.Message, "credential.grant") {
		t.Fatalf("a granted server registered with a source = %v, want a 400 that names credential.grant", err)
	}
	// Without the source the same preset server registers, and is served
	// from a grant alone.
	sv.Source = nil
	c := rig.addGrantedMCP(t, sv)
	if got, _, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusForbidden {
		t.Errorf("a call on the granted preset server without a grant: %d %v, want 403", got, err)
	}
	rig.grantMCP(t, in("g-1", fakeGrantValue, time.Hour))
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("a call on the granted preset server: %d %q %v", got, body, err)
	}
	seen := rig.up.requests()
	if len(seen) != 1 || seen[0].Get("Authorization") != "Bearer "+fakeGrantValue {
		t.Errorf("the upstream saw %v, want one call with the granted value", seen)
	}
}

// The granted value is in the argv and the environment of no process the
// broker starts. The one process a guest can make the broker start is the
// credential helper of a server with a source, so a helper that records its
// own argv and environment runs while a grant is live for the server beside
// it, and neither holds the value. The broker's own environment, which every
// process it starts is given a part of, does not hold it either.
func TestTheGrantedValueReachesNoProcessTheBrokerStarts(t *testing.T) {
	record := filepath.Join(t.TempDir(), "started")
	helper := stubHelper(t, `{ printf 'argv: %s\n' "$*"; env; } > '`+record+`'
echo '{"token":"`+sourceTokenValue+`","expiresIn":3600}'`, 0)
	up := newGrantUpstream(t)
	rig := &grantRig{up: up}
	rig.running = startBrokerWith(t, serverConfig{dir: shortDir(t), transport: transportTo(up.Server),
		helper: helperAt(helper)}, nil)

	granted := grantedMCP()
	granted.Server.Name = "inventory"
	c := rig.addGrantedMCP(t, granted, nofirePreset())
	if _, err := rig.client.GrantMCP("brig-a", "inventory", in("g-1", fakeGrantValue, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, body, err := rpc(c, "/brig-a/mcp/inventory", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("a call on the granted server: %d %q %v", got, body, err)
	}
	// The call on the server with a source makes the broker run the helper.
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("a call on the server with a source: %d %q %v", got, body, err)
	}
	seen := rig.up.requests()
	if len(seen) != 2 || seen[0].Get("Authorization") != "Bearer "+fakeGrantValue ||
		seen[1].Get("Authorization") != "Bearer "+sourceTokenValue {
		t.Fatalf("the upstream saw %v, want the granted value and then the helper's token", seen)
	}
	started, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("the helper did not run, so the test saw no process the broker started: %v", err)
	}
	if !strings.Contains(string(started), "argv: mcp-credential") || !strings.Contains(string(started), "PATH=") {
		t.Fatalf("the helper's record holds neither its argv nor its environment: %q", started)
	}
	if strings.Contains(string(started), fakeGrantValue) {
		t.Error("the argv or the environment of the helper holds the granted value")
	}
	for _, kv := range os.Environ() {
		if strings.Contains(kv, fakeGrantValue) {
			t.Error("the broker's own environment holds the granted value")
		}
	}
}

// An MCP grant is used only by the MCP registration it was placed for. The
// guest holds a call on its body after its token was checked. Meanwhile the
// sandbox's MCP servers are removed and registered again, with another url
// for the server of the same name, and a grant is placed for that
// registration. The held call still has the old server in hand, so the new
// grant is refused to it, and the value reaches the new url alone. The routes
// hold the divert socket, so the guest's connection outlives the removal.
func TestAnMCPGrantIsUsedOnlyByTheRegistrationItWasPlacedFor(t *testing.T) {
	const oldHost, newHost = "mcp.example.com", "mcp.other.example"
	// Put back after the broker's own cleanup, which runs first, so no
	// handler still reads it.
	savedHook := beforeMCPRead
	t.Cleanup(func() { beforeMCPRead = savedHook })
	var reading atomic.Int32
	beforeMCPRead = func() { reading.Add(1) }

	rig := newGrantRig(t)
	if _, err := rig.client.Add(injector.Sandbox{ID: "brig-a", Profile: "claude-code",
		Routes: []injector.Route{githubRoute()}, BrigInternal: internalA}); err != nil {
		t.Fatal(err)
	}
	added, err := rig.client.AddMCP(injector.MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []injector.MCPServer{grantedMCP()}, BrigInternal: internalA})
	if err != nil {
		t.Fatal(err)
	}
	pool := caPool(t, added)
	rig.grantMCP(t, in("g-1", fakeGrantValue, time.Hour))
	// The call is past the token check and reads its body, of which the
	// second half is not sent yet.
	held := stalledMCPRequest(t, added.DivertSocket, internalA, pool, "brig-a", rig.mcpToken(t))
	waitFor(t, "the held call to read its body", func() bool { return reading.Load() == 1 })

	if _, err := rig.client.RemoveService(mcpKind, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if lines := auditWith(t, rig.dir, "msg=grant.revoke", "kind=mcp", "grant=g-1", "cause=sandbox"); len(lines) != 1 {
		t.Fatalf("the audit lines of the grant of the old registration: %q", lines)
	}
	moved := grantedMCP()
	moved.Server.URL = "https://" + newHost + "/mcp"
	c := rig.addGrantedMCP(t, moved)
	rig.grantMCP(t, in("g-2", otherGrantValue, time.Hour))

	if _, err := io.WriteString(held, rpcCallSearch[len(rpcCallSearch)/2:]); err != nil {
		t.Fatal(err)
	}
	_ = held.SetReadDeadline(time.Now().Add(10 * time.Second))
	// The checks of the upstream below run whatever the call was answered.
	if resp, err := http.ReadResponse(bufio.NewReader(held), nil); err != nil {
		t.Errorf("the call held across the registration got no answer, want 403: %v", err)
	} else {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("the call held across the registration got %d %q, want 403", resp.StatusCode, body)
		}
		if strings.Contains(string(body), otherGrantValue) || strings.Contains(string(body), fakeGrantValue) {
			t.Errorf("the refusal holds a granted value: %q", body)
		}
	}
	lines := auditWith(t, rig.dir, "sandbox=brig-a", "kind=mcp", "server=nofire", "status=403", "check=grant.registration")
	if len(lines) != 1 {
		t.Errorf("the audit lines of the refused call: %q", lines)
	}
	for _, l := range lines {
		if strings.Contains(l, "grant=") {
			t.Errorf("the line of a call that was refused a grant names one: %s", l)
		}
	}
	if seen := rig.up.requests(); len(seen) != 0 {
		t.Fatalf("the upstream saw %d requests for a call that was refused, to %q, with Authorization %q",
			len(seen), rig.up.sentTo(), seen[0].Get("Authorization"))
	}
	if got := rig.grantsOf(t, "brig-a"); len(got) != 1 || got[0].GrantID != "g-2" {
		t.Errorf("status lists %+v after the refusal, want g-2 alone", got)
	}

	if got, answer, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t), rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("a call of the new registration: %d %q %v, want 200", got, answer, err)
	}
	seen, hosts := rig.up.requests(), rig.up.sentTo()
	if len(seen) != 1 || hosts[0] != newHost || seen[0].Get("Authorization") != "Bearer "+otherGrantValue {
		t.Fatalf("the upstream saw %d requests, to %q, want one to %s with the value granted to it",
			len(seen), hosts, newHost)
	}
	if slices.Contains(hosts, oldHost) {
		t.Errorf("the old server %s was sent a request: %q", oldHost, hosts)
	}
}
