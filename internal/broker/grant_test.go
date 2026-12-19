package broker

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/policy"
)

// fakeGranted is the value the grant tests place. It appears nowhere else,
// so finding it on an audit line or in an answer is a leak.
const fakeGranted = "fake-granted-value-for-the-broker-tests"

// fakeGrants is a Grants the tests fill by hand.
type fakeGrants struct {
	mu   sync.Mutex
	live map[string]*fakeGrant
	// asked counts the calls of Use, and done the uses given back.
	asked, done atomic.Int64
}

type fakeGrant struct {
	id        string
	value     []byte
	transport http.RoundTripper
	ctx       context.Context
	cancel    context.CancelFunc
}

func newFakeGrants() *fakeGrants { return &fakeGrants{live: map[string]*fakeGrant{}} }

// place makes value the grant of route of sandbox, under id.
func (f *fakeGrants) place(sandbox, route, id, value string) *fakeGrant {
	g := &fakeGrant{id: id, value: []byte(value)}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	f.mu.Lock()
	f.live[sandbox+"/"+route] = g
	f.mu.Unlock()
	return g
}

// end removes the grant of route of sandbox and ends its context, as the
// owner of a grant does on a revoke.
func (f *fakeGrants) end(sandbox, route string) {
	f.mu.Lock()
	g := f.live[sandbox+"/"+route]
	delete(f.live, sandbox+"/"+route)
	f.mu.Unlock()
	if g != nil {
		g.cancel()
	}
}

func (f *fakeGrants) Use(sandbox, route string) (*GrantUse, bool) {
	f.asked.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.live[sandbox+"/"+route]
	if g == nil {
		return nil, false
	}
	return &GrantUse{ID: g.id, Value: g.value, Transport: g.transport, Context: g.ctx,
		Done: func() { f.done.Add(1) }}, true
}

// grantedRoute is a route written in full whose credential is granted at run
// time: it names no secret.
func grantedRoute(t *testing.T, name, upstream string) Route {
	t.Helper()
	r, err := policy.ExpandRoute(v1alpha1.Route{
		Name:       name,
		Upstream:   upstream,
		Credential: &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired},
		Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
			Set: []v1alpha1.Header{{Name: "X-Api-Key", Value: "{value}"}},
		}},
		Guest: &v1alpha1.Guest{Env: map[string]string{
			"INVENTORY_URL":   "{route.url}",
			"INVENTORY_TOKEN": "{session.token}",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Route{Policy: "granted-api", Route: r}
}

func withGrants(g Grants) rigOption { return func(c *Config) { c.Grants = g } }

// A route with credential.grant and no live grant is refused, and the
// secret store is never asked: there is no secret that could stand in for
// the grant. It holds with a Grants that has none, and with no Grants at all.
func TestAGrantedRouteWithoutAGrantIsRefusedAndReadsNoSecret(t *testing.T) {
	for name, opts := range map[string][]rigOption{
		"no grant placed": {withGrants(newFakeGrants())},
		"no Grants":       nil,
	} {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t, nil)
			r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, opts...)
			// A secret under the empty name would be what a careless read of
			// credential.secretRef.name finds.
			r.creds.set("", []byte("fake-secret-under-the-empty-name"))
			resp, body := r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
			wantStatus(t, resp, http.StatusForbidden)
			wantAudit(t, r.lastAudit(), "check=grant.missing", "route=inventory", "sandbox=brig-a")
			if !strings.Contains(body, "none is granted to it now") {
				t.Errorf("the refusal does not say that no grant is live: %q", body)
			}
			if resolves, _ := r.creds.counts(); resolves != 0 {
				t.Errorf("the secret store was asked %d times for a route with a granted credential", resolves)
			}
			if n := up.count(); n != 0 {
				t.Errorf("the upstream saw %d requests without a grant", n)
			}
			if strings.Contains(r.lastAudit(), "grant=") {
				t.Errorf("a refused request names a grant on its line:\n%s", r.lastAudit())
			}
		})
	}
}

// With a live grant the request goes upstream with the granted value, the
// store is still not read, the audit line names the grant by its id and
// never by its value, and the value is redacted from the answer.
func TestAGrantedRouteSendsTheGrantedValue(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "you sent "+r.Header.Get("X-Api-Key"))
	})
	grants := newFakeGrants()
	r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
	grants.place("brig-a", "inventory", "g-1", fakeGranted)

	resp, body := r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
	wantStatus(t, resp, http.StatusOK)
	if got := up.last(t).header.Get("X-Api-Key"); got != fakeGranted {
		t.Fatalf("the upstream got X-Api-Key %q, want the granted value", got)
	}
	if strings.Contains(body, fakeGranted) {
		t.Errorf("the granted value came back to the guest: %q", body)
	}
	line := r.lastAudit()
	wantAudit(t, line, "grant=g-1", "status=200")
	if strings.Contains(r.audit.String(), fakeGranted) {
		t.Errorf("the audit log holds the granted value:\n%s", r.audit.String())
	}
	if resolves, _ := r.creds.counts(); resolves != 0 {
		t.Errorf("the secret store was asked %d times on a route with a live grant", resolves)
	}
	if asked, done := grants.asked.Load(), grants.done.Load(); asked != 1 || done != 1 {
		t.Errorf("the grant was used %d times and given back %d times, want 1 and 1", asked, done)
	}

	// The grant is of brig-a. The same route of brig-b has none.
	resp, _ = r.do("GET", "/brig-b/r/inventory/v2/items", bearer(r.mint("brig-b", "inventory")), "")
	wantStatus(t, resp, http.StatusForbidden)
	wantAudit(t, r.lastAudit(), "check=grant.missing", "sandbox=brig-b")

	// Once it is gone the next request is refused, and nothing is sent.
	grants.end("brig-a", "inventory")
	resp, _ = r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
	wantStatus(t, resp, http.StatusForbidden)
	wantAudit(t, r.lastAudit(), "check=grant.missing")
	if n := up.count(); n != 1 {
		t.Errorf("the upstream saw %d requests, want the one with the grant", n)
	}
}

// A route that names a secret never asks for a grant: with Grants set and a
// grant placed under its name, it still sends the secret of the store.
func TestARouteWithASecretNeverTakesAGrant(t *testing.T) {
	up := newUpstream(t, nil)
	grants := newFakeGrants()
	r := newRig(t, up, []Route{customRoute(t, "inventory", up.URL, nil)}, withGrants(grants))
	grants.place("brig-a", "inventory", "g-1", fakeGranted)
	resp, _ := r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
	wantStatus(t, resp, http.StatusOK)
	if got := up.last(t).header.Get("X-Api-Key"); got != "fake-inventory-token" {
		t.Fatalf("the upstream got X-Api-Key %q, want the secret of the store", got)
	}
	if n := grants.asked.Load(); n != 0 {
		t.Errorf("a route with a secret asked for a grant %d times", n)
	}
	if strings.Contains(r.lastAudit(), "grant=") {
		t.Errorf("the line of a request without a grant names one:\n%s", r.lastAudit())
	}
}

// The upstream request of a grant goes out on the grant's transport, so the
// owner of the grant can close the connections the credential was sent on.
func TestAGrantedRequestRidesTheGrantsTransport(t *testing.T) {
	up := newUpstream(t, nil)
	grants := newFakeGrants()
	r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
	var rode atomic.Int64
	base := up.Client().Transport
	grants.place("brig-a", "inventory", "g-1", fakeGranted).transport = roundTripFunc(
		func(req *http.Request) (*http.Response, error) {
			rode.Add(1)
			return base.RoundTrip(req)
		})
	resp, _ := r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
	wantStatus(t, resp, http.StatusOK)
	if rode.Load() != 1 {
		t.Fatalf("the grant's transport carried %d requests, want 1", rode.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A request that is upstream when its grant ends is ended with it, and its
// line says so. The guest is not told the request was never sent: the
// upstream may have served it.
func TestTheEndOfAGrantEndsARequestInFlight(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	grants := newFakeGrants()
	r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
	grants.place("brig-a", "inventory", "g-1", fakeGranted)
	go func() {
		<-arrived
		grants.end("brig-a", "inventory")
	}()
	start := time.Now()
	resp, body := r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the request outlived its grant by %s", took)
	}
	wantStatus(t, resp, http.StatusBadGateway)
	wantAudit(t, r.lastAudit(), "check=grant.ended", "grant=g-1")
	if !strings.Contains(body, "revoked or expired while the request was in flight") {
		t.Errorf("the answer does not say the grant ended: %q", body)
	}
	if strings.Contains(body, fakeGranted) || strings.Contains(r.audit.String(), fakeGranted) {
		t.Error("the granted value is in the answer or on the audit line of a request its grant ended")
	}
	if done := grants.done.Load(); done != 1 {
		t.Errorf("the use of the grant was given back %d times, want 1", done)
	}
}

// A stream that its grant's end cuts after the answer began is broken off,
// not ended cleanly, and its line names the cut.
func TestTheEndOfAGrantCutsAStream(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	grants := newFakeGrants()
	r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
	grants.place("brig-a", "inventory", "g-1", fakeGranted)

	req, err := http.NewRequest("GET", r.srv.URL+"/brig-a/r/inventory/v2/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.mint("brig-a", "inventory"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-started
	grants.end("brig-a", "inventory")
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(resp.Body)
		read <- err
	}()
	select {
	case err := <-read:
		if err == nil {
			t.Error("the stream ended cleanly, and the guest cannot tell it was cut")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the stream outlived its grant")
	}
	r.lines++
	wantAudit(t, r.lastAudit(), "check=grant.ended", "grant=g-1", "status=200")
}
