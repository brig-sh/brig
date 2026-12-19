package mcpproxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/secret"
)

// grantedValue is the credential the grant tests place. It is in no store.
const grantedValue = "fake-granted-value-for-the-mcp-tests"

// countingCredentials is a secret.Broker that answers every name, the empty
// one included, and counts how often it is asked. A server whose credential
// is granted must never ask it.
type countingCredentials struct{ resolves atomic.Int64 }

func (c *countingCredentials) Resolve(context.Context, string, secret.Workload) ([]byte, error) {
	c.resolves.Add(1)
	return []byte("fake-secret-of-the-store"), nil
}

// grantedSetup is setup for a server whose policy asks for a granted
// credential: it names no secret.
func grantedSetup(u *upstream) (*Proxy, Target, *audit, *countingCredentials) {
	p, tgt, a := setup(u, nil)
	creds := &countingCredentials{}
	p.Credentials = creds
	tgt.Server.Credential = &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}
	return p, tgt, a, creds
}

// A server with credential.grant and no grant on the target fails, and
// neither the store nor a credential source is asked: nothing else may stand
// in for the grant. The broker refuses such a call before the proxy; this is
// what holds if it ever does not.
func TestServeAGrantedServerWithoutAGrantReadsNoSecret(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"content":[]}`))
	p, tgt, a, creds := grantedSetup(u)
	src := &fakeSource{answer: tokens("fake-token-of-a-build")}
	p.SourceTokens = src
	tgt.Source = &Source{URL: u.srv.URL + "/source/mcp"}
	var logged []string
	p.Log = func(_ string, err error) { logged = append(logged, err.Error()) }

	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", w.Code, w.Body)
	}
	if n := creds.resolves.Load(); n != 0 {
		t.Errorf("the store was asked %d times for a server whose credential is granted", n)
	}
	if n := len(src.refreshes()); n != 0 {
		t.Errorf("the credential source was asked %d times for a server whose credential is granted", n)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("the upstream received %d requests without a grant", n)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "none is granted to it") {
		t.Errorf("the broker log does not say that no grant is live: %q", logged)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError || recs[0].Grant != "" {
		t.Errorf("records = %+v", recs)
	}
}

// With a grant the call goes to the server's own url with the granted value,
// on the grant's transport, the store and the source are not asked, the
// record names the grant by its id, and the value is redacted from the
// answer.
func TestServeSendsTheGrantedValue(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"you sent %s"}]}}`,
			r.Header.Get("Authorization"))
	})
	p, tgt, a, creds := grantedSetup(u)
	src := &fakeSource{answer: tokens("fake-token-of-a-build")}
	p.SourceTokens = src
	// A source on a granted target is not used either, whoever set it.
	tgt.Source = &Source{URL: "https://source.invalid/mcp"}
	var rode atomic.Int64
	base := p.Transport
	tgt.Grant = &Grant{ID: "g-1", Value: []byte(grantedValue), Transport: roundTripFunc(
		func(r *http.Request) (*http.Response, error) {
			rode.Add(1)
			return base.RoundTrip(r)
		})}

	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	reqs := u.requests()
	if len(reqs) != 1 || reqs[0].header.Get("Authorization") != "Bearer "+grantedValue {
		t.Fatalf("the upstream received %+v, want one request with the granted value", reqs)
	}
	if rode.Load() != 1 {
		t.Errorf("the grant's transport carried %d requests, want 1", rode.Load())
	}
	if n := creds.resolves.Load(); n != 0 {
		t.Errorf("the store was asked %d times with a live grant", n)
	}
	if n := len(src.refreshes()); n != 0 {
		t.Errorf("the credential source was asked %d times with a live grant", n)
	}
	if strings.Contains(w.Body.String(), grantedValue) {
		t.Errorf("the granted value came back to the guest: %s", w.Body)
	}
	recs := a.records()
	if len(recs) != 1 || recs[0].Grant != "g-1" || recs[0].Verdict != Forward {
		t.Fatalf("records = %+v, want one forwarded call that names grant g-1", recs)
	}
	if strings.Contains(fmt.Sprintf("%+v", recs), grantedValue) {
		t.Errorf("the record holds the granted value: %+v", recs)
	}
}

// A 401 on a granted credential goes back as it is. The retry is for a
// credential source, which can mint another token; nothing mints another
// grant.
func TestServeDoesNotRetryAGrantThatWasRefused(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	p, tgt, _, creds := grantedSetup(u)
	tgt.Grant = &Grant{ID: "g-1", Value: []byte(grantedValue)}
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the upstream's 401", w.Code)
	}
	if n := len(u.requests()); n != 1 {
		t.Errorf("the upstream received %d requests, want 1", n)
	}
	if n := creds.resolves.Load(); n != 0 {
		t.Errorf("the store was asked %d times after the upstream refused the grant", n)
	}
}
