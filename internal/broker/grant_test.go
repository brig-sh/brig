package broker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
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
	// h is the Handler the grants are placed for. newRig sets it.
	h    *Handler
	mu   sync.Mutex
	live map[string]*fakeGrant
	// under holds the registration each call of Use named, in order.
	under []uint64
	// asked counts the calls of Use, and done the uses given back.
	asked, done atomic.Int64
}

type fakeGrant struct {
	id    string
	value []byte
	// registration is the registration of the sandbox when the grant was
	// placed, as the owner of a grant records it.
	registration uint64
	transport    http.RoundTripper
	ctx          context.Context
	cancel       context.CancelFunc
}

func newFakeGrants() *fakeGrants { return &fakeGrants{live: map[string]*fakeGrant{}} }

// place makes value the grant of route of sandbox, under id, for the
// registration the sandbox has now.
func (f *fakeGrants) place(sandbox, route, id, value string) *fakeGrant {
	g := &fakeGrant{id: id, value: []byte(value)}
	g.registration, _ = f.h.Registration(sandbox)
	g.ctx, g.cancel = context.WithCancel(context.Background())
	f.mu.Lock()
	f.live[sandbox+"/"+route] = g
	f.mu.Unlock()
	return g
}

// askedUnder is the registration each call of Use named, in order.
func (f *fakeGrants) askedUnder() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.under)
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

func (f *fakeGrants) Use(sandbox, route string, registration uint64) (*GrantUse, error) {
	f.asked.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.under = append(f.under, registration)
	g := f.live[sandbox+"/"+route]
	if g == nil {
		return nil, ErrNoGrant
	}
	if g.registration != registration {
		return nil, ErrGrantRegistration
	}
	return &GrantUse{ID: g.id, Value: g.value, Transport: g.transport, Context: g.ctx,
		Done: func() { f.done.Add(1) }}, nil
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

// endedByTheCut is a body that sends one event, and ends as a complete one
// does once ctx is done.
type endedByTheCut struct {
	ctx   context.Context
	event io.Reader
}

func (b *endedByTheCut) Read(p []byte) (int, error) {
	if n, _ := b.event.Read(p); n > 0 {
		return n, nil
	}
	<-b.ctx.Done()
	return 0, io.EOF
}

func (b *endedByTheCut) Close() error { return nil }

// An upstream that sees the broker go can still get the last chunk of its
// answer back before the connection is closed, so the broker reads a clean
// end that only the cut caused. The guest is not told that the stream is
// complete, and the line names the cut.
func TestAStreamTheUpstreamEndsBecauseItsGrantDidIsCut(t *testing.T) {
	up := newUpstream(t, nil)
	grants := newFakeGrants()
	r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
	grants.place("brig-a", "inventory", "g-1", fakeGranted).transport = roundTripFunc(
		func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1, ContentLength: -1,
				Header: http.Header{"Content-Type": {"text/event-stream"}}, Request: req,
				Body: &endedByTheCut{ctx: req.Context(), event: strings.NewReader("data: one\n\n")}}, nil
		})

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
	grants.end("brig-a", "inventory")
	if body, err := io.ReadAll(resp.Body); err == nil {
		t.Errorf("the stream ended cleanly after %q, and the guest cannot tell it was cut", body)
	}
	r.lines++
	wantAudit(t, r.lastAudit(), "check=grant.ended", "grant=g-1", "status=200")
}

// An answer that declared its length is complete when its body ends, also
// when the grant ended after the last byte and before the broker read the end.
// The transport reports a short body of a declared length itself, so this end
// is not one the cut caused, and the guest gets the whole answer.
func TestAnAnswerOfADeclaredLengthIsWholeWhenItsGrantEndsAfterIt(t *testing.T) {
	up := newUpstream(t, nil)
	grants := newFakeGrants()
	r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
	const answer = "data: one\n\n"
	grants.place("brig-a", "inventory", "g-1", fakeGranted).transport = roundTripFunc(
		func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1,
				ContentLength: int64(len(answer)),
				Header: http.Header{"Content-Type": {"text/event-stream"},
					"Content-Length": {strconv.Itoa(len(answer))}}, Request: req,
				Body: &endedByTheCut{ctx: req.Context(), event: strings.NewReader(answer)}}, nil
		})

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
	grants.end("brig-a", "inventory")
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != answer {
		t.Errorf("the answer = %q, %v, want all of %q and a clean end", body, err, answer)
	}
}

// endsItsGrantAtTheEnd is the body of an upstream answer that ends the
// grant of its request once the upstream has sent all of it, and reports the
// end only after the request has seen the grant go.
type endsItsGrantAtTheEnd struct {
	io.ReadCloser
	ctx context.Context
	end func()
}

func (b *endsItsGrantAtTheEnd) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.end()
		<-b.ctx.Done()
	}
	return n, err
}

// The transport drops the length of an answer whose gzip it undoes. Such an
// answer is still whole when its body ends, also when the grant ended after
// the last byte, and the guest gets all of it. A gzip answer sent in chunks
// declared no length, and is cut as any other.
//
// Two answers with a length are cut as well, because nothing on them tells
// them from an answer with no length: one that also closes its connection,
// and one over HTTP/2. Each case here is kept out by one condition alone, so
// a change that drops the condition fails it.
func TestAGzipAnswerOfADeclaredLengthIsWholeWhenItsGrantEndsAfterIt(t *testing.T) {
	const answer = "data: one\n\n"
	for _, tc := range []struct {
		name    string
		chunked bool
		closes  bool
		http2   bool
		whole   bool
	}{
		{name: "declared length", whole: true},
		{name: "chunked", chunked: true},
		{name: "length and close", closes: true},
		{name: "http/2", http2: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := startUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				var zipped bytes.Buffer
				zw := gzip.NewWriter(&zipped)
				_, _ = io.WriteString(zw, answer)
				_ = zw.Close()
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Encoding", "gzip")
				if tc.closes {
					w.Header().Set("Connection", "close")
				}
				if tc.chunked {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(zipped.Len()))
				}
				_, _ = w.Write(zipped.Bytes())
			}, func(u *upstream) { u.EnableHTTP2 = tc.http2 })
			grants := newFakeGrants()
			r := newRig(t, up, []Route{grantedRoute(t, "inventory", up.URL)}, withGrants(grants))
			base := up.Client().Transport
			var got atomic.Pointer[http.Response]
			grants.place("brig-a", "inventory", "g-1", fakeGranted).transport = roundTripFunc(
				func(req *http.Request) (*http.Response, error) {
					resp, err := base.RoundTrip(req)
					if err != nil {
						return nil, err
					}
					got.Store(resp)
					resp.Body = &endsItsGrantAtTheEnd{ReadCloser: resp.Body, ctx: req.Context(),
						end: func() { grants.end("brig-a", "inventory") }}
					return resp, nil
				})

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
			body, err := io.ReadAll(resp.Body)
			sent := got.Load()
			if sent == nil || !sent.Uncompressed {
				t.Fatalf("the transport did not undo the gzip of the answer: %+v", sent)
			}
			// Each case must reach the broker as the answer it is named for,
			// or it passes for the wrong reason.
			wantProto := 1
			if tc.http2 {
				wantProto = 2
			}
			if sent.ProtoMajor != wantProto {
				t.Fatalf("the upstream spoke %s, want HTTP/%d", sent.Proto, wantProto)
			}
			if sent.Close != tc.closes {
				t.Fatalf("the answer closes its connection = %v, want %v", sent.Close, tc.closes)
			}
			if chunked := len(sent.TransferEncoding) > 0; chunked != tc.chunked {
				t.Fatalf("the transfer encoding of the answer = %v, want chunked = %v", sent.TransferEncoding, tc.chunked)
			}
			if !tc.whole {
				if err == nil {
					t.Errorf("the answer ended cleanly after %q, and the guest cannot tell it was cut", body)
				}
				return
			}
			if err != nil || string(body) != answer {
				t.Errorf("the answer = %q, %v, want all of %q and a clean end", body, err, answer)
			}
		})
	}
}

// otherGranted is the value of a second grant, placed for a registration
// that follows the first.
const otherGranted = "fake-second-granted-value-for-the-broker-tests"

// A request asks for the grant under the registration it was authorized
// under, and a grant of another registration is refused to it.
//
// The guest holds its body back after its token was checked. Meanwhile the
// sandbox is registered again with another upstream for the same route name,
// and a grant is placed for that registration. The held request still has the
// old upstream in hand. Measured before the check: it took the new grant and
// sent its value to the old upstream, with status 200.
func TestAHeldRequestDoesNotTakeAGrantOfTheNextRegistration(t *testing.T) {
	oldUp, newUp := newUpstream(t, nil), newUpstream(t, nil)
	grants := newFakeGrants()
	r := newRig(t, oldUp, []Route{grantedRoute(t, "inventory", oldUp.URL)}, withGrants(grants))
	first, ok := r.h.Registration("brig-a")
	if !ok || first == 0 {
		t.Fatalf("the registration of brig-a = %d, %v, want a number that is not zero", first, ok)
	}
	if other, _ := r.h.Registration("brig-b"); other == first {
		t.Fatalf("brig-a and brig-b share the registration number %d", first)
	}
	grants.place("brig-a", "inventory", "g-1", fakeGranted)

	// 100 Continue is sent when the handler first reads the body, which is
	// after the token was verified against the first registration.
	c, err := net.Dial("tcp", strings.TrimPrefix(r.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "POST /brig-a/r/inventory/v2/items HTTP/1.1\r\nHost: x\r\n"+
		"Authorization: Bearer %s\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n",
		r.mint("brig-a", "inventory")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "100 Continue") {
		t.Fatalf("the held request was answered %q, %v, want 100 Continue", line, err)
	}
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	// Registered again, with the route of the same name at another upstream,
	// and a grant placed for that registration.
	if err := r.h.AddSandbox(Sandbox{ID: "brig-a", Profile: "claude-code",
		Routes: []Route{grantedRoute(t, "inventory", newUp.URL)}}); err != nil {
		t.Fatal(err)
	}
	second, _ := r.h.Registration("brig-a")
	if second == first || second == 0 {
		t.Fatalf("the registration that replaced %d is numbered %d", first, second)
	}
	grants.place("brig-a", "inventory", "g-2", otherGranted)

	if _, err := io.WriteString(c, "{}"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wantStatus(t, resp, http.StatusForbidden)
	if strings.Contains(string(body), otherGranted) || strings.Contains(string(body), fakeGranted) {
		t.Errorf("the refusal holds a granted value: %q", body)
	}
	// The request did not go through r.do, which counts the lines.
	r.lines++
	line := r.lastAudit()
	wantAudit(t, line, "check=grant.registration", "sandbox=brig-a", "route=inventory", "status=403")
	if strings.Contains(line, "grant=") {
		t.Errorf("the line of a request that was refused a grant names one:\n%s", line)
	}
	if n := oldUp.count(); n != 0 {
		t.Errorf("the upstream of the old registration saw %d requests", n)
	}
	if n := newUp.count(); n != 0 {
		t.Errorf("the upstream of the new registration saw %d requests for the held one", n)
	}
	if under := grants.askedUnder(); len(under) != 1 || under[0] != first {
		t.Errorf("the held request asked for the grant under %v, want the registration it was authorized under, %d",
			under, first)
	}
	if done := grants.done.Load(); done != 0 {
		t.Errorf("a refused request gave back %d uses of a grant it never held", done)
	}

	// The grant is live for the registration it was placed for.
	resp, _ = r.do("GET", "/brig-a/r/inventory/v2/items", bearer(r.mint("brig-a", "inventory")), "")
	wantStatus(t, resp, http.StatusOK)
	if got := newUp.last(t).header.Get("X-Api-Key"); got != otherGranted {
		t.Errorf("the upstream of the new registration got X-Api-Key %q, want the value granted to it", got)
	}
	wantAudit(t, r.lastAudit(), "grant=g-2", "status=200")
	if n := oldUp.count(); n != 0 {
		t.Errorf("the upstream of the old registration saw %d requests", n)
	}
	if under := grants.askedUnder(); len(under) != 2 || under[1] != second {
		t.Errorf("the request of the new registration asked under %v, want %d last", under, second)
	}
}
