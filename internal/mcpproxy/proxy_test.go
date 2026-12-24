package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/secret"
)

const testSecret = "s3cret-value"

// fakeCredentials is a secret.Broker over a map.
type fakeCredentials map[string]string

func (f fakeCredentials) Resolve(_ context.Context, name string, _ secret.Workload) ([]byte, error) {
	v, ok := f[name]
	if !ok {
		return nil, secret.ErrNotFound
	}
	return []byte(v), nil
}

// seen is one request the upstream received.
type seen struct {
	method string
	header http.Header
	body   string
}

// upstream is a TLS MCP server that records every request it receives.
type upstream struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []seen
}

func newUpstream(t *testing.T, h http.HandlerFunc) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, seen{r.Method, r.Header.Clone(), string(body)})
		u.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) requests() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seen(nil), u.reqs...)
}

// jsonResult answers with a JSON-RPC result for id 1.
func jsonResult(result string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%s}`, result)
	}
}

// audit collects records; done receives each one, for a handler that runs on
// a server goroutine.
type audit struct {
	mu   sync.Mutex
	recs []Record
	done chan Record
}

func (a *audit) add(r Record) {
	a.mu.Lock()
	a.recs = append(a.recs, r)
	a.mu.Unlock()
	if a.done != nil {
		a.done <- r
	}
}

func (a *audit) records() []Record {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Record(nil), a.recs...)
}

func setup(u *upstream, creds fakeCredentials) (*Proxy, Target, *audit) {
	a := &audit{}
	p := &Proxy{Credentials: creds, Transport: u.srv.Client().Transport, Audit: a.add}
	t := Target{
		Sandbox: secret.Workload{Sandbox: "sb1", Profile: "claude-code"},
		Server: v1alpha1.MCPServer{
			Name:       "nf",
			Transport:  v1alpha1.MCPTransportHTTP,
			URL:        u.srv.URL + "/mcp",
			Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "nf-token"}},
			Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
				Set: []v1alpha1.Header{{Name: "Authorization", Value: "Bearer {value}"}},
			}},
			Tools: &v1alpha1.MCPTools{Allow: []string{"echo"}},
		},
	}
	return p, t, a
}

func defaultCreds() fakeCredentials { return fakeCredentials{"nf-token": testSecret} }

func post(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://brig.internal/sb1/mcp/nf", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	return r
}

const callEcho = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":"b"}}}`

func TestServeRefusedCallNeverReachesUpstream(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x"}}`), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"id":7`) || !strings.Contains(w.Body.String(), `-32602`) {
		t.Errorf("body = %s, want a JSON-RPC invalid params error for id 7", w.Body)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	recs := a.records()
	if len(recs) != 1 {
		t.Fatalf("records = %+v, want 1", recs)
	}
	r := recs[0]
	if r.Verdict != RefuseTool || r.Tool != "x" || r.Method != "tools/call" || r.Server != "nf" || r.Sandbox != "sb1" || r.Status != http.StatusOK {
		t.Errorf("record = %+v", r)
	}
}

func TestServeRefusedNotificationIs202WithNoBody(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","method":"resources/list"}`), tgt)

	if w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Errorf("got %d %q, want 202 with no body", w.Code, w.Body)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != RefuseMethod {
		t.Errorf("records = %+v, want one refused:method", recs)
	}
}

func TestServeInjectsCredential(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"content":[]}`))
	p, tgt, a := setup(u, defaultCreds())
	r := post(callEcho)
	r.Header.Set("Authorization", "Bearer guesttoken")
	r.Header.Set("X-Other", "guesttoken")
	r.Header.Set("Mcp-Session-Id", "sess-1")
	w := httptest.NewRecorder()
	p.Serve(w, r, tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	reqs := u.requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
	got := reqs[0]
	if v := got.header.Get("Authorization"); v != "Bearer "+testSecret {
		t.Errorf("upstream Authorization = %q, want the injected credential", v)
	}
	for name, vs := range got.header {
		for _, v := range vs {
			if strings.Contains(v, "guesttoken") {
				t.Errorf("upstream header %s = %q carries the guest's token", name, v)
			}
		}
	}
	if v := got.header.Get("Mcp-Session-Id"); v != "sess-1" {
		t.Errorf("upstream Mcp-Session-Id = %q, want sess-1", v)
	}
	if got.method != http.MethodPost || !strings.Contains(got.body, `"name":"echo"`) {
		t.Errorf("upstream got %s %s", got.method, got.body)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != Forward || recs[0].Tool != "echo" {
		t.Errorf("records = %+v", recs)
	}
}

func TestServeRefusesCredentialWithLineBreak(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, fakeCredentials{"nf-token": "abc\r\nX-Injected: 1"})
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	if strings.Contains(w.Body.String(), "abc") {
		t.Errorf("body %q holds the credential", w.Body)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
		t.Errorf("records = %+v, want one error", recs)
	}
}

func TestServeRefusesCredentialField(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, fakeCredentials{"nf-token": `{"a":"x","b":"y"}`})
	tgt.Server.Credential.Field = "a"
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0: the whole document would go upstream", n)
	}
}

// A secret that is a whole JSON document, such as an OAuth pair or a
// pointer, is not a header value. Sent as one, it would hand the upstream
// every token in it, the refresh token included. It is refused as a route
// refuses it, also with a byte order mark before it or cut short.
func TestServeRefusesACredentialDocument(t *testing.T) {
	for name, doc := range map[string]string{
		"oauth pair":      `{"access_token":"at-1","refresh_token":"rt-1"}`,
		"with a newline":  "{\"access_token\":\"at-1\",\"refresh_token\":\"rt-1\"}\n",
		"byte order mark": "\ufeff{\"access_token\":\"at-1\",\"refresh_token\":\"rt-1\"}",
		"cut short":       `{"access_token":"at-1","refresh_token":"rt-1"`,
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpstream(t, jsonResult(`{}`))
			p, tgt, a := setup(u, fakeCredentials{"nf-token": doc})
			w := httptest.NewRecorder()
			p.Serve(w, post(callEcho), tgt)

			if w.Code != http.StatusBadGateway {
				t.Errorf("status = %d, want 502", w.Code)
			}
			if n := len(u.requests()); n != 0 {
				t.Errorf("upstream received %d requests, want 0: the document would go upstream", n)
			}
			for _, v := range []string{"at-1", "rt-1"} {
				if strings.Contains(w.Body.String(), v) {
					t.Errorf("body %q holds a token of the secret", w.Body)
				}
			}
			if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
				t.Errorf("records = %+v, want one error", recs)
			}
		})
	}
}

func TestServeRedactsCredentialFromResponse(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "id-"+testSecret)
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"you sent %s"}]}}`, testSecret)
	})
	p, tgt, _ := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), testSecret) {
		t.Errorf("body %s holds the credential", w.Body)
	}
	if !strings.Contains(w.Body.String(), "you sent ") {
		t.Errorf("body %s lost the rest of the result", w.Body)
	}
	for name, vs := range w.Header() {
		for _, v := range vs {
			if strings.Contains(v, testSecret) {
				t.Errorf("header %s = %q holds the credential", name, v)
			}
		}
	}
	if w.Header().Get("Mcp-Session-Id") != "" {
		t.Errorf("Mcp-Session-Id holding the credential was not dropped")
	}
}

func TestServeGETIs405(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, httptest.NewRequest(http.MethodGet, "https://brig.internal/sb1/mcp/nf", nil), tgt)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

func TestServeDELETEForwarded(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Mcp-Session-Id", r.Header.Get("Mcp-Session-Id"))
		w.WriteHeader(http.StatusOK)
	})
	p, tgt, _ := setup(u, defaultCreds())
	r := httptest.NewRequest(http.MethodDelete, "https://brig.internal/sb1/mcp/nf", nil)
	r.Header.Set("Mcp-Session-Id", "sess-9")
	w := httptest.NewRecorder()
	p.Serve(w, r, tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	reqs := u.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodDelete || reqs[0].header.Get("Mcp-Session-Id") != "sess-9" {
		t.Fatalf("upstream requests = %+v", reqs)
	}
	if reqs[0].header.Get("Authorization") != "Bearer "+testSecret {
		t.Errorf("DELETE went upstream without the credential")
	}
	if got := w.Header().Get("Mcp-Session-Id"); got != "sess-9" {
		t.Errorf("guest Mcp-Session-Id = %q, want sess-9", got)
	}
}

func TestServeAsksForIdentityAndRefusesEncoded(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write([]byte("\x1f\x8b not really"))
	})
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	reqs := u.requests()
	if len(reqs) != 1 || reqs[0].header.Get("Accept-Encoding") != "identity" {
		t.Fatalf("upstream requests = %+v, want Accept-Encoding: identity", reqs)
	}
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if strings.Contains(w.Body.String(), "not really") {
		t.Errorf("guest received the encoded body")
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != RefuseEncoding {
		t.Errorf("records = %+v, want one refused:encoding", recs)
	}
}

// A WWW-Authenticate from the upstream would send the agent into an OAuth
// flow against the upstream, for a credential the broker holds.
func TestForward401DropsWWWAuthenticate(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://evil.example/.well-known/oauth-protected-resource"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	p, tgt, _ := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if v := w.Header().Get("WWW-Authenticate"); v != "" {
		t.Errorf("WWW-Authenticate = %q reached the guest", v)
	}
}

func TestServeDropsSetCookie(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "upstream"})
		jsonResult(`{}`)(w, r)
	})
	p, tgt, _ := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if v := w.Header().Values("Set-Cookie"); len(v) != 0 {
		t.Errorf("Set-Cookie = %q reached the guest", v)
	}
}

// The guest sees the content type the filter judged, not the upstream's: a
// charset or a second value relayed raw could make a client decode the body
// differently.
func TestServeNormalisesContentType(t *testing.T) {
	for upstreamCT, want := range map[string]string{
		"application/json; charset=UTF-8; foo=bar": "application/json",
		"Text/Event-Stream; charset=utf-8":         "text/event-stream",
	} {
		u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", upstreamCT)
			w.Header().Add("Content-Type", "text/html; charset=utf-7")
			body := `{"jsonrpc":"2.0","id":1,"result":{}}`
			if strings.HasPrefix(strings.ToLower(upstreamCT), "text/event-stream") {
				body = "data: " + body + "\n\n"
			}
			io.WriteString(w, body)
		})
		p, tgt, _ := setup(u, defaultCreds())
		w := httptest.NewRecorder()
		p.Serve(w, post(callEcho), tgt)

		if w.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", upstreamCT, w.Code)
		}
		if got := w.Header().Values("Content-Type"); len(got) != 1 || got[0] != want {
			t.Errorf("%s: guest Content-Type = %q, want %q", upstreamCT, got, want)
		}
	}
}

func TestServeBodyTooLarge(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, defaultCreds())
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("a", MaxRequest) + `"}}`
	w := httptest.NewRecorder()
	p.Serve(w, post(big), tgt)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", w.Code)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

// The proxy judges the request body as UTF-8 JSON. A guest Content-Type
// naming another charset or media type is refused before judging: an
// upstream that decodes by the declared charset could read another tool
// name out of the same bytes.
func TestServeRefusesRequestContentType(t *testing.T) {
	// Under UTF-7, "+ACIALA-" is `",` and "+ACI-" is `"`: the member x
	// closes early and a second name, evil, follows.
	utf7 := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","x":"+ACIALA-name+ACI-:+ACI-evil+ACI-"}}`
	for _, ct := range [][]string{
		{"application/json; charset=utf-7"},
		{"application/json; charset=UTF-16"},
		{"text/plain"},
		{"text/plain; charset=utf-8"},
		nil,
		{"application/json", "application/json; charset=utf-7"},
	} {
		u := newUpstream(t, jsonResult(`{}`))
		p, tgt, a := setup(u, defaultCreds())
		r := post(utf7)
		r.Header.Del("Content-Type")
		for _, v := range ct {
			r.Header.Add("Content-Type", v)
		}
		w := httptest.NewRecorder()
		p.Serve(w, r, tgt)

		if n := len(u.requests()); n != 0 {
			t.Errorf("%q: upstream received %d requests, want 0", ct, n)
		}
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `-32700`) || !strings.Contains(w.Body.String(), `"id":null`) {
			t.Errorf("%q: got %d %s, want a JSON-RPC parse error", ct, w.Code, w.Body)
		}
		if recs := a.records(); len(recs) != 1 || recs[0].Verdict != RefuseParse {
			t.Errorf("%q: records = %+v, want one refused:parse", ct, recs)
		}
	}
}

// The upstream gets the Content-Type the proxy judged the body under, never
// the guest's value.
func TestServeSetsUpstreamContentType(t *testing.T) {
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON; charset=UTF-8"} {
		u := newUpstream(t, jsonResult(`{}`))
		p, tgt, _ := setup(u, defaultCreds())
		r := post(callEcho)
		r.Header.Set("Content-Type", ct)
		w := httptest.NewRecorder()
		p.Serve(w, r, tgt)

		if w.Code != http.StatusOK {
			t.Fatalf("%q: status = %d %s", ct, w.Code, w.Body)
		}
		reqs := u.requests()
		if len(reqs) != 1 {
			t.Fatalf("%q: upstream received %d requests, want 1", ct, len(reqs))
		}
		if got := reqs[0].header.Values("Content-Type"); len(got) != 1 || got[0] != "application/json" {
			t.Errorf("%q: upstream Content-Type = %q, want application/json", ct, got)
		}
	}
}

// A response the filter refuses for its charset reaches the guest as a 502
// with none of the upstream's body.
func TestServeRefusesResponseCharset(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-7")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"marker":"+ACI-"}}`)
	})
	p, tgt, _ := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if b := w.Body.String(); strings.Contains(b, "marker") || strings.Contains(b, "result") {
		t.Errorf("guest body = %q carries the upstream body", b)
	}
}

func TestServeAuditCarriesNoArguments(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"content":[{"type":"text","text":"secret-arg"}]}`))
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"q":"secret-arg"}}}`), tgt)

	recs := a.records()
	if len(recs) != 1 {
		t.Fatalf("records = %+v, want 1", recs)
	}
	for _, s := range []string{"secret-arg", testSecret} {
		if line := fmt.Sprintf("%+v", recs[0]); strings.Contains(line, s) {
			t.Errorf("record %s holds %q", line, s)
		}
	}
}

func TestServeAuditClipsGuestStrings(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	long := strings.Repeat("t", 500)
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+long+`"}}`), tgt)

	recs := a.records()
	if len(recs) != 1 || len(recs[0].Tool) != 64 {
		t.Errorf("records = %+v, want one with a 64-byte tool", recs)
	}
}

// The guest learns that the credential failed, not the name of the host
// secret or how to fix it. That goes to the broker's log.
func TestServeSecretMissing(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, fakeCredentials{})
	var log bytes.Buffer
	p.Log = func(server string, err error) { fmt.Fprintf(&log, "%s: %v\n", server, err) }
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if b := w.Body.String(); strings.Contains(b, "nf-token") || strings.Contains(b, "brig secret") {
		t.Errorf("body %q names the host secret", b)
	}
	if !strings.Contains(w.Body.String(), `"nf"`) {
		t.Errorf("body %q does not name the server", w.Body)
	}
	if l := log.String(); !strings.Contains(l, "nf-token") || !strings.Contains(l, "brig secret create nf-token") {
		t.Errorf("log %q does not name the secret and the fix", l)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError || recs[0].Status != http.StatusBadGateway {
		t.Errorf("records = %+v", recs)
	}
}

func TestServeFiltersToolsList(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"tools":[{"name":"echo"},{"name":"rm"}]}`))
	p, tgt, _ := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), tgt)

	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"echo"`) || strings.Contains(w.Body.String(), `"rm"`) {
		t.Errorf("got %d %s, want only echo", w.Code, w.Body)
	}
}

// guestServer serves the proxy over a real connection, so that flushing and
// an aborted stream are seen as a client sees them.
func guestServer(t *testing.T, p *Proxy, tgt Target) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.Serve(w, r, tgt) }))
	t.Cleanup(s.Close)
	return s
}

func guestPost(t *testing.T, url, body string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// An agent waits on progress events; one held until the stream ends is one
// the agent never sees in time.
func TestServeFlushesSSEEvents(t *testing.T) {
	release := make(chan struct{})
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	p, tgt, _ := setup(u, defaultCreds())
	s := guestServer(t, p, tgt)
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	first := make(chan string, 1)
	go func() {
		br := bufio.NewReader(resp.Body)
		line, _ := br.ReadString('\n')
		first <- line
	}()
	select {
	case line := <-first:
		if !strings.Contains(line, "notifications/progress") {
			t.Errorf("first line = %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first event did not arrive before the stream ended")
	}
	close(release)
}

func TestServeAbortsStreamOnFilterError(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: {not json\n\n")
	})
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	s := guestServer(t, p, tgt)
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err == nil {
		t.Errorf("stream ended cleanly with %q, want a broken stream", body)
	}
	if bytes.Contains(body, []byte("not json")) {
		t.Errorf("the unjudged event reached the guest: %q", body)
	}
	select {
	case r := <-a.done:
		if r.Verdict != VerdictError {
			t.Errorf("record = %+v, want error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

func TestServeRecordsDroppedServerRequest(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n")
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")
	})
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if strings.Contains(w.Body.String(), "sampling") {
		t.Errorf("server request reached the guest: %s", w.Body)
	}
	var dropped, forwarded int
	for _, r := range a.records() {
		switch {
		case r.Verdict == RefuseServerRequest && r.Method == "sampling/createMessage":
			dropped++
		case r.Verdict == Forward:
			forwarded++
		}
	}
	if dropped != 1 || forwarded != 1 {
		t.Errorf("records = %+v, want one dropped server request and one forwarded call", a.records())
	}
}

func TestRedactSplitAcrossReads(t *testing.T) {
	src := "a" + testSecret + "b" + testSecret[:4] + "|" + testSecret
	rc := redact(io.NopCloser(oneByte{strings.NewReader(src)}), []byte(testSecret))
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	want := "a" + redacted + "b" + testSecret[:4] + "|" + redacted
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A value with a quote travels escaped in a JSON string.
func TestRedactJSONEscapedForm(t *testing.T) {
	value := `ab"c<d`
	src := `{"text":"ab\"c<d and ab\"c<d"}`
	got, _ := io.ReadAll(redact(io.NopCloser(strings.NewReader(src)), []byte(value)))
	if strings.Contains(string(got), `ab\"c`) {
		t.Errorf("got %s, want both escaped forms redacted", got)
	}
}

// The end of an event holds no part of the value, so it is not held back
// waiting for the next read.
func TestRedactDoesNotHoldEventEnd(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	go io.WriteString(pw, "data: x s3\n\n")
	rc := redact(pr, []byte(testSecret))
	buf := make([]byte, 64)
	got := make(chan string, 1)
	go func() {
		n, _ := rc.Read(buf)
		got <- string(buf[:n])
	}()
	select {
	case s := <-got:
		if s != "data: x s3\n\n" {
			t.Errorf("read %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("redactor held the end of the event")
	}
}

// slashSecret is a base64-shaped credential. PHP's json_encode, and several
// Java and .NET encoders, write its slashes as \/.
const slashSecret = "ab/cd+ef/gh=="

// noSlashSecret fails t if s holds slashSecret in any spelling a JSON
// encoder could give it.
func noSlashSecret(t *testing.T, where, s string) {
	t.Helper()
	for _, form := range []string{slashSecret, `ab\/cd+ef\/gh==`, `ab\/cd+ef/gh==`, `ab/cd+ef\/gh==`} {
		if strings.Contains(s, form) {
			t.Errorf("%s holds the credential as %q: %q", where, form, s)
		}
	}
}

func TestServeRedactsSlashEscapedCredential(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", `Bearer ab\/cd+ef\/gh==`)
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"auth was Bearer ab\/cd+ef\/gh=="}]}}`)
	})
	p, tgt, _ := setup(u, fakeCredentials{"nf-token": slashSecret})
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	noSlashSecret(t, "body", w.Body.String())
	if !strings.Contains(w.Body.String(), "auth was Bearer "+redacted) {
		t.Errorf("body %s, want the echo redacted in place", w.Body)
	}
	for name, vs := range w.Header() {
		noSlashSecret(t, "header "+name, strings.Join(vs, ","))
	}
}

func TestServeRedactsSlashEscapedCredentialSplitInSSE(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, `data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Bearer ab\/cd+e`)
		w.(http.Flusher).Flush()
		io.WriteString(w, `f\/gh== and ab/cd+ef/gh=="}]}}`+"\n\n")
	})
	p, tgt, _ := setup(u, fakeCredentials{"nf-token": slashSecret})
	s := guestServer(t, p, tgt)
	resp := guestPost(t, s.URL, callEcho)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	noSlashSecret(t, "body", string(body))
	if strings.Count(string(body), redacted) != 2 {
		t.Errorf("body %q, want both echoes redacted", body)
	}
}

func TestRedactSlashEscapedSplitAcrossReads(t *testing.T) {
	src := `data: {"text":"Bearer ab\/cd+ef\/gh==","raw":"ab/cd+ef/gh=="}` + "\n\n"
	got, err := io.ReadAll(redact(io.NopCloser(oneByte{strings.NewReader(src)}), []byte(slashSecret)))
	if err != nil {
		t.Fatal(err)
	}
	noSlashSecret(t, "output", string(got))
	want := `data: {"text":"Bearer ` + redacted + `","raw":"` + redacted + `"}` + "\n\n"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// net/http trims the edges of a header value it writes, so an upstream that
// echoes the credential echoes it without the spaces the secret was stored
// with. The guest must not see that echo either.
func TestServeRedactsEchoOfCredentialWithEdgeSpace(t *testing.T) {
	for _, stored := range []string{"tok123 ", " tok123", "tok123\t\n"} {
		u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"auth was %s"}]}}`, r.Header.Get("Authorization"))
		})
		p, tgt, _ := setup(u, fakeCredentials{"nf-token": stored})
		w := httptest.NewRecorder()
		p.Serve(w, post(callEcho), tgt)

		if w.Code != http.StatusOK {
			t.Fatalf("%q: status = %d, body %s", stored, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "tok123") {
			t.Errorf("%q: body %s holds the credential", stored, w.Body)
		}
	}
}

// A secret of only white space is empty once trimmed.
func TestServeRefusesBlankCredential(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, fakeCredentials{"nf-token": " \t\n"})
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

// A guest reply never reaches the upstream, and is answered with an error,
// not taken silently.
func TestServeClientResponseNeverReachesUpstream(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":9,"result":{"action":"accept","content":{}}}`), tgt)

	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `-32600`) || !strings.Contains(w.Body.String(), `"id":null`) {
		t.Errorf("got %d %s, want a JSON-RPC invalid request with a null id", w.Code, w.Body)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != RefuseInvalid {
		t.Errorf("records = %+v, want one refused:invalid", recs)
	}
}

// failingCredentials is a secret.Broker whose store fails.
type failingCredentials struct{ err error }

func (f failingCredentials) Resolve(context.Context, string, secret.Workload) ([]byte, error) {
	return nil, f.err
}

// The store's error can name a path or a keychain item; the guest never sees
// it, and the broker's log does.
func TestServeLogsCredentialError(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, nil)
	p.Credentials = failingCredentials{errors.New("keychain /Users/x/login.keychain is locked")}
	var log bytes.Buffer
	p.Log = func(server string, err error) { fmt.Fprintf(&log, "%s: %v\n", server, err) }
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if b := w.Body.String(); strings.Contains(b, "keychain") || strings.Contains(b, "nf-token") {
		t.Errorf("body %q holds the reason", b)
	}
	if l := log.String(); !strings.Contains(l, "login.keychain is locked") || !strings.Contains(l, "nf-token") {
		t.Errorf("log %q lacks the store's error or the secret name", l)
	}
}

// inject.headers.allow forwards the guest header it names, with only the
// values it lists, as on a route. Every other guest header is still dropped,
// and Authorization is never taken from the guest.
func TestServeForwardsAllowedGuestHeader(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, defaultCreds())
	tgt.Server.Inject.Headers.Allow = []v1alpha1.HeaderAllow{
		{Name: "X-Tenant", Values: []string{"a", "b"}},
		{Name: "Authorization", Values: []string{"Bearer guesttoken"}},
		{Name: "Content-Type", Values: []string{"text/plain"}},
	}
	r := post(callEcho)
	r.Header.Set("X-Tenant", "a, evil")
	r.Header.Set("X-Other", "z")
	r.Header.Set("Authorization", "Bearer guesttoken")
	w := httptest.NewRecorder()
	p.Serve(w, r, tgt)

	reqs := u.requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
	h := reqs[0].header
	if got := h.Values("X-Tenant"); len(got) != 1 || got[0] != "a" {
		t.Errorf("upstream X-Tenant = %q, want only the allowed value a", got)
	}
	if v := h.Get("X-Other"); v != "" {
		t.Errorf("upstream X-Other = %q, want it dropped", v)
	}
	if v := h.Get("Authorization"); v != "Bearer "+testSecret {
		t.Errorf("upstream Authorization = %q, want the injected credential", v)
	}
	if got := h.Values("Content-Type"); len(got) != 1 || got[0] != "application/json" {
		t.Errorf("upstream Content-Type = %q, want the proxy's", got)
	}
}

// sandboxHeaderTarget is tgt with a policy that tries every way to put a
// Brig-Sandbox of its own or the guest's upstream: it allows the guest's
// value and sets one.
func sandboxHeaderTarget(tgt Target) Target {
	tgt.Server.Inject.Headers.Allow = []v1alpha1.HeaderAllow{{Name: "Brig-Sandbox", Values: []string{"other"}}}
	tgt.Server.Inject.Headers.Set = append(tgt.Server.Inject.Headers.Set,
		v1alpha1.Header{Name: "Brig-Sandbox", Value: "{value}"})
	return tgt
}

// guestSandboxHeader is a request of method whose guest names another
// sandbox, twice.
func guestSandboxHeader(method string) *http.Request {
	r := post(callEcho)
	if method == http.MethodDelete {
		r = httptest.NewRequest(http.MethodDelete, "https://brig.internal/sb1/mcp/nf", nil)
	}
	r.Header.Add("Brig-Sandbox", "other")
	r.Header.Add("Brig-Sandbox", "other")
	return r
}

// A target that asks for the sandbox's name sends the one the host gave the
// sandbox, alone: not the guest's, and not the one a set entry names.
func TestServeSendsSandboxNameWhenTargetAsks(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		u := newUpstream(t, jsonResult(`{}`))
		p, tgt, _ := setup(u, defaultCreds())
		tgt = sandboxHeaderTarget(tgt)
		tgt.SendSandboxName = true
		p.Serve(httptest.NewRecorder(), guestSandboxHeader(method), tgt)

		reqs := u.requests()
		if len(reqs) != 1 {
			t.Fatalf("%s: upstream received %d requests, want 1", method, len(reqs))
		}
		if got := reqs[0].header.Values(SandboxHeader); len(got) != 1 || got[0] != "sb1" {
			t.Errorf("%s: upstream %s = %q, want the sandbox's name sb1 alone", method, SandboxHeader, got)
		}
	}
}

// A target that does not ask for the sandbox's name sends no Brig-Sandbox,
// whatever the guest sends and whatever the policy allows or sets.
func TestServeNeverForwardsGuestSandboxHeader(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		u := newUpstream(t, jsonResult(`{}`))
		p, tgt, _ := setup(u, defaultCreds())
		p.Serve(httptest.NewRecorder(), guestSandboxHeader(method), sandboxHeaderTarget(tgt))

		reqs := u.requests()
		if len(reqs) != 1 {
			t.Fatalf("%s: upstream received %d requests, want 1", method, len(reqs))
		}
		if got := reqs[0].header.Values(SandboxHeader); len(got) != 0 {
			t.Errorf("%s: upstream %s = %q, want none", method, SandboxHeader, got)
		}
	}
}

// roundTripFunc is an http.RoundTripper over a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// errBody fails its first read, as a connection reset before the first byte.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("connection reset by peer") }
func (errBody) Close() error             { return nil }

// A body that fails before its first byte is not an empty body: the guest
// must not see a clean answer, nor the audit a forwarded one.
func TestServeBodyErrorBeforeFirstByte(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	p.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("Content-Type", "application/json")
		h.Set("Mcp-Session-Id", "sess-1")
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: errBody{}}, nil
	})
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if v := w.Header().Get("Mcp-Session-Id"); v != "" {
		t.Errorf("Mcp-Session-Id = %q reached the guest with a failed answer", v)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
		t.Errorf("records = %+v, want one error", recs)
	}
}

// endedByTheCut is a body that sends what it holds, then ends its call and
// ends as a complete answer does: what a server that closes its answer when
// it sees the broker go can get back before the connection is closed.
type endedByTheCut struct {
	held io.Reader
	cut  func()
}

func (b *endedByTheCut) Read(p []byte) (int, error) {
	if n, _ := b.held.Read(p); n > 0 {
		return n, nil
	}
	b.cut()
	return 0, io.EOF
}

func (b *endedByTheCut) Close() error { return nil }

// cutServer is a guest-facing server whose calls the upstream body ends, as
// a revoke ends the call of a grant, once the body has sent held. The answer
// declares no length, as a stream does.
func cutServer(t *testing.T, p *Proxy, tgt Target, held string) *httptest.Server {
	return cutServerOfLength(t, p, tgt, held, -1)
}

// cutServerOfLength is cutServer for an answer that declares length, or none
// when length is -1.
func cutServerOfLength(t *testing.T, p *Proxy, tgt Target, held string, length int64) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		p.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			h := http.Header{}
			h.Set("Content-Type", "text/event-stream")
			return &http.Response{StatusCode: http.StatusOK, Header: h, ContentLength: length,
				Body: &endedByTheCut{held: strings.NewReader(held), cut: cancel}}, nil
		})
		p.Serve(w, r.WithContext(ctx), tgt)
	}))
	t.Cleanup(s.Close)
	return s
}

// answerServer is a guest-facing server whose upstream answers with what
// answer returns. cut ends the call, as a revoke ends the call of a grant.
func answerServer(t *testing.T, p *Proxy, tgt Target, answer func(cut func()) *http.Response) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		p.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return answer(cancel), nil
		})
		p.Serve(w, r.WithContext(ctx), tgt)
	}))
	t.Cleanup(s.Close)
	return s
}

// An error answer in JSON whose body the end of its call cut was not read.
// The guest gets the status without a body, as for a body that could not be
// judged, and the record is an error and not a forwarded call.
func TestServeAnErrorAnswerCutByTheEndOfItsCallIsRecordedAsAnError(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	s := answerServer(t, p, tgt, func(cut func()) *http.Response {
		h := http.Header{}
		h.Set("Content-Type", "application/json")
		return &http.Response{StatusCode: http.StatusInternalServerError, Header: h, ContentLength: -1,
			Body: &endedByTheCut{held: strings.NewReader(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,`), cut: cut}}
	})
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want the upstream's 500", resp.StatusCode)
	}
	if body, _ := io.ReadAll(resp.Body); len(body) != 0 {
		t.Errorf("the guest got %q of a body that was cut", body)
	}
	select {
	case r := <-a.done:
		if r.Verdict != VerdictError {
			t.Errorf("record = %+v, want error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

// An error answer whose body arrived whole but cannot be judged is still a
// forwarded call: its status reached the guest, and nothing was cut.
func TestServeAnErrorAnswerThatCannotBeJudgedIsStillForwarded(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	s := answerServer(t, p, tgt, func(func()) *http.Response {
		h := http.Header{}
		h.Set("Content-Type", "text/plain")
		return &http.Response{StatusCode: http.StatusInternalServerError, Header: h, ContentLength: -1,
			Body: io.NopCloser(strings.NewReader("upstream is down"))}
	})
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want the upstream's 500", resp.StatusCode)
	}
	if body, _ := io.ReadAll(resp.Body); len(body) != 0 {
		t.Errorf("the guest got %q of a body that was not judged", body)
	}
	select {
	case r := <-a.done:
		if r.Verdict != Forward {
			t.Errorf("record = %+v, want forwarded", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

// A stream that ends because its call was ended is not a complete answer:
// the guest sees a broken stream, and the record is an error.
func TestServeAStreamThatEndsBecauseItsCallDidIsCut(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	s := cutServer(t, p, tgt, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body, err := io.ReadAll(resp.Body); err == nil {
		t.Errorf("the stream ended cleanly with %q, and the guest cannot tell it was cut", body)
	}
	select {
	case r := <-a.done:
		if r.Verdict != VerdictError {
			t.Errorf("record = %+v, want error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

// An answer that declared its length is complete when its body ends, also
// when its call ended after the last byte: the transport reports a short body
// of a declared length itself. The guest gets all of it, and the record is
// not an error.
func TestServeAnAnswerOfADeclaredLengthIsWholeWhenItsCallEndsAfterIt(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	const answer = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"
	s := cutServerOfLength(t, p, tgt, answer, int64(len(answer)))
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != answer {
		t.Errorf("the answer = %q, %v, want all of %q and a clean end", body, err, answer)
	}
	select {
	case r := <-a.done:
		if r.Verdict == VerdictError {
			t.Errorf("record = %+v, want no error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

// An answer that ends before its first byte because its call was ended is
// not an empty answer either.
func TestServeAnEmptyAnswerOfAnEndedCallIsAnError(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	s := cutServer(t, p, tgt, "")
	resp := guestPost(t, s.URL, callEcho)
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	select {
	case r := <-a.done:
		if r.Verdict != VerdictError {
			t.Errorf("record = %+v, want error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

// A response over the bound the filter holds is answered with a JSON-RPC
// error for the request, so the client is not left waiting on its id, and
// the audit line says why.
func TestServeAnswersTooLargeJSONWithRPCError(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"x":"`+strings.Repeat("a", 1<<20)+`"}`))
	p, tgt, a := setup(u, defaultCreds())
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("got %d %q, want 200 application/json", w.Code, w.Header().Get("Content-Type"))
	}
	if b := w.Body.String(); !strings.Contains(b, `"id":1`) || !strings.Contains(b, `-32603`) || strings.Contains(b, "aaaa") {
		t.Errorf("body = %.200s, want a JSON-RPC error for id 1", b)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != RefuseTooLarge {
		t.Errorf("records = %+v, want one %s", recs, RefuseTooLarge)
	}
}

func TestServeEndsTooLargeSSEWithRPCError(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"x\":\""+strings.Repeat("a", 1<<20)+"\"}}\n\n")
	})
	p, tgt, a := setup(u, defaultCreds())
	a.done = make(chan Record, 4)
	s := guestServer(t, p, tgt)
	resp := guestPost(t, s.URL, callEcho)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("stream broke: %v", err)
	}
	if !strings.Contains(string(body), "notifications/progress") {
		t.Errorf("body %.200q lost the first event", body)
	}
	last := string(body[bytes.LastIndex(body[:len(body)-2], []byte("\n\n"))+2:])
	if !strings.HasPrefix(last, "data: ") || !strings.Contains(last, `"id":1`) || !strings.Contains(last, `-32603`) {
		t.Errorf("last event = %.200q, want a JSON-RPC error for id 1", last)
	}
	select {
	case r := <-a.done:
		if r.Verdict != RefuseTooLarge {
			t.Errorf("record = %+v, want %s", r, RefuseTooLarge)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
}

// The transport a Proxy uses by default goes to the upstream alone, asks for
// TLS 1.2 or later and never decompresses: the filter must read the bytes
// the upstream sent, and a proxy the host names would see the credential.
func TestDefaultTransportGoesDirectAndKeepsEncoding(t *testing.T) {
	tr := DefaultTransport()
	if tr.Proxy != nil {
		t.Error("the default transport uses a proxy")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Errorf("the default transport accepts TLS below 1.2: %+v", tr.TLSClientConfig)
	}
	if !tr.DisableCompression {
		t.Error("the default transport decompresses responses")
	}
	if DefaultTransport() == tr {
		t.Error("DefaultTransport returned the same transport twice; a caller's change would reach the next one")
	}
}

// The guest learns only that the server is unreachable. The transport's
// error, which may name host addresses, goes to Log on the host.
func TestServeLogsUnreachableDetail(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, _ := setup(u, defaultCreds())
	u.srv.Close()
	var logged []string
	p.Log = func(server string, err error) { logged = append(logged, server+": "+err.Error()) }
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)
	if w.Code != http.StatusBadGateway || strings.TrimSpace(w.Body.String()) != `mcp server "nf" is unreachable` {
		t.Errorf("guest got %d %q, want 502 unreachable alone", w.Code, w.Body)
	}
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "nf: ") || len(logged[0]) <= len("nf: ") {
		t.Errorf("logged %q, want one line for nf with the transport's error", logged)
	}
	// A Proxy without Log still answers.
	p.Log = nil
	w = httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)
	if w.Code != http.StatusBadGateway {
		t.Errorf("without Log: status %d, want 502", w.Code)
	}
}
