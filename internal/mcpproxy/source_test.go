package mcpproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/secret"
)

// fakeSource is a SourceTokens that answers from a function and records
// whether each call passed a rejected token, and which.
type fakeSource struct {
	mu       sync.Mutex
	calls    []bool
	rejected []string
	sources  []Source
	answer   func(n int, refresh bool) ([]byte, error)
}

func (f *fakeSource) Token(_ context.Context, s Source, rejected []byte) ([]byte, error) {
	f.mu.Lock()
	n := len(f.calls)
	f.calls = append(f.calls, rejected != nil)
	f.rejected = append(f.rejected, string(rejected))
	f.sources = append(f.sources, s)
	f.mu.Unlock()
	return f.answer(n, rejected != nil)
}

func (f *fakeSource) refreshes() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.calls...)
}

// tokens answers the nth call with the nth token, and the last one after.
func tokens(ts ...string) func(int, bool) ([]byte, error) {
	return func(n int, _ bool) ([]byte, error) {
		if n >= len(ts) {
			n = len(ts) - 1
		}
		return []byte(ts[n]), nil
	}
}

const actionText = "Action required: renew the credential on the host"

// sourceSetup is setup for a preset server with a credential source: the
// server's own url is other, which must never be asked, and the source's is
// u's.
func sourceSetup(t *testing.T, u *upstream, lt *fakeSource) (*Proxy, Target, *audit, *upstream) {
	t.Helper()
	other := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, defaultCreds())
	if lt != nil {
		p.SourceTokens = lt
	}
	tgt.Server = v1alpha1.MCPServer{
		Name:      "nofire",
		Preset:    v1alpha1.MCPPresetNofire,
		Transport: v1alpha1.MCPTransportHTTP,
		URL:       other.srv.URL + "/mcp",
		Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
			Set: []v1alpha1.Header{{Name: "Authorization", Value: "Bearer {value}"}},
		}},
		Tools: &v1alpha1.MCPTools{Allow: []string{"echo"}},
	}
	tgt.Source = &Source{URL: u.srv.URL + "/source/mcp", Args: []string{"https://app.example.com"}}
	return p, tgt, a, other
}

// rpcError is the error member of a JSON-RPC response.
type rpcError struct {
	ID    json.RawMessage `json:"id"`
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestProxySourceSendsToSourceURL(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"content":[]}`))
	lt := &fakeSource{answer: tokens("source-tok-1")}
	p, tgt, _, other := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the server's own url received %d requests, want 0", n)
	}
	reqs := u.requests()
	if len(reqs) != 1 {
		t.Fatalf("the source url received %d requests, want 1", len(reqs))
	}
	if v := reqs[0].header.Get("Authorization"); v != "Bearer source-tok-1" {
		t.Errorf("upstream Authorization = %q, want the supplied token", v)
	}
	if got := lt.sources[0]; got.URL != tgt.Source.URL || !slices.Equal(got.Args, tgt.Source.Args) {
		t.Errorf("Token was asked for %+v, want %+v", got, *tgt.Source)
	}
}

func TestProxySourceTokenRedacted(t *testing.T) {
	const tok = "source-tok-echoed"
	for name, h := range map[string]http.HandlerFunc{
		"result": jsonResult(`{"content":[{"type":"text","text":"you sent ` + tok + `"}]}`),
		"error": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"bad token ` + tok + `"}}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpstream(t, h)
			p, tgt, _, _ := sourceSetup(t, u, &fakeSource{answer: tokens(tok)})
			w := httptest.NewRecorder()
			p.Serve(w, post(callEcho), tgt)

			if strings.Contains(w.Body.String(), tok) {
				t.Errorf("body %s holds the supplied token", w.Body)
			}
			if !strings.Contains(w.Body.String(), redacted) {
				t.Errorf("body %s, want the token redacted", w.Body)
			}
		})
	}
}

func TestProxySource401RefreshesOnce(t *testing.T) {
	unauthorized := func(w http.ResponseWriter) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://evil.example/.well-known/oauth-protected-resource"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
	t.Run("second token accepted", func(t *testing.T) {
		u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok-2" {
				unauthorized(w)
				return
			}
			jsonResult(`{"content":[]}`)(w, r)
		})
		lt := &fakeSource{answer: tokens("tok-1", "tok-2")}
		p, tgt, _, _ := sourceSetup(t, u, lt)
		w := httptest.NewRecorder()
		p.Serve(w, post(callEcho), tgt)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200 from the retry", w.Code)
		}
		if got := lt.refreshes(); len(got) != 2 || got[0] || !got[1] {
			t.Errorf("Token refresh flags = %v, want [false true]", got)
		}
		// The refused token is handed back, so the source can tell a stale
		// refusal from one of the token it holds now.
		if lt.rejected[1] != "tok-1" {
			t.Errorf("rejected token = %q, want tok-1", lt.rejected[1])
		}
		reqs := u.requests()
		if len(reqs) != 2 {
			t.Fatalf("upstream received %d requests, want 2", len(reqs))
		}
		if reqs[0].body != reqs[1].body || !strings.Contains(reqs[1].body, `"name":"echo"`) {
			t.Errorf("the retry sent %q, want the same body as %q", reqs[1].body, reqs[0].body)
		}
	})
	t.Run("second 401 relayed", func(t *testing.T) {
		u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { unauthorized(w) })
		lt := &fakeSource{answer: tokens("tok-1", "tok-2", "tok-3")}
		p, tgt, _, _ := sourceSetup(t, u, lt)
		w := httptest.NewRecorder()
		p.Serve(w, post(callEcho), tgt)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", w.Code)
		}
		if v := w.Header().Get("WWW-Authenticate"); v != "" {
			t.Errorf("WWW-Authenticate = %q reached the guest", v)
		}
		if got := lt.refreshes(); len(got) != 2 {
			t.Errorf("Token called %d times, want 2", len(got))
		}
		reqs := u.requests()
		if len(reqs) != 2 {
			t.Fatalf("upstream received %d requests, want 2 and no third try", len(reqs))
		}
		for i, want := range []string{"Bearer tok-1", "Bearer tok-2"} {
			if v := reqs[i].header.Get("Authorization"); v != want {
				t.Errorf("request %d Authorization = %q, want %q", i, v, want)
			}
		}
	})
}

// checkAction checks that w holds the answer to request id 1 that names the
// action.
func checkAction(t *testing.T, w *httptest.ResponseRecorder, a *audit) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var got rpcError
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("body %s: %v", w.Body, err)
	}
	if string(got.ID) != "1" || got.Error.Code != -32001 || got.Error.Message != actionText {
		t.Errorf("body = %s, want id 1, code -32001 and message %q", w.Body, actionText)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
		t.Errorf("records = %+v, want one error", recs)
	}
}

func TestProxySourceActionAfter401(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	lt := &fakeSource{answer: func(n int, refresh bool) ([]byte, error) {
		if refresh {
			return nil, &ActionError{Message: actionText}
		}
		return []byte("tok-1"), nil
	}}
	p, tgt, a, _ := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	checkAction(t, w, a)
	if n := len(u.requests()); n != 1 {
		t.Errorf("upstream received %d requests, want 1", n)
	}
}

func TestProxySourceActionBeforeCall(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	lt := &fakeSource{answer: func(int, bool) ([]byte, error) { return nil, &ActionError{Message: actionText} }}
	p, tgt, a, _ := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	checkAction(t, w, a)
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}

	// A notification takes no response, as when it is refused.
	w = httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), tgt)
	if w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Errorf("notification: got %d %q, want 202 with no body", w.Code, w.Body)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

func TestProxySource5xxKeepsToken(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	lt := &fakeSource{answer: tokens("tok-1")}
	p, tgt, _, _ := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", w.Code)
	}
	if got := lt.refreshes(); len(got) != 1 || got[0] {
		t.Errorf("Token refresh flags = %v, want [false]", got)
	}
	if n := len(u.requests()); n != 1 {
		t.Errorf("upstream received %d requests, want 1", n)
	}
}

// resolveForbidden is a secret.Broker that fails the test when asked.
type resolveForbidden struct{ t *testing.T }

func (f resolveForbidden) Resolve(_ context.Context, name string, _ secret.Workload) ([]byte, error) {
	f.t.Errorf("Resolve(%q) called for a server with a credential source", name)
	return []byte(testSecret), nil
}

func TestProxySourceNeverReadsSecret(t *testing.T) {
	u := newUpstream(t, jsonResult(`{"content":[]}`))
	p, tgt, _, _ := sourceSetup(t, u, &fakeSource{answer: tokens("tok-1")})
	p.Credentials = resolveForbidden{t}
	tgt.Server.Credential = &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "nf-token"}}
	w := httptest.NewRecorder()
	p.Serve(w, post(callEcho), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	if reqs := u.requests(); len(reqs) != 1 || reqs[0].header.Get("Authorization") != "Bearer tok-1" {
		t.Errorf("upstream requests = %+v, want one with the supplied token", reqs)
	}
}

// A supplied token that is no header value, an error from the source, or no
// source at all fails the call with a 502, and neither the token nor the
// error reaches the guest or the upstream.
func TestProxySourceTokenRefused(t *testing.T) {
	for name, lt := range map[string]SourceTokens{
		"line break": &fakeSource{answer: tokens("tok\r\nX-Injected: 1")},
		"empty":      &fakeSource{answer: tokens(" \n")},
		"error": &fakeSource{answer: func(int, bool) ([]byte, error) {
			return nil, errors.New("helper /opt/brig/bin/brig failed: tok-secret-stderr")
		}},
		"no source": nil,
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpstream(t, jsonResult(`{}`))
			p, tgt, a, _ := sourceSetup(t, u, nil)
			if lt != nil {
				p.SourceTokens = lt
			}
			w := httptest.NewRecorder()
			p.Serve(w, post(callEcho), tgt)

			if w.Code != http.StatusBadGateway {
				t.Errorf("status = %d, want 502", w.Code)
			}
			if b := w.Body.String(); strings.Contains(b, "tok") {
				t.Errorf("body %q holds the token or the error", b)
			}
			if n := len(u.requests()); n != 0 {
				t.Errorf("upstream received %d requests, want 0", n)
			}
			if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
				t.Errorf("records = %+v, want one error", recs)
			}
		})
	}
}

const (
	actionHost = "Action required: renew the credential on the host, then retry."
	initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`
)

// checkActionInitialize checks that w holds the local answer to an
// initialize with request id 1, made while the token needs an action.
func checkActionInitialize(t *testing.T, w *httptest.ResponseRecorder, a *audit) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if v := w.Header().Get("Mcp-Session-Id"); v != "" {
		t.Errorf("Mcp-Session-Id = %q, want none", v)
	}
	var got struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   json.RawMessage `json:"error"`
		Result  struct {
			ProtocolVersion string                     `json:"protocolVersion"`
			Capabilities    map[string]json.RawMessage `json:"capabilities"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
			Instructions string `json:"instructions"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("body %s: %v", w.Body, err)
	}
	want := actionHost + " Then reconnect the nofire MCP server, for example with /mcp in Claude Code."
	r := got.Result
	if got.JSONRPC != "2.0" || string(got.ID) != "1" || got.Error != nil {
		t.Errorf("body = %s, want a result for id 1", w.Body)
	}
	if r.Instructions != want {
		t.Errorf("instructions = %q, want %q", r.Instructions, want)
	}
	if r.ProtocolVersion != "2025-06-18" || r.ServerInfo.Name != "nofire" || r.ServerInfo.Version != "0" {
		t.Errorf("result = %+v, want protocolVersion 2025-06-18 and server nofire", r)
	}
	if _, ok := r.Capabilities["tools"]; !ok {
		t.Errorf("capabilities = %v, want tools", r.Capabilities)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
		t.Errorf("records = %+v, want one error", recs)
	}
}

// Claude Code shows a failed initialize as a connection error and drops its
// text, so the action reaches the person and the model only as a result.
func TestProxySourceActionInitializeAnsweredLocally(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	lt := &fakeSource{answer: func(int, bool) ([]byte, error) { return nil, &ActionError{Message: actionHost} }}
	p, tgt, a, other := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(initialize), tgt)

	checkActionInitialize(t, w, a)
	if n := len(u.requests()) + len(other.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

func TestProxySourceActionInitializeAfter401(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	lt := &fakeSource{answer: func(n int, refresh bool) ([]byte, error) {
		if refresh {
			return nil, &ActionError{Message: actionHost}
		}
		return []byte("tok-1"), nil
	}}
	p, tgt, a, _ := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(initialize), tgt)

	checkActionInitialize(t, w, a)
	if n := len(u.requests()); n != 1 {
		t.Errorf("upstream received %d requests, want 1", n)
	}
}

func TestProxySourceActionInitializeDefaultVersion(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	lt := &fakeSource{answer: func(int, bool) ([]byte, error) { return nil, &ActionError{Message: actionHost} }}
	p, tgt, _, _ := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":7}}`), tgt)

	var got struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Result.ProtocolVersion != "2025-06-18" {
		t.Errorf("body = %s, want protocolVersion 2025-06-18", w.Body)
	}
}

func TestProxySourceActionToolsListEmpty(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	lt := &fakeSource{answer: func(int, bool) ([]byte, error) { return nil, &ActionError{Message: actionHost} }}
	p, tgt, a, other := sourceSetup(t, u, lt)
	w := httptest.NewRecorder()
	p.Serve(w, post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), tgt)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if b := strings.TrimSpace(w.Body.String()); b != `{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}` {
		t.Errorf("body = %s, want an empty tools list", b)
	}
	if n := len(u.requests()) + len(other.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
		t.Errorf("records = %+v, want one error", recs)
	}
}

// A server whose secret is missing needs no action of the kind a source
// asks for: its initialize still fails, so the person sees a broken server.
func TestProxySecretActionUnchanged(t *testing.T) {
	u := newUpstream(t, jsonResult(`{}`))
	p, tgt, a := setup(u, fakeCredentials{})
	w := httptest.NewRecorder()
	p.Serve(w, post(initialize), tgt)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502, body %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "instructions") {
		t.Errorf("body %s holds a local initialize result", w.Body)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
	if recs := a.records(); len(recs) != 1 || recs[0].Verdict != VerdictError {
		t.Errorf("records = %+v, want one error", recs)
	}
}
