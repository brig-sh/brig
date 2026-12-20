// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package mcplogin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/injector"
)

const (
	mcpResource = "https://mcp.example.com/mcp"
	signInLine  = `{"action":"Sign in to NOFire AI: run brig login on the host, then retry."}` + "\n"
)

// deployment is a fake deployment and a login token it issued.
type deployment struct {
	s     *fakeas.Server
	url   string
	login string
	meta  nofireauth.Metadata
	c     *nofireauth.Client
}

// signedIn starts a fake deployment with o, signs in to it with the device
// flow as brig login would, and has the login seam return that token for it.
func signedIn(t *testing.T, o fakeas.Options) *deployment {
	t.Helper()
	s, err := fakeas.Start("127.0.0.1:0", o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := nofireauth.NewClient(d, "test")
	m, err := c.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := nofireauth.DeviceFlow{Client: c, Meta: m, Out: &bytes.Buffer{}, Sleep: func(context.Context, time.Duration) error { return nil }}
	g, err := f.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stored(t, d.String(), g.AccessToken, "", false, false)
	return &deployment{s: s, url: d.String(), login: g.AccessToken, meta: m, c: c}
}

// stored makes the login seam answer as the keychain would for a person with
// these results for exactly the deployment url, and as for no login otherwise.
func stored(t *testing.T, url, token, unaccepted string, timedOut, expired bool) {
	t.Helper()
	old := accessToken
	accessToken = func(d nofireauth.Deployment, _ time.Duration) (string, string, bool, bool, error) {
		if d.String() != url {
			return "", "", false, false, nil
		}
		return token, unaccepted, timedOut, expired, nil
	}
	t.Cleanup(func() { accessToken = old })
}

// storeFails makes the login seam answer as login.AccessToken does for a
// login store that fails, such as a remote one that answered 403.
func storeFails(t *testing.T, err error) {
	t.Helper()
	old := accessToken
	accessToken = func(nofireauth.Deployment, time.Duration) (string, string, bool, bool, error) {
		return "", "", false, false, err
	}
	t.Cleanup(func() { accessToken = old })
}

// helper runs brig mcp-credential with args and returns its stdout and the
// error, whose text is what brig prints on stderr.
func helper(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmds := Commands()
	if len(cmds) != 1 || cmds[0].Verb != "mcp-credential" {
		t.Fatalf("Commands() = %+v, want mcp-credential alone", cmds)
	}
	var out bytes.Buffer
	err := cmds[0].Run(&out, args)
	return out.String(), err
}

// noToken fails if text holds any of the tokens.
func noToken(t *testing.T, where, text string, tokens ...string) {
	t.Helper()
	for _, tok := range tokens {
		if tok != "" && strings.Contains(text, tok) {
			t.Errorf("%s holds a token: %q", where, text)
		}
	}
}

func TestHelperPrintsToken(t *testing.T) {
	d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
	out, err := helper(t, d.url, mcpResource)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("stdout = %q, want one line", out)
	}
	var ans map[string]any
	if err := json.Unmarshal([]byte(out), &ans); err != nil {
		t.Fatalf("stdout %q is not JSON: %v", out, err)
	}
	issued := d.s.MCPIssued()
	if len(issued) != 1 || ans["token"] != issued[0] || ans["expiresIn"] != float64(3600) || len(ans) != 2 {
		t.Errorf("stdout = %q, want the token the deployment issued (%q) and expiresIn 3600", out, issued)
	}
	noToken(t, "stdout", out, d.login)
}

// No usable login is a sign-in answer, and the deployment is not asked.
func TestHelperNoLoginSignIn(t *testing.T) {
	for name, c := range map[string]struct {
		token, unaccepted string
		expired           bool
	}{
		"no login":                 {},
		"expired":                  {expired: true},
		"trust store not accepted": {unaccepted: "SSL_CERT_FILE"},
	} {
		t.Run(name, func(t *testing.T) {
			d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
			before := len(d.s.Requests())
			stored(t, d.url, c.token, c.unaccepted, false, c.expired)
			out, err := helper(t, d.url, mcpResource)
			if err != nil || out != signInLine {
				t.Errorf("out %q, err %v, want the sign-in line", out, err)
			}
			if got := d.s.Requests()[before:]; len(got) != 0 {
				t.Errorf("the deployment was asked %q", got)
			}
		})
	}
}

// A login store that fails is not a missing login. brig login reads and
// writes the same store and would fail the same way, so the helper reports the
// store's failure and does not answer with the sign-in line, and the
// deployment is not asked.
func TestHelperReportsAFailingLoginStore(t *testing.T) {
	d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
	before := len(d.s.Requests())
	storeFails(t, errors.New("Secret Manager answered 403 PERMISSION_DENIED"))
	out, err := helper(t, d.url, mcpResource)
	if err == nil || !strings.Contains(err.Error(), "secret store") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("out %q, err %v, want the store's failure", out, err)
	}
	if out != "" || strings.Contains(err.Error(), "brig login") {
		t.Errorf("out %q, err %v; want no answer and no brig login", out, err)
	}
	if got := d.s.Requests()[before:]; len(got) != 0 {
		t.Errorf("the deployment was asked %q", got)
	}
}

// A login the deployment refuses as the subject of an exchange, such as one
// revoked on the dashboard, is fixed only by brig login.
func TestHelperInvalidGrantSignIn(t *testing.T) {
	d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
	if err := d.c.Revoke(context.Background(), d.meta, d.login); err != nil {
		t.Fatal(err)
	}
	out, err := helper(t, d.url, mcpResource)
	if err != nil || out != signInLine {
		t.Errorf("out %q, err %v, want the sign-in line", out, err)
	}
}

// echoServer is a deployment whose token endpoint quotes the subject token
// back in its error, as a broken or hostile one could.
func echoServer(t *testing.T) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           srv.URL,
				"authorization_endpoint":           srv.URL + "/authorize",
				"token_endpoint":                   srv.URL + "/token",
				"code_challenge_methods_supported": []string{"S256"},
				"authorization_response_iss_parameter_supported": true,
				"nofire_mcp_resource":                            mcpResource,
			})
		case "/token":
			r.ParseForm()
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_target",
				"error_description": "no resource for " + r.PostForm.Get("subject_token"),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Every failure exits non-zero with one line for the broker log, and that
// line never holds the login token or an mcp token.
func TestHelperErrorsNeverHoldToken(t *testing.T) {
	cases := map[string]func(t *testing.T) (url string, tokens []string){
		"network": func(t *testing.T) (string, []string) {
			d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
			d.s.Close()
			return d.url, []string{d.login}
		},
		"500": func(t *testing.T) (string, []string) {
			d := signedIn(t, fakeas.Options{MCPResource: mcpResource, ExchangeStatus: http.StatusInternalServerError})
			return d.url, []string{d.login}
		},
		"MCP sign-in off": func(t *testing.T) (string, []string) {
			d := signedIn(t, fakeas.Options{})
			return d.url, []string{d.login}
		},
		"keychain timed out": func(t *testing.T) (string, []string) {
			d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
			stored(t, d.url, "", "", true, false)
			return d.url, []string{d.login}
		},
		"the deployment quotes the token": func(t *testing.T) (string, []string) {
			url := echoServer(t)
			const login = "login-token-0123456789abcdef"
			stored(t, url, login, "", false, false)
			return url, []string{login}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			url, tokens := setup(t)
			out, err := helper(t, url, mcpResource)
			if err == nil {
				t.Fatalf("no error; stdout %q", out)
			}
			if out != "" {
				t.Errorf("stdout = %q, want nothing", out)
			}
			if cli.ExitCode(err) == 0 {
				t.Errorf("exit code 0 for %v", err)
			}
			msg := err.Error()
			if msg == "" || strings.ContainsAny(msg, "\r\n") {
				t.Errorf("stderr line = %q, want one line", msg)
			}
			noToken(t, "stderr", msg, tokens...)
		})
	}
}

// The deployment is named exactly as the broker was given it, in normalised
// form. Anything else is a usage error, before the keychain or the network.
func TestHelperDeploymentMismatch(t *testing.T) {
	d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
	asked := false
	old := accessToken
	accessToken = func(nofireauth.Deployment, time.Duration) (string, string, bool, bool, error) {
		asked = true
		return d.login, "", false, false, nil
	}
	t.Cleanup(func() { accessToken = old })
	before := len(d.s.Requests())
	for _, args := range [][]string{
		{},
		{d.url},
		{d.url, mcpResource, mcpResource},
		{d.url + "/", mcpResource},
		{strings.ToUpper(d.url), mcpResource},
		{d.url + "?x=1", mcpResource},
		{strings.TrimPrefix(d.url, "http://"), mcpResource},
		{"--help"},
	} {
		out, err := helper(t, args...)
		if cli.ExitCode(err) != 2 || out != "" {
			t.Errorf("args %q: out %q, err %v (exit %d), want a usage error", args, out, err, cli.ExitCode(err))
		}
	}
	if asked {
		t.Error("the keychain was read")
	}
	if got := d.s.Requests()[before:]; len(got) != 0 {
		t.Errorf("the deployment was asked %q", got)
	}
}

// The command exchanges only for the MCP server the deployment publishes. A
// URL it did not publish, as a forged registration could name, gets no
// exchange, no token and no sign-in line, and the error does not quote the
// login token.
func TestHelperRefusesAnotherURL(t *testing.T) {
	for name, url := range map[string]string{
		"another host":     "https://evil.example.com/mcp",
		"another path":     "https://mcp.example.com/other",
		"trailing slash":   mcpResource + "/",
		"another spelling": "https://MCP.example.com/mcp",
	} {
		t.Run(name, func(t *testing.T) {
			d := signedIn(t, fakeas.Options{MCPResource: mcpResource})
			out, err := helper(t, d.url, url)
			if err == nil || cli.ExitCode(err) == 0 {
				t.Fatalf("err %v, want a failure", err)
			}
			if out != "" {
				t.Errorf("stdout = %q, want nothing", out)
			}
			if got := d.s.Exchanges(); len(got) != 0 {
				t.Errorf("the deployment saw %d exchanges, want 0", len(got))
			}
			if got := d.s.MCPIssued(); len(got) != 0 {
				t.Errorf("the deployment issued %q", got)
			}
			if msg := err.Error(); strings.ContainsAny(msg, "\r\n") || !strings.Contains(msg, "is not the MCP server") {
				t.Errorf("stderr line = %q, want one line saying the URL is not the published one", msg)
			}
			noToken(t, "stderr", err.Error(), d.login)
		})
	}
}

// The command is for the broker, not a person: brig help and completion do not
// name it (internal/cli's TestAHiddenCommandIsRunButNotListed), and telemetry
// does not count it.
func TestHelperIsHidden(t *testing.T) {
	c := Commands()[0]
	if !c.Hidden || !c.Uncounted || c.Synopsis != "" {
		t.Errorf("command = %+v, want hidden, uncounted and with no help line", c)
	}
}

// quotingServer is a deployment whose token endpoint answers the exchange
// with answer, given the subject token. It publishes mcpResource.
func quotingServer(t *testing.T, answer func(subject string) (int, map[string]any)) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           srv.URL,
				"authorization_endpoint":           srv.URL + "/authorize",
				"token_endpoint":                   srv.URL + "/token",
				"revocation_endpoint":              srv.URL + "/revoke",
				"code_challenge_methods_supported": []string{"S256"},
				"authorization_response_iss_parameter_supported": true,
				"nofire_mcp_resource":                            mcpResource,
			})
		case "/token":
			r.ParseForm()
			status, body := answer(r.PostForm.Get("subject_token"))
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		case "/revoke":
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A login token longer than the 200 runes cleaning keeps of a server string
// survives that cut as a prefix, which a scrub of the whole token after it
// misses. The helper quotes none of the deployment's words, so no part of
// the token reaches stderr.
func TestHelperErrorsNeverHoldALongTokenPrefix(t *testing.T) {
	login := strings.Repeat("L", 205)
	url := quotingServer(t, func(subject string) (int, map[string]any) {
		return http.StatusBadRequest, map[string]any{"error": "invalid_target", "error_description": subject}
	})
	stored(t, url, login, "", false, false)
	out, err := helper(t, url, mcpResource)
	if err == nil || out != "" {
		t.Fatalf("out %q, err %v, want a failure and nothing on stdout", out, err)
	}
	if strings.Contains(err.Error(), login[:16]) {
		t.Errorf("stderr line holds a prefix of the login token: %q", err)
	}
}

// A derived token the helper refuses, here for its token_type, can be quoted
// back through token_type while the grant it was in is empty. The helper
// quotes no token_type, so neither token reaches stderr.
func TestHelperErrorsNeverQuoteTokenType(t *testing.T) {
	const login = "login-token-0123456789abcdef"
	const derived = "derived-token-fedcba9876543210"
	url := quotingServer(t, func(string) (int, map[string]any) {
		return http.StatusOK, map[string]any{"access_token": derived, "token_type": derived, "expires_in": 3600}
	})
	stored(t, url, login, "", false, false)
	out, err := helper(t, url, mcpResource)
	if err == nil || out != "" {
		t.Fatalf("out %q, err %v, want a failure and nothing on stdout", out, err)
	}
	noToken(t, "stderr", err.Error(), login, derived, derived[:16])
}

// The broker runs this command with the variables brig passes it alone, so
// each trust-store variable brig login honours must be one of those it
// passes on to the helper, or the command would reach the deployment with
// another trust store than brig login's.
func TestHelperGetsTheTrustStoreVars(t *testing.T) {
	names := injector.HelperEnvNames()
	for _, v := range append(slices.Clone(login.TrustStoreVars), "HTTPS_PROXY", "NO_PROXY") {
		if !slices.Contains(names, v) {
			t.Errorf("the broker does not pass %s on to the helper", v)
		}
	}
}
