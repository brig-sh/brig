// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package mcplogin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
	"github.com/brig-sh/brig/internal/wrap"
)

const signInPrompt = "NOFire AI MCP needs a sign-in to %s. Sign in now? [Y/n] "

// hookHost is the person Credential is asked about: a deployment brig login
// would use, a terminal or none, and what they type at the prompt.
type hookHost struct {
	url     string
	prompt  *bytes.Buffer
	said    []string
	signIns []string
}

// newHookHost starts a fake deployment with o, makes it the one brig login
// would use, and replaces the seams of Credential. Nobody is signed in, there is no
// terminal, and a sign-in fails the test until a test says otherwise.
func newHookHost(t *testing.T, o fakeas.Options) *hookHost {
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
	t.Setenv(nofireauth.EnvURL, d.String())
	h := &hookHost{url: d.String(), prompt: &bytes.Buffer{}}
	stored(t, h.url, "", "", false, false)
	oldSign, oldTerm, oldIn, oldOut, oldSay := signIn, terminal, promptIn, promptOut, say
	signIn = func(_ io.Writer, d nofireauth.Deployment) error {
		h.signIns = append(h.signIns, d.String())
		t.Error("a sign-in was started")
		return nil
	}
	terminal = func() bool { return false }
	promptIn = strings.NewReader("")
	promptOut = h.prompt
	say = func(msg string) { h.said = append(h.said, msg) }
	t.Cleanup(func() { signIn, terminal, promptIn, promptOut, say = oldSign, oldTerm, oldIn, oldOut, oldSay })
	return h
}

// onTerminal gives Credential a terminal on which the person answers answer.
func (h *hookHost) onTerminal(answer string) {
	terminal = func() bool { return true }
	promptIn = strings.NewReader(answer)
}

// wantSource fails unless src is the login source for h: the deployment as
// the helper's one argument, the MCP server it publishes, and a label that
// names the login.
func (h *hookHost) wantSource(t *testing.T, src *wrap.MCPCredentialSource) {
	t.Helper()
	if src == nil {
		t.Fatal("no login source")
	}
	if src.Label != "NOFire AI login ("+h.url+")" || src.URL != mcpResource || len(src.Args) != 1 ||
		src.Args[0] != h.url {
		t.Errorf("source %+v, want deployment %s and URL %s", src, h.url, mcpResource)
	}
}

// nofireRun is a run with one nofire server, which names a secretRef when
// secretRef is set.
func nofireRun(secretRef bool) wrap.MCPCredentialRun {
	sv := wrap.MCPCredentialServer{Name: "nofire", Preset: v1alpha1.MCPPresetNofire}
	if secretRef {
		sv.SecretRef = "nofire-token"
	}
	return wrap.MCPCredentialRun{Servers: []wrap.MCPCredentialServer{sv}}
}

// ask calls Credential about run and returns the source of its server named
// nofire. Unless the run is a preview, it then runs Prepare as core does
// after the approval, and fails if Credential itself prompted, signed in or
// said anything: that is Prepare's alone.
func (h *hookHost) ask(t *testing.T, run wrap.MCPCredentialRun) (*wrap.MCPCredentialSource, error) {
	t.Helper()
	got, err := Credential(context.Background(), run)
	if h.prompt.Len() != 0 || len(h.signIns) != 0 || len(h.said) != 0 {
		t.Errorf("Credential prompted %q, signed in %q or said %q before Prepare", h.prompt, h.signIns, h.said)
	}
	if run.Preview && got.Prepare != nil {
		t.Error("a preview got a Prepare")
	}
	if got.Prepare != nil {
		if perr := got.Prepare(context.Background()); perr != nil {
			t.Errorf("Prepare = %v", perr)
		}
	}
	src, ok := got.Sources["nofire"]
	if !ok {
		return nil, err
	}
	return &src, err
}

// quiet fails if Credential or its Prepare prompted, signed in or said
// anything.
func (h *hookHost) quiet(t *testing.T) {
	t.Helper()
	if h.prompt.Len() != 0 || len(h.signIns) != 0 || len(h.said) != 0 {
		t.Errorf("prompt %q, sign-ins %q, said %q, want none", h.prompt, h.signIns, h.said)
	}
}

func TestCredentialLoggedInReturnsSource(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	stored(t, h.url, "login-token", "", false, false)
	src, err := h.ask(t, nofireRun(false))
	if err != nil {
		t.Fatal(err)
	}
	h.wantSource(t, src)
	h.quiet(t)
}

// Credential supplies a source for the nofire preset alone, and asks the
// deployment nothing for a run without one.
func TestCredentialOnlyForNofire(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	stored(t, h.url, "login-token", "", false, false)
	t.Setenv(nofireauth.EnvURL, "http://127.0.0.1:1")
	run := wrap.MCPCredentialRun{Servers: []wrap.MCPCredentialServer{{Name: "other", Preset: "other"}}}
	got, err := Credential(context.Background(), run)
	if err != nil || len(got.Sources) != 0 || got.Prepare != nil {
		t.Errorf("Credential = %+v, %v, want nothing", got, err)
	}
	h.quiet(t)
}

// A login serves the server even where a secretRef could: brig login is the
// credential the person chose last.
func TestCredentialLoginWinsOverSecretRef(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	stored(t, h.url, "login-token", "", false, false)
	h.onTerminal("y\n")
	src, err := h.ask(t, nofireRun(true))
	if err != nil {
		t.Fatal(err)
	}
	h.wantSource(t, src)
	h.quiet(t)
}

// With no login, the secretRef serves the server, and nobody is asked.
func TestCredentialNoLoginFallsBack(t *testing.T) {
	for _, plan := range []bool{false, true} {
		h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
		h.onTerminal("y\n")
		run := nofireRun(true)
		run.Preview = plan
		src, err := h.ask(t, run)
		if src != nil || err != nil {
			t.Errorf("plan %v: source %+v, err %v, want neither", plan, src, err)
		}
		h.quiet(t)
	}
}

// With no login and nofire servers of both kinds, each is decided alone: the
// one with a secretRef keeps its secret, and only the one without gets the
// source. With a login, both get it.
func TestCredentialFallbackIsPerServer(t *testing.T) {
	run := wrap.MCPCredentialRun{Servers: []wrap.MCPCredentialServer{
		{Name: "nofire-ci", Preset: v1alpha1.MCPPresetNofire, SecretRef: "nofire-token"},
		{Name: "nofire", Preset: v1alpha1.MCPPresetNofire},
	}}
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	got, err := Credential(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Sources["nofire-ci"]; ok {
		t.Error("signed out: the server with a secretRef got the login source")
	}
	src, ok := got.Sources["nofire"]
	if !ok {
		t.Fatal("signed out: the server with no secretRef got no source")
	}
	h.wantSource(t, &src)

	stored(t, h.url, "login-token", "", false, false)
	got, err = Credential(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sources) != 2 {
		t.Errorf("signed in: sources %+v, want both servers", got.Sources)
	}
}

// A run with only a secretRef must not contact the deployment, or wait on it:
// with no login there is nothing to prefer, so the secretRef serves the server
// before any discovery. The server fails the test on any request.
func TestCredentialNoLoginWithFallbackSkipsDiscovery(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		t.Errorf("the deployment was contacted: %s %s", r.Method, r.URL)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	d, err := nofireauth.ParseDeployment(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(nofireauth.EnvURL, d.String())
	stored(t, d.String(), "", "", false, false)
	for _, plan := range []bool{false, true} {
		run := nofireRun(true)
		run.Preview = plan
		start := time.Now()
		src, err := h.ask(t, run)
		if src != nil || err != nil {
			t.Errorf("plan %v: source %+v, err %v, want neither", plan, src, err)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("plan %v: took %v, want no wait", plan, took)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("the deployment saw %d requests, want 0", n)
	}
	h.quiet(t)
}

// A deployment that publishes no MCP server leaves a server with no
// credential nothing to use, so the run stops and says why.
func TestCredentialNoResourceRefuses(t *testing.T) {
	for _, plan := range []bool{false, true} {
		h := newHookHost(t, fakeas.Options{})
		stored(t, h.url, "login-token", "", false, false)
		run := nofireRun(false)
		run.Preview = plan
		src, err := h.ask(t, run)
		if want := "deployment " + h.url + " does not publish an MCP server"; src != nil || err == nil || err.Error() != want {
			t.Errorf("plan %v: source %+v, err %v, want %q", plan, src, err, want)
		}
		h.quiet(t)
	}
}

// The same deployment leaves a server with a secretRef on it, and so does one
// that cannot be reached.
func TestCredentialNoResourceFallsBack(t *testing.T) {
	h := newHookHost(t, fakeas.Options{})
	stored(t, h.url, "login-token", "", false, false)
	if src, err := h.ask(t, nofireRun(true)); src != nil || err != nil {
		t.Errorf("no resource: source %+v, err %v, want neither", src, err)
	}
	h.quiet(t)

	t.Setenv(nofireauth.EnvURL, "http://127.0.0.1:1")
	if src, err := h.ask(t, nofireRun(true)); src != nil || err != nil {
		t.Errorf("unreachable: source %+v, err %v, want neither", src, err)
	}
	if src, err := h.ask(t, nofireRun(false)); src != nil || err == nil {
		t.Errorf("unreachable with no secretRef: source %+v, err %v, want the error", src, err)
	}
	h.quiet(t)
}

// brig plan and brig info work offline: an unreachable deployment leaves the
// preview without a login source, and never prompts. The run still stops.
func TestCredentialPlanSurvivesUnreachableDeployment(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	h.onTerminal("y\n")
	t.Setenv(nofireauth.EnvURL, "http://127.0.0.1:1")
	preview := nofireRun(false)
	preview.Preview = true
	if src, err := h.ask(t, preview); src != nil || err != nil {
		t.Errorf("plan: source %+v, err %v, want neither", src, err)
	}
	h.quiet(t)
	if src, err := h.ask(t, nofireRun(false)); src != nil || err == nil {
		t.Errorf("run: source %+v, err %v, want the error", src, err)
	}
	h.quiet(t)
}

// With no login and no secretRef, a person at a terminal is asked once, by
// Prepare after the approval and never by Credential, and a yes, or just
// Enter, signs them in to the deployment brig login uses. A no still runs:
// the server asks for the sign-in when the agent calls it.
func TestCredentialOffersSignInOnTerminal(t *testing.T) {
	for _, answer := range []string{"y\n", "\n", "n\n"} {
		h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
		h.onTerminal(answer)
		var out io.Writer
		signIn = func(w io.Writer, d nofireauth.Deployment) error {
			h.signIns = append(h.signIns, d.String())
			out = w
			return nil
		}
		src, err := h.ask(t, nofireRun(false))
		if err != nil {
			t.Fatal(err)
		}
		h.wantSource(t, src)
		if want := strings.Replace(signInPrompt, "%s", h.url, 1); h.prompt.String() != want {
			t.Errorf("answer %q: prompt %q, want %q", answer, h.prompt, want)
		}
		want := []string{h.url}
		if answer == "n\n" {
			want = nil
		}
		if strings.Join(h.signIns, ",") != strings.Join(want, ",") {
			t.Errorf("answer %q: sign-ins %q, want %q", answer, h.signIns, want)
		}
		if want != nil && out != promptOut {
			t.Errorf("answer %q: the sign-in wrote to %v, want the prompt's writer", answer, out)
		}
		if len(h.said) != 0 {
			t.Errorf("answer %q: said %q", answer, h.said)
		}
	}
}

// Without a terminal nobody can be asked: the run says how to sign in and
// goes on, and the server asks when the agent calls it. -q drops the line.
// The line comes from Prepare, after the approval.
func TestCredentialNoTerminalWarns(t *testing.T) {
	const warning = "the nofire MCP server will ask you to sign in; run brig login"
	for name, flags := range map[string]wrap.MCPCredentialRun{
		"NoTerminal":        {NoTerminal: true},
		"stdin not a tty":   {},
		"NoTerminal and -q": {NoTerminal: true, Verbosity: wrap.Quiet},
	} {
		h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
		if name == "NoTerminal" || name == "NoTerminal and -q" {
			h.onTerminal("y\n")
		}
		run := nofireRun(false)
		run.NoTerminal, run.Verbosity = flags.NoTerminal, flags.Verbosity
		src, err := h.ask(t, run)
		if err != nil {
			t.Fatal(err)
		}
		h.wantSource(t, src)
		want := []string{warning}
		if run.Verbosity == wrap.Quiet {
			want = nil
		}
		if strings.Join(h.said, "|") != strings.Join(want, "|") || h.prompt.Len() != 0 || len(h.signIns) != 0 {
			t.Errorf("%s: said %q, prompt %q, sign-ins %q, want only %q", name, h.said, h.prompt, h.signIns, want)
		}
	}
}

// A login store that fails is not a person who never signed in. The run goes
// on as without a login, the server with a secretRef keeping it, and Prepare
// says once that the login could not be read, naming the store's failure. No
// sign-in is offered, at a terminal or not: it would write to the store that
// just failed.
func TestCredentialFailingLoginStoreWarnsAndOffersNoSignIn(t *testing.T) {
	for _, secretRef := range []bool{false, true} {
		h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
		h.onTerminal("y\n")
		storeFails(t, errors.New("Secret Manager answered 403 PERMISSION_DENIED"))
		src, err := h.ask(t, nofireRun(secretRef))
		if err != nil {
			t.Fatal(err)
		}
		if secretRef && src != nil {
			t.Errorf("secretRef %v: source %+v, want the secretRef kept", secretRef, src)
		}
		if !secretRef {
			h.wantSource(t, src)
		}
		if len(h.said) != 1 || !strings.Contains(h.said[0], "secret store") || !strings.Contains(h.said[0], "403") {
			t.Errorf("secretRef %v: said %q, want one line that names the store's failure", secretRef, h.said)
		}
		if h.prompt.Len() != 0 || len(h.signIns) != 0 {
			t.Errorf("secretRef %v: prompt %q, sign-ins %q, want none", secretRef, h.prompt, h.signIns)
		}
	}
}

// brig plan shows the login the run would use, and neither asks nor warns:
// a preview that signed in would do what it only describes.
func TestCredentialPlanNeverSignsIn(t *testing.T) {
	for _, term := range []bool{false, true} {
		h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
		if term {
			h.onTerminal("y\n")
		}
		run := nofireRun(false)
		run.Preview = true
		src, err := h.ask(t, run)
		if err != nil {
			t.Fatal(err)
		}
		h.wantSource(t, src)
		h.quiet(t)
	}
}

// A server whose credential is granted at run time gets no login source,
// signed in or not, with a terminal to ask on. A run with only such servers
// reaches no deployment and asks nobody: the policy says that the credential
// is placed on the broker's control socket, and the login must not stand in
// for it. The server fails the test on any request.
func TestCredentialSkipsAGrantedServer(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	d, err := nofireauth.ParseDeployment(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(nofireauth.EnvURL, d.String())
	granted := wrap.MCPCredentialRun{Servers: []wrap.MCPCredentialServer{
		{Name: "nofire", Preset: v1alpha1.MCPPresetNofire, Granted: true}}}
	for _, token := range []string{"", "login-token"} {
		stored(t, d.String(), token, "", false, false)
		for _, plan := range []bool{false, true} {
			h.onTerminal("y\n")
			run := granted
			run.Preview = plan
			src, err := h.ask(t, run)
			if src != nil || err != nil {
				t.Errorf("login %q, plan %v: source %+v, err %v, want neither", token, plan, src, err)
			}
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("the deployment saw %d requests for a run with only a granted server, want 0", n)
	}
	h.quiet(t)
}

// Beside a nofire server that is not granted, the granted one still gets
// nothing, and the other gets the login source as before.
func TestCredentialSkipsOnlyTheGrantedServer(t *testing.T) {
	h := newHookHost(t, fakeas.Options{MCPResource: mcpResource})
	stored(t, h.url, "login-token", "", false, false)
	run := wrap.MCPCredentialRun{Servers: []wrap.MCPCredentialServer{
		{Name: "nofire-granted", Preset: v1alpha1.MCPPresetNofire, Granted: true},
		{Name: "nofire", Preset: v1alpha1.MCPPresetNofire},
	}}
	got, err := Credential(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Sources["nofire-granted"]; ok {
		t.Error("the granted server got the login source")
	}
	src, ok := got.Sources["nofire"]
	if !ok || len(got.Sources) != 1 {
		t.Fatalf("sources %+v, want the server that is not granted alone", got.Sources)
	}
	h.wantSource(t, &src)
	h.quiet(t)
}
