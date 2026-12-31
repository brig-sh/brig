// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package login

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
	"github.com/brig-sh/brig/internal/secret/login"
)

// expiredLogin stores a login for url that ran out an hour ago.
func expiredLogin(m *memLogins, url string) {
	m.items[url] = login.Token{URL: url, AccessToken: "old-token", ExpiresAt: time.Now().Add(-time.Hour)}
}

// AccessToken says a stored login has expired, returns no token for it, and
// says nothing of the kind for a missing, empty or unexpired one.
func TestAccessTokenSaysWhenTheStoredLoginHasExpired(t *testing.T) {
	m := loginHost(t)
	a := parseDeployment(t, "https://a.example")
	cases := []struct {
		name        string
		tok         login.Token
		stored      bool
		wantExpired bool
	}{
		{"none", login.Token{}, false, false},
		{"unexpired", login.Token{AccessToken: "t", ExpiresAt: time.Now().Add(time.Hour)}, true, false},
		{"expired", login.Token{AccessToken: "t", ExpiresAt: time.Now().Add(-time.Minute)}, true, true},
		{"empty and expired", login.Token{ExpiresAt: time.Now().Add(-time.Minute)}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clear(m.items)
			if c.stored {
				c.tok.URL = a.String()
				m.items[a.String()] = c.tok
			}
			tok, v, timedOut, expired, _ := AccessToken(a, KeyringWait)
			if expired != c.wantExpired || timedOut || v != "" || (c.wantExpired && tok != "") {
				t.Errorf("token %q, unaccepted %q, timedOut %v, expired %v; want expired %v and no token", tok, v, timedOut, expired, c.wantExpired)
			}
		})
	}
	// Another deployment's expired login says nothing about this one.
	clear(m.items)
	b := parseDeployment(t, "https://b.example")
	expiredLogin(m, b.String())
	if _, _, _, expired, _ := AccessToken(a, KeyringWait); expired {
		t.Error("an expired login for b read as expired for a")
	}
}

// SignIn is brig login for the deployment brig login would resolve: it asks
// the question brig login asks for a deployment from the environment, uses the
// flow brig login picks for the host, stores the token as brig login does, and
// retires the expired one. AccessToken then returns the new token.
func TestSignInReplacesAnExpiredLoginWithTheFlowBrigLoginPicks(t *testing.T) {
	for _, flow := range []string{"device", "browser"} {
		t.Run(flow, func(t *testing.T) {
			m := loginHost(t)
			s := fakeDeployment(t, fakeas.Options{})
			expiredLogin(m, s.URL)
			t.Setenv(nofireauth.EnvURL, s.URL)
			t.Setenv("SSH_CONNECTION", "")
			t.Setenv("SSH_TTY", "")
			t.Setenv("DISPLAY", ":0")
			t.Setenv("WAYLAND_DISPLAY", "")
			if flow == "device" {
				t.Setenv("SSH_CONNECTION", "1.2.3.4 1 5.6.7.8 22")
			}
			opened := 0
			openBrowser = func(path string) error {
				opened++
				u, err := fakeas.FollowPage(path)
				if err != nil {
					return err
				}
				resp, err := http.Get(u)
				if err != nil {
					return err
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				return resp.Body.Close()
			}
			master := terminalStdin(t)
			if _, err := master.Write([]byte("y\n")); err != nil {
				t.Fatal(err)
			}
			d := parseDeployment(t, s.URL)
			var out bytes.Buffer
			var err error
			stderr := captureStderr(t, func() { err = SignIn(&out, d) })
			if err != nil {
				t.Fatalf("SignIn: %v\n%s", err, out.String())
			}
			if !strings.Contains(out.String(), "Continue logging in to "+s.URL+"? [y/N]") {
				t.Errorf("the deployment from the environment was not confirmed: %q", out.String())
			}
			if stderr != "" {
				t.Errorf("SignIn wrote to stderr, not only to its writer: %q", stderr)
			}
			if (flow == "browser") != (opened == 1) {
				t.Errorf("flow %s opened the browser %d times", flow, opened)
			}
			issued := s.Issued()
			if len(issued) != 1 {
				t.Fatalf("issued %d tokens", len(issued))
			}
			if got, _, _, expired, _ := AccessToken(d, KeyringWait); got != issued[0] || expired {
				t.Errorf("AccessToken = %q, expired %v; want the new token", got, expired)
			}
			if time.Until(m.items[s.URL].ExpiresAt) < 6*24*time.Hour {
				t.Errorf("expires %s, want the default lifetime", m.items[s.URL].ExpiresAt)
			}
			if !slices.Equal(s.Revoked(), []string{"old-token"}) {
				t.Errorf("revoked %v, want the expired token", s.Revoked())
			}
			if strings.Contains(out.String(), issued[0]) {
				t.Error("the token was printed")
			}
		})
	}
}

// A deployment other than the one brig login would use is refused before
// anything is sent, so the sign-in cannot be pointed somewhere else.
func TestSignInRefusesADeploymentBrigLoginWouldNotUse(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	expiredLogin(m, s.URL)
	err := SignIn(io.Discard, parseDeployment(t, s.URL)) // BRIG_NOFIRE_URL is unset: the default is the one
	if err == nil {
		t.Fatal("signed in to a deployment brig login would not use")
	}
	if r := s.Requests(); len(r) != 0 {
		t.Errorf("requests %v", r)
	}
}

// With no terminal a deployment from the environment cannot be confirmed, so
// there is no sign-in, as for brig login: nothing is sent.
func TestSignInWithoutATerminalCannotConfirmADeploymentFromTheEnvironment(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	expiredLogin(m, s.URL)
	t.Setenv(nofireauth.EnvURL, s.URL)
	err := SignIn(io.Discard, parseDeployment(t, s.URL))
	if err == nil || !strings.Contains(err.Error(), "needs a terminal") {
		t.Fatalf("err = %v, want the needs-a-terminal refusal", err)
	}
	if r := s.Requests(); len(r) != 0 {
		t.Errorf("requests %v", r)
	}
}

// interruptingOpener is a browser that does not open: it presses Ctrl-C.
func interruptingOpener() nofireauth.Opener {
	return func(string) error { return syscall.Kill(os.Getpid(), syscall.SIGINT) }
}

// The context of a sign-in is ended by the first Ctrl-C and goes on catching
// the ones after it, so none of them reaches the default and ends Brig.
func TestHeldContextKeepsCatchingCtrlCAfterTheFirst(t *testing.T) {
	ctx, stop := heldContext()
	defer stop()
	for i := range 3 {
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the first Ctrl-C did not end the context")
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Ctrl-C during the sign-in cancels the sign-in. It does not end the process,
// and nothing is stored or issued.
func TestCtrlCDuringSignInCancelsOnlyTheSignIn(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	expiredLogin(m, s.URL)
	t.Setenv(nofireauth.EnvURL, s.URL)
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	t.Setenv("WAYLAND_DISPLAY", "")
	openBrowser = interruptingOpener()
	master := terminalStdin(t)
	if _, err := master.Write([]byte("y\n")); err != nil {
		t.Fatal(err)
	}
	var err error
	captureStderr(t, func() { err = SignIn(io.Discard, parseDeployment(t, s.URL)) })
	if err == nil || err.Error() != "login cancelled" {
		t.Fatalf("err = %v, want login cancelled", err)
	}
	if len(s.Issued()) != 0 || m.items[s.URL].AccessToken != "old-token" {
		t.Errorf("issued %d, stored %+v", len(s.Issued()), m.items[s.URL])
	}
}

// A second Ctrl-C during the sign-in must not end Brig: SignIn keeps catching
// Ctrl-C until it returns. The signals arrive while the y/N question waits,
// because SignIn cannot return before it is answered. With a context that
// stops catching after the first Ctrl-C, the second takes the default action
// and kills this process, so the test passes only if the process survives to
// see the error.
func TestSignInSurvivesASecondCtrlC(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	expiredLogin(m, s.URL)
	t.Setenv(nofireauth.EnvURL, s.URL)
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	t.Setenv("WAYLAND_DISPLAY", "")
	master := terminalStdin(t)
	go func() {
		for range 2 {
			time.Sleep(300 * time.Millisecond)
			_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		}
		time.Sleep(300 * time.Millisecond)
		_, _ = master.Write([]byte("y\n"))
	}()
	var err error
	captureStderr(t, func() { err = SignIn(io.Discard, parseDeployment(t, s.URL)) })
	if err == nil || err.Error() != "login cancelled" {
		t.Fatalf("err = %v, want login cancelled", err)
	}
	if len(s.Issued()) != 0 || m.items[s.URL].AccessToken != "old-token" {
		t.Errorf("issued %d, stored %+v", len(s.Issued()), m.items[s.URL])
	}
}

// Ctrl-C while the y/N question waits for its answer takes effect once the
// question is answered: even with "y", the sign-in is cancelled before the
// keychain is opened and before the deployment is contacted.
func TestCtrlCWhileAQuestionIsAnsweredCancelsTheSignIn(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	expiredLogin(m, s.URL)
	t.Setenv(nofireauth.EnvURL, s.URL)
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	t.Setenv("WAYLAND_DISPLAY", "")
	opened := 0
	inner := openLoginStore
	openLoginStore = func() (login.Store, error) { opened++; return inner() }
	master := terminalStdin(t)
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		time.Sleep(300 * time.Millisecond)
		_, _ = master.Write([]byte("y\n"))
	}()
	var err error
	var out bytes.Buffer
	captureStderr(t, func() { err = SignIn(&out, parseDeployment(t, s.URL)) })
	if !strings.Contains(out.String(), "[y/N]") {
		t.Fatalf("the question was not asked: %q", out.String())
	}
	if err == nil || err.Error() != "login cancelled" {
		t.Fatalf("err = %v, want login cancelled", err)
	}
	if opened != 0 {
		t.Error("the keychain was opened after the sign-in was cancelled")
	}
	if r := s.Requests(); len(r) != 0 {
		t.Errorf("the deployment was contacted: %v", r)
	}
	if len(s.Issued()) != 0 || m.items[s.URL].AccessToken != "old-token" {
		t.Errorf("issued %d, stored %+v", len(s.Issued()), m.items[s.URL])
	}
}

// SignIn prints everything to the writer it is given: the questions about the
// environment and the note about an earlier token that could not be revoked.
// A caller whose stderr is not a terminal hands it the terminal, so nothing is
// written to the process's stderr.
func TestSignInWritesQuestionsAndNotesToItsWriterAndNotToStderr(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{RevokeStatus: http.StatusServiceUnavailable})
	expiredLogin(m, s.URL)
	t.Setenv(nofireauth.EnvURL, s.URL)
	t.Setenv("SSH_CONNECTION", "1.2.3.4 1 5.6.7.8 22")
	master := terminalStdin(t)
	if _, err := master.Write([]byte("y\n")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var err error
	stderr := captureStderr(t, func() { err = SignIn(&out, parseDeployment(t, s.URL)) })
	if err != nil {
		t.Fatalf("SignIn: %v\n%s", err, out.String())
	}
	for _, want := range []string{"Continue logging in to " + s.URL + "? [y/N]", "brig: cannot revoke the earlier token for " + s.URL} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the writer got %q, want %q in it", out.String(), want)
		}
	}
	if stderr != "" {
		t.Errorf("stderr got %q", stderr)
	}
}

// slowStore blocks a keychain call until the test releases it, as a keychain
// does that waits on an unlock prompt nobody sees. Its backend takes no
// context, so only the bound SignIn puts around the call can end the wait.
type slowStore struct {
	*memLogins
	blockSave bool
	release   chan struct{}
}

func (s *slowStore) Save(t login.Token) error {
	if s.blockSave {
		<-s.release
	}
	return s.memLogins.Save(t)
}

// signInHost sets up an expired login, a device flow and the answer to the
// question about a deployment from the environment.
func signInHost(t *testing.T) (*memLogins, *fakeas.Server) {
	t.Helper()
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	expiredLogin(m, s.URL)
	t.Setenv(nofireauth.EnvURL, s.URL)
	t.Setenv("SSH_CONNECTION", "1.2.3.4 1 5.6.7.8 22")
	master := terminalStdin(t)
	if _, err := master.Write([]byte("y\n")); err != nil {
		t.Fatal(err)
	}
	return m, s
}

// A keychain that does not finish the save does not hold the sign-in for ever:
// the sign-in fails after the bound, the token the deployment issued is
// revoked, and nothing waits on the keychain.
func TestSignInEndsWhenTheKeychainDoesNotFinishTheSave(t *testing.T) {
	m, s := signInHost(t)
	st := &slowStore{memLogins: m, blockSave: true, release: make(chan struct{})}
	t.Cleanup(func() { close(st.release) })
	openLoginStore = func() (login.Store, error) { return st, nil }
	old := signInKeychainWait
	signInKeychainWait = 300 * time.Millisecond
	t.Cleanup(func() { signInKeychainWait = old })

	var err error
	captureStderr(t, func() { err = SignIn(io.Discard, parseDeployment(t, s.URL)) })
	if err == nil || !strings.Contains(err.Error(), "cannot store the token") || !strings.Contains(err.Error(), "did not answer") || !strings.Contains(err.Error(), "Brig revoked the token") {
		t.Fatalf("err = %v, want the keychain not answering, and the token revoked", err)
	}
	issued := s.Issued()
	if len(issued) != 1 || !slices.Contains(s.Revoked(), issued[0]) {
		t.Errorf("issued %v, revoked %v; want the new token revoked", issued, s.Revoked())
	}
}

// Ctrl-C while the keychain blocks on the save ends the sign-in at once, and
// revokes the token, instead of being caught and dropped.
func TestCtrlCEndsASignInThatWaitsOnTheKeychain(t *testing.T) {
	m, s := signInHost(t)
	st := &slowStore{memLogins: m, blockSave: true, release: make(chan struct{})}
	t.Cleanup(func() { close(st.release) })
	openLoginStore = func() (login.Store, error) { return st, nil }
	old := signInKeychainWait
	signInKeychainWait = 10 * time.Second
	t.Cleanup(func() { signInKeychainWait = old })
	openBrowser = nil
	go func() {
		// Once the token is issued the sign-in is in the blocked save.
		for len(s.Issued()) == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	}()
	start := time.Now()
	var err error
	captureStderr(t, func() { err = SignIn(io.Discard, parseDeployment(t, s.URL)) })
	if err == nil || !strings.Contains(err.Error(), "Brig revoked the token") {
		t.Fatalf("err = %v, want the sign-in ended and the token revoked", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("the sign-in took %s after Ctrl-C", time.Since(start))
	}
	if issued := s.Issued(); !slices.Contains(s.Revoked(), issued[0]) {
		t.Errorf("issued %v, revoked %v", issued, s.Revoked())
	}
}

// A keychain that does not open ends the sign-in before the deployment is
// contacted.
func TestSignInEndsWhenTheKeychainDoesNotOpen(t *testing.T) {
	_, s := signInHost(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	openLoginStore = func() (login.Store, error) { <-release; return nil, errors.New("late") }
	old := signInKeychainWait
	signInKeychainWait = 300 * time.Millisecond
	t.Cleanup(func() { signInKeychainWait = old })
	var err error
	captureStderr(t, func() { err = SignIn(io.Discard, parseDeployment(t, s.URL)) })
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("err = %v, want the keychain not answering", err)
	}
	if r := s.Requests(); len(r) != 0 {
		t.Errorf("the deployment was contacted: %v", r)
	}
}

// freshLogin is a login that another run stored a moment ago.
func freshLogin(url string) login.Token {
	return login.Token{URL: url, AccessToken: "other-run-token", ExpiresAt: time.Now().Add(24 * time.Hour)}
}

// Another run with the same expired login may sign in while this one waits at
// a question. When this one gets to the keychain, the stored login is no longer
// expired, so it returns at once: no request is sent, nothing is stored or
// revoked.
func TestSignInReturnsAtOnceWhenAnotherRunAlreadySignedIn(t *testing.T) {
	m, s := signInHost(t)
	inner := openLoginStore
	openLoginStore = func() (login.Store, error) {
		m.items[s.URL] = freshLogin(s.URL) // the other run, while the question waited
		return inner()
	}
	var err error
	captureStderr(t, func() { err = SignIn(io.Discard, parseDeployment(t, s.URL)) })
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	if r := s.Requests(); len(r) != 0 {
		t.Errorf("requests %v", r)
	}
	if got := m.items[s.URL].AccessToken; got != "other-run-token" || len(s.Revoked()) != 0 {
		t.Errorf("stored %q, revoked %v; want the other run's login kept and nothing revoked", got, s.Revoked())
	}
}

// racingStore lets another run sign in between this sign-in's first read of the
// login and its save.
type racingStore struct {
	*memLogins
	loads int
}

func (r *racingStore) Load(url string) (login.Token, error) {
	r.loads++
	if r.loads == 2 {
		r.memLogins.items[url] = freshLogin(url)
	}
	return r.memLogins.Load(url)
}

// Another run signs in while this one's flow is under way. This one must not
// replace that login, and must not revoke it, which would end that run's
// uploads: it revokes its own token and returns success, so both runs use the
// stored token.
func TestSignInKeepsALoginAnotherRunStoredAndRevokesItsOwnToken(t *testing.T) {
	m, s := signInHost(t)
	r := &racingStore{memLogins: m}
	openLoginStore = func() (login.Store, error) { return r, nil }
	var err error
	var out bytes.Buffer
	captureStderr(t, func() { err = SignIn(&out, parseDeployment(t, s.URL)) })
	if err != nil {
		t.Fatalf("SignIn: %v\n%s", err, out.String())
	}
	issued := s.Issued()
	if len(issued) != 1 {
		t.Fatalf("issued %v", issued)
	}
	if got := m.items[s.URL].AccessToken; got != "other-run-token" {
		t.Errorf("stored %q, want the other run's token kept", got)
	}
	if !slices.Equal(s.Revoked(), []string{issued[0]}) {
		t.Errorf("revoked %v, want only this sign-in's own token %q", s.Revoked(), issued[0])
	}
}

// Brig can be started with SIGINT ignored, by a script that wants its
// children to outlive Ctrl-C. The recorder asks signal.Ignored before it
// installs its own handler, so after a sign-in signal.Ignored must still say
// true. signal.Notify clears the runtime's record of the inherited state, and
// signal.Stop does not restore it. The test runs in a child process that
// starts with SIGINT ignored.
func TestHeldContextLeavesAnIgnoredSIGINTIgnored(t *testing.T) {
	if os.Getenv("BRIG_TEST_HELD_IGNORED_CHILD") == "1" {
		t.Skip("this is the parent half")
	}
	cmd := exec.Command("sh", "-c", `trap '' INT; exec "$0" -test.run='^TestHeldContextIgnoredChild$' -test.v`, os.Args[0])
	cmd.Env = append(os.Environ(), "BRIG_TEST_HELD_IGNORED_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestHeldContextIgnoredChild") {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

// TestHeldContextIgnoredChild is the half that runs with SIGINT ignored from
// the start. Run alone, it does nothing.
func TestHeldContextIgnoredChild(t *testing.T) {
	if os.Getenv("BRIG_TEST_HELD_IGNORED_CHILD") != "1" {
		t.Skip("runs only from TestHeldContextLeavesAnIgnoredSIGINTIgnored")
	}
	if !signal.Ignored(syscall.SIGINT) {
		t.Fatal("SIGINT was not ignored at start")
	}
	_, stop := heldContext()
	stop()
	if !signal.Ignored(syscall.SIGINT) {
		t.Error("SIGINT is no longer ignored after the sign-in's context stopped")
	}
}

// The stop function of heldContext is a context.CancelFunc, so a second call
// does nothing. It used to close a channel twice and panic.
func TestHeldContextStopMayBeCalledTwice(t *testing.T) {
	ctx, stop := heldContext()
	stop()
	stop()
	if ctx.Err() == nil {
		t.Fatal("the context is not cancelled after stop")
	}
}
