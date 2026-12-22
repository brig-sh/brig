// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package login

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
	"github.com/brig-sh/brig/internal/wrap"
)

const enrollHostKey = "hk-SECRET-host-key"

func enrollAnswer(t *testing.T) string {
	t.Helper()
	k := compsigtest.GenerateKey(t)
	b, _ := json.Marshal(map[string]any{
		"connector": map[string]any{"id": "c1", "host": "test-host", "team": "sre", "report_only": true},
		"host_key":  enrollHostKey,
		"signing":   map[string]any{"key_id": k.KeyID(), "algorithm": compsig.Algorithm, "public_key": base64.StdEncoding.EncodeToString(k.Public)},
	})
	return string(b)
}

func enrollRoute(status int, body string, seen *http.Request) map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{hostlease.EnrollPath: func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = *r
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}}
}

func TestLoginEnrollsTheHostAndKeepsTheRecord(t *testing.T) {
	m := loginHost(t)
	var seen http.Request
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), &seen)})
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	issued := s.Issued()
	if got := seen.Header.Get("Authorization"); len(issued) != 1 || got != "Bearer "+issued[0] {
		t.Errorf("enrollment sent %q, want the issued token", got)
	}
	rec, err := testHosts.Load(s.URL)
	if err != nil || rec.HostKey != enrollHostKey || rec.Host != "test-host" || rec.Team != "sre" ||
		rec.SigningAlgorithm != compsig.Algorithm || rec.SigningKeyID != compsig.KeyID(rec.SigningPublicKey) {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if !strings.Contains(out.String(), "Host test-host now reports to "+s.URL+".") {
		t.Errorf("out = %q", out.String())
	}
	for _, secret := range []string{enrollHostKey, issued[0]} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("out holds a secret: %q", out.String())
		}
	}
	if _, ok := m.items[s.URL]; !ok {
		t.Error("no sign-in stored")
	}
}

// A deployment that does not have the route, or fails, or does not accept the
// token for it, still gets a sign-in, with one line that says enrollment did
// not happen.
func TestLoginSucceedsWhenEnrollmentIsSkipped(t *testing.T) {
	cases := []struct {
		name  string
		extra map[string]http.HandlerFunc
		want  string
	}{
		{"no route", nil, "Host enrollment skipped: "},
		{"500", enrollRoute(500, "boom", nil), "HTTP 500"},
		{"401", enrollRoute(401, "{}", nil), "did not accept the new sign-in"},
		{"bad answer", enrollRoute(200, `{"host_key":"`+enrollHostKey+`"}`, nil), "not valid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := loginHost(t)
			s := fakeDeployment(t, fakeas.Options{Extra: c.extra})
			var out bytes.Buffer
			if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
				t.Fatalf("login failed: %v", err)
			}
			if _, ok := m.items[s.URL]; !ok {
				t.Error("no sign-in stored")
			}
			if _, err := testHosts.Load(s.URL); !errors.Is(err, hostlease.ErrNotFound) {
				t.Errorf("a host record was kept: %v", err)
			}
			text := out.String()
			if !strings.Contains(text, "Logged in to "+s.URL) || !strings.Contains(text, "Host enrollment skipped: ") ||
				!strings.Contains(text, c.want) || !strings.Contains(text, "You are still signed in.") {
				t.Errorf("out = %q, want the skip line with %q", text, c.want)
			}
			if strings.Contains(text, enrollHostKey) {
				t.Errorf("out holds the host key: %q", text)
			}
		})
	}
}

// A host name that another connector holds is said in Brig's words, on the
// same skip line, and the sign-in stays.
func TestLoginSaysWhenAnotherConnectorHoldsTheHostName(t *testing.T) {
	const id = "3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b"
	m := loginHost(t)
	body := `{"error":{"code":"host_connector_taken","message":"x"},"holder":{"connector_id":"` + id + `","report_only":false,"managed":true}}`
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(409, body, nil)})
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if _, ok := m.items[s.URL]; !ok {
		t.Error("no sign-in stored")
	}
	want := "Host enrollment skipped: another connector of " + s.URL + " already holds the host name test-host (connector " + id +
		"); an administrator of " + s.URL + " must revoke it before this host can enroll. You are still signed in.\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("out = %q, want the line %q", out.String(), want)
	}
}

// A URL argument chooses the deployment of the login alone. When the other
// commands use another one, brig login says so after the enrollment.
func TestLoginSaysWhichDeploymentRunsUse(t *testing.T) {
	for _, tc := range []struct {
		name string
		// env is BRIG_NOFIRE_URL; URL in it stands for the deployment's URL.
		env  string
		want bool
	}{
		{"BRIG_NOFIRE_URL is unset", "", true},
		{"BRIG_NOFIRE_URL names another deployment", "https://other.example", true},
		{"BRIG_NOFIRE_URL does not parse", "http://[bad", true},
		{"BRIG_NOFIRE_URL names the deployment", "URL", false},
		{"BRIG_NOFIRE_URL normalises to the deployment", "URL/", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loginHost(t)
			s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), nil)})
			t.Setenv("BRIG_NOFIRE_URL", strings.Replace(tc.env, "URL", s.URL, 1))
			var out bytes.Buffer
			if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
				t.Fatal(err)
			}
			want := "Host test-host now reports to " + s.URL + ".\n"
			if tc.want {
				want += "Other brig commands, runs included, use BRIG_NOFIRE_URL, else https://my.nofire.ai. Set BRIG_NOFIRE_URL=" + s.URL + " for runs to ask this deployment for a lease.\n"
			}
			if !strings.HasSuffix(out.String(), want) {
				t.Errorf("out = %q, want it to end with %q", out.String(), want)
			}
			if !tc.want && strings.Contains(out.String(), "Other brig commands") {
				t.Errorf("out = %q, want no line about other commands", out.String())
			}
		})
	}
}

// The advice to set BRIG_NOFIRE_URL is for a host this login enrolled. A login
// that did not, whatever record it left, says only which deployment the other
// commands use: after a refused sign-in or a lost answer the deployment may
// hold a key the kept record does not, and a run with it is refused.
func TestLoginAdvisesTheVariableOnlyAfterItEnrolled(t *testing.T) {
	refused := func(reason string) map[string]http.HandlerFunc {
		return enrollRoute(403, `{"error":{"code":"host_revoked","reason":"`+reason+`"}}`, nil)
	}
	usable := &hostlease.HostRecord{HostKey: "old", SigningKeyID: "k1", SigningPublicKey: make([]byte, 32),
		SigningAlgorithm: compsig.Algorithm, MachineID: "TEST-MACHINE-ID"}
	managed := &hostlease.HostRecord{HostKey: "old", SigningKeyID: "k1", SigningPublicKey: make([]byte, 32), Managed: true}
	revoked := &hostlease.HostRecord{SigningKeyID: "k1", SigningPublicKey: make([]byte, 32), Revoked: true}
	for _, tc := range []struct {
		name string
		// before is the record the host has for the deployment, if any.
		before *hostlease.HostRecord
		extra  map[string]http.HandlerFunc
		// noStore is a host whose record store does not open.
		noStore bool
		// saveFails is a store that cannot keep the record the server took.
		saveFails bool
	}{
		{name: "skipped, no record", extra: enrollRoute(500, "boom", nil)},
		{name: "skipped, a usable record is kept", before: usable, extra: enrollRoute(500, "boom", nil)},
		{name: "skipped, a revoked record is kept", before: revoked, extra: enrollRoute(500, "boom", nil)},
		{name: "sign-in not accepted, no record", extra: enrollRoute(401, "{}", nil)},
		{name: "sign-in not accepted, a usable record is kept", before: usable, extra: enrollRoute(401, "{}", nil)},
		{name: "a managed host's record", before: managed, extra: enrollRoute(200, enrollAnswer(t), nil)},
		{name: "revoked", before: usable, extra: enrollRoute(403, `{"error":{"code":"host_revoked"}}`, nil)},
		{name: "contained", before: usable, extra: refused("contained")},
		{name: "key off", before: usable, extra: refused("key_off")},
		{name: "signing key changed", before: usable, extra: enrollRoute(200, enrollAnswer(t), nil)},
		{name: "no keychain", extra: enrollRoute(200, enrollAnswer(t), nil), noStore: true},
		{name: "the save fails", before: usable, extra: enrollRoute(200, enrollAnswer(t), nil), saveFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loginHost(t)
			t.Setenv("BRIG_NOFIRE_URL", "")
			s := fakeDeployment(t, fakeas.Options{Extra: tc.extra})
			if tc.before != nil {
				rec := *tc.before
				rec.Deployment = s.URL
				if err := testHosts.Save(rec); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noStore {
				open := openHostStore
				t.Cleanup(func() { openHostStore = open })
				openHostStore = func() (hostlease.Store, error) { return nil, hostlease.ErrNoKeychain }
			}
			if tc.saveFails {
				open := openHostStore
				t.Cleanup(func() { openHostStore = open })
				openHostStore = func() (hostlease.Store, error) { return failingSave{testHosts}, nil }
			}
			var out bytes.Buffer
			if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "now reports to") {
				t.Fatalf("out = %q, want an enrollment that did not happen", out.String())
			}
			const want = "\nOther brig commands, runs included, use BRIG_NOFIRE_URL, else https://my.nofire.ai.\n"
			if !strings.HasSuffix(out.String(), want) {
				t.Errorf("out = %q, want it to end with %q", out.String(), want)
			}
		})
	}
}

// A login to the default deployment prints the line only when BRIG_NOFIRE_URL
// names another one, which the other commands then use. No test signs in to
// the real default, so this asks the function that prints the line.
func TestLoginToTheDefaultSaysSoOnlyWhenTheVariableNamesAnother(t *testing.T) {
	for env, want := range map[string]string{
		"":                      "",
		"https://my.nofire.ai":  "",
		"https://other.example": "Other brig commands, runs included, use BRIG_NOFIRE_URL, else https://my.nofire.ai. Set BRIG_NOFIRE_URL=https://my.nofire.ai for runs to ask this deployment for a lease.\n",
	} {
		t.Setenv("BRIG_NOFIRE_URL", env)
		d, err := nofireauth.ParseDeployment("https://my.nofire.ai")
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		sayOthersUse(&out, d, true)
		if out.String() != want {
			t.Errorf("BRIG_NOFIRE_URL=%q: printed %q, want %q", env, out.String(), want)
		}
	}
}

// The host name is the server's text. It reaches the terminal cleaned.
func TestLoginPrintsTheServersHostNameCleaned(t *testing.T) {
	loginHost(t)
	body := strings.Replace(enrollAnswer(t), `"test-host"`, `"evil\u001b[2Jhost"`, 1)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, body, nil)})
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(out.String(), 0x1b) || !strings.Contains(out.String(), "now reports to") {
		t.Errorf("out = %q", out.String())
	}
}

func TestLoginKeepsTheSignInAndMarksTheRecordRevoked(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(403, `{"error":{"code":"host_revoked"}}`, nil)})
	// An earlier record for this deployment keeps its pinned key and loses its
	// host key.
	if err := testHosts.Save(hostlease.HostRecord{Deployment: s.URL, HostKey: "old", SigningKeyID: "k1", SigningPublicKey: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if _, ok := m.items[s.URL]; !ok {
		t.Error("the sign-in was not kept")
	}
	got, err := testHosts.Load(s.URL)
	if err != nil || !got.Revoked || got.RevokedAt.IsZero() || got.SigningKeyID != "k1" || got.HostKey != "" {
		t.Errorf("record = %+v, %v; want a revoked marker with the pinned key and no host key", got, err)
	}
	if !strings.Contains(out.String(), "revoked this machine's enrollment") || !strings.Contains(out.String(), "You are still signed in") {
		t.Errorf("out = %q", out.String())
	}
}

// A contained host keeps the sign-in and its earlier record as it was, with no
// revoked marker, and is told an administrator can release it.
func TestLoginKeepsTheRecordWhenTheHostIsContained(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(403, `{"error":{"code":"host_revoked","message":"This host is contained. An admin can release it.","reason":"contained"}}`, nil)})
	before := hostlease.HostRecord{Deployment: s.URL, HostKey: "old", SigningKeyID: "k1", SigningPublicKey: make([]byte, 32)}
	if err := testHosts.Save(before); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if _, ok := m.items[s.URL]; !ok {
		t.Error("the sign-in was not kept")
	}
	got, err := testHosts.Load(s.URL)
	if err != nil || got.Revoked || got.SigningKeyID != "k1" || got.HostKey != "old" {
		t.Errorf("record = %+v, %v; want the earlier record, not a revoked marker", got, err)
	}
	for _, want := range []string{"contained this host", "You are still signed in", "can release it", "brig login " + s.URL} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("out = %q, lacks %q", out.String(), want)
		}
	}
	if strings.Contains(out.String(), "revoked") {
		t.Errorf("out = %q, holds the revoked text", out.String())
	}
}

// A host whose key is off keeps the sign-in and its earlier record, with no
// revoked marker, and is told to ask an administrator, not to have the host
// revoked.
func TestLoginKeepsTheRecordWhenTheKeyIsOff(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(403, `{"error":{"code":"host_revoked","message":"This host's key is turned off. An owner or an admin can reinstate it.","reason":"key_off"}}`, nil)})
	before := hostlease.HostRecord{Deployment: s.URL, HostKey: "old", SigningKeyID: "k1", SigningPublicKey: make([]byte, 32)}
	if err := testHosts.Save(before); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if _, ok := m.items[s.URL]; !ok {
		t.Error("the sign-in was not kept")
	}
	got, err := testHosts.Load(s.URL)
	if err != nil || got.Revoked || got.SigningKeyID != "k1" || got.HostKey != "old" {
		t.Errorf("record = %+v, %v; want the earlier record, not a revoked marker", got, err)
	}
	for _, want := range []string{"turned this host's key off", "You are still signed in", "Ask an owner or an administrator of " + s.URL + " to reinstate this host", "brig login " + s.URL} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("out = %q, lacks %q", out.String(), want)
		}
	}
	if strings.Contains(out.String(), "revoke") || strings.Contains(out.String(), "restore") {
		t.Errorf("out = %q, holds the revoked text", out.String())
	}
}

// With no earlier record the marker still exists: the next run must not take
// a revocation for "not enrolled". brig logout clears it, and so does an
// enrollment the deployment accepts.
func TestRevokedMarkerWithNoEarlierRecordIsRefusedUntilLogoutOrRestore(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(403, `{"error":{"code":"host_revoked"}}`, nil)})
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	got, err := testHosts.Load(s.URL)
	if err != nil || !got.Revoked {
		t.Fatalf("record = %+v, %v; want a revoked marker", got, err)
	}
	// The next run is refused, whatever the server would say.
	d, _ := nofireauth.ParseDeployment(s.URL)
	r := &hostlease.Runner{
		Deployment: func() (nofireauth.Deployment, error) { return d, nil },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return testHosts, nil },
		Token:      func(nofireauth.Deployment) hostlease.TokenResult { return hostlease.TokenResult{Token: "t"} },
		Leases:     func() (*hostlease.LeaseStore, error) { return hostlease.NewLeaseStore(t.TempDir()), nil },
		MachineID:  func() (string, error) { return "m", nil },
		Out:        io.Discard,
	}
	_, err = r.PolicySource(context.Background(), wrap.PolicyRun{Verbosity: wrap.Normal})
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "revoked this host") {
		t.Fatalf("err = %v, want the revoked refusal", err)
	}
	// Logout clears the marker.
	out.Reset()
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, err := testHosts.Load(s.URL); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("the marker survived logout: %v", err)
	}
}

// An administrator restores the host: the next enrollment the deployment
// accepts replaces the marker, whether or not it pinned a key.
func TestEnrollmentReplacesARevokedMarker(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), nil)})
	if err := hostlease.MarkRevoked(testHosts, s.URL, time.Now()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	got, err := testHosts.Load(s.URL)
	if err != nil || got.Revoked || got.HostKey != enrollHostKey {
		t.Errorf("record = %+v, %v; want the new enrollment", got, err)
	}
}

func TestLoginDoesNotReplacePinnedSigningKey(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), nil)})
	old := hostlease.HostRecord{Deployment: s.URL, HostKey: "old-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32)}
	if err := testHosts.Save(old); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if got, _ := testHosts.Load(s.URL); got.HostKey != "old-key" {
		t.Errorf("the pinned record was replaced: %+v", got)
	}
	if !strings.Contains(out.String(), "signing key changed") || !strings.Contains(out.String(), "brig logout") {
		t.Errorf("out = %q", out.String())
	}
}

// brig logout writes the reporting stop marker, so no run starts an agent; a
// later brig login removes it.
func TestLogoutWritesAndLoginClearsTheStopMarker(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), nil)})
	dir, err := hostStateDir()
	if err != nil {
		t.Fatal(err)
	}
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	// A stale marker from an earlier refusal.
	if err := hostlease.WriteStopMarker(dir, d.String(), "refused", time.Now()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	if _, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
		t.Fatal("login did not clear the stop marker")
	}
	out.Reset()
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, stopped := hostlease.ReadStopMarker(dir, d.String()); !stopped {
		t.Fatal("logout did not write the stop marker")
	}
}

func TestLogoutRemovesTheHostRecord(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), nil)})
	other := hostlease.HostRecord{Deployment: "https://other.example", HostKey: "k", SigningKeyID: "k1", SigningPublicKey: make([]byte, 32)}
	if err := testHosts.Save(other); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	if _, err := testHosts.Load(s.URL); err != nil {
		t.Fatalf("no record after login: %v", err)
	}
	out.Reset()
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, err := testHosts.Load(s.URL); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("the record survived logout: %v", err)
	}
	if _, err := testHosts.Load(other.Deployment); err != nil {
		t.Errorf("another deployment's record went: %v", err)
	}
}

func TestLogoutWithoutARecordIsQuiet(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	var out bytes.Buffer
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "host record") {
		t.Errorf("out = %q", out.String())
	}
}

// Logout deletes the stored lease and the head_seq floors of its deployment,
// and leaves another deployment's alone.
func TestLogoutDeletesTheStoredLease(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	const other = "https://other.example"
	lease := hostlease.Lease{
		Signed: hostlease.Signed{Statement: []byte("s"), Signature: []byte("g"), KeyID: "k1"},
		Policy: &hostlease.LeasePolicy{Scope: "team", HeadSeq: 7},
	}
	for _, d := range []string{s.URL, other} {
		if err := testLeases.Accept(d, lease); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, ok := testLeases.Load(s.URL); ok {
		t.Error("the lease survived logout")
	}
	if len(testLeases.Floors(s.URL)) != 0 {
		t.Error("the floors survived logout")
	}
	if _, ok := testLeases.Load(other); !ok || testLeases.Floors(other)["team"] != 7 {
		t.Error("another deployment's lease went")
	}
}

// enrolledHost logs in against a fake deployment whose enroll route records the
// host name it was sent, with the host reading its name as the real one does.
func enrolledHost(t *testing.T) (sent string, issued int, err error) {
	t.Helper()
	loginHost(t)
	hostDeps = func() hostlease.Deps {
		return hostlease.Deps{
			Hostname:       hostlease.HostName,
			MachineID:      func() (string, error) { return "TEST-MACHINE-ID", nil },
			HardwareSerial: func() string { return "" },
			Version:        "test",
		}
	}
	extra := map[string]http.HandlerFunc{hostlease.EnrollPath: func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Host string `json:"host"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sent = body.Host
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, enrollAnswer(t))
	}}
	s := fakeDeployment(t, fakeas.Options{Extra: extra})
	var out bytes.Buffer
	err = loginCmd(&out, []string{s.URL, "--device"})
	return sent, len(s.Issued()), err
}

func TestLoginEnrollsUnderBrigHostName(t *testing.T) {
	t.Setenv(hostlease.EnvHostName, "Lab-Box_7.example")
	sent, _, err := enrolledHost(t)
	if err != nil {
		t.Fatal(err)
	}
	if sent != "lab-box_7.example" {
		t.Errorf("enrolled as %q, want the lowercased BRIG_HOST_NAME", sent)
	}
}

func TestLoginEnrollsUnderTheOSNameWhenBrigHostNameIsUnset(t *testing.T) {
	t.Setenv(hostlease.EnvHostName, "")
	osName, err := os.Hostname()
	if err != nil || osName == "" {
		t.Skip("no OS host name here")
	}
	sent, _, err := enrolledHost(t)
	if err != nil {
		t.Fatal(err)
	}
	if sent != strings.ToLower(strings.TrimSpace(osName)) {
		t.Errorf("enrolled as %q, want the OS host name %q", sent, osName)
	}
}

// An invalid name fails brig login before the deployment is contacted: no
// sign-in is requested, so no token is issued and none is stored.
func TestLoginRefusesAnInvalidBrigHostNameBeforeAnyRequest(t *testing.T) {
	for _, v := range []string{"-bad", "has space", "höst", strings.Repeat("a", 254)} {
		t.Setenv(hostlease.EnvHostName, v)
		sent, issued, err := enrolledHost(t)
		if !errors.Is(err, hostlease.ErrInvalidHostName) {
			t.Fatalf("%q: err = %v", v, err)
		}
		if !strings.Contains(err.Error(), "BRIG_HOST_NAME") {
			t.Errorf("%q: the error does not name the variable: %v", v, err)
		}
		if sent != "" || issued != 0 {
			t.Errorf("%q: the deployment was contacted (host %q, %d tokens)", v, sent, issued)
		}
	}
}

// A reporting agent still running when the host enrolls again holds a host key
// the deployment has just replaced. Login stops it before it clears the stop
// marker, so the agent cannot be refused with the old key and write a marker
// that leaves the host silent until the next login.
func TestLoginStopsARunningAgentBeforeItClearsTheMarker(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), nil)})
	dir, err := hostStateDir()
	if err != nil {
		t.Fatal(err)
	}
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	unlock, ok, err := hostlease.TryLock(dir, d.String())
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	// The agent stands for itself: it exits when it sees the stop marker.
	sawMarker := make(chan bool, 1)
	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
				sawMarker <- true
				unlock()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		sawMarker <- false
		unlock()
	}()
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	if !<-sawMarker {
		t.Fatal("login did not tell the running agent to stop")
	}
	if hostlease.LockHeld(dir, d.String()) {
		t.Fatal("the agent still holds its lock after login")
	}
	if _, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
		t.Fatal("login left the stop marker in place")
	}
}

// brig login does not replace a managed host's record, and sends no
// enrollment request: brig host enroll made it, and a laptop enrollment over
// it would turn the host into a laptop that nobody asked for.
func TestLoginDoesNotReplaceAManagedRecord(t *testing.T) {
	loginHost(t)
	var seen http.Request
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), &seen)})
	managed := hostlease.HostRecord{Deployment: s.URL, HostKey: "managed-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32), Managed: true}
	if err := testHosts.Save(managed); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if seen.Method != "" {
		t.Error("login sent an enrollment request over a managed record")
	}
	if got, _ := testHosts.Load(s.URL); !got.Managed || got.HostKey != "managed-key" {
		t.Errorf("the managed record was replaced: %+v", got)
	}
	if !strings.Contains(out.String(), "as a managed host") || !strings.Contains(out.String(), "brig host status") || !strings.Contains(out.String(), "brig host leave "+s.URL+" removes it") || !strings.Contains(out.String(), "still signed in") {
		t.Errorf("out = %q", out.String())
	}
}

// brig logout keeps a managed host's record and writes no stop marker: the
// record is not the sign-in's.
func TestLogoutKeepsAManagedRecord(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	managed := hostlease.HostRecord{Deployment: d.String(), HostKey: "managed-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32), Managed: true}
	if err := testHosts.Save(managed); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got, err := testHosts.Load(d.String()); err != nil || !got.Managed {
		t.Errorf("logout removed the managed record: %+v, %v", got, err)
	}
	dir, err := hostStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
		t.Error("logout wrote a stop marker for a managed host")
	}
	if !strings.Contains(out.String(), "managed host's") || !strings.Contains(out.String(), "brig host leave "+d.String()+" removes it") {
		t.Errorf("out = %q", out.String())
	}
}

// unreadableHosts is a host record store whose Load fails as a damaged
// keychain item does. It counts the deletes it is asked for.
type unreadableHosts struct {
	hostlease.Store
	deletes int
}

func (*unreadableHosts) Load(string) (hostlease.HostRecord, error) {
	return hostlease.HostRecord{}, fmt.Errorf("the stored host record is unreadable: %w", hostlease.ErrDamaged)
}

func (u *unreadableHosts) Delete(d string) error { u.deletes++; return u.Store.Delete(d) }

// A host record that cannot be read may be a managed host's, so brig logout
// keeps it, writes no stop marker and says how to try again. The sign-in still
// goes: a damaged item must not keep a person signed in.
func TestLogoutKeepsAHostRecordItCannotRead(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	d, err := nofireauth.ParseDeployment(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := loginCmd(io.Discard, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	held := hostlease.HostRecord{Deployment: d.String(), HostKey: "managed-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32), Managed: true}
	if err := testHosts.Save(held); err != nil {
		t.Fatal(err)
	}
	hosts := &unreadableHosts{Store: testHosts}
	openHostStore = func() (hostlease.Store, error) { return hosts, nil }
	var out bytes.Buffer
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, ok := m.items[s.URL]; ok {
		t.Error("the sign-in is still stored")
	}
	if issued, revoked := s.Issued(), s.Revoked(); len(issued) == 0 || !slices.Equal(revoked, issued) {
		t.Errorf("revoked %d of %d", len(revoked), len(issued))
	}
	if got, err := testHosts.Load(d.String()); err != nil || !got.Managed || hosts.deletes != 0 {
		t.Errorf("logout removed the record it could not read: %+v, %v, deletes = %d", got, err, hosts.deletes)
	}
	dir, err := hostStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, stopped := hostlease.ReadStopMarker(dir, d.String()); !stopped {
		t.Error("logout left a laptop's reporting agent running: no stop marker")
	}
	// Once the record can be read, it is a managed host's: a logout clears
	// the marker that the one above wrote, and no other.
	openHostStore = func() (hostlease.Store, error) { return testHosts, nil }
	if err := logoutCmd(io.Discard, []string{s.URL}); err != nil {
		t.Fatal(err)
	}
	if reason, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
		t.Errorf("the managed host is still stopped: %s", reason)
	}
	if err := hostlease.WriteStopMarker(dir, d.String(), "revoked", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := logoutCmd(io.Discard, []string{s.URL}); err != nil {
		t.Fatal(err)
	}
	if reason, _ := hostlease.ReadStopMarker(dir, d.String()); reason != "revoked" {
		t.Errorf("logout changed a marker it did not write: %q", reason)
	}
	for _, w := range []string{"Cannot read the host record", hostlease.RecordAccount(d.String()), "kept it", "brig logout " + d.String() + " again", "brig host leave " + d.String() + " --unreadable", "Logged out of"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("out lacks %q: %q", w, out.String())
		}
	}
}

// brig login sends no enrollment request over a host record it cannot read,
// which may be a managed host's.
func TestLoginDoesNotEnrollOverARecordItCannotRead(t *testing.T) {
	loginHost(t)
	var seen http.Request
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(200, enrollAnswer(t), &seen)})
	hosts := &unreadableHosts{Store: testHosts}
	openHostStore = func() (hostlease.Store, error) { return hosts, nil }
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if seen.Method != "" {
		t.Error("login sent an enrollment request over a record it could not read")
	}
	if !strings.Contains(out.String(), "cannot read the host record") || !strings.Contains(out.String(), "still signed in") {
		t.Errorf("out = %q", out.String())
	}
}

// A managed record that brig host enroll saved while brig login's request was
// out is not replaced: the save refuses it, and login says what it says when
// it finds one before the request.
func TestLoginKeepsAManagedRecordSavedDuringItsRequest(t *testing.T) {
	for name, route := range map[string]map[string]http.HandlerFunc{
		"enrolled": enrollRoute(200, enrollAnswer(t), nil),
		"revoked":  enrollRoute(403, `{"error":{"code":"host_revoked"}}`, nil),
	} {
		t.Run(name, func(t *testing.T) {
			loginHost(t)
			answer := route[hostlease.EnrollPath]
			route[hostlease.EnrollPath] = func(w http.ResponseWriter, r *http.Request) {
				managed := hostlease.HostRecord{Deployment: "http://" + r.Host, HostKey: "managed-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32), Managed: true}
				if err := testHosts.Save(managed); err != nil {
					t.Error(err)
				}
				answer(w, r)
			}
			s := fakeDeployment(t, fakeas.Options{Extra: route})
			var out bytes.Buffer
			if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
				t.Fatalf("login failed: %v", err)
			}
			if got, err := testHosts.Load(s.URL); err != nil || !got.Managed || got.Revoked || got.HostKey != "managed-key" {
				t.Errorf("the managed record was changed: %+v, %v", got, err)
			}
			if !strings.Contains(out.String(), "as a managed host") || !strings.Contains(out.String(), "still signed in") {
				t.Errorf("out = %q", out.String())
			}
		})
	}
}

// failingHosts is a host record store whose Load fails as a remote store that
// did not answer does: not absent, not damaged. It counts the deletes and
// saves it is asked for.
type failingHosts struct {
	hostlease.Store
	deletes, saves int
}

func (*failingHosts) Load(string) (hostlease.HostRecord, error) {
	return hostlease.HostRecord{}, errors.New(`reading "h" in the gcp-secret-manager secret store: Secret Manager answered 503 UNAVAILABLE`)
}

func (f *failingHosts) Delete(d string) error             { f.deletes++; return f.Store.Delete(d) }
func (f *failingHosts) Save(r hostlease.HostRecord) error { f.saves++; return f.Store.Save(r) }

// A host record store that fails, whether it does not open (a setting of
// BRIG_SECRET_STORE that is wrong) or does not answer the read (a remote
// store that is down), says nothing about the record. brig logout keeps the
// record, the stored lease and the reporting agent as they are, writes no
// stop marker, says what failed, and still ends the sign-in.
func TestLogoutTouchesNoHostStateWhenTheStoreFails(t *testing.T) {
	for name, open := range map[string]func(*failingHosts) func() (hostlease.Store, error){
		"open": func(*failingHosts) func() (hostlease.Store, error) {
			return func() (hostlease.Store, error) {
				return nil, errors.New("BRIG_SECRET_STORE=gcp-secret-manager with BRIG_SECRET_STORE_GCP_PROJECT=\"p\": no metadata server")
			}
		},
		"load": func(f *failingHosts) func() (hostlease.Store, error) {
			return func() (hostlease.Store, error) { return f, nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := loginHost(t)
			s := fakeDeployment(t, fakeas.Options{})
			d, err := nofireauth.ParseDeployment(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			if err := loginCmd(io.Discard, []string{s.URL, "--device"}); err != nil {
				t.Fatal(err)
			}
			held := hostlease.HostRecord{Deployment: d.String(), HostKey: "laptop-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32)}
			if err := testHosts.Save(held); err != nil {
				t.Fatal(err)
			}
			lease := hostlease.Lease{
				Signed: hostlease.Signed{Statement: []byte("s"), Signature: []byte("g"), KeyID: "k1"},
				Policy: &hostlease.LeasePolicy{Scope: "team", HeadSeq: 7},
			}
			if err := testLeases.Accept(d.String(), lease); err != nil {
				t.Fatal(err)
			}
			hosts := &failingHosts{Store: testHosts}
			openHostStore = open(hosts)
			var out bytes.Buffer
			if err := logoutCmd(&out, []string{s.URL}); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if got, err := testHosts.Load(d.String()); err != nil || got.HostKey != "laptop-key" || hosts.deletes != 0 || hosts.saves != 0 {
				t.Errorf("logout changed a record it could not read: %+v, %v, deletes %d, saves %d", got, err, hosts.deletes, hosts.saves)
			}
			if _, ok := testLeases.Load(d.String()); !ok || testLeases.Floors(d.String())["team"] != 7 {
				t.Error("logout deleted the stored lease of a record it could not read")
			}
			dir, err := hostStateDir()
			if err != nil {
				t.Fatal(err)
			}
			if reason, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
				t.Errorf("logout wrote the stop marker %q on a record it could not read", reason)
			}
			if _, ok := m.items[s.URL]; ok {
				t.Error("the sign-in is still stored")
			}
			if issued, revoked := s.Issued(), s.Revoked(); len(issued) == 0 || !slices.Equal(revoked, issued) {
				t.Errorf("revoked %d of %d", len(revoked), len(issued))
			}
			for _, w := range []string{"Cannot read the host record", "secret store", "kept the record, the stored lease and the reporting agent", "brig logout " + d.String() + " again", "Logged out of"} {
				if !strings.Contains(out.String(), w) {
					t.Errorf("out lacks %q: %q", w, out.String())
				}
			}
			if strings.Contains(out.String(), "--unreadable") {
				t.Errorf("out offers to delete a record that may be intact: %q", out.String())
			}
		})
	}
}

// noKeychainHosts is a host record store that opens and whose Load then finds
// no keyring to read.
type noKeychainHosts struct{ hostlease.Store }

func (noKeychainHosts) Load(string) (hostlease.HostRecord, error) {
	return hostlease.HostRecord{}, fmt.Errorf("%w: no D-Bus session bus", hostlease.ErrNoKeychain)
}

// A keyring that cannot be opened does not say that the host has no record: a
// managed host's may be in it, out of this session's reach. brig logout writes
// no stop marker, which would end brig host serve for good, keeps the managed
// lease, and says that it could not read the record.
func TestLogoutTouchesNoHostStateWhenTheKeyringDoesNotOpen(t *testing.T) {
	for name, open := range map[string]func() (hostlease.Store, error){
		"open": func() (hostlease.Store, error) {
			return nil, fmt.Errorf("%w: no D-Bus session bus", hostlease.ErrNoKeychain)
		},
		"load": func() (hostlease.Store, error) { return noKeychainHosts{testHosts}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			m := loginHost(t)
			s := fakeDeployment(t, fakeas.Options{})
			d, err := nofireauth.ParseDeployment(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			if err := loginCmd(io.Discard, []string{s.URL, "--device"}); err != nil {
				t.Fatal(err)
			}
			held := hostlease.HostRecord{Deployment: d.String(), HostKey: "managed-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32), Managed: true}
			if err := testHosts.Save(held); err != nil {
				t.Fatal(err)
			}
			lease := hostlease.ManagedLease{Signed: hostlease.Signed{Statement: []byte("s"), Signature: []byte("g"), KeyID: "k0"}}
			if err := testLeases.AcceptManaged(d.String(), lease); err != nil {
				t.Fatal(err)
			}
			openHostStore = open
			var out bytes.Buffer
			if err := logoutCmd(&out, []string{s.URL}); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if got, err := testHosts.Load(d.String()); err != nil || !got.Managed || got.HostKey != "managed-key" {
				t.Errorf("logout changed the record: %+v, %v", got, err)
			}
			if kept, err := filepath.Glob(filepath.Join(testLeases.Dir(), "managed-lease-*")); err != nil || len(kept) != 1 {
				t.Errorf("kept managed leases = %v (%v), want 1", kept, err)
			}
			dir, err := hostStateDir()
			if err != nil {
				t.Fatal(err)
			}
			if reason, stopped := hostlease.ReadStopMarker(dir, d.String()); stopped {
				t.Errorf("logout wrote the stop marker %q", reason)
			}
			if _, ok := m.items[s.URL]; ok {
				t.Error("the sign-in is still stored")
			}
			for _, w := range []string{"Cannot read the host record", "no D-Bus session bus", "kept the record, the stored lease and the reporting agent", "Logged out of"} {
				if !strings.Contains(out.String(), w) {
					t.Errorf("out lacks %q: %q", w, out.String())
				}
			}
		})
	}
}

// Logout deletes the record from the store it read it from, and does not open
// the store again for the delete: a remote store can fail a second open, and
// that failure once read as a record already gone, so the record stayed and
// nothing said so.
func TestLogoutDeletesTheRecordFromTheStoreItRead(t *testing.T) {
	loginHost(t)
	s := fakeDeployment(t, fakeas.Options{})
	if err := loginCmd(io.Discard, []string{s.URL, "--device"}); err != nil {
		t.Fatal(err)
	}
	rec := hostlease.HostRecord{Deployment: s.URL, HostKey: "laptop-key", SigningKeyID: "k0", SigningPublicKey: make([]byte, 32)}
	if err := testHosts.Save(rec); err != nil {
		t.Fatal(err)
	}
	opens := 0
	openHostStore = func() (hostlease.Store, error) {
		if opens++; opens > 1 {
			return nil, errors.New("BRIG_SECRET_STORE=gcp-secret-manager: no metadata server")
		}
		return testHosts, nil
	}
	var out bytes.Buffer
	if err := logoutCmd(&out, []string{s.URL}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, err := testHosts.Load(s.URL); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("the record survived logout: %v\n%s", err, out.String())
	}
}

// failingSave is a host store whose Save fails with a plain error, as a full
// disk or a locked keychain would, after the server took the enrollment.
type failingSave struct{ hostlease.Store }

func (failingSave) Save(hostlease.HostRecord) error { return errors.New("the keychain is full") }
