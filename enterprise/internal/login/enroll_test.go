// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package login

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
)

const enrollHostKey = "hk-SECRET-host-key"

func enrollAnswer(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"connector": map[string]any{"id": "c1", "host": "test-host", "team": "sre", "report_only": true},
		"host_key":  enrollHostKey,
		"signing":   map[string]any{"key_id": "k1", "algorithm": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub)},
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
	if err != nil || rec.HostKey != enrollHostKey || rec.Host != "test-host" || rec.SigningKeyID != "k1" || rec.Team != "sre" {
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

func TestLoginKeepsTheSignInButNoRecordWhenRevoked(t *testing.T) {
	m := loginHost(t)
	s := fakeDeployment(t, fakeas.Options{Extra: enrollRoute(403, `{"error":{"code":"host_revoked"}}`, nil)})
	// An earlier record for this deployment goes too.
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
	if _, err := testHosts.Load(s.URL); !errors.Is(err, hostlease.ErrNotFound) {
		t.Errorf("a host record exists: %v", err)
	}
	if !strings.Contains(out.String(), "revoked this machine's enrollment") || !strings.Contains(out.String(), "You are still signed in.") {
		t.Errorf("out = %q", out.String())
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
