// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fetchRecord(url string) HostRecord {
	r := newSignerRecord()
	r.Deployment = url
	return r
}

func newSignerRecord() HostRecord {
	return HostRecord{Deployment: testDeployment, ConnectorID: "conn-1", MachineID: testMachine,
		HostKey: "HOST-KEY-SECRET", SigningKeyID: testKeyID, SigningPublicKey: make([]byte, 32)}
}

func TestFetchLeaseRequest(t *testing.T) {
	s := newSigner(t)
	sg := s.signMap(t, statementMap(nil))
	var got *http.Request
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		gotBody = make([]byte, 8)
		n, _ := r.Body.Read(gotBody)
		gotBody = gotBody[:n]
		w.Write([]byte(responseJSON(sg)))
	}))
	defer srv.Close()
	rec := fetchRecord(srv.URL)
	rec.ConnectorID = "conn/with space"
	l, err := FetchLease(context.Background(), Deps{}, rec, testToken)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodPost {
		t.Errorf("method = %s", got.Method)
	}
	if got.URL.EscapedPath() != "/api/v2/control-room/hosts/conn%2Fwith%20space/lease" {
		t.Errorf("path = %s", got.URL.EscapedPath())
	}
	if got.Header.Get("Authorization") != "Bearer "+testToken {
		t.Errorf("Authorization = %q", got.Header.Get("Authorization"))
	}
	if len(gotBody) != 0 {
		t.Errorf("body = %q, want empty", gotBody)
	}
	if string(l.Statement) != string(sg.Statement) || string(l.Signature) != string(sg.Signature) || l.KeyID != sg.KeyID {
		t.Errorf("lease = %+v", l.Signed)
	}
	if l.Policy != nil || !l.IssuedAt.IsZero() {
		t.Error("FetchLease returned a parsed lease; only VerifyLease may")
	}
}

func TestFetchLeaseUsesTheLeasePath(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { path = r.URL.Path; w.WriteHeader(500) }))
	defer srv.Close()
	rec := fetchRecord(srv.URL + "/base/")
	_, _ = FetchLease(context.Background(), Deps{}, rec, testToken)
	if path != "/base/api/v2/control-room/hosts/conn-1/lease" {
		t.Errorf("path = %q: a deployment under a path is called under that path", path)
	}
}

func TestFetchLeaseMapsAnswers(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"revoked", 403, `{"error":{"code":"host_revoked"}}`, ErrRevoked},
		{"revoked, flat code", 403, `{"code":"host_revoked"}`, ErrRevoked},
		{"revoked, string error", 403, `{"error":"host_revoked"}`, ErrRevoked},
		{"contained", 403, `{"error":{"code":"host_revoked","message":"This host is contained. An admin can release it.","reason":"contained"}}`, ErrContained},
		{"contained, flat code", 403, `{"code":"host_revoked","reason":"contained"}`, ErrContained},
		{"key off", 403, `{"error":{"code":"host_revoked","message":"This host's key is turned off. An owner or an admin can reinstate it.","reason":"key_off"}}`, ErrKeyOff},
		{"key off, flat code", 403, `{"code":"host_revoked","reason":"key_off"}`, ErrKeyOff},
		{"revoked, unknown reason", 403, `{"error":{"code":"host_revoked","reason":"paused"}}`, ErrRevoked},
		{"revoked, reason not a string", 403, `{"error":{"code":"host_revoked","reason":{"x":1}}}`, ErrRevoked},
		{"a reason with another code", 403, `{"error":{"code":"nope","reason":"contained"}}`, ErrUnreachable},
		{"contained on a 503", 503, `{"error":{"code":"host_revoked","message":"This host is contained. An admin can release it.","reason":"contained"}}`, ErrUnreachable},
		{"sign-in invalid", 401, `{"error":"x"}`, ErrSignInInvalid},
		{"sign-in invalid, no body", 401, ``, ErrSignInInvalid},
		{"policy revoked", 409, `{"error":{"code":"policy_revoked"}}`, ErrPolicyRevoked},
		{"unknown host", 404, `{"error":{"code":"unknown_host"}}`, ErrUnknownHost},
		{"unknown host, flat code", 404, `{"code":"unknown_host"}`, ErrUnknownHost},
		{"a bare 404", 404, ``, ErrUnreachable},
		{"a 404 page", 404, `<html>not found</html>`, ErrUnreachable},
		{"a 404 for another reason", 404, `{"error":{"code":"nope"}}`, ErrUnreachable},
		{"a 403 for another reason", 403, `{"error":{"code":"nope"}}`, ErrUnreachable},
		{"a 403 with no body", 403, ``, ErrUnreachable},
		{"a 409 for another reason", 409, `{"error":{"code":"conflict"}}`, ErrUnreachable},
		{"500", 500, `boom`, ErrUnreachable},
		{"502", 502, ``, ErrUnreachable},
		{"503", 503, `{"error":{"code":"host_revoked"}}`, ErrUnreachable},
		{"429", 429, ``, ErrUnreachable},
		{"200 that is not JSON", 200, `<html>`, ErrUnreachable},
		{"200 with no statement", 200, `{"signature":"AAAA","key_id":"k"}`, ErrUnreachable},
		{"200 with no key id", 200, `{"statement":"AAAA","signature":"AAAA"}`, ErrUnreachable},
		{"200 with bad base64", 200, `{"statement":"!!","signature":"AAAA","key_id":"k"}`, ErrUnreachable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := FetchLease(context.Background(), Deps{}, fetchRecord(srv.URL), testToken)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			for _, other := range []error{ErrRevoked, ErrSignInInvalid, ErrPolicyRevoked, ErrUnknownHost, ErrUnreachable} {
				if other != tc.want && errors.Is(err, other) {
					t.Errorf("err also matches %v", other)
				}
			}
			if strings.Contains(err.Error(), testToken) {
				t.Errorf("the error holds the token: %v", err)
			}
		})
	}
}

func TestFetchLeaseOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("a", maxLeaseBody+10)))
	}))
	defer srv.Close()
	_, err := FetchLease(context.Background(), Deps{}, fetchRecord(srv.URL), testToken)
	if !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchLeaseTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	start := time.Now()
	_, err := FetchLease(context.Background(), Deps{LeaseTimeout: 50 * time.Millisecond}, fetchRecord(srv.URL), testToken)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %s", took)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Errorf("the error holds the token: %v", err)
	}
}

func TestDefaultLeaseTimeoutIsThreeSeconds(t *testing.T) {
	if got := (Deps{}).withDefaults().LeaseTimeout; got != 3*time.Second {
		t.Errorf("LeaseTimeout = %s", got)
	}
}

func TestFetchLeaseNetworkErrorHoldsNoToken(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	_, err := FetchLease(context.Background(), Deps{}, fetchRecord(url), testToken)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v", err)
	}
	for _, secret := range []string{testToken, "HOST-KEY-SECRET"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error holds %q: %v", secret, err)
		}
	}
}

// A redirect is not followed, so the token goes to the deployment only.
func TestFetchLeaseDoesNotFollowRedirects(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := FetchLease(context.Background(), Deps{}, fetchRecord(srv.URL), testToken)
	if !errors.Is(err, ErrUnreachable) || hit {
		t.Errorf("err = %v, redirect followed = %v", err, hit)
	}
}
