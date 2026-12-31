// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// managedServer answers the managed lease route with status and body, and
// keeps the request it got.
func managedServer(t *testing.T, status int, body string) (*httptest.Server, *http.Request, *[]byte) {
	t.Helper()
	got := new(http.Request)
	sent := new([]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = *r.Clone(context.Background())
		*sent, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, got, sent
}

func managedDeps(srv *httptest.Server) Deps {
	return Deps{HTTP: srv.Client(), Now: func() time.Time { return managedNow }}
}

// The lease is asked for with the host key, in the header and with the CSRF
// double submit the agent routes check, at the agent lease route, with no
// body, and the answer is verified against the pinned key.
func TestFetchManagedLeaseRequest(t *testing.T) {
	s := newSigner(t)
	srv, got, sent := managedServer(t, http.StatusOK, responseJSON(s.signBytes([]byte(managedNoPolicies))))
	rec := s.managedRecord()
	rec.Deployment = srv.URL
	l, err := FetchManagedLease(context.Background(), managedDeps(srv), rec)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Grants(CapabilityReport) || !l.Grants(CapabilityContain) || !l.Grants(CapabilityManage) ||
		string(l.Statement) != managedNoPolicies {
		t.Errorf("lease = %+v", l)
	}
	if got.Method != http.MethodPost || got.URL.Path != ManagedLeasePath {
		t.Errorf("request = %s %s", got.Method, got.URL.Path)
	}
	if len(*sent) != 0 || got.ContentLength > 0 || got.Header.Get("Content-Type") != "" {
		t.Errorf("a body was sent: %q (length %d, type %q)", *sent, got.ContentLength, got.Header.Get("Content-Type"))
	}
	if k := got.Header.Get("X-API-Key"); k != rec.HostKey {
		t.Errorf("X-API-Key = %q, want the host key", k)
	}
	if a := got.Header.Get("Authorization"); a != "" {
		t.Errorf("Authorization = %q, want none: the host key authenticates", a)
	}
	c, err := got.Cookie("CSRF-TOKEN")
	if err != nil || c.Value == "" || c.Value != got.Header.Get("X-CSRFToken") {
		t.Errorf("the CSRF cookie and header do not match (%v)", err)
	}
}

// Each refusal is its own error, and none holds the host key or the body.
func TestFetchManagedLeaseMapsRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"revoked key", http.StatusUnauthorized, `{"success":false,"errors":"Invalid API key"}`, ErrRevoked},
		{"401 with no body", http.StatusUnauthorized, ``, ErrUnreachable},
		{"401 with an HTML body", http.StatusUnauthorized, `<html>Invalid API key</html>`, ErrUnreachable},
		{"401 with another message", http.StatusUnauthorized, `{"success":false,"errors":"Session expired"}`, ErrUnreachable},
		{"host revoked", http.StatusForbidden, `{"error":{"code":"host_revoked"}}`, ErrRevoked},
		{"host revoked with a reason", http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"admin"}}`, ErrRevoked},
		{"contained", http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`, ErrContained},
		{"key off", http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"key_off"}}`, ErrKeyOff},
		{"not managed", http.StatusForbidden, `{"error":{"code":"forbidden"}}`, ErrNotManagedHost},
		{"bare 403", http.StatusForbidden, `<html>HOST-KEY-SECRET</html>`, ErrUnreachable},
		{"not leasable", http.StatusConflict, `{"error":{"code":"host_not_leasable"}}`, ErrNotLeasable},
		{"other 409", http.StatusConflict, `{"error":{"code":"policy_revoked"}}`, ErrUnreachable},
		{"signing unavailable", http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`, ErrUnreachable},
		{"rate limited", http.StatusTooManyRequests, `{}`, ErrUnreachable},
		{"server error", http.StatusBadGateway, `HOST-KEY-SECRET`, ErrUnreachable},
		{"a 200 that is no lease", http.StatusOK, `{"statement":"x"}`, ErrUnreachable},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, _, _ := managedServer(t, c.status, c.body)
			rec := newSigner(t).managedRecord()
			rec.Deployment, rec.HostKey = srv.URL, "HOST-KEY-SECRET"
			_, err := FetchManagedLease(context.Background(), managedDeps(srv), rec)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if c.status == http.StatusUnauthorized && !strings.Contains(err.Error(), "HTTP 401") {
				t.Errorf("err = %v, want it to name HTTP 401", err)
			}
			for _, other := range []error{ErrRevoked, ErrNotManagedHost, ErrNotLeasable, ErrUnreachable} {
				if other != c.want && errors.Is(err, other) {
					t.Errorf("err %v also matches %v", err, other)
				}
			}
			if strings.Contains(err.Error(), "HOST-KEY-SECRET") || strings.Contains(err.Error(), "<html>") {
				t.Errorf("the error holds the key or the body: %v", err)
			}
		})
	}
}

// A lease signed by another key than the one pinned at enrollment is refused,
// as is a laptop lease signed by the pinned key.
func TestFetchManagedLeaseRefusesALeaseItCannotTrust(t *testing.T) {
	pinned, other := newSigner(t), newSigner(t)
	for name, body := range map[string]string{
		"another key":  responseJSON(other.signBytes([]byte(managedNoPolicies))),
		"laptop lease": responseJSON(pinned.signMap(t, statementMap(nil))),
	} {
		t.Run(name, func(t *testing.T) {
			srv, _, _ := managedServer(t, http.StatusOK, body)
			rec := pinned.managedRecord()
			rec.Deployment = srv.URL
			_, err := FetchManagedLease(context.Background(), managedDeps(srv), rec)
			if !errors.Is(err, ErrLeaseInvalid) {
				t.Fatalf("err = %v, want a lease that does not verify", err)
			}
		})
	}
}

// A transport error does not carry the host key, and nothing is sent for a
// record with no host key.
func TestFetchManagedLeaseNetworkErrorHoldsNoKey(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	rec := newSigner(t).managedRecord()
	rec.Deployment, rec.HostKey = url, "HOST-KEY-SECRET"
	_, err := FetchManagedLease(context.Background(), Deps{}, rec)
	if !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), "HOST-KEY-SECRET") {
		t.Fatalf("err = %v", err)
	}

	asked := false
	live := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer live.Close()
	rec.Deployment, rec.HostKey = live.URL, ""
	if _, err := FetchManagedLease(context.Background(), Deps{HTTP: live.Client()}, rec); !errors.Is(err, ErrUnreachable) || asked {
		t.Fatalf("err = %v, asked = %v", err, asked)
	}
}

// The managed lease is kept beside the laptop's and verified again when read;
// Forget deletes it, and an edited file is no lease.
func TestLeaseStoreKeepsTheManagedLease(t *testing.T) {
	s := newSigner(t)
	rec := s.managedRecord()
	st := NewLeaseStore(t.TempDir())
	if _, err := st.VerifiedManaged(rec, managedNow); !errors.Is(err, ErrNoLease) {
		t.Fatalf("an empty store: %v", err)
	}
	l, err := verifyManaged(s, []byte(managedNoPolicies), managedNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AcceptManaged(rec.Deployment, l); err != nil {
		t.Fatal(err)
	}
	got, err := st.VerifiedManaged(rec, managedNow)
	if err != nil || string(got.Statement) != managedNoPolicies {
		t.Fatalf("kept = %+v, %v", got, err)
	}
	if _, ok := st.Load(rec.Deployment); ok {
		t.Error("the managed lease was kept as the laptop's lease")
	}
	other := newSigner(t).managedRecord()
	if _, err := st.VerifiedManaged(other, managedNow); !errors.Is(err, ErrLeaseInvalid) {
		t.Errorf("a record with another pinned key verified the kept lease: %v", err)
	}
	if err := st.Forget(rec.Deployment); err != nil {
		t.Fatal(err)
	}
	if _, err := st.VerifiedManaged(rec, managedNow); !errors.Is(err, ErrNoLease) {
		t.Errorf("Forget left the managed lease: %v", err)
	}
}
