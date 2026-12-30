// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// leaseServer is a deployment's lease route. It signs a lease of lifetime from
// the fake clock's now, or answers status and body when status is set.
type leaseServer struct {
	t        *testing.T
	e        *env
	now      func() time.Time
	lifetime time.Duration
	behind   time.Duration // how far the deployment's clock is behind the host's

	// relaxation, when set, is the relaxation block of the lease it signs at
	// now, with the base policy beside it; nil signs a lease with none.
	relaxation func(now time.Time) map[string]any
	// other, when set, answers every request that is not for the lease.
	other http.Handler

	mu     sync.Mutex
	status int
	body   string
	asked  []time.Time
}

func (l *leaseServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if l.other != nil && !strings.HasSuffix(r.URL.Path, "/lease") {
		l.other.ServeHTTP(w, r)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.asked = append(l.asked, now)
	if got := r.Header.Get("Authorization"); got != "Bearer tok" {
		l.t.Errorf("the lease request carried %q, not the sign-in", got)
	}
	if l.status != 0 {
		w.WriteHeader(l.status)
		_, _ = w.Write([]byte(l.body))
		return
	}
	now = now.UTC().Add(-l.behind)
	stmt, _ := json.Marshal(map[string]any{
		"type": hostlease.LeaseType, "account": "a", "connector": l.e.rec.ConnectorID, "host": l.e.rec.Host,
		"machine_id": l.e.rec.MachineID, "user": "u",
		"issued_at":    now.Format(time.RFC3339),
		"expires_at":   now.Add(l.lifetime).Format(time.RFC3339),
		"policy":       nil,
		"capabilities": []string{hostlease.CapabilityReport},
	})
	if l.relaxation != nil {
		stmt = relaxedStatement(l.e, now, now.Add(l.lifetime), l.relaxation(now))
	}
	_ = json.NewEncoder(w).Encode(map[string]string{
		"statement": base64.StdEncoding.EncodeToString(stmt),
		"signature": base64.StdEncoding.EncodeToString(l.e.signer.Sign(stmt)),
		"key_id":    l.e.rec.SigningKeyID,
	})
}

func (l *leaseServer) requests() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.asked...)
}

// renewEnv is an enrolled host whose deployment is a lease server, a fake clock
// at testNow, and a renewer over both. The kept lease is newEnv's: issued a
// minute before testNow, for an hour.
type renewEnv struct {
	*env
	clock  time.Time
	server *leaseServer
	rn     *renewer
	logs   []string
	tokens int
}

func newRenewEnv(t *testing.T) *renewEnv {
	t.Helper()
	r := &renewEnv{clock: testNow}
	r.server = &leaseServer{now: func() time.Time { return r.clock }, lifetime: time.Hour}
	srv := httptest.NewServer(r.server)
	t.Cleanup(srv.Close)
	r.env = newEnvAt(t, srv.URL)
	r.server.t, r.server.e = t, r.env
	r.rn = &renewer{
		deployment: r.deployment,
		leases:     r.leases,
		deps:       hostlease.Deps{HTTP: srv.Client()},
		token: func() hostlease.TokenResult {
			r.tokens++
			return hostlease.TokenResult{Token: "tok"}
		},
		logf: func(f string, a ...any) { r.logs = append(r.logs, fmt.Sprintf(f, a...)) },
	}
	return r
}

// kept is the kept lease, verified at the fake clock's now. An expired lease is
// an error, as it is to a run.
func (r *renewEnv) kept(t *testing.T) (hostlease.Lease, error) {
	t.Helper()
	s, ok := r.leases.Load(r.deployment)
	if !ok {
		t.Fatal("no lease is kept")
	}
	l, err := hostlease.VerifyLease(r.rec, s.Statement, s.Signature, s.KeyID, r.clock, r.leases.Floors(r.deployment), r.leases.FloorIssued(r.deployment))
	if err == nil && l.Expired(r.clock) {
		err = fmt.Errorf("the lease expired at %s", l.ExpiresAt.Sub(testNow))
	}
	return l, err
}

// runFetches keeps a lease fetched at the fake clock's now, as a run does
// beside the renewer.
func (r *renewEnv) runFetches(t *testing.T) {
	t.Helper()
	l, err := hostlease.FetchLease(context.Background(), r.rn.deps, r.rec, "tok")
	if err != nil {
		t.Fatal(err)
	}
	l, err = hostlease.VerifyLease(r.rec, l.Statement, l.Signature, l.KeyID, r.clock, r.leases.Floors(r.deployment), r.leases.FloorIssued(r.deployment))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.leases.Accept(r.deployment, l); err != nil {
		t.Fatal(err)
	}
}

// Before half the lifetime, or with no sandbox live, the renewer asks nothing:
// neither the deployment nor the keychain.
func TestRenewerWaitsForHalfLifeAndALiveSandbox(t *testing.T) {
	r := newRenewEnv(t)
	for ; r.clock.Before(testNow.Add(29 * time.Minute)); r.clock = r.clock.Add(10 * time.Second) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	for ; r.clock.Before(testNow.Add(2 * time.Hour)); r.clock = r.clock.Add(10 * time.Second) {
		r.rn.step(context.Background(), r.clock, r.rec, false)
	}
	if got := r.server.requests(); len(got) != 0 || r.tokens != 0 {
		t.Fatalf("%d lease requests and %d sign-in reads, want none", len(got), r.tokens)
	}
}

// With a sandbox live for three lifetimes, the renewer renews at each half life
// and the kept lease never lapses.
func TestRenewerKeepsTheLeaseAcrossThreeLifetimes(t *testing.T) {
	r := newRenewEnv(t)
	end := testNow.Add(3 * time.Hour)
	const tick = 30 * time.Second
	for ; r.clock.Before(end); r.clock = r.clock.Add(tick) {
		if r.rn.step(context.Background(), r.clock, r.rec, true) {
			t.Fatal("the renewer reported a revocation")
		}
		if _, err := r.kept(t); err != nil {
			t.Fatalf("at %s the kept lease does not verify: %v", r.clock.Sub(testNow), err)
		}
	}
	asked := r.server.requests()
	if len(asked) < 6 {
		t.Fatalf("%d renewals in three hours of hour-long leases, want one each half hour", len(asked))
	}
	// Each renewal is at the half life of the lease before it, within a tick.
	// The first lease ran from a minute before testNow for an hour; each renewed
	// one runs an hour from its renewal.
	half := testNow.Add(-time.Minute).Add(61 * time.Minute / 2)
	for _, at := range asked {
		if at.Before(half) || at.Sub(half) > tick {
			t.Errorf("a renewal at %s, want at the half life %s", at.Sub(testNow), half.Sub(testNow))
		}
		half = at.Add(30 * time.Minute)
	}
}

// With the host's clock 40 minutes ahead, an hour's lease expires on it 20
// minutes after the receipt. The renewer asks 10 minutes after each receipt,
// not on every tick, and the kept lease never lapses.
func TestRenewerRenewsFromTheReceiptWhenTheHostClockIsAhead(t *testing.T) {
	r := newRenewEnv(t)
	r.server.behind = 40 * time.Minute
	const tick = 10 * time.Second
	for ; r.clock.Before(testNow.Add(2 * time.Hour)); r.clock = r.clock.Add(tick) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
		if _, err := r.kept(t); err != nil {
			t.Fatalf("at %s the kept lease does not verify: %v", r.clock.Sub(testNow), err)
		}
	}
	asked := r.server.requests()
	// The lease kept at the start is renewed at 29m30s, then one each 10
	// minutes until two hours have passed.
	if len(asked) != 10 {
		t.Fatalf("%d renewals in two hours, want 10", len(asked))
	}
	for i := 1; i < len(asked); i++ {
		if gap := asked[i].Sub(asked[i-1]); gap != 10*time.Minute {
			t.Errorf("renewal %d came %s after the one before it, want 10m", i+1, gap)
		}
	}
}

// A lease a run fetched since the last renewal did not come when that renewal
// did, so it is counted from its own issue.
func TestRenewerCountsALeaseARunFetchedFromItsIssue(t *testing.T) {
	r := newRenewEnv(t)
	r.clock = testNow.Add(30 * time.Minute)
	r.rn.step(context.Background(), r.clock, r.rec, true)
	if n := len(r.server.requests()); n != 1 {
		t.Fatalf("%d lease requests at half life, want 1", n)
	}
	// A run renews the lease 20 minutes later.
	r.clock = r.clock.Add(20 * time.Minute)
	r.runFetches(t)
	issued := r.clock
	r.clock = issued.Add(30*time.Minute - time.Second)
	r.rn.step(context.Background(), r.clock, r.rec, true)
	if n := len(r.server.requests()); n != 2 {
		t.Fatalf("%d lease requests before the half life of the run's lease, want 2", n)
	}
	r.clock = issued.Add(30 * time.Minute)
	r.rn.step(context.Background(), r.clock, r.rec, true)
	if n := len(r.server.requests()); n != 3 {
		t.Errorf("%d lease requests at the half life of the run's lease, want 3", n)
	}
}

// The renewal is due by the wall clock alone, as a managed lease's is: see
// TestManagedLeaserRenewsByTheWallClock.
func TestRenewerRenewsByTheWallClock(t *testing.T) {
	r := newRenewEnv(t)
	r.clock = time.Now()
	if !strings.Contains(r.clock.String(), " m=") {
		t.Fatal("the clock carries no monotonic reading, so this test shows nothing")
	}
	// The renewer has a lease of this clock to renew, past its half life.
	r.server.behind = 40 * time.Minute
	r.runFetches(t)
	r.server.behind = 0
	r.rn.step(context.Background(), r.clock, r.rec, true)
	if n := len(r.server.requests()); n != 2 {
		t.Fatalf("%d lease requests past the half life, want 2", n)
	}
	kept, err := r.kept(t)
	if err != nil {
		t.Fatal(err)
	}
	if due := r.rn.halfLife(kept).String(); strings.Contains(due, " m=") {
		t.Errorf("the renewal is due at %s, which has a monotonic reading", due)
	}
}

// A renewal that fails is tried again after 30 s, then twice as long each time
// up to 10 min, and not at all once the lease has expired.
func TestRenewerBacksOffUntilExpiry(t *testing.T) {
	r := newRenewEnv(t)
	r.server.status, r.server.body = http.StatusServiceUnavailable, `{"error":"down"}`
	expiry := testNow.Add(time.Hour)
	for ; r.clock.Before(expiry.Add(15 * time.Minute)); r.clock = r.clock.Add(5 * time.Second) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	asked := r.server.requests()
	var gaps []time.Duration
	for i := 1; i < len(asked); i++ {
		gaps = append(gaps, asked[i].Sub(asked[i-1]))
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute}
	if fmt.Sprint(gaps) != fmt.Sprint(want) {
		t.Errorf("gaps between retries = %v, want %v", gaps, want)
	}
	for _, at := range asked {
		if !at.Before(expiry) {
			t.Errorf("a renewal was tried at %s, after the lease expired", at.Sub(testNow))
		}
	}
	if _, err := r.kept(t); err == nil {
		t.Error("a lease that was never renewed still verifies after its expiry")
	}
}

// With no usable sign-in the renewer logs one line and asks no more, neither
// the deployment nor the keychain, until the agent starts again.
func TestRenewerWithNoSignInLogsOnceAndStops(t *testing.T) {
	for name, tok := range map[string]hostlease.TokenResult{
		"expired":     {Expired: true},
		"timed out":   {TimedOut: true},
		"not trusted": {Unaccepted: "SSL_CERT_FILE"},
		"signed out":  {},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRenewEnv(t)
			r.rn.token = func() hostlease.TokenResult { r.tokens++; return tok }
			for ; r.clock.Before(testNow.Add(time.Hour)); r.clock = r.clock.Add(10 * time.Second) {
				r.rn.step(context.Background(), r.clock, r.rec, true)
			}
			if got := r.server.requests(); len(got) != 0 {
				t.Errorf("%d lease requests with no sign-in", len(got))
			}
			if r.tokens != 1 || len(r.logs) != 1 || !strings.Contains(r.logs[0], "not renewing") {
				t.Errorf("%d sign-in reads and log %q, want one of each", r.tokens, r.logs)
			}
		})
	}
}

// A sign-in store that fails, such as a remote store that answered 503, says
// nothing about whether the person is signed in. The renewer backs off as for
// a renewal that failed, rather than stopping until the agent starts again,
// and renews once the store answers.
func TestRenewerBacksOffWhenTheSignInStoreFails(t *testing.T) {
	r := newRenewEnv(t)
	var reads []time.Time
	r.rn.token = func() hostlease.TokenResult {
		reads = append(reads, r.clock)
		if len(reads) <= 3 {
			return hostlease.TokenResult{Err: errors.New("Secret Manager answered 503 UNAVAILABLE")}
		}
		return hostlease.TokenResult{Token: "tok"}
	}
	for ; r.clock.Before(testNow.Add(time.Hour)); r.clock = r.clock.Add(5 * time.Second) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	var gaps []time.Duration
	for i := 1; i < len(reads) && i < 4; i++ {
		gaps = append(gaps, reads[i].Sub(reads[i-1]))
	}
	if want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute}; fmt.Sprint(gaps) != fmt.Sprint(want) {
		t.Errorf("gaps between sign-in reads = %v, want %v", gaps, want)
	}
	if got := r.server.requests(); len(got) == 0 {
		t.Fatal("no renewal once the store answered")
	}
	if r.rn.off {
		t.Error("the renewer turned off on a store failure")
	}
	if l, err := r.kept(t); err != nil || !l.IssuedAt.After(testNow) {
		t.Errorf("kept lease %+v, %v; want one renewed after the store answered", l.IssuedAt, err)
	}
	for _, line := range r.logs[:3] {
		if !strings.Contains(line, "could not renew") || !strings.Contains(line, "503") || strings.Contains(line, "not renewing") {
			t.Errorf("log %q, want a retry that says what failed", line)
		}
	}
}

// A 401 to a renewal is a sign-in the deployment does not accept: one line,
// and no more tries.
func TestRenewerStopsWhenTheSignInIsRefused(t *testing.T) {
	r := newRenewEnv(t)
	r.server.status = http.StatusUnauthorized
	for ; r.clock.Before(testNow.Add(time.Hour)); r.clock = r.clock.Add(10 * time.Second) {
		r.rn.step(context.Background(), r.clock, r.rec, true)
	}
	if got := r.server.requests(); len(got) != 1 {
		t.Errorf("%d lease requests after a 401, want 1", len(got))
	}
}

// A revoked answer to a renewal stops the agent and keeps the revoked marker,
// so runs are refused as a run's own lease request would have them.
func TestAgentStopsWhenARenewalIsRevoked(t *testing.T) {
	var room *fakeRoom
	ls := &leaseServer{now: func() time.Time { return testNow.Add(40 * time.Minute) }, lifetime: time.Hour,
		status: http.StatusForbidden, body: `{"error":{"code":"host_revoked"}}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/lease") {
			ls.ServeHTTP(w, r)
			return
		}
		room.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()
	e := newEnvAt(t, srv.URL)
	ls.t, ls.e = t, e
	room = e.room(t)
	journal(t, e.stateDir, "brig-a", e.deployment)

	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	cfg.Now = func() time.Time { return testNow.Add(40 * time.Minute) } // past the half life
	cfg.Token = func(string) hostlease.TokenResult { return hostlease.TokenResult{Token: "tok"} }
	cfg.LeaseDeps = hostlease.Deps{HTTP: srv.Client()}
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not stop after a revoked renewal")
	}
	rec, err := e.store.Load(e.deployment)
	if err != nil || !rec.Revoked {
		t.Fatalf("the record is not marked revoked (%v)", err)
	}
	if len(ls.requests()) != 1 {
		t.Errorf("%d lease requests, want 1", len(ls.requests()))
	}
}
