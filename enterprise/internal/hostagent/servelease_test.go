// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// sent is how many requests reached the reporting routes.
func (s *serveEnv) sent() int {
	paths, _, _ := s.mr.room.snapshot()
	return len(paths)
}

// settledSent is sent once it has stopped growing. A request that passed the
// gate just before the gate closed can reach the deployment a moment after,
// and belongs to the count before the change.
func (s *serveEnv) settledSent(t *testing.T) int {
	t.Helper()
	last := s.sent()
	if !waitFor(t, func() bool {
		before := last
		time.Sleep(100 * time.Millisecond)
		last = s.sent()
		return last == before
	}) {
		t.Fatalf("requests went on for the whole wait:\n%s", s.out)
	}
	return last
}

// agentRequests counts the requests one agent sends, lease requests apart
// from all others, as they leave its HTTP client.
type agentRequests struct {
	next          http.RoundTripper
	leases, other atomic.Int32
}

func (c *agentRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == hostlease.ManagedLeasePath {
		c.leases.Add(1)
	} else {
		c.other.Add(1)
	}
	return c.next.RoundTrip(r)
}

// startNext starts an agent after an earlier one ended, with a log and a
// request count of its own. The deployment's counts cannot tell the two
// apart: an agent that ends cancels the request it has open, and the server
// can count that request after the agent is gone, as if the next one sent it.
func (s *serveEnv) startNext(t *testing.T) (*agentRun, *agentRequests) {
	t.Helper()
	s.out = &syncBuffer{}
	s.cfg.out = s.out
	client := *s.srv.Client()
	reqs := &agentRequests{next: client.Transport}
	client.Transport = reqs
	s.cfg.HTTPClient, s.cfg.LeaseDeps.HTTP = &client, &client
	a, _ := s.start(t)
	return a, reqs
}

// A renewal that drops a capability closes the gate at once, though the wider
// lease before it has half its lifetime left, and takes its place on disk. It
// is renewed at its own half life, and one that grants all opens the gate.
func TestServeKeepsANarrowerLeaseAndClosesTheGate(t *testing.T) {
	s := newServeEnv(t)
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	s.mr.grant(hostlease.CapabilityReport)
	s.clock.add(31 * time.Minute)
	if !waitFor(t, func() bool { return s.logged("the gate is closed: the managed lease does not grant") }) {
		t.Fatalf("the narrower lease did not close the gate:\n%s", s.out)
	}
	l, err := s.leases.VerifiedManaged(s.rec, s.clock.now())
	if err != nil || l.Grants(hostlease.CapabilityContain) || !l.Grants(hostlease.CapabilityReport) {
		t.Errorf("the kept lease is not the narrower one: %v (%v)", l.Capabilities, err)
	}
	sent := s.settledSent(t)
	s.clock.add(28 * time.Minute)
	time.Sleep(50 * time.Millisecond)
	if n := s.sent(); n != sent {
		t.Errorf("%d requests were sent under a lease that does not open the gate", n-sent)
	}
	if n := s.mr.requests(); n != 2 {
		t.Errorf("%d lease requests before the narrower lease's half life, want 2", n)
	}
	s.mr.grant()
	s.clock.add(3 * time.Minute)
	if !waitFor(t, func() bool { return s.count("the gate is open") == 2 }) {
		t.Fatalf("a lease that grants all did not open the gate again:\n%s", s.out)
	}
	if !a.running() {
		t.Errorf("the agent ended: %v", a.err)
	}
}

// A lease issued before the held one opens the gate once the held one has
// expired. After the deployment's clock stepped back, every lease it signs is
// issued earlier than the one held, and dropping them all kept the gate closed
// until a restart.
func TestServeTakesAnEarlierIssuedLeaseOnceTheHeldOneExpired(t *testing.T) {
	s := newServeEnv(t)
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	held, err := s.leases.VerifiedManaged(s.rec, s.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	// The held lease has no time left when the clocks have moved: the host's
	// by 61 minutes, and the deployment's to half an hour before it signed it.
	s.mr.mu.Lock()
	s.mr.behind, s.mr.lifetime = 91*time.Minute, 3*time.Hour
	s.mr.mu.Unlock()
	s.clock.add(61 * time.Minute)
	if !waitFor(t, func() bool { return s.count("renewed the managed lease") == 2 }) {
		t.Fatalf("no lease was granted after the held one expired:\n%s", s.out)
	}
	l, err := s.leases.VerifiedManaged(s.rec, s.clock.now())
	if err != nil || !l.IssuedAt.Before(held.IssuedAt) || l.Expired(s.clock.now()) {
		t.Errorf("the lease kept was issued at %s and expires at %s (%v), want the new one, issued before %s",
			l.IssuedAt, l.ExpiresAt, err, held.IssuedAt)
	}
	if s.logged("the gate is closed") {
		t.Errorf("the granted lease did not open the gate:\n%s", s.out)
	}
	if !a.running() {
		t.Errorf("the agent ended: %v", a.err)
	}
}

// After contained, key_off or no longer a managed host, no managed lease is
// left on disk, so an agent started later asks before it reports, and
// reports nothing while refused.
func TestServeForgetsTheLeaseWhenContainedOrKeyOff(t *testing.T) {
	for reason, body := range map[string]string{
		"contained":   `{"error":{"code":"host_revoked","reason":"contained"}}`,
		"key_off":     `{"error":{"code":"host_revoked","reason":"key_off"}}`,
		"not managed": `{"error":{"code":"forbidden"}}`,
	} {
		t.Run(reason, func(t *testing.T) {
			s := newServeEnv(t)
			a, _ := s.start(t)
			if !waitFor(t, func() bool { return s.logged("renewed the managed lease") }) {
				t.Fatalf("no lease was taken:\n%s", s.out)
			}
			s.mr.answer(http.StatusForbidden, body)
			s.clock.add(31 * time.Minute)
			if err := ended(t, a); !errors.Is(err, ErrNoRestart) {
				t.Fatalf("err = %v, want one no restart fixes", err)
			}
			if _, err := s.leases.VerifiedManaged(s.rec, s.clock.now()); !errors.Is(err, hostlease.ErrNoLease) {
				t.Errorf("the managed lease was kept: %v", err)
			}
			// The kept lease had 29 minutes left when the host rebooted.
			a, reqs := s.startNext(t)
			if err := ended(t, a); !errors.Is(err, ErrNoRestart) {
				t.Fatalf("after a restart: err = %v", err)
			}
			if asked, sent := reqs.leases.Load(), reqs.other.Load(); asked != 1 || sent != 0 {
				t.Errorf("after a restart: %d lease requests and %d others, want 1 and 0:\n%s", asked, sent, s.out)
			}
		})
	}
}

// A revocation leaves no managed lease on disk either. The lease would still
// verify for a host restored and enrolled again under the same connector, so
// the next agent asks, and reports nothing until it is answered.
func TestServeForgetsTheLeaseWhenRevoked(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"key refused", http.StatusUnauthorized, `{"success":false,"errors":"Invalid API key"}`},
		{"host revoked", http.StatusForbidden, `{"error":{"code":"host_revoked"}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newServeEnv(t)
			a, _ := s.start(t)
			if !waitFor(t, func() bool { return s.logged("renewed the managed lease") }) {
				t.Fatalf("no lease was taken:\n%s", s.out)
			}
			s.mr.answer(c.status, c.body)
			s.clock.add(31 * time.Minute)
			if err := ended(t, a); !errors.Is(err, hostlease.ErrRevoked) {
				t.Fatalf("err = %v, want a revocation", err)
			}
			if _, err := s.leases.VerifiedManaged(s.rec, s.clock.now()); !errors.Is(err, hostlease.ErrNoLease) {
				t.Errorf("the managed lease was kept: %v", err)
			}
			// The host is enrolled again while the revoked lease would have
			// 29 minutes left, and the deployment cannot sign a new one yet.
			s.save(t)
			s.mr.answer(http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`)
			_, reqs := s.startNext(t)
			if !waitFor(t, func() bool { return s.logged("the gate is closed") }) {
				t.Errorf("the next agent did not start with its gate closed:\n%s", s.out)
			}
			if asked := reqs.leases.Load(); asked != 1 {
				t.Errorf("the next agent made %d lease requests at start, want 1:\n%s", asked, s.out)
			}
			// The agent logs the closed gate before the point in its loop
			// where it would report. By its third lease request it has passed
			// that point twice, the second time with a heartbeat due, and the
			// revoked lease would still have 9 minutes left.
			for want := int32(2); want <= 3; want++ {
				s.clock.add(renewRetryMax)
				if !waitFor(t, func() bool { return reqs.leases.Load() == want }) {
					t.Fatalf("the next agent did not make lease request %d:\n%s", want, s.out)
				}
			}
			if sent := reqs.other.Load(); sent != 0 {
				t.Errorf("the next agent sent %d requests with its gate closed, want 0:\n%s", sent, s.out)
			}
		})
	}
}
