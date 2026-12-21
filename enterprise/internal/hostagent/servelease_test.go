// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// sent is how many requests reached the reporting routes.
func (s *serveEnv) sent() int {
	paths, _, _ := s.mr.room.snapshot()
	return len(paths)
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
	sent := s.sent()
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
			sent, asked := s.sent(), s.mr.requests()
			a, _ = s.start(t)
			if err := ended(t, a); !errors.Is(err, ErrNoRestart) {
				t.Fatalf("after a restart: err = %v", err)
			}
			if s.mr.requests() != asked+1 || s.sent() != sent {
				t.Errorf("after a restart: %d lease requests and %d reports, want 1 and 0", s.mr.requests()-asked, s.sent()-sent)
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
			sent, asked := s.sent(), s.mr.requests()
			s.start(t)
			if !waitFor(t, func() bool { return s.logged("the gate is closed") }) {
				t.Errorf("the next agent did not start with its gate closed:\n%s", s.out)
			}
			if s.mr.requests() != asked+1 || s.sent() != sent {
				t.Errorf("the next agent made %d lease requests and %d reports, want 1 and 0", s.mr.requests()-asked, s.sent()-sent)
			}
		})
	}
}
