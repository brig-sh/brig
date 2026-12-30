// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

const newHostKey = "host-key-after-enrolling-again"

// refuseTheKey makes the deployment refuse the host key at both routes.
func (s *serveEnv) refuseTheKey() {
	s.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked"}}`)
	s.mr.room.mu.Lock()
	defer s.mr.room.mu.Unlock()
	s.mr.room.status, s.mr.room.body = http.StatusUnauthorized, `{}`
}

// The host is enrolled again under a running agent, and the deployment
// refuses the old key before the next gate check: the new record keeps its
// host key, and the agent ends so that a fresh one serves it.
func TestServeKeepsARecordEnrolledAgainWhenTheOldKeyIsRefused(t *testing.T) {
	s := newServeEnv(t)
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	s.rec.HostKey = newHostKey
	s.save(t)
	s.refuseTheKey()
	// A heartbeat is due, and the gate check is not.
	s.clock.add(31 * time.Second)
	err := ended(t, a)
	if err == nil || errors.Is(err, ErrNoRestart) {
		t.Errorf("err = %v, want one a restart fixes\n%s", err, s.out)
	}
	rec, lerr := s.store.Load(s.deployment)
	if lerr != nil || rec.Revoked || rec.HostKey != newHostKey {
		t.Errorf("the new record was touched: revoked = %v, key kept = %v (%v)", rec.Revoked, rec.HostKey == newHostKey, lerr)
	}
}

// The same holds for the refusals that mark nothing: an agent that ended for
// good on one of them would leave the new record with no agent.
func TestServeRestartsForARecordEnrolledAgainOnAnyRefusal(t *testing.T) {
	for reason, body := range map[string]string{
		"contained":   `{"error":{"code":"host_revoked","reason":"contained"}}`,
		"key_off":     `{"error":{"code":"host_revoked","reason":"key_off"}}`,
		"not managed": `{"error":{"code":"forbidden"}}`,
	} {
		t.Run(reason, func(t *testing.T) {
			s := newServeEnv(t)
			a, _ := s.start(t)
			if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
				t.Fatalf("the gate did not open:\n%s", s.out)
			}
			s.rec.HostKey = newHostKey
			s.save(t)
			s.refuseTheKey()
			s.mr.answer(http.StatusForbidden, body)
			// A heartbeat is due, and the gate check is not.
			s.clock.add(31 * time.Second)
			if err := ended(t, a); !errors.Is(err, errReenrolled) || errors.Is(err, ErrNoRestart) {
				t.Errorf("err = %v, want one a restart fixes\n%s", err, s.out)
			}
			rec, lerr := s.store.Load(s.deployment)
			if lerr != nil || rec.Revoked || rec.HostKey != newHostKey {
				t.Errorf("the new record was touched: revoked = %v (%v)", rec.Revoked, lerr)
			}
		})
	}
}

// brig host enroll stops the agent with a marker, so the agent ends at once,
// and with a status systemd restarts. So does one systemd starts before the
// enrollment has cleared the marker: exiting 78 would leave the new record with
// no agent.
func TestServeRestartsOnTheMarkerOfANewEnrollment(t *testing.T) {
	s := newServeEnv(t)
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	if err := hostlease.WriteStopMarker(s.stateDir, s.deployment, hostlease.StopManagedEnrolledAgain, testNow); err != nil {
		t.Fatal(err)
	}
	if err := ended(t, a); err == nil || errors.Is(err, ErrNoRestart) {
		t.Errorf("the running agent ended with %v, want an error a restart fixes\n%s", err, s.out)
	}
	a, _ = s.start(t)
	if err := ended(t, a); err == nil || errors.Is(err, ErrNoRestart) {
		t.Errorf("the next agent ended with %v, want an error a restart fixes\n%s", err, s.out)
	}
}

// With the keyring unreadable at a refusal that marks nothing, nothing says
// that the host was enrolled again, so the refusal stands.
func TestServeStopsForGoodWhenContainedAndTheRecordCannotBeRead(t *testing.T) {
	s := newServeEnv(t)
	open := s.cfg.OpenStore
	var opened atomic.Int32
	// Only the read that follows the refusal fails.
	s.cfg.OpenStore = func(ctx context.Context) (hostlease.Store, error) {
		if opened.Add(1) == 2 {
			return nil, fmt.Errorf("%w: no D-Bus session bus", hostlease.ErrNoKeychain)
		}
		return open(ctx)
	}
	s.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	a, _ := s.start(t)
	if err := ended(t, a); !errors.Is(err, ErrNoRestart) || !errors.Is(err, hostlease.ErrContained) {
		t.Errorf("err = %v, want contained, which no restart fixes\n%s", err, s.out)
	}
	if n := opened.Load(); n != 2 {
		t.Errorf("the record was read %d times, want 2", n)
	}
}

// With the keyring unreadable at the refusal, the agent cannot tell whether
// the host was enrolled again, so it marks nothing and a fresh agent asks.
func TestServeMarksNothingWhenTheRecordCannotBeReadAtARefusal(t *testing.T) {
	s := newServeEnv(t)
	open := s.cfg.OpenStore
	var opened atomic.Int32
	// Only the read that follows the refusal fails, so a mark would land.
	s.cfg.OpenStore = func(ctx context.Context) (hostlease.Store, error) {
		if opened.Add(1) == 2 {
			return nil, fmt.Errorf("%w: no D-Bus session bus", hostlease.ErrNoKeychain)
		}
		return open(ctx)
	}
	s.refuseTheKey()
	a, _ := s.start(t)
	err := ended(t, a)
	if err == nil || errors.Is(err, ErrNoRestart) {
		t.Errorf("err = %v, want one a restart may fix\n%s", err, s.out)
	}
	if rec, lerr := s.store.Load(s.deployment); lerr != nil || rec.Revoked || rec.HostKey != testHostKey {
		t.Errorf("the record was marked: %v (%v)", rec.Revoked, lerr)
	}
}

// The gate check sees the new record first: the agent ends rather than renew
// with the new key and report with the old one. The fake deployment fails the
// test if a lease is asked for with the new key.
func TestServeEndsWhenTheGateFindsAnotherHostKey(t *testing.T) {
	s := newServeEnv(t)
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	s.rec.HostKey = newHostKey
	s.save(t)
	s.clock.add(gateEvery)
	err := ended(t, a)
	if err == nil || errors.Is(err, ErrNoRestart) {
		t.Errorf("err = %v, want one a restart fixes\n%s", err, s.out)
	}
	if rec, lerr := s.store.Load(s.deployment); lerr != nil || rec.Revoked || rec.HostKey != newHostKey {
		t.Errorf("the new record was touched: revoked = %v (%v)", rec.Revoked, lerr)
	}
}
