// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/tpmkey"
)

// A keyring that cannot be opened when systemd starts the agent may be up a
// moment later, so the end is one a restart may fix. For the laptop's agent
// it stays final: a laptop with no keychain has no record.
func TestServeStartsAgainWhenTheKeyringIsNotUp(t *testing.T) {
	s := newServeEnv(t)
	noBus := func(context.Context) (hostlease.Store, error) {
		return nil, fmt.Errorf("%w: no D-Bus session bus", hostlease.ErrNoKeychain)
	}
	s.cfg.OpenStore = noBus
	err := s.cfg.run(context.Background())
	if err == nil || errors.Is(err, ErrNoRestart) {
		t.Fatalf("err = %v, want one a restart may fix", err)
	}
	g := newEnv(t).gate()
	g.OpenStore = noBus
	if _, ok, _, transient := g.examine(nil); ok || transient {
		t.Errorf("the laptop's gate: ok = %v, transient = %v, want neither", ok, transient)
	}
}

// A keyring that goes away under a running agent ends nothing: the agent goes
// on with the record it holds and reads the keyring at the next gate check.
func TestServeOutlivesAKeyringThatGoesAway(t *testing.T) {
	s := newServeEnv(t)
	open := s.cfg.OpenStore
	var down atomic.Bool
	var refused atomic.Int32
	s.cfg.OpenStore = func(ctx context.Context) (hostlease.Store, error) {
		if down.Load() {
			refused.Add(1)
			return nil, fmt.Errorf("%w: no D-Bus session bus", hostlease.ErrNoKeychain)
		}
		return open(ctx)
	}
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	down.Store(true)
	for want := int32(1); want <= 2; want++ {
		s.clock.add(gateEvery)
		if !waitFor(t, func() bool { return refused.Load() == want || !a.running() }) || !a.running() {
			t.Fatalf("the agent did not outlive gate check %d with no keyring: %d checks\n%s", want, refused.Load(), s.out)
		}
	}
	before := s.heartbeats()
	s.clock.add(heartbeat)
	if !waitFor(t, func() bool { return s.heartbeats() > before }) {
		t.Fatalf("no heartbeat with the record held:\n%s", s.out)
	}
}

// failingTPM is a TPM whose every key opens with err.
type failingTPM struct{ err error }

func (f failingTPM) Create() (hostlease.TPMKey, error)         { return nil, f.err }
func (f failingTPM) Open(tpmkey.Ref) (hostlease.TPMKey, error) { return nil, f.err }

// tpmKeyString is a well-formed record of a key whose ECDSA half is in a TPM.
func tpmKeyString(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return "tpm-v1:" + enc(make([]byte, 32)) + ".tpm-p384-v1:" + enc(append(make([]byte, 32), point...))
}

// Every failure of the TPM to open the host's key may pass, except its answer
// that the key is gone. A key that does not parse never opens either.
func TestServeStartsAgainWhenTheTPMFails(t *testing.T) {
	good := tpmKeyString(t)
	for _, c := range []struct {
		name, key string
		err       error
		restart   bool
	}{
		{"timeout", good, errors.New("the TPM did not answer in time"), true},
		{"key not made", good, errors.New("the TPM did not make the key: TPM_RC_RETRY"), true},
		{"no device", good, fmt.Errorf("%w: no /dev/tpmrm0", tpmkey.ErrUnavailable), true},
		{"key gone", good, tpmkey.ErrKeyGone, false},
		{"key that does not parse", "tpm-v1:x", errors.New("not asked"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newServeEnv(t)
			s.rec.ReportingKey = c.key
			s.save(t)
			s.cfg.tpm = failingTPM{c.err}
			err := s.cfg.run(context.Background())
			if err == nil || errors.Is(err, ErrNoRestart) == c.restart {
				t.Fatalf("err = %v, want one a restart may fix: %v", err, c.restart)
			}
		})
	}
}
