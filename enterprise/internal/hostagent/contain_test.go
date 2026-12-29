// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/injector"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// fakeRuntime is a runtime that records what a kill asked of it.
type fakeRuntime struct {
	calls      []string
	list       []string // each "name state"
	running    bool
	listErr    error
	runningErr error
}

func (f *fakeRuntime) Stop(name string) error {
	f.calls = append(f.calls, "stop "+name)
	return nil
}

func (f *fakeRuntime) Running(name string) (bool, error) {
	f.calls = append(f.calls, "running "+name)
	return f.running, f.runningErr
}

func (f *fakeRuntime) List() ([]brigruntime.Instance, error) {
	f.calls = append(f.calls, "list")
	var out []brigruntime.Instance
	for _, l := range f.list {
		name, state, _ := strings.Cut(l, " ")
		out = append(out, brigruntime.Instance{Name: name, State: state})
	}
	return out, f.listErr
}

func (f *fakeRuntime) killer(revoked *[]string) killer {
	return killer{
		rt: f,
		revokeRoutes: func(name string) error {
			f.calls = append(f.calls, "revoke routes "+name)
			if revoked != nil {
				*revoked = append(*revoked, name)
			}
			return nil
		},
	}
}

// A kill whose read-back finds the sandbox still running is not confirmed.
func TestAKillIsNotConfirmedWhileTheSandboxRuns(t *testing.T) {
	rt := &fakeRuntime{list: []string{"brig-a running"}, running: true}
	rb := rt.killer(nil).kill("brig-a")
	if rb.Confirmed || rb.State != "running" || rb.Detail == "" {
		t.Errorf("read-back %+v, want unconfirmed, running, with a reason", rb)
	}
}

// With no runtime found, nothing can be read back, so a kill is never
// confirmed, however empty the list would have been; nothing is stopped.
func TestAKillIsNotConfirmedWithNoRuntime(t *testing.T) {
	var touched bool
	k := killer{
		rtErr:        brigruntime.ErrNoRuntime,
		revokeRoutes: func(string) error { touched = true; return nil },
	}
	rb := k.kill("brig-a")
	if rb.Confirmed || rb.State != stateUnknown || !strings.Contains(rb.Detail, "no runtime") {
		t.Errorf("read-back %+v, want unconfirmed and unknown for no runtime", rb)
	}
	if touched {
		t.Error("the broker routes were withdrawn with no runtime to stop the sandbox")
	}
}

// A kill whose list or running state cannot be read back is not confirmed.
func TestAKillIsNotConfirmedWithoutAReadBack(t *testing.T) {
	for name, rt := range map[string]*fakeRuntime{
		"the list fails":          {listErr: errors.New("ps failed")},
		"the running check fails": {runningErr: errors.New("inspect failed")},
	} {
		t.Run(name, func(t *testing.T) {
			if rb := rt.killer(nil).kill("brig-a"); rb.Confirmed {
				t.Errorf("read-back %+v confirmed with no read-back", rb)
			}
		})
	}
}

// A kill withdraws the broker routes, stops the sandbox, and confirms only
// when the read-back shows it stopped.
func TestAKillIsConfirmedWhenTheReadBackShowsItStopped(t *testing.T) {
	rt := &fakeRuntime{list: []string{"brig-a stopped", "brig-b running"}}
	rb := rt.killer(nil).kill("brig-a")
	if !rb.Confirmed || rb.State != "stopped" {
		t.Errorf("read-back %+v, want confirmed and stopped", rb)
	}
	want := []string{"revoke routes brig-a", "stop brig-a", "list", "running brig-a"}
	if fmt.Sprint(rt.calls) != fmt.Sprint(want) {
		t.Errorf("calls %q, want %q", rt.calls, want)
	}
}

// A sandbox still booting reads back as unreadable, or starting, and not as
// running. That is not a stop: a kill confirmed on it was recorded as done
// while the sandbox came up and kept running.
func TestAKillIsNotConfirmedWhileTheSandboxBoots(t *testing.T) {
	for _, state := range []string{"unreadable", "starting", "created", ""} {
		rt := &fakeRuntime{list: []string{"brig-a " + state}}
		rb := rt.killer(nil).kill("brig-a")
		if rb.Confirmed || rb.Detail == "" {
			t.Errorf("state %q: read-back %+v, want unconfirmed with a reason", state, rb)
		}
	}
}

// A listing from containerd can give a status, not a state, as nerdctl's did:
// each reads back in hull's words, so a sandbox listed as exited is stopped
// and a kill of it is confirmed, and one listed as up is still running.
func TestANerdctlStatusReadsBackInHullsWords(t *testing.T) {
	for status, want := range map[string]string{
		"Up 3 minutes":               stateRunning,
		"Up 2 seconds (Paused)":      statePaused,
		"Exited (137) 2 minutes ago": stateStopped,
		"Exited (0) 1 hour ago":      stateStopped,
		"Created":                    stateCreated,
		"Paused":                     statePaused,
		"running":                    stateRunning,
		"stopped":                    stateStopped,
		"unreadable":                 "unreadable",
	} {
		if got := runtimeState(status); got != want {
			t.Errorf("%q reads back as %q, want %q", status, got, want)
		}
	}
	rt := &fakeRuntime{list: []string{"brig-a Exited (137) 2 minutes ago"}}
	if rb := rt.killer(nil).kill("brig-a"); !rb.Confirmed || rb.State != stateStopped {
		t.Errorf("a kill of a sandbox listed as exited read back %+v, want confirmed and stopped", rb)
	}
	rt = &fakeRuntime{list: []string{"brig-a Up 3 minutes"}}
	if rb := rt.killer(nil).kill("brig-a"); rb.Confirmed || rb.State != stateRunning {
		t.Errorf("a kill of a sandbox listed as up read back %+v, want unconfirmed and running", rb)
	}
}

// A sandbox gone from the list after the stop is stopped.
func TestAKillIsConfirmedWhenTheSandboxIsGone(t *testing.T) {
	rt := &fakeRuntime{list: []string{"brig-b running"}}
	rb := rt.killer(nil).kill("brig-a")
	if !rb.Confirmed || rb.State != stateAbsent {
		t.Errorf("read-back %+v, want confirmed and absent", rb)
	}
}

// fakeBroker is a credential broker's control socket.
type fakeBroker struct {
	revokeErr error
	listed    []string
	listErr   error
	asked     []injector.RevokeRequest
	read      int
}

func (f *fakeBroker) Revoke(id string, r injector.RevokeRequest) (injector.RevokeResponse, error) {
	f.asked = append(f.asked, r)
	return injector.RevokeResponse{}, f.revokeErr
}

func (f *fakeBroker) Revocations() ([]injector.Revocation, error) {
	f.read++
	var out []injector.Revocation
	for _, id := range f.listed {
		out = append(out, injector.Revocation{ID: id})
	}
	return out, f.listErr
}

// A revoke the broker accepted but whose status does not list the sandbox as
// revoked, or whose status cannot be read, is not confirmed.
func TestARevokeIsNotConfirmedWithoutTheStatusReadBack(t *testing.T) {
	for name, b := range map[string]*fakeBroker{
		"not listed":           {listed: []string{"brig-b"}},
		"the status fails":     {listErr: errors.New("connection refused")},
		"the revoke is denied": {revokeErr: &injector.RefusedError{Status: http.StatusForbidden, Message: "denied"}},
	} {
		t.Run(name, func(t *testing.T) {
			if rb := revokeCredentials(b, "brig-a", "alice"); rb.Confirmed {
				t.Errorf("read-back %+v confirmed", rb)
			}
		})
	}
}

// A broker with no revoke route fails the command, saying so, and nothing
// weaker is tried in its place.
func TestARevokeWithNoBrokerRouteFails(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		b := &fakeBroker{revokeErr: &injector.RefusedError{Status: status}, listed: []string{"brig-a"}}
		rb := revokeCredentials(b, "brig-a", "alice")
		if rb.Confirmed || !strings.Contains(rb.Detail, "no revoke route") {
			t.Errorf("%d: read-back %+v, want a failure naming the missing route", status, rb)
		}
		if b.read != 0 || len(b.asked) != 1 {
			t.Errorf("%d: %d revokes and %d status reads, want one revoke and nothing else", status, len(b.asked), b.read)
		}
	}
}

// A revoke is confirmed when the broker's status lists the sandbox, and the
// broker records who issued it.
func TestARevokeIsConfirmedByTheStatus(t *testing.T) {
	b := &fakeBroker{listed: []string{"brig-a"}}
	rb := revokeCredentials(b, "brig-a", "alice@example.com")
	if !rb.Confirmed || rb.State != stateRevoked {
		t.Errorf("read-back %+v, want confirmed revoked", rb)
	}
	if len(b.asked) != 1 || b.asked[0].By != "alice@example.com" {
		t.Errorf("revoke requests %+v, want one by the issuer", b.asked)
	}
}

// A deployment's revoke ends with the sandbox's current boot. A lasting one
// would refuse credentials to the next sandbox of the same name, which may be
// another deployment's.
func TestARevokeIsForTheCurrentBootOnly(t *testing.T) {
	b := &fakeBroker{listed: []string{"brig-a"}}
	revokeCredentials(b, "brig-a", "alice@example.com")
	if len(b.asked) != 1 || b.asked[0].Scope != injector.ScopeBoot {
		t.Fatalf("revoke requests %+v, want one scoped to the boot", b.asked)
	}
}

// A broker too old to take a boot-scoped revoke answers 400 and records
// nothing. The command fails; the agent never falls back to a lasting revoke.
func TestARevokeAnOlderBrokerCannotScopeFails(t *testing.T) {
	b := &fakeBroker{revokeErr: &injector.RefusedError{Status: http.StatusBadRequest}, listed: []string{"brig-a"}}
	rb := revokeCredentials(b, "brig-a", "alice")
	if rb.Confirmed || !strings.Contains(rb.Detail, "for one boot") {
		t.Fatalf("read-back %+v, want a failure naming the boot scope", rb)
	}
	if len(b.asked) != 1 || b.read != 0 {
		t.Fatalf("%d revokes and %d status reads, want one scoped revoke and no fallback", len(b.asked), b.read)
	}
}

// A paused sandbox reads as running and lists as paused. A kill of one is
// confirmed only once it is gone, never while it still reads paused.
func TestAKillOfAPausedSandboxIsNotConfirmedUntilItIsGone(t *testing.T) {
	for _, running := range []bool{true, false} {
		rt := &fakeRuntime{list: []string{"brig-a paused"}, running: running}
		rb := rt.killer(nil).kill("brig-a")
		if rb.Confirmed || rb.State != statePaused {
			t.Errorf("running %v: read-back %+v, want unconfirmed and paused", running, rb)
		}
	}
	rt := &fakeRuntime{}
	if rb := rt.killer(nil).kill("brig-a"); !rb.Confirmed || rb.State != stateAbsent {
		t.Errorf("read-back %+v, want confirmed once gone", rb)
	}
}
