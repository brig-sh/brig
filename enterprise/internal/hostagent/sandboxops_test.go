// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// opsRuntime is a brig runtime of the given kind that records each stop and
// remove and lists no sandbox, or, with keeps set, goes on listing that one in
// the state listed, as a runtime that refused the op does. The embedded
// interface is nil: a stop or a remove that asks for more than this panics.
type opsRuntime struct {
	brigruntime.Runtime
	kind          string
	keeps, listed string
	refusal       error // what a stop and a remove return
	acted         []string
}

func (r *opsRuntime) Kind() string { return r.kind }

// Bin is asked by the managed agent as it starts, to know which runtime it is.
func (r *opsRuntime) Bin() string { return r.kind }

// LogsHint is what a stop that failed asks for, to name in its error.
func (r *opsRuntime) LogsHint(string) string { return "the log" }

func (r *opsRuntime) List() ([]brigruntime.Instance, error) {
	if r.keeps == "" {
		return nil, nil
	}
	return []brigruntime.Instance{{Name: r.keeps, State: r.listed}}, nil
}

func (r *opsRuntime) Running(name string) (bool, error) {
	return name == r.keeps && r.listed == stateRunning, nil
}

func (r *opsRuntime) Stop(name string) error {
	r.acted = append(r.acted, "stop "+name)
	return r.refusal
}

func (r *opsRuntime) Remove(name string) error {
	r.acted = append(r.acted, "remove "+name)
	return r.refusal
}

// A sandbox the runtime still lists after the op is not confirmed, whether the
// runtime said that it refused or claimed success. For a remove, a sandbox
// that is listed as stopped is still there.
func TestSandboxOpsDoNotConfirmASandboxStillListed(t *testing.T) {
	for _, c := range []struct {
		name, op, listed string
		refusal          error
		state, detail    string
	}{
		{"stop refused", "stop", "running", errors.New("no such permission"), stateRunning, "still running after the stop: "},
		{"stop claimed", "stop", "running", nil, stateRunning, "still running after the stop"},
		{"stop left it paused", "stop", "paused", nil, statePaused, "does not read back as stopped"},
		{"remove refused", "remove", "running", errors.New("no such permission"), stateRunning, "still there after the remove: no such permission"},
		{"remove claimed", "remove", "running", nil, stateRunning, "still there after the remove"},
		{"remove only stopped it", "remove", "stopped", nil, stateStopped, "still there after the remove"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BRIG_STATE_DIR", t.TempDir())
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			rt := &opsRuntime{kind: "hull", keeps: managedSandbox, listed: c.listed, refusal: c.refusal}
			o := sandboxOps{rt: rt, logf: t.Logf}
			act := o.stop
			if c.op == "remove" {
				act = o.remove
			}
			rb := act(managedSandbox, nil)
			if rb.Confirmed || rb.State != c.state || !strings.Contains(rb.Detail, c.detail) {
				t.Errorf("read-back %+v, want unconfirmed, %s, with %q", rb, c.state, c.detail)
			}
			if !slices.Contains(rt.acted, c.op+" "+managedSandbox) {
				t.Errorf("the runtime was asked to %q, want the %s", rt.acted, c.op)
			}
		})
	}
}

// A sandbox the session index records on another runtime is not in the list
// of the agent's runtime, which reads as gone. The stop and the remove of it
// are answered unconfirmed with the refusal, and nothing is acted on: not the
// runtime, and not the session index.
func TestSandboxOpsRefuseASandboxOfAnotherRuntime(t *testing.T) {
	for _, op := range []string{"stop", "remove"} {
		t.Run(op, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", state)
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			index := filepath.Join(state, "sessions.json")
			before := []byte(`{"ubuntu@build-1":{"home":"/nowhere","sandbox":"` + managedSandbox + `","runtime":"nerdctl"}}`)
			if err := os.WriteFile(index, before, 0o600); err != nil {
				t.Fatal(err)
			}
			rt := &opsRuntime{kind: "hull"}
			o := sandboxOps{rt: rt, logf: t.Logf}
			act := o.stop
			if op == "remove" {
				act = o.remove
			}
			rb := act(managedSandbox, nil)
			if rb.Confirmed || !strings.Contains(rb.Detail, "was booted on nerdctl, which brig no longer drives") {
				t.Errorf("read-back %+v, want unconfirmed with the refusal", rb)
			}
			if len(rt.acted) != 0 {
				t.Errorf("the runtime was asked to %q", rt.acted)
			}
			after, err := os.ReadFile(index)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Errorf("the session index was rewritten: %s", after)
			}
		})
	}
}

// A sandbox recorded on the agent's runtime kind in another containerd
// namespace, or at another address, is not in the agent's list either. Its
// stop and remove are answered unconfirmed and nothing is acted on. One
// recorded in the agent's own place is acted on.
func TestSandboxOpsRefuseASandboxOfAnotherPlace(t *testing.T) {
	// Only hull on Linux keeps its sandboxes in containerd.
	if goruntime.GOOS != "linux" {
		t.Skip("hull keeps no sandbox in containerd on " + goruntime.GOOS)
	}
	for _, c := range []struct {
		name, place string
		acts        bool
	}{
		{"another namespace", "brig", false},
		{"another address", "default at /run/other/containerd.sock", false},
		{"the agent's place", "default", true},
	} {
		for _, op := range []string{"stop", "remove"} {
			t.Run(c.name+"/"+op, func(t *testing.T) {
				state := t.TempDir()
				t.Setenv("BRIG_STATE_DIR", state)
				t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
				t.Setenv("CONTAINERD_NAMESPACE", "")
				t.Setenv("CONTAINERD_ADDRESS", "")
				index := filepath.Join(state, "sessions.json")
				before := []byte(`{"ubuntu@build-1":{"home":"/nowhere","sandbox":"` + managedSandbox +
					`","runtime":"hull","place":"` + c.place + `"}}`)
				if err := os.WriteFile(index, before, 0o600); err != nil {
					t.Fatal(err)
				}
				rt := &opsRuntime{kind: "hull"}
				o := sandboxOps{rt: rt, logf: t.Logf}
				act := o.stop
				if op == "remove" {
					act = o.remove
				}
				rb := act(managedSandbox, nil)
				if c.acts {
					if !rb.Confirmed || len(rt.acted) == 0 {
						t.Errorf("read-back %+v after %q, want the %s run and confirmed", rb, rt.acted, op)
					}
					return
				}
				if rb.Confirmed || !strings.Contains(rb.Detail, "another containerd namespace or address") {
					t.Errorf("read-back %+v, want unconfirmed with the refusal", rb)
				}
				if len(rt.acted) != 0 {
					t.Errorf("the runtime was asked to %q", rt.acted)
				}
				after, err := os.ReadFile(index)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(after, before) {
					t.Errorf("the session index was rewritten: %s", after)
				}
			})
		}
	}
}

// A managed stop or remove does not end the boot, as a kill does not: a mark
// would let the next run lift a revocation the deployment made for that boot,
// on a home the contained guest could write to. The mark of an earlier boot
// is left as it was, and none is made where there was none.
func TestAManagedStopOrRemoveDoesNotEndTheBoot(t *testing.T) {
	marked := []byte(`{"` + managedSandbox + `":{"at":"2026-01-01T00:00:00Z","boot":"2025-12-31T00:00:00Z"}}`)
	for _, op := range []string{"stop", "remove"} {
		for name, before := range map[string][]byte{"no mark": nil, "an earlier mark": marked} {
			t.Run(op+"/"+name, func(t *testing.T) {
				state := t.TempDir()
				t.Setenv("BRIG_STATE_DIR", state)
				t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
				boots := []byte(`{"` + managedSandbox + `":{"bootedAt":"2026-01-02T03:04:05Z"}}`)
				if err := os.WriteFile(filepath.Join(state, "boots.json"), boots, 0o600); err != nil {
					t.Fatal(err)
				}
				ended := filepath.Join(state, "ended.json")
				if before != nil {
					if err := os.WriteFile(ended, before, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				rt := &opsRuntime{kind: "hull"}
				o := sandboxOps{rt: rt, logf: t.Logf}
				act := o.stop
				if op == "remove" {
					act = o.remove
				}
				if rb := act(managedSandbox, nil); !rb.Confirmed || !slices.Contains(rt.acted, op+" "+managedSandbox) {
					t.Fatalf("read-back %+v after %q, want the %s run and confirmed", rb, rt.acted, op)
				}
				after, err := os.ReadFile(ended)
				if before == nil {
					if !errors.Is(err, os.ErrNotExist) {
						t.Errorf("a managed %s wrote ended.json: %s, %v", op, after, err)
					}
					return
				}
				if err != nil || !bytes.Equal(after, before) {
					t.Errorf("a managed %s changed ended.json to %s, %v", op, after, err)
				}
			})
		}
	}
}

// existsRuntime is an opsRuntime that can also say whether one sandbox
// exists, as hull can.
type existsRuntime struct {
	opsRuntime
	exists    bool
	existsErr error
}

func (r *existsRuntime) Exists(string) (bool, error) { return r.exists, r.existsErr }

// hull's list can leave a stopped sandbox out. After a remove that failed, a
// sandbox missing from the list confirms only when the runtime says that it
// does not exist; else the answer carries the remove's error, cleaned.
func TestAFailedRemoveIsConfirmedOnlyWhenTheSandboxDoesNotExist(t *testing.T) {
	refusal := errors.New("could not detach it\x1b[31m\nmore")
	for _, c := range []struct {
		name      string
		refusal   error
		exists    bool
		existsErr error
		confirmed bool
		detail    string
	}{
		{"still there", refusal, true, nil, false, "still there after the remove: could not detach it"},
		{"cannot say", refusal, false, errors.New("no answer"), false, "could not be read back: could not detach it"},
		{"never there", refusal, false, nil, true, "a guest home Brig made for it, if any, was not deleted"},
		{"remove worked", nil, false, errors.New("no answer"), true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BRIG_STATE_DIR", t.TempDir())
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			rt := &existsRuntime{opsRuntime: opsRuntime{kind: "hull", refusal: c.refusal}, exists: c.exists, existsErr: c.existsErr}
			rb := sandboxOps{rt: rt, logf: t.Logf}.remove(managedSandbox, nil)
			state := stateUnknown
			if c.confirmed {
				state = stateAbsent
			}
			if rb.Confirmed != c.confirmed || rb.State != state || !strings.Contains(rb.Detail, c.detail) {
				t.Errorf("read-back %+v, want confirmed %v, %s, with %q", rb, c.confirmed, state, c.detail)
			}
			if strings.ContainsAny(rb.Detail, "\x1b\n") {
				t.Errorf("the detail %q carries control characters", rb.Detail)
			}
		})
	}
}

// A remove whose guest home could not be deleted is confirmed, since the
// sandbox is gone, and its detail says that the home is still on the host.
// The home here is one brig refuses to delete, as it is outside brig's homes
// directory: a permission error would not stop a test run as root.
func TestAConfirmedRemoveSaysThatTheGuestHomeIsLeft(t *testing.T) {
	state, home := t.TempDir(), t.TempDir()
	t.Setenv("BRIG_STATE_DIR", state)
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	index := []byte(`{"ubuntu@build-1":{"home":"` + home + `","sandbox":"` + managedSandbox + `","ephemeral":true,"runtime":"hull"}}`)
	if err := os.WriteFile(filepath.Join(state, "sessions.json"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	rb := sandboxOps{rt: &opsRuntime{kind: "hull"}, logf: t.Logf}.remove(managedSandbox, nil)
	want := "the sandbox was removed, but its guest home could not be deleted and stays on the host until the next run of that session"
	if !rb.Confirmed || rb.State != stateAbsent || rb.Detail != want {
		t.Errorf("read-back %+v, want confirmed, absent, with %q", rb, want)
	}
	if _, err := os.Stat(home); err != nil {
		t.Errorf("the home this case is about is gone: %v", err)
	}
}

// A managed remove deletes the guest home the agent kept for the sandbox,
// which brig itself never does, once the sandbox is gone: also when the
// runtime's remove failed because it was gone already. A home of a sandbox
// that is still there stays, and so does what a link in the home names.
func TestAManagedRemoveDeletesTheAgentsGuestHome(t *testing.T) {
	refusal := errors.New("busy")
	for _, c := range []struct {
		name    string
		refusal error
		exists  bool
		detail  string
	}{
		{name: "removed"},
		{name: "gone already", refusal: refusal, detail: "its guest home was deleted, but the runtime's remove failed: busy"},
		{name: "still there", refusal: refusal, exists: true, detail: "still there after the remove"},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", state)
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			homes := newSandboxHomes(state, managedConnector)
			outside := t.TempDir()
			for _, name := range []string{managedSandbox, "brig-ubuntu-build-2"} {
				if err := homes.fresh(name); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(homes.path(name), "link")); err != nil {
					t.Fatal(err)
				}
			}
			rt := &existsRuntime{opsRuntime: opsRuntime{kind: "hull", refusal: c.refusal}, exists: c.exists}
			rb := sandboxOps{rt: rt, logf: t.Logf, homes: homes}.remove(managedSandbox, nil)
			if rb.Confirmed == c.exists || !strings.Contains(rb.Detail, c.detail) || (c.detail == "" && rb.Detail != "") {
				t.Errorf("read-back %+v, want confirmed %v with %q", rb, !c.exists, c.detail)
			}
			if _, err := os.Lstat(homes.path(managedSandbox)); (err == nil) != c.exists {
				t.Errorf("the guest home: %v, want it there %v", err, c.exists)
			}
			for _, kept := range []string{outside, homes.path("brig-ubuntu-build-2")} {
				if _, err := os.Stat(kept); err != nil {
					t.Errorf("the remove took %s: %v", kept, err)
				}
			}
		})
	}
}

// A managed remove that failed and left the sandbox running leaves it this
// deployment's, so a kill of it after that is run, not refused as
// unknown_sandbox.
func TestAKillAfterAFailedManagedRemoveIsRun(t *testing.T) {
	m := newManagedCmdEnv(t)
	t.Setenv("BRIG_STATE_DIR", m.stateDir)
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	boots := []byte(`{"` + managedSandbox + `":{"bootedAt":"` + testBoot.Format(time.RFC3339Nano) + `"}}`)
	if err := os.WriteFile(filepath.Join(m.stateDir, "boots.json"), boots, 0o600); err != nil {
		t.Fatal(err)
	}
	journal(t, m.stateDir, managedSandbox, m.deployment)
	rt := &opsRuntime{kind: "hull", keeps: managedSandbox, listed: stateRunning, refusal: errors.New("busy")}
	m.cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
	m.cfg.boots, m.cfg.contain.boot = bootRecords, nil
	// The agent's own remove, through wrap, in place of the recorder.
	m.cfg.contain.remove = nil
	var kills atomic.Int32
	m.cfg.contain.kill = func(string) readBack { kills.Add(1); return readBack{State: stateStopped, Confirmed: true} }

	remove, _ := m.managedCommand(cid("c1"), hoststmt.ManagedRemove)
	m.deliver(remove)
	stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox})
	done, cancel := m.start(t)
	ok := waitFor(t, func() bool { return len(m.results()) == 1 })
	if ok {
		m.deliver(delivered("k1", stmt, m.signer.Sign(stmt)))
		ok = waitFor(t, func() bool { return len(m.results()) == 2 })
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("results = %+v, want the remove and the kill answered\n%s", m.results(), m.out)
	}
	if r := m.results()[0]; r.id != cid("c1") || r.payload.Confirmed || !strings.Contains(r.payload.Detail, "still there after the remove") {
		t.Errorf("the remove was answered %s, want unconfirmed", r.raw)
	}
	if r := m.results()[1]; kills.Load() != 1 || !r.payload.Confirmed || r.payload.Result.Refused != "" {
		t.Errorf("%d kills ran, answered %s, want one, confirmed", kills.Load(), r.raw)
	}
}

func shortLockWait(t *testing.T) {
	t.Helper()
	old := lockWait
	lockWait = 100 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
}

// The runtime does not list a sandbox that is still booting. A remove that
// gave up waiting for the boot must not take that for one that is gone, and it
// has stopped the sandbox by then.
func TestSandboxOpsDoNotConfirmARemoveThatGaveUpWaiting(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	shortLockWait(t)
	free, err := (&wrap.Config{VMName: managedSandbox, Runtime: &opsRuntime{kind: "hull"}}).LockForRemoval()
	if err != nil {
		t.Fatal(err)
	}
	defer free()

	rt := &opsRuntime{kind: "hull"}
	rb := sandboxOps{rt: rt, logf: t.Logf}.remove(managedSandbox, nil)
	if rb.Confirmed || rb.State != stateUnknown || !strings.Contains(rb.Detail, "not removed") {
		t.Errorf("read-back = %+v, want one that confirms nothing", rb)
	}
	if want := []string{"stop " + managedSandbox}; !slices.Equal(rt.acted, want) {
		t.Errorf("the runtime was asked for %q, want %q", rt.acted, want)
	}
	if rb := (sandboxOps{rt: rt, logf: t.Logf}).stop(managedSandbox, nil); !rb.Confirmed {
		t.Errorf("a stop waited for the lock: %+v", rb)
	}
}
