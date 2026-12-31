package wrap

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// keptRuntime is livenessRuntime whose removal fails, and which says whether
// the sandbox is still there afterwards.
type keptRuntime struct {
	livenessRuntime
	removeErr error
	exists    bool
	existsErr error
	asked     int
	// onRemove, when set, runs on each removal.
	onRemove func()
}

func (r *keptRuntime) Remove(string) error {
	r.removes++
	if r.onRemove != nil {
		r.onRemove()
	}
	return r.removeErr
}
func (r *keptRuntime) Exists(string) (bool, error) {
	r.asked++
	return r.exists, r.existsErr
}

// keptConfig is livenessKeptConfig on rt: a profile that keeps a path, so a
// case can have the running guest mount another directory.
func keptConfig(t *testing.T, rt *keptRuntime) *Config {
	t.Helper()
	c := livenessKeptConfig(t, &rt.livenessRuntime)
	c.Runtime = rt
	return c
}

// What `hull rm` on Linux says when it keeps an instance it could not detach
// from its CNI network.
const hullKeptIt = "hull rm brig-x: exit status 1: could not detach it from its network, so it is kept: " +
	"bridge: hook output; hull rm tries again, and hull rm --force removes it without the detach"

// A removal that fails and leaves the sandbox stops the run with the
// runtime's reason. Ignored, it reached the boot as "instance exists", which
// says neither why the name is taken nor what to do. The broker forgets the
// guest first, so the guest the runtime keeps holds no valid token.
func TestEnsureRunningStopsWhenTheRuntimeKeepsTheSandbox(t *testing.T) {
	for name, running := range map[string]bool{"restart": true, "stopped": false} {
		t.Run(name, func(t *testing.T) {
			rt := &keptRuntime{livenessRuntime: livenessRuntime{running: running}, removeErr: errors.New(hullKeptIt), exists: true}
			c := keptConfig(t, rt)
			// The running guest no longer mounts this workspace, so brig
			// restarts it.
			rt.workspace = t.TempDir()
			broker := &fakeBroker{}
			c.broker = broker

			err := c.EnsureRunning(creds.Set{})

			if err == nil {
				t.Fatal("a run went ahead over a sandbox the runtime kept")
			}
			if rt.boots != 0 {
				t.Errorf("booted %d times over a sandbox the runtime kept", rt.boots)
			}
			for _, want := range []string{c.VMName, "could not be removed", "so it is kept", "hull rm tries again"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not say %q: %v", want, err)
				}
			}
			if !slices.Contains(broker.forgotten, c.VMName) {
				t.Errorf("forgotten %v, want the kept guest removed from the broker", broker.forgotten)
			}
			if len(broker.registered) != 0 {
				t.Errorf("a run that never booted registered %+v", broker.registered)
			}
		})
	}
}

// A removal fails on every first boot, since nothing holds the name. That is
// no reason to stop, and the boot goes ahead.
func TestEnsureRunningBootsWhenNothingHeldTheName(t *testing.T) {
	rt := &keptRuntime{removeErr: errors.New("hull rm brig-x: exit status 1: instance not found: brig-x")}
	c := keptConfig(t, rt)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.asked != 1 {
		t.Errorf("asked whether the sandbox is there %d times, want once", rt.asked)
	}
	if rt.boots != 1 {
		t.Errorf("booted %d times, want once", rt.boots)
	}
}

// A runtime that cannot say whether the sandbox is there leaves the boot to
// go ahead as it did before: the runtime refuses a name that is taken, so
// the boot cannot take it from a second sandbox.
func TestEnsureRunningBootsWhenTheRuntimeCannotSayWhatItKept(t *testing.T) {
	rt := &keptRuntime{removeErr: errors.New(hullKeptIt), existsErr: errors.New("cannot connect to containerd")}
	c := keptConfig(t, rt)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 1 {
		t.Errorf("booted %d times, want once", rt.boots)
	}
}

// A removal that succeeds needs no second question.
func TestEnsureRunningAsksNothingMoreAfterARemoval(t *testing.T) {
	rt := &keptRuntime{}
	c := keptConfig(t, rt)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.asked != 0 {
		t.Errorf("asked whether the sandbox is there %d times after a removal that worked", rt.asked)
	}
	if rt.boots != 1 {
		t.Errorf("booted %d times, want once", rt.boots)
	}
}

// oldBoot records a boot of name from before this run, as boots.json holds
// it until the next boot is recorded.
func oldBoot(t *testing.T, name string) BootRecord {
	t.Helper()
	rec := BootRecord{BootedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Image: BootImage{Ref: "old-image"},
		Policies: []BootPolicy{}}
	if err := writeIndex(bootRecordName, map[string]BootRecord{name: rec}); err != nil {
		t.Fatal(err)
	}
	return rec
}

// endedByAPerson records that brig stopped or removed name because a person
// asked, as brig stop and brig rm do, for the boot boots.json holds now.
func endedByAPerson(t *testing.T, name string) {
	t.Helper()
	if err := MarkBootEnded(name); err != nil {
		t.Fatal(err)
	}
}

// A fresh boot of a name, after brig stopped or removed the sandbox because
// a person asked, ends the boot a scoped revocation was for, so it lifts
// that revocation, with or without a route: a later sandbox of the same name
// is not the contained one. The record of the old boot is dropped first, so
// nothing that reads boots.json during the boot, the lift included, takes
// the old boot for the current one. A restart brig makes on its own is not
// such a boot: see TestARestartBrigMakesOnItsOwnKeepsTheBootRevocation. Nor
// is a guest that stopped itself: see
// TestAGuestThatStoppedItselfKeepsItsBootRevocation.
func TestAFreshBootLiftsTheBootRevocationAndDropsTheOldBootRecord(t *testing.T) {
	for name, rt := range map[string]*keptRuntime{
		"removed": {},
		"gone":    {removeErr: errors.New("hull rm brig-x: exit status 1: instance not found: brig-x")},
	} {
		t.Run(name, func(t *testing.T) {
			c := keptConfig(t, rt)
			errOut := &bytes.Buffer{}
			c.Err = errOut
			oldBoot(t, c.VMName)
			broker := &fakeBroker{bootRevoked: map[string]injector.Revocation{
				c.VMName: {ID: c.VMName, At: time.Now().Add(-time.Minute), Scope: injector.ScopeBoot}}}
			endedByAPerson(t, c.VMName)
			var recordAtLift []BootRecord
			broker.onBootLift = func(id string) {
				if rec, ok := BootRecords()[id]; ok {
					recordAtLift = append(recordAtLift, rec)
				}
			}
			c.broker = broker
			var recordAtBoot []BootRecord
			rt.onRun = func() {
				if rec, ok := BootRecords()[c.VMName]; ok {
					recordAtBoot = append(recordAtBoot, rec)
				}
			}

			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if rt.boots != 1 {
				t.Fatalf("booted %d times, want once", rt.boots)
			}
			if len(recordAtBoot) != 0 {
				t.Errorf("the old boot was still recorded when the new one started: %+v", recordAtBoot)
			}
			if !slices.Equal(broker.bootLifts, []string{c.VMName}) {
				t.Errorf("boot lifts %v, want [%s]", broker.bootLifts, c.VMName)
			}
			if len(recordAtLift) != 0 {
				t.Errorf("the old boot was still recorded when the revocation was lifted: %+v", recordAtLift)
			}
			if rec := BootRecords()[c.VMName]; rec.Image.Ref == "old-image" {
				t.Errorf("the record of the old boot survived the fresh boot: %+v", rec)
			}
			if _, held := broker.bootRevoked[c.VMName]; held {
				t.Error("the fresh boot left the revocation of the boot before it")
			}
			if !strings.Contains(errOut.String(), "revocation of "+c.VMName+" for its earlier boot is lifted") {
				t.Errorf("the run did not say it lifted the revocation:\n%s", errOut.String())
			}
		})
	}
}

// revokedForBoot is a fakeBroker that holds a revocation of name scoped to
// the boot recorded before this run.
func revokedForBoot(name string) *fakeBroker {
	return &fakeBroker{bootRevoked: map[string]injector.Revocation{
		name: {ID: name, At: time.Now().Add(-time.Minute), By: "deployment", Reason: "contained",
			Scope: injector.ScopeBoot}}}
}

// A restart brig makes on its own, of a guest that was up when the run began,
// does not end the boot a scoped revocation was for: the guest can stop
// answering, or stop mounting its workspace, and a restart that lifted the
// revocation would hand it fresh tokens on the next exec although nobody
// asked for a new boot. A run with nothing to register restarts it, says it
// stays revoked, and lifts nothing. The old boot's record goes all the same,
// since its guest is gone.
func TestARestartBrigMakesOnItsOwnKeepsTheBootRevocation(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T) (*Config, *livenessRuntime){
		"not answering": func(t *testing.T) (*Config, *livenessRuntime) {
			c, rt := deadGuestConfig(t, true)
			return c, rt.livenessRuntime
		},
		"stale share": func(t *testing.T) (*Config, *livenessRuntime) {
			rt := &livenessRuntime{running: true}
			c := livenessKeptConfig(t, rt)
			// The running guest no longer mounts this persist directory.
			rt.workspace = t.TempDir()
			return c, rt
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, rt := setup(t)
			errOut := &bytes.Buffer{}
			c.Err, c.Verbosity = errOut, Normal
			oldBoot(t, c.VMName)
			broker := revokedForBoot(c.VMName)
			c.broker = broker
			// Even with a mark of a stop of this boot, which a stop that did
			// not take could leave.
			endedByAPerson(t, c.VMName)

			_ = c.EnsureRunning(creds.Set{})

			if rt.stops != 1 || rt.boots != 1 {
				t.Fatalf("stopped %d and booted %d times, want the restart this case is about", rt.stops, rt.boots)
			}
			if len(broker.bootLifts) != 0 {
				t.Errorf("a restart brig made on its own lifted %v", broker.bootLifts)
			}
			if _, held := broker.bootRevoked[c.VMName]; !held {
				t.Error("the revocation of the restarted boot was lifted")
			}
			if !strings.Contains(errOut.String(), "sandbox "+c.VMName+" stays revoked for its earlier boot") {
				t.Errorf("the run did not say the sandbox stays revoked:\n%s", errOut.String())
			}
			if rec := BootRecords()[c.VMName]; rec.Image.Ref == "old-image" {
				t.Errorf("the record of the stopped guest's boot survived the restart: %+v", rec)
			}
		})
	}
}

// A guest revoked for its boot, with a server to register, is not restarted
// at all: the broker would refuse the registration after the restart, and the
// run after that would find the old guest gone and lift the revocation. The
// guest and its boot record are left alone, run after run, until the person
// stops it, and the run after the stop lifts the revocation.
func TestARevokedGuestWithAServerIsNotRestartedUntilItIsStopped(t *testing.T) {
	p, home := mcpSession(t, nofireMCP)
	if err := writeSessionIndex(map[string]sessionEntry{"claude-code": {Home: home, Sandbox: "brig-claude-code"}}); err != nil {
		t.Fatal(err)
	}
	if err := runtime.RecordBootedNet("brig-claude-code", NetIsolated.RuntimeNet()); err != nil {
		t.Fatal(err)
	}
	// A profile that keeps a path, so the guest has a share to go stale.
	p.Volumes = keptVolumes()
	// Up, and no longer mounting this directory, so brig would restart it.
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{running: true, workspace: t.TempDir()}}
	// The boot after the stop mounts the kept path, which a guestFake answers.
	rt.guest = newGuestFake()
	rt.guest.sharePersist(".state/kept")
	broker := revokedForBoot("brig-claude-code")
	old := oldBoot(t, "brig-claude-code")
	load := func() *Config {
		c := loadMCP(t, p, Options{Workspace: home}, rt)
		c.broker = broker
		return c
	}
	for run := 1; run <= 2; run++ {
		err := load().EnsureRunning(creds.Set{})
		if err == nil {
			t.Fatalf("run %d of a revoked guest went ahead", run)
		}
		for _, want := range []string{"sandbox brig-claude-code: its broker access was revoked", "(contained) for this boot",
			"so brig does not restart it",
			"brig stop", "brig broker reinstate brig-claude-code"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("run %d: the refusal does not say %q: %v", run, want, err)
			}
		}
		if rt.stops != 0 || rt.removes != 0 || rt.boots != 0 || len(broker.bootLifts) != 0 {
			t.Fatalf("run %d: stopped %d, removed %d, booted %d, lifted %v; want the guest left alone",
				run, rt.stops, rt.removes, rt.boots, broker.bootLifts)
		}
		if rec, ok := BootRecords()["brig-claude-code"]; !ok || !rec.BootedAt.Equal(old.BootedAt) {
			t.Fatalf("run %d: the revoked boot's record is %+v, %v", run, rec, ok)
		}
	}

	if err := load().Stop(); err != nil {
		t.Fatal(err)
	}
	rt.running, rt.workspace = false, home
	if err := load().EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("the run after a stop: %v", err)
	}
	if !slices.Equal(broker.bootLifts, []string{"brig-claude-code"}) || rt.boots != 1 {
		t.Errorf("after a stop, lifted %v and booted %d times, want one lift and one boot", broker.bootLifts, rt.boots)
	}
	if _, held := broker.bootRevoked["brig-claude-code"]; held {
		t.Error("the run after a stop left the revocation in place")
	}
}

// The lift is bounded by when the run saw the old guest gone. A revocation
// the broker records after that is for a boot another run made of the same
// name since, and the lift leaves it.
func TestTheBootLiftLeavesARevocationRecordedAfterTheOldGuestWasSeenGone(t *testing.T) {
	rt := &keptRuntime{}
	c := keptConfig(t, rt)
	broker := &fakeBroker{}
	c.broker = broker
	endedByAPerson(t, c.VMName)
	rt.onRemove = func() {
		// Another run boots the name, and that boot is revoked.
		broker.bootRevoked = map[string]injector.Revocation{c.VMName: {ID: c.VMName,
			At: time.Now().Add(time.Microsecond), Scope: injector.ScopeBoot}}
	}

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(broker.bootLifts) != 1 {
		t.Fatalf("lifts %v, want the one this case is about", broker.bootLifts)
	}
	if _, held := broker.bootRevoked[c.VMName]; !held {
		t.Errorf("the lift, bounded at %v, removed a revocation recorded after the old guest was seen gone",
			broker.bootLiftTimes[0])
	}
}

// A run that verification refuses boots nothing, so it ends no boot: it
// lifts nothing and keeps the old boot's record.
func TestAVerifyRefusalLiftsNothing(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	c := verifyConfig(t, "docker.io/library/ubuntu:24.04", verify.Require)
	c.Workspace = t.TempDir()
	c.Cwd = c.Workspace
	old := oldBoot(t, c.VMName)
	endedByAPerson(t, c.VMName)
	broker := revokedForBoot(c.VMName)
	c.broker = broker
	err := c.EnsureRunning(creds.Set{})
	var refused *VerifyRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v, want the verification refusal this case is about", err)
	}
	if len(broker.bootLifts) != 0 {
		t.Errorf("a refused run lifted %v", broker.bootLifts)
	}
	if rec, ok := BootRecords()[c.VMName]; !ok || !rec.BootedAt.Equal(old.BootedAt) {
		t.Errorf("a refused run changed the old boot's record to %+v, %v", rec, ok)
	}
}

// An exec into a running sandbox is the boot a scoped revocation was for,
// so it lifts nothing and keeps that boot's record.
func TestAnExecIntoTheRevokedBootLiftsNothing(t *testing.T) {
	rt := &keptRuntime{livenessRuntime: livenessRuntime{running: true}}
	c := keptConfig(t, rt)
	old := oldBoot(t, c.VMName)
	broker := &fakeBroker{}
	c.broker = broker

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 0 {
		t.Fatalf("a running sandbox was rebooted %d times", rt.boots)
	}
	if len(broker.bootLifts) != 0 {
		t.Errorf("an exec into the running boot lifted %v", broker.bootLifts)
	}
	if rec, ok := BootRecords()[c.VMName]; !ok || !rec.BootedAt.Equal(old.BootedAt) {
		t.Errorf("an exec changed the boot record to %+v, %v", rec, ok)
	}
}

// noExisterRuntime is livenessRuntime whose removal fails and which has no
// way to say whether the sandbox is still there.
type noExisterRuntime struct{ livenessRuntime }

func (r *noExisterRuntime) Remove(string) error {
	r.removes++
	return errors.New("hull rm brig-x: exit status 1")
}

// A runtime that cannot say whether the old guest is gone, or that keeps it,
// has not ended the boot a scoped revocation was for, so the run lifts
// nothing and leaves the boot record to the boot that replaces it.
func TestARuntimeThatCannotSayTheOldGuestIsGoneLiftsNothing(t *testing.T) {
	cases := map[string]func(t *testing.T) (*Config, *livenessRuntime){
		"cannot answer": func(t *testing.T) (*Config, *livenessRuntime) {
			rt := &keptRuntime{removeErr: errors.New(hullKeptIt), existsErr: errors.New("cannot connect to containerd")}
			return keptConfig(t, rt), &rt.livenessRuntime
		},
		"no way to ask": func(t *testing.T) (*Config, *livenessRuntime) {
			rt := &noExisterRuntime{}
			c := livenessConfig(t, &rt.livenessRuntime)
			c.Runtime = rt
			return c, &rt.livenessRuntime
		},
		"kept": func(t *testing.T) (*Config, *livenessRuntime) {
			rt := &keptRuntime{removeErr: errors.New(hullKeptIt), exists: true}
			return keptConfig(t, rt), &rt.livenessRuntime
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			c, rt := setup(t)
			old := oldBoot(t, c.VMName)
			endedByAPerson(t, c.VMName)
			broker := &fakeBroker{}
			c.broker = broker
			recordAtBoot := false
			rt.onRun = func() {
				rec, ok := BootRecords()[c.VMName]
				recordAtBoot = ok && rec.BootedAt.Equal(old.BootedAt)
			}

			err := c.EnsureRunning(creds.Set{})

			if len(broker.bootLifts) != 0 {
				t.Errorf("lifted %v without the runtime saying the old guest is gone", broker.bootLifts)
			}
			if name == "kept" {
				if err == nil {
					t.Fatal("a run went ahead over a sandbox the runtime kept")
				}
				if rec, ok := BootRecords()[c.VMName]; !ok || !rec.BootedAt.Equal(old.BootedAt) {
					t.Errorf("the record of the kept guest's boot was dropped: %+v, %v", rec, ok)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if rt.boots != 1 || !recordAtBoot {
				t.Errorf("booted %d times, with the old record kept until the boot: %v; want one boot that "+
					"replaces the record", rt.boots, recordAtBoot)
			}
		})
	}
}

// A guest that powered itself off, or that went without brig removing it,
// has not had its boot ended by a person: a contained guest can write into
// its home, which the next boot mounts again, and power itself off. The next
// run keeps the revocation, and says how to end the boot. A mark that brig
// ended an earlier boot of the name does not end this one either.
func TestAGuestThatStoppedItselfKeepsItsBootRevocation(t *testing.T) {
	for name, mark := range map[string]func(t *testing.T, name string){
		"stopped": func(*testing.T, string) {},
		"gone":    func(*testing.T, string) {},
		"an earlier boot's": func(t *testing.T, name string) {
			// brig stopped the boot before this one, whose record held
			// another time.
			if err := writeIndex(bootRecordName, map[string]BootRecord{name: {
				BootedAt: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)}}); err != nil {
				t.Fatal(err)
			}
			endedByAPerson(t, name)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rt := &keptRuntime{}
			if name == "gone" {
				rt.removeErr = errors.New("hull rm brig-x: exit status 1: instance not found: brig-x")
			}
			c := keptConfig(t, rt)
			errOut := &bytes.Buffer{}
			c.Err = errOut
			mark(t, c.VMName)
			oldBoot(t, c.VMName)
			broker := revokedForBoot(c.VMName)
			c.broker = broker
			// brig stop takes the ref brig ls shows, not the sandbox name.
			if err := writeSessionIndex(map[string]sessionEntry{"liveness": {Home: c.Workspace,
				Sandbox: c.VMName}}); err != nil {
				t.Fatal(err)
			}

			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if len(broker.bootLifts) != 0 {
				t.Errorf("a guest brig did not stop had its revocation lifted: %v", broker.bootLifts)
			}
			if _, held := broker.bootRevoked[c.VMName]; !held {
				t.Error("the revocation of a guest that stopped itself was lifted")
			}
			for _, want := range []string{"sandbox " + c.VMName + " stays revoked for its earlier boot",
				"brig stop liveness\n", "brig broker reinstate " + c.VMName} {
				if !strings.Contains(errOut.String(), want) {
					t.Errorf("the run does not say %q:\n%s", want, errOut.String())
				}
			}
		})
	}
}

// brig stop and brig rm end the boot because a person asked, so the run
// after either lifts the revocation for that boot. The guest here is already
// stopped, as one that stopped itself is: brig stop is how the person ends a
// boot that a run said had not ended.
func TestBrigStopOrRmThenARunLiftsTheBootRevocation(t *testing.T) {
	for name, end := range map[string]func(c *Config) error{
		"stop":                          func(c *Config) error { return c.Stop() },
		"rm":                            func(c *Config) error { return c.Remove() },
		"stop after a run that kept it": func(c *Config) error { return c.Stop() },
	} {
		t.Run(name, func(t *testing.T) {
			rt := &keptRuntime{}
			c := keptConfig(t, rt)
			oldBoot(t, c.VMName)
			broker := revokedForBoot(c.VMName)
			c.broker = broker
			if name == "stop after a run that kept it" {
				// The run before found the guest stopped by itself, kept
				// the revocation, and dropped the old boot's record.
				if err := c.EnsureRunning(creds.Set{}); err != nil {
					t.Fatal(err)
				}
				if len(broker.bootLifts) != 0 {
					t.Fatalf("the run before the stop lifted %v", broker.bootLifts)
				}
			}
			if err := end(c); err != nil {
				t.Fatal(err)
			}
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if len(broker.bootLifts) != 1 {
				t.Errorf("lifts %v, want one after brig %s", broker.bootLifts, name)
			}
			if _, held := broker.bootRevoked[c.VMName]; held {
				t.Errorf("the run after brig %s left the revocation in place", name)
			}
		})
	}
}

// A stop or a remove made for the deployment's host agent leaves no end mark,
// so the next run boots the home the contained guest could write to with the
// revocation still in place. The same stop and remove without KeepBoot, as
// brig stop and brig rm make them, still write the mark.
func TestAStopOrRemoveThatKeepsTheBootKeepsItsRevocation(t *testing.T) {
	for name, end := range map[string]func(c *Config) error{
		"stop":   (*Config).Stop,
		"remove": (*Config).Remove,
		"stop of one already down": func(c *Config) error {
			rt := c.Runtime
			defer func() { c.Runtime = rt }()
			c.Runtime = &stubRuntime{stopErr: errors.New("no such instance")}
			return c.Stop()
		},
	} {
		for _, keep := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/keep=%v", name, keep), func(t *testing.T) {
				c := keptConfig(t, &keptRuntime{})
				oldBoot(t, c.VMName)
				broker := revokedForBoot(c.VMName)
				c.broker = broker
				c.KeepBoot = keep
				if err := end(c); err != nil {
					t.Fatal(err)
				}
				if mark, ok := endedBoot(c.VMName); ok == keep {
					t.Errorf("the end mark is %+v, %v; want one only without KeepBoot", mark, ok)
				}
				// The next brig run is a person's, and never sets it.
				c.KeepBoot = false
				if err := c.EnsureRunning(creds.Set{}); err != nil {
					t.Fatal(err)
				}
				if _, held := broker.bootRevoked[c.VMName]; held != keep {
					t.Errorf("after the next run the revocation is held: %v, want %v", held, keep)
				}
			})
		}
	}
}

// The run reads the boot it replaces before it removes the old guest, and
// drops that boot's record only after the checks before its own boot. A run
// of the same name that booted and recorded its boot in between keeps its
// record: a host agent refuses to contain a sandbox it has no record for.
func TestAFreshBootKeepsTheRecordOfABootAnotherRunMadeMeanwhile(t *testing.T) {
	rt := &keptRuntime{}
	c := keptConfig(t, rt)
	oldBoot(t, c.VMName)
	c.broker = &fakeBroker{}
	other := BootRecord{BootedAt: time.Date(2026, 1, 2, 3, 9, 0, 0, time.UTC), Image: BootImage{Ref: "other-run"},
		Policies: []BootPolicy{}}
	rt.onRemove = func() {
		if err := writeIndex(bootRecordName, map[string]BootRecord{c.VMName: other}); err != nil {
			t.Fatal(err)
		}
	}
	var atBoot BootRecord
	rt.onRun = func() { atBoot = BootRecords()[c.VMName] }

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 1 {
		t.Fatalf("booted %d times, want once", rt.boots)
	}
	if !atBoot.BootedAt.Equal(other.BootedAt) || atBoot.Image.Ref != "other-run" {
		t.Errorf("at this run's boot the record is %+v, want the other run's record kept", atBoot)
	}
}

// The path the run above sends a person down, with a server to register: the
// run that finds the guest stopped by itself is refused by the broker and
// lifts nothing, and drops the old boot's record with the guest. brig stop of
// the sandbox, which is gone, records the end of a boot with no record, and
// the run after it lifts the revocation and boots.
func TestARevokedGuestThatStoppedItselfRunsAgainAfterBrigStop(t *testing.T) {
	p, home := mcpSession(t, nofireMCP)
	if err := writeSessionIndex(map[string]sessionEntry{"claude-code": {Home: home, Sandbox: "brig-claude-code"}}); err != nil {
		t.Fatal(err)
	}
	if err := runtime.RecordBootedNet("brig-claude-code", NetIsolated.RuntimeNet()); err != nil {
		t.Fatal(err)
	}
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	broker := revokedForBoot("brig-claude-code")
	oldBoot(t, "brig-claude-code")
	errOut := &bytes.Buffer{}
	load := func() *Config {
		c := loadMCP(t, p, Options{Workspace: home}, rt)
		c.broker = broker
		c.Err = errOut
		return c
	}

	err := load().EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "its broker access was revoked") {
		t.Fatalf("the run of a guest that stopped itself = %v, want the broker's refusal", err)
	}
	if len(broker.bootLifts) != 0 || rt.boots != 0 {
		t.Fatalf("lifted %v and booted %d times before brig stop", broker.bootLifts, rt.boots)
	}
	if !strings.Contains(errOut.String(), "brig stop claude-code\n") {
		t.Errorf("the run does not name the brig stop to run:\n%s", errOut.String())
	}
	if _, ok := BootRecords()["brig-claude-code"]; ok {
		t.Error("the record of the old boot stayed after its guest was removed")
	}

	if err := load().Stop(); err != nil {
		t.Fatal(err)
	}
	if err := load().EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("the run after brig stop: %v", err)
	}
	if !slices.Equal(broker.bootLifts, []string{"brig-claude-code"}) || rt.boots != 1 {
		t.Errorf("after brig stop, lifted %v and booted %d times, want one lift and one boot", broker.bootLifts, rt.boots)
	}
}

// listedRuntime is a runtime whose removal answers removeErr and which lists
// listed. It has no way to say whether one sandbox exists.
type listedRuntime struct {
	removingRuntime
	removeErr error
	listed    []runtime.Instance
	listErr   error
}

func (r *listedRuntime) Remove(string) error               { return r.removeErr }
func (r *listedRuntime) List() ([]runtime.Instance, error) { return r.listed, r.listErr }

// askedRuntime is a listedRuntime that can also say whether one sandbox
// exists.
type askedRuntime struct {
	listedRuntime
	exists    bool
	existsErr error
}

func (r *askedRuntime) Exists(string) (bool, error) { return r.exists, r.existsErr }

// A removal that failed and left the sandbox there keeps what brig recorded of
// it, so a host agent still knows the sandbox for its own and can kill it, and
// so does one after which the runtime cannot say. One that worked, or that
// failed for a sandbox the runtime says is gone, forgets it.
func TestAFailedRemoveKeepsTheRecordsOfASandboxThatStays(t *testing.T) {
	const name = "brig-claude-code"
	busy := errors.New("busy")
	here := []runtime.Instance{{Name: "brig-other"}, {Name: name, State: "running"}}
	others := here[:1]
	for _, tc := range []struct {
		name string
		rt   runtime.Runtime
		kept bool
	}{
		{"exists, though not listed", &askedRuntime{listedRuntime{removeErr: busy, listed: others}, true, nil}, true},
		{"cannot say, but listed", &askedRuntime{listedRuntime{removeErr: busy, listed: here}, false, busy}, true},
		{"no way to ask, but listed", &listedRuntime{removeErr: busy, listed: here}, true},
		{"gone", &askedRuntime{listedRuntime{removeErr: busy, listed: others}, false, nil}, false},
		{"no way to ask, and not listed", &listedRuntime{removeErr: busy, listed: others}, false},
		// The runtime failed the remove and cannot answer either, as in one
		// outage: the sandbox may still run, so what describes it stays.
		{"nothing can say", &askedRuntime{listedRuntime{removeErr: busy, listErr: busy}, false, busy}, true},
		{"no way to ask, and the list fails", &listedRuntime{removeErr: busy, listErr: busy}, true},
		{"removed", &askedRuntime{listedRuntime{listed: others}, false, nil}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			c := mustLoad(t, Options{Network: "isolated"})
			if c.VMName != name {
				t.Fatalf("the sandbox is %s, want %s", c.VMName, name)
			}
			bootHome(t, c)
			booted(c)
			old := oldBoot(t, name)
			if err := writeIndex(slugClaimIndexName, map[string]string{name: "claude-code"}); err != nil {
				t.Fatal(err)
			}
			c.Runtime = tc.rt
			if err := c.Remove(); (err == nil) != (tc.name == "removed") {
				t.Fatalf("Remove = %v", err)
			}
			rec, ok := BootRecords()[name]
			if ok != tc.kept || ok && !rec.BootedAt.Equal(old.BootedAt) {
				t.Errorf("boot record %+v, %v; want kept %v", rec, ok, tc.kept)
			}
			if got := WorkspaceOfSandbox(name); (got == c.Workspace) != tc.kept {
				t.Errorf("the session entry names %q, want kept %v", got, tc.kept)
			}
			if got := mustBootedNet(t, name); (got != "") != tc.kept {
				t.Errorf("the network record is %q, want kept %v", got, tc.kept)
			}
			if _, claimed := readSlugClaimIndex()[name]; claimed != tc.kept {
				t.Errorf("the slug claim is kept %v, want %v", claimed, tc.kept)
			}
		})
	}
}
