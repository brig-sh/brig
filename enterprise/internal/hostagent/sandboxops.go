// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"slices"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// lockWait bounds how long a create or a remove waits for a brig command that
// is booting or removing the same sandbox. Both hold actMu meanwhile, which
// holds up the creates, stops and removes of every other sandbox. A remove has
// stopped its sandbox before the wait, so only the removal is late, and the
// deployment can ask again. A var for tests.
var lockWait = 30 * time.Second

// sandboxOps runs a managed host's stop and remove the way brig stop and
// brig rm do for a sandbox name: through wrap.Config's Stop and Remove, so
// the session tokens are withdrawn and, for a remove, what brig keeps for the
// sandbox on the host goes with it. Unlike those commands, neither marks the
// boot ended: a mark would let the next run lift a revocation the deployment
// made for that boot, and a kill leaves none either. Each then reads the
// runtime back, and only the read-back confirms.
type sandboxOps struct {
	// rt is the runtime the agent found when it started, and rtErr why it
	// found none.
	rt    sandboxRuntime
	rtErr error
	logf  func(string, ...any)
	// homes are the guest homes the agent keeps for the sandboxes it created.
	// brig deletes only a home it chose itself, so remove deletes these.
	homes sandboxHomes
	// openStore replaces the secret store of a sandbox that load resolves, for
	// the tests. Nil leaves it brig's own.
	openStore func() (creds.SecretReader, error)
}

// config is the wrap.Config brig stop and brig rm would build for sandbox,
// with only what those two read: the name and the runtime. KeepBoot, which
// brig stop and brig rm never set, is the one difference. Its warnings go to
// the agent log. ok is false, with the read-back to answer, when there is
// no runtime to drive.
func (o sandboxOps) config(sandbox string) (cfg *wrap.Config, rb readBack, ok bool) {
	if o.rt == nil {
		return nil, noRuntime(o.rtErr), false
	}
	full, isFull := o.rt.(brigruntime.Runtime)
	if !isFull {
		return nil, readBack{State: stateUnknown, Detail: "the runtime found on this host cannot be driven to stop or remove a sandbox"}, false
	}
	return &wrap.Config{VMName: sandbox, Runtime: full, Err: logWriter(o.logf), NoTerminal: true, KeepBoot: true, LockWait: lockWait}, readBack{}, true
}

// stop stops the sandbox. One already stopped, or not there, confirms: that
// is the end state a stop asks for. last, when it is not nil, is asked just
// before the stop, and a reason from it refuses the stop: see stillGone.
func (o sandboxOps) stop(sandbox string, last func() string) readBack {
	cfg, rb, ok := o.config(sandbox)
	if !ok {
		return rb
	}
	if rb, refused := elsewhere(cfg, "stopped or removed"); refused {
		return rb
	}
	if last != nil {
		if why := last(); why != "" {
			return readBack{State: stateUnknown, Detail: why}
		}
	}
	return readBackStopped(o.rt, sandbox, cfg.Stop())
}

// remove removes the sandbox, and confirms only when the runtime no longer
// lists it. One that was not there confirms, as brig rm forgets it. After a
// remove that failed, a runtime that can say whether one sandbox exists is
// asked that too: hull's list can leave stopped sandboxes out, and one still
// there would read as gone. last is as for stop.
func (o sandboxOps) remove(sandbox string, last func() string) readBack {
	cfg, rb, ok := o.config(sandbox)
	if !ok {
		return rb
	}
	if rb, refused := elsewhere(cfg, "stopped or removed"); refused {
		return rb
	}
	if last != nil {
		if why := last(); why != "" {
			return readBack{State: stateUnknown, Detail: why}
		}
	}
	rmErr := cfg.Remove()
	if errors.Is(rmErr, wrap.ErrLockWait) {
		// The runtime does not list a sandbox that is still booting, so the
		// read-back below would confirm one that then comes up.
		return readBack{State: stateUnknown, Detail: "the sandbox was stopped and not removed: " + cleanReason(rmErr)}
	}
	if cfg.HomeErr != nil {
		o.logf("the guest home of %s could not be deleted: %s", sandbox, cleanReason(cfg.HomeErr))
	}
	list, err := o.rt.List()
	if err != nil {
		return readBack{State: stateUnknown, Detail: "the sandbox list could not be read back: " + cleanReason(err)}
	}
	for _, in := range list {
		if in.Name == sandbox {
			detail := "the sandbox is still there after the remove"
			if rmErr != nil {
				detail += ": " + cleanReason(rmErr)
			}
			return readBack{State: runtimeState(in.State), Detail: detail}
		}
	}
	if ex, ok := o.rt.(brigruntime.Exister); ok && rmErr != nil {
		switch exists, err := ex.Exists(sandbox); {
		case err != nil:
			return readBack{State: stateUnknown, Detail: "the remove failed, and whether the sandbox is gone could not be read back: " + cleanReason(rmErr)}
		case exists:
			return readBack{State: stateUnknown, Detail: "the sandbox is still there after the remove: " + cleanReason(rmErr)}
		}
	}
	rb = readBack{State: stateAbsent, Confirmed: true}
	had, homeErr := false, error(nil)
	if o.homes.dir != "" {
		had, homeErr = o.homes.remove(sandbox)
	}
	switch {
	case homeErr != nil:
		o.logf("the guest home of %s could not be deleted: %s", sandbox, cleanReason(homeErr))
		rb.Detail = "the sandbox is gone, but its guest home could not be deleted and stays on the host until the next create of that sandbox"
	case rmErr != nil && had:
		rb.Detail = "the sandbox is gone, and its guest home was deleted, but the runtime's remove failed: " + cleanReason(rmErr)
	case rmErr != nil:
		// The sandbox is gone, but wrap deletes the guest home only after a
		// remove the runtime accepted. One that failed because the sandbox
		// was already gone, removed with the runtime's own tool or by an
		// agent that died before it finished, left the home.
		rb.Detail = "the sandbox is gone, but the runtime's remove failed, so a guest home Brig made for it, if any, was not deleted and stays on the host until the next run of that session: " + cleanReason(rmErr)
	case cfg.HomeErr != nil:
		// Still confirmed, since the sandbox is gone, but an operator who reads
		// only that would take the files of the guest as gone too.
		rb.Detail = "the sandbox was removed, but its guest home could not be deleted and stays on the host until the next run of that session"
	}
	return rb
}

// recordedElsewhere is why a create must not boot a sandbox of this name, or
// "" when it may: the session index records the name on another runtime, or
// in another containerd namespace or address. The agent's list does not show
// that sandbox, and a boot would start a second guest on its home. With no
// runtime to drive it says nothing, as the load refuses that itself.
func (o sandboxOps) recordedElsewhere(sandbox string) string {
	cfg, _, ok := o.config(sandbox)
	if !ok {
		return ""
	}
	rb, _ := elsewhere(cfg, "started")
	return rb.Detail
}

// elsewhere is the read-back of a sandbox the session index records on a
// runtime other than the agent's, or on the same kind in another containerd
// namespace or address. It is asked before a stop or a remove, the first as
// brig rm asks it and the second as brig ls does before it prunes: the
// agent's runtime does not list such a sandbox, so a read-back would take it
// as gone and confirm an op that did nothing while the sandbox still runs. A
// create asks it too: see recordedElsewhere. undone is what the detail says
// was not done. refused is false when the agent may act.
func elsewhere(cfg *wrap.Config, undone string) (rb readBack, refused bool) {
	if err := cfg.RuntimeRefusal(); err != nil {
		return readBack{State: stateUnknown, Detail: cleanReason(err)}, true
	}
	kind := cfg.Runtime.Kind()
	if slices.Contains(wrap.SandboxesOfOtherPlaces(kind, brigruntime.ContainerdPlace(kind)), cfg.VMName) {
		return readBack{State: stateUnknown, Detail: "the sandbox is recorded in another containerd namespace or address; nothing was " + undone}, true
	}
	return readBack{}, false
}

// noRuntime is the read-back of an op with no runtime to act through.
func noRuntime(rtErr error) readBack {
	if rtErr == nil || errors.Is(rtErr, brigruntime.ErrNoRuntime) {
		return readBack{State: stateUnknown, Detail: "no runtime was found on this host, so the sandbox's state cannot be read back"}
	}
	return readBack{State: stateUnknown, Detail: "the runtime could not be used: " + cleanReason(rtErr)}
}
