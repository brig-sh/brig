// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// runJournal is the boot of each sandbox the run journal binds to one
// deployment. It reads the journal from where it last stopped, so a tick
// parses only the lines appended since the last; it reads it again from the
// start when the file is shorter than that, as after a truncation.
type runJournal struct {
	stateDir   string
	deployment string
	off        int64
	set        map[string]time.Time
}

// read takes the lines appended since the last read and returns, for each
// sandbox the journal binds to this deployment, the boot it binds. The map is
// the journal's own: the caller does not change it.
//
// The latest line for a name decides. Names repeat: an unnamed sandbox is
// named after its profile, so a sandbox once run for this deployment and later
// run for another, or for none, is no longer this deployment's. Kept for good,
// it let this deployment kill another's sandbox and receive its refusals. A
// line for this deployment binds the boot its booted_at names, which the run
// that booted the sandbox writes. One with no booted_at, from a run of this
// deployment that attached to a sandbox it found up, or from a build before
// the field, binds nothing new and leaves the boot as it was. One whose
// booted_at cannot be read unbinds the name.
func (j *runJournal) read() map[string]time.Time {
	if j.set == nil {
		j.set = map[string]time.Time{}
	}
	path := filepath.Join(j.stateDir, hostlease.HostDirName, hostlease.JournalName)
	take := func(line []byte) bool {
		var e struct {
			Sandbox    string  `json:"sandbox"`
			Deployment string  `json:"deployment"`
			BootedAt   *string `json:"booted_at"`
		}
		if json.Unmarshal(line, &e) != nil || !controlroom.ValidName(e.Sandbox) {
			return true
		}
		switch {
		case e.Deployment != j.deployment:
			delete(j.set, e.Sandbox)
		case e.BootedAt == nil:
		default:
			if at, ok := hostlease.ParseBootedAt(*e.BootedAt); ok {
				j.set[e.Sandbox] = at
			} else {
				delete(j.set, e.Sandbox)
			}
		}
		return true
	}
	next, err := hostlease.ScanLines(path, j.off, take)
	if errors.Is(err, hostlease.ErrJournalCut) {
		j.set = map[string]time.Time{}
		next, _ = hostlease.ScanLines(path, 0, take)
	}
	j.off = next
	return j.set
}

// sandboxView is the agent's one view of this deployment's sandboxes. Each
// tick it reads the run journal, brig's boot records and the runtime's listing
// once, and the report, the snapshot, the liveness and idle checks, the
// heartbeat, the event filter and the command loop's unknown_sandbox check all
// read that one view. They once read brig's boot records, which outlast a
// stopped sandbox, while the snapshot read the runtime: a stopped sandbox then
// kept the agent awake and took commands while the snapshot already said it
// had stopped.
//
// A sandbox is this deployment's only while the boot the journal binds to it
// is the boot brig's boot record holds for it now. A name alone proves
// nothing: names repeat, and a sandbox booted by exec, on a host never
// enrolled, or on a runtime that runs no hook writes no journal line at all,
// so ownership by name let one deployment act on a sandbox started for
// another or for none. A sandbox with no boot record, or one whose boot
// differs, is not this deployment's.
type sandboxView struct {
	// rt is the runtime found when the agent started, or nil when none was.
	rt sandboxRuntime
	// runtime is the name the sandboxes are reported under. See runtimeName.
	runtime string
	// boots reads brig's boot records, once a refresh.
	boots func() map[string]bootInfo

	mu      sync.Mutex
	journal runJournal
	// owned is each sandbox of this deployment with the boot that makes it so,
	// as the last refresh read them.
	owned map[string]time.Time
	// listed is this deployment's sandboxes as the last listing that read
	// them, each in hull's words, and fresh says whether the last refresh read
	// one. A listing that fails keeps the one before: a runtime that cannot be
	// read for a moment is no news that a sandbox has gone.
	listed []controlroom.Sandbox
	fresh  bool
}

func newSandboxView(stateDir, deployment string, rt sandboxRuntime, boots func() map[string]bootInfo) *sandboxView {
	return &sandboxView{rt: rt, runtime: runtimeName(rt), boots: boots,
		journal: runJournal{stateDir: stateDir, deployment: deployment}}
}

// refresh reads the run journal and the boot records, and lists the runtime.
func (v *sandboxView) refresh() {
	v.mu.Lock()
	defer v.mu.Unlock()
	bound := v.journal.read()
	boots := v.boots()
	v.owned = map[string]time.Time{}
	for name, at := range bound {
		if b, ok := boots[name]; ok && !b.BootedAt.IsZero() && b.BootedAt.Equal(at) {
			v.owned[name] = at
		}
	}
	v.fresh = false
	if v.rt == nil {
		return
	}
	list, err := v.rt.List()
	if err != nil {
		return
	}
	listed := []controlroom.Sandbox{}
	for _, in := range list {
		if _, ok := v.owned[in.Name]; ok {
			listed = append(listed, controlroom.Sandbox{Sandbox: in.Name, State: runtimeState(in.State), Runtime: v.runtime})
		}
	}
	v.listed, v.fresh = listed, true
}

// Mine is the set of this deployment's sandboxes as the last refresh read
// them.
func (v *sandboxView) Mine() map[string]bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make(map[string]bool, len(v.owned))
	for name := range v.owned {
		out[name] = true
	}
	return out
}

// Running returns the live sandboxes of this deployment, each keyed by its own
// name: a host sandbox has no separate container id here. A sandbox is live
// when the runtime lists it and not as stopped, so one still booting is live.
func (v *sandboxView) Running() map[string]string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]string{}
	for name := range v.running() {
		out[name] = name
	}
	return out
}

// running is each live sandbox of this deployment with the boot that makes it
// this deployment's. A sandbox kept from a listing that has since failed is
// left out once the latest refresh no longer finds it this deployment's.
func (v *sandboxView) running() map[string]time.Time {
	out := map[string]time.Time{}
	for _, sb := range v.listed {
		at, ok := v.owned[sb.Sandbox]
		if ok && !stoppedState(sb.State) {
			out[sb.Sandbox] = at
		}
	}
	return out
}

// Live reports whether sandbox is live and this deployment's, and if so the
// boot that makes it so. One the view does not hold is looked up again first:
// it may have started since the last tick, and a command for it would
// otherwise be refused for good.
func (v *sandboxView) Live(sandbox string) (time.Time, bool) {
	if at, ok := v.liveBoot(sandbox); ok {
		return at, true
	}
	v.refresh()
	return v.liveBoot(sandbox)
}

func (v *sandboxView) liveBoot(sandbox string) (time.Time, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	at, ok := v.running()[sandbox]
	return at, ok
}

// Snapshot is a full snapshot of this deployment's sandboxes with the states
// the runtime reads back. It reports false when the last refresh could not
// list the runtime: a snapshot that left a sandbox out would count toward its
// being gone.
func (v *sandboxView) Snapshot() ([]controlroom.Sandbox, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.fresh {
		return nil, false
	}
	return append([]controlroom.Sandbox{}, v.listed...), true
}

// deploymentFilter drops an event whose sandbox the view does not hold as
// this deployment's, so one deployment's agent never sends another
// deployment's sandbox. A line that names no sandbox, such as a broker refusal
// before the token verified, is kept. The set is refreshed each tick, so a
// sandbox that starts reporting mid-run is picked up.
type deploymentFilter struct {
	mu        sync.Mutex
	sandboxes map[string]bool
}

func (f *deploymentFilter) refresh(set map[string]bool) {
	f.mu.Lock()
	f.sandboxes = set
	f.mu.Unlock()
}

func (f *deploymentFilter) allows(sandbox string) bool {
	if sandbox == "" {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sandboxes[sandbox]
}

// wrap returns src with a Parse that drops what this deployment must not send.
// A run journal line is dropped unless it carries this deployment; every other
// source is dropped unless its sandbox is one the view holds as this
// deployment's, or it names none.
func (f *deploymentFilter) wrap(src controlroom.Source, deployment string) controlroom.Source {
	inner := src.Parse
	journal := src.Kind == controlroom.KindRunStarted
	src.Parse = func(line, id, sandbox string) (controlroom.Event, bool) {
		if journal && !journalLineHasDeployment(line, deployment) {
			return controlroom.Event{}, false
		}
		ev, ok := inner(line, id, sandbox)
		if !ok {
			return controlroom.Event{}, false
		}
		if !f.allows(ev.Sandbox) {
			return controlroom.Event{}, false
		}
		return ev, true
	}
	return src
}

// journalLineHasDeployment reports whether a run journal line carries this
// deployment.
func journalLineHasDeployment(line, deployment string) bool {
	var e struct {
		Deployment string `json:"deployment"`
	}
	return json.Unmarshal([]byte(line), &e) == nil && e.Deployment == deployment
}
