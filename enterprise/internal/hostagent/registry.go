// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/session"
)

// binding is the boot the run journal binds a sandbox to and the ref of the run
// that bound it. The ref travels with the boot because the same line carries
// both: a line that moves the boot moves the ref, and one that unbinds the boot
// drops the ref, so the report never shows a boot's own ref against a different
// boot.
type binding struct {
	at  time.Time
	ref string
	// scope is the policy_scope of the line that bound the boot: the scope of
	// the lease policy the sandbox booted under, or "" for none.
	scope string
	// relaxation is the relaxation_id of that line: the relaxation the run
	// that booted the sandbox swapped in, or was about to, or "".
	relaxation string
}

// runJournal is the boot of each sandbox the run journal binds to one
// deployment. It reads the journal from where it last stopped, so a tick
// parses only the lines appended since the last; it reads it again from the
// start when the file is shorter than that, as after a truncation.
type runJournal struct {
	stateDir   string
	deployment string
	off        int64
	set        map[string]binding
}

// read takes the lines appended since the last read and returns, for each
// sandbox the journal binds to this deployment, the boot it binds and the run's
// ref. The map is the journal's own: the caller does not change it.
//
// The latest line for a name decides. Names repeat: an unnamed sandbox is
// named after its profile, so a sandbox once run for this deployment and later
// run for another, or for none, is no longer this deployment's. Kept for good,
// it let this deployment kill another's sandbox and receive its refusals. A
// line for this deployment binds the boot its booted_at names, which the run
// that booted the sandbox writes, and the ref that same line carries. One with
// no booted_at, from a run of this deployment that attached to a sandbox it
// found up, or from a build before the field, binds nothing new and leaves the
// boot and the ref as they were. One whose booted_at cannot be read unbinds the
// name and drops its ref.
func (j *runJournal) read() map[string]binding {
	if j.set == nil {
		j.set = map[string]binding{}
	}
	path := filepath.Join(j.stateDir, hostlease.HostDirName, hostlease.JournalName)
	take := func(line []byte) bool {
		var e struct {
			Sandbox    string  `json:"sandbox"`
			Deployment string  `json:"deployment"`
			BootedAt   *string `json:"booted_at"`
			Ref        string  `json:"ref"`
			Scope      string  `json:"policy_scope"`
			Relaxation string  `json:"relaxation_id"`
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
				j.set[e.Sandbox] = binding{at: at, ref: e.Ref, scope: e.Scope, relaxation: e.Relaxation}
			} else {
				delete(j.set, e.Sandbox)
			}
		}
		return true
	}
	next, err := hostlease.ScanLines(path, j.off, take)
	if errors.Is(err, hostlease.ErrJournalCut) {
		j.set = map[string]binding{}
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
	// terminal is where the interactive program of a sandbox stands, given the
	// boot that makes the sandbox this deployment's, or nil when it has none. It
	// is nil for a host that serves no terminal.
	terminal func(sandbox string, boot time.Time) (*controlroom.SandboxTerminal, error)

	mu      sync.Mutex
	journal runJournal
	// owned is each sandbox of this deployment with the boot that makes it so,
	// as the last refresh read them.
	owned map[string]time.Time
	// scopes is the policy scope each owned sandbox booted under.
	scopes map[string]string
	// relaxations is the relaxation the run that booted each owned sandbox
	// journaled, for the sandboxes whose line names one.
	relaxations map[string]string
	// relaxed is each owned sandbox whose boot record names routes a
	// relaxation let it start with.
	relaxed map[string]relaxedBoot
	// up is every sandbox the last listing had as not stopped, this
	// deployment's or not, with its current boot.
	up map[string]time.Time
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
	v.owned, v.scopes, v.relaxations = map[string]time.Time{}, map[string]string{}, map[string]string{}
	v.relaxed = map[string]relaxedBoot{}
	for name, b := range bound {
		if rec, ok := boots[name]; ok && !rec.BootedAt.IsZero() && rec.BootedAt.Equal(b.at) {
			v.owned[name], v.scopes[name] = b.at, b.scope
			if b.relaxation != "" {
				v.relaxations[name] = b.relaxation
			}
			if rec.Relaxation != nil && len(rec.Relaxation.Routes) > 0 {
				v.relaxed[name] = relaxedBoot{at: b.at, relax: *rec.Relaxation}
			}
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
	v.up = map[string]time.Time{}
	for _, in := range list {
		if !stoppedState(runtimeState(in.State)) {
			v.up[in.Name] = boots[in.Name].BootedAt
		}
		if _, ok := v.owned[in.Name]; !ok {
			continue
		}
		sb := controlroom.Sandbox{Sandbox: in.Name, State: runtimeState(in.State), Runtime: v.runtime}
		// The boot the journal binds is this deployment's, so its boot record is
		// the one that holds the image this sandbox booted and the signature
		// check it booted under. Without these the Control Room shows the image
		// as not yet reported. in.Name is owned, so boots holds it.
		if rec, ok := boots[in.Name]; ok {
			sb.BootReported = true
			sb.ImageDigest = rec.ImageDigest
			sb.ImageVerificationOutcome = rec.VerificationOutcome
			sb.ImageVerificationMode = rec.VerificationMode
		}
		// The ref is sent only when it both parses and is one the server keeps
		// (see controlroom.ValidRef for why); otherwise the sandbox goes
		// ref-less and is still reported. Agent and label are the parsed ref's,
		// split here so the Control Room does not. Neither needs a shape check
		// of its own: the server refuses a sandbox only for its name or its
		// ref, cuts an agent that is too long, and does not read the label.
		if ref := bound[in.Name].ref; controlroom.ValidRef(ref) {
			if parsed, err := session.ParseRef(ref); err == nil {
				sb.Ref, sb.Agent, sb.Label = ref, parsed.Agent, parsed.Label
			}
		}
		if v.terminal != nil {
			term, err := v.terminal(in.Name, v.owned[in.Name])
			if err != nil {
				// One failed look is no news of the program, as a listing that
				// fails is none of a sandbox.
				term = v.lastTerminal(in.Name)
			}
			sb.Terminal = term
		}
		listed = append(listed, sb)
	}
	v.listed, v.fresh = listed, true
}

// lastTerminal is the terminal of sandbox in the last listing.
func (v *sandboxView) lastTerminal(sandbox string) *controlroom.SandboxTerminal {
	for _, sb := range v.listed {
		if sb.Sandbox == sandbox {
			return sb.Terminal
		}
	}
	return nil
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

// RunningScopes is Running with each sandbox's value the policy scope of the
// lease its journaled boot ran under, "" for a boot under no lease policy.
// The relaxer swaps a lease's relaxation only into a sandbox that booted
// under that lease's policy.
func (v *sandboxView) RunningScopes() map[string]string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]string{}
	for name := range v.running() {
		out[name] = v.scopes[name]
	}
	return out
}

// journaledRelaxation is the relaxation the run that booted a sandbox
// journaled, and that boot.
type journaledRelaxation struct {
	ID   string
	Boot time.Time
}

// RunningRelaxations is each live sandbox of this deployment whose journaled
// boot line names a relaxation, with that relaxation and the boot. A run
// writes the line before it swaps the relaxation in, so a sandbox left out
// here holds no relaxation a run put in force.
func (v *sandboxView) RunningRelaxations() map[string]journaledRelaxation {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]journaledRelaxation{}
	for name, at := range v.running() {
		if id := v.relaxations[name]; id != "" {
			out[name] = journaledRelaxation{ID: id, Boot: at}
		}
	}
	return out
}

// RelaxedBoots is each live sandbox of this deployment that a relaxation let
// start with routes of its Brigfile.
func (v *sandboxView) RelaxedBoots() map[string]relaxedBoot {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]relaxedBoot{}
	for name := range v.running() {
		if b, ok := v.relaxed[name]; ok {
			out[name] = b
		}
	}
	return out
}

// Up reports whether the runtime last listed sandbox as not stopped, and its
// boot record held the boot at boot.
func (v *sandboxView) Up(sandbox string, boot time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	at, ok := v.up[sandbox]
	return ok && at.Equal(boot)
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

// Bound reads the run journal lines written since the last read, and reports
// the boot the journal binds sandbox to for this deployment now. It reads
// neither the boot records nor the runtime: the command loop reads the boot
// record itself just before an op, and asks this for the journal, which a run
// that attaches to the sandbox for another deployment changes.
func (v *sandboxView) Bound(sandbox string) (time.Time, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, ok := v.journal.read()[sandbox]
	return b.at, ok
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
// deployment's sandbox. A line that names no sandbox passes it, and the
// Reporter sends no event that names none. The set is refreshed each tick, so
// a sandbox that starts reporting mid-run is picked up. The lines_skipped
// notices go through the same rule: a notice names the sandbox, its log and
// how much of it was skipped.
type deploymentFilter struct {
	mu        sync.Mutex
	sandboxes map[string]bool
	// hashed maps the name in the log of a gateway whose sandbox name was too
	// long for a socket path, which the runtime hashes, to that sandbox.
	hashed map[string]string
	// view is read again for a run journal line the set does not hold. See
	// recheck.
	view *sandboxView
}

// recheck reports whether sandbox is this deployment's now, judged on the run
// journal lines written since the last read and on the boot record, as
// sandboxView.refresh judges them. The set is taken at the start of a tick, but
// the reporter reads the journal later in the same tick: a run that started in
// between writes a line the set does not hold yet. Dropping that line would
// move the journal's offset past it for good, so the sandbox would never be
// reported. It judges that one sandbox only, without listing the runtime and
// without replacing the tick's set, so a later line of the tick is judged on
// the set the tick took. A nil view keeps the set as it is.
func (f *deploymentFilter) recheck(sandbox string) bool {
	if f.view == nil {
		return false
	}
	at, ok := f.view.Bound(sandbox)
	if !ok {
		return false
	}
	rec, ok := f.view.boots()[sandbox]
	return ok && !rec.BootedAt.IsZero() && rec.BootedAt.Equal(at)
}

func (f *deploymentFilter) refresh(set map[string]bool) {
	hashed := map[string]string{}
	for name := range set {
		if h, ok := hashedLogName(name); ok {
			hashed[h] = name
		}
	}
	f.mu.Lock()
	f.sandboxes, f.hashed = set, hashed
	f.mu.Unlock()
}

// hashedLogName is the name a gateway log of sandbox carries in place of the
// sandbox's own, sandbox-<name>.log, when the runtime hashed it, and false
// when it did not. The runtime names the log, so it is asked; a name derived
// here could drift from it.
func hashedLogName(sandbox string) (string, bool) {
	path, err := brigruntime.IsolatedGatewayLogPath(sandbox)
	if err != nil {
		return "", false
	}
	name, ok := strings.CutPrefix(filepath.Base(path), "sandbox-")
	if !ok {
		return "", false
	}
	name, ok = strings.CutSuffix(name, ".log")
	return name, ok && name != sandbox
}

// owner is the sandbox a log names: the sandbox of a hashed gateway log that
// is this deployment's, or the name as it is.
func (f *deploymentFilter) owner(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if sandbox, ok := f.hashed[name]; ok {
		return sandbox
	}
	return name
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
// deployment's, or it names none. A gateway log named by the hash of a sandbox
// of this deployment is read as that sandbox's: without the mapping its events
// went under a name no deployment owns, and none heard them.
func (f *deploymentFilter) wrap(src controlroom.Source, deployment string) controlroom.Source {
	if match := src.Match; match != nil {
		src.Match = func(name string) (string, bool) {
			sandbox, ok := match(name)
			if ok && sandbox != "" {
				sandbox = f.owner(sandbox)
			}
			return sandbox, ok
		}
	}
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
		// A journal line of this deployment may be the one that makes its sandbox
		// this deployment's, written since the set was taken: judge it afresh.
		if !f.allows(ev.Sandbox) && !(journal && f.recheck(ev.Sandbox)) {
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
