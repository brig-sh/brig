// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/wrap"
)

// journalSandboxes returns the sandbox names the run journal attributes to one
// deployment: a line that names a sandbox and carries this deployment. A line
// for another deployment, or one with no deployment, names none of this
// deployment's sandboxes.
func journalSandboxes(stateDir, deployment string) map[string]bool {
	set := map[string]bool{}
	f, err := os.Open(filepath.Join(stateDir, hostlease.HostDirName, hostlease.JournalName))
	if err != nil {
		return set
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var e struct {
			Sandbox    string `json:"sandbox"`
			Deployment string `json:"deployment"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if e.Deployment == deployment && controlroom.ValidName(e.Sandbox) {
			set[e.Sandbox] = true
		}
	}
	return set
}

// registry names the sandboxes this deployment's agent reports: those the run
// journal attributes to this deployment and that brig still lists. A sandbox
// brig no longer lists drops out, so the reporter marks it stopped.
type registry struct {
	stateDir   string
	deployment string
	// brigSandboxes is the names brig lists now; the default reads brig's boot
	// records. It is a seam for the tests.
	brigSandboxes func() map[string]bool
}

// Running returns the live sandboxes of this deployment, each keyed by its own
// name: a host sandbox has no separate container id here.
func (r registry) Running() map[string]string {
	list := r.brigSandboxes
	if list == nil {
		list = bootSandboxes
	}
	live := list()
	out := map[string]string{}
	for name := range journalSandboxes(r.stateDir, r.deployment) {
		if live[name] {
			out[name] = name
		}
	}
	return out
}

// bootSandboxes is the names brig lists from its boot records, brig's own
// sandbox list read in process.
func bootSandboxes() map[string]bool {
	out := map[string]bool{}
	for name := range wrap.BootRecords() {
		out[name] = true
	}
	return out
}

// deploymentFilter drops an event whose sandbox the run journal does not
// attribute to this deployment, so one deployment's agent never sends another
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
// source is dropped unless its sandbox is one the journal attributes here, or
// it names none.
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
