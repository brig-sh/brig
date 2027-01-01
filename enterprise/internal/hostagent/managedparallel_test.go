// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// boundActs has the agents of the test run n creates, stops and removes at
// once, whatever the CPUs of the machine. It is called before an agent starts.
func boundActs(t *testing.T, n int) {
	t.Helper()
	acts, managed := maxActs, maxManagedInFlight
	t.Cleanup(func() { maxActs, maxManagedInFlight = acts, managed })
	maxActs, maxManagedInFlight = n, n+8
}

// heldStarts are the starts of a createEnv that have booted their sandbox and
// wait, as for the guest.
type heldStarts struct {
	mu      sync.Mutex
	waiting map[string]bool
	entered int
	free    map[string]chan struct{}
	all     chan struct{}
}

// in are the sandboxes whose start waits now, sorted.
func (h *heldStarts) in() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var names []string
	for name := range h.waiting {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (h *heldStarts) freeOf(sandbox string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.free[sandbox] == nil {
		h.free[sandbox] = make(chan struct{})
	}
	return h.free[sandbox]
}

// holdStarts makes every start of c boot its sandbox and then wait until the
// sandbox is let go, letGo is called, or the context of the create ends.
func (c *createEnv) holdStarts(t *testing.T) (h *heldStarts, letGo func()) {
	t.Helper()
	h = &heldStarts{waiting: map[string]bool{}, free: map[string]chan struct{}{}, all: make(chan struct{})}
	letGo = sync.OnceFunc(func() { close(h.all) })
	c.cfg.contain.load = func(req createRequest) (*loadedSandbox, error) {
		l, err := c.load(req)
		if err != nil {
			return nil, err
		}
		start := l.start
		l.start = func() error {
			if err := start(); err != nil {
				return err
			}
			free := h.freeOf(l.Sandbox)
			h.mu.Lock()
			h.waiting[l.Sandbox] = true
			h.entered++
			h.mu.Unlock()
			defer func() {
				h.mu.Lock()
				defer h.mu.Unlock()
				delete(h.waiting, l.Sandbox)
			}()
			select {
			case <-req.Ctx.Done():
				return errors.New("the start was cut off")
			case <-free:
			case <-h.all:
			}
			return nil
		}
		return l, nil
	}
	return h, letGo
}

// createOfName is a create of ubuntu@name under the policy web, revision 1,
// with the command id cid(name).
func (c *createEnv) createOfName(name string) controlroom.Command {
	now := c.clock.now()
	stmt := managedStmtArgs(cid(name), hoststmt.ManagedCreate, name, createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(10*time.Minute))
	return delivered(cid(name), stmt, c.signer.Sign(stmt))
}

// settle waits for many polls, the time for what was delivered to reach its
// turn were nothing holding it back.
func (m *managedCmdEnv) settle(t *testing.T) {
	t.Helper()
	settled := m.polls() + 50
	if !waitFor(t, func() bool { return m.polls() >= settled }) {
		t.Fatalf("the agent does not poll:\n%s", m.out)
	}
}

// One act for every four CPUs, never fewer than two nor more than 32, and the
// commands taken at once leave room beside them.
func TestManagedActBound(t *testing.T) {
	for cpus, want := range map[int]int{1: 2, 4: 2, 8: 2, 11: 2, 12: 3, 16: 4, 64: 16, 128: 32, 192: 32} {
		if got := actBound(cpus); got != want {
			t.Errorf("actBound(%d) = %d, want %d", cpus, got, want)
		}
	}
	if maxManagedInFlight != maxActs+8 {
		t.Errorf("%d commands are taken at once for %d acts, want 8 more", maxManagedInFlight, maxActs)
	}
}

// As many creates of different sandboxes as the bound are in their start at
// the same moment. One more waits its turn, is not refused, and starts as soon
// as one of them is done.
func TestManagedCreatesOfDifferentSandboxesStartTogether(t *testing.T) {
	for _, n := range []int{2, 5, 32} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			boundActs(t, n)
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			h, letGo := c.holdStarts(t)
			var cmds []controlroom.Command
			for i := range n + 1 {
				cmds = append(cmds, c.createOfName(fmt.Sprint("build-", i)))
			}
			c.deliverAtOnce(cmds...)
			done, cancel := c.start(t)
			defer letGo()
			if !waitFor(t, func() bool { return len(h.in()) == n }) {
				t.Fatalf("%d creates are in their start at once, want %d:\n%s", len(h.in()), n, c.out)
			}
			c.settle(t)
			first := h.in()
			if len(first) != n || len(c.results()) != 0 {
				t.Fatalf("%d creates are in their start and %d are answered, want %d, and the last one waiting its turn",
					len(first), len(c.results()), n)
			}
			close(h.freeOf(first[0]))
			if !waitFor(t, func() bool {
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.entered == n+1
			}) {
				t.Fatalf("the create over the bound did not start once another was done:\n%s", c.out)
			}
			letGo()
			if !waitFor(t, func() bool { return len(c.results()) == n+1 }) {
				t.Fatalf("%d creates are answered, want %d:\n%s", len(c.results()), n+1, c.out)
			}
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			for _, r := range c.results() {
				if !managedPayload(t, r).Confirmed {
					t.Errorf("%s was answered %s, want confirmed", r.id, r.raw)
				}
			}
		})
	}
}

// Several stops and a kill of one sandbox, delivered together, run one after
// the other, though the bound has room for all of them. So does a remove then.
func TestManagedCommandsOfOneSandboxDoNotOverlap(t *testing.T) {
	boundActs(t, 8)
	m := newManagedCmdEnv(t)
	kill := m.killOf(t, "k1", managedSandbox)
	var active, ran, overlaps atomic.Int32
	act := func(string) readBack {
		if active.Add(1) > 1 {
			overlaps.Add(1)
		}
		ran.Add(1)
		// Long enough for the others, delivered by the same poll, to come in were
		// nothing holding them back.
		time.Sleep(50 * time.Millisecond)
		active.Add(-1)
		return readBack{State: stateStopped, Confirmed: true}
	}
	op := func(sandbox string, _ func() string) readBack { return act(sandbox) }
	m.cfg.contain.stop, m.cfg.contain.remove, m.cfg.contain.kill = op, op, act
	cmds := []controlroom.Command{kill}
	for i := range 4 {
		cmds = append(cmds, m.managedNamed(cid(fmt.Sprint("stop-", i)), hoststmt.ManagedStop, "build-1"))
	}
	m.mr.room.mu.Lock()
	m.mr.room.commands = append(m.mr.room.commands, cmds)
	m.mr.room.mu.Unlock()
	m.runUntil(t, func() bool { return len(m.results()) == len(cmds) })
	// On its own, as a stop that came after it would find no record of the
	// sandbox and not run.
	m.runDelivering(t, func() bool { return len(m.results()) == len(cmds)+1 },
		m.managedNamed(cid("remove"), hoststmt.ManagedRemove, "build-1"))
	if n := overlaps.Load(); n != 0 {
		t.Errorf("%d commands of the sandbox ran while another did", n)
	}
	if n := ran.Load(); n != int32(len(cmds)+1) {
		t.Errorf("%d commands ran, want %d: %+v", n, len(cmds)+1, m.results())
	}
}

// Commands that wait for their own sandbox take no slot: with one stop of a
// sandbox hung and more behind it, a stop of another sandbox still runs.
func TestManagedCommandsOfOneSandboxHoldOneSlot(t *testing.T) {
	boundActs(t, 2)
	m := newManagedCmdEnv(t)
	release := make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	var hung atomic.Int32
	m.cfg.contain.stop = func(sandbox string, _ func() string) readBack {
		if sandbox == managedSandbox {
			hung.Add(1)
			<-release
		}
		return readBack{State: stateStopped, Confirmed: true}
	}
	for i := range 4 {
		m.deliver(m.managedNamed(cid(fmt.Sprint("stop-", i)), hoststmt.ManagedStop, "build-1"))
	}
	done, cancel := m.start(t)
	defer letGo()
	if !waitFor(t, func() bool { return hung.Load() == 1 }) {
		t.Fatalf("no stop started:\n%s", m.out)
	}
	m.settle(t)
	m.deliver(m.managedNamed(cid("other"), hoststmt.ManagedStop, "build-2"))
	if !waitFor(t, func() bool { return m.answered(cid("other")) }) {
		t.Errorf("the stop of another sandbox waits for those of the first:\n%s", m.out)
	}
	letGo()
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
}

// A create, a stop and a remove of three sandboxes are all under way at the
// same moment.
func TestManagedCreateStopAndRemoveOverlap(t *testing.T) {
	boundActs(t, 3)
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.created(t, "build-2", "build-3")
	h, letGo := c.holdStarts(t)
	var mu sync.Mutex
	under := map[string]bool{}
	op := func(name string) func(string, func() string) readBack {
		return func(string, func() string) readBack {
			mu.Lock()
			under[name] = true
			mu.Unlock()
			<-h.all
			return readBack{State: stateAbsent, Confirmed: true}
		}
	}
	c.cfg.contain.stop, c.cfg.contain.remove = op("stop"), op("remove")
	c.deliverAtOnce(c.createOfName("build-1"), c.managedNamed(cid("stop"), hoststmt.ManagedStop, "build-2"),
		c.managedNamed(cid("remove"), hoststmt.ManagedRemove, "build-3"))
	done, cancel := c.start(t)
	defer letGo()
	if !waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return under["stop"] && under["remove"] && len(h.in()) == 1
	}) {
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("under way at once are %v and the creates %q, want a stop, a remove and a create:\n%s", under, h.in(), c.out)
	}
	letGo()
	if !waitFor(t, func() bool { return len(c.results()) == 3 }) {
		t.Fatalf("%d commands are answered, want 3:\n%s", len(c.results()), c.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	for _, r := range c.results() {
		if !managedPayload(t, r).Confirmed {
			t.Errorf("%s was answered %s, want confirmed", r.id, r.raw)
		}
	}
}

// A kill of one sandbox while it and two others are created ends the create of
// its own alone, and is answered while the others still wait in their start and
// hold every slot.
func TestManagedKillDuringParallelCreatesEndsOnlyItsOwn(t *testing.T) {
	boundActs(t, 3)
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	h, letGo := c.holdStarts(t)
	c.deliverAtOnce(c.createOfName("build-1"), c.createOfName("build-2"), c.createOfName("build-3"))
	done, cancel := c.start(t)
	defer letGo()
	if !waitFor(t, func() bool { return len(h.in()) == 3 }) {
		t.Fatalf("the creates in their start are %q, want three:\n%s", h.in(), c.out)
	}
	// A fourth takes the slot that the ended create gives up, so that the kill
	// finds no free one either.
	c.deliver(c.createOfName("build-4"))
	c.settle(t)
	c.deliver(c.kill(t, "k1"))
	if !waitFor(t, func() bool { return c.hasResult("k1") && c.hasResult(cid("build-1")) }) {
		t.Fatalf("the kill and the create it ends were not answered while two other creates wait: %+v\n%s", c.results(), c.out)
	}
	if got := managedPayload(t, c.resultFor(t, cid("build-1"))); got.Confirmed || !strings.Contains(got.Detail, errCreateEnded.Error()) {
		t.Errorf("the create of the killed sandbox was answered %+v, want failed for the kill", got)
	}
	if r := c.resultFor(t, "k1"); !r.payload.Confirmed {
		t.Errorf("the kill was answered %s, want confirmed", r.raw)
	}
	others := []string{"brig-ubuntu-build-2", "brig-ubuntu-build-3", "brig-ubuntu-build-4"}
	if !waitFor(t, func() bool { return slices.Equal(h.in(), others) }) {
		t.Errorf("the creates in their start are %q after the kill, want %q", h.in(), others)
	}
	letGo()
	if !waitFor(t, func() bool { return len(c.results()) == 5 }) {
		t.Fatalf("%d commands are answered, want 5:\n%s", len(c.results()), c.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"build-2", "build-3", "build-4"} {
		if r := c.resultFor(t, cid(name)); !managedPayload(t, r).Confirmed {
			t.Errorf("the create of %s was answered %s, want confirmed", name, r.raw)
		}
		if up, _ := c.rt.Running("brig-ubuntu-" + name); !up {
			t.Errorf("%s does not run", name)
		}
	}
	if up, _ := c.rt.Running(managedSandbox); up {
		t.Error("the killed sandbox still runs")
	}
}

// A refusal of the host ends every create in its start, and the one that
// waits its turn behind them boots nothing.
func TestManagedRefusalOfTheHostEndsParallelCreates(t *testing.T) {
	boundActs(t, 3)
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	h, letGo := c.holdStarts(t)
	c.deliverAtOnce(c.createOfName("build-1"), c.createOfName("build-2"), c.createOfName("build-3"), c.createOfName("build-4"))
	done, _ := c.start(t)
	defer letGo()
	if !waitFor(t, func() bool { return len(h.in()) == 3 }) {
		t.Fatalf("the creates in their start are %q, want three:\n%s", h.in(), c.out)
	}
	c.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	c.mr.room.mu.Lock()
	c.mr.room.pollStatus, c.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"manage_not_granted"}}`
	c.mr.room.mu.Unlock()
	// The starts are never let go, so only the refusal can end the agent.
	if err := ended(t, done); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want contained\n%s", err, c.out)
	}
	if _, started := c.counts(); started != 3 {
		t.Errorf("%d starts, want the three under way when the refusal came", started)
	}
	ends := 0
	for _, e := range managedJournalLines(t, c.stateDir) {
		if e.State != managedDone {
			continue
		}
		ends++
		if e.Result == nil || e.Result.Confirmed || !strings.Contains(e.Result.Detail, errHostRefused.Error()) {
			t.Errorf("%s is journaled done with %+v, want failed for the refusal", e.Sandbox, e.Result)
		}
	}
	if ends != 4 {
		t.Errorf("%d creates are journaled as done, want all 4", ends)
	}
	if list, _ := c.rt.List(); len(list) != 0 {
		t.Errorf("sandboxes are left on a contained host: %+v", list)
	}
}

// snapshot is every file of dir by its path, and restore puts dir's files back
// as they were.
func snapshot(t *testing.T, dir string) (files map[string][]byte) {
	t.Helper()
	files = map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		files[path], err = os.ReadFile(path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func restore(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for path := range snapshot(t, dir) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for path, b := range files {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// An agent that dies while several creates wait in their start leaves each of
// them accepted and with a record of its boot. The next agent answers each
// once, and leaves no sandbox without a record.
func TestManagedCrashDuringParallelCreatesAnswersEachOnce(t *testing.T) {
	boundActs(t, 3)
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	h, letGo := c.holdStarts(t)
	names := []string{"build-1", "build-2", "build-3"}
	var cmds []controlroom.Command
	for _, name := range names {
		cmds = append(cmds, c.createOfName(name))
	}
	c.deliverAtOnce(cmds...)
	done, cancel := c.start(t)
	defer letGo()
	if !waitFor(t, func() bool { return len(h.in()) == 3 }) {
		t.Fatalf("the creates in their start are %q, want three:\n%s", h.in(), c.out)
	}
	// What a crash now leaves on disk. This agent cannot be killed, so it ends
	// in order and its files are then put back.
	dir := filepath.Dir(newSandboxRecords(c.stateDir, managedConnector).dir)
	left := snapshot(t, dir)
	accepted := managedJournalLines(t, c.stateDir)
	letGo()
	if !waitFor(t, func() bool { return len(c.results()) == 3 }) {
		t.Fatalf("%d creates are answered, want 3:\n%s", len(c.results()), c.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if len(accepted) != 3 {
		t.Fatalf("the journal held %+v during the starts, want each create accepted", accepted)
	}
	for _, e := range accepted {
		if e.State != managedAccepted {
			t.Errorf("%s was journaled %s during its start, want accepted", e.Sandbox, e.State)
		}
	}
	restore(t, dir, left)

	polled := c.polls()
	done, cancel = c.start(t)
	if !waitFor(t, func() bool { return c.polls() >= polled+2 }) {
		t.Fatalf("the next agent does not poll:\n%s", c.out)
	}
	c.deliverAtOnce(cmds...)
	if !waitFor(t, func() bool { return len(c.results()) >= 6 }) {
		t.Fatalf("the next agent answered %d creates, want 3:\n%s", len(c.results())-3, c.out)
	}
	c.settle(t)
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	answers := map[string]int{}
	for _, r := range c.results()[3:] {
		answers[r.id]++
		if !managedPayload(t, r).Confirmed {
			t.Errorf("%s was answered %s, want confirmed", r.id, r.raw)
		}
	}
	dones := map[string]int{}
	for _, e := range managedJournalLines(t, c.stateDir) {
		if e.State == managedDone {
			dones[e.ID]++
		}
	}
	for _, name := range names {
		if answers[cid(name)] != 1 || dones[cid(name)] != 1 {
			t.Errorf("the create of %s was answered %d times and journaled as done %d times, want once each",
				name, answers[cid(name)], dones[cid(name)])
		}
		rec, ok, err := newSandboxRecords(c.stateDir, managedConnector).read("brig-ubuntu-" + name)
		if err != nil || !ok || !rec.Started || rec.Command != cid(name) {
			t.Errorf("the record of %s is %+v (%v, %v), want the one of its create", name, rec, ok, err)
		}
	}
	// Each sandbox of the agent that died was removed before it was made again.
	if got := c.ops(); len(got) != 3 {
		t.Errorf("ops = %q, want one remove of each sandbox", got)
	}
	if list, _ := c.rt.List(); len(list) != 3 {
		t.Errorf("the host has %+v, want the three sandboxes", list)
	}
}

// togetherRuntime is a runtime that keeps its sandboxes in a fakeSandboxes. A
// boot and a remove each wait until as many others as together are in theirs, so
// that what brig writes after them is written at the same moment.
type togetherRuntime struct {
	bootRuntime
	*fakeSandboxes
	boots, removes *meeting
}

func (r *togetherRuntime) List() ([]brigruntime.Instance, error) { return r.fakeSandboxes.List() }
func (r *togetherRuntime) Running(name string) (bool, error)     { return r.fakeSandboxes.Running(name) }
func (r *togetherRuntime) Stop(name string) error                { return r.fakeSandboxes.Stop(name) }
func (r *togetherRuntime) Run(s brigruntime.RunSpec) error {
	r.set(s.Name, "running")
	return r.boots.wait()
}
func (r *togetherRuntime) Remove(name string) error {
	r.set(name, "")
	return r.removes.wait()
}

// meeting lets its callers go once as many as it wants are there.
type meeting struct {
	mu   sync.Mutex
	want int
	met  chan struct{}
}

func meetingOf(n int) *meeting { return &meeting{want: n, met: make(chan struct{})} }

func (m *meeting) wait() error {
	m.mu.Lock()
	if m.want--; m.want == 0 {
		close(m.met)
	}
	m.mu.Unlock()
	select {
	case <-m.met:
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("the others did not come")
	}
}

// Creates of 32 sandboxes at once, through the real load and start, leave every
// one of them in each file that sandboxes share, and as many removes at once
// leave none in the session index.
func TestManagedParallelCreatesLoseNoIndexEntry(t *testing.T) {
	const n = 32
	boundActs(t, n)
	c := newCreateEnv(t)
	t.Setenv("BRIG_VERIFY", "off")
	if err := profile.Load(); err != nil {
		t.Fatal(err)
	}
	c.leaseWith(policyEntry("web", 1, webSpec))
	rt := &togetherRuntime{fakeSandboxes: c.rt, boots: meetingOf(n), removes: meetingOf(n)}
	ops := sandboxOps{rt: rt, logf: t.Logf, homes: newSandboxHomes(c.stateDir, managedConnector)}
	c.cfg.runtime = ofKind(func() (sandboxRuntime, error) { return rt, nil }, "hull")
	c.cfg.contain.load, c.cfg.contain.remove = ops.load, ops.remove
	// Brig's own boot records.
	c.cfg.boots = nil
	// entries are the sandboxes each shared file names.
	entries := func(file string) map[string]bool {
		blob, err := os.ReadFile(filepath.Join(c.stateDir, file))
		if err != nil {
			t.Fatal(err)
		}
		var all map[string]json.RawMessage
		if err := json.Unmarshal(blob, &all); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		found := map[string]bool{}
		for key := range all {
			found[strings.Replace(key, "ubuntu@", "brig-ubuntu-", 1)] = true
		}
		return found
	}
	files := []string{"sessions.json", "slug-claims.json", "boots.json"}
	var creates, removes []controlroom.Command
	for i := range n {
		name := fmt.Sprint("build-", i)
		creates = append(creates, c.createOfName(name))
		removes = append(removes, c.managedNamed(cid("remove "+name), hoststmt.ManagedRemove, name))
	}
	c.deliverAtOnce(creates...)
	done, cancel := c.start(t)
	if !waitFor(t, func() bool { return len(c.results()) == n }) {
		t.Fatalf("%d creates are answered, want %d:\n%s", len(c.results()), n, c.out)
	}
	for _, r := range c.results() {
		if !managedPayload(t, r).Confirmed {
			t.Errorf("%s was answered %s, want confirmed", r.id, r.raw)
		}
	}
	for _, file := range files {
		found := entries(file)
		for i := range n {
			if name := fmt.Sprint("brig-ubuntu-build-", i); !found[name] {
				t.Errorf("%s lost %s", file, name)
			}
		}
	}
	for i := range n {
		if home := wrap.WorkspaceOfSandbox(fmt.Sprint("brig-ubuntu-build-", i)); home == "" {
			t.Errorf("the session index has no home for build-%d", i)
		}
	}
	c.deliverAtOnce(removes...)
	if !waitFor(t, func() bool { return len(c.results()) == 2*n }) {
		t.Fatalf("%d removes are answered, want %d:\n%s", len(c.results())-n, n, c.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if found := entries("sessions.json"); len(found) != 0 {
		t.Errorf("the session index still holds %v after every sandbox was removed", found)
	}
}
