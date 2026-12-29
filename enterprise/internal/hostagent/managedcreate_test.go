// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// webSpec is the spec of the policy the create tests lease: egress alone,
// filtered, reaching one host.
const webSpec = `{"egress":{"allow":[{"host":"example.com"}],"default":"deny"}}`

// specDigest is the digest a lease entry carries for spec.
func specDigest(spec string) string {
	sum := sha256.Sum256([]byte(spec))
	return hex.EncodeToString(sum[:])
}

// policyEntry is one entry of a managed lease's policies: policy:<slug> at
// revision rev with spec as its document's spec.
func policyEntry(slug string, rev int64, spec string) map[string]any {
	return map[string]any{
		"scope": "policy:" + slug, "revision": rev, "digest": specDigest(spec), "head_seq": 0,
		"document": map[string]any{
			"apiVersion": v1alpha1.APIVersion, "kind": v1alpha1.Kind,
			"metadata": map[string]any{"name": slug}, "spec": json.RawMessage(spec),
		},
	}
}

// fakeSandboxes is a runtime whose list the test and the fake load write.
type fakeSandboxes struct {
	mu sync.Mutex
	m  map[string]string // name to state
}

func (f *fakeSandboxes) set(name, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if state == "" {
		delete(f.m, name)
		return
	}
	f.m[name] = state
}

func (f *fakeSandboxes) List() ([]brigruntime.Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []brigruntime.Instance
	for name, state := range f.m {
		out = append(out, brigruntime.Instance{Name: name, State: state})
	}
	return out, nil
}

func (f *fakeSandboxes) Stop(string) error { return nil }
func (f *fakeSandboxes) Running(name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[name] == "running", nil
}

// createEnv is a managed host whose runtime is a fakeSandboxes and whose
// load records what it is asked and starts nothing but an entry in the
// fake list. No VM boots.
type createEnv struct {
	*managedCmdEnv
	rt *fakeSandboxes

	cmu     sync.Mutex
	loads   []createRequest
	started int
	// alter, when set, changes what the fake load resolved.
	alter func(*loadedSandbox)
	// boots are the boot records of what the fake load started.
	boots map[string]bootInfo
}

func newCreateEnv(t *testing.T) *createEnv {
	t.Helper()
	c := &createEnv{managedCmdEnv: newEmptyManagedCmdEnv(t), rt: &fakeSandboxes{m: map[string]string{}}, boots: map[string]bootInfo{}}
	// A create reads brig's session index, which is not to be the real one.
	t.Setenv("BRIG_STATE_DIR", c.stateDir)
	c.cfg.boots = func() map[string]bootInfo {
		c.cmu.Lock()
		defer c.cmu.Unlock()
		return maps.Clone(c.boots)
	}
	c.cfg.runtime = ofKind(func() (sandboxRuntime, error) { return c.rt, nil }, "hull")
	c.cfg.contain.load = c.load
	// A remove takes the sandbox out of the list, as the runtime would.
	c.cfg.contain.remove = func(sandbox string, _ func() string) readBack {
		c.mu.Lock()
		c.ran = append(c.ran, "remove "+sandbox)
		c.mu.Unlock()
		c.rt.set(sandbox, "")
		return readBack{State: stateAbsent, Confirmed: true}
	}
	return c
}

func (c *createEnv) load(req createRequest) (*loadedSandbox, error) {
	c.cmu.Lock()
	c.loads = append(c.loads, req)
	alter := c.alter
	c.cmu.Unlock()
	name := "brig-" + req.Profile + "-" + req.Name
	l := &loadedSandbox{
		Sandbox: name,
		Network: "isolated",
		Egress:  policy.Merge(req.Policies.Docs),
		start: func() error {
			c.cmu.Lock()
			c.started++
			at := c.clock.now()
			c.boots[name] = bootInfo{BootedAt: at}
			c.cmu.Unlock()
			c.rt.set(name, "running")
			// As a boot does: the hook is told once the runtime has it.
			req.Booted(wrap.BootedRun{Sandbox: name, Ref: req.Profile + "@" + req.Name, Boot: wrap.BootRecord{BootedAt: at}})
			return nil
		},
	}
	if alter != nil {
		alter(l)
	}
	return l, nil
}

// boot reports a boot of sandbox to the last create loaded, and records it as
// brig does.
func (c *createEnv) boot(sandbox string) {
	c.cmu.Lock()
	at, booted := c.clock.now(), c.loads[len(c.loads)-1].Booted
	c.boots[sandbox] = bootInfo{BootedAt: at}
	c.cmu.Unlock()
	booted(wrap.BootedRun{Sandbox: sandbox, Ref: "ubuntu@build-1", Boot: wrap.BootRecord{BootedAt: at}})
}

func (c *createEnv) counts() (loads, started int) {
	c.cmu.Lock()
	defer c.cmu.Unlock()
	return len(c.loads), c.started
}

// leaseWith makes every lease the room signs carry entries.
func (c *createEnv) leaseWith(entries ...any) {
	c.mr.mu.Lock()
	defer c.mr.mu.Unlock()
	c.mr.policies = func(int) []any { return entries }
}

// createArgs are the args of a create of ubuntu@NAME naming the policy
// triple given.
func createArgs(ref string, rev int64, digest string) string {
	return fmt.Sprintf(`{"cpus":1,"mem_mb":512,"name":"NAME","policy":"%s","policy_digest":"%s","policy_revision":%d,"profile":"ubuntu"}`,
		ref, digest, rev)
}

// createCommand is a create of ubuntu@build-1 naming the triple, signed by
// the deployment and valid for ten minutes from the clock's now.
func (c *createEnv) createCommand(id, ref string, rev int64, digest string) (controlroom.Command, []byte) {
	now := c.clock.now()
	stmt := managedStmtArgs(id, hoststmt.ManagedCreate, "build-1", createArgs(ref, rev, digest), now, now.Add(10*time.Minute))
	return delivered(id, stmt, c.signer.Sign(stmt)), stmt
}

// managedPayload decodes a result as the managed shape it is sent in.
func managedPayload(t *testing.T, r roomResult) managedResult {
	t.Helper()
	var p managedResult
	if err := json.Unmarshal([]byte(r.raw), &p); err != nil {
		t.Fatalf("the result does not parse: %v", err)
	}
	if bytes.Contains([]byte(r.raw), []byte(`"refused"`)) {
		t.Errorf("a managed result carries refused: %s", r.raw)
	}
	return p
}

// checkNotLoaded checks that a create was answered policy_not_loaded and
// that nothing was loaded, started or recorded for it.
func (c *createEnv) checkNotLoaded(t *testing.T, r roomResult) {
	t.Helper()
	got := managedPayload(t, r)
	if got.Confirmed || got.Result.Failure != failurePolicyNotLoaded || got.Detail == "" || got.Result.Policy != "" {
		t.Errorf("result %s, want failed with policy_not_loaded", r.raw)
	}
	if loads, started := c.counts(); loads != 0 || started != 0 {
		t.Errorf("%d loads and %d starts, want none", loads, started)
	}
	if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
		t.Error("a sandbox record was written for a create that started nothing")
	}
}

// A create whose policy the lease carries, with the digest it names, boots
// once and confirms with the triple exactly as the statement named it. The
// lease is not asked for again.
func TestManagedCreateBootsUnderItsLeasedPolicy(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 3, webSpec))
	cmd, stmt := c.createCommand(cid("c1"), "policy:web", 3, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if loads, started := c.counts(); loads != 1 || started != 1 {
		t.Fatalf("%d loads and %d starts, want one of each\n%s", loads, started, c.out)
	}
	r := c.results()[0]
	got := managedPayload(t, r)
	want := managedRecord{Op: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt),
		Policy: "policy:web", PolicyRevision: 3, PolicyDigest: specDigest(webSpec)}
	if !got.Confirmed || got.Detail == "" || got.Result != want {
		t.Errorf("result %s, want confirmed with %+v", r.raw, want)
	}
	var inner map[string]json.RawMessage
	_ = json.Unmarshal([]byte(r.raw), &struct {
		Result *map[string]json.RawMessage `json:"result"`
	}{&inner})
	if _, ok := inner["failure"]; ok {
		t.Errorf("a confirmed create carries failure: %s", r.raw)
	}
	if n := c.mr.requests(); n != 1 {
		t.Errorf("%d lease requests, want the agent's first alone", n)
	}
	c.cmu.Lock()
	req := c.loads[0]
	c.cmu.Unlock()
	if req.Profile != "ubuntu" || req.Name != "build-1" || req.CPUs != 1 || req.MemMB != 512 || len(req.Policies.Docs) != 1 {
		t.Errorf("load asked for %+v", req)
	}
	lines := managedJournalLines(t, c.stateDir)
	if len(lines) != 2 || lines[0].State != managedAccepted || lines[1].State != managedDone {
		t.Errorf("journal = %+v, want accepted then done", lines)
	}
}

// A server may write the list of routes into every policy it signs.
func TestManagedCreateBootsUnderALeasedPolicyWithNoRoutes(t *testing.T) {
	const spec = `{"egress":{"default":"deny","allow":[{"host":"a.example.com"}]},"routes":[]}`
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 3, spec))
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 3, specDigest(spec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if r := c.results()[0]; !managedPayload(t, r).Confirmed {
		t.Errorf("result %s, want confirmed", r.raw)
	}
}

// A created sandbox is this deployment's in the agent's view, bound by a run
// journal line that names the boot and the policy it runs under, so a kill
// and a credential revoke for it run rather than be refused unknown_sandbox.
func TestManagedCreatedSandboxIsThisDeployments(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 3, webSpec))
	op := func(name string) readBack {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.ran = append(c.ran, name)
		return readBack{State: stateStopped, Confirmed: true}
	}
	c.cfg.contain.kill = func(sandbox string) readBack { return op("kill " + sandbox) }
	c.cfg.contain.revoke = func(sandbox, _ string) readBack { return op("revoke " + sandbox) }
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 3, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })

	view := newSandboxView(c.stateDir, c.deployment, c.rt, c.cfg.boots)
	if at, ok := view.Live(managedSandbox); !ok || !at.Equal(c.clock.now()) {
		t.Fatalf("Live = %v, %v, want the boot the create made", at, ok)
	}
	if got := view.RunningScopes()[managedSandbox]; got != "policy:web" {
		t.Errorf("the journaled scope is %q, want policy:web", got)
	}
	if got := snapshotOf(t, view); got.Sandbox != managedSandbox || got.Ref != "ubuntu@build-1" {
		t.Errorf("snapshot holds %+v", got)
	}

	var cmds []controlroom.Command
	for i, o := range []string{hoststmt.OpRevokeCredentials, hoststmt.OpKill} {
		stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": o})
		cmds = append(cmds, delivered("k"+fmt.Sprint(i), stmt, c.signer.Sign(stmt)))
	}
	// Queued once the second agent polls: the first agent's last poll can
	// still be open, and would take a command queued before that.
	c.runDelivering(t, func() bool { return len(c.results()) == 3 }, cmds...)
	for _, r := range c.results()[1:] {
		if !r.payload.Confirmed || r.payload.Result.Refused != "" {
			t.Errorf("%s answered %s, want confirmed", r.id, r.raw)
		}
	}
	if got := c.ops(); !slices.Contains(got, "kill "+managedSandbox) || !slices.Contains(got, "revoke "+managedSandbox) {
		t.Errorf("ops = %q, want the kill and the revoke", got)
	}
}

// bootRuntime is a runtime that boots nothing and says each step worked.
type bootRuntime struct{ brigruntime.Runtime }

func (*bootRuntime) Kind() string                          { return "hull" }
func (*bootRuntime) Bin() string                           { return "hull" }
func (*bootRuntime) Running(string) (bool, error)          { return false, nil }
func (*bootRuntime) Remove(string) error                   { return nil }
func (*bootRuntime) PinsDigest() bool                      { return false }
func (*bootRuntime) Probe(brigruntime.ExecSpec) bool       { return true }
func (*bootRuntime) List() ([]brigruntime.Instance, error) { return nil, nil }
func (*bootRuntime) Run(brigruntime.RunSpec) error         { return nil }

// fakerProfile makes the profile faker the one the real load finds, on a state
// directory of its own, which it returns. BRIG_WORKSPACE is set, as the
// service of an agent could have it.
func fakerProfile(t *testing.T) (state string) {
	t.Helper()
	dir, state := t.TempDir(), t.TempDir()
	t.Setenv("BRIG_PROFILE_DIR", dir)
	t.Setenv("BRIG_STATE_DIR", state)
	t.Setenv("BRIG_WORKSPACE", t.TempDir())
	t.Setenv("BRIG_VERIFY", "off")
	body := "name: faker\nimage: img\nguestHome: /home/faker\nbinary: agent\nmem: 1024\ncpus: 1\n"
	if err := os.WriteFile(filepath.Join(dir, "faker.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	return state
}

// The real load passes the boot on: a start through wrap tells the create of
// the sandbox, its ref and its boot record.
func TestManagedLoadTellsOfTheBoot(t *testing.T) {
	homes := newSandboxHomes(fakerProfile(t), managedConnector)
	var told []wrap.BootedRun
	l, err := sandboxOps{rt: &bootRuntime{}, logf: t.Logf}.load(createRequest{Profile: "faker", Name: "build-1",
		Home: homes.path("brig-faker-build-1"), CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}, Booted: func(b wrap.BootedRun) { told = append(told, b) }})
	if err != nil {
		t.Fatal(err)
	}
	// Whether the guest answers is not what this is about.
	if err := l.start(); err != nil {
		t.Logf("start: %v", err)
	}
	if len(told) != 1 || told[0].Sandbox != l.Sandbox || told[0].Ref != "faker@build-1" || told[0].Boot.BootedAt.IsZero() {
		t.Errorf("told of %+v, want the one boot of %s", told, l.Sandbox)
	}
}

// sharesRuntime is a bootRuntime that keeps what each boot was to mount.
type sharesRuntime struct {
	bootRuntime
	shares []brigruntime.Share
}

func (r *sharesRuntime) Run(s brigruntime.RunSpec) error {
	r.shares = append(r.shares, s.Shares...)
	return nil
}

// plantSession has brig's session index under state remember a session for
// sandbox on home, with a file a person left there, and returns that file and
// the index.
func plantSession(t *testing.T, state, ref, sandbox, home string, ephemeral bool) (work, index string) {
	t.Helper()
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	work = filepath.Join(home, "work")
	if err := os.WriteFile(work, []byte("a person's"), 0o600); err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(map[string]any{ref: map[string]any{
		"home": home, "sandbox": sandbox, "ephemeral": ephemeral, "runtime": "hull"}})
	if err != nil {
		t.Fatal(err)
	}
	index = filepath.Join(state, "sessions.json")
	if err := os.WriteFile(index, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	return work, index
}

// The real load mounts the home the agent names and no other, whatever brig
// remembers for the name or BRIG_WORKSPACE says. A create refuses such a name
// before the load; this is what holds when a session appears after that. A
// load with no home named is refused, as it would fall back on those.
func TestManagedLoadMountsOnlyTheAgentsHome(t *testing.T) {
	const sandbox = "brig-faker-build-1"
	for _, ephemeral := range []bool{false, true} {
		t.Run(fmt.Sprint("ephemeral ", ephemeral), func(t *testing.T) {
			state := fakerProfile(t)
			planted := t.TempDir()
			if ephemeral {
				planted = filepath.Join(state, "homes", sandbox)
			}
			work, _ := plantSession(t, state, "faker@build-1", sandbox, planted, ephemeral)
			homes := newSandboxHomes(state, managedConnector)
			if err := homes.fresh(sandbox); err != nil {
				t.Fatal(err)
			}
			rt := &sharesRuntime{}
			req := createRequest{Profile: "faker", Name: "build-1", Home: homes.path(sandbox), CPUs: 1, MemMB: 512,
				Policies: &wrap.PolicySet{}}
			l, err := sandboxOps{rt: rt, logf: t.Logf}.load(req)
			if err != nil {
				t.Fatal(err)
			}
			if err := l.start(); err != nil {
				t.Logf("start: %v", err)
			}
			if len(rt.shares) != 1 || rt.shares[0].Host != homes.path(sandbox) {
				t.Errorf("the boot mounts %+v, want %s alone", rt.shares, homes.path(sandbox))
			}
			if b, err := os.ReadFile(work); err != nil || string(b) != "a person's" {
				t.Errorf("the planted home was touched: %q (%v)", b, err)
			}
			req.Home = ""
			if _, err := (sandboxOps{rt: rt, logf: t.Logf}).load(req); err == nil {
				t.Error("a load with no home of the agent's was let through")
			}
		})
	}
}

// A person's first run of the same name can hold the sandbox through a pull or
// a question. The create gives up instead of holding up every other sandbox of
// the host, says why, and boots nothing.
func TestManagedCreateGivesUpWaitingForAPersonsRun(t *testing.T) {
	const sandbox = "brig-faker-build-1"
	state := fakerProfile(t)
	shortLockWait(t)
	homes := newSandboxHomes(state, managedConnector)
	if err := homes.fresh(sandbox); err != nil {
		t.Fatal(err)
	}
	rt := &sharesRuntime{}
	l, err := sandboxOps{rt: rt, logf: t.Logf}.load(createRequest{Profile: "faker", Name: "build-1",
		Home: homes.path(sandbox), CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}})
	if err != nil {
		t.Fatal(err)
	}
	free, err := (&wrap.Config{VMName: sandbox, Runtime: &opsRuntime{kind: "hull"}}).LockForRemoval()
	if err != nil {
		t.Fatal(err)
	}
	defer free()
	done := make(chan error, 1)
	go func() { done <- l.start() }()
	select {
	case err := <-done:
		if !errors.Is(err, wrap.ErrLockWait) {
			t.Errorf("err = %v, want ErrLockWait", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the create still waits for the other command")
	}
	if len(rt.shares) != 0 {
		t.Errorf("the create booted a sandbox with %+v", rt.shares)
	}
}

// A create does not resume a session that brig remembers for its name, whether
// a person gave it a directory with --workspace or brig made its guest home,
// and whether it is there before the create or appears during the load. It
// starts nothing, says why, and leaves the session and the directory alone. A
// record this agent kept of an earlier boot of the name does not make the
// session its own, nor does the agent's own home when a later boot, of a
// person's run, mounted it.
func TestManagedCreateRefusesARememberedSession(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ephemeral bool
		during    bool
		record    bool
		later     bool // on the agent's home, booted since the record's boot
	}{
		{name: "a --workspace directory"},
		{name: "a guest home brig made", ephemeral: true},
		{name: "during the load", during: true},
		{name: "beside a record of the agent's", record: true},
		{name: "a later run on the agent's home", record: true, later: true},
		{name: "a run on the agent's home, no record of the agent's", later: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			if tc.record {
				c.created(t, "build-1")
			}
			home := t.TempDir()
			if tc.ephemeral {
				home = filepath.Join(c.stateDir, "homes", managedSandbox)
			}
			agents := newSandboxHomes(c.stateDir, managedConnector).path(managedSandbox)
			if tc.later {
				home = agents
				c.booted(managedSandbox, testBoot.Add(time.Minute))
			}
			var work, index string
			plant := func() {
				work, index = plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox, home, tc.ephemeral)
			}
			wantLoads := 0
			if tc.during {
				c.alter, wantLoads = func(*loadedSandbox) { plant() }, 1
			} else {
				plant()
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			if got := managedPayload(t, r); got.Confirmed || !strings.Contains(got.Detail, "is remembered on this host and is not the Control Room's") {
				t.Errorf("result %s, want failed for the remembered session", r.raw)
			}
			if loads, started := c.counts(); loads != wantLoads || started != 0 {
				t.Errorf("%d loads and %d starts, want %d and none", loads, started, wantLoads)
			}
			if b, err := os.ReadFile(work); err != nil || string(b) != "a person's" {
				t.Errorf("the remembered home was touched: %q (%v)", b, err)
			}
			if b, err := os.ReadFile(index); err != nil || !bytes.Contains(b, []byte(managedSandbox)) {
				t.Errorf("the session was dropped: %s (%v)", b, err)
			}
			if _, err := os.Lstat(agents); !tc.later && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a refused create made a guest home (%v)", err)
			}
		})
	}
}

// A create does not start while brig remembers a session of its profile@name
// under another sandbox name, as a run with BRIG_NAME leaves, whether that is
// there before the create or appears during the load: the start would write its
// own entry over it. The entry and the home it names stay as they are. The
// other name is a person's: the agent logs it, and the answer does not hold it.
func TestManagedCreateRefusesASessionOfItsRefUnderAnotherName(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprintf("during the load %v", during), func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			home := t.TempDir()
			var work, index string
			plant := func() {
				work, index = plantSession(t, c.stateDir, "ubuntu@build-1", "brig-mine-build-1", home, false)
			}
			wantLoads := 0
			if during {
				c.alter, wantLoads = func(*loadedSandbox) { plant() }, 1
			} else {
				plant()
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			if got := managedPayload(t, r); got.Confirmed ||
				!strings.Contains(got.Detail, "is remembered on this host under another sandbox name") {
				t.Errorf("result %s, want failed for the session of the ref", r.raw)
			}
			if strings.Contains(r.raw, "brig-mine") {
				t.Errorf("result %s names the person's sandbox", r.raw)
			}
			if !strings.Contains(c.out.String(), "brig-mine-build-1") {
				t.Errorf("the log does not name the person's sandbox:\n%s", c.out)
			}
			if loads, started := c.counts(); loads != wantLoads || started != 0 {
				t.Errorf("%d loads and %d starts, want %d and none", loads, started, wantLoads)
			}
			if b, err := os.ReadFile(work); err != nil || string(b) != "a person's" {
				t.Errorf("the remembered home was touched: %q (%v)", b, err)
			}
			if b, err := os.ReadFile(index); err != nil || !bytes.Contains(b, []byte("brig-mine-build-1")) || !bytes.Contains(b, []byte(home)) {
				t.Errorf("the session was replaced: %s (%v)", b, err)
			}
		})
	}
}

// The home of a create is empty and 0700, whatever an earlier sandbox of the
// name left there. A link left in it is removed, and what it names is not. The
// session of a sandbox of the agent's own that was removed with the runtime's
// tool is no one else's, so the name is taken again.
func TestManagedCreateBootsOnAFreshHome(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	if err := newSandboxRecords(c.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("earlier"),
		Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", BootedAt: testBoot, Started: true}); err != nil {
		t.Fatal(err)
	}
	c.boots[managedSandbox] = bootInfo{BootedAt: testBoot}
	homes := newSandboxHomes(c.stateDir, managedConnector)
	plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox, homes.path(managedSandbox), false)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(homes.path(managedSandbox), "link")); err != nil {
		t.Fatal(err)
	}
	c.alter = func(l *loadedSandbox) {
		start := l.start
		l.start = func() error {
			fi, err := os.Lstat(homes.path(managedSandbox))
			if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
				t.Errorf("the home at the start is %v (%v), want a 0700 directory", fi, err)
			}
			if left, err := os.ReadDir(homes.path(managedSandbox)); err != nil || len(left) != 0 {
				t.Errorf("the home at the start holds %v (%v), want nothing", left, err)
			}
			return start()
		}
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if r := c.results()[0]; !managedPayload(t, r).Confirmed {
		t.Errorf("result %s, want confirmed", r.raw)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "kept" {
		t.Errorf("a file outside the home was touched: %q (%v)", b, err)
	}
	c.cmu.Lock()
	defer c.cmu.Unlock()
	if len(c.loads) != 1 || c.loads[0].Home != homes.path(managedSandbox) {
		t.Errorf("loads = %+v, want one on the agent's home", c.loads)
	}
}

// A session on the home the agent keeps for the name does not refuse a create
// of it while brig's boot records hold no boot for the name: brig rm --all can
// prune the boot and leave the entry. Nor does it need the agent's record. The
// create starts on a home of its own, empty.
func TestManagedCreateTakesASessionOnTheAgentsHome(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record bool
	}{
		{name: "the boot record pruned", record: true},
		{name: "the boot record and the agent's record gone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			if tc.record {
				if err := newSandboxRecords(c.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("earlier"),
					Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", BootedAt: testBoot, Started: true}); err != nil {
					t.Fatal(err)
				}
			}
			work, _ := plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox,
				newSandboxHomes(c.stateDir, managedConnector).path(managedSandbox), false)
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if r := c.results()[0]; !managedPayload(t, r).Confirmed {
				t.Errorf("result %s, want confirmed", r.raw)
			}
			if _, started := c.counts(); started != 1 {
				t.Errorf("%d starts, want one", started)
			}
			if _, err := os.Lstat(work); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the home still holds what an earlier sandbox left (%v)", err)
			}
		})
	}
}

// A start that boots nothing leaves no guest home behind.
func TestManagedCreateThatDidNotBootLeavesNoHome(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.alter = func(l *loadedSandbox) { l.start = func() error { return errors.New("no image") } }
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if r := c.results()[0]; managedPayload(t, r).Confirmed {
		t.Errorf("result %s, want failed", r.raw)
	}
	if _, err := os.Lstat(newSandboxHomes(c.stateDir, managedConnector).path(managedSandbox)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the guest home is still there (%v)", err)
	}
}

// The sandbox boots under the entry's egress with the link-local deny after
// it. The deny is added to what is loaded, not to the lease: the lease kept
// on disk is the bytes the deployment signed, and its entry is as signed.
func TestManagedCreateAppendsTheLinkLocalDeny(t *testing.T) {
	c := newCreateEnv(t)
	spec := `{"egress":{"default":"deny","deny":[{"host":"bad.example.com"}]}}`
	c.leaseWith(policyEntry("web", 1, spec))
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(spec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	c.cmu.Lock()
	if len(c.loads) != 1 {
		c.cmu.Unlock()
		t.Fatalf("%d loads, want one", len(c.loads))
	}
	eg := c.loads[0].Policies.Docs[0].Spec.Egress
	c.cmu.Unlock()
	wantDeny := []v1alpha1.Rule{{Host: "bad.example.com"}, {CIDR: "169.254.0.0/16"}}
	if eg == nil || eg.Default != v1alpha1.EgressDeny || !slices.Equal(eg.Deny, wantDeny) {
		t.Errorf("loaded egress %+v, want the entry's deny then %v", eg, wantDeny)
	}
	kept, err := c.leases.VerifiedManaged(c.rec, c.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	e, err := kept.SandboxPolicy("policy:web", 1, specDigest(spec))
	if err != nil {
		t.Fatal(err)
	}
	if string(e.Spec) != spec || len(e.Document.Spec.Egress.Deny) != 1 {
		t.Errorf("the kept lease's entry changed: spec %s, deny %+v", e.Spec, e.Document.Spec.Egress.Deny)
	}
	if bytes.Contains(kept.Statement, []byte("169.254")) {
		t.Errorf("the kept lease statement holds the agent's deny: %s", kept.Statement)
	}
	if _, err := hostlease.VerifyManagedLease(c.rec, kept.Statement, kept.Signature, kept.KeyID, c.clock.now()); err != nil {
		t.Errorf("the kept lease no longer verifies: %v", err)
	}
}

// The record is written 0600 in a 0700 directory before the boot, is marked
// started only once the start has returned, and holds the signed lease that
// carried the entry, which verifies again from it.
func TestManagedCreateWritesTheSandboxRecord(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 3, webSpec))
	recs := newSandboxRecords(c.stateDir, managedConnector)
	c.alter = func(l *loadedSandbox) {
		start := l.start
		l.start = func() error {
			if _, ok, err := recs.read(managedSandbox); !ok || err != nil {
				t.Errorf("no record before the boot: %v", err)
			}
			err := start()
			// The runtime lists the sandbox now, and the start is not over.
			if r, ok, rerr := recs.read(managedSandbox); !ok || rerr != nil || r.Started || !r.BootedAt.Equal(c.clock.now()) {
				t.Errorf("the record during the start is %+v (%v), want the boot time and it not marked started", r, rerr)
			}
			return err
		}
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 3, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	path := filepath.Join(recs.dir, managedSandbox+".json")
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Errorf("record mode %v, want a regular file 0600", fi.Mode())
	}
	if di, err := os.Stat(recs.dir); err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("record directory mode %v (%v), want 0700", di.Mode(), err)
	}
	rec, ok, err := recs.read(managedSandbox)
	if !ok || err != nil {
		t.Fatalf("record not read: %v", err)
	}
	if !rec.Started {
		t.Error("the record of a started sandbox is not marked started")
	}
	if rec.Command != cid("c1") || rec.Sandbox != managedSandbox || rec.SandboxRef != "ubuntu@build-1" ||
		rec.Policy != "policy:web" || rec.PolicyRevision != 3 || rec.PolicyDigest != specDigest(webSpec) {
		t.Errorf("record %+v", rec)
	}
	l, err := hostlease.VerifyManagedLease(c.rec, rec.LeaseStatement, rec.LeaseSignature, rec.LeaseKeyID, c.clock.now())
	if err != nil {
		t.Fatalf("the recorded lease does not verify: %v", err)
	}
	if _, err := l.SandboxPolicy("policy:web", 3, specDigest(webSpec)); err != nil {
		t.Errorf("the recorded lease does not carry the entry: %v", err)
	}
	kept, _ := c.leases.VerifiedManaged(c.rec, c.clock.now())
	if !bytes.Equal(kept.Statement, rec.LeaseStatement) {
		t.Error("the recorded lease is not the one kept")
	}
	if entries, _ := os.ReadDir(filepath.Dir(recs.dir)); len(entries) == 0 {
		t.Error("the managed directory is empty")
	}
}

// A policy missing from the lease held is looked for in one new lease, and
// the create boots when that lease carries it.
func TestManagedCreateTakesOneNewLeaseForAMissingPolicy(t *testing.T) {
	c := newCreateEnv(t)
	c.mr.mu.Lock()
	c.mr.policies = func(n int) []any {
		if n < 2 {
			return []any{}
		}
		return []any{policyEntry("web", 3, webSpec)}
	}
	c.mr.mu.Unlock()
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 3, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); !got.Confirmed {
		t.Errorf("result %s, want confirmed", c.results()[0].raw)
	}
	if n := c.mr.requests(); n != 2 {
		t.Errorf("%d lease requests, want the first and one more", n)
	}
	if _, started := c.counts(); started != 1 {
		t.Errorf("%d starts, want one", started)
	}
}

// A policy neither the lease held nor one new lease carries is
// policy_not_loaded, after one lease request only, and nothing boots. No
// other policy of the lease is taken in its place.
func TestManagedCreateStillMissingIsPolicyNotLoaded(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("other", 1, webSpec), policyEntry("web", 2, webSpec))
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 3, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	c.checkNotLoaded(t, c.results()[0])
	if n := c.mr.requests(); n != 2 {
		t.Errorf("%d lease requests, want the first and one more", n)
	}
}

// A policy a managed sandbox may not run under is policy_not_loaded and
// boots nothing: a digest other than the entry's, a spec with more than
// egress, egress that does not filter, and an allow rule that reaches the
// link-local range, an allow-all CIDR included.
func TestManagedCreateRefusesAPolicyItMayNotRunUnder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		spec   string
		digest string // the digest the create names; "" is the entry's
	}{
		{name: "digest mismatch", spec: webSpec, digest: specDigest(`{"egress":{"default":"allow"}}`)},
		{name: "non-egress key", spec: `{"egress":{"default":"deny"},"future":{"x":1}}`},
		{name: "empty spec", spec: `{}`},
		{name: "egress without default", spec: `{"egress":{"allow":[{"host":"example.com"}]}}`},
		{name: "allows a link-local address", spec: `{"egress":{"allow":[{"cidr":"169.254.169.254/32"}],"default":"deny"}}`},
		{name: "allows a wider range", spec: `{"egress":{"allow":[{"cidr":"169.0.0.0/8"}],"default":"deny"}}`},
		{name: "allows everything", spec: `{"egress":{"allow":[{"cidr":"0.0.0.0/0"}],"default":"deny"}}`},
		{name: "allows every IPv6 address", spec: `{"egress":{"allow":[{"cidr":"::/0"}],"default":"deny"}}`},
		{name: "allows a link-local host", spec: `{"egress":{"allow":[{"host":"169.254.169.254"}],"default":"deny"}}`},
		{name: "allows link-local with a zero-led length", spec: `{"egress":{"allow":[{"cidr":"169.254.0.0/016"}],"default":"deny"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, tc.spec))
			digest := tc.digest
			if digest == "" {
				digest = specDigest(tc.spec)
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, digest)
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			c.checkNotLoaded(t, c.results()[0])
		})
	}
}

// A prefix length written with leading zeros is the policy's own way of
// writing that length: 10.0.0.0/08 is 10.0.0.0/8, which does not reach the
// link-local range, so the create boots under it. The sandbox's policy holds
// the length as 8, as a runtime may read lengths strictly.
func TestManagedCreateReadsAZeroLedPrefixLength(t *testing.T) {
	const spec = `{"egress":{"allow":[{"cidr":"10.0.0.0/08"}],"default":"deny","deny":[{"cidr":"192.168.0.0/016"}]}}`
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, spec))
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(spec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); !got.Confirmed {
		t.Errorf("result %s, want confirmed", c.results()[0].raw)
	}
	c.cmu.Lock()
	loads := c.loads
	c.cmu.Unlock()
	if len(loads) != 1 {
		t.Fatalf("%d loads, want one", len(loads))
	}
	eg := loads[0].Policies.Docs[0].Spec.Egress
	if len(eg.Allow) != 1 || eg.Allow[0].CIDR != "10.0.0.0/8" || len(eg.Deny) < 1 || eg.Deny[0].CIDR != "192.168.0.0/16" {
		t.Errorf("the sandbox's egress allows %+v and denies %+v, want the lengths written as 8 and 16", eg.Allow, eg.Deny)
	}
}

// What wrap.Load resolved is checked before the boot: a name other than the
// statement's, an unfiltered egress, a network that is not the sandbox's
// own, or an egress without the link-local deny fails, and nothing starts.
// These are not policy failures, so no failure key is sent.
func TestManagedCreateChecksTheLoadedSandbox(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*loadedSandbox)
	}{
		{"name mismatch", func(l *loadedSandbox) { l.Sandbox = "brig-ubuntu-build-2" }},
		{"unfiltered", func(l *loadedSandbox) { l.Egress = policy.Egress{} }},
		{"shared network", func(l *loadedSandbox) { l.Network = "shared" }},
		{"offline network", func(l *loadedSandbox) { l.Network = "none" }},
		{"no link-local deny", func(l *loadedSandbox) { l.Egress.Deny = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.alter = tc.alter
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			got := managedPayload(t, r)
			if got.Confirmed || got.Result.Failure != "" || got.Detail == "" {
				t.Errorf("result %s, want failed with a detail and no failure key", r.raw)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
			if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
				t.Error("a record was written for a sandbox that failed its checks")
			}
		})
	}
}

// A sandbox already on the runtime under the name, which this agent did not
// create, is not taken over or replaced: the create fails and boots nothing.
func TestManagedCreateRefusesATakenName(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.rt.set(managedSandbox, "exited")
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	r := c.results()[0]
	if got := managedPayload(t, r); got.Confirmed || got.Result.Failure != "" {
		t.Errorf("result %s, want failed with no failure key", r.raw)
	}
	if loads, started := c.counts(); loads != 0 || started != 0 {
		t.Errorf("%d loads and %d starts, want none", loads, started)
	}
	if got := c.ops(); len(got) != 0 {
		t.Errorf("ops ran: %q", got)
	}
}

// A name a run takes while the create loads is refused as one that was there
// before: nothing is started, so the run's sandbox is neither replaced nor
// given the create's secrets, and no record claims it.
func TestManagedCreateRefusesANameTakenDuringTheLoad(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.alter = func(l *loadedSandbox) { c.rt.set(l.Sandbox, "running") }
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	r := c.results()[0]
	if got := managedPayload(t, r); got.Confirmed || got.Result.Failure != "" ||
		!strings.Contains(got.Detail, "that this agent did not create is already on this host") {
		t.Errorf("result %s, want failed because the name is taken", r.raw)
	}
	if loads, started := c.counts(); loads != 1 || started != 0 {
		t.Errorf("%d loads and %d starts, want one load and no start", loads, started)
	}
	if up, _ := c.rt.Running(managedSandbox); !up || len(c.ops()) != 0 {
		t.Errorf("the run's sandbox is up %v after %q, want it left alone", up, c.ops())
	}
	if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
		t.Error("a record claims the run's sandbox")
	}
}

// placedRuntime is a whole runtime of kind hull whose list is a
// fakeSandboxes, so the agent asks the session index about its places.
type placedRuntime struct {
	brigruntime.Runtime
	sb *fakeSandboxes
}

func (placedRuntime) Kind() string                            { return "hull" }
func (placedRuntime) Bin() string                             { return "/usr/local/bin/hull" }
func (placedRuntime) Stop(string) error                       { return nil }
func (r placedRuntime) List() ([]brigruntime.Instance, error) { return r.sb.List() }
func (r placedRuntime) Running(name string) (bool, error)     { return r.sb.Running(name) }

// A name the session index records in another containerd namespace or address
// is not in the runtime's list, and its sandbox may run there. The create is
// refused before the load, says where the name is, and boots nothing. So is
// one whose name is recorded there only during the load, just before the
// start. One recorded in the agent's own place is a session of someone else's,
// and is refused as one.
func TestManagedCreateRefusesANameOfAnotherPlace(t *testing.T) {
	// Only hull on Linux keeps its sandboxes in containerd.
	if goruntime.GOOS != "linux" {
		t.Skip("hull keeps no sandbox in containerd on " + goruntime.GOOS)
	}
	for _, tc := range []struct {
		name, place string
		during      bool // the name is recorded during the load
		own         bool // the place is the agent's
	}{
		{name: "another namespace", place: "brig"},
		{name: "another address", place: "default at /run/other/containerd.sock"},
		{name: "another namespace, during the load", place: "brig", during: true},
		{name: "the agent's place", place: "default", own: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			state := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", state)
			t.Setenv("CONTAINERD_NAMESPACE", "")
			t.Setenv("CONTAINERD_ADDRESS", "")
			index := filepath.Join(state, "sessions.json")
			before := []byte(`{"ubuntu@build-1":{"home":"/nowhere","sandbox":"` + managedSandbox +
				`","runtime":"hull","place":"` + tc.place + `"}}`)
			record := func() {
				if err := os.WriteFile(index, before, 0o600); err != nil {
					t.Error(err)
				}
			}
			wantLoads := 0
			if tc.during {
				c.alter, wantLoads = func(*loadedSandbox) { record() }, 1
			} else {
				record()
			}
			c.cfg.runtime = func() (sandboxRuntime, error) { return placedRuntime{sb: c.rt}, nil }
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			got := managedPayload(t, r)
			loads, started := c.counts()
			want := "recorded in another containerd namespace or address; nothing was started"
			if tc.own {
				want = "is remembered on this host and is not the Control Room's"
			}
			if got.Confirmed || !strings.Contains(got.Detail, want) {
				t.Errorf("result %s, want failed saying %q", r.raw, want)
			}
			if loads != wantLoads || started != 0 {
				t.Errorf("%d loads and %d starts, want %d and none", loads, started, wantLoads)
			}
			if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
				t.Error("a record claims the sandbox of the other place")
			}
			if after, err := os.ReadFile(index); err != nil || !bytes.Equal(after, before) {
				t.Errorf("the session index was rewritten: %s (%v)", after, err)
			}
		})
	}
}

// A create whose new lease is refused host_revoked ends the agent with an
// error no restart fixes at once, not at the held lease's half-life: the
// clock does not move, so only the refusal can make the agent ask again.
func TestManagedCreateRefusedLeaseEndsTheAgent(t *testing.T) {
	c := newCreateEnv(t)
	done, _ := c.start(t)
	if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", c.out)
	}
	c.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"admin"}}`)
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	err := ended(t, done)
	if !errors.Is(err, ErrNoRestart) || !errors.Is(err, hostlease.ErrRevoked) {
		t.Fatalf("err = %v, want a revocation no restart fixes\n%s", err, c.out)
	}
	if n := c.mr.requests(); n != 3 {
		t.Errorf("%d lease requests, want the first, the create's and the step's", n)
	}
	if loads, started := c.counts(); loads != 0 || started != 0 {
		t.Errorf("%d loads and %d starts, want none", loads, started)
	}
	if rec, lerr := c.store.Load(c.deployment); lerr != nil || !rec.Revoked {
		t.Errorf("revoked = %v (%v), want the record marked revoked", rec.Revoked, lerr)
	}
}

// A create whose lease request the deployment answers with an error, or does
// not answer in time, says nothing of its policy: it stays accepted and is not
// answered. Delivered again once a lease that carries the policy can be had, it
// boots, once.
func TestManagedCreateWaitsForALeaseThatCouldNotBeHad(t *testing.T) {
	for _, during := range []string{"503", "timeout"} {
		t.Run(during, func(t *testing.T) {
			c := newCreateEnv(t)
			c.cfg.LeaseDeps.LeaseTimeout = 5 * time.Second
			if during == "timeout" {
				c.cfg.LeaseDeps.LeaseTimeout = time.Second
			}
			done, cancel := c.start(t)
			if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
				t.Fatalf("the gate did not open:\n%s", c.out)
			}
			if during == "503" {
				c.mr.answer(http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`)
			} else {
				c.mr.mu.Lock()
				c.mr.hang = true
				c.mr.mu.Unlock()
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			if !waitFor(t, func() bool { return c.logged("left unfinished until it is delivered again") }) {
				t.Fatalf("the create was not left unfinished: %+v\n%s", c.results(), c.out)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 1 || lines[0].State != managedAccepted {
				t.Errorf("journal = %+v, want the accepted line alone", lines)
			}
			if got := c.results(); len(got) != 0 {
				t.Errorf("the create was answered: %+v", got)
			}
			if loads, started := c.counts(); loads != 0 || started != 0 {
				t.Errorf("%d loads and %d starts, want none", loads, started)
			}

			c.mr.answer(0, "")
			c.mr.mu.Lock()
			c.mr.hang = false
			c.mr.mu.Unlock()
			c.leaseWith(policyEntry("web", 1, webSpec))
			// The failed request keeps the next one back until then.
			c.clock.add(renewRetryMin)
			// A delivery is dropped while the last one is still in flight, so
			// it is delivered as the deployment does, until it is answered.
			ok := waitFor(t, func() bool {
				if len(c.results()) == 0 {
					c.deliver(cmd)
				}
				return len(c.results()) > 0
			})
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("the create was never answered:\n%s", c.out)
			}
			if got := managedPayload(t, c.results()[0]); !got.Confirmed {
				t.Errorf("result %s, want confirmed", c.results()[0].raw)
			}
			if _, started := c.counts(); started != 1 {
				t.Errorf("%d starts, want one", started)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 2 || lines[1].State != managedDone {
				t.Errorf("journal = %+v, want the accepted line and a done line", lines)
			}
		})
	}
}

// A create left unanswered because its lease request failed, and delivered
// again only after its not_after, is answered with a detail that is true of
// it: the agent never stopped, so the answer must not say that it did.
func TestManagedCreateExpiredAfterALeaseThatCouldNotBeHad(t *testing.T) {
	c := newCreateEnv(t)
	done, cancel := c.start(t)
	if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", c.out)
	}
	c.mr.answer(http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`)
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	if !waitFor(t, func() bool { return c.logged("left unfinished until it is delivered again") }) {
		t.Fatalf("the create was not left unfinished: %+v\n%s", c.results(), c.out)
	}
	if got := c.results(); len(got) != 0 {
		t.Errorf("the create was answered: %+v", got)
	}

	c.mr.answer(0, "")
	c.clock.add(10 * time.Minute)
	// A delivery is dropped while the last one is still in flight, so it is
	// delivered as the deployment does, until it is answered.
	ok := waitFor(t, func() bool {
		if len(c.results()) == 0 {
			c.deliver(cmd)
		}
		return len(c.results()) > 0
	})
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the create was never answered:\n%s", c.out)
	}
	want := "the create was not finished before its not_after, so nothing more was done"
	if got := managedPayload(t, c.results()[0]); got.Confirmed || got.Detail != want {
		t.Errorf("result %s, want failed with the detail %q", c.results()[0].raw, want)
	}
	if loads, started := c.counts(); loads != 0 || started != 0 {
		t.Errorf("%d loads and %d starts, want none", loads, started)
	}
}

// A create whose start the agent's stop made fail, and whose cleanup could not
// remove the sandbox it booted, is journaled as done all the same, so a
// redelivery is answered from the journal, and its record stays: left for the next agent, the failed remove has
// taken brig's boot record with it, and the next agent would take the sandbox
// for another run's and drop the record a remove needs.
func TestManagedCreateCutOffByAStopWithAStuckCleanupIsDone(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	starting, stopped := make(chan struct{}), make(chan struct{})
	c.alter = func(l *loadedSandbox) {
		l.start = func() error {
			c.rt.set(l.Sandbox, "running")
			c.boot(l.Sandbox)
			close(starting)
			<-stopped
			return errors.New("signal: terminated")
		}
	}
	c.cfg.contain.remove = func(sandbox string, _ func() string) readBack {
		return readBack{State: "running", Detail: "still there"}
	}
	done, cancel := c.start(t)
	if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", c.out)
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	if !waitFor(t, func() bool {
		select {
		case <-starting:
			return true
		default:
			return false
		}
	}) {
		t.Fatalf("the create did not get to its start:\n%s", c.out)
	}
	cancel()
	close(stopped)
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	lines := managedJournalLines(t, c.stateDir)
	if len(lines) != 2 || lines[1].State != managedDone {
		t.Fatalf("journal = %+v, want the create done", lines)
	}
	// The post may not get out as the agent stops; a redelivery is answered
	// from this line.
	if r := lines[1].Result; r == nil || r.Confirmed || !strings.Contains(r.Detail, "could not be removed") {
		t.Errorf("journaled %+v, want failed, saying what it left could not be removed", r)
	}
	if _, kept, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); !kept {
		t.Error("the record of the sandbox left behind was deleted")
	}
}

// The same holds for the next agent's reconcile of a create an agent died
// during: when its remove of what the create booted fails as the agent stops,
// the create is journaled as done and its record stays.
func TestManagedCreateReconciledDuringAStopWithAStuckRemoveIsDone(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	cmd, stmt := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	now := c.clock.now()
	if err := newManagedJournal(c.stateDir, managedConnector).append(managedEntry{Time: now, ID: cid("c1"), State: managedAccepted,
		Kind: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// Running, booted by this create a minute ago, and not marked started.
	c.rt.set(managedSandbox, "running")
	at := now.Add(-time.Minute)
	c.boots[managedSandbox] = bootInfo{BootedAt: at}
	if err := newSandboxRecords(c.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("c1"),
		Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", Policy: "policy:web", PolicyRevision: 1,
		PolicyDigest: specDigest(webSpec), BootedAt: at}); err != nil {
		t.Fatal(err)
	}
	removing, stopped := make(chan struct{}), make(chan struct{})
	c.cfg.contain.remove = func(string, func() string) readBack {
		close(removing)
		<-stopped
		return readBack{State: "running", Detail: "still there"}
	}
	done, cancel := c.start(t)
	if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", c.out)
	}
	c.deliver(cmd)
	if !waitFor(t, func() bool {
		select {
		case <-removing:
			return true
		default:
			return false
		}
	}) {
		t.Fatalf("the reconcile did not get to its remove:\n%s", c.out)
	}
	cancel()
	close(stopped)
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	lines := managedJournalLines(t, c.stateDir)
	if n := len(lines); n != 2 || lines[n-1].State != managedDone || lines[n-1].Result == nil ||
		!strings.Contains(lines[n-1].Result.Detail, "could not be removed") {
		t.Fatalf("journal = %+v, want the create done, saying what it left could not be removed", lines)
	}
	if _, kept, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); !kept {
		t.Error("the record of the sandbox left behind was deleted")
	}
}

// A create the agent's own stop made fail, in the request for a lease or in
// the start, is not journaled as done and not answered: the next agent runs
// it again when it is delivered again, and confirms it.
func TestManagedCreateCutOffByAStopIsNotDone(t *testing.T) {
	for _, during := range []string{"fetch", "start"} {
		t.Run(during, func(t *testing.T) {
			c := newCreateEnv(t)
			if during == "start" {
				c.leaseWith(policyEntry("web", 1, webSpec))
			}
			starting, stopped := make(chan struct{}), make(chan struct{})
			c.alter = func(l *loadedSandbox) {
				l.start = func() error {
					close(starting)
					<-stopped
					return errors.New("signal: terminated")
				}
			}
			done, cancel := c.start(t)
			if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
				t.Fatalf("the gate did not open:\n%s", c.out)
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			if during == "fetch" {
				c.mr.mu.Lock()
				c.mr.hang = true
				c.mr.mu.Unlock()
			}
			c.deliver(cmd)
			if !waitFor(t, func() bool {
				if during == "fetch" {
					return c.mr.requests() == 2
				}
				select {
				case <-starting:
					return true
				default:
					return false
				}
			}) {
				t.Fatalf("the create did not get to its %s:\n%s", during, c.out)
			}
			cancel()
			close(stopped)
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 1 || lines[0].State != managedAccepted {
				t.Fatalf("journal = %+v, want the accepted line alone", lines)
			}
			if got := c.results(); len(got) != 0 {
				t.Fatalf("a create cut off by the stop was answered: %+v", got)
			}

			c.mr.mu.Lock()
			c.mr.hang = false
			c.mr.mu.Unlock()
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.alter = nil
			// The stopped agent's last poll can still be open at the test
			// server, which hands a queued command to the first poll it
			// answers. The command is queued once the new agent polls.
			polled := c.polls()
			done, cancel = c.start(t)
			ok := waitFor(t, func() bool { return c.polls() >= polled+2 })
			if ok {
				c.deliver(cmd)
				ok = waitFor(t, func() bool { return len(c.results()) == 1 })
			}
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("after the restart: %d polls, %d results, ops %q\n%s", c.polls(), len(c.results()), c.ops(), c.out)
			}
			if got := managedPayload(t, c.results()[0]); !got.Confirmed {
				t.Errorf("after the restart the create was answered %s, want confirmed", c.results()[0].raw)
			}
			if _, started := c.counts(); started != 1 {
				t.Errorf("%d starts after the restart, want one", started)
			}
		})
	}
}

// A start that fails, or a read-back after it that fails or is not running, is
// answered failed, and what the start booted is removed and its record
// deleted, so a later create of the name is not refused as already there.
// When that remove does not confirm, the detail says so and what the
// runtime lists, and the record stays for a remove to find.
func TestManagedCreateCleansUpAFailedStart(t *testing.T) {
	for _, tc := range []struct {
		name     string
		state    string // what the start leaves listed; "" is nothing
		startErr error
		listErr  error // what the read-back after the start fails with
		stuck    bool  // the cleanup's remove does not confirm
		homeLeft bool  // the cleanup's remove confirms, but leaves the home
		noBoot   bool  // the start fails before it boots anything
		want     string
	}{
		{name: "start fails", state: "running", startErr: errors.New("boom"), want: "did not start: boom; what it left was removed"},
		{name: "start fails, nothing left", startErr: errors.New("boom"), want: "did not start: boom; what it left was removed"},
		{name: "start fails before the boot", startErr: errors.New("boom"), noBoot: true, want: "did not start: boom; it left no sandbox, and its record deleted"},
		{name: "reads back stopped", state: "stopped", want: "reads back as stopped; what it left was removed"},
		{name: "reads back absent", want: "reads back as absent; what it left was removed"},
		{name: "list fails", state: "running", listErr: errors.New("no list"), want: "could not be read back: no list; what it left was removed"},
		{name: "list fails, cleanup fails", state: "running", listErr: errors.New("no list"), stuck: true, want: "could not be read back: no list; what it left could not be removed"},
		{name: "cleanup fails", state: "exited", startErr: errors.New("boom"), stuck: true, want: "could not be removed, and the runtime lists it as exited: still there"},
		{name: "cleanup leaves the home", state: "running", startErr: errors.New("boom"), homeLeft: true, want: "did not start: boom; the sandbox was removed, but its guest home could not be deleted, and its record deleted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.alter = func(l *loadedSandbox) {
				l.start = func() error {
					c.cmu.Lock()
					c.started++
					c.cmu.Unlock()
					c.rt.set(l.Sandbox, tc.state)
					if !tc.noBoot {
						c.boot(l.Sandbox)
					}
					return tc.startErr
				}
			}
			if tc.listErr != nil {
				// The list answers before the start and fails after it.
				c.cfg.contain.list = func() ([]brigruntime.Instance, error) {
					if _, started := c.counts(); started > 0 {
						return nil, tc.listErr
					}
					return c.rt.List()
				}
			}
			if tc.stuck {
				c.cfg.contain.remove = func(sandbox string, _ func() string) readBack {
					c.mu.Lock()
					c.ran = append(c.ran, "remove "+sandbox)
					c.mu.Unlock()
					return readBack{State: "exited", Detail: "still there"}
				}
			}
			if tc.homeLeft {
				c.cfg.contain.remove = func(sandbox string, _ func() string) readBack {
					c.mu.Lock()
					c.ran = append(c.ran, "remove "+sandbox)
					c.mu.Unlock()
					c.rt.set(sandbox, "")
					return readBack{State: stateAbsent, Confirmed: true, Detail: "the sandbox was removed, but its guest home could not be deleted"}
				}
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			got := managedPayload(t, r)
			if got.Confirmed || got.Result.Failure != "" || !strings.Contains(got.Detail, tc.want) {
				t.Errorf("result %s, want failed with a detail that says %q", r.raw, tc.want)
			}
			want := 1
			if tc.noBoot {
				want = 0
			}
			if n := strings.Count(strings.Join(c.ops(), "\n"), "remove "+managedSandbox); n != want {
				t.Errorf("ops = %q, want %d removes", c.ops(), want)
			}
			_, kept, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox)
			if kept != tc.stuck {
				t.Errorf("record kept %v, want %v", kept, tc.stuck)
			}
		})
	}
}

// A create the journal does not know, delivered at or after its not_after,
// is answered expired and never boots.
func TestManagedExpiredCreateNeverBoots(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	now := c.clock.now()
	stmt := managedStmtArgs(cid("c1"), hoststmt.ManagedCreate, "build-1", createArgs("policy:web", 1, specDigest(webSpec)),
		now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	c.deliver(delivered(cid("c1"), stmt, c.signer.Sign(stmt)))
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); got.Confirmed || got.Detail != "expired" {
		t.Errorf("result %s, want expired", c.results()[0].raw)
	}
	if loads, started := c.counts(); loads != 0 || started != 0 {
		t.Errorf("%d loads and %d starts, want none", loads, started)
	}
}

// A create accepted and never done is reconciled from its record and the
// runtime: a sandbox under a record of this command marked started confirms,
// running or stopped, with no remove and no second start, and the answer says
// its state; one this command's record names with no mark is removed and the
// create runs again while it is valid, or is answered failed after; and one
// recorded for another command, or whose boot is not the one this command
// recorded, is never removed.
func TestManagedCreateAcceptedWithoutDone(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     string // what the runtime lists; "" is nothing
		recordFor string // the command the record names; "" is no record
		started   bool   // the record is marked started
		boot      string // "other" is a boot of another run, "none" one the record does not hold, "unrecorded" one brig holds no time for
		advance   time.Duration
		confirmed bool
		removed   bool
		starts    int
		homeLeft  bool   // the remove confirms, and says the guest home is left
		detail    string // what the answer must say, if anything
	}{
		{name: "running and marked started", state: "running", recordFor: "c1", started: true, confirmed: true, detail: "reads back as running"},
		{name: "running, not marked", state: "running", recordFor: "c1", confirmed: true, removed: true, starts: 1},
		{name: "running, not marked, expired", state: "running", recordFor: "c1", advance: time.Hour, removed: true},
		{name: "stopped and marked started", state: "exited", recordFor: "c1", started: true, confirmed: true, detail: "reads back as stopped"},
		{name: "stopped and marked started, expired", state: "exited", recordFor: "c1", started: true, advance: time.Hour, confirmed: true, detail: "reads back as stopped"},
		{name: "stopped and recorded", state: "exited", recordFor: "c1", confirmed: true, removed: true, starts: 1},
		{name: "nothing there", recordFor: "c1", confirmed: true, starts: 1},
		{name: "recorded for another command", state: "running", recordFor: "c0", started: true},
		{name: "not recorded", state: "running"},
		{name: "running, booted by another run", state: "running", recordFor: "c1", boot: "other"},
		{name: "running and marked started, booted by another run", state: "running", recordFor: "c1", started: true, boot: "other"},
		{name: "stopped, booted by another run", state: "exited", recordFor: "c1", started: true, boot: "other"},
		{name: "running, no boot recorded", state: "running", recordFor: "c1", boot: "none"},
		{name: "nothing there, no boot recorded", recordFor: "c1", boot: "none", confirmed: true, starts: 1},
		// After a crash the record's boot time shows only that this create
		// booted a sandbox of the name once: with no time in brig's records,
		// the one there now may be another run's. It may be this create's too,
		// so the record stays.
		{name: "running, brig holds no boot time", state: "running", recordFor: "c1", boot: "unrecorded"},
		{name: "stopped and recorded, expired", state: "exited", recordFor: "c1", advance: time.Hour, removed: true},
		{name: "running, not marked, expired, home left", state: "running", recordFor: "c1", advance: time.Hour, removed: true,
			homeLeft: true, detail: "not finished before its not_after, so nothing more was done; its guest home could not be deleted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			cmd, stmt := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			now := c.clock.now()
			j := newManagedJournal(c.stateDir, managedConnector)
			if err := j.append(managedEntry{Time: now, ID: cid("c1"), State: managedAccepted, Kind: hoststmt.ManagedCreate,
				Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
				t.Fatal(err)
			}
			if tc.state != "" {
				c.rt.set(managedSandbox, tc.state)
			}
			// What the runtime lists booted a minute ago, by brig's records.
			at := now.Add(-time.Minute)
			if tc.state != "" && tc.boot != "unrecorded" {
				c.boots[managedSandbox] = bootInfo{BootedAt: at}
			}
			switch tc.boot {
			case "other":
				at = at.Add(-time.Second)
			case "none":
				at = time.Time{}
			}
			if tc.recordFor != "" {
				if err := newSandboxRecords(c.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid(tc.recordFor),
					Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", Policy: "policy:web", PolicyRevision: 1,
					PolicyDigest: specDigest(webSpec), BootedAt: at, Started: tc.started}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.homeLeft {
				c.cfg.contain.remove = func(sandbox string, _ func() string) readBack {
					c.mu.Lock()
					c.ran = append(c.ran, "remove "+sandbox)
					c.mu.Unlock()
					c.rt.set(sandbox, "")
					return readBack{State: stateAbsent, Confirmed: true, Detail: "its guest home could not be deleted"}
				}
			}
			c.clock.add(tc.advance)
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			got := managedPayload(t, r)
			if got.Confirmed != tc.confirmed {
				t.Errorf("result %s, want confirmed %v", r.raw, tc.confirmed)
			}
			if !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("result %s, want a detail that says %q", r.raw, tc.detail)
			}
			if tc.confirmed && (got.Result.Policy != "policy:web" || got.Result.PolicyRevision != 1 || got.Result.PolicyDigest != specDigest(webSpec)) {
				t.Errorf("a confirmed create does not name its policy: %s", r.raw)
			}
			if tc.boot != "" && tc.state != "" {
				want, kept := notBooted, tc.boot == "unrecorded"
				if kept {
					want = notShown
				}
				if !strings.Contains(got.Detail, want) {
					t.Errorf("result %s, want a detail that says the sandbox was left", r.raw)
				}
				if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok != kept || err != nil {
					t.Errorf("the record is there: %v (%v), want %v", ok, err, kept)
				}
			}
			if removed := slices.Contains(c.ops(), "remove "+managedSandbox); removed != tc.removed {
				t.Errorf("ops = %q, removed %v, want %v", c.ops(), removed, tc.removed)
			}
			if _, started := c.counts(); started != tc.starts {
				t.Errorf("%d starts, want %d", started, tc.starts)
			}
			lines := managedJournalLines(t, c.stateDir)
			if n := len(lines); n != 2 || lines[n-1].State != managedDone {
				t.Errorf("journal = %+v, want the accepted line and a done line", lines)
			}
		})
	}
}

// The same reconcile, with a person's session remembered for the name, leaves
// the sandbox as it is but does not promise that a stop or a remove reaches it.
// It drops the record, so those are refused, also once brig has forgotten the
// session.
func TestManagedReconcileNamesAPersonsSessionInsteadOfAPromise(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	create := c.diedDuring(t)
	delete(c.boots, managedSandbox)
	plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox, t.TempDir(), true)
	c.deliver(create)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	got := managedPayload(t, c.results()[0])
	if got.Confirmed || strings.Contains(got.Detail, "still reaches it") ||
		!strings.Contains(got.Detail, "is remembered on this host that is not the Control Room's") {
		t.Errorf("the create was answered %s, want failed naming the person's session, with no promise", c.results()[0].raw)
	}
	if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
		t.Errorf("the record still claims a person's sandbox (%v)", err)
	}
	if err := os.Remove(filepath.Join(c.stateDir, "sessions.json")); err != nil {
		t.Fatal(err)
	}
	stop, _ := c.managedCommand(cid("c2"), hoststmt.ManagedStop)
	remove, _ := c.managedCommand(cid("c3"), hoststmt.ManagedRemove)
	c.runDelivering(t, func() bool { return len(c.results()) == 3 }, stop, remove)
	for _, r := range c.results()[1:] {
		if r.payload.Confirmed || !strings.Contains(r.payload.Detail, "this host did not create the sandbox") {
			t.Errorf("answered %s, want refused as a sandbox this host did not create", r.raw)
		}
	}
	if got := c.ops(); len(got) != 0 {
		t.Errorf("ops = %q, want none", got)
	}
}

// A sandbox that a create booted before its agent died stays in the Control
// Room's reach when brig's boot records hold no boot for it: the create
// delivered again leaves it and keeps the record, so a stop or a remove after
// that acts on it.
func TestManagedReconcileKeepsTheRecordOfAnUnrecordedBoot(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove} {
		t.Run(kind, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			create := c.diedDuring(t)
			delete(c.boots, managedSandbox)
			c.deliver(create)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, notShown) {
				t.Errorf("the create was answered %s, want failed with the sandbox left", c.results()[0].raw)
			}
			if got := c.ops(); len(got) != 0 {
				t.Errorf("ops = %q, want none for the create", got)
			}
			cmd, _ := c.managedCommand(cid("c2"), kind)
			c.runDelivering(t, func() bool { return len(c.results()) == 2 }, cmd)
			if r := c.results()[1]; !r.payload.Confirmed {
				t.Errorf("the %s was answered %s, want confirmed", kind, r.raw)
			}
			if got, want := c.ops(), []string{kind + " " + managedSandbox}; !slices.Equal(got, want) {
				t.Errorf("ops = %q, want %q", got, want)
			}
			_, kept, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox)
			if want := kind == hoststmt.ManagedStop; err != nil || kept != want {
				t.Errorf("record kept %v (%v), want %v", kept, err, want)
			}
		})
	}
}

// A started sandbox whose record cannot be marked so is not confirmed: a
// restart would take it for a failed start. It is removed with its record.
func TestManagedCreateNotMarkedStartedIsNotConfirmed(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	path := filepath.Join(newSandboxRecords(c.stateDir, managedConnector).dir, managedSandbox+".json")
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.alter = func(l *loadedSandbox) {
		start := l.start
		l.start = func() error {
			// A link planted at the record's path is what the write refuses.
			if err := errors.Join(os.Remove(path), os.Symlink(outside, path)); err != nil {
				t.Error(err)
			}
			return start()
		}
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, "could not be marked") {
		t.Errorf("result %s, want failed for the mark", c.results()[0].raw)
	}
	if got := c.ops(); !slices.Equal(got, []string{"remove " + managedSandbox}) {
		t.Errorf("ops = %q, want one remove", got)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record's path still holds something (%v)", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "kept" {
		t.Errorf("the file outside holds %q", b)
	}
}

// A stop or a remove whose sandbox_ref is not the one the sandbox was
// created as is answered failed and not acted on; the record stays. One
// whose ref matches acts, and a confirmed remove deletes the record.
func TestManagedStopAndRemoveCheckTheSandboxRef(t *testing.T) {
	m := newManagedCmdEnv(t)
	recs := newSandboxRecords(m.stateDir, managedConnector)
	if err := recs.write(sandboxRecord{V: 1, Command: cid("c0"), Sandbox: managedSandbox, SandboxRef: "ubuntu-build@1"}); err != nil {
		t.Fatal(err)
	}
	stop, _ := m.managedCommand(cid("s1"), hoststmt.ManagedStop)
	remove, _ := m.managedCommand(cid("r1"), hoststmt.ManagedRemove)
	m.deliver(stop, remove)
	m.runUntil(t, func() bool { return len(m.results()) == 2 })
	if got := m.ops(); len(got) != 0 {
		t.Errorf("ops ran on a sandbox created as another ref: %q", got)
	}
	for _, r := range m.results() {
		if got := managedPayload(t, r); got.Confirmed || got.Result.Failure != "" {
			t.Errorf("result %s, want failed", r.raw)
		}
	}
	if _, ok, _ := recs.read(managedSandbox); !ok {
		t.Error("the record was deleted by a refused command")
	}

	m2 := newManagedCmdEnv(t)
	recs2 := newSandboxRecords(m2.stateDir, managedConnector)
	if err := recs2.write(sandboxRecord{V: 1, Command: cid("c0"), Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", BootedAt: testBoot}); err != nil {
		t.Fatal(err)
	}
	remove2, _ := m2.managedCommand(cid("r2"), hoststmt.ManagedRemove)
	m2.deliver(remove2)
	m2.runUntil(t, func() bool { return len(m2.results()) == 1 })
	if got := m2.ops(); len(got) != 1 || got[0] != "remove "+managedSandbox {
		t.Errorf("ops = %q, want the remove", got)
	}
	if got := managedPayload(t, m2.results()[0]); !got.Confirmed {
		t.Errorf("result %s, want confirmed", m2.results()[0].raw)
	}
	if _, ok, err := recs2.read(managedSandbox); ok || err != nil {
		t.Errorf("the record is still there after a confirmed remove (%v)", err)
	}
}

// A stop, a remove or an exec of a sandbox the agent holds no create record
// for is answered failed, says that this host did not create it, and is not
// acted on: the sandbox may be a person's own run.
func TestManagedCommandsForASandboxNotCreatedHereDoNothing(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove, hoststmt.ManagedExec} {
		t.Run(kind, func(t *testing.T) {
			m := newEmptyManagedCmdEnv(t)
			cmd, stmt := m.managedCommand(cid("c1"), kind)
			m.deliver(cmd)
			m.runUntil(t, func() bool { return len(m.results()) == 1 })
			if got := m.ops(); len(got) != 0 {
				t.Errorf("ops ran on a sandbox this host did not create: %q", got)
			}
			r := m.results()[0]
			checkManagedPayload(t, r, false, kind, nonceOf(t, stmt))
			if !strings.Contains(r.payload.Detail, "this host did not create the sandbox "+managedSandbox) {
				t.Errorf("detail = %q, want that this host did not create it", r.payload.Detail)
			}
		})
	}
}

// The record of a removed sandbox goes only once the remove is journaled as
// done. When that line is lost, as when the agent dies before it, the remove
// delivered again still finds the sandbox its own, and is confirmed.
func TestManagedRemoveKeepsTheRecordUntilItIsJournaled(t *testing.T) {
	m := newManagedCmdEnv(t)
	path := newManagedJournal(m.stateDir, managedConnector).path()
	remove := m.cfg.contain.remove
	m.cfg.contain.remove = func(sandbox string, last func() string) readBack {
		// A directory at the journal's path is what the done line fails on.
		if err := errors.Join(os.Rename(path, path+".kept"), os.Mkdir(path, 0o700)); err != nil {
			t.Error(err)
		}
		return remove(sandbox, last)
	}
	cmd, _ := m.managedCommand(cid("c1"), hoststmt.ManagedRemove)
	m.deliver(cmd)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	if err := errors.Join(os.Remove(path), os.Rename(path+".kept", path)); err != nil {
		t.Fatal(err)
	}
	m.cfg.contain.remove = remove
	m.runDelivering(t, func() bool { return len(m.results()) == 2 }, cmd)
	if r := m.results()[1]; !r.payload.Confirmed {
		t.Errorf("the remove delivered again was answered %s, want confirmed", r.raw)
	}
	if _, ok, err := newSandboxRecords(m.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
		t.Errorf("the record is still there after the remove was journaled (%v)", err)
	}
}

// An empty list of routes asks for nothing, so a policy that has one runs as
// one without. Everything else beside the egress is still refused.
func TestManagedPolicySetTakesNoRoutesButAnEmptyList(t *testing.T) {
	const egress = `"egress":{"default":"deny","allow":[{"host":"a.example.com"}]}`
	for _, tt := range []struct {
		name, spec string
		unenforced []string
		ok         bool
	}{
		{"egress alone", `{` + egress + `}`, nil, true},
		{"no routes in the list", `{` + egress + `,"routes":[]}`, []string{"routes"}, true},
		{"a route", `{` + egress + `,"routes":[{"preset":"anthropic"}]}`, []string{"routes"}, false},
		{"null routes", `{` + egress + `,"routes":null}`, []string{"routes"}, false},
		{"routes that are no list", `{` + egress + `,"routes":{}}`, []string{"routes"}, false},
		{"another empty list", `{` + egress + `,"mcp":[]}`, nil, false},
		{"something else dropped", `{` + egress + `,"routes":[]}`, []string{"routes", "egress.other"}, false},
		{"no egress", `{"routes":[]}`, []string{"routes"}, false},
	} {
		var spec struct {
			Egress *v1alpha1.Egress `json:"egress"`
		}
		if err := json.Unmarshal([]byte(tt.spec), &spec); err != nil {
			t.Fatal(err)
		}
		set, err := managedPolicySet(hostlease.ManagedPolicy{
			Scope: "policy:web", Revision: 1, Spec: json.RawMessage(tt.spec), Unenforced: tt.unenforced,
			Document: policy.Policy{Spec: v1alpha1.PolicySpec{Egress: spec.Egress}},
		})
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v, want ok = %v", tt.name, err, tt.ok)
		}
		if err == nil && len(set.Docs[0].Spec.Routes) != 0 {
			t.Errorf("%s: the sandbox boots with routes", tt.name)
		}
	}
}

// managedPolicySet appends the deny to a copy: the entry it was given, which
// shares memory with the lease, is unchanged.
func TestManagedPolicySetLeavesTheEntryAlone(t *testing.T) {
	deny := make([]v1alpha1.Rule, 1, 4)
	deny[0] = v1alpha1.Rule{Host: "a.example.com"}
	e := hostlease.ManagedPolicy{
		Scope: "policy:web", Revision: 1, Spec: json.RawMessage(`{"egress":{"default":"deny"}}`),
		Document: policy.Policy{Spec: v1alpha1.PolicySpec{Egress: &v1alpha1.Egress{Default: v1alpha1.EgressDeny, Deny: deny}}},
	}
	set, err := managedPolicySet(e)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.Docs[0].Spec.Egress.Deny; len(got) != 2 || got[1].CIDR != linkLocalDeny {
		t.Errorf("deny = %+v", got)
	}
	if len(e.Document.Spec.Egress.Deny) != 1 || deny[:2][1] != (v1alpha1.Rule{}) {
		t.Errorf("the entry's deny list was written: %+v", deny[:2])
	}
}

// A started sandbox whose run journal line cannot be written is not
// confirmed: the agent would not know it as this deployment's, and would
// refuse a kill or a credential revoke of it. It is removed with its record.
func TestManagedCreateNotJournaledIsNotConfirmed(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	// A directory where the journal file goes is what the append refuses.
	journal := filepath.Join(c.stateDir, hostlease.HostDirName, hostlease.JournalName)
	if err := os.MkdirAll(journal, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, "run journal could not bind it") {
		t.Errorf("result %s, want failed for the journal", c.results()[0].raw)
	}
	if got := c.ops(); !slices.Equal(got, []string{"remove " + managedSandbox}) {
		t.Errorf("ops = %q, want one remove", got)
	}
	path := filepath.Join(newSandboxRecords(c.stateDir, managedConnector).dir, managedSandbox+".json")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record is still there (%v)", err)
	}
}

// A create whose fetch returns a lease without manage is answered
// policy_not_loaded, and that lease takes the place of the wider one, in
// memory and on disk. A create queued behind it, whose policy the wider lease
// carried, finds the gate closed when its turn comes: it boots nothing, and
// is neither journaled nor answered, so the deployment delivers it again.
func TestManagedCreateKeepsANarrowerLeaseAndBootsNothing(t *testing.T) {
	c := newCreateEnv(t)
	fetching, release := make(chan struct{}), make(chan struct{})
	c.mr.mu.Lock()
	c.mr.policies = func(n int) []any {
		if n == 2 {
			// The room holds its lock here, so the grant changes with this
			// answer and not before it.
			c.mr.caps = []string{hostlease.CapabilityReport, hostlease.CapabilityContain}
			close(fetching)
			<-release
		}
		return []any{policyEntry("old", 1, webSpec)}
	}
	c.mr.mu.Unlock()
	first, _ := c.createCommand(cid("c1"), "policy:web", 3, specDigest(webSpec))
	now := c.clock.now()
	stmt := managedStmtArgs(cid("c2"), hoststmt.ManagedCreate, "build-2",
		createArgs("policy:old", 1, specDigest(webSpec)), now, now.Add(10*time.Minute))
	c.deliver(first)
	queued := make(chan bool, 1)
	go func() {
		defer close(release)
		select {
		case <-fetching:
		case <-time.After(10 * time.Second):
			queued <- false
			return
		}
		polled := c.polls()
		c.deliver(delivered(cid("c2"), stmt, c.signer.Sign(stmt)))
		// The second create waits for the first's turn with nothing
		// journaled, so its delivery is what can be seen: a few polls after
		// it, it has been handed to the agent.
		queued <- waitFor(t, func() bool { return c.polls() >= polled+3 })
	}()
	c.runUntil(t, func() bool {
		return len(c.results()) == 1 && c.logged("did not run managed command "+cid("c2"))
	})
	if !<-queued {
		t.Fatalf("the second create was not queued behind the first:\n%s", c.out)
	}
	if r := c.results()[0]; r.id != cid("c1") {
		t.Errorf("the answer is for %s, want the first create only", r.id)
	} else {
		c.checkNotLoaded(t, r)
	}
	if _, seen, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c2")); err != nil || seen {
		t.Errorf("the second create was journaled (%v)", err)
	}
	if !c.logged("the gate is closed: the managed lease does not grant") {
		t.Errorf("the narrower lease did not close the gate:\n%s", c.out)
	}
	l, err := c.leases.VerifiedManaged(c.rec, c.clock.now())
	if err != nil || l.Grants(hostlease.CapabilityManage) || !l.Grants(hostlease.CapabilityReport) {
		t.Errorf("the lease on disk is not the narrower one: %v (%v)", l.Capabilities, err)
	}
}

// The gate is checked again after the load, just before the boot: a renewal
// that takes manage away meanwhile, or a lease that expires with no renewal,
// starts nothing and writes no record. The closed gate says nothing of the
// policy, so the create is left accepted and unanswered, as one that meets it
// before its turn is, and boots when it is delivered again under an open gate.
func TestManagedCreateChecksTheGateAtTheBoot(t *testing.T) {
	for name, tc := range map[string]struct {
		shut   func(*createEnv)
		after  time.Duration
		closed string
	}{
		"lost a grant": {func(c *createEnv) { c.mr.grant(hostlease.CapabilityReport, hostlease.CapabilityContain) },
			31 * time.Minute, "the gate is closed: the managed lease does not grant"},
		"expired": {func(c *createEnv) { c.mr.answer(http.StatusBadGateway, "") },
			61 * time.Minute, "the gate is closed: no unexpired managed lease"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			var once sync.Once
			c.alter = func(*loadedSandbox) {
				once.Do(func() {
					tc.shut(c)
					c.clock.add(tc.after)
					if !waitFor(t, func() bool { return c.logged(tc.closed) }) {
						t.Errorf("the gate did not close:\n%s", c.out)
					}
				})
			}
			now := c.clock.now()
			stmt := managedStmtArgs(cid("c1"), hoststmt.ManagedCreate, "build-1",
				createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(3*time.Hour))
			cmd := delivered(cid("c1"), stmt, c.signer.Sign(stmt))
			done, cancel := c.start(t)
			c.deliver(cmd)
			if !waitFor(t, func() bool { return c.logged("left unfinished until it is delivered again") }) {
				t.Fatalf("the create was not left unfinished: %+v\n%s", c.results(), c.out)
			}
			if got := c.results(); len(got) != 0 {
				t.Errorf("the create was answered: %+v", got)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 1 || lines[0].State != managedAccepted {
				t.Errorf("journal = %+v, want the accepted line alone", lines)
			}
			if loads, started := c.counts(); loads != 1 || started != 0 {
				t.Errorf("%d loads and %d starts, want one load and no start", loads, started)
			}
			if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
				t.Error("a record was written for a sandbox that was not started")
			}

			c.mr.answer(0, "")
			c.mr.grant()
			c.clock.add(31 * time.Minute)
			ok := waitFor(t, func() bool {
				if len(c.results()) == 0 {
					c.deliver(cmd)
				}
				return len(c.results()) > 0
			})
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("the create was never answered:\n%s", c.out)
			}
			if got := managedPayload(t, c.results()[0]); !got.Confirmed {
				t.Errorf("result %s, want confirmed under the open gate", c.results()[0].raw)
			}
		})
	}
}

// The policy is checked again with the gate: a renewal during the load that
// still grants everything, and no longer carries the entry or carries another
// digest at its revision, leaves the create policy_not_loaded, with nothing
// started and no record written.
func TestManagedCreateChecksThePolicyAtTheBoot(t *testing.T) {
	const otherSpec = `{"egress":{"default":"deny"}}`
	for name, renewed := range map[string][]any{
		"entry dropped":  {},
		"digest changed": {policyEntry("web", 1, otherSpec)},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.alter = func(*loadedSandbox) {
				c.leaseWith(renewed...)
				c.clock.add(31 * time.Minute)
				if !waitFor(t, func() bool { return c.count("renewed the managed lease") == 2 }) {
					t.Errorf("the lease was not renewed:\n%s", c.out)
				}
			}
			now := c.clock.now()
			stmt := managedStmtArgs(cid("c1"), hoststmt.ManagedCreate, "build-1",
				createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(time.Hour))
			c.deliver(delivered(cid("c1"), stmt, c.signer.Sign(stmt)))
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if got := managedPayload(t, c.results()[0]); got.Confirmed || got.Result.Failure != failurePolicyNotLoaded ||
				!strings.Contains(got.Detail, "does not carry policy:web revision 1") {
				t.Errorf("result %s, want failed with policy_not_loaded for the entry", c.results()[0].raw)
			}
			if c.logged("the gate is closed") {
				t.Errorf("the gate closed, so the entry was not what failed the create:\n%s", c.out)
			}
			if loads, started := c.counts(); loads != 1 || started != 0 {
				t.Errorf("%d loads and %d starts, want one load and no start", loads, started)
			}
			if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
				t.Error("a record was written for a sandbox that was not started")
			}
		})
	}
}

// A started sandbox whose boot brig could not record is not confirmed, though
// its run journal line was written: with no boot record to match the line,
// the agent would refuse a kill of it as unknown_sandbox. With no boot time
// in brig's records, the boot the create's hook saw is the evidence, so the
// sandbox is removed. With another boot time there, it is another run's: it
// is left as it is, only the create's record goes, and the detail says so.
// Either way the boot records are left as they were.
func TestManagedCreateWithNoBootRecordIsNotConfirmed(t *testing.T) {
	for name, tc := range map[string]struct {
		held string
		// removed: with no boot time for the name, the boot this create's
		// hook saw is the evidence; another boot time is another run's.
		removed bool
	}{
		"does not parse":        {held: "not boot records", removed: true},
		"holds an earlier boot": {held: `{"` + managedSandbox + `":{"bootedAt":"2020-01-02T03:04:05Z"}}`},
	} {
		held := tc.held
		t.Run(name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			// The agent reads the real file. The fake start leaves it alone, as
			// a boot whose record could not be written does.
			c.cfg.boots = nil
			t.Setenv("BRIG_STATE_DIR", c.stateDir)
			boots := filepath.Join(c.stateDir, "boots.json")
			if err := os.WriteFile(boots, []byte(held), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			want, wantOps := notBooted, []string(nil)
			if tc.removed {
				want, wantOps = "what it left was removed", []string{"remove " + managedSandbox}
			}
			if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, "could not be bound to this deployment") || !strings.Contains(got.Detail, want) {
				t.Errorf("result %s, want failed for the boot record, saying %q", c.results()[0].raw, want)
			}
			if _, started := c.counts(); started != 1 {
				t.Errorf("%d starts, want one", started)
			}
			if got := c.ops(); !slices.Equal(got, wantOps) {
				t.Errorf("ops = %q, want %q", got, wantOps)
			}
			if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
				t.Errorf("the record is still there (%v)", err)
			}
			if b, _ := os.ReadFile(boots); string(b) != held {
				t.Errorf("boots.json was changed: %s", b)
			}
		})
	}
}

// startAndWait makes a create's start boot its sandbox and then wait, as for
// the guest or a plugin install, until its context ends or free is called. It
// returns a channel closed once the start waits.
func (c *createEnv) startAndWait(t *testing.T) (waiting chan struct{}, free func()) {
	waiting = make(chan struct{})
	release := make(chan struct{})
	free = sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	c.alter = func(l *loadedSandbox) {
		start := l.start
		c.cmu.Lock()
		ctx := c.loads[len(c.loads)-1].Ctx
		c.cmu.Unlock()
		l.start = func() error {
			if err := start(); err != nil {
				return err
			}
			close(waiting)
			select {
			case <-ctx.Done():
				return errors.New("the start was cut off")
			case <-release:
				return nil
			}
		}
	}
	return waiting, free
}

// A kill or a credential revoke for a sandbox whose create waits in its start
// ends the create: the create is answered failed for good, what it booted is
// removed with its record, and the kill is answered too. Neither waits for the
// start, which would go on until the test ends.
func TestManagedKillEndsACreateOfItsSandbox(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			waiting, free := c.startAndWait(t)
			// Before the agent's own cleanup, which waits for the create.
			done, cancel := c.start(t)
			defer free()
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			select {
			case <-waiting:
			case <-time.After(10 * time.Second):
				t.Fatalf("the create did not start:\n%s", c.out)
			}
			if up, _ := c.rt.Running(managedSandbox); !up {
				t.Fatal("the sandbox is not listed while its start waits")
			}
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
			c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
			if !waitFor(t, func() bool { return len(c.results()) == 2 }) {
				t.Fatalf("the create and the %s were not answered: %+v\n%s", op, c.results(), c.out)
			}
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			create, kill := c.resultFor(t, cid("c1")), c.resultFor(t, "k1")
			if got := managedPayload(t, create); got.Confirmed || got.Result.Failure != "" ||
				!strings.Contains(got.Detail, errCreateEnded.Error()) || !strings.Contains(got.Detail, "what it left was removed") {
				t.Errorf("the create was answered %s, want failed because it was ended, and cleaned up", create.raw)
			}
			// The kill is answered from the create it ended, and its journal line
			// says the same as its answer.
			got := kill.payload
			if !got.Confirmed || got.Result.Refused != "" || got.Result.Op != op || got.Result.Sandbox != managedSandbox ||
				got.Result.State != stateAbsent || !strings.Contains(got.Detail, "the command ended the create of the sandbox in progress") ||
				!strings.Contains(got.Detail, "what it left was removed") {
				t.Errorf("the %s was answered %s, want confirmed with the create it ended and what was removed", op, kill.raw)
			}
			if e, ok := commandOf(t, c.stateDir, c.deployment, "k1"); !ok || e.Outcome != OutcomeConfirmed || e.Reason != "" || e.Detail != got.Detail {
				t.Errorf("the command journal holds %+v, want the %s as it was answered", e, op)
			}
			if up, _ := c.rt.Running(managedSandbox); up {
				t.Error("the sandbox still runs")
			}
			if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
				t.Errorf("the record is still there (%v)", err)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 2 || lines[1].State != managedDone {
				t.Errorf("journal = %+v, want the create accepted and done", lines)
			}
		})
	}
}

// A create that reaches the agent long after it was issued, as after a gap in
// the polls, began when it was issued: a kill first issued just after it ends
// it, and one first issued long before it does not.
func TestManagedKillAfterAPollGapEndsTheCreate(t *testing.T) {
	c := newCreateEnv(t)
	issued := c.clock.now()
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.clock.add(hoststmt.CommandSkew + 4*time.Minute)
	now := c.clock.now()
	for _, tc := range []struct {
		name string
		at   time.Time
		ends bool
	}{
		{"just after the create", issued.Add(5 * time.Second), true},
		{"long before the create", issued.Add(-hoststmt.CommandSkew - time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := c.polledCommander(t)
			m.registerCreates([]controlroom.Command{create})
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox,
				"command_issued_at": tc.at.Format(time.RFC3339), "issued_at": now.Format(time.RFC3339),
				"expires_at": now.Add(2 * time.Minute).Format(time.RFC3339)})
			if r, err := m.endCreate(managedSandbox, delivered("k1", stmt, c.signer.Sign(stmt))); err != nil || (r != nil) != tc.ends {
				t.Errorf("the kill ended the create: %v (%v), want %v", r != nil, err, tc.ends)
			}
		})
	}

	// The deployment's clock can be ahead of the host's.
	m := c.polledCommander(t)
	ahead := hoststmt.ManagedCommand{IssuedAt: now.Add(30 * time.Second)}
	if at := m.beganAt(ahead, managedEntry{}, false); !at.Equal(now) {
		t.Errorf("a create issued ahead of the clock began at %s, want now", at)
	}
}

// A kill that ends a create the journal does not hold journals it as accepted
// when it began, not when the kill came. An agent that dies before the done
// line leaves the accepted one alone, and the kill, delivered to the next agent
// long after it was issued, still ends the create.
func TestManagedLateKillEndsACreateLeftAccepted(t *testing.T) {
	c := newCreateEnv(t)
	issued := c.clock.now()
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.clock.add(hoststmt.CommandSkew + 4*time.Minute)
	now := c.clock.now()
	stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox,
		"command_issued_at": issued.Add(5 * time.Second).Format(time.RFC3339), "issued_at": now.Format(time.RFC3339),
		"expires_at": now.Add(2 * time.Minute).Format(time.RFC3339)})
	kill := delivered("k1", stmt, c.signer.Sign(stmt))

	m := c.polledCommander(t)
	m.registerCreates([]controlroom.Command{create})
	r, err := m.endCreate(managedSandbox, kill)
	if err != nil || r == nil {
		t.Fatalf("the kill did not end the create (%v)", err)
	}
	if err := m.endUnjournaled(r); err != nil {
		t.Fatal(err)
	}
	lines := managedJournalLines(t, c.stateDir)
	if len(lines) != 2 || lines[0].State != managedAccepted || lines[1].State != managedDone {
		t.Fatalf("journal = %+v, want the create accepted, then done", lines)
	}
	if !lines[0].Time.Equal(issued) || !lines[1].Time.Equal(now) {
		t.Errorf("accepted at %s and done at %s, want %s and %s", lines[0].Time, lines[1].Time, issued, now)
	}

	// The agent died between the two lines.
	b, err := os.ReadFile(m.journal.path())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.journal.path(), b[:bytes.IndexByte(b, '\n')+1], 0o600); err != nil {
		t.Fatal(err)
	}
	next := c.polledCommander(t)
	next.registerCreates([]controlroom.Command{create})
	if next.createOf(managedSandbox) == nil {
		t.Fatal("the create was not noted")
	}
	if r, err := next.endCreate(managedSandbox, kill); err != nil || r == nil {
		t.Errorf("the kill delivered to the next agent did not end the create (%v)", err)
	}
}

// A kill that ends a create the journal does not hold is left unanswered when
// the create's lines cannot be written: answered, it would not be delivered
// again, and an agent started later would find no line for the create and
// boot it. The create stays ended.
func TestManagedKillIsNotAnsweredWhenTheCreateCannotBeJournaled(t *testing.T) {
	c := newCreateEnv(t)
	client := &answerLog{}
	m := c.polledCommander(t)
	m.client, m.host.client, m.permitted = client, client, func() bool { return true }
	m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	if err := m.journal.append(managedEntry{ID: cid("c0"), State: managedDone}); err != nil {
		t.Fatal(err)
	}
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	m.registerCreates([]controlroom.Command{create})
	r := m.createOf(managedSandbox)
	// Neither a read nor an append works while this holds.
	restore := blockJournalWrites(t, m.journal)
	defer restore()
	m.handle(t.Context(), c.kill(t, "k1"))
	if len(client.ids) != 0 {
		t.Errorf("answered %q with the create's lines unwritten, want nothing", client.ids)
	}
	if r == nil || !errors.Is(r.ended(), errCreateEnded) {
		t.Errorf("the create is %+v, want it ended", r)
	}
}

// A kill is answered from the create it ended only when it did end one and
// nothing is under the name. A sandbox that is still there, or a create that
// finished first, leaves the answer the kill has without the create, and so
// does a refusal that says nothing of the sandbox.
func TestManagedKillIsConfirmedOnlyForACreateItEnded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reason    string
		cause     error
		turned    bool
		answer    string
		state     string // what the runtime lists under the name
		confirmed bool
	}{
		{name: "cleaned up", reason: reasonUnknownSandbox, cause: errCreateEnded, turned: true, answer: "removed", confirmed: true},
		{name: "waiting its turn", reason: reasonUnknownSandbox, cause: errCreateEnded, confirmed: true},
		{name: "the view holds the boot removed", reason: reasonWrongBoot, cause: errCreateEnded, turned: true, answer: "removed", confirmed: true},
		{name: "expired meanwhile", reason: hoststmt.ErrCmdExpired.Reason, cause: errCreateEnded, turned: true, answer: "removed", confirmed: true},
		{name: "ran after the cleanup", cause: errCreateEnded, turned: true, answer: "removed", confirmed: true},
		{name: "ran while the create waited", cause: errCreateEnded},
		{name: "still there", reason: reasonUnknownSandbox, cause: errCreateEnded, turned: true, answer: "not removed", state: "running"},
		{name: "the create finished first", reason: reasonUnknownSandbox, cause: errCreateEnded, turned: true},
		{name: "a refusal of the host ended it", reason: reasonUnknownSandbox, cause: errHostRefused, turned: true, answer: "removed"},
		{name: "replayed", reason: hoststmt.ErrCmdReplayed.Reason, cause: errCreateEnded, turned: true, answer: "removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.rt.set(managedSandbox, tc.state)
			m := c.polledCommander(t)
			m.list = c.rt.List
			r := m.beginCreate(hoststmt.ManagedCommand{Sandbox: managedSandbox}, c.clock.now(), false)
			r.turned, r.answer = tc.turned, tc.answer
			r.end(tc.cause)
			in := CommandEntry{Sandbox: managedSandbox, Outcome: OutcomeRefused, Reason: tc.reason, Detail: "refused"}
			if tc.reason == "" {
				in.Outcome = OutcomeUnconfirmed
			}
			got := m.answerEnded(r, in)
			if confirmed := got.Outcome == OutcomeConfirmed && got.Reason == "" && got.State == stateAbsent; confirmed != tc.confirmed || (!confirmed && got != in) {
				t.Errorf("answered %+v, want confirmed %v", got, tc.confirmed)
			}
		})
	}
}

// A kill that arrives after the start returned, while the create reads its
// sandbox back, still ends the create: it is answered failed, and what it
// booted is removed.
func TestManagedKillAfterTheStartEndsTheCreate(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	var once sync.Once
	c.cfg.contain.list = func() ([]brigruntime.Instance, error) {
		if _, started := c.counts(); started > 0 {
			once.Do(func() {
				stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": hoststmt.OpKill})
				c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
				if !waitFor(t, func() bool { return c.logged("ends the create of " + managedSandbox) }) {
					t.Errorf("the kill did not end the create:\n%s", c.out)
				}
			})
		}
		return c.rt.List()
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 2 })
	var create roomResult
	for _, r := range c.results() {
		if r.id == cid("c1") {
			create = r
		}
	}
	if got := managedPayload(t, create); got.Confirmed || !strings.Contains(got.Detail, errCreateEnded.Error()) {
		t.Errorf("the create was answered %s, want failed because a kill ended it", create.raw)
	}
	if up, _ := c.rt.Running(managedSandbox); up {
		t.Error("the sandbox still runs")
	}
}

// Only a kill this host has yet to act on ends a create. One that is forged,
// for another host, answered before, replayed, or first issued before the
// create, for an earlier sandbox of the name, leaves it to finish.
func TestManagedKillThatIsNotToRunDoesNotEndACreate(t *testing.T) {
	for _, name := range []string{"forged", "another host", "answered before", "replayed", "issued long before"} {
		t.Run(name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			waiting, free := c.startAndWait(t)
			over := map[string]any{"connector": managedConnector, "sandbox": managedSandbox}
			switch name {
			case "another host":
				over["machine_id"] = "MACHINE-2"
			case "issued long before":
				over["command_issued_at"] = testNow.Add(-10 * time.Minute).Format(time.RFC3339)
			}
			stmt := statement(t, over)
			sig := c.signer.Sign(stmt)
			switch name {
			case "forged":
				sig = c.signer.Sign([]byte("another statement"))
			case "answered before":
				if err := appendCommand(c.stateDir, CommandEntry{Time: testNow, Deployment: c.deployment, ID: "k1",
					Op: hoststmt.OpKill, Sandbox: managedSandbox, Outcome: OutcomeConfirmed, State: stateStopped, Detail: "stopped"}); err != nil {
					t.Fatal(err)
				}
			case "replayed":
				var st struct{ Nonce string }
				if err := json.Unmarshal(stmt, &st); err != nil {
					t.Fatal(err)
				}
				nonces := hoststmt.NewFileNonceStore(filepath.Join(c.stateDir, hostlease.HostDirName), c.deployment)
				nonces.Clock = c.clock.now
				if err := nonces.Remember(st.Nonce, testNow.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			done, cancel := c.start(t)
			defer free()
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			select {
			case <-waiting:
			case <-time.After(10 * time.Second):
				t.Fatalf("the create did not start:\n%s", c.out)
			}
			polled := c.polls()
			c.deliver(delivered("k1", stmt, sig))
			// The kill waits for the create with nothing logged, so many polls
			// after its delivery are what shows that the agent has it.
			ok := waitFor(t, func() bool { return c.polls() >= polled+50 })
			free()
			ok = ok && waitFor(t, func() bool { return len(c.results()) == 2 })
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("not both were answered: %+v\n%s", c.results(), c.out)
			}
			if r := c.resultFor(t, cid("c1")); !managedPayload(t, r).Confirmed {
				t.Errorf("the create was answered %s, want it confirmed", r.raw)
			}
		})
	}
}

// A create queued behind another while the lease renewal is refused does not
// boot: the agent waits for the commands in flight before it ends, and a
// sandbox started then would have no agent to take a kill for it.
func TestManagedCreateQueuedDuringARefusalDoesNotBoot(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	starting, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c.alter = func(l *loadedSandbox) {
		start := l.start
		l.start = func() error {
			once.Do(func() { close(starting) })
			<-release
			return start()
		}
	}
	free := sync.OnceFunc(func() { close(release) })
	defer free()
	done, _ := c.start(t)
	first, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(first)
	select {
	case <-starting:
	case <-time.After(10 * time.Second):
		t.Fatalf("the first create did not start:\n%s", c.out)
	}
	now := c.clock.now()
	stmt := managedStmtArgs(cid("c2"), hoststmt.ManagedCreate, "build-2",
		createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(10*time.Minute))
	polled := c.polls()
	c.deliver(delivered(cid("c2"), stmt, c.signer.Sign(stmt)))
	// The second create waits with nothing journaled, so a few polls after its
	// delivery are what shows that the agent has it.
	if !waitFor(t, func() bool { return c.polls() >= polled+3 }) {
		t.Fatalf("the second create was not taken:\n%s", c.out)
	}
	// The refused poll makes the agent ask for a lease now, with the clock
	// still, so the second create is not refused for its not_after.
	c.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	c.mr.room.mu.Lock()
	c.mr.room.pollStatus, c.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"manage_not_granted"}}`
	c.mr.room.mu.Unlock()
	if !waitFor(t, func() bool { return c.logged("the deployment refused this host") }) {
		t.Fatalf("the renewal was not refused:\n%s", c.out)
	}
	free()
	if err := ended(t, done); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want contained\n%s", err, c.out)
	}
	if _, started := c.counts(); started != 1 {
		t.Errorf("%d starts, want the first create's alone\n%s", started, c.out)
	}
	if present, _ := c.rt.Running("brig-ubuntu-build-2"); present {
		t.Error("the queued create booted after the deployment contained the host")
	}
}

// A create whose load is still going when the agent is asked to stop boots
// nothing, though the lease held would let it, and is left unanswered for the
// next agent.
func TestManagedCreateDoesNotBootWhileTheAgentStops(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	loading, release := make(chan struct{}), make(chan struct{})
	c.alter = func(*loadedSandbox) {
		close(loading)
		<-release
	}
	free := sync.OnceFunc(func() { close(release) })
	defer free()
	done, cancel := c.start(t)
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	select {
	case <-loading:
	case <-time.After(10 * time.Second):
		t.Fatalf("the create did not load:\n%s", c.out)
	}
	// The commands' context comes from the one this ends, so it has ended when
	// the load goes on.
	cancel()
	free()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if _, started := c.counts(); started != 0 {
		t.Errorf("%d starts, want none", started)
	}
	if got := c.results(); len(got) != 0 {
		t.Errorf("a create cut off by the stop was answered: %+v", got)
	}
	if lines := managedJournalLines(t, c.stateDir); len(lines) != 1 || lines[0].State != managedAccepted {
		t.Errorf("journal = %+v, want the accepted line alone", lines)
	}
	if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
		t.Error("a record was written for a sandbox that was not started")
	}
}

// A create whose not_after passes while its sandbox is loaded is answered
// expired and boots nothing, though the lease still opens the gate.
func TestManagedCreateExpiredDuringTheLoadDoesNotBoot(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.alter = func(*loadedSandbox) { c.clock.add(10 * time.Minute) }
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); got.Confirmed || got.Detail != "expired" || got.Result.Failure != "" {
		t.Errorf("result %s, want failed with the detail expired", c.results()[0].raw)
	}
	if loads, started := c.counts(); loads != 1 || started != 0 {
		t.Errorf("%d loads and %d starts, want one load and no start", loads, started)
	}
	if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
		t.Error("a record was written for a sandbox that was not started")
	}
}

// A sandbox another run booted under the name, after the create last read the
// list and before its boot, is not the create's: whether the start then fails,
// or finds that sandbox up and reuses it, the sandbox is not removed. The
// create is answered failed, says so, and deletes its own record alone.
func TestManagedCreateLeavesAnotherRunsSandbox(t *testing.T) {
	for name, startErr := range map[string]error{
		"start fails":              errors.New("the name is taken"),
		"start reuses the sandbox": nil,
	} {
		t.Run(name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			other := bootInfo{BootedAt: testBoot}
			c.alter = func(l *loadedSandbox) {
				l.start = func() error {
					c.rt.set(l.Sandbox, "running")
					c.cmu.Lock()
					c.boots[l.Sandbox] = other
					c.cmu.Unlock()
					return startErr
				}
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, notBooted) {
				t.Errorf("result %s, want failed with a detail that says the sandbox was left", c.results()[0].raw)
			}
			if got := c.ops(); len(got) != 0 {
				t.Errorf("ops = %q, want none", got)
			}
			if up, _ := c.rt.Running(managedSandbox); !up {
				t.Error("the other run's sandbox is gone")
			}
			if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
				t.Errorf("the create's record still claims the other run's sandbox (%v)", err)
			}
		})
	}
}

// diedDuring leaves what an agent that died during a create of ubuntu@build-1
// leaves, the create accepted and its sandbox booted now and running, and
// returns the create to deliver again.
func (c *createEnv) diedDuring(t *testing.T) controlroom.Command {
	t.Helper()
	cmd, stmt := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	now := c.clock.now()
	if err := newManagedJournal(c.stateDir, managedConnector).append(managedEntry{Time: now, ID: cid("c1"), State: managedAccepted,
		Kind: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := newSandboxRecords(c.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("c1"),
		Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1", Policy: "policy:web", PolicyRevision: 1,
		PolicyDigest: specDigest(webSpec), BootedAt: now}); err != nil {
		t.Fatal(err)
	}
	c.boots[managedSandbox] = bootInfo{BootedAt: now}
	journalBoot(t, c.stateDir, managedSandbox, c.deployment, hostlease.FormatBootedAt(now))
	c.rt.set(managedSandbox, "running")
	return cmd
}

// containedDetail is what a create says that was not run again for a kill.
const containedDetail = "a kill or a credential revoke of the sandbox came after the create began, so it was not booted again"

// checkNotBootedAgain checks that the create c1 was journaled as done, failed
// with containedDetail, and that nothing was started or left behind.
func (c *createEnv) checkNotBootedAgain(t *testing.T) {
	t.Helper()
	lines := managedJournalLines(t, c.stateDir)
	if n := len(lines); n != 2 || lines[n-1].State != managedDone || lines[n-1].Result == nil ||
		lines[n-1].Result.Confirmed || !strings.Contains(lines[n-1].Result.Detail, containedDetail) {
		t.Errorf("journal = %+v, want the create done, failed for the kill", lines)
	}
	if _, started := c.counts(); started != 0 {
		t.Errorf("%d starts, want none", started)
	}
	if up, _ := c.rt.Running(managedSandbox); up {
		t.Error("the sandbox runs")
	}
	if got := c.ops(); !slices.Equal(got, []string{"remove " + managedSandbox}) {
		t.Errorf("ops = %q, want one remove", got)
	}
	if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
		t.Errorf("the record is still there (%v)", err)
	}
}

// A kill or a credential revoke that the next agent runs before a create an
// agent died during is delivered again ends that create: what it booted is
// removed and it does not boot again, though it is still valid.
func TestManagedKillBeforeARedeliveredCreateIsNotUndone(t *testing.T) {
	for _, tc := range []struct {
		name, op string
		back     readBack
		state    string // what the runtime lists after the op
	}{
		{"kill", hoststmt.OpKill, readBack{State: stateStopped, Confirmed: true}, stateStopped},
		{"kill not confirmed", hoststmt.OpKill, readBack{State: stateRunning, Detail: "still running"}, stateRunning},
		{"credential revoke", hoststmt.OpRevokeCredentials, readBack{State: stateRevoked, Confirmed: true}, stateRunning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			create := c.diedDuring(t)
			act := func(sandbox string) readBack {
				c.rt.set(sandbox, tc.state)
				return tc.back
			}
			c.cfg.contain.kill = act
			c.cfg.contain.revoke = func(sandbox, _ string) readBack { return act(sandbox) }
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": tc.op})
			c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if r := c.results()[0]; r.id != "k1" || r.payload.Confirmed != tc.back.Confirmed || r.payload.Result.Refused != "" {
				t.Fatalf("the %s was answered %s, want it run", tc.op, r.raw)
			}
			c.runDelivering(t, func() bool { return len(c.results()) == 2 }, create)
			if got := managedPayload(t, c.results()[1]); got.Confirmed || !strings.Contains(got.Detail, containedDetail) {
				t.Errorf("the create was answered %s, want failed for the %s", c.results()[1].raw, tc.op)
			}
			c.checkNotBootedAgain(t)
		})
	}
}

// A create left unanswered has none in progress until it is delivered again. A
// kill or a credential revoke that comes in that gap finds no sandbox and is
// refused, and the create does not boot what it was for.
func TestManagedKillBetweenDeliveriesEndsTheCreate(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			create, stmt := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			now := c.clock.now()
			if err := newManagedJournal(c.stateDir, managedConnector).append(managedEntry{Time: now, ID: cid("c1"), State: managedAccepted,
				Kind: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
				t.Fatal(err)
			}
			kill := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
			c.deliver(delivered("k1", kill, c.signer.Sign(kill)))
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if r := c.results()[0]; r.payload.Result.Refused != reasonUnknownSandbox {
				t.Fatalf("the %s was answered %s, want it refused as of an unknown sandbox", op, r.raw)
			}
			c.runDelivering(t, func() bool { return len(c.results()) == 2 }, create)
			if got := managedPayload(t, c.results()[1]); got.Confirmed || !strings.Contains(got.Detail, containedDetail) {
				t.Errorf("the create was answered %s, want failed for the %s", c.results()[1].raw, op)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
		})
	}
}

// Only a kill or a credential revoke of the sandbox that was run since the
// create began keeps the create from running again, or one refused as of an
// unknown sandbox since the create was accepted. With no boot in the
// record, the create began when it was accepted. A journal that cannot be read
// does not show that no kill was run, so nothing boots then either.
func TestManagedRedeliveredCreateLooksForAKillSinceItBegan(t *testing.T) {
	for _, tc := range []struct {
		name     string
		alter    func(*CommandEntry)
		noRecord bool
		planted  bool // the journal is a link
		boots    bool
	}{
		{name: "run at the boot"},
		{name: "run since it was accepted, no record", noRecord: true},
		{name: "run before the boot", alter: func(e *CommandEntry) { e.Time = e.Time.Add(-time.Second) }, boots: true},
		{name: "run before it was accepted, no record", alter: func(e *CommandEntry) { e.Time = e.Time.Add(-time.Second) }, noRecord: true, boots: true},
		{name: "refused", alter: func(e *CommandEntry) { e.Outcome, e.Reason = OutcomeRefused, reasonWrongBoot }, boots: true},
		{name: "refused as of an unknown sandbox, no record", noRecord: true,
			alter: func(e *CommandEntry) { e.Outcome, e.Reason = OutcomeRefused, reasonUnknownSandbox }},
		{name: "refused as of an unknown sandbox before it was accepted", noRecord: true, boots: true,
			alter: func(e *CommandEntry) {
				e.Outcome, e.Reason, e.Time = OutcomeRefused, reasonUnknownSandbox, e.Time.Add(-time.Second)
			}},
		{name: "of another sandbox", alter: func(e *CommandEntry) { e.Sandbox = "brig-ubuntu-build-2" }, boots: true},
		{name: "for another deployment", alter: func(e *CommandEntry) { e.Deployment = "https://other.example.com" }, boots: true},
		{name: "journal not readable", planted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			create := c.diedDuring(t)
			c.rt.set(managedSandbox, stateStopped)
			if tc.noRecord {
				c.rt.set(managedSandbox, "")
				if err := newSandboxRecords(c.stateDir, managedConnector).remove(managedSandbox); err != nil {
					t.Fatal(err)
				}
			}
			e := CommandEntry{Time: c.clock.now(), Deployment: c.deployment, ID: "k1", Op: hoststmt.OpKill,
				Sandbox: managedSandbox, Outcome: OutcomeConfirmed, State: stateStopped, Detail: "stopped"}
			if tc.alter != nil {
				tc.alter(&e)
			}
			if tc.planted {
				if err := os.Symlink(filepath.Join(t.TempDir(), "outside"), commandsJournal(c.stateDir)); err != nil {
					t.Fatal(err)
				}
			} else if err := appendCommand(c.stateDir, e); err != nil {
				t.Fatal(err)
			}
			c.clock.add(time.Minute)
			c.deliver(create)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if got := managedPayload(t, c.results()[0]); got.Confirmed != tc.boots || (!tc.boots && !strings.Contains(got.Detail, "not booted again")) {
				t.Errorf("result %s, want confirmed %v", c.results()[0].raw, tc.boots)
			}
			if _, started := c.counts(); (started == 1) != tc.boots {
				t.Errorf("%d starts, want a start: %v", started, tc.boots)
			}
		})
	}
}

// A remove that the next agent confirms before a create an agent died during is
// delivered again is not undone by it: the sandbox does not boot again, though
// the create is still valid.
func TestManagedRemoveBeforeARedeliveredCreateIsNotUndone(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	create := c.diedDuring(t)
	c.clock.add(time.Second)
	remove, _ := c.managedCommand(cid("r1"), hoststmt.ManagedRemove)
	c.deliver(remove)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if r := c.results()[0]; r.id != cid("r1") || !managedPayload(t, r).Confirmed {
		t.Fatalf("the remove was answered %s, want confirmed", r.raw)
	}
	c.runDelivering(t, func() bool { return len(c.results()) == 2 }, create)
	if got := managedPayload(t, c.results()[1]); got.Confirmed || !strings.Contains(got.Detail, "a remove of the sandbox was confirmed after") {
		t.Errorf("the create was answered %s, want failed for the remove", c.results()[1].raw)
	}
	if _, started := c.counts(); started != 0 {
		t.Errorf("%d starts, want none", started)
	}
	if e, _, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c1")); err != nil || e.State != managedDone {
		t.Errorf("the create is journaled as %+v (%v), want done", e, err)
	}
}

// That holds when the remove's not_after is more than a day past as the agent
// starts, and prunes its journal, while the create is valid still, also when
// the create outlives the remove by more than the 30 days a remove is kept.
func TestManagedRemoveDaysBeforeARedeliveredCreateIsNotUndone(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct{ valid, after time.Duration }{{7 * day, 2 * day}, {90 * day, 40 * day}} {
		t.Run(tc.after.String(), func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			now := c.clock.now()
			stmt := managedStmtArgs(cid("c1"), hoststmt.ManagedCreate, "build-1", createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(tc.valid))
			create := delivered(cid("c1"), stmt, c.signer.Sign(stmt))
			j := newManagedJournal(c.stateDir, managedConnector)
			for _, e := range []managedEntry{
				{Time: now, ID: cid("c1"), State: managedAccepted, Kind: hoststmt.ManagedCreate, NotAfter: now.Add(tc.valid)},
				{Time: now.Add(time.Minute), ID: cid("r1"), State: managedDone, Kind: hoststmt.ManagedRemove, NotAfter: now.Add(10 * time.Minute),
					Result: &managedResult{Confirmed: true, Detail: "removed"}},
			} {
				e.Sandbox = managedSandbox
				if err := j.append(e); err != nil {
					t.Fatal(err)
				}
			}
			c.clock.add(tc.after)
			c.deliver(create)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, "a remove of the sandbox was confirmed after") {
				t.Errorf("the create was answered %s, want failed for the remove", c.results()[0].raw)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
		})
	}
}

// Only a remove of the sandbox that was confirmed since the create was accepted
// keeps it from running again.
func TestManagedJournalFindsAConfirmedRemoveSince(t *testing.T) {
	since := testNow
	for _, tc := range []struct {
		name  string
		alter func(*managedEntry)
		want  bool
	}{
		{name: "confirmed at the time", want: true},
		{name: "before", alter: func(e *managedEntry) { e.Time = since.Add(-time.Second) }},
		{name: "not confirmed", alter: func(e *managedEntry) { e.Result.Confirmed = false }},
		{name: "not done", alter: func(e *managedEntry) { e.State, e.Result = managedAccepted, nil }},
		{name: "a stop", alter: func(e *managedEntry) { e.Kind = hoststmt.ManagedStop }},
		{name: "of another sandbox", alter: func(e *managedEntry) { e.Sandbox = "brig-ubuntu-build-2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newManagedJournal(t.TempDir(), managedConnector)
			e := managedEntry{Time: since, ID: cid("r1"), State: managedDone, Kind: hoststmt.ManagedRemove,
				Sandbox: managedSandbox, Result: &managedResult{Confirmed: true, Detail: "removed"}}
			if tc.alter != nil {
				tc.alter(&e)
			}
			if err := j.append(e); err != nil {
				t.Fatal(err)
			}
			if got, err := j.removedSince(managedSandbox, since); got != tc.want || err != nil {
				t.Errorf("removedSince = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
	j := newManagedJournal(t.TempDir(), managedConnector)
	j.scan = func(string, int64, func([]byte) bool) (int64, error) { return 0, errors.New("no read") }
	if _, err := j.removedSince(managedSandbox, since); err == nil {
		t.Error("a journal that cannot be read was taken as holding no remove")
	}
}

// A create that a kill keeps from running again is journaled as done even when
// the agent is told to stop meanwhile.
func TestManagedCreateNotRunAgainForAKillIsDoneDuringAStop(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	create := c.diedDuring(t)
	c.rt.set(managedSandbox, stateStopped)
	if err := appendCommand(c.stateDir, CommandEntry{Time: c.clock.now(), Deployment: c.deployment, ID: "k1", Op: hoststmt.OpKill,
		Sandbox: managedSandbox, Outcome: OutcomeConfirmed, State: stateStopped, Detail: "stopped"}); err != nil {
		t.Fatal(err)
	}
	removing, stopped := make(chan struct{}), make(chan struct{})
	remove := c.cfg.contain.remove
	c.cfg.contain.remove = func(sandbox string, last func() string) readBack {
		close(removing)
		<-stopped
		return remove(sandbox, last)
	}
	done, cancel := c.start(t)
	c.deliver(create)
	select {
	case <-removing:
	case <-time.After(10 * time.Second):
		close(stopped)
		t.Fatalf("the reconcile did not get to its remove:\n%s", c.out)
	}
	cancel()
	close(stopped)
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	c.checkNotBootedAgain(t)
}

// A kill that arrives while the next agent runs a create again is judged
// against when the create first began, not against when this agent took it up:
// one first issued since then ends the create, however long before this agent
// it was, and one of an earlier sandbox of the name does not.
func TestManagedKillEndsACreateRunAgain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issued time.Duration // when the kill was first issued, from the boot
		record string        // "early" holds a boot before the accepted line, "none" is no record
		ends   bool
	}{
		{name: "issued after the boot", issued: 2 * time.Minute, ends: true},
		{name: "issued after it was accepted, no record", issued: 2 * time.Minute, record: "none", ends: true},
		{name: "issued after a boot earlier than the accepted line", issued: -4 * time.Minute, record: "early", ends: true},
		{name: "issued long before it began", issued: -4 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			booted := c.clock.now()
			create := c.diedDuring(t)
			records := newSandboxRecords(c.stateDir, managedConnector)
			switch tc.record {
			case "none":
				c.rt.set(managedSandbox, "")
				if err := records.remove(managedSandbox); err != nil {
					t.Fatal(err)
				}
			case "early":
				rec, _, err := records.read(managedSandbox)
				if err != nil {
					t.Fatal(err)
				}
				rec.BootedAt = booted.Add(-5 * time.Minute)
				c.boots[managedSandbox] = bootInfo{BootedAt: rec.BootedAt}
				if err := records.write(rec); err != nil {
					t.Fatal(err)
				}
			}
			waiting, free := c.startAndWait(t)
			c.clock.add(5 * time.Minute)
			now := c.clock.now()
			done, cancel := c.start(t)
			defer free()
			c.deliver(create)
			select {
			case <-waiting:
			case <-time.After(10 * time.Second):
				t.Fatalf("the create did not start again:\n%s", c.out)
			}
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox,
				"command_issued_at": booted.Add(tc.issued).Format(time.RFC3339), "issued_at": now.Format(time.RFC3339),
				"expires_at": now.Add(2 * time.Minute).Format(time.RFC3339)})
			polled := c.polls()
			c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
			ok := true
			if !tc.ends {
				// The kill waits for the create with nothing logged, so many
				// polls after its delivery show that the agent has it.
				ok = waitFor(t, func() bool { return c.polls() >= polled+50 })
				free()
			}
			ok = ok && waitFor(t, func() bool { return len(c.results()) == 2 })
			cancel()
			free()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("not both were answered: %+v\n%s", c.results(), c.out)
			}
			r := c.resultFor(t, cid("c1"))
			got := managedPayload(t, r)
			if got.Confirmed == tc.ends || (tc.ends && !strings.Contains(got.Detail, errCreateEnded.Error())) {
				t.Errorf("the create was answered %s, want it ended %v", r.raw, tc.ends)
			}
			if up, _ := c.rt.Running(managedSandbox); up == tc.ends {
				t.Errorf("the sandbox runs: %v, want %v", up, !tc.ends)
			}
			if _, kept, err := records.read(managedSandbox); kept == tc.ends || err != nil {
				t.Errorf("the record is there: %v (%v), want %v", kept, err, !tc.ends)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 2 || lines[1].State != managedDone {
				t.Errorf("journal = %+v, want the create accepted and done", lines)
			}
		})
	}
}

// A refusal of the host that arrives while a create waits in its start, after
// the boot and before its secrets, ends the create: the start's context ends,
// what it booted is removed with its record, and the create is not confirmed.
func TestManagedRefusalOfTheHostEndsACreateInItsStart(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	waiting, free := c.startAndWait(t)
	done, _ := c.start(t)
	defer free()
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	select {
	case <-waiting:
	case <-time.After(10 * time.Second):
		t.Fatalf("the create did not start:\n%s", c.out)
	}
	c.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	c.mr.room.mu.Lock()
	c.mr.room.pollStatus, c.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"manage_not_granted"}}`
	c.mr.room.mu.Unlock()
	// The start is never let go, so only the refusal can end the agent.
	if err := ended(t, done); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want contained\n%s", err, c.out)
	}
	lines := managedJournalLines(t, c.stateDir)
	if n := len(lines); n != 2 || lines[n-1].State != managedDone || lines[n-1].Result == nil ||
		lines[n-1].Result.Confirmed || !strings.Contains(lines[n-1].Result.Detail, errHostRefused.Error()) {
		t.Errorf("journal = %+v, want the create done, failed for the refusal", lines)
	}
	for _, r := range c.results() {
		if managedPayload(t, r).Confirmed {
			t.Errorf("the create was confirmed on a contained host: %s", r.raw)
		}
	}
	if up, _ := c.rt.Running(managedSandbox); up {
		t.Error("the sandbox still runs")
	}
	if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
		t.Errorf("the record is still there (%v)", err)
	}
}

// A refusal met by a create's own lease request tells the commander too, with
// the leaser's lock free, and a create that begins after it has already ended.
func TestManagedRefusalMetByARequestEndsEveryCreate(t *testing.T) {
	s := newServeEnv(t)
	ml := s.cfg.resolved().managedLeaser(s.leases, t.Logf)
	mc := &managedCommander{logf: t.Logf}
	ml.onRefused = func() {
		// Takes the leaser's lock, so a call made with it held would hang.
		if ml.usable(s.clock.now()) {
			t.Error("the gate is open while the creates are ended")
		}
		mc.endCreates()
	}
	before := mc.beginCreate(hoststmt.ManagedCommand{Sandbox: managedSandbox}, s.clock.now(), false)
	s.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	if _, err := ml.fetchNow(t.Context(), s.clock.now(), s.rec); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want the containment", err)
	}
	after := mc.beginCreate(hoststmt.ManagedCommand{Sandbox: "brig-ubuntu-build-2"}, s.clock.now(), false)
	for name, r := range map[string]*runningCreate{"in progress": before, "begun later": after} {
		if !errors.Is(r.ended(), errHostRefused) {
			t.Errorf("the create %s ended with %v, want the refusal", name, r.ended())
		}
	}
}

// Creates share one back-off after a lease request that failed: within it a
// second create, and the first delivered again, are left unanswered without a
// request of their own. Once it is over, the next one asks.
func TestManagedCreatesShareTheGapAfterAFailedLeaseRequest(t *testing.T) {
	c := newCreateEnv(t)
	done, cancel := c.start(t)
	if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", c.out)
	}
	c.mr.answer(http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`)
	first, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	now := c.clock.now()
	stmt := managedStmtArgs(cid("c2"), hoststmt.ManagedCreate, "build-2",
		createArgs("policy:web", 1, specDigest(webSpec)), now, now.Add(10*time.Minute))
	unfinished := func(id string, n int) func() bool {
		return func() bool { return c.count("managed command "+id+": create") == n }
	}
	for i, d := range []struct {
		id  string
		cmd controlroom.Command
		n   int
	}{
		{cid("c1"), first, 1},
		{cid("c2"), delivered(cid("c2"), stmt, c.signer.Sign(stmt)), 1},
		{cid("c1"), first, 2},
	} {
		c.deliver(d.cmd)
		if !waitFor(t, unfinished(d.id, d.n)) {
			t.Fatalf("delivery %d was not left unfinished:\n%s", i, c.out)
		}
	}
	if n := c.mr.requests(); n != 2 {
		t.Errorf("%d lease requests, want the agent's first and one for all the creates", n)
	}
	if got := c.results(); len(got) != 0 {
		t.Errorf("a create was answered: %+v", got)
	}
	c.clock.add(renewRetryMin)
	// Dropped while its last delivery is still in flight, so delivered as the
	// deployment does, on each poll.
	if !waitFor(t, func() bool { c.deliver(first); return c.mr.requests() == 3 }) {
		t.Errorf("%d lease requests after the gap, want one more\n%s", c.mr.requests(), c.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
}

// A definite refusal of a create's lease request, a host that cannot be leased
// or a lease that does not verify, is an answer: the create fails with
// policy_not_loaded and the reason, once, and is not left to be delivered
// again. TestManagedCreateWaitsForALeaseThatCouldNotBeHad holds the other
// side.
func TestManagedCreateRefusedALeaseIsPolicyNotLoaded(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"not leasable", `{"error":{"code":"host_not_leasable"}}`, "it has no environment or its team has no live team policy", http.StatusConflict},
		// {} under a signature that is not one.
		{"does not verify", `{"statement":"e30=","signature":"AAAA","key_id":"other"}`, "the lease names a signing key this host did not pin", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			done, cancel := c.start(t)
			if !waitFor(t, func() bool { return c.logged("the gate is open") }) {
				t.Fatalf("the gate did not open:\n%s", c.out)
			}
			c.mr.answer(tc.status, tc.body)
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			ok := waitFor(t, func() bool { return len(c.results()) == 1 })
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("the create was not answered:\n%s", c.out)
			}
			r := c.results()[0]
			c.checkNotLoaded(t, r)
			if got := managedPayload(t, r); !strings.Contains(got.Detail, tc.want) {
				t.Errorf("detail %q, want the reason %q", got.Detail, tc.want)
			}
			if lines := managedJournalLines(t, c.stateDir); len(lines) != 2 || lines[1].State != managedDone {
				t.Errorf("journal = %+v, want the create done", lines)
			}
		})
	}
}

// hasResult reports whether id was answered, confirmed or not.
func (c *createEnv) hasResult(id string) bool {
	return slices.ContainsFunc(c.results(), func(r roomResult) bool { return r.id == id })
}

// resultFor is the first answer to id. A create gives up its sandbox before
// its result is posted, so a kill that waited for it can be answered first.
func (c *createEnv) resultFor(t *testing.T, id string) roomResult {
	t.Helper()
	rs := c.results()
	i := slices.IndexFunc(rs, func(r roomResult) bool { return r.id == id })
	if i < 0 {
		t.Fatalf("%s was not answered: %+v", id, rs)
	}
	return rs[i]
}

// kill is a kill of ubuntu@build-1 under id.
func (c *createEnv) kill(t *testing.T, id string) controlroom.Command {
	t.Helper()
	stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": hoststmt.OpKill})
	return delivered(id, stmt, c.signer.Sign(stmt))
}

// A kill sent while a create of its sandbox waits its turn behind a slow stop
// of another sandbox ends the create: when its turn comes it fails and boots
// nothing. That holds too when the agent is told to stop meanwhile, so the
// next agent does not boot it either.
func TestManagedKillEndsAQueuedCreate(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		t.Run(fmt.Sprintf("agent stopping %v", stopping), func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.created(t, "build-2")
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			c.mu.Lock()
			c.release = release
			c.mu.Unlock()
			done, cancel := c.start(t)
			defer free()
			c.deliver(c.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-2"))
			if !waitFor(t, func() bool { return len(c.ops()) == 1 }) {
				t.Fatalf("the stop did not start:\n%s", c.out)
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			polled := c.polls()
			c.deliver(cmd)
			// The create waits with nothing logged, so many polls after its
			// delivery are what shows that the agent has it.
			if !waitFor(t, func() bool { return c.polls() >= polled+50 }) {
				t.Fatal("the create was not taken")
			}
			c.deliver(c.kill(t, "k1"))
			if !waitFor(t, func() bool { return c.logged("ends the create of "+managedSandbox) && c.hasResult("k1") }) {
				t.Fatalf("the kill did not end the queued create:\n%s", c.out)
			}
			if stopping {
				cancel()
			}
			free()
			if !stopping && !waitFor(t, func() bool { return c.hasResult(cid("c1")) }) {
				t.Fatalf("the create was not answered:\n%s", c.out)
			}
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			e, ok, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c1"))
			if err != nil || !ok || e.State != managedDone || e.Result == nil || e.Result.Confirmed ||
				!strings.Contains(e.Result.Detail, errCreateEnded.Error()) {
				t.Errorf("journal holds %+v (%v), want the create done, failed for the kill", e, err)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
		})
	}
}

// A kill or a credential revoke that ends a create waiting its turn journals it
// as accepted and done before it is answered, so an agent that dies then
// leaves a create that the next one answers from the journal. The create adds
// no line of its own at its turn, which would undo that.
func TestManagedKilledQueuedCreateIsJournaledBeforeTheKillIsAnswered(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.created(t, "build-2")
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			c.mu.Lock()
			c.release = release
			c.mu.Unlock()
			done, cancel := c.start(t)
			defer free()
			c.deliver(c.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-2"))
			if !waitFor(t, func() bool { return len(c.ops()) == 1 }) {
				t.Fatalf("the stop did not start:\n%s", c.out)
			}
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			polled := c.polls()
			c.deliver(cmd)
			// The create waits with nothing logged, so many polls after its
			// delivery are what shows that the agent has it.
			if !waitFor(t, func() bool { return c.polls() >= polled+50 }) {
				t.Fatal("the create was not taken")
			}
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
			c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
			if !waitFor(t, func() bool { return c.hasResult("k1") }) {
				t.Fatalf("the %s was not answered:\n%s", op, c.out)
			}
			if r := c.results()[0]; r.id != "k1" || !r.payload.Confirmed {
				t.Errorf("the first answer is %s, want the %s confirmed", r.raw, op)
			}
			check := func(when string) {
				t.Helper()
				var lines []managedEntry
				for _, e := range managedJournalLines(t, c.stateDir) {
					if e.ID == cid("c1") {
						lines = append(lines, e)
					}
				}
				if len(lines) != 2 || lines[0].State != managedAccepted || lines[1].State != managedDone || lines[1].Result == nil ||
					lines[1].Result.Confirmed || !strings.Contains(lines[1].Result.Detail, errCreateEnded.Error()) {
					t.Errorf("%s the journal holds %+v, want the create accepted, then done, failed for the %s", when, lines, op)
				}
			}
			// What an agent that died here would leave.
			check("once the command is answered")
			free()
			if !waitFor(t, func() bool { return c.hasResult(cid("c1")) && c.hasResult(cid("slow")) }) {
				t.Fatalf("the create was not answered:\n%s", c.out)
			}
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			check("after the create's turn")
			answers := len(c.results())
			c.runDelivering(t, func() bool { return len(c.results()) > answers }, cmd)
			r := c.results()[answers]
			if got := managedPayload(t, r); r.id != cid("c1") || got.Confirmed || !strings.Contains(got.Detail, errCreateEnded.Error()) {
				t.Errorf("the create delivered again was answered %s, want failed for the %s", r.raw, op)
			}
			if loads, started := c.counts(); loads != 0 || started != 0 {
				t.Errorf("%d loads and %d starts, want none", loads, started)
			}
		})
	}
}

// A kill and a create of its sandbox in one poll answer: the create is ended
// whichever comes first, is answered failed for good, and boots nothing.
func TestManagedKillInTheSamePollEndsTheCreate(t *testing.T) {
	for _, killFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("kill first %v", killFirst), func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			batch := []controlroom.Command{cmd, c.kill(t, "k1")}
			if killFirst {
				slices.Reverse(batch)
			}
			// The create gets no further than its lease until the kill came.
			c.cfg.contain.elsewhere = func(string) string {
				waitFor(t, func() bool { return c.logged("ends the create of " + managedSandbox) })
				return ""
			}
			c.deliverAtOnce(batch...)
			c.runUntil(t, func() bool { return c.hasResult(cid("c1")) && c.hasResult("k1") })
			e, _, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c1"))
			if err != nil || e.State != managedDone || e.Result == nil || e.Result.Confirmed ||
				!strings.Contains(e.Result.Detail, errCreateEnded.Error()) {
				t.Errorf("journal holds %+v (%v), want the create done, failed for the kill", e, err)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
		})
	}
}

// deliverAtOnce queues cmds as the answer to one poll.
func (c *createEnv) deliverAtOnce(cmds ...controlroom.Command) {
	c.mr.room.mu.Lock()
	defer c.mr.room.mu.Unlock()
	c.mr.room.commands = append(c.mr.room.commands, cmds)
}

// polledCommander is the commander of a managed host with no loop running, so
// that a test calls its steps in the order it is about.
func (c *createEnv) polledCommander(t *testing.T) *managedCommander {
	t.Helper()
	pub, err := compsig.ParsePublicKey(c.signer.Public)
	if err != nil {
		t.Fatal(err)
	}
	logf := func(string, ...any) {}
	return &managedCommander{
		host: &commander{stateDir: c.stateDir, scan: hostlease.ScanLines, deployment: c.deployment, pub: pub, now: c.clock.now, logf: logf,
			expect: hoststmt.CommandExpect{Connector: managedConnector, MachineID: testMachine},
			nonces: hoststmt.NewFileNonceStore(filepath.Join(c.stateDir, hostlease.HostDirName), c.deployment)},
		journal: newManagedJournal(c.stateDir, managedConnector), records: newSandboxRecords(c.stateDir, managedConnector),
		pub: pub, expect: hoststmt.ManagedExpect{Connector: managedConnector}, now: c.clock.now, logf: logf,
		signalled: func() bool { return false },
	}
}

// Every create of a poll is noted before a command of it is dispatched, and
// keeps its one entry when it is polled again, ended if a kill ended it. One
// that is forged, expired or answered before is not noted. One that is held
// back and no longer delivered gives way to another create of the sandbox.
func TestManagedPollRegistersItsCreates(t *testing.T) {
	c := newCreateEnv(t)
	m := c.polledCommander(t)
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	second, _ := c.createCommand(cid("c2"), "policy:web", 1, specDigest(webSpec))
	forged := create
	forged.Signature = second.Signature
	m.registerCreates([]controlroom.Command{forged})
	if r := m.createOf(managedSandbox); r != nil {
		t.Fatal("a forged create was noted")
	}
	m.registerCreates([]controlroom.Command{create, second})
	r := m.createOf(managedSandbox)
	if r == nil || r.cmd.Command != cid("c1") {
		t.Fatalf("noted %+v, want the first create", r)
	}
	if got, err := m.endCreate(managedSandbox, c.kill(t, "k1")); err != nil || got != r || !errors.Is(r.ended(), errCreateEnded) {
		t.Fatal("the kill did not end the create")
	}
	m.registerCreates([]controlroom.Command{create})
	if m.createOf(managedSandbox) != r || r.ended() == nil {
		t.Error("the create polled again was noted twice")
	}
	m.registerCreates([]controlroom.Command{second})
	if r := m.createOf(managedSandbox); r == nil || r.cmd.Command != cid("c2") || r.ended() != nil {
		t.Errorf("noted %+v, want the create still delivered", r)
	}

	m = c.polledCommander(t)
	c.clock.add(11 * time.Minute)
	m.registerCreates([]controlroom.Command{create})
	if m.createOf(managedSandbox) != nil {
		t.Error("an expired create was noted")
	}
	fresh, _ := c.createCommand(cid("c3"), "policy:web", 1, specDigest(webSpec))
	if err := m.journal.append(managedEntry{ID: cid("c3"), State: managedDone, Kind: hoststmt.ManagedCreate,
		Sandbox: managedSandbox, Result: &managedResult{Detail: "done"}}); err != nil {
		t.Fatal(err)
	}
	m.registerCreates([]controlroom.Command{fresh})
	if m.createOf(managedSandbox) != nil {
		t.Error("a create answered before was noted")
	}
}

// A create left for its next delivery because the journal could not be read
// stays noted, whether the poll loop or its own goroutine met the read error,
// so a kill meanwhile ends it: delivered again once the journal reads, it is
// answered failed and boots nothing.
func TestManagedKillEndsACreateWhoseJournalCouldNotBeRead(t *testing.T) {
	for _, polled := range []bool{false, true} {
		t.Run(fmt.Sprintf("noted before the error %v", polled), func(t *testing.T) {
			c := newCreateEnv(t)
			m := c.polledCommander(t)
			client := &answerLog{}
			m.client, m.permitted = client, func() bool { return true }
			m.lease = func() (hostlease.ManagedLease, bool) { return hostlease.ManagedLease{}, false }
			m.newLease = func(context.Context) (hostlease.ManagedLease, error) {
				return hostlease.ManagedLease{}, errors.New("no lease")
			}
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			deliver := func() {
				m.dispatch(t.Context(), create)
				m.wg.Wait()
			}
			reads := m.journal.scan
			broken := func(string, int64, func([]byte) bool) (int64, error) { return 0, errors.New("input/output error") }
			if !polled {
				m.journal.scan = broken
			}
			m.registerCreates([]controlroom.Command{create})
			m.journal.scan = broken
			deliver()
			if len(client.ids) != 0 {
				t.Fatalf("answered %+v with the journal unreadable", client.results)
			}
			if r, err := m.endCreate(managedSandbox, c.kill(t, "k1")); err != nil || r == nil {
				t.Fatalf("the kill found no create to end (%v)", err)
			}
			m.journal.scan = reads
			m.registerCreates([]controlroom.Command{create})
			deliver()
			if rs := client.results; len(rs) != 1 || rs[0].Confirmed || !strings.Contains(rs[0].Detail, errCreateEnded.Error()) {
				t.Errorf("answered %+v, want failed for the kill", rs)
			}
			if m.createOf(managedSandbox) != nil {
				t.Error("the create is still noted once it was answered")
			}
		})
	}
}

// A create left unanswered because its journal could not be read, and ended by
// a kill, is journaled as done before the kill is answered, so an agent started
// then does not boot it. That holds while the goroutine that met the read error
// has yet to return, for a create noted while the journal could not be read, and
// when the journal could be read as the create was noted and not since.
func TestManagedKilledCreateWithAnUnreadJournalIsNotBootedByTheNextAgent(t *testing.T) {
	for _, tc := range []struct {
		name string
		// noted is whether the journal could be read as the poll loop noted the
		// create, inFlight whether its goroutine still runs as the kill comes,
		// and readable whether the journal reads again by then.
		noted, inFlight, readable bool
	}{
		{"in flight", true, true, true},
		{"in flight, still unreadable", true, true, false},
		{"noted unread", false, false, true},
		{"noted unread, in flight", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			m := c.polledCommander(t)
			client, kills := &answerLog{}, &resultLog{}
			m.client, m.host.client, m.permitted = client, kills, func() bool { return true }
			m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
			m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
			failed, release := make(chan struct{}), make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			defer free()
			// The create's goroutine logs the read error just before it returns.
			m.logf = func(format string, _ ...any) {
				if strings.Contains(format, "could not read the managed command journal") {
					close(failed)
					<-release
				}
			}
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			reads := m.journal.scan
			broken := func(string, int64, func([]byte) bool) (int64, error) { return 0, errors.New("input/output error") }
			if !tc.noted {
				m.journal.scan = broken
			}
			m.registerCreates([]controlroom.Command{create})
			m.journal.scan = broken
			if tc.inFlight {
				m.dispatch(t.Context(), create)
				<-failed
			}
			if tc.readable {
				m.journal.scan = reads
			}
			m.handle(t.Context(), c.kill(t, "k1"))
			if rs := kills.results; len(rs) != 1 || !rs[0].Confirmed {
				t.Fatalf("answered the kill %+v, want confirmed", rs)
			}
			e, _, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c1"))
			if err != nil || e.State != managedDone || e.Result == nil || !strings.Contains(e.Result.Detail, errCreateEnded.Error()) {
				t.Errorf("journal holds %+v (%v) once the kill was answered, want the create done, failed for the kill", e, err)
			}
			free()
			m.wg.Wait()
			if len(client.ids) != 0 {
				t.Fatalf("answered %+v with the journal unreadable", client.results)
			}

			next := c.polledCommander(t)
			next.client, next.permitted = client, func() bool { return true }
			// A create that runs looks for its policy in the lease first.
			next.lease = func() (hostlease.ManagedLease, bool) {
				t.Error("the next agent ran the create")
				return hostlease.ManagedLease{}, false
			}
			next.newLease = func(context.Context) (hostlease.ManagedLease, error) {
				return hostlease.ManagedLease{}, errors.New("no lease")
			}
			next.registerCreates([]controlroom.Command{create})
			next.dispatch(t.Context(), create)
			next.wg.Wait()
			if rs := client.results; len(rs) != 1 || rs[0].Confirmed || !strings.Contains(rs[0].Detail, errCreateEnded.Error()) {
				t.Errorf("the next agent answered %+v, want failed for the kill", rs)
			}
		})
	}
}

// A kill that ends a create noted while the journal could not be read, and that
// comes while it still cannot, is left unanswered and writes no line for the
// create: the journal may hold it as done. One that it holds as confirmed is
// answered so again when it is delivered again, not failed for the kill. One
// that it holds no line for is journaled as failed when the kill is delivered
// again, and does not boot. The kill is answered then, in both cases.
func TestManagedKilledCreateThatMayBeDoneGetsNoLineWhileTheJournalIsUnread(t *testing.T) {
	for _, confirmed := range []bool{true, false} {
		t.Run(fmt.Sprintf("confirmed before %v", confirmed), func(t *testing.T) {
			c := newCreateEnv(t)
			m := c.polledCommander(t)
			client, kills := &answerLog{}, &resultLog{}
			m.client, m.host.client, m.permitted = client, kills, func() bool { return true }
			m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
			m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
			// A create that runs looks for its policy in the lease first.
			m.lease = func() (hostlease.ManagedLease, bool) {
				t.Error("the create was run")
				return hostlease.ManagedLease{}, false
			}
			m.newLease = func(context.Context) (hostlease.ManagedLease, error) {
				return hostlease.ManagedLease{}, errors.New("no lease")
			}
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			before := 0
			if confirmed {
				if err := m.journal.append(managedEntry{Time: c.clock.now(), ID: cid("c1"), State: managedDone, Kind: hoststmt.ManagedCreate,
					Sandbox: managedSandbox, Result: &managedResult{Confirmed: true, Detail: "the sandbox is running"}}); err != nil {
					t.Fatal(err)
				}
				before = 1
			}
			reads := m.journal.scan
			m.journal.scan = func(string, int64, func([]byte) bool) (int64, error) { return 0, errors.New("input/output error") }
			m.registerCreates([]controlroom.Command{create})
			r := m.createOf(managedSandbox)
			m.handle(t.Context(), c.kill(t, "k1"))
			if r == nil || !errors.Is(r.ended(), errCreateEnded) {
				t.Fatalf("the create is %+v, want it ended", r)
			}
			if len(kills.results) != 0 {
				t.Errorf("the kill was answered %+v with the journal unreadable, want no answer", kills.results)
			}
			m.journal.scan = reads
			if lines := managedJournalLines(t, c.stateDir); len(lines) != before {
				t.Fatalf("journal = %+v, want no line written for the kill", lines)
			}

			m.handle(t.Context(), c.kill(t, "k1"))
			if rs := kills.results; len(rs) != 1 || !rs[0].Confirmed {
				t.Errorf("the kill delivered again was answered %+v, want confirmed", rs)
			}
			m.registerCreates([]controlroom.Command{create})
			m.dispatch(t.Context(), create)
			m.wg.Wait()
			want := errCreateEnded.Error()
			if confirmed {
				want = "the sandbox is running"
			}
			if rs := client.results; len(rs) != 1 || rs[0].Confirmed != confirmed || !strings.Contains(rs[0].Detail, want) {
				t.Errorf("the create was answered %+v, want confirmed %v: %s", rs, confirmed, want)
			}
			if m.createOf(managedSandbox) != nil {
				t.Error("the create is still noted once it was answered")
			}
		})
	}
}

// A kill that ends a create left for its next delivery is neither journaled
// nor answered when the create's done line cannot be written: the next agent
// would find no line for the create and boot it. The create stays ended, and
// the kill is delivered again, to this agent or to the next one, which then
// ends the create before it boots.
func TestManagedKillIsNotAnsweredWhenTheCreateItEndedCannotBeJournaled(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarted %v", restarted), func(t *testing.T) {
			c := newCreateEnv(t)
			client, kills := &answerLog{}, &resultLog{}
			agent := func() *managedCommander {
				m := c.polledCommander(t)
				m.client, m.host.client, m.permitted = client, kills, func() bool { return true }
				m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
				m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
				// A create that runs looks for its policy in the lease first.
				m.lease = func() (hostlease.ManagedLease, bool) {
					t.Error("the create was run")
					return hostlease.ManagedLease{}, false
				}
				m.newLease = func(context.Context) (hostlease.ManagedLease, error) {
					return hostlease.ManagedLease{}, errors.New("no lease")
				}
				return m
			}
			m := agent()
			if err := m.journal.append(managedEntry{ID: cid("c0"), State: managedDone}); err != nil {
				t.Fatal(err)
			}
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			kill := c.kill(t, "k1")
			// Neither a read nor an append works while this holds.
			restore := blockJournalWrites(t, m.journal)
			m.registerCreates([]controlroom.Command{create})
			r := m.createOf(managedSandbox)
			m.handle(t.Context(), kill)
			if _, ok := commandOf(t, c.stateDir, c.deployment, "k1"); ok || len(kills.results) != 0 {
				t.Errorf("the kill was journaled %v and answered %+v, want neither", ok, kills.results)
			}
			if r == nil || !errors.Is(r.ended(), errCreateEnded) || m.createOf(managedSandbox) != r {
				t.Fatalf("the create is %+v, want it noted still, and ended", r)
			}
			restore()

			if restarted {
				m = agent()
			}
			m.registerCreates([]controlroom.Command{create, kill})
			m.handle(t.Context(), kill)
			if rs := kills.results; len(rs) != 1 || !rs[0].Confirmed {
				t.Errorf("the kill delivered again was answered %+v, want confirmed", rs)
			}
			m.dispatch(t.Context(), create)
			m.wg.Wait()
			if rs := client.results; len(rs) != 1 || rs[0].Confirmed || !strings.Contains(rs[0].Detail, errCreateEnded.Error()) {
				t.Errorf("the create was answered %+v, want failed for the kill", rs)
			}
		})
	}
}

// A kill whose create's done line cannot be written still runs when a sandbox
// of the name is on the host, as one that a create an earlier agent began may
// have booted: it would otherwise keep its credentials while the journal stays
// as it is. Its answer is held back for as long as that line cannot be written,
// however often the kill is delivered, and the kill runs once. Delivered again
// once the line can be written, it is answered after the create is journaled,
// with what its one run did.
func TestManagedKillRunsOnAPresentSandboxWhenTheCreateItEndedCannotBeJournaled(t *testing.T) {
	c := newCreateEnv(t)
	client, kills := &answerLog{}, &resultLog{}
	m := c.polledCommander(t)
	m.client, m.host.client, m.permitted = client, kills, func() bool { return true }
	m.boot = func(string) bootInfo { return bootInfo{BootedAt: testBoot} }
	live := func(string) (time.Time, bool) { return testBoot, true }
	m.host.live, m.host.bound, m.host.boot = live, live, m.boot
	killed := 0
	m.host.kill = func(string) readBack { killed++; return readBack{State: stateStopped, Confirmed: true} }
	m.list = func() ([]brigruntime.Instance, error) {
		return []brigruntime.Instance{{Name: managedSandbox, State: "running"}}, nil
	}
	if err := m.journal.append(managedEntry{ID: cid("c0"), State: managedDone}); err != nil {
		t.Fatal(err)
	}
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	kill := c.kill(t, "k1")
	restore := blockJournalWrites(t, m.journal)
	m.registerCreates([]controlroom.Command{create})
	for _, delivery := range []string{"first", "second"} {
		m.handle(t.Context(), kill)
		if killed != 1 {
			t.Errorf("%s delivery: the kill ran %d times, want once on the sandbox that is there", delivery, killed)
		}
		if len(kills.results) != 0 {
			t.Errorf("%s delivery: the kill was answered %+v, want its answer held back", delivery, kills.results)
		}
		if e, ok := commandOf(t, c.stateDir, c.deployment, "k1"); ok {
			t.Errorf("%s delivery: the kill was journaled %+v, want no line before the create has one", delivery, e)
		}
	}
	restore()

	// The deployment signs each delivery afresh, with a new nonce.
	m.handle(t.Context(), c.kill(t, "k1"))
	if e, seen, err := m.journal.find(cid("c1")); err != nil || !seen || e.State != managedDone || e.Result == nil || e.Result.Confirmed {
		t.Errorf("journal holds %+v (seen %v, %v), want the create done and failed", e, seen, err)
	}
	if rs := kills.results; len(rs) != 1 || !rs[0].Confirmed || rs[0].Result.State != stateStopped {
		t.Errorf("the kill was answered %+v, want what its run did", rs)
	}
	if e, ok := commandOf(t, c.stateDir, c.deployment, "k1"); !ok || e.Outcome != OutcomeConfirmed {
		t.Errorf("the kill was journaled %+v, want confirmed", e)
	}
	if killed != 1 {
		t.Errorf("the kill ran %d times in all, want once", killed)
	}
}

// A kill that ran while its answer was held back spends no nonce on disk until
// it is answered. An agent started meanwhile takes the same statement again,
// not as a replay, and ends the create with it, which the journal does not know
// and which would boot otherwise. Once it is answered, the statement is a
// replay under any id.
func TestManagedHeldKillEndsTheCreateAfterARestart(t *testing.T) {
	for _, restarted := range []bool{true, false} {
		t.Run(fmt.Sprintf("restarted %v", restarted), func(t *testing.T) {
			c := newCreateEnv(t)
			client, kills := &answerLog{}, &resultLog{}
			up := true
			agent := func() *managedCommander {
				m := c.polledCommander(t)
				m.client, m.host.client, m.permitted = client, kills, func() bool { return true }
				m.host.nonces.(*hoststmt.FileNonceStore).Clock = c.clock.now
				m.boot = func(string) bootInfo { return bootInfo{BootedAt: testBoot} }
				live := func(string) (time.Time, bool) { return testBoot, up }
				m.host.live, m.host.bound, m.host.boot = live, live, m.boot
				m.host.kill = func(string) readBack { up = false; return readBack{State: stateAbsent, Confirmed: true} }
				m.list = func() ([]brigruntime.Instance, error) {
					if !up {
						return nil, nil
					}
					return []brigruntime.Instance{{Name: managedSandbox, State: "running"}}, nil
				}
				// A create that runs looks for its policy in the lease first.
				m.lease = func() (hostlease.ManagedLease, bool) {
					t.Error("the create was run")
					return hostlease.ManagedLease{}, false
				}
				m.newLease = func(context.Context) (hostlease.ManagedLease, error) {
					return hostlease.ManagedLease{}, errors.New("no lease")
				}
				return m
			}
			m := agent()
			if err := m.journal.append(managedEntry{ID: cid("c0"), State: managedDone}); err != nil {
				t.Fatal(err)
			}
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			kill := c.kill(t, "k1")
			restore := blockJournalWrites(t, m.journal)
			m.registerCreates([]controlroom.Command{create})
			m.handle(t.Context(), kill)
			if up || len(kills.results) != 0 {
				t.Fatalf("the sandbox is up %v and the kill was answered %+v, want it run and held back", up, kills.results)
			}
			restore()

			if restarted {
				m = agent()
			}
			m.registerCreates([]controlroom.Command{create, kill})
			m.handle(t.Context(), kill)
			m.dispatch(t.Context(), create)
			m.wg.Wait()
			if rs := kills.results; len(rs) != 1 || !rs[0].Confirmed {
				t.Errorf("the kill delivered again was answered %+v, want confirmed", rs)
			}
			if rs := client.results; len(rs) != 1 || rs[0].Confirmed || !strings.Contains(rs[0].Detail, errCreateEnded.Error()) {
				t.Errorf("the create was answered %+v, want failed for the kill", rs)
			}
			replay := kill
			replay.ID = "k2"
			m.handle(t.Context(), replay)
			if rs := kills.results; len(rs) != 2 || rs[1].Result.Refused != hoststmt.ErrCmdReplayed.Reason {
				t.Errorf("the statement under another id was answered %+v, want it refused as replayed", rs)
			}
		})
	}
}

// The statement of a kill that ran, and whose answer is held back, is refused as
// replayed under another command id, though its nonce is not on disk yet. The
// kill runs once, whether the create it ended is noted still or forgotten, and
// it is answered with what its run did once the journal can be written.
func TestManagedHeldKillIsNotRunAgainUnderAnotherID(t *testing.T) {
	for _, forgotten := range []bool{false, true} {
		t.Run(fmt.Sprintf("create forgotten %v", forgotten), func(t *testing.T) {
			c := newCreateEnv(t)
			kills := &resultLog{}
			m := c.polledCommander(t)
			m.host.nonces.(*hoststmt.FileNonceStore).Clock = c.clock.now
			m.client, m.host.client, m.permitted = &answerLog{}, kills, func() bool { return true }
			m.boot = func(string) bootInfo { return bootInfo{BootedAt: testBoot} }
			live := func(string) (time.Time, bool) { return testBoot, true }
			m.host.live, m.host.bound, m.host.boot = live, live, m.boot
			killed := 0
			m.host.kill = func(string) readBack { killed++; return readBack{State: stateStopped, Confirmed: true} }
			m.list = func() ([]brigruntime.Instance, error) {
				return []brigruntime.Instance{{Name: managedSandbox, State: "running"}}, nil
			}
			if err := m.journal.append(managedEntry{ID: cid("c0"), State: managedDone}); err != nil {
				t.Fatal(err)
			}
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			kill := c.kill(t, "k1")
			replay := kill
			replay.ID = "k2"
			restore := blockJournalWrites(t, m.journal)
			m.registerCreates([]controlroom.Command{create})
			m.handle(t.Context(), kill)
			if killed != 1 || len(kills.results) != 0 {
				t.Fatalf("the kill ran %d times and was answered %+v, want it run once and held back", killed, kills.results)
			}
			if forgotten {
				m.createDone(cid("c1"))
			}

			m.handle(t.Context(), replay)
			if rs := kills.results; len(rs) != 1 || rs[0].Result.Refused != hoststmt.ErrCmdReplayed.Reason {
				t.Errorf("the statement under another id was answered %+v, want it refused as replayed", rs)
			}
			if killed != 1 {
				t.Errorf("the kill ran %d times, want once", killed)
			}

			restore()
			m.handle(t.Context(), kill)
			if rs := kills.results; len(rs) != 2 || !rs[1].Confirmed || rs[1].Result.State != stateStopped {
				t.Errorf("the kill delivered again was answered %+v, want what its run did", rs)
			}
			if killed != 1 {
				t.Errorf("the kill ran %d times in all, want once", killed)
			}
		})
	}
}

// A create noted while its journal could not be read, that the journal turns
// out to hold as accepted, is not journaled as done when a kill ends it: what
// it booted may be there, and only reconcileCreate removes that.
func TestManagedKilledCreateThatWasAcceptedIsLeftToReconcile(t *testing.T) {
	c := newCreateEnv(t)
	m := c.polledCommander(t)
	m.host.client, m.permitted = &resultLog{}, func() bool { return true }
	m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
	m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	if err := m.journal.append(managedEntry{Time: c.clock.now(), ID: cid("c1"), State: managedAccepted,
		Kind: hoststmt.ManagedCreate, Sandbox: managedSandbox}); err != nil {
		t.Fatal(err)
	}
	reads := m.journal.scan
	failsPartway(m.journal, 0)
	m.registerCreates([]controlroom.Command{create})
	m.journal.scan = reads
	r := m.createOf(managedSandbox)
	m.handle(t.Context(), c.kill(t, "k1"))
	if r == nil || !errors.Is(r.ended(), errCreateEnded) {
		t.Fatal("the kill did not end the create")
	}
	if e, _, err := m.journal.find(cid("c1")); err != nil || e.State != managedAccepted {
		t.Errorf("journal holds %+v (%v), want the create accepted still", e, err)
	}
}

// A create that a kill ended while it waited, with the gate closed by its
// turn, is answered so when it is delivered again also when its done line could
// not be written: the redelivery looks for no kill, and would boot it.
func TestManagedEndedCreateThatWasNotJournaledIsNotBooted(t *testing.T) {
	c := newCreateEnv(t)
	m := c.polledCommander(t)
	client := &answerLog{}
	open := false
	m.client, m.permitted = client, func() bool { return open }
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	if err := m.journal.append(managedEntry{ID: cid("c0"), State: managedDone}); err != nil {
		t.Fatal(err)
	}
	m.registerCreates([]controlroom.Command{create})
	if r, err := m.endCreate(managedSandbox, c.kill(t, "k1")); err != nil || r == nil {
		t.Fatalf("the kill ended no create (%v)", err)
	}
	reads, path := m.journal.scan, m.journal.path()
	restore := blockJournalWrites(t, m.journal)
	m.journal.scan = func(_ string, from int64, fn func([]byte) bool) (int64, error) {
		return reads(path+".aside", from, fn)
	}
	m.dispatch(t.Context(), create)
	m.wg.Wait()
	restore()
	m.journal.scan = reads
	if len(client.ids) != 0 {
		t.Fatalf("answered %+v with the gate closed", client.results)
	}
	open = true
	m.lease = func() (hostlease.ManagedLease, bool) {
		t.Error("the create was run again")
		return hostlease.ManagedLease{}, false
	}
	m.newLease = func(context.Context) (hostlease.ManagedLease, error) {
		return hostlease.ManagedLease{}, errors.New("no lease")
	}
	m.registerCreates([]controlroom.Command{create})
	m.dispatch(t.Context(), create)
	m.wg.Wait()
	if rs := client.results; len(rs) != 1 || rs[0].Confirmed || !strings.Contains(rs[0].Detail, errCreateEnded.Error()) {
		t.Errorf("answered %+v, want failed for the kill", rs)
	}
}

// A kill or a credential revoke for a sandbox whose create is in progress ends
// the create also when the journal of host commands cannot be read: the create
// fails and boots nothing. The command itself is neither run nor answered, as
// the journal may hold its answer.
func TestManagedKillWithAnUnreadableJournalEndsTheCreate(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		t.Run(op, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			// A directory in the journal's place cannot be read, for root either.
			if err := os.MkdirAll(commandsJournal(c.stateDir), 0o700); err != nil {
				t.Fatal(err)
			}
			loading, release := make(chan struct{}), make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			c.alter = func(*loadedSandbox) {
				close(loading)
				<-release
			}
			done, cancel := c.start(t)
			defer free()
			create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(create)
			select {
			case <-loading:
			case <-time.After(10 * time.Second):
				t.Fatalf("the create did not begin:\n%s", c.out)
			}
			stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
			c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
			if !waitFor(t, func() bool { return c.logged("did not run command k1: could not read the command journal") }) {
				t.Fatalf("the %s was not taken:\n%s", op, c.out)
			}
			free()
			ok := waitFor(t, func() bool { return c.hasResult(cid("c1")) })
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("the create was not answered:\n%s", c.out)
			}
			if got := managedPayload(t, c.resultFor(t, cid("c1"))); got.Confirmed || !strings.Contains(got.Detail, errCreateEnded.Error()) {
				t.Errorf("the create was answered %+v, want failed because the %s ended it", got, op)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
			if c.hasResult("k1") {
				t.Errorf("the %s was answered %s, want no answer", op, c.resultFor(t, "k1").raw)
			}
		})
	}
}

// A kill whose journal cannot be read when it looks for a create to end ends
// the create and is not decided, though a later read would work. It spends no
// nonce, so the same statement delivered again is not refused as a replay: it
// is confirmed with the create it ended.
func TestManagedKillThatCannotReadItsJournalIsLeftBeforeItIsDecided(t *testing.T) {
	c := newCreateEnv(t)
	m := c.polledCommander(t)
	client := &resultLog{}
	m.host.client, m.permitted = client, func() bool { return true }
	m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
	m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	m.registerCreates([]controlroom.Command{create})
	reads := 0
	m.host.scan = func(path string, from int64, fn func([]byte) bool) (int64, error) {
		if reads++; reads == 1 {
			return from, errors.New("input/output error")
		}
		return hostlease.ScanLines(path, from, fn)
	}
	kill := c.kill(t, "k1")
	m.handle(t.Context(), kill)
	if _, ok := commandOf(t, c.stateDir, c.deployment, "k1"); ok || len(client.results) != 0 {
		t.Fatalf("the kill was journaled %v and answered %+v, want neither", ok, client.results)
	}
	r := m.createOf(managedSandbox)
	if r == nil || !errors.Is(r.ended(), errCreateEnded) {
		t.Fatalf("the create in progress is %+v, want it ended", r)
	}
	m.handle(t.Context(), kill)
	if rs := client.results; len(rs) != 1 || !rs[0].Confirmed {
		t.Errorf("answered %+v once delivered again, want confirmed", rs)
	}
}

// A kill or a credential revoke that ended a create, and was left unanswered
// because the journal of host commands could not be read, is confirmed with what
// it ended when it is delivered again after the create finished and was
// forgotten. One that the journal turns out to hold an answer for gets that one.
func TestManagedKillLeftUnansweredIsConfirmedOnceTheCreateIsForgotten(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		for _, answered := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/answered before %v", op, answered), func(t *testing.T) {
				c := newCreateEnv(t)
				m := c.polledCommander(t)
				client, kills := &answerLog{}, &resultLog{}
				m.client, m.host.client, m.permitted = client, kills, func() bool { return true }
				m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
				m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
				m.lease = func() (hostlease.ManagedLease, bool) { return hostlease.ManagedLease{}, false }
				m.newLease = func(context.Context) (hostlease.ManagedLease, error) {
					return hostlease.ManagedLease{}, errors.New("no lease")
				}
				// The deployment signs each delivery afresh, with a new nonce.
				k1 := func() controlroom.Command {
					stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
					return delivered("k1", stmt, c.signer.Sign(stmt))
				}
				if answered {
					if err := appendCommand(c.stateDir, CommandEntry{Time: c.clock.now(), Deployment: c.deployment, ID: "k1", Op: op,
						Sandbox: managedSandbox, Outcome: OutcomeConfirmed, State: stateStopped, Detail: "stored"}); err != nil {
						t.Fatal(err)
					}
				}
				create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
				m.registerCreates([]controlroom.Command{create})
				m.host.scan = func(_ string, from int64, _ func([]byte) bool) (int64, error) {
					return from, errors.New("input/output error")
				}
				m.handle(t.Context(), k1())
				if len(kills.results) != 0 {
					t.Fatalf("answered %+v with the journal unreadable", kills.results)
				}
				m.dispatch(t.Context(), create)
				m.wg.Wait()
				if rs := client.results; len(rs) != 1 || rs[0].Confirmed || !strings.Contains(rs[0].Detail, errCreateEnded.Error()) {
					t.Fatalf("the create was answered %+v, want failed for the %s", rs, op)
				}
				if r := m.createOf(managedSandbox); r != nil {
					t.Fatalf("the create is noted still: %+v", r)
				}

				m.host.scan = hostlease.ScanLines
				m.handle(t.Context(), k1())
				want := "the command ended the create of the sandbox in progress, which was answered"
				if answered {
					want = "stored"
				}
				if rs := kills.results; len(rs) != 1 || !rs[0].Confirmed || rs[0].Result.Refused != "" || !strings.HasPrefix(rs[0].Detail, want) {
					t.Errorf("the %s was answered %+v, want confirmed: %s", op, rs, want)
				}
				if e, ok := commandOf(t, c.stateDir, c.deployment, "k1"); !ok || e.Outcome != OutcomeConfirmed || !strings.HasPrefix(e.Detail, want) {
					t.Errorf("the %s was journaled %+v, want confirmed: %s", op, e, want)
				}
				if len(m.heldKills) != 0 {
					t.Errorf("%+v is still kept once it was answered", m.heldKills)
				}
			})
		}
	}
}

// A kill that ended a create is journaled and answered though the journal of
// host commands cannot be read a second time. Left unanswered, it would find no
// create when it is delivered again, and be refused as of an unknown sandbox.
func TestManagedKillThatEndedACreateIsAnsweredWhenItsJournalReadsOnlyOnce(t *testing.T) {
	c := newCreateEnv(t)
	m := c.polledCommander(t)
	client := &resultLog{}
	m.host.client, m.permitted = client, func() bool { return true }
	m.host.live = func(string) (time.Time, bool) { return time.Time{}, false }
	m.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	m.registerCreates([]controlroom.Command{create})
	r := m.createOf(managedSandbox)
	reads := 0
	m.host.scan = func(path string, from int64, fn func([]byte) bool) (int64, error) {
		if reads++; reads > 1 {
			return from, errors.New("input/output error")
		}
		return hostlease.ScanLines(path, from, fn)
	}
	kill := c.kill(t, "k1")
	m.handle(t.Context(), kill)
	if r == nil || !errors.Is(r.ended(), errCreateEnded) {
		t.Fatal("the kill did not end the create")
	}
	if e, ok := commandOf(t, c.stateDir, c.deployment, "k1"); !ok || e.Outcome != OutcomeConfirmed {
		t.Errorf("journal holds %+v, want the kill confirmed", e)
	}
	if rs := client.results; len(rs) != 1 || !rs[0].Confirmed {
		t.Errorf("answered %+v, want confirmed", rs)
	}
	m.host.scan = hostlease.ScanLines
	m.handle(t.Context(), kill)
	if rs := client.results; len(rs) == 0 || !rs[len(rs)-1].Confirmed {
		t.Errorf("answered %+v once delivered again, want confirmed", rs)
	}
}

// A kill ends a create that the in-flight bound holds back. The create is
// journaled as done then, so the next agent does not boot it either, and it is
// answered failed when it is delivered again.
func TestManagedKillEndsACreateHeldBackByTheBound(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.created(t, "build-2")
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	c.mu.Lock()
	c.release = release
	c.mu.Unlock()
	done, cancel := c.start(t)
	defer free()
	var stops []controlroom.Command
	for i := range maxManagedInFlight {
		stops = append(stops, c.managedNamed(cid(fmt.Sprint("slow-", i)), hoststmt.ManagedStop, "build-2"))
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliverAtOnce(append(stops, cmd)...)
	if !waitFor(t, func() bool { return len(c.ops()) == 1 }) {
		t.Fatalf("no stop started:\n%s", c.out)
	}
	c.deliver(c.kill(t, "k1"))
	if !waitFor(t, func() bool { return c.hasResult("k1") }) {
		t.Fatalf("the kill was not answered:\n%s", c.out)
	}
	e, _, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c1"))
	if err != nil || e.State != managedDone || e.Result == nil || !strings.Contains(e.Result.Detail, errCreateEnded.Error()) {
		t.Errorf("journal holds %+v (%v), want the create done, failed for the kill", e, err)
	}
	free()
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	c.runDelivering(t, func() bool { return c.hasResult(cid("c1")) }, cmd)
	if _, started := c.counts(); started != 0 {
		t.Errorf("%d starts, want none", started)
	}
}

// A create that a kill ended while it waited its turn is journaled as done,
// failed for the kill, also when the lease no longer allows commands at its
// turn. Delivered again once a lease does, and still valid, it is answered from
// the journal and boots nothing. That holds for one an earlier agent accepted
// too: what that agent booted is left, with the record that lets a remove
// reach it.
func TestManagedKilledCreateIsDoneWhenTheGateClosed(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepted before %v", accepted), func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			c.mr.lifetime = 10 * time.Minute
			c.created(t, "build-2")
			var cmd controlroom.Command
			if accepted {
				cmd = c.diedDuring(t)
			} else {
				cmd, _ = c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			}
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			c.mu.Lock()
			c.release = release
			c.mu.Unlock()
			done, cancel := c.start(t)
			defer free()
			c.deliver(c.managedNamed(cid("slow"), hoststmt.ManagedStop, "build-2"))
			if !waitFor(t, func() bool { return len(c.ops()) == 1 }) {
				t.Fatalf("the stop did not start:\n%s", c.out)
			}
			polled := c.polls()
			c.deliver(cmd)
			// The create waits with nothing logged, so many polls after its
			// delivery are what shows that the agent has it.
			if !waitFor(t, func() bool { return c.polls() >= polled+50 }) {
				t.Fatal("the create was not taken")
			}
			c.deliver(c.kill(t, "k1"))
			if !waitFor(t, func() bool { return c.logged("ends the create of "+managedSandbox) && c.hasResult("k1") }) {
				t.Fatalf("the kill did not end the queued create:\n%s", c.out)
			}
			ok := c.dropManage(t)
			free()
			ok = ok && waitFor(t, func() bool {
				return c.logged("did not run managed command "+cid("c1")+": the managed lease no longer allows it") && c.hasResult(cid("slow"))
			})
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatalf("the create did not find the gate closed at its turn:\n%s", c.out)
			}
			if c.hasResult(cid("c1")) {
				t.Error("the create was answered while the lease allows no command")
			}
			e, _, err := newManagedJournal(c.stateDir, managedConnector).find(cid("c1"))
			if err != nil || e.State != managedDone || e.Result == nil || e.Result.Confirmed ||
				!strings.Contains(e.Result.Detail, errCreateEnded.Error()) {
				t.Errorf("journal holds %+v (%v), want the create done, failed for the kill", e, err)
			}

			c.mr.grant(hostlease.CapabilityReport, hostlease.CapabilityContain, hostlease.CapabilityManage)
			c.runDelivering(t, func() bool { return c.hasResult(cid("c1")) }, cmd)
			r := c.results()[len(c.results())-1]
			if got := managedPayload(t, r); r.id != cid("c1") || got.Confirmed || !strings.Contains(got.Detail, errCreateEnded.Error()) {
				t.Errorf("the create delivered again was answered %s, want failed for the kill", r.raw)
			}
			if _, started := c.counts(); started != 0 {
				t.Errorf("%d starts, want none", started)
			}
			if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok != accepted || err != nil {
				t.Errorf("the record is there: %v (%v), want %v", ok, err, accepted)
			}
		})
	}
}

// A second create of a sandbox does not take the place of the first in
// progress: it is answered failed at once and for good, and a kill still ends
// the first. One accepted by an earlier agent is left for its next delivery,
// as what it booted then may be running.
func TestManagedSecondCreateOfASandboxIsRefused(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	waiting, free := c.startAndWait(t)
	seen, stmt := c.createCommand(cid("c3"), "policy:web", 1, specDigest(webSpec))
	now := c.clock.now()
	if err := newManagedJournal(c.stateDir, managedConnector).append(managedEntry{Time: now, ID: cid("c3"), State: managedAccepted,
		Kind: hoststmt.ManagedCreate, Sandbox: managedSandbox, Nonce: nonceOf(t, stmt), NotAfter: now.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	done, cancel := c.start(t)
	defer free()
	first, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(first)
	select {
	case <-waiting:
	case <-time.After(10 * time.Second):
		t.Fatalf("the create did not start:\n%s", c.out)
	}
	second, _ := c.createCommand(cid("c2"), "policy:web", 1, specDigest(webSpec))
	c.deliver(second, seen)
	if !waitFor(t, func() bool {
		return c.hasResult(cid("c2")) && c.logged("did not run managed command "+cid("c3")+": another create of "+managedSandbox)
	}) {
		t.Fatalf("the later creates were not turned away:\n%s", c.out)
	}
	c.deliver(c.kill(t, "k1"))
	ok := waitFor(t, func() bool { return c.hasResult(cid("c1")) && c.hasResult("k1") })
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the kill did not end the first create:\n%s", c.out)
	}
	for id, want := range map[string]string{cid("c1"): errCreateEnded.Error(), cid("c2"): "another create of the sandbox"} {
		e, _, err := newManagedJournal(c.stateDir, managedConnector).find(id)
		if err != nil || e.State != managedDone || e.Result == nil || e.Result.Confirmed || !strings.Contains(e.Result.Detail, want) {
			t.Errorf("journal holds %+v for %s (%v), want it failed saying %q", e, id, err, want)
		}
	}
	if e, _, _ := newManagedJournal(c.stateDir, managedConnector).find(cid("c3")); e.State != managedAccepted {
		t.Errorf("the create accepted before was journaled %+v, want it left accepted", e)
	}
	if loads, _ := c.counts(); loads != 1 {
		t.Errorf("%d loads, want the first create's alone", loads)
	}
}

// A record outlives a brig rm. A stop, a remove or an exec for the ref a
// create recorded is answered failed and not acted on when the sandbox under
// the name is a newer boot, as of a person's own brig run. So is an exec when
// brig holds no boot time for the name. The record stays.
func TestManagedCommandsForANewerBootDoNothing(t *testing.T) {
	for name, at := range map[string]time.Time{"newer boot": testBoot.Add(time.Minute), "no boot time": {}} {
		for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove, hoststmt.ManagedExec} {
			if at.IsZero() && kind != hoststmt.ManagedExec {
				// See TestManagedStopAndRemoveReachWhatAFailedCleanupLeft.
				continue
			}
			t.Run(name+"/"+kind, func(t *testing.T) {
				m := newManagedCmdEnv(t)
				m.booted(managedSandbox, at)
				// Someone else's sandbox runs under the name.
				m.cfg.contain.list = func() ([]brigruntime.Instance, error) {
					return []brigruntime.Instance{{Name: managedSandbox, State: "running"}}, nil
				}
				cmd, stmt := m.managedCommand(cid("c1"), kind)
				m.deliver(cmd)
				m.runUntil(t, func() bool { return len(m.results()) == 1 })
				if got := m.ops(); len(got) != 0 {
					t.Errorf("ops ran on a sandbox of another boot: %q", got)
				}
				r := m.results()[0]
				checkManagedPayload(t, r, false, kind, nonceOf(t, stmt))
				if !strings.Contains(r.payload.Detail, "is not the boot this agent created") {
					t.Errorf("detail = %q, want that it is not the boot the agent created", r.payload.Detail)
				}
				if _, ok, err := newSandboxRecords(m.stateDir, managedConnector).read(managedSandbox); !ok || err != nil {
					t.Errorf("the record is gone after a refused command (%v)", err)
				}
			})
		}
	}
}

// A create whose boot brig could not record fails, and its cleanup's remove
// may fail too. The sandbox is still this create's, so a stop or a remove from
// the Control Room reaches it. Once brig's boot records hold another time for
// the name, neither does.
func TestManagedStopAndRemoveReachWhatAFailedCleanupLeft(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove} {
		for name, other := range map[string]bool{"no boot time": false, "another boot": true} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				c := newCreateEnv(t)
				c.leaseWith(policyEntry("web", 1, webSpec))
				c.alter = func(l *loadedSandbox) {
					start := l.start
					l.start = func() error {
						err := start()
						c.cmu.Lock()
						delete(c.boots, l.Sandbox)
						c.cmu.Unlock()
						return err
					}
				}
				remove := c.cfg.contain.remove
				c.cfg.contain.remove = func(sandbox string, last func() string) readBack {
					if len(c.ops()) == 0 {
						c.mu.Lock()
						c.ran = append(c.ran, "failed remove "+sandbox)
						c.mu.Unlock()
						return readBack{State: stateRunning, Detail: "still there"}
					}
					return remove(sandbox, last)
				}
				create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
				c.deliver(create)
				c.runUntil(t, func() bool { return len(c.results()) == 1 })
				if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, "could not be removed") {
					t.Fatalf("the create was answered %s, want failed with its cleanup failed", c.results()[0].raw)
				}
				if other {
					c.cmu.Lock()
					c.boots[managedSandbox] = bootInfo{BootedAt: c.clock.now().Add(time.Minute)}
					c.cmu.Unlock()
				}
				cmd, _ := c.managedCommand(cid("c2"), kind)
				c.runDelivering(t, func() bool { return len(c.results()) == 2 }, cmd)
				r := c.results()[1]
				want := []string{"failed remove " + managedSandbox}
				if !other {
					want = append(want, kind+" "+managedSandbox)
				}
				if got := c.ops(); !slices.Equal(got, want) {
					t.Errorf("ops = %q, want %q", got, want)
				}
				if r.payload.Confirmed == other || other && !strings.Contains(r.payload.Detail, "is not the boot this agent created") {
					t.Errorf("the %s was answered %s, want confirmed %v", kind, r.raw, !other)
				}
				_, kept, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox)
				if gone := kind == hoststmt.ManagedRemove && !other; err != nil || kept == gone {
					t.Errorf("record kept %v (%v), want %v", kept, err, !gone)
				}
			})
		}
	}
}

// A kill and a credential revoke reach such a sandbox too, by the agent's own
// record of the create, though brig's boot records hold no boot for the name.
// They are refused, and nothing is run, once those hold another boot, once the
// run journal says that a run for another deployment took the name, while brig
// remembers a person's session for the name, or when the sandbox does not run
// or the record is gone.
func TestManagedKillReachesWhatAFailedCleanupLeft(t *testing.T) {
	for _, op := range []string{hoststmt.OpKill, hoststmt.OpRevokeCredentials} {
		for _, tc := range []struct {
			name  string
			alter func(*testing.T, *createEnv)
			runs  bool
		}{
			{name: "no boot time", runs: true},
			{name: "another boot", alter: func(_ *testing.T, c *createEnv) {
				c.boots[managedSandbox] = bootInfo{BootedAt: c.clock.now().Add(time.Second)}
			}},
			{name: "another deployment", alter: func(t *testing.T, c *createEnv) {
				journalBoot(t, c.stateDir, managedSandbox, "https://other.example.com", hostlease.FormatBootedAt(c.clock.now()))
			}},
			{name: "a person's session", alter: func(t *testing.T, c *createEnv) {
				plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox, t.TempDir(), true)
			}},
			{name: "a session on the agent's home", runs: true, alter: func(t *testing.T, c *createEnv) {
				plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox,
					newSandboxHomes(c.stateDir, managedConnector).path(managedSandbox), false)
			}},
			{name: "stopped", alter: func(_ *testing.T, c *createEnv) { c.rt.set(managedSandbox, stateStopped) }},
			{name: "no record", alter: func(t *testing.T, c *createEnv) {
				if err := newSandboxRecords(c.stateDir, managedConnector).remove(managedSandbox); err != nil {
					t.Fatal(err)
				}
			}},
		} {
			t.Run(tc.name+"/"+op, func(t *testing.T) {
				c := newCreateEnv(t)
				// What the failed cleanup leaves: the record, the line in the run
				// journal and the sandbox, and no boot record.
				c.diedDuring(t)
				delete(c.boots, managedSandbox)
				if tc.alter != nil {
					tc.alter(t, c)
				}
				ran := make(chan string, 1)
				c.cfg.contain.kill = func(sandbox string) readBack {
					ran <- hoststmt.OpKill + " " + sandbox
					return readBack{State: stateStopped, Confirmed: true}
				}
				c.cfg.contain.revoke = func(sandbox, _ string) readBack {
					ran <- hoststmt.OpRevokeCredentials + " " + sandbox
					return readBack{State: stateRevoked, Confirmed: true}
				}
				stmt := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": op})
				c.deliver(delivered("k1", stmt, c.signer.Sign(stmt)))
				c.runUntil(t, func() bool { return len(c.results()) == 1 })
				r := c.results()[0]
				if !tc.runs {
					if r.payload.Result.Refused != reasonUnknownSandbox || len(ran) != 0 {
						t.Errorf("answered %s with %d ops run, want it refused as of an unknown sandbox", r.raw, len(ran))
					}
					return
				}
				if !r.payload.Confirmed || len(ran) != 1 {
					t.Fatalf("answered %s with %d ops run, want it run and confirmed", r.raw, len(ran))
				}
				if got := <-ran; got != op+" "+managedSandbox {
					t.Errorf("ran %q", got)
				}
			})
		}
	}
}

// An exec of another boot whose sandbox is gone at the first look is refused
// as another boot: the exception a stop or remove gets for a gone sandbox is
// never an exec's, since one started under the name before it runs would be
// someone else's.
func TestManagedExecOfAGoneSandboxIsNotLetThrough(t *testing.T) {
	m := newManagedCmdEnv(t)
	m.booted(managedSandbox, time.Time{})
	m.cfg.contain.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	cmd, _ := m.managedCommand(cid("c1"), hoststmt.ManagedExec)
	m.deliver(cmd)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	if r := m.results()[0]; r.payload.Confirmed || !strings.Contains(r.payload.Detail, "is not the boot this agent created") {
		t.Errorf("result %s, want the exec refused as another boot", r.raw)
	}
}

// A remove delivered again after the sandbox went, as when the agent died
// between the runtime's remove and the done line, has no boot to compare: the
// remove took brig's boot record. Nothing is under the name, so it is
// confirmed as absent and the record goes, rather than refused for good.
func TestManagedRemoveOfAGoneSandboxIsConfirmed(t *testing.T) {
	m := newManagedCmdEnv(t)
	m.booted(managedSandbox, time.Time{})
	m.cfg.contain.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	cmd, stmt := m.managedCommand(cid("c1"), hoststmt.ManagedRemove)
	m.deliver(cmd)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	r := m.results()[0]
	checkManagedPayload(t, r, true, hoststmt.ManagedRemove, nonceOf(t, stmt))
	if _, ok, err := newSandboxRecords(m.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
		t.Errorf("the record of a sandbox that is gone is still there (%v)", err)
	}
}

// A remove let through because its sandbox is gone leaves alone a session
// brig remembers for the name on a home that is not the agent's: a person's
// run, whose sandbox went with the runtime's own tool. Removing would make
// brig forget it, and the person's next run would lose its guest home. That
// holds too when the person's run resumed the agent's home, which a later boot
// of the name shows.
func TestManagedRemoveOfAGoneSandboxLeavesAPersonsSession(t *testing.T) {
	for _, agents := range []bool{false, true} {
		t.Run(fmt.Sprintf("on the agent's home %v", agents), func(t *testing.T) {
			testRemoveLeavesAPersonsSession(t, agents)
		})
	}
}

func testRemoveLeavesAPersonsSession(t *testing.T, agents bool) {
	m := newManagedCmdEnv(t)
	t.Setenv("BRIG_STATE_DIR", m.stateDir)
	home, at := t.TempDir(), time.Time{}
	if agents {
		home, at = newSandboxHomes(m.stateDir, managedConnector).path(managedSandbox), testBoot.Add(time.Minute)
	}
	m.booted(managedSandbox, at)
	m.cfg.contain.list = func() ([]brigruntime.Instance, error) { return nil, nil }
	work, index := plantSession(t, m.stateDir, "ubuntu@build-1", managedSandbox, home, true)
	before, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	cmd, stmt := m.managedCommand(cid("c1"), hoststmt.ManagedRemove)
	m.deliver(cmd)
	m.runUntil(t, func() bool { return len(m.results()) == 1 })
	r := m.results()[0]
	checkManagedPayload(t, r, false, hoststmt.ManagedRemove, nonceOf(t, stmt))
	if !strings.Contains(r.payload.Detail, "is remembered on this host and is not the Control Room's") {
		t.Errorf("detail = %q, want that a person's session is remembered", r.payload.Detail)
	}
	if got := m.ops(); len(got) != 0 {
		t.Errorf("ops ran: %q", got)
	}
	if after, err := os.ReadFile(index); err != nil || string(after) != string(before) {
		t.Errorf("the session index changed: %s (%v)", after, err)
	}
	if _, err := os.Stat(work); err != nil {
		t.Errorf("the person's file is gone: %v", err)
	}
}

// A stop or a remove of a sandbox that is there, while brig's boot records hold
// no boot for the name, is refused when brig remembers a session for it on a
// home that is not the agent's: the sandbox may be that person's run. A session
// on the agent's own home does not stand in its way.
func TestManagedOpWithNoBootTimeLeavesAPersonsSandbox(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove} {
		for _, persons := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/a person's %v", kind, persons), func(t *testing.T) {
				m := newManagedCmdEnv(t)
				t.Setenv("BRIG_STATE_DIR", m.stateDir)
				m.booted(managedSandbox, time.Time{})
				m.cfg.contain.list = func() ([]brigruntime.Instance, error) {
					return []brigruntime.Instance{{Name: managedSandbox, State: "running"}}, nil
				}
				home := newSandboxHomes(m.stateDir, managedConnector).path(managedSandbox)
				if persons {
					home = t.TempDir()
				}
				work, index := plantSession(t, m.stateDir, "ubuntu@build-1", managedSandbox, home, false)
				before, err := os.ReadFile(index)
				if err != nil {
					t.Fatal(err)
				}
				cmd, stmt := m.managedCommand(cid("c1"), kind)
				m.deliver(cmd)
				m.runUntil(t, func() bool { return len(m.results()) == 1 })
				r := m.results()[0]
				checkManagedPayload(t, r, !persons, kind, nonceOf(t, stmt))
				if !persons {
					if got, want := m.ops(), []string{kind + " " + managedSandbox}; !slices.Equal(got, want) {
						t.Errorf("ops = %q, want %q", got, want)
					}
					return
				}
				if !strings.Contains(r.payload.Detail, "is remembered on this host and is not the Control Room's") {
					t.Errorf("detail = %q, want that a person's session is remembered", r.payload.Detail)
				}
				if got := m.ops(); len(got) != 0 {
					t.Errorf("ops ran on a person's sandbox: %q", got)
				}
				if after, err := os.ReadFile(index); err != nil || !bytes.Equal(after, before) {
					t.Errorf("the session index changed: %s (%v)", after, err)
				}
				if b, err := os.ReadFile(work); err != nil || string(b) != "a person's" {
					t.Errorf("the person's file was touched: %q (%v)", b, err)
				}
				if _, ok, err := newSandboxRecords(m.stateDir, managedConnector).read(managedSandbox); !ok || err != nil {
					t.Errorf("the record is gone after a refused command (%v)", err)
				}
			})
		}
	}
}

// A stop or a remove of a sandbox that is gone looks again just before it
// acts. A sandbox that came under the name since is someone else's: it is not
// stopped or removed, what brig keeps for it stays, and the command is not
// confirmed. A second look that fails does not show that it is still gone.
func TestManagedOpOfAGoneSandboxLooksAgainBeforeItActs(t *testing.T) {
	for _, kind := range []string{hoststmt.ManagedStop, hoststmt.ManagedRemove} {
		for _, tc := range []struct {
			name   string
			second []brigruntime.Instance
			err    error
			want   string
		}{
			{name: "another sandbox", second: []brigruntime.Instance{{Name: managedSandbox, State: "running"}}, want: "another sandbox appeared under the name"},
			{name: "not readable", err: errors.New("no list"), want: "could not be read, so nothing was done: no list"},
			{name: "still gone"},
		} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				m := newManagedCmdEnv(t)
				t.Setenv("BRIG_STATE_DIR", m.stateDir)
				t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
				index := filepath.Join(m.stateDir, "sessions.json")
				// The session of the agent's own sandbox, on the home it keeps
				// for the name.
				own := newSandboxHomes(m.stateDir, managedConnector).path(managedSandbox)
				before := []byte(`{"ubuntu@build-1":{"home":"` + own + `","sandbox":"` + managedSandbox + `","runtime":"hull"}}`)
				if err := os.WriteFile(index, before, 0o600); err != nil {
					t.Fatal(err)
				}
				m.booted(managedSandbox, time.Time{})
				rt := &opsRuntime{kind: "hull"}
				m.cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
				// The agent's own stop and remove, through wrap, in place of the
				// recorders.
				m.cfg.contain.stop, m.cfg.contain.remove = nil, nil
				reads := 0
				m.cfg.contain.list = func() ([]brigruntime.Instance, error) {
					if reads++; reads == 1 {
						return nil, nil
					}
					return tc.second, tc.err
				}
				cmd, _ := m.managedCommand(cid("c1"), kind)
				m.deliver(cmd)
				m.runUntil(t, func() bool { return len(m.results()) == 1 })
				r := m.results()[0]
				if tc.want == "" {
					if !r.payload.Confirmed || !slices.Contains(rt.acted, kind+" "+managedSandbox) {
						t.Errorf("result %s after %q, want the %s run and confirmed", r.raw, rt.acted, kind)
					}
					return
				}
				if r.payload.Confirmed || !strings.Contains(r.payload.Detail, tc.want) {
					t.Errorf("result %s, want unconfirmed saying %q", r.raw, tc.want)
				}
				if len(rt.acted) != 0 {
					t.Errorf("the runtime was asked to %q, want nothing", rt.acted)
				}
				if after, err := os.ReadFile(index); err != nil || !bytes.Equal(after, before) {
					t.Errorf("the session index was rewritten: %s (%v)", after, err)
				}
				if _, ok, err := newSandboxRecords(m.stateDir, managedConnector).read(managedSandbox); !ok || err != nil {
					t.Errorf("the record is gone after a command that did nothing (%v)", err)
				}
			})
		}
	}
}

// partialList is a runtime whose list leaves a stopped sandbox out, as hull's
// does when hull ps -a fails, and that still says whether it exists.
type partialList struct {
	*fakeSandboxes
	exists func(string) (bool, error)
}

func (partialList) Kind() string                       { return "hull" }
func (p partialList) Exists(name string) (bool, error) { return p.exists(name) }

// A stopped sandbox under the name that the runtime's list leaves out is
// taken all the same, when it was there before the create and when it came
// during the load. When the runtime cannot say, nothing is booted either.
func TestManagedCreateRefusesATakenNameTheListLeavesOut(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exists bool
		err    error
		during bool // it holds only once the sandbox is loaded
		want   string
	}{
		{name: "stopped sandbox", exists: true, want: "is already on this host"},
		{name: "stopped sandbox, during the load", exists: true, during: true, want: "is already on this host"},
		{name: "not readable", err: errors.New("hull inspect: exit status 1"), want: "could not be read, so nothing was started: hull inspect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			wantLoads := 0
			if tc.during {
				wantLoads = 1
			}
			rt := partialList{c.rt, func(string) (bool, error) {
				if loads, _ := c.counts(); loads < wantLoads {
					return false, nil
				}
				return tc.exists, tc.err
			}}
			c.cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
			cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, tc.want) {
				t.Errorf("result %s, want failed saying %q", c.results()[0].raw, tc.want)
			}
			if loads, started := c.counts(); loads != wantLoads || started != 0 {
				t.Errorf("%d loads and %d starts, want %d and none", loads, started, wantLoads)
			}
			if _, ok, _ := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok {
				t.Error("a record claims the stopped sandbox")
			}
		})
	}
}

// The reconcile of a create an agent died during asks the runtime whether a
// stopped sandbox its list leaves out is there, as taken does: taken as gone,
// its record would be dropped with the sandbox left out of reach.
func TestManagedReconcileFindsAStoppedSandboxTheListLeavesOut(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	cmd := c.diedDuring(t)
	// Stopped, and left out of the list.
	c.rt.set(managedSandbox, "")
	removed := func() bool { return slices.Contains(c.ops(), "remove "+managedSandbox) }
	rt := partialList{c.rt, func(string) (bool, error) { return !removed(), nil }}
	c.cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if !removed() {
		t.Errorf("ops = %q, want the sandbox this create booted removed", c.ops())
	}
	if got := managedPayload(t, c.results()[0]); strings.Contains(got.Detail, "did not create") {
		t.Errorf("result %s, want no claim that this agent did not create the sandbox", c.results()[0].raw)
	}
}

// A create whose profile is an alias is refused by the load up front, with the
// profile to use named, and nothing is booted. The profile itself loads.
func TestManagedLoadRefusesAProfileAlias(t *testing.T) {
	t.Setenv("BRIG_PROFILE_DIR", t.TempDir())
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	t.Setenv("BRIG_WORKSPACE", t.TempDir())
	t.Setenv("BRIG_VERIFY", "off")
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	canonical, ok := profile.Alias("claude")
	if !ok {
		t.Fatal("claude is no alias")
	}
	booted := false
	load := func(name string) (*loadedSandbox, error) {
		return sandboxOps{rt: &bootRuntime{}, logf: t.Logf}.load(createRequest{Profile: name, Name: "build-1",
			Home: filepath.Join(t.TempDir(), "brig-"+canonical+"-build-1"), CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}, Booted: func(wrap.BootedRun) { booted = true }})
	}
	l, err := load("claude")
	if err == nil || !strings.Contains(err.Error(), `"claude" is an alias of the profile `+canonical) || !strings.Contains(err.Error(), "use "+canonical) {
		t.Errorf("load of the alias = %+v, %v, want it refused naming %s", l, err, canonical)
	}
	if l, err := load(canonical); err != nil || l.Sandbox != "brig-"+canonical+"-build-1" {
		t.Errorf("load of the profile = %+v, %v", l, err)
	}
	if booted {
		t.Error("a load booted a sandbox")
	}
}

// A create an agent died during, delivered again days after its not_after, is
// still reconciled: what it booted is removed with its record.
func TestManagedCreateDeliveredDaysLateIsReconciled(t *testing.T) {
	c := newCreateEnv(t)
	cmd := c.diedDuring(t)
	c.clock.add(3 * 24 * time.Hour)
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	if got := managedPayload(t, c.results()[0]); got.Confirmed || !strings.Contains(got.Detail, "not finished before its not_after") {
		t.Errorf("result %s, want it reconciled as not finished", c.results()[0].raw)
	}
	if got := c.ops(); !slices.Equal(got, []string{"remove " + managedSandbox}) {
		t.Errorf("ops = %q, want one remove", got)
	}
	if _, ok, err := newSandboxRecords(c.stateDir, managedConnector).read(managedSandbox); ok || err != nil {
		t.Errorf("the record is still there (%v)", err)
	}
}

// A create whose start had finished when the agent died, delivered again days
// after its not_after, is confirmed, and the answer is still in the journal
// after the next agent pruned it: were the answer lost, the create would
// otherwise be answered expired while its sandbox runs.
func TestManagedCreateConfirmedDaysLateIsAnsweredTheSameAgain(t *testing.T) {
	c := newCreateEnv(t)
	cmd := c.diedDuring(t)
	records := newSandboxRecords(c.stateDir, managedConnector)
	rec, _, err := records.read(managedSandbox)
	if err != nil {
		t.Fatal(err)
	}
	rec.Started = true
	if err := records.write(rec); err != nil {
		t.Fatal(err)
	}
	c.clock.add(3 * 24 * time.Hour)
	c.deliver(cmd)
	c.runUntil(t, func() bool { return len(c.results()) == 1 })
	c.clock.add(time.Hour)
	c.runDelivering(t, func() bool { return len(c.results()) == 2 }, cmd)
	first, again := c.results()[0], c.results()[1]
	if !first.payload.Confirmed || again.raw != first.raw {
		t.Errorf("answered %s, then %s, want confirmed twice with the same answer", first.raw, again.raw)
	}
}

// A create whose start had finished, but whose sandbox was then removed with
// the runtime's own tool, which leaves brig's boot record, is not confirmed. It
// runs again while it is valid, and after its not_after it is answered failed,
// saying that the sandbox is gone, and its record goes. One that is stopped and
// that the runtime's list leaves out is still there, and is confirmed.
func TestManagedCreateStartedAndGoneIsNotConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		advance   time.Duration
		exists    bool // the runtime says so, though its list leaves it out
		confirmed bool
		starts    int
		detail    string
	}{
		{name: "valid", confirmed: true, starts: 1, detail: "the sandbox is running under policy:web"},
		{name: "expired", advance: time.Hour, detail: "is no longer on this host"},
		{name: "stopped, not listed", exists: true, confirmed: true, detail: "the sandbox was started under policy:web"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateEnv(t)
			c.leaseWith(policyEntry("web", 1, webSpec))
			cmd := c.diedDuring(t)
			records := newSandboxRecords(c.stateDir, managedConnector)
			rec, _, err := records.read(managedSandbox)
			if err != nil {
				t.Fatal(err)
			}
			rec.Started = true
			if err := records.write(rec); err != nil {
				t.Fatal(err)
			}
			c.rt.set(managedSandbox, "")
			// Its session outlives it too, on the home the agent kept for it.
			plantSession(t, c.stateDir, "ubuntu@build-1", managedSandbox,
				newSandboxHomes(c.stateDir, managedConnector).path(managedSandbox), false)
			rt := partialList{c.rt, func(string) (bool, error) { return tc.exists, nil }}
			c.cfg.runtime = func() (sandboxRuntime, error) { return rt, nil }
			c.clock.add(tc.advance)
			c.deliver(cmd)
			c.runUntil(t, func() bool { return len(c.results()) == 1 })
			r := c.results()[0]
			if got := managedPayload(t, r); got.Confirmed != tc.confirmed || !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("result %s, want confirmed %v saying %q", r.raw, tc.confirmed, tc.detail)
			}
			if _, started := c.counts(); started != tc.starts {
				t.Errorf("%d starts, want %d", started, tc.starts)
			}
			if got := c.ops(); len(got) != 0 {
				t.Errorf("ops = %q, want none", got)
			}
			if _, ok, err := records.read(managedSandbox); ok != tc.confirmed || err != nil {
				t.Errorf("the record is there: %v (%v), want %v", ok, err, tc.confirmed)
			}
		})
	}
}

// pausedBootRuntime is a bootRuntime whose sandbox is paused.
type pausedBootRuntime struct{ bootRuntime }

func (*pausedBootRuntime) Paused(string) (bool, error) { return true, nil }

// The real load does not start a paused sandbox, and refuses ahead of BuildEnv,
// which reads secrets and writes to the guest home: a profile whose required
// secret is missing is refused as paused, not as missing it.
func TestManagedLoadRefusesAPausedSandboxBeforeBuildEnv(t *testing.T) {
	homes := newSandboxHomes(fakerProfile(t), managedConnector)
	body := "name: faker\nimage: img\nguestHome: /home/faker\nbinary: agent\nmem: 1024\ncpus: 1\n" +
		"secrets:\n  - name: absent\n    required: true\nenv:\n  - name: TOKEN\n    ref: secrets.absent\n"
	if err := os.WriteFile(filepath.Join(profile.Dir(), "faker.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	const sandbox = "brig-faker-build-1"
	if err := homes.fresh(sandbox); err != nil {
		t.Fatal(err)
	}
	l, err := sandboxOps{rt: &pausedBootRuntime{}, logf: t.Logf}.load(createRequest{Profile: "faker",
		Name: "build-1", Home: homes.path(sandbox), CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.start(); !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("start = %v, want the paused refusal", err)
	}
}

// A record can be read while it is written again: the reader gets one of the
// two, and no error, as the stopper would log it and look past the sandbox.
func TestSandboxRecordReadsWhileItIsWritten(t *testing.T) {
	records := newSandboxRecords(t.TempDir(), managedConnector)
	r := sandboxRecord{V: 1, Sandbox: managedSandbox}
	if err := records.write(r); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 500 {
			if err := records.write(r); err != nil {
				t.Error(err)
			}
		}
	}()
	for {
		if _, ok, err := records.read(managedSandbox); err != nil || !ok {
			t.Fatalf("the record reads as %v, %v", ok, err)
		}
		select {
		case <-done:
			return
		default:
		}
	}
}
