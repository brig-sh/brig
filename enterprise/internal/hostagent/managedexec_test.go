// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// execEnv is a managed host with ubuntu@build-1 created and running, whose
// execs run under a real supervisor on a fakeHull.
type execEnv struct {
	*createEnv
	hull fakeHull
}

func newExecEnv(t *testing.T) *execEnv {
	t.Helper()
	x := &execEnv{createEnv: newCreateEnv(t), hull: newFakeHull(t)}
	x.cfg.contain.supervisor = func(dir, sandbox string) ([]string, error) { return x.hull.argv(t, dir, sandbox), nil }
	x.rt.set(managedSandbox, stateRunning)
	x.record(t, "ubuntu@build-1", true)
	return x
}

// record writes the record of the sandbox as created as ref.
func (x *execEnv) record(t *testing.T, ref string, started bool) {
	t.Helper()
	// Booted by this create, by brig's records too, at the boot the kill
	// tests sign for.
	at := testBoot
	x.boots[managedSandbox] = bootInfo{BootedAt: at}
	if err := newSandboxRecords(x.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("c0"),
		Sandbox: managedSandbox, SandboxRef: ref, Started: started, BootedAt: at}); err != nil {
		t.Fatal(err)
	}
}

func (x *execEnv) dir(id string) string {
	return newManagedJournal(x.stateDir, managedConnector).execDir(id)
}

// execArgsOf are the args of an exec of argv that signs env.
func execArgsOf(timeout int, env map[string]string, argv ...string) string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	var words, vars []string
	for _, a := range argv {
		words = append(words, `"`+b64(a)+`"`)
	}
	const salt = "0123456789abcdef"
	for _, name := range slices.Sorted(maps.Keys(env)) {
		mac := hmac.New(sha256.New, []byte(salt))
		mac.Write([]byte(env[name]))
		vars = append(vars, fmt.Sprintf(`{"digest":"%s","name":"%s"}`, hex.EncodeToString(mac.Sum(nil)), name))
	}
	signed := ""
	if len(vars) > 0 {
		signed = fmt.Sprintf(`"env":[%s],"env_salt":"%s",`, strings.Join(vars, ","), b64(salt))
	}
	return fmt.Sprintf(`{"argv_b64":[%s],%s"timeout_s":%d}`, strings.Join(words, ","), signed, timeout)
}

// execCommand is an exec with args for ubuntu@build-1, valid for ten minutes.
func (x *execEnv) execCommand(id, args string) (controlroom.Command, []byte) {
	now := x.clock.now()
	stmt := managedStmtArgs(id, hoststmt.ManagedExec, "build-1", args, now, now.Add(10*time.Minute))
	return delivered(id, stmt, x.signer.Sign(stmt)), stmt
}

// deliverWith queues cmd as one poll answer that hands out values with it. An
// EnvValues does not encode, so the answer is written out.
func (x *execEnv) deliverWith(t *testing.T, cmd controlroom.Command, values map[string]string) {
	t.Helper()
	env, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	x.mr.room.mu.Lock()
	defer x.mr.room.mu.Unlock()
	x.mr.room.rawAnswers = append(x.mr.room.rawAnswers, fmt.Sprintf(`{"commands":[{"id":%q,"statement":%q,"signature":%q,"env":%s}]}`,
		cmd.ID, cmd.Statement, cmd.Signature, env))
}

// redeliver queues cmd for the agent started after one that stopped. The
// stopped agent's last poll can still be open at the test server, which hands
// a queued command to the first poll it answers, and that agent no longer
// reads the answer. An agent has one poll open at a time, so of two copies at
// least one reaches the new agent. The deployment also delivers a command
// until it is answered, and the agent acts on it once.
func (x *execEnv) redeliver(cmd controlroom.Command) { x.deliver(cmd, cmd) }

// answer returns the result of command id, once it is there.
func (x *execEnv) answer(id string) (roomResult, bool) {
	for _, r := range x.results() {
		if r.id == id {
			return r, true
		}
	}
	return roomResult{}, false
}

func (x *execEnv) answered(id string) func() bool {
	return func() bool { _, ok := x.answer(id); return ok }
}

// ranAs checks that r answers an exec that ran, with every field of its
// output there, and returns them.
func ranAs(t *testing.T, r roomResult, stmt []byte) ExecOutput {
	t.Helper()
	var p struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(r.raw), &p); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"exit_code", "stdout", "stderr", "truncated", "merged_output"} {
		if _, ok := p.Result[k]; !ok {
			t.Errorf("the result has no %s: %s", k, r.raw)
		}
	}
	got := managedPayload(t, r)
	if !got.Confirmed || got.Detail == "" || got.Result.Op != hoststmt.ManagedExec || got.Result.Sandbox != managedSandbox ||
		got.Result.Nonce != nonceOf(t, stmt) || got.Result.ExecOutput == nil {
		t.Fatalf("result %s, want a confirmed exec", r.raw)
	}
	if !got.Result.MergedOutput || got.Result.Stderr != "" {
		t.Errorf("result %s, want merged output and no stderr", r.raw)
	}
	return *got.Result.ExecOutput
}

// An argv exec with env runs once and is answered with its exit code and
// output. Its value reaches the command and appears nowhere else: not in the
// journal or any other file of the agent, the log, the result or hull's
// command line.
func TestManagedExecRunsAndIsAnswered(t *testing.T) {
	x := newExecEnv(t)
	const secret = "s3cr3t-value-that-must-not-leak"
	env := map[string]string{"API_TOKEN": secret, "REGION": "eu"}
	cmd, stmt := x.execCommand(cid("e1"), execArgsOf(30, env, "sh", "-c", `echo "${#API_TOKEN} $API_TOKEN $REGION"; echo err >&2; exit 7`))
	x.deliverWith(t, cmd, env)
	zero, zstmt := x.execCommand(cid("e2"), execArgsOf(30, nil, "true"))
	x.deliver(zero)
	x.runUntil(t, func() bool { return len(x.results()) == 2 })

	r, _ := x.answer(cid("e1"))
	want := ExecOutput{ExitCode: 7, Stdout: "31 [masked] eu\nerr\n", MergedOutput: true}
	if got := ranAs(t, r, stmt); got != want {
		t.Errorf("answered %+v, want %+v", got, want)
	}
	if r, _ := x.answer(cid("e2")); ranAs(t, r, zstmt).ExitCode != 0 {
		t.Errorf("true was answered %s", r.raw)
	}
	var states []string
	for _, l := range managedJournalLines(t, x.stateDir) {
		if l.ID == cid("e1") {
			states = append(states, l.State)
		}
	}
	if !slices.Equal(states, []string{managedAccepted, managedDone}) {
		t.Errorf("journal states %q, want accepted then done", states)
	}
	if fi, err := os.Stat(x.dir(cid("e1"))); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the exec directory: %v, %v, want mode 0700", fi, err)
	}

	places := map[string]string{"the log": x.out.String(), "the result": r.raw, "hull's command line": strings.Join(x.hull.execs(t), "\n")}
	if err := filepath.WalkDir(x.stateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		places[path] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for place, text := range places {
		if strings.Contains(text, secret) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(secret))) {
			t.Errorf("the value is in %s", place)
		}
	}
}

// BRIG_STATE_DIR can be a relative path. The supervisor runs in /, and still
// finds the exec's directory under it.
func TestManagedExecRunsWithARelativeStateDir(t *testing.T) {
	x := newExecEnv(t)
	t.Chdir(filepath.Dir(x.stateDir))
	x.stateDir = filepath.Base(x.stateDir)
	t.Setenv("BRIG_STATE_DIR", x.stateDir)
	cmd, stmt := x.execCommand(cid("e1"), execArgsOf(30, nil, "sh", "-c", "echo over; exit 5"))
	x.deliver(cmd)
	x.runUntil(t, func() bool { return len(x.results()) == 1 })
	if got := ranAs(t, x.results()[0], stmt); got.ExitCode != 5 || got.Stdout != "over\n" {
		t.Errorf("answered %+v", got)
	}
}

// Each check that fails answers the exec confirmed false, names no value,
// and runs nothing.
func TestManagedExecThatFailsACheckIsNotRun(t *testing.T) {
	const secret, wrong = "s3cr3t-value", "wr0ng-value"
	signed := map[string]string{"API_TOKEN": secret}
	for _, c := range []struct {
		name   string
		signs  map[string]string
		values map[string]string
		alter  func(t *testing.T, x *execEnv)
		detail string
	}{
		{name: "a wrong digest", signs: signed, values: map[string]string{"API_TOKEN": wrong}, detail: `"API_TOKEN" does not match`},
		{name: "a missing value", signs: signed, values: map[string]string{}, detail: `"API_TOKEN" the exec signed is missing`},
		{name: "an extra value", signs: signed, values: map[string]string{"API_TOKEN": secret, "MORE": wrong}, detail: `"MORE" is not one`},
		{name: "a value for an exec that signs none", values: map[string]string{"MORE": wrong}, detail: `"MORE" is not one`},
		{name: "a name that would go in argv", signs: map[string]string{"HOME": secret}, values: map[string]string{"HOME": secret}, detail: `"HOME" cannot be passed`},
		{name: "a name that changes a host process", signs: map[string]string{"LD_PRELOAD": secret}, values: map[string]string{"LD_PRELOAD": secret}, detail: `"LD_PRELOAD" would also change`},
		{name: "a name that sends hull to another containerd namespace", signs: map[string]string{"CONTAINERD_NAMESPACE": secret}, values: map[string]string{"CONTAINERD_NAMESPACE": secret}, detail: `"CONTAINERD_NAMESPACE" would also change`},
		{name: "expired", alter: func(_ *testing.T, x *execEnv) { x.clock.add(11 * time.Minute) }, detail: "expired"},
		{name: "a sandbox this agent did not create", alter: func(t *testing.T, x *execEnv) {
			if err := newSandboxRecords(x.stateDir, managedConnector).remove(managedSandbox); err != nil {
				t.Fatal(err)
			}
		}, detail: "did not create"},
		{name: "another sandbox_ref", alter: func(t *testing.T, x *execEnv) { x.record(t, "ubuntu-build@1", true) }, detail: "was created as ubuntu-build@1"},
		{name: "a create cut off", alter: func(t *testing.T, x *execEnv) { x.record(t, "ubuntu@build-1", false) }, detail: "did not finish"},
		// Cut off before its boot: the record holds no boot time.
		{name: "a create cut off before its boot", alter: func(t *testing.T, x *execEnv) {
			if err := newSandboxRecords(x.stateDir, managedConnector).write(sandboxRecord{V: 1, Command: cid("c0"),
				Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1"}); err != nil {
				t.Fatal(err)
			}
		}, detail: "did not finish"},
		// Removed and run again under the name with brig run: someone else's.
		{name: "another boot under the name", alter: func(_ *testing.T, x *execEnv) {
			x.boots[managedSandbox] = bootInfo{BootedAt: testBoot.Add(time.Hour)}
		}, detail: "not the boot this agent created"},
		// Gone at the first look: the exception a stop or remove gets for a
		// sandbox that is gone is never an exec's, since one started under
		// the name before its second look would be someone else's.
		{name: "another boot, gone at the first look", alter: func(_ *testing.T, x *execEnv) {
			x.boots[managedSandbox] = bootInfo{}
			x.rt.set(managedSandbox, "")
		}, detail: "not the boot this agent created"},
		{name: "a stopped sandbox", alter: func(_ *testing.T, x *execEnv) { x.rt.set(managedSandbox, stateStopped) }, detail: "reads back as stopped"},
		{name: "a paused sandbox", alter: func(_ *testing.T, x *execEnv) { x.rt.set(managedSandbox, statePaused) }, detail: "sandbox is paused: resume it first"},
		{name: "a sandbox that is gone", alter: func(_ *testing.T, x *execEnv) { x.rt.set(managedSandbox, "") }, detail: "reads back as absent"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newExecEnv(t)
			cmd, stmt := x.execCommand(cid("e1"), execArgsOf(30, c.signs, "true"))
			if c.alter != nil {
				c.alter(t, x)
			}
			if c.values != nil {
				x.deliverWith(t, cmd, c.values)
			} else {
				x.deliver(cmd)
			}
			x.runUntil(t, func() bool { return len(x.results()) == 1 })
			r := x.results()[0]
			checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, stmt))
			if !strings.Contains(r.payload.Detail, c.detail) {
				t.Errorf("detail = %q, want %q in it", r.payload.Detail, c.detail)
			}
			if got := x.hull.execs(t); len(got) != 0 {
				t.Errorf("hull ran %q", got)
			}
			if _, err := os.Stat(x.dir(cid("e1"))); err == nil {
				t.Error("a supervisor was started")
			}
			for _, v := range []string{secret, wrong} {
				if strings.Contains(r.raw+x.out.String(), v) {
					t.Errorf("a value was printed: %s\n%s", r.raw, x.out)
				}
			}
		})
	}
}

// A value is set in hull's own environment on the host, so an exec that signs
// a name a host process reads is answered failed and starts nothing. The
// answer names the variable and holds no value. A name that only looks like
// one of those passes.
func TestManagedExecRefusesNamesThatChangeAHostProcess(t *testing.T) {
	const secret = "s3cr3t-value"
	env := newExecEnv(t)
	m := &managedCommander{
		now:       func() time.Time { return testNow },
		permitted: func() bool { return true },
		supervisor: func(string, string) ([]string, error) {
			return []string{"supervisor"}, nil
		},
		records: newSandboxRecords(env.stateDir, managedConnector),
		list:    env.rt.List,
		boot:    func(string) bootInfo { return env.boots[managedSandbox] },
	}
	check := func(name string) error {
		const salt = "0123456789abcdef"
		mac := hmac.New(sha256.New, []byte(salt))
		mac.Write([]byte(secret))
		cmd := hoststmt.ManagedCommand{Kind: hoststmt.ManagedExec, Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1",
			NotAfter: testNow.Add(time.Minute), Exec: &hoststmt.ManagedExecArgs{TimeoutSeconds: 30, Argv: []string{"true"},
				EnvSalt: []byte(salt), Env: []hoststmt.ManagedEnvVar{{Name: name, Digest: hex.EncodeToString(mac.Sum(nil))}}}}
		_, err := m.checkExec(cmd, controlroom.EnvValues{name: secret}, t.TempDir())
		return err
	}
	for _, name := range []string{
		"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "HULL_BOOT_ASSETS", "HULL_REGISTRY_TOKEN",
		"BRIG_ENV_ARGV", "MALLOC_CONF", "MALLOC_ARENA_MAX", "GLIBC_TUNABLES",
		"MallocStackLogging", "MallocStackLoggingDirectory", "MallocLogFile",
		"GODEBUG", "GOTRACEBACK", "GOGC", "GOMEMLIMIT", "GOMAXPROCS",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"http_proxy", "https_proxy", "no_proxy", "all_proxy", "Https_Proxy",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
		"CONTAINERD_NAMESPACE", "CONTAINERD_ADDRESS", "ROOTLESSKIT_STATE_DIR", "CNI_PATH", "NETCONFPATH",
		"HOME", "PATH", "TMPDIR", "XDG_RUNTIME_DIR",
	} {
		err := check(name)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", name)) || !strings.Contains(err.Error(), "nothing was run") {
			t.Errorf("%s: err = %v, want a refusal that names it", name, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the refusal holds the value: %v", name, err)
		}
	}
	for _, name := range []string{"API_TOKEN", "LD", "OLD_PATH", "MY_HTTP_PROXY", "GOFLAGS", "HULLABALOO", "BRIGADE"} {
		if err := check(name); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// While more execs run than the agent takes other commands at once, a kill of
// their sandbox is answered, and so is a stop, which ends them. Each is then
// answered as ended by SIGTERM.
func TestManagedKillAndStopAreTakenWhileExecsRun(t *testing.T) {
	x := newExecEnv(t)
	x.boots[managedSandbox] = bootInfo{BootedAt: testBoot}
	journal(t, x.stateDir, managedSandbox, x.deployment)
	x.cfg.contain.kill = func(string) readBack { return readBack{State: stateStopped, Confirmed: true} }
	const n = maxManagedInFlight + 1
	// The execs are told to end before the sandbox is stopped, so each ends
	// while this stop waits. Told after it, they would still run at the end of
	// the wait.
	x.cfg.contain.stop = func(string, func() string) readBack {
		running := func(i int) bool {
			st, err := execsup.Inspect(x.dir(cid(fmt.Sprint("e", i))))
			return err != nil || st.Status == execsup.Running
		}
		deadline := time.Now().Add(5 * time.Second)
		for i := range n {
			for running(i) && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if running(i) {
				t.Errorf("exec e%d still runs while its sandbox is stopped", i)
			}
		}
		return readBack{State: stateStopped, Confirmed: true}
	}
	stmts := map[string][]byte{}
	for i := range n {
		id := cid(fmt.Sprint("e", i))
		cmd, stmt := x.execCommand(id, execArgsOf(600, nil, "sleep", "60"))
		stmts[id] = stmt
		x.deliver(cmd)
		t.Cleanup(func() { _ = execsup.Stop(x.dir(id)) })
	}
	done, cancel := x.start(t)
	if !waitFor(t, func() bool { return len(x.hull.execs(t)) == n }) {
		t.Fatalf("%d execs run, want %d\n%s", len(x.hull.execs(t)), n, x.out)
	}
	kill := statement(t, map[string]any{"connector": managedConnector, "sandbox": managedSandbox, "op": hoststmt.OpKill})
	x.deliver(delivered("k1", kill, x.signer.Sign(kill)))
	if !waitFor(t, x.answered("k1")) || len(x.results()) != 1 {
		t.Fatalf("the kill was not answered while the execs ran: %+v\n%s", x.results(), x.out)
	}
	stop, _ := x.managedCommand(cid("s1"), hoststmt.ManagedStop)
	x.deliver(stop)
	ok := waitFor(t, func() bool { return len(x.results()) == n+2 })
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("%d results, want the stop's and every exec's\n%s", len(x.results()), x.out)
	}
	for _, id := range []string{"k1", cid("s1")} {
		if r, _ := x.answer(id); !r.payload.Confirmed {
			t.Errorf("%s was answered %s", id, r.raw)
		}
	}
	for id, stmt := range stmts {
		r, _ := x.answer(id)
		if got := ranAs(t, r, stmt); got.ExitCode != 143 {
			t.Errorf("a stopped exec was answered %+v, want exit code 143", got)
		}
		// The supervisor does not know who sent the signal, and the answer
		// does not say.
		if d := r.payload.Detail; !strings.Contains(d, "SIGTERM") || strings.Contains(d, "stop") || strings.Contains(d, "remove") {
			t.Errorf("a stopped exec was answered %q, want SIGTERM and no reason for it", d)
		}
	}
}

// A remove ends an exec an earlier agent started, before the deployment
// delivers that exec again.
func TestManagedRemoveStopsTheExecOfAnEarlierAgent(t *testing.T) {
	x := newExecEnv(t)
	cmd, _ := x.execCommand(cid("e1"), execArgsOf(600, nil, "sleep", "60"))
	t.Cleanup(func() { _ = execsup.Stop(x.dir(cid("e1"))) })
	x.deliver(cmd)
	x.runUntil(t, func() bool { return len(x.hull.execs(t)) == 1 })
	if st, err := execsup.Inspect(x.dir(cid("e1"))); st.Status != execsup.Running {
		t.Fatalf("after the agent stopped the exec is %+v, %v, want running", st, err)
	}
	rm, _ := x.managedCommand(cid("r1"), hoststmt.ManagedRemove)
	x.redeliver(rm)
	x.runUntil(t, x.answered(cid("r1")))
	var st execsup.State
	if !waitFor(t, func() bool { st, _ = execsup.Inspect(x.dir(cid("e1"))); return st.Status != execsup.Running }) || !st.Outcome.Killed {
		t.Errorf("after the remove the exec is %+v, want it stopped", st)
	}
}

// When the deployment refuses the host, the agent ends and polls no more, so
// no stop could reach an exec: the refusal ends each one that runs, one an
// earlier agent started and that was not delivered again included.
func TestManagedRefusalOfTheHostEndsItsExecs(t *testing.T) {
	x := newExecEnv(t)
	running := func(id string) bool {
		st, err := execsup.Inspect(x.dir(id))
		return err != nil || st.Status == execsup.Running
	}
	early, _ := x.execCommand(cid("e1"), execArgsOf(600, nil, "sleep", "60"))
	t.Cleanup(func() { _ = execsup.Stop(x.dir(cid("e1"))) })
	x.deliver(early)
	x.runUntil(t, func() bool { return len(x.hull.execs(t)) == 1 })
	if !running(cid("e1")) {
		t.Fatal("the exec did not survive its agent")
	}

	late, _ := x.execCommand(cid("e2"), execArgsOf(600, nil, "sleep", "60"))
	t.Cleanup(func() { _ = execsup.Stop(x.dir(cid("e2"))) })
	x.redeliver(late)
	done, _ := x.start(t)
	if !waitFor(t, func() bool { return len(x.hull.execs(t)) == 2 }) {
		t.Fatalf("the second exec did not start\n%s", x.out)
	}
	x.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	x.mr.room.mu.Lock()
	x.mr.room.pollStatus, x.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"manage_not_granted"}}`
	x.mr.room.mu.Unlock()
	if err := ended(t, done); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want contained\n%s", err, x.out)
	}
	for _, id := range []string{cid("e1"), cid("e2")} {
		if !waitFor(t, func() bool { return !running(id) }) {
			t.Errorf("exec %s still runs on a refused host", id)
			continue
		}
		if st, err := execsup.Inspect(x.dir(id)); err != nil || !st.Outcome.Killed {
			t.Errorf("exec %s is %+v, %v, want it ended by the signal", id, st, err)
		}
	}
}

// A refusal of the host that lands once an exec has passed the gate, and reads
// the journal before the exec is in it, still ends the exec.
func TestManagedRefusalOfTheHostEndsAnExecThatStartsMeanwhile(t *testing.T) {
	x := newExecEnv(t)
	m := &managedCommander{
		client:    &answerLog{},
		now:       func() time.Time { return testNow },
		permitted: func() bool { return true },
		logf:      t.Logf,
		sleep:     sleepCtx,
		journal:   newManagedJournal(x.stateDir, managedConnector),
		records:   newSandboxRecords(x.stateDir, managedConnector),
		list:      x.rt.List,
		boot:      func(string) bootInfo { return x.boots[managedSandbox] },
	}
	m.supervisor = func(dir, sandbox string) ([]string, error) {
		m.endCreates()
		m.stopExecs("")
		return x.hull.argv(t, dir, sandbox), nil
	}
	cmd := hoststmt.ManagedCommand{Command: cid("e1"), Kind: hoststmt.ManagedExec, Sandbox: managedSandbox, SandboxRef: "ubuntu@build-1",
		NotAfter: testNow.Add(time.Minute), Exec: &hoststmt.ManagedExecArgs{TimeoutSeconds: 600, Argv: []string{"sleep", "60"}}}
	t.Cleanup(func() { _ = execsup.Stop(x.dir(cid("e1"))) })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, answered := m.exec(ctx, cmd, false, nil, execLine("e1", managedAccepted, testNow, cmd.NotAfter), managedRecord{}, func() {}); !answered {
		t.Error("the exec still runs on a refused host")
	}
}

// An agent that stops while an exec runs leaves it running, unanswered and
// not done. The next agent does not run it again: it waits, past the
// command's not_after too, and answers once it ends.
func TestManagedExecSurvivesAnAgentRestart(t *testing.T) {
	x := newExecEnv(t)
	release := filepath.Join(t.TempDir(), "release")
	env := map[string]string{"API_TOKEN": "s3cr3t-value"}
	cmd, stmt := x.execCommand(cid("e1"), execArgsOf(600, env, "sh", "-c",
		`i=0; until [ -e '`+release+`' ] || [ $i -ge 400 ]; do sleep 0.05; i=$((i+1)); done; echo "over $API_TOKEN"; exit 5`))
	x.deliverWith(t, cmd, env)
	x.runUntil(t, func() bool { return len(x.hull.execs(t)) == 1 })
	if rs := x.results(); len(rs) != 0 {
		t.Fatalf("the exec was answered while it ran: %+v", rs)
	}
	if l := managedJournalLines(t, x.stateDir); len(l) != 1 || l[0].State != managedAccepted {
		t.Fatalf("journal = %+v, want the accepted line alone", l)
	}

	x.clock.add(20 * time.Minute)
	x.redeliver(cmd) // with no values: they were handed out once
	done, cancel := x.start(t)
	before := x.polls()
	if !waitFor(t, func() bool { return x.polls() > before+20 }) || len(x.results()) != 0 {
		t.Fatalf("results %+v before the exec ended", x.results())
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ok := waitFor(t, x.answered(cid("e1")))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the exec was not answered\n%s", x.out)
	}
	r, _ := x.answer(cid("e1"))
	if got := ranAs(t, r, stmt); got.ExitCode != 5 || got.Stdout != "over [masked]\n" {
		t.Errorf("answered %+v", got)
	}
	if got := x.hull.execs(t); len(got) != 1 {
		t.Errorf("the exec ran %d times: %q", len(got), got)
	}
}

// An exec accepted two days ago and never answered, its supervisor gone, is
// still known to an agent that starts now, though its not_after passed more
// than a day ago. It is answered from its directory and neither run again nor
// answered as expired.
func TestManagedUnansweredExecOutlivesItsNotAfter(t *testing.T) {
	for _, c := range []struct {
		name   string
		argv   []string
		lost   bool
		detail string
	}{
		{"lost", []string{"sleep", "3"}, true, "without recording an outcome"},
		{"finished", []string{"sh", "-c", "echo over; exit 5"}, false, "exit code 5"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newExecEnv(t)
			accepted := x.clock.now().Add(-48 * time.Hour)
			stmt := managedStmtArgs(cid("e1"), hoststmt.ManagedExec, "build-1", execArgsOf(3*24*3600, nil, c.argv...),
				accepted, accepted.Add(10*time.Minute))
			if err := newManagedJournal(x.stateDir, managedConnector).append(execLine("e1", managedAccepted, accepted, accepted.Add(10*time.Minute))); err != nil {
				t.Fatal(err)
			}
			dir := x.dir(cid("e1"))
			if err := execsup.Start(dir, execsup.Job{Argv: c.argv}, x.hull.argv(t, dir, managedSandbox)); err != nil {
				t.Fatal(err)
			}
			if !waitFor(t, func() bool { return len(x.hull.execs(t)) == 1 }) {
				t.Fatal("the command did not start")
			}
			if c.lost {
				st, err := execsup.Inspect(dir)
				if err != nil || st.Status != execsup.Running {
					t.Fatalf("the exec is %+v, %v", st, err)
				}
				if err := syscall.Kill(st.PID, syscall.SIGKILL); err != nil {
					t.Fatal(err)
				}
			}
			if !waitFor(t, func() bool { st, err := execsup.Inspect(dir); return err == nil && st.Status != execsup.Running }) {
				t.Fatal("the supervisor did not end")
			}

			x.deliver(delivered(cid("e1"), stmt, x.signer.Sign(stmt)))
			x.runUntil(t, x.answered(cid("e1")))
			r, _ := x.answer(cid("e1"))
			if !strings.Contains(r.payload.Detail, c.detail) {
				t.Errorf("detail = %q, want %q in it", r.payload.Detail, c.detail)
			}
			if c.lost {
				checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, stmt))
			} else if got := ranAs(t, r, stmt); got.ExitCode != 5 || got.Stdout != "over\n" {
				t.Errorf("answered %+v", got)
			}
			if got := x.hull.execs(t); len(got) != 1 {
				t.Errorf("the exec ran %d times: %q", len(got), got)
			}
			if _, err := os.Stat(dir); err != nil {
				t.Errorf("the directory was pruned: %v", err)
			}
		})
	}
}

// An accepted exec whose directory is missing or empty never started, and its
// values are gone: it is answered confirmed false and not run.
func TestManagedAcceptedExecThatNeverStartedIsNotRun(t *testing.T) {
	for _, c := range []struct {
		name string
		dir  bool
	}{{"no directory", false}, {"an empty directory", true}} {
		t.Run(c.name, func(t *testing.T) {
			x := newExecEnv(t)
			cmd, stmt := x.execCommand(cid("e1"), execArgsOf(30, nil, "true"))
			now := x.clock.now()
			if err := newManagedJournal(x.stateDir, managedConnector).append(execLine("e1", managedAccepted, now, now.Add(10*time.Minute))); err != nil {
				t.Fatal(err)
			}
			if c.dir {
				if err := os.MkdirAll(x.dir(cid("e1")), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			x.deliver(cmd)
			x.runUntil(t, func() bool { return len(x.results()) == 1 })
			checkManagedPayload(t, x.results()[0], false, hoststmt.ManagedExec, nonceOf(t, stmt))
			if d := x.results()[0].payload.Detail; !strings.Contains(d, "does not run it again") {
				t.Errorf("detail = %q", d)
			}
			if got := x.hull.execs(t); len(got) != 0 {
				t.Errorf("hull ran %q", got)
			}
		})
	}
}

// An exec whose supervisor died, or whose command could not be started, is
// answered confirmed false with the reason.
func TestManagedExecWithNoOutcomeIsNotConfirmed(t *testing.T) {
	t.Run("lost", func(t *testing.T) {
		x := newExecEnv(t)
		cmd, stmt := x.execCommand(cid("e1"), execArgsOf(600, nil, "sleep", "3"))
		x.deliver(cmd)
		done, cancel := x.start(t)
		if !waitFor(t, func() bool { return len(x.hull.execs(t)) == 1 }) {
			t.Fatal("the exec did not start")
		}
		st, err := execsup.Inspect(x.dir(cid("e1")))
		if err != nil || st.Status != execsup.Running {
			t.Fatalf("the exec is %+v, %v", st, err)
		}
		if err := syscall.Kill(st.PID, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		if !waitFor(t, x.answered(cid("e1"))) {
			t.Fatalf("not answered\n%s", x.out)
		}
		cancel()
		if err := ended(t, done); err != nil {
			t.Fatal(err)
		}
		r := x.results()[0]
		checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, stmt))
		if !strings.Contains(r.payload.Detail, "without recording an outcome") {
			t.Errorf("detail = %q", r.payload.Detail)
		}
	})
	t.Run("never began", func(t *testing.T) {
		x := newExecEnv(t)
		// A supervisor that takes the job and ends before it opens the spool.
		x.cfg.contain.supervisor = func(string, string) ([]string, error) { return []string{"sh", "-c", "cat >/dev/null"}, nil }
		cmd, stmt := x.execCommand(cid("e1"), execArgsOf(600, nil, "true"))
		x.deliver(cmd)
		x.runUntil(t, func() bool { return len(x.results()) == 1 })
		r := x.results()[0]
		checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, stmt))
		if r.payload.Detail != "the supervisor ended before it started the command, so nothing was run" {
			t.Errorf("detail = %q", r.payload.Detail)
		}
		if got := x.hull.execs(t); len(got) != 0 {
			t.Errorf("hull ran %q", got)
		}
	})
	t.Run("stopped before it started", func(t *testing.T) {
		if goruntime.GOOS != "linux" {
			// The stop is timed by hull's version question, and only a Linux
			// host asks it before the command runs.
			t.Skip("only a Linux host asks hull for its version")
		}
		x := newExecEnv(t)
		// The stop comes while the supervisor asks hull for its version, before
		// it runs the command. The script waits for it, for at most 10 s.
		asked := filepath.Join(t.TempDir(), "asked")
		script := `#!/bin/sh
if [ "$1" = --version ]; then
	: > '` + asked + `'
	i=0; until [ -e '` + asked + `.go' ] || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done
	echo "hull version 0.1.0-rc40 (go1.26.4, linux/amd64)"; exit 0
fi
[ "$1" = ps ] && exit 0
echo "$*" >> '` + x.hull.calls + `'
`
		if err := os.WriteFile(x.hull.bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd, stmt := x.execCommand(cid("e1"), execArgsOf(600, nil, "true"))
		x.deliver(cmd)
		done, cancel := x.start(t)
		if !waitFor(t, func() bool { _, err := os.Stat(asked); return err == nil }) {
			t.Fatalf("the supervisor did not ask for hull's version\n%s", x.out)
		}
		if err := execsup.Stop(x.dir(cid("e1"))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // for the signal to be delivered
		if err := os.WriteFile(asked+".go", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if !waitFor(t, x.answered(cid("e1"))) {
			t.Fatalf("not answered\n%s", x.out)
		}
		cancel()
		if err := ended(t, done); err != nil {
			t.Fatal(err)
		}
		r := x.results()[0]
		checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, stmt))
		if !strings.Contains(r.payload.Detail, "could not be started") {
			t.Errorf("detail = %q", r.payload.Detail)
		}
		if got := x.hull.execs(t); len(got) != 0 {
			t.Errorf("hull ran %q", got)
		}
	})
	t.Run("not started", func(t *testing.T) {
		x := newExecEnv(t)
		x.hull.bin += "-gone"
		cmd, stmt := x.execCommand(cid("e1"), execArgsOf(600, nil, "true"))
		x.deliver(cmd)
		x.runUntil(t, func() bool { return len(x.results()) == 1 })
		r := x.results()[0]
		checkManagedPayload(t, r, false, hoststmt.ManagedExec, nonceOf(t, stmt))
		if !strings.Contains(r.payload.Detail, "could not be started") {
			t.Errorf("detail = %q", r.payload.Detail)
		}
	})
}

// The timeout the statement signs ends the command, answered 124.
func TestManagedExecTimesOut(t *testing.T) {
	x := newExecEnv(t)
	cmd, stmt := x.execCommand(cid("e1"), execArgsOf(1, nil, "sleep", "60"))
	x.deliver(cmd)
	x.runUntil(t, func() bool { return len(x.results()) == 1 })
	if got := ranAs(t, x.results()[0], stmt); got.ExitCode != 124 {
		t.Errorf("answered %+v, want exit code 124", got)
	}
	// Only the client on the host is known to have ended, and the answer
	// claims no more.
	if p := managedPayload(t, x.results()[0]); !strings.Contains(p.Detail, "may still run in the sandbox") {
		t.Errorf("answered %q, want a detail that does not claim the command ended in the guest", p.Detail)
	}
}

// Of a long output the answer holds the end, cut at a character, and says so.
func TestManagedExecAnswersTheEndOfALongOutput(t *testing.T) {
	x := newExecEnv(t)
	// 40002 bytes: the last 32 KiB begin in the middle of a two-byte é.
	cmd, stmt := x.execCommand(cid("e1"), execArgsOf(30, nil, "sh", "-c", `printf a; yes é | tr -d '\n' | head -c 40000; printf b`))
	x.deliver(cmd)
	x.runUntil(t, func() bool { return len(x.results()) == 1 })
	got := ranAs(t, x.results()[0], stmt)
	if !got.Truncated || len(got.Stdout) != maxExecOutput-1 || !strings.HasPrefix(got.Stdout, "é") ||
		!strings.HasSuffix(got.Stdout, "éb") || !utf8.ValidString(got.Stdout) || strings.ContainsRune(got.Stdout, utf8.RuneError) {
		t.Errorf("truncated %v, %d bytes from %.8q", got.Truncated, len(got.Stdout), got.Stdout)
	}
}

// Output that is not UTF-8 is replaced byte by byte, as encoding/json does,
// before it is cut: the answer never outgrows the cap, and it is the end of
// the whole output replaced so, however the cuts fall.
func TestExecTailReplacesInvalidBytesBeforeItCuts(t *testing.T) {
	for _, c := range []struct {
		name string
		out  string
	}{
		{"short", "a\xff\xfeb"},
		{"alternating under the cap once replaced", strings.Repeat("\xffa", maxExecOutput/4)},
		{"alternating over the cap once replaced", strings.Repeat("\xffa", maxExecOutput/4+1)},
		{"alternating over the cap as it is", strings.Repeat("\xffa", maxExecOutput)},
		{"a run of invalid bytes", strings.Repeat("\xff", maxExecOutput+5)},
		{"exactly the cap", strings.Repeat("a", maxExecOutput)},
		{"one byte over the cap", strings.Repeat("a", maxExecOutput+1)},
		{"four-byte characters", strings.Repeat("\U0001F600", maxExecOutput/2) + "a"},
		{"a character cut short at the end", strings.Repeat("a", maxExecOutput) + "\xf0\x9f\x98"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "out.log"), []byte(c.out), 0o600); err != nil {
				t.Fatal(err)
			}
			// What encoding/json makes of the whole output.
			blob, err := json.Marshal(c.out)
			if err != nil {
				t.Fatal(err)
			}
			var want string
			if err := json.Unmarshal(blob, &want); err != nil {
				t.Fatal(err)
			}
			wantCut := len(want) > maxExecOutput
			if wantCut {
				want = want[len(want)-maxExecOutput:]
				for !utf8.RuneStart(want[0]) {
					want = want[1:]
				}
			}
			got, cut, err := execTail(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got != want || cut != wantCut {
				t.Errorf("%d bytes from %.12q, cut %v; want %d from %.12q, cut %v", len(got), got, cut, len(want), want, wantCut)
			}
			if len(got) > maxExecOutput {
				t.Errorf("%d bytes, over the cap of %d", len(got), maxExecOutput)
			}
		})
	}
}

// A new exec that finds the managed gate closed when its turn comes runs
// nothing and starts no supervisor. Unlike a stop or a remove it is answered,
// as its values were handed out once and a redelivery would not carry them.
func TestManagedExecChecksTheGate(t *testing.T) {
	started := false
	m := &managedCommander{
		now:       func() time.Time { return testNow },
		permitted: func() bool { return false },
		supervisor: func(string, string) ([]string, error) {
			started = true
			return nil, nil
		},
	}
	cmd := hoststmt.ManagedCommand{Kind: hoststmt.ManagedExec, Sandbox: managedSandbox,
		NotAfter: testNow.Add(time.Minute), Exec: &hoststmt.ManagedExecArgs{TimeoutSeconds: 30, Argv: []string{"true"}}}
	_, err := m.checkExec(cmd, nil, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "no longer allows") {
		t.Errorf("err = %v, want the closed gate", err)
	}
	if started {
		t.Error("the exec went past the closed gate")
	}
}
