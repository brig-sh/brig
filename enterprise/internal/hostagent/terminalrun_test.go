// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/ptyrelay"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// termProfile is a profile with one variable written out and one that names a
// variable of the host.
const termProfile = `name: termer
image: img
guestHome: /home/termer
binary: agent
mem: 1024
cpus: 1
env:
  - name: PLAIN
    value: plain-profile-value
  - name: AMBIENT
    ref: env.TERM_TEST_AMBIENT
`

// recordOf is the record of the version 1 sandbox profile@build-1.
func recordOf(name string) sandboxRecord {
	return sandboxRecord{V: 1, Sandbox: "brig-" + name + "-build-1", SandboxRef: name + "@build-1", BootID: testBootID, BootedAt: testBoot, Started: true}
}

// The program is the one brig run starts for the profile: the same command,
// user, directory, terminal and environment, and what hull is given is the same
// too but for the values, whose names alone are on its command line. Nothing of
// the host's credentials is in it. That a run hands over what AgentExec says is
// tested beside the run: see TestAgentExecIsWhatARunHandsOver.
func TestTerminalRunsWhatBrigRunDoes(t *testing.T) {
	state := fakerProfile(t)
	if err := os.WriteFile(filepath.Join(profile.Dir(), "termer.yaml"), []byte(termProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TERM_TEST_AMBIENT", "ambient-host-value")
	h := newFakeHull(t)
	// It only records: the program of a shell profile would wait for input.
	b, err := os.ReadFile(h.bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.bin, []byte(strings.Replace(string(b), `exec "$@"`, "exit 0", 1)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", h.bin)
	rt, err := brigruntime.Detect()
	if err != nil {
		t.Fatal(err)
	}
	homes := newSandboxHomes(state, managedConnector)
	ops := sandboxOps{rt: rt, logf: t.Logf}
	for _, name := range []string{"termer", "ubuntu", "claude-code"} {
		p, ok := profile.Lookup(name)
		if !ok {
			t.Fatalf("no profile %s", name)
		}
		rec := recordOf(name)
		cfg, err := wrap.Load(p, wrap.Options{Name: "build-1", NoProject: true, NoHostCredentials: true}, rt)
		if err != nil {
			t.Fatal(err)
		}
		set, err := cfg.BuildEnv()
		if err != nil {
			t.Fatal(err)
		}
		want, err := cfg.AgentExec(set)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ops.terminalSpec(rec, homes.path(rec.Sandbox))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the program is %+v, and brig run starts %+v", name, got, want)
		}

		run, err := ops.terminalExec(rec, homes.path(rec.Sandbox), "/state/dir")
		if err != nil {
			t.Fatal(err)
		}
		exe, _ := os.Executable()
		if want := []string{exe, "host", TerminalSupervisorCommand, "/state/dir", rec.Sandbox, h.bin, want.Cwd, want.User}; !slices.Equal(run.supervisor, want) {
			t.Errorf("%s: the supervisor is %q, want %q", name, run.supervisor, want)
		}
		// What hull gets for each, the values apart.
		var wantArgv, wantEnv []string
		want.Relay = func(argv, env []string) (int, error) { wantArgv, wantEnv = argv, env; return 0, nil }
		if _, err := rt.Attach(want); err != nil {
			t.Fatal(err)
		}
		master, slave, err := ptyrelay.OpenPty()
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("BRIG_ENV_ARGV", "1")
		before := len(h.execs(t))
		_, err = terminalInSandbox(context.Background(), rt, brigruntime.ExecSpec{Name: rec.Sandbox, Cwd: run.supervisor[6], User: run.supervisor[7]},
			termsup.Job{Argv: run.argv, Env: run.env}, slave, func(*os.Process) {})
		os.Unsetenv("BRIG_ENV_ARGV")
		master.Close()
		slave.Close()
		if err != nil {
			t.Fatal(err)
		}
		calls := h.execs(t)[before:]
		if len(calls) != 1 || calls[0] != strings.Join(wantArgv[1:], " ") {
			t.Errorf("%s: hull was run as %q, and brig run runs it as %q", name, calls, wantArgv)
		}
		for _, v := range want.Env {
			if v.Name != "HOME" && strings.Contains(calls[0], v.Name+"=") {
				t.Errorf("%s: the value of %s is on hull's command line %q", name, v.Name, calls[0])
			}
			if v.Name != "HOME" && !slices.Contains(wantEnv, v.Name+"="+v.Value) {
				t.Errorf("%s: %s is not in hull's environment", name, v.Name)
			}
			if strings.Contains(v.Value, "ambient-host-value") {
				t.Errorf("%s: a value of the host is in the environment", name)
			}
		}
		if name == "termer" && !slices.ContainsFunc(run.env, func(v execsup.Var) bool { return v.Name == "PLAIN" && v.Value.Reveal() == "plain-profile-value" }) {
			t.Errorf("the variable the profile writes out is not in %v", run.env)
		}
	}
}

// What the record says decides the program, so one that does not match what the
// profile resolves to now starts nothing, and neither does another runtime.
func TestTerminalIsResolvedFromTheRecordOnHullAlone(t *testing.T) {
	homes := newSandboxHomes(fakerProfile(t), managedConnector)
	for name, c := range map[string]struct {
		rt   sandboxRuntime
		rec  sandboxRecord
		home string
	}{
		"podman":               {namedRuntime{kind: "podman", bin: "podman"}, recordOf("faker"), "brig-faker-build-1"},
		"no runtime":           {nil, recordOf("faker"), "brig-faker-build-1"},
		"no such profile":      {&bootRuntime{}, recordOf("nothing"), "brig-nothing-build-1"},
		"another sandbox name": {&bootRuntime{}, func() sandboxRecord { r := recordOf("faker"); r.Sandbox = "brig-faker-build-2"; return r }(), "brig-faker-build-1"},
		"another home":         {&bootRuntime{}, recordOf("faker"), "elsewhere"},
	} {
		if run, err := (sandboxOps{rt: c.rt, logf: t.Logf}).terminalExec(c.rec, homes.path(c.home), "/state/dir"); err == nil {
			t.Errorf("%s: a start resolves to %+v", name, run)
		}
	}
	if err := SuperviseTerminal([]string{"relative", "s", "hull", "/", ""}); err == nil {
		t.Error("a supervisor took a relative directory")
	}
}
