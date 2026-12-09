// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/profile"
)

const testDeployment = "https://nofire.example"

// macHost is a state directory that records the macOS package, laid out under
// prefix, for testDeployment.
func macHost(t *testing.T) (stateDir, prefix string) {
	t.Helper()
	stateDir, prefix = t.TempDir(), filepath.Join(t.TempDir(), ".brig-introspection")
	for _, d := range []string{"libexec", "data/kernel", "data/boot", "state/introspect"} {
		if err := os.MkdirAll(filepath.Join(prefix, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for rel, mode := range map[string]os.FileMode{
		".brig-introspection": 0o600, "libexec/hull": 0o755, "libexec/sidecar": 0o755, "data/kernel/vmlinux": 0o644,
	} {
		if err := os.WriteFile(filepath.Join(prefix, rel), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(map[string]string{"deployment": testDeployment, "platform": "darwin/arm64", "prefix": prefix})
	if err := os.MkdirAll(filepath.Join(stateDir, "host"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "host", "introspection-runtime.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return stateDir, prefix
}

type fakeEnv map[string]string

func (e fakeEnv) get(k string) string { return e[k] }
func (e fakeEnv) set(k, v string) error {
	e[k] = v
	return nil
}

// With introspection on, every verb gets the package's runtime, so brig ls,
// doctor and info see the runtime the runs use; nothing is said.
func TestARunOfAnIntrospectedDeploymentBootsOnThePackage(t *testing.T) {
	stateDir, prefix := macHost(t)
	for _, args := range [][]string{{"run", "claude"}, {"-q", "sh", "claude"}, {"ls"}, {"doctor"}} {
		env := fakeEnv{}
		var stderr bytes.Buffer
		applyIntrospection(stateDir, testDeployment, "darwin/arm64", args, env.get, env.set, &stderr)
		if env["BRIG_RUNTIME_BIN"] != prefix+"/libexec/hull" || env["HULL_INTROSPECT"] != "1" ||
			env["HULL_INTROSPECT_DIR"] != prefix+"/state/introspect" || env["BRIG_BOOT_ASSETS"] != prefix+"/data/boot" {
			t.Fatalf("%v: env %v", args, env)
		}
		if stderr.Len() != 0 {
			t.Fatalf("%v said %q", args, stderr.String())
		}
	}
}

// Off, for another deployment, or on Linux, nothing is set and nothing said.
func TestOtherRunsAreStock(t *testing.T) {
	stateDir, _ := macHost(t)
	for name, c := range map[string]struct{ stateDir, deployment, platform string }{
		"disabled":           {t.TempDir(), testDeployment, "darwin/arm64"},
		"another deployment": {stateDir, "https://other.example", "darwin/arm64"},
		"linux":              {stateDir, testDeployment, "linux/arm64"},
		"no deployment":      {stateDir, "", "darwin/arm64"},
	} {
		t.Run(name, func(t *testing.T) {
			env := fakeEnv{}
			var stderr bytes.Buffer
			applyIntrospection(c.stateDir, c.deployment, c.platform, []string{"run", "claude"}, env.get, env.set, &stderr)
			if len(env) != 0 || stderr.Len() != 0 {
				t.Fatalf("env %v, said %q", env, stderr.String())
			}
		})
	}
}

// A setting the person made stands: nothing is set over it, a run is told in
// one line that it is not introspected, and a verb that boots nothing is not.
func TestThePersonsRuntimeSettingIsNotOverridden(t *testing.T) {
	stateDir, _ := macHost(t)
	for _, verb := range []string{"run", "sh", "exec", "ls"} {
		env := fakeEnv{"BRIG_RUNTIME_BIN": "/opt/homebrew/bin/hull"}
		var stderr bytes.Buffer
		applyIntrospection(stateDir, testDeployment, "darwin/arm64", []string{"--verbose", verb, "claude"}, env.get, env.set, &stderr)
		if len(env) != 1 || env["BRIG_RUNTIME_BIN"] != "/opt/homebrew/bin/hull" {
			t.Fatalf("%s: env %v", verb, env)
		}
		said := stderr.String()
		if verb == "ls" {
			if said != "" {
				t.Fatalf("ls said %q", said)
			}
			continue
		}
		if strings.Count(said, "\n") != 1 || !strings.Contains(said, "not introspected") || !strings.Contains(said, "BRIG_RUNTIME_BIN") {
			t.Fatalf("%s said %q", verb, said)
		}
	}
}

// The agent a run names is the one whose own settings count: a vz hypervisor
// set for claude-code keeps `brig run claude` off the package, and leaves
// `brig run codex` introspected.
func TestTheAgentsOwnHypervisorIsNotOverridden(t *testing.T) {
	if err := profile.Load(); err != nil {
		t.Fatal(err)
	}
	stateDir, prefix := macHost(t)
	for _, c := range []struct {
		args       []string
		introspect bool
	}{
		{[]string{"run", "claude"}, false},
		{[]string{"--verbose", "run", "--rm", "claude", "--", "codex"}, false},
		{[]string{"run", "codex"}, true},
		{[]string{"run", "codex", "--", "claude"}, true},
	} {
		env := fakeEnv{"BRIG_CLAUDE_CODE_HYPERVISOR": "vz"}
		var stderr bytes.Buffer
		applyIntrospection(stateDir, testDeployment, "darwin/arm64", c.args, env.get, env.set, &stderr)
		got := env["BRIG_RUNTIME_BIN"] == prefix+"/libexec/hull"
		if got != c.introspect {
			t.Fatalf("%v: introspected %v, want %v (env %v, said %q)", c.args, got, c.introspect, env, stderr.String())
		}
		if !c.introspect && !strings.Contains(stderr.String(), "BRIG_CLAUDE_CODE_HYPERVISOR is vz") {
			t.Fatalf("%v said %q", c.args, stderr.String())
		}
	}
}

// The agent's settings are named after the profile the run resolves, as the
// core names them: claude is an alias of claude-code, and a ref names its
// agent. A run with no verb is a run.
func TestTheResolvedAgentsSettingsCount(t *testing.T) {
	if err := profile.Load(); err != nil {
		t.Fatal(err)
	}
	stateDir, prefix := macHost(t)
	for _, args := range [][]string{
		{"run", "claude"},
		{"sh", "claude@refactor"},
		{"claude"},
		{"--verbose", "claude-code@refactor"},
	} {
		env := fakeEnv{"BRIG_CLAUDE_CODE_HYPERVISOR": "vz"}
		var stderr bytes.Buffer
		applyIntrospection(stateDir, testDeployment, "darwin/arm64", args, env.get, env.set, &stderr)
		if env["BRIG_RUNTIME_BIN"] == prefix+"/libexec/hull" {
			t.Fatalf("%v was introspected over BRIG_CLAUDE_CODE_HYPERVISOR=vz (env %v)", args, env)
		}
		if strings.Count(stderr.String(), "\n") != 1 || !strings.Contains(stderr.String(), "BRIG_CLAUDE_CODE_HYPERVISOR is vz") {
			t.Fatalf("%v said %q", args, stderr.String())
		}
	}
}

// A run with no verb is told, as a verbed run is, that a broken package
// leaves it on the stock runtime.
func TestAVerblessRunIsToldToo(t *testing.T) {
	if err := profile.Load(); err != nil {
		t.Fatal(err)
	}
	stateDir, prefix := macHost(t)
	if err := os.Remove(filepath.Join(prefix, "libexec", "hull")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"claude"}, {"claude@refactor"}} {
		env := fakeEnv{}
		var stderr bytes.Buffer
		applyIntrospection(stateDir, testDeployment, "darwin/arm64", args, env.get, env.set, &stderr)
		if strings.Count(stderr.String(), "\n") != 1 || !strings.Contains(stderr.String(), "stock runtime") {
			t.Fatalf("%v said %q", args, stderr.String())
		}
	}
	var stderr bytes.Buffer
	applyIntrospection(stateDir, testDeployment, "darwin/arm64", []string{"ls"}, fakeEnv{}.get, fakeEnv{}.set, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("ls said %q", stderr.String())
	}
}

// A package whose hull is gone does not stop the run: it is stock, and says
// so in one line.
func TestABrokenPackageRunsStockAndSaysSo(t *testing.T) {
	stateDir, prefix := macHost(t)
	if err := os.Remove(filepath.Join(prefix, "libexec", "hull")); err != nil {
		t.Fatal(err)
	}
	env := fakeEnv{}
	var stderr bytes.Buffer
	applyIntrospection(stateDir, testDeployment, "darwin/arm64", []string{"run", "claude"}, env.get, env.set, &stderr)
	said := stderr.String()
	if len(env) != 0 || strings.Count(said, "\n") != 1 || !strings.Contains(said, "stock runtime") || !strings.Contains(said, "libexec/hull") {
		t.Fatalf("env %v, said %q", env, said)
	}
}
