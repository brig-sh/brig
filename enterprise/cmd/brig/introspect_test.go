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

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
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

// granted is a decision that let a run start with a lease that grants
// introspect.
func granted(outcome hostlease.Outcome) hostlease.Decision {
	return hostlease.Decision{Outcome: outcome, Deployment: testDeployment, Lease: &hostlease.Lease{
		Capabilities: []string{hostlease.CapabilityIntrospect, hostlease.CapabilityReport}}}
}

const notEnabledLine = "brig: this run is not introspected: " + testDeployment +
	" grants introspection and you accepted it, and it is not enabled on this host." +
	" brig host introspection enable turns it on"

// A run whose host was granted introspection and whose person accepted it is
// told when enable was never run, on a fresh lease and on a cached one.
func TestAGrantedRunWithNoPackageIsTold(t *testing.T) {
	if err := profile.Load(); err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []hostlease.Outcome{hostlease.Current, hostlease.Cached} {
		for _, args := range [][]string{
			{"run", "claude"}, {"-q", "sh", "claude"}, {"claude@refactor"},
			// run --target boots the target, unlike sh --target.
			{"run", "--target", "dev"},
			// A --target after -- is the agent's own argument.
			{"sh", "claude", "--", "--target", "dev"},
			// So is one after the ref, with no --.
			{"sh", "claude", "cargo", "build", "--target", "x"},
		} {
			got := notEnabledNotice(t.TempDir(), "darwin/arm64", args, granted(outcome), hostlease.ContainAccepted)
			if got != notEnabledLine {
				t.Fatalf("%s %v: said %q, want %q", outcome, args, got, notEnabledLine)
			}
		}
	}
}

// disable removes the runtime record and leaves the package installed. The run
// is told, and the line does not say the package is missing.
func TestARunAfterDisableIsNotToldThePackageIsMissing(t *testing.T) {
	stateDir, prefix := macHost(t)
	if err := os.Remove(filepath.Join(stateDir, "host", "introspection-runtime.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "libexec", "hull")); err != nil {
		t.Fatal(err)
	}
	got := notEnabledNotice(stateDir, "darwin/arm64", []string{"run", "claude"}, granted(hostlease.Current), hostlease.ContainAccepted)
	if got != notEnabledLine {
		t.Fatalf("said %q, want %q", got, notEnabledLine)
	}
	if strings.Contains(got, "not installed") || strings.Contains(got, "installs it") {
		t.Fatalf("said the package is missing: %q", got)
	}
}

// A record another deployment's enable wrote installs nothing for this one.
func TestAnotherDeploymentsPackageDoesNotSilenceTheNotice(t *testing.T) {
	stateDir, _ := macHost(t)
	dec := granted(hostlease.Current)
	dec.Deployment = "https://other.example"
	got := notEnabledNotice(stateDir, "darwin/arm64", []string{"run", "claude"}, dec, hostlease.ContainAccepted)
	if want := strings.ReplaceAll(notEnabledLine, testDeployment, dec.Deployment); got != want {
		t.Fatalf("said %q, want %q", got, want)
	}
}

// Each case differs from a run that is told in one thing only.
func TestTheNotInstalledNoticeStaysSilent(t *testing.T) {
	noGrant := granted(hostlease.Current)
	noGrant.Lease = &hostlease.Lease{Capabilities: []string{hostlease.CapabilityReport, hostlease.CapabilityContain}}
	noLease := granted(hostlease.Current)
	noLease.Lease = nil
	run := []string{"run", "claude"}
	for name, c := range map[string]struct {
		platform string
		args     []string
		dec      hostlease.Decision
		contain  string
	}{
		"consent declined":      {"darwin/arm64", run, granted(hostlease.Current), hostlease.ContainDeclined},
		"consent empty":         {"darwin/arm64", run, granted(hostlease.Current), ""},
		"no introspect grant":   {"darwin/arm64", run, noGrant, hostlease.ContainAccepted},
		"no lease in decision":  {"darwin/arm64", run, noLease, hostlease.ContainAccepted},
		"not enrolled":          {"darwin/arm64", run, granted(hostlease.NotEnrolled), hostlease.ContainAccepted},
		"refused":               {"darwin/arm64", run, granted(hostlease.Refused), hostlease.ContainAccepted},
		"no lease held":         {"darwin/arm64", run, granted(hostlease.NoLease), hostlease.ContainAccepted},
		"linux/amd64":           {"linux/amd64", run, granted(hostlease.Current), hostlease.ContainAccepted},
		"darwin/amd64":          {"darwin/amd64", run, granted(hostlease.Current), hostlease.ContainAccepted},
		"exec":                  {"darwin/arm64", []string{"--verbose", "exec", "claude", "--", "run"}, granted(hostlease.Current), hostlease.ContainAccepted},
		"sh --target":           {"darwin/arm64", []string{"sh", "--target", "dev"}, granted(hostlease.Current), hostlease.ContainAccepted},
		"sh --target=":          {"darwin/arm64", []string{"-q", "sh", "--target=dev"}, granted(hostlease.Current), hostlease.ContainAccepted},
		"sh --session --target": {"darwin/arm64", []string{"sh", "--session", "a", "--target", "dev"}, granted(hostlease.Current), hostlease.ContainAccepted},
	} {
		t.Run(name, func(t *testing.T) {
			if got := notEnabledNotice(t.TempDir(), c.platform, c.args, c.dec, c.contain); got != "" {
				t.Fatalf("said %q", got)
			}
		})
	}
}

// With a runtime record for the deployment, Activate has the word: a working
// package needs no line, and an override or a broken package has its one.
func TestARunWithARuntimeRecordIsNotToldTwice(t *testing.T) {
	for name, c := range map[string]struct {
		env   fakeEnv
		wreck bool
		lines int
	}{
		"working":  {fakeEnv{}, false, 0},
		"override": {fakeEnv{"BRIG_RUNTIME_BIN": "/opt/homebrew/bin/hull"}, false, 1},
		"broken":   {fakeEnv{}, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			stateDir, prefix := macHost(t)
			if c.wreck {
				if err := os.Remove(filepath.Join(prefix, "libexec", "hull")); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"run", "claude"}
			var stderr bytes.Buffer
			applyIntrospection(stateDir, testDeployment, "darwin/arm64", args, c.env.get, c.env.set, &stderr)
			if got := strings.Count(stderr.String(), "not introspected"); got != c.lines {
				t.Fatalf("Activate said %q, want %d lines", stderr.String(), c.lines)
			}
			if got := notEnabledNotice(stateDir, "darwin/arm64", args, granted(hostlease.Current), hostlease.ContainAccepted); got != "" {
				t.Fatalf("said %q as well", got)
			}
		})
	}
}
