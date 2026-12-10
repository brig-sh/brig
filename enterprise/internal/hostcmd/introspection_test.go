// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/introspection"
)

// Status shows the answer at login and that nothing is installed or granted,
// asks no server and prints no key.
func TestIntrospectionStatus(t *testing.T) {
	r := rec(canon(t, signedIn), true, "sre")
	r.Contain = hostlease.ContainAccepted
	setup(t, true, r)
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"introspection", "status"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"consent:    accepted", "granted:    false", "installed:  none", "reports:    none"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, secretKey) || strings.Contains(got, secretReportKey) {
		t.Fatalf("status printed a key:\n%s", got)
	}

	out.Reset()
	if err := hostCmd(&out, []string{"introspection", "status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var env struct {
		Kind string              `json:"kind"`
		Data IntrospectionFields `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Kind != "HostIntrospection" || env.Data.Consent != "accepted" {
		t.Fatalf("json %q: %v", out.String(), err)
	}
}

// On a Mac with the package recorded for the deployment, status shows the
// runtime the runs boot on, or that they are not introspected and why.
func TestIntrospectionStatusShowsTheIntrospectedRuntime(t *testing.T) {
	r := rec(canon(t, signedIn), true, "sre")
	r.Contain = hostlease.ContainAccepted
	setup(t, true, r)
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Dir(ls.Dir())
	prefix := filepath.Join(t.TempDir(), ".brig-introspection")
	for _, d := range []string{"libexec", "data/kernel", "data/boot", "state/introspect", "host"} {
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
	b, _ := json.Marshal(map[string]string{"deployment": r.Deployment, "platform": "darwin/arm64", "prefix": prefix})
	if err := os.MkdirAll(filepath.Join(stateDir, "host"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "host", "introspection-runtime.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := hostCmd(&out, []string{"introspection", "status"}); err != nil {
		t.Fatal(err)
	}
	if want := "runtime:    " + filepath.Join(prefix, "libexec", "hull") + " (runs are introspected)\n"; !strings.Contains(out.String(), want) {
		t.Fatalf("status lacks %q:\n%s", want, out.String())
	}

	if err := os.Remove(filepath.Join(prefix, ".brig-introspection")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := hostCmd(&out, []string{"introspection", "status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var env struct {
		Data IntrospectionFields `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Data.Runtime != "" || !strings.Contains(env.Data.RuntimeProblem, ".brig-introspection is not there") {
		t.Fatalf("json %q: %v", out.String(), err)
	}
}

func TestIntrospectionUsage(t *testing.T) {
	setup(t, true)
	if err := hostCmd(&bytes.Buffer{}, []string{"introspection"}); err == nil {
		t.Fatal("no subcommand was accepted")
	}
	if got := strings.Join(completeHost([]string{"introspection"}, ""), " "); got != "status enable disable" {
		t.Fatalf("completion %q", got)
	}
}

// A running agent read the host record before enable or disable changed it,
// so it is stopped and started again, and the stop marker does not stay to
// refuse the next run.
func TestRestartAgentStopsTheRunningAgentAndStartsAnother(t *testing.T) {
	stateDir, d := t.TempDir(), "https://nofire.example"
	unlock, ok, err := hostlease.TryLock(stateDir, d)
	if err != nil || !ok {
		t.Fatalf("lock: %v %v", ok, err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			if _, ok := hostlease.ReadStopMarker(stateDir, d); ok {
				unlock()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var started []string
	StartAgent = func(dep string) { started = append(started, dep) }
	t.Cleanup(func() { StartAgent = nil })
	var out bytes.Buffer
	restartAgent(&out, stateDir, d)
	<-stopped
	if len(started) != 1 || started[0] != d {
		t.Fatalf("started %v", started)
	}
	if _, ok := hostlease.ReadStopMarker(stateDir, d); ok {
		t.Fatal("the stop marker stayed")
	}
	if out.Len() != 0 {
		t.Fatalf("output: %s", out.String())
	}
}

// With no agent running, nothing is stopped or started: the next run starts
// one, and no marker is written that could refuse it.
func TestRestartAgentWithNoAgentDoesNothing(t *testing.T) {
	stateDir, d := t.TempDir(), "https://nofire.example"
	var started []string
	StartAgent = func(dep string) { started = append(started, dep) }
	t.Cleanup(func() { StartAgent = nil })
	restartAgent(io.Discard, stateDir, d)
	if len(started) != 0 {
		t.Fatalf("started %v", started)
	}
	if _, ok := hostlease.ReadStopMarker(stateDir, d); ok {
		t.Fatal("a stop marker was written")
	}
}

// On a Mac the package installs under ~/.brig-introspection, the warden's
// settings go under its state, and the warden restarts through launchd; on
// Linux nothing changes.
func TestIntrospectionDepsPerPlatform(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	stateDir := filepath.Join(home, ".brig")
	prefix := filepath.Join(home, ".brig-introspection")

	mac, err := introspectionDepsFor("darwin", "arm64", stateDir)
	if err != nil {
		t.Fatal(err)
	}
	inst, ok := mac.Installer.(introspection.MacInstaller)
	if !ok || inst.Prefix != prefix || mac.Platform != introspection.PlatformDarwinARM64 || mac.RuntimePrefix != prefix ||
		mac.AgentDir != filepath.Join(prefix, "state") || mac.InstalledOnDisk == nil || mac.RestartWarden == nil {
		t.Fatalf("darwin deps: installer %#v, platform %s, agent %s", mac.Installer, mac.Platform, mac.AgentDir)
	}
	// The runs are this brig's own, so its broker's log is the one.
	wantAudit := []string{filepath.Join(stateDir, "host", "broker", "audit.log")}
	if strings.Join(mac.BrokerAudit, ",") != strings.Join(wantAudit, ",") {
		t.Fatalf("darwin broker audit %v, want %v", mac.BrokerAudit, wantAudit)
	}

	linux, err := introspectionDepsFor("linux", "amd64", stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := linux.Installer.(introspection.ScriptInstaller); !ok || linux.InstalledOnDisk != nil || linux.RuntimePrefix != "" ||
		linux.AgentDir != filepath.Join(home, ".local", "share", "brig", "agent") || linux.Platform != introspection.PlatformLinuxAMD64 ||
		strings.Join(linux.BrokerAudit, ",") != wantAudit[0] {
		t.Fatalf("linux deps changed: installer %#v, agent %s, audit %v", linux.Installer, linux.AgentDir, linux.BrokerAudit)
	}

	// A home with a space cannot hold the package: the warden splits its
	// flags on spaces, and install-macos.sh refuses such a prefix.
	t.Setenv("HOME", filepath.Join(t.TempDir(), "Jane Doe"))
	if _, err := introspectionDepsFor("darwin", "arm64", stateDir); !errors.Is(err, introspection.ErrBadPrefix) {
		t.Fatalf("got %v, want ErrBadPrefix", err)
	}
}
