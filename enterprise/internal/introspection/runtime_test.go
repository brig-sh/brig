// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testDeployment = "https://nofire.example"

// makePackage lays out what a run needs of the macOS package under prefix,
// as install-macos.sh leaves it.
func makePackage(t *testing.T, prefix string) {
	t.Helper()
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
}

func writeTestRuntimeRecord(t *testing.T, stateDir string, r RuntimeRecord) {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "host"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "host", "introspection-runtime.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// runtimeFixture is a state directory whose record names a package laid out
// under prefix.
func runtimeFixture(t *testing.T) (stateDir, prefix string) {
	t.Helper()
	stateDir, prefix = t.TempDir(), filepath.Join(t.TempDir(), ".brig-introspection")
	makePackage(t, prefix)
	writeTestRuntimeRecord(t, stateDir, RuntimeRecord{Deployment: testDeployment, Platform: PlatformDarwinARM64, Prefix: prefix, Version: "v0.7.0"})
	return stateDir, prefix
}

func noEnv(string) string { return "" }

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// With the package recorded for the run's deployment, the run boots on the
// package's hull, with its guest and the HULL_INTROSPECT settings, and on
// hull's default store: nothing names another.
func TestActivateBootsTheRunOnThePackage(t *testing.T) {
	stateDir, prefix := runtimeFixture(t)
	act := Activate(stateDir, testDeployment, PlatformDarwinARM64, noEnv)
	want := []string{
		"BRIG_RUNTIME=hull",
		"BRIG_RUNTIME_BIN=" + prefix + "/libexec/hull",
		"BRIG_BOOT_ASSETS=" + prefix + "/data/boot",
		"HULL_BOOT_ASSETS=" + prefix + "/data/boot",
		"HULL_INTROSPECT=1",
		"HULL_INTROSPECT_KERNEL=" + prefix + "/data/kernel/vmlinux",
		"HULL_INTROSPECT_SIDECAR=" + prefix + "/libexec/sidecar",
		"HULL_INTROSPECT_DIR=" + prefix + "/state/introspect",
	}
	if !slices.Equal(act.Env, want) || act.Notice != "" || act.Runtime != prefix+"/libexec/hull" {
		t.Fatalf("activation %+v, want env %v", act, want)
	}
	for _, kv := range act.Env {
		if strings.Contains(kv, "STORE") || strings.Contains(kv, "store-dir") {
			t.Fatalf("the run names a hull store: %s", kv)
		}
	}
	// What the person set to the package's own values keeps the run
	// introspected.
	same := envOf(map[string]string{"BRIG_RUNTIME": "hull", "BRIG_HYPERVISOR": "hvi", "BRIG_RUNTIME_BIN": prefix + "/libexec/hull",
		"BRIG_BOOT_ASSETS": prefix + "/data/boot"})
	if act := Activate(stateDir, testDeployment, PlatformDarwinARM64, same); act.Env == nil || act.Notice != "" {
		t.Fatalf("settings equal to the package's: %+v", act)
	}
}

// Off, for another deployment, on Linux, or with a record that is a link,
// the run is stock and nothing is said.
func TestActivateLeavesOtherRunsStock(t *testing.T) {
	stateDir, _ := runtimeFixture(t)
	cases := map[string]func() Activation{
		"no record": func() Activation {
			return Activate(t.TempDir(), testDeployment, PlatformDarwinARM64, noEnv)
		},
		"another deployment": func() Activation {
			return Activate(stateDir, "https://other.example", PlatformDarwinARM64, noEnv)
		},
		"linux/arm64": func() Activation { return Activate(stateDir, testDeployment, PlatformLinuxARM64, noEnv) },
		"linux/amd64": func() Activation { return Activate(stateDir, testDeployment, PlatformLinuxAMD64, noEnv) },
		"a record that is a link": func() Activation {
			linked := t.TempDir()
			if err := os.Mkdir(filepath.Join(linked, "host"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(stateDir, "host", "introspection-runtime.json"),
				filepath.Join(linked, "host", "introspection-runtime.json")); err != nil {
				t.Fatal(err)
			}
			return Activate(linked, testDeployment, PlatformDarwinARM64, noEnv)
		},
		"a record that is not JSON": func() Activation {
			bad := t.TempDir()
			if err := os.Mkdir(filepath.Join(bad, "host"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bad, "host", "introspection-runtime.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			return Activate(bad, testDeployment, PlatformDarwinARM64, noEnv)
		},
	}
	for name, act := range cases {
		t.Run(name, func(t *testing.T) {
			if got := act(); got.Env != nil || got.Notice != "" || got.Runtime != "" {
				t.Fatalf("got %+v, want a stock run and nothing said", got)
			}
		})
	}
}

// A setting the person made is not overridden: the run goes their way, and
// one line says it is not introspected and which setting is why.
func TestActivateDoesNotOverrideThePersonsSettings(t *testing.T) {
	stateDir, _ := runtimeFixture(t)
	for k, v := range map[string]string{
		"BRIG_RUNTIME":     "nerdctl",
		"BRIG_RUNTIME_BIN": "/opt/homebrew/bin/hull",
		"BRIG_HYPERVISOR":  "vz",
		"BRIG_BOOT_ASSETS": "/Users/u/my-kernel",
		"HULL_BOOT_ASSETS": "/Users/u/my-kernel",
		"BRIG_VERIFY":      "require",
	} {
		t.Run(k, func(t *testing.T) {
			act := Activate(stateDir, testDeployment, PlatformDarwinARM64, envOf(map[string]string{k: v}))
			if act.Env != nil || act.Runtime != "" {
				t.Fatalf("the run was pointed at the package over %s=%s: %+v", k, v, act)
			}
			if !strings.HasPrefix(act.Notice, "brig: this run is not introspected: "+k+" is "+v) || strings.Contains(act.Notice, "\n") {
				t.Fatalf("notice %q, want one line naming %s", act.Notice, k)
			}
		})
	}
}

// The hypervisor and the verify mode are read as the core reads them, the
// agent's BRIG_<AGENT>_<KEY> before BRIG_<KEY>. Without that, a vz agent
// would get HULL_INTROSPECT, and an agent under require would refuse to boot
// the package's guest.
func TestActivateReadsTheAgentsOwnSettings(t *testing.T) {
	stateDir, _ := runtimeFixture(t)
	for name, c := range map[string]struct {
		env    map[string]string
		agents []string
		want   string // the setting the notice names, "" when the run is introspected
	}{
		"the agent's hypervisor":                {map[string]string{"BRIG_CLAUDE_HYPERVISOR": "vz"}, []string{"claude"}, "BRIG_CLAUDE_HYPERVISOR is vz"},
		"a dashed agent's verify":               {map[string]string{"BRIG_CLAUDE_CODE_VERIFY": "require"}, []string{"claude-code"}, "BRIG_CLAUDE_CODE_VERIFY is require"},
		"require in another case":               {map[string]string{"BRIG_VERIFY": " Require"}, []string{"claude"}, "BRIG_VERIFY is Require,"},
		"strict, the other spelling of require": {map[string]string{"BRIG_VERIFY": "strict"}, []string{"claude"}, "BRIG_VERIFY is strict,"},
		"a verify value that is not a mode":     {map[string]string{"BRIG_VERIFY": "sometimes"}, []string{"claude"}, ""},
		"the agent's hvi beats a global vz":     {map[string]string{"BRIG_CLAUDE_HYPERVISOR": "hvi", "BRIG_HYPERVISOR": "vz"}, []string{"claude"}, ""},
		"another agent's hypervisor":            {map[string]string{"BRIG_CODEX_HYPERVISOR": "vz"}, []string{"claude"}, ""},
		"warn":                                  {map[string]string{"BRIG_VERIFY": "warn"}, []string{"claude"}, ""},
		"no agent named reads the global alone": {map[string]string{"BRIG_CLAUDE_HYPERVISOR": "vz"}, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			act := Activate(stateDir, testDeployment, PlatformDarwinARM64, envOf(c.env), c.agents...)
			if c.want == "" {
				if act.Env == nil || act.Notice != "" {
					t.Fatalf("not introspected: %+v", act)
				}
				return
			}
			if act.Env != nil || act.Runtime != "" {
				t.Fatalf("the run was pointed at the package: %+v", act)
			}
			if !strings.HasPrefix(act.Notice, "brig: this run is not introspected: "+c.want) {
				t.Fatalf("notice %q, want it to name %q", act.Notice, c.want)
			}
		})
	}
}

// A package that is not all there does not stop the run: it boots on the
// stock runtime, and one line says it is not introspected and how to put the
// package back.
func TestActivateWithABrokenPackageRunsStockAndSaysSo(t *testing.T) {
	cases := map[string]func(t *testing.T, prefix string){
		"the marker is gone": func(t *testing.T, p string) { mustRemove(t, filepath.Join(p, ".brig-introspection")) },
		"no hull":            func(t *testing.T, p string) { mustRemove(t, filepath.Join(p, "libexec/hull")) },
		"hull not executable": func(t *testing.T, p string) {
			if err := os.Chmod(filepath.Join(p, "libexec/hull"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"hull a link": func(t *testing.T, p string) {
			other := filepath.Join(t.TempDir(), "hull")
			if err := os.WriteFile(other, []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
			mustRemove(t, filepath.Join(p, "libexec/hull"))
			if err := os.Symlink(other, filepath.Join(p, "libexec/hull")); err != nil {
				t.Fatal(err)
			}
		},
		"no sidecar":         func(t *testing.T, p string) { mustRemove(t, filepath.Join(p, "libexec/sidecar")) },
		"no guest vmlinux":   func(t *testing.T, p string) { mustRemove(t, filepath.Join(p, "data/kernel/vmlinux")) },
		"no boot assets":     func(t *testing.T, p string) { mustRemove(t, filepath.Join(p, "data/boot")) },
		"no capture dir":     func(t *testing.T, p string) { mustRemove(t, filepath.Join(p, "state/introspect")) },
		"the prefix is gone": func(t *testing.T, p string) { _ = os.RemoveAll(p) },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			stateDir, prefix := runtimeFixture(t)
			breakIt(t, prefix)
			act := Activate(stateDir, testDeployment, PlatformDarwinARM64, noEnv)
			if act.Env != nil || act.Runtime != "" {
				t.Fatalf("a broken package was used: %+v", act)
			}
			if !strings.HasPrefix(act.Notice, "brig: this run is not introspected and boots on the stock runtime: ") ||
				!strings.Contains(act.Notice, "brig host introspection enable installs it again") || strings.Contains(act.Notice, "\n") {
				t.Fatalf("notice %q", act.Notice)
			}
		})
	}
}

func mustRemove(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}

// Enable records the package for the deployment, so its runs are
// introspected; Disable removes the record, and runs are stock again. On
// Linux nothing is recorded.
func TestEnableAndDisableTurnTheMacRuntimeOnAndOff(t *testing.T) {
	fx, prefix, _ := newMacEnableFixture(t)
	fx.deps.RuntimePrefix = prefix
	if _, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok"); err != nil {
		t.Fatal(err)
	}
	r, ok := ReadRuntimeRecord(fx.deps.StateDir)
	if !ok || r.Deployment != fx.rec.Deployment || r.Prefix != prefix || r.Platform != PlatformDarwinARM64 {
		t.Fatalf("record %+v, %v", r, ok)
	}
	fi, err := os.Lstat(filepath.Join(fx.deps.StateDir, "host", "introspection-runtime.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record file: %v, %v", err, fi.Mode())
	}
	if act := Activate(fx.deps.StateDir, fx.rec.Deployment, PlatformDarwinARM64, noEnv); act.Runtime != prefix+"/libexec/hull" {
		t.Fatalf("after enable: %+v", act)
	}
	if err := Disable(context.Background(), fx.deps, fx.rec, "tok"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadRuntimeRecord(fx.deps.StateDir); ok {
		t.Fatal("the record is still there after disable")
	}
	if act := Activate(fx.deps.StateDir, fx.rec.Deployment, PlatformDarwinARM64, noEnv); act.Env != nil || act.Notice != "" {
		t.Fatalf("after disable: %+v", act)
	}

	// Disable for another deployment leaves this one's record.
	writeTestRuntimeRecord(t, fx.deps.StateDir, RuntimeRecord{Deployment: "https://other.example", Prefix: prefix})
	if err := Disable(context.Background(), fx.deps, fx.rec, "tok"); err != nil {
		t.Fatal(err)
	}
	if r, ok := ReadRuntimeRecord(fx.deps.StateDir); !ok || r.Deployment != "https://other.example" {
		t.Fatalf("another deployment's record: %+v, %v", r, ok)
	}

	linux := newEnableFixture(t)
	if _, err := Enable(context.Background(), linux.deps, linux.rec, grantingLease(linux), "tok"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadRuntimeRecord(linux.deps.StateDir); ok {
		t.Fatal("a Linux enable recorded a runtime")
	}
}
