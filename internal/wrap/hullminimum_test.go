package wrap

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// versionedHull loads the plan profile through the real hull adapter over a
// stub whose --version prints version, built for darwin, and which otherwise
// holds no sandbox and logs every invocation. It returns the config and the
// log.
func versionedHull(t *testing.T, version string) (*Config, string) {
	t.Helper()
	isolateState(t)
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "hull"), filepath.Join(dir, "argv.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\ncase \"$1\" in\n" +
		"  --version) echo 'hull v" + version + " (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)' ;;\n" +
		"  inspect) echo \"instance not found: $2\" >&2; exit 1 ;;\nesac\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	rt, err := runtime.Detect()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(testProfile(t, planProfile), Options{Workspace: t.TempDir()}, rt)
	if err != nil {
		t.Fatal(err)
	}
	c.Out, c.Err, c.Progress = io.Discard, io.Discard, io.Discard
	c.MacOSVersion = func() string { return "15.4" }
	return c, log
}

// The run of #791: hull 0.2.0 after an upgrade of brig alone. The run is
// refused before it prepares, verifies or fetches anything, as a broken
// runtime (exit 4) rather than a refused verification (exit 5), and the plan
// says the same sentence.
func TestAHullOlderThanBrigNeedsRefusesTheRunFirst(t *testing.T) {
	c, log := versionedHull(t, "0.2.0")

	err := c.EnsureRunning(creds.Set{})

	var old *runtime.HullTooOldError
	if !errors.As(err, &old) {
		t.Fatalf("the run on hull 0.2.0 was not refused for its version: %v", err)
	}
	if !errors.Is(err, runtime.ErrBadRuntime) {
		t.Errorf("the refusal is not a broken runtime, so it does not exit 4: %v", err)
	}
	var vr *VerifyRefusedError
	if errors.As(err, &vr) {
		t.Errorf("the refusal is a refused verification, which exits 5: %v", err)
	}
	for _, want := range []string{"is 0.2.0", "needs hull " + runtime.MinHullVersion + " or later"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	b, rerr := os.ReadFile(log)
	if rerr != nil {
		t.Fatal(rerr)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		verb, _, _ := strings.Cut(line, " ")
		switch verb {
		case "run", "assets", "pull", "network-gateway":
			t.Errorf("the refused hull was asked to %q", line)
		}
	}
	if _, serr := os.Stat(c.Workspace); serr == nil {
		if entries, _ := os.ReadDir(c.Workspace); len(entries) != 0 {
			t.Errorf("the refused run prepared the workspace: %v", entries)
		}
	}

	d := c.Plan()
	if d.Refused == nil || d.Refused.Reason != err.Error() {
		t.Errorf("the plan says %+v and the run says %v", d.Refused, err)
	}
}

// The minimum itself and a newer release get past the check, in the run and
// in the plan.
func TestAHullAtTheMinimumIsNotRefused(t *testing.T) {
	for _, v := range []string{runtime.MinHullVersion, "0.3.3"} {
		t.Run(v, func(t *testing.T) {
			c, _ := versionedHull(t, v)
			if err := c.backendRefusal(c.hypervisor()); err != nil {
				t.Errorf("hull %s was refused: %v", v, err)
			}
			if d := c.Plan(); d.Refused != nil {
				t.Errorf("the plan refuses hull %s: %s", v, d.Refused.Reason)
			}
		})
	}
}
