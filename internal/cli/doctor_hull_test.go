package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// doctorHull points doctor at the real hull adapter over a stub whose
// --version prints line, or fails when line is empty. The stub lives at bin,
// which may be inside a Homebrew-shaped tree.
func doctorHull(t *testing.T, bin, line string) {
	t.Helper()
	answer := "echo '" + line + "'"
	if line == "" {
		answer = "echo 'hull: killed' >&2; exit 1"
	}
	script := "#!/bin/sh\n[ \"$1\" = --version ] && { " + answer + "; exit 0; }\nexit 0\n"
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	swap(t, &detectRuntime, runtime.Detect)
}

// The doctor of #791 said ok to hull 0.2.0, and the run then failed. The
// runtime row fails now, names both versions, gives the fix, and gates the
// exit status with the run's own code, 4.
func TestDoctorFailsAHullOlderThanBrigNeeds(t *testing.T) {
	healthyHost(t)
	bin := filepath.Join(t.TempDir(), "hull")
	doctorHull(t, bin, "hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)")

	checks := runDoctor(nil, nil)

	rt := findCheck(t, checks, "runtime")
	if rt.State != stateFail {
		t.Fatalf("the runtime row is %q %q, want !!", rt.State, rt.Finding)
	}
	for _, want := range []string{"0.2.0", runtime.MinHullVersion, bin} {
		if !strings.Contains(rt.Finding, want) {
			t.Errorf("the runtime row %q does not name %q", rt.Finding, want)
		}
	}
	if rt.Fix != "install hull "+runtime.MinHullVersion+" or later" {
		t.Errorf("the fix is %q", rt.Fix)
	}
	if got := exitCode(doctorExit(checks)); got != 4 {
		t.Errorf("doctor exits %d on hull 0.2.0, want 4", got)
	}
}

// A hull from the Homebrew cask is fixed by upgrading that cask, which is
// what the issue's reporter did by hand.
func TestDoctorTellsAHomebrewHullToUpgradeItsCask(t *testing.T) {
	healthyHost(t)
	prefix := t.TempDir()
	real := filepath.Join(prefix, "Caskroom", "hull", "0.2.0", "hull")
	doctorHull(t, real, "hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)")
	link := filepath.Join(prefix, "bin", "hull")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME_BIN", link)

	rt := findCheck(t, runDoctor(nil, nil), "runtime")
	if rt.State != stateFail || rt.Fix != "run `brew upgrade --cask hull`" {
		t.Errorf("the runtime row is %q %q, fix %q; want !! and the cask upgrade", rt.State, rt.Finding, rt.Fix)
	}
}

// A hull whose version cannot be read is reported as such, not as ok. It
// leaves the exit status alone, as the run does not refuse it.
func TestDoctorReportsAHullWhoseVersionCannotBeRead(t *testing.T) {
	healthyHost(t)
	bin := filepath.Join(t.TempDir(), "hull")
	doctorHull(t, bin, "")

	checks := runDoctor(nil, nil)

	rt := findCheck(t, checks, "runtime")
	if rt.State != stateFail || !strings.Contains(rt.Finding, "did not say which version it is") {
		t.Errorf("the runtime row is %q %q, want !! saying the version was not read", rt.State, rt.Finding)
	}
	if !strings.Contains(rt.Fix, runtime.MinHullVersion) {
		t.Errorf("the fix %q does not name the hull this brig needs", rt.Fix)
	}
	if err := doctorExit(checks); err != nil {
		t.Errorf("doctor gated its exit status on a version it could not read: %v", err)
	}
}

// The minimum, a newer release and a development build pass, with the
// version the hull printed.
func TestDoctorPassesAHullAtOrPastTheMinimum(t *testing.T) {
	for line, want := range map[string]string{
		"hull v" + runtime.MinHullVersion + " (4f5b4cb, 2026-12-03, go1.26.11, darwin/arm64)": "hull " + runtime.MinHullVersion + " at ",
		"hull v0.3.3 (659701f, 2026-12-09, go1.26.11, darwin/arm64)":                          "hull 0.3.3 at ",
		"hull dev (go1.26.11, darwin/arm64)":                                                  "hull dev (go1.26.11, darwin/arm64) at ",
	} {
		t.Run(want, func(t *testing.T) {
			healthyHost(t)
			doctorHull(t, filepath.Join(t.TempDir(), "hull"), line)
			checks := runDoctor(nil, nil)
			rt := findCheck(t, checks, "runtime")
			if rt.State != statePass || !strings.HasPrefix(rt.Finding, want) {
				t.Errorf("the runtime row is %q %q, want ok starting %q", rt.State, rt.Finding, want)
			}
			if err := doctorExit(checks); err != nil {
				t.Errorf("doctor exits with %v", err)
			}
		})
	}
}

// A hull whose version did not read is still the hull a run drives, most
// often a new one in the macOS security scan after an upgrade. The rows after
// the runtime row are checked against it, as they were before the version was
// checked, rather than all reading "not reached" while the upgrade is being
// diagnosed. A hull too old leaves them not reached: the run refuses it, so
// there is nothing for them to ask.
func TestDoctorStillChecksAHullWhoseVersionCannotBeRead(t *testing.T) {
	rows := []string{"boot", "rootfs"}
	t.Run("unreadable", func(t *testing.T) {
		healthyHost(t)
		doctorHull(t, filepath.Join(t.TempDir(), "hull"), "")
		checks := runDoctor(nil, nil)
		if rt := findCheck(t, checks, "runtime"); rt.State != stateFail {
			t.Fatalf("the runtime row is %q %q, want !!", rt.State, rt.Finding)
		}
		for _, name := range rows {
			if c := findCheck(t, checks, name); c.State != statePass {
				t.Errorf("the %s row is %q %q, want it checked against the hull and ok", name, c.State, c.Finding)
			}
		}
		if err := doctorExit(checks); err != nil {
			t.Errorf("doctor gated its exit status on a version it could not read: %v", err)
		}
	})
	t.Run("too old", func(t *testing.T) {
		healthyHost(t)
		doctorHull(t, filepath.Join(t.TempDir(), "hull"), "hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)")
		checks := runDoctor(nil, nil)
		for _, name := range rows {
			if c := findCheck(t, checks, name); c != notReached(name) {
				t.Errorf("the %s row is %q %q, want not reached under a hull the run refuses", name, c.State, c.Finding)
			}
		}
	})
}
