package runtime

import (
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

// versionHull writes a hull stand-in at bin whose --version prints line, or
// exits 1 when line is empty, and that logs every invocation to the file it
// returns.
func versionHull(t *testing.T, bin, line string) (log string) {
	t.Helper()
	if goruntime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	log = bin + ".log"
	answer := "echo '" + line + "'"
	if line == "" {
		answer = "exit 1"
	}
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\n" +
		"[ \"$1\" = --version ] && { " + answer + "; exit 0; }\nexit 0\n"
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return log
}

// The hull of #791 reported 0.2.0, which boots ghcr.io/nofireai/hull-assets
// and starts the guest through an init brig's bundle no longer has. It is
// refused as a broken runtime, exit 4, in words that name the version it
// reported, the one this brig needs, and what to install.
func TestAHullOlderThanTheMinimumIsRefused(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	versionHull(t, bin, "hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)")
	rt, err := newHullFor(bin, "darwin")
	if err != nil {
		t.Fatal(err)
	}

	err = CheckHull(rt)

	var old *HullTooOldError
	if !errors.As(err, &old) {
		t.Fatalf("hull 0.2.0 was not refused: %v", err)
	}
	if !errors.Is(err, ErrBadRuntime) {
		t.Errorf("the refusal is not ErrBadRuntime, so it would not exit 4: %v", err)
	}
	for _, want := range []string{bin, "is 0.2.0", "needs hull " + MinHullVersion + " or later",
		"Install hull " + MinHullVersion + " or later, then run brig again"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "brew") {
		t.Errorf("a hull that did not come from Homebrew was told to use brew: %v", err)
	}
}

// A hull from a Homebrew cask is upgraded with that cask. Upgrading the brig
// cask is what left it behind, so the remedy names the hull cask, and a
// channel's cask by its own name.
func TestAHomebrewHullIsToldToUpgradeItsCask(t *testing.T) {
	for _, cask := range []string{"hull", "hull@main"} {
		t.Run(cask, func(t *testing.T) {
			prefix := t.TempDir()
			real := filepath.Join(prefix, "Caskroom", cask, "0.2.0", "hull")
			versionHull(t, real, "hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)")
			link := filepath.Join(prefix, "bin", "hull")
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			rt, err := newHullFor(link, "darwin")
			if err != nil {
				t.Fatal(err)
			}

			err = CheckHull(rt)

			want := "Run `brew upgrade --cask " + cask + "`, then run brig again"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("the refusal does not say %q: %v", want, err)
			}
			if !strings.Contains(err.Error(), link) {
				t.Errorf("the refusal names another path than the hull brig runs, %s: %v", link, err)
			}
		})
	}
}

// The minimum itself, a newer release, and a build that names no release are
// let through. A hull whose version cannot be read is let through as well: the
// first run of a new hull can wait on the macOS security scan past the
// deadline, and doctor reports it instead.
func TestAHullAtOrPastTheMinimumIsNotRefused(t *testing.T) {
	for name, line := range map[string]string{
		"the minimum":                   "hull v" + MinHullVersion + " (4f5b4cb, 2026-12-03, go1.26.11, darwin/arm64)",
		"a newer release":               "hull v0.3.3 (659701f, 2026-12-09, go1.26.11, darwin/arm64)",
		"a development build":           "hull dev (go1.26.11, darwin/arm64)",
		"an untagged pseudo-version":    "hull v0.0.0-20261209103855-659701f2a4df (659701f, 2026-12-09, go1.26.11, darwin/arm64)",
		"a version that cannot be read": "",
	} {
		t.Run(name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "hull")
			versionHull(t, bin, line)
			rt, err := newHullFor(bin, "darwin")
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckHull(rt); err != nil {
				t.Errorf("CheckHull = %v, want nil", err)
			}
		})
	}
}

// doctor tells a hull whose version cannot be read from one that said it, and
// a runtime that is not hull from both.
func TestHullVersionSaysWhetherTheVersionWasRead(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	versionHull(t, bin, "")
	rt, err := newHullFor(bin, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := HullVersion(rt); !ok || err == nil {
		t.Errorf("HullVersion of a hull whose --version failed = ok %v, err %v; want a hull and an error", ok, err)
	}
	other := kindOnly{kind: "other"}
	if _, ok, _ := HullVersion(other); ok {
		t.Error("a runtime that is not hull was taken for a hull")
	}
	if err := CheckHull(other); err != nil {
		t.Errorf("a runtime that is not hull was held to hull's minimum: %v", err)
	}
}

// hull on Linux is held to the same minimum when brig drives it: 0.3.0 moved
// its container boot to /init there too.
func TestALinuxHullOlderThanTheMinimumIsRefused(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	versionHull(t, bin, "hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, linux/amd64)")
	rt, err := newHullFor(bin, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if !IsLinuxHull(rt) {
		t.Fatal("the stand-in was not driven as hull on Linux")
	}
	var old *HullTooOldError
	if err := CheckHull(rt); !errors.As(err, &old) || old.Have != "0.2.0" {
		t.Errorf("hull 0.2.0 on Linux: CheckHull = %v, want the refusal", err)
	}
}

// The check reads the version the run reads for PinsDigest anyway. A run asks
// hull once, however many of them ask.
func TestCheckHullAsksTheVersionOnce(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	log := versionHull(t, bin, "hull v0.3.3 (659701f, 2026-12-09, go1.26.11, darwin/arm64)")
	rt, err := newHullFor(bin, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := CheckHull(rt); err != nil {
			t.Fatal(err)
		}
	}
	rt.(*hull).PinsDigest()
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "--version"); n != 1 {
		t.Errorf("hull was asked --version %d times, want 1:\n%s", n, b)
	}
}

// How a version line compares with the minimum. A release before it is
// below; the minimum's own prereleases are below it; a build after a release
// counts as that release; a build that names no release is never below.
func TestHullBelowMinimum(t *testing.T) {
	if MinHullVersion != "0.3.0" {
		t.Skip("the table is written for a minimum of 0.3.0")
	}
	cases := []struct {
		out   string
		below bool
	}{
		{"hull v0.2.0 (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)", true},
		{"hull version 0.1.0-rc28", true},
		{"hull v0.1.0 (7e50ac3, 2026-10-30, go1.26.8, darwin/arm64)", true},
		{"hull v0.3.0-rc1 (aaaaaaa, 2026-12-01, go1.26.11, darwin/arm64)", true},
		{"hull v0.2.0-main.20261125093000.abc1234 (abc1234, 2026-11-25, go1.26.9, darwin/arm64)", true},
		{"hull v0.2.1-0.20261125093000-abc1234abc12 (abc1234, 2026-11-25, go1.26.9, darwin/arm64)", true},
		{"hull v0.2.0+dirty (6c0d1d4, 2026-11-19, go1.26.9, darwin/arm64)", true},
		{"hull v0.3.0 (4f5b4cb, 2026-12-03, go1.26.11, darwin/arm64)", false},
		{"hull v0.3.3 (659701f, 2026-12-09, go1.26.11, darwin/arm64)", false},
		{"hull v1.0.0 (aaaaaaa, 2027-01-01, go1.27.0, darwin/arm64)", false},
		{"hull v0.3.0-main.20261206173416.bc7d873 (bc7d873, 2026-12-06, go1.26.11, darwin/arm64)", false},
		{"hull v0.3.2-experimental.20261209103855.659701f (659701f, 2026-12-09, go1.26.11, darwin/arm64)", false},
		{"hull v0.3.3-0.20261209103855-659701f2a4df (659701f, 2026-12-09, go1.26.11, darwin/arm64)", false},
		{"hull v0.3.2+dirty (a2312ae, 2026-12-06, go1.26.11, darwin/arm64)", false},
		{"hull dev (go1.26.11, darwin/arm64)", false},
		{"hull v0.0.0-20261209103855-659701f2a4df (659701f, 2026-12-09, go1.26.11, darwin/arm64)", false},
		{"hull v0.0.0-main.20261209103855.659701f (659701f, 2026-12-09, go1.26.11, darwin/arm64)", false},
		{"hull version 0.0.0-test", false},
		{"", false},
	}
	for _, c := range cases {
		if _, below := hullBelowMinimum(c.out); below != c.below {
			t.Errorf("hullBelowMinimum(%q) = %v, want %v", c.out, below, c.below)
		}
	}
}

// The refusal to hand brig's bundle to a hull that boots another repository is
// a broken runtime too, so a run that reaches it inside the boot-asset checks
// exits 4 and not 5, the code #791's run exited with.
func TestAHullBundleRefusalIsABrokenRuntime(t *testing.T) {
	err := &HullBundleError{Bin: "/opt/homebrew/bin/hull",
		Have: "ghcr.io/nofireai/hull-assets:darwin-arm64", Want: pinnedRef}
	if !errors.Is(err, ErrBadRuntime) {
		t.Errorf("the bundle refusal is not ErrBadRuntime: %v", err)
	}
}
