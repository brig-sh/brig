package runtime

import (
	goruntime "runtime"
	"strings"
	"testing"
	"time"
)

func TestRunArgsPassesTheHostname(t *testing.T) {
	got := argv(t, RunSpec{Name: "s", Image: "img", Hostname: "claude-code-refactor-1a2b3c4d"}, "vz", "shared", "", "")
	if !strings.Contains(got, "--hostname claude-code-refactor-1a2b3c4d") {
		t.Errorf("hostname not passed: %s", got)
	}
	if got := argv(t, RunSpec{Name: "s", Image: "img"}, "vz", "shared", "", ""); strings.Contains(got, "--hostname") {
		t.Errorf("an unset hostname reached the command line: %s", got)
	}
}

func TestLinuxRunArgsPassesTheHostname(t *testing.T) {
	spec := linuxBootSpec()
	spec.Hostname = "claude-code-refactor-1a2b3c4d"
	args, _, err := linuxRunArgs(spec, testGatewaySock, testGatewayCIDR, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); !strings.Contains(got, "--hostname claude-code-refactor-1a2b3c4d") {
		t.Errorf("hostname not passed: %s", got)
	}
}

func TestNerdctlPassesTheHostname(t *testing.T) {
	n := &nerdctl{bin: "nerdctl"}
	args, _, err := n.runArgs(RunSpec{Name: "s", Image: "i", Hostname: "claude-code-refactor-1a2b3c4d"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); !strings.Contains(got, "--hostname claude-code-refactor-1a2b3c4d") {
		t.Errorf("args = %s", got)
	}
}

// An older hull refuses --hostname as an unknown flag, which would fail every
// run, so brig passes it only to a hull that reports run.hostname in its
// version --json. A hull that reports no run section, or reports it false,
// is not handed the flag.
func TestTakesHostnameReadsTheReport(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	for _, tc := range []struct {
		name, version string
		want          bool
	}{
		{"reports it", `{"version": "v0.2.1", "capabilities": {"run": {"hostname": true}}}`, true},
		{"reports it false", `{"version": "v0.2.1", "capabilities": {"run": {"hostname": false}}}`, false},
		{"no run section", `{"version": "v0.2.0", "capabilities": {"gateway": {"divert": true}}}`, false},
		{"no capabilities", `{"version": "v0.1.0"}`, false},
	} {
		bin, log := reportHull(t, tc.version, 0, "")
		h := &hull{bin: bin}
		if got := h.takesHostname(); got != tc.want {
			t.Errorf("%s: takesHostname = %v, want %v", tc.name, got, tc.want)
		}
		if got := calls(t, log, "run"); len(got) != 0 {
			t.Errorf("%s: asking started a run: %v", tc.name, got)
		}
	}
}

func TestNerdctlOmitsAnUnsetHostname(t *testing.T) {
	n := &nerdctl{bin: "nerdctl"}
	args, _, err := n.runArgs(RunSpec{Name: "s", Image: "i"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); strings.Contains(got, "--hostname") {
		t.Errorf("an unset hostname reached the command line: %s", got)
	}
}

// Every run on hull asks for the run report, so a hull whose version --json
// hangs must cost a run the short wait, not the gateway probe's.
func TestTakesHostnameDoesNotWaitOutAHungHull(t *testing.T) {
	if runReportTimeout > versionTimeout {
		t.Errorf("runReportTimeout is %s, longer than the version wait %s", runReportTimeout, versionTimeout)
	}
	old := runReportTimeout
	runReportTimeout = 200 * time.Millisecond
	t.Cleanup(func() { runReportTimeout = old })
	h := &hull{bin: hangingHull(t)}
	start := time.Now()
	if h.takesHostname() {
		t.Error("a hull that never answered was reported to take --hostname")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("takesHostname took %s against a hung hull", elapsed)
	}
}
