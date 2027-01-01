package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// reportHull writes a stand-in for hull that answers `version --json` with
// versionOut and exit status versionExit, answers `network-gateway --help`
// with help, and refuses a link-local divert the way an old hull does. Every
// call is written to the log it returns, one line of arguments each.
func reportHull(t *testing.T, versionOut string, versionExit int, help string) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "hull"), filepath.Join(dir, "argv")
	script := "#!/bin/sh\n" +
		"echo \"$* suppress=${HULL_TELEMETRY_SUPPRESS-unset}\" >> '" + log + "'\n" +
		"case \"$1\" in\n" +
		"version)\ncat <<'EOF'\n" + versionOut + "\nEOF\nexit " + itoa(versionExit) + " ;;\n" +
		"network-gateway)\n" +
		"  case \" $* \" in *' --help '*)\ncat <<'EOF'\n" + help + "\nEOF\n  exit 0 ;; esac\n" +
		"  echo 'a divert of a link-local address is refused' >&2; exit 1 ;;\n" +
		"esac\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	return string(rune('0' + n))
}

// calls returns the lines of log that start with verb.
func calls(t *testing.T, log, verb string) []string {
	t.Helper()
	blob, err := os.ReadFile(log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(blob), "\n") {
		if strings.HasPrefix(line, verb) {
			out = append(out, line)
		}
	}
	return out
}

const (
	helpWithFlags = "   --egress-default string   verdict\n   --divert host:port=socket   divert"
	helpWithout   = "   --socket string   control socket path"
)

// A hull that reports what its gateway can do is believed, and the gateway
// is never started to find out. The stand-in's help says the opposite of its
// report, so an answer taken from a probe would fail here.
func TestAHullWithAReportIsAskedNoProbe(t *testing.T) {
	bin, log := reportHull(t, `{"version": "v0.2.0", "capabilities": {"gateway":
		{"api": true, "egressDefault": true, "divert": true, "divertLinkLocal": true, "later": true}}}`, 0, helpWithout)
	for name, ask := range map[string]func(string) error{
		"gatewayEnforces": gatewayEnforces, "gatewayDiverts": gatewayDiverts, "probeLinkLocal": probeLinkLocal,
	} {
		if err := ask(bin); err != nil {
			t.Errorf("%s refused a hull whose report says it can: %v", name, err)
		}
	}
	if got := calls(t, log, "network-gateway"); len(got) != 0 {
		t.Errorf("a hull with a report was probed: %q", got)
	}
	if got := calls(t, log, "version"); len(got) != 1 {
		t.Errorf("the report was asked for %d times, want once per binary: %q", len(got), got)
	}
}

// What the report says the gateway cannot do is refused as cannot enforce,
// with no second opinion from a probe. A key the report lacks is one the
// gateway cannot do: hull only adds keys.
func TestAReportThatSaysNoIsARefusal(t *testing.T) {
	for name, doc := range map[string]string{
		"false":   `{"version": "v0.2.0", "capabilities": {"gateway": {"egressDefault": false, "divert": false, "divertLinkLocal": false}}}`,
		"missing": `{"version": "v0.2.0", "capabilities": {"gateway": {"api": true}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			bin, log := reportHull(t, doc, 0, helpWithFlags)
			for q, ask := range map[string]func(string) error{
				"gatewayEnforces": gatewayEnforces, "gatewayDiverts": gatewayDiverts, "probeLinkLocal": probeLinkLocal,
			} {
				var ce *CapabilityError
				if err := ask(bin); !errors.As(err, &ce) || ce.State != CannotEnforce {
					t.Errorf("%s = %v, want cannot enforce", q, err)
				}
			}
			if got := calls(t, log, "network-gateway"); len(got) != 0 {
				t.Errorf("a hull whose report said no was probed: %q", got)
			}
		})
	}
}

// A hull with no report is asked as before. hull printed the version
// document with no capabilities before it had a report, so that shape, a
// document with no gateway in it, a failing command and output that is not
// the document all go to the probes, and the probes' answers stand.
func TestAHullWithNoReportIsProbed(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		exit int
	}{
		"the document before the report": {`{"version": "v0.1.0", "os": "darwin"}`, 0},
		"capabilities with no gateway":   {`{"version": "v0.2.0", "capabilities": {}}`, 0},
		"a command that fails":           {`{"version": "v0.2.0", "capabilities": {"gateway": {"egressDefault": true}}}`, 2},
		"help text":                      {"USAGE: hull [command]", 0},
		"another JSON document":          {`{"capabilities": {"gateway": {"egressDefault": true, "divert": true}}}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			bin, log := reportHull(t, c.out, c.exit, helpWithFlags)
			if err := gatewayEnforces(bin); err != nil {
				t.Errorf("gatewayEnforces refused a hull whose help lists the flag: %v", err)
			}
			if err := gatewayDiverts(bin); err != nil {
				t.Errorf("gatewayDiverts refused a hull whose help lists the flag: %v", err)
			}
			var ce *CapabilityError
			if err := probeLinkLocal(bin); !errors.As(err, &ce) || ce.State != CannotEnforce {
				t.Errorf("probeLinkLocal = %v, want the probe's cannot enforce", err)
			}
			if got := calls(t, log, "network-gateway"); len(got) != 3 {
				t.Errorf("want the three probes, got %q", got)
			}
			if _, ok := gatewayReportOf(bin); ok {
				t.Error("a hull with no report was read as having one")
			}
		})
	}

	old, log := reportHull(t, `{"version": "v0.1.0"}`, 0, helpWithout)
	var ce *CapabilityError
	if err := gatewayEnforces(old); !errors.As(err, &ce) || ce.State != CannotEnforce {
		t.Errorf("gatewayEnforces = %v, want the probe's cannot enforce", err)
	}
	if got := calls(t, log, "network-gateway --help"); len(got) != 1 {
		t.Errorf("an old hull was not probed: %q", got)
	}
}

// An answer brig could not read is not kept. A hull that fails once, under
// load say, is asked again, and is not probed for the rest of the process.
func TestAnUnreadableReportIsAskedForAgain(t *testing.T) {
	bin, log := reportHull(t, "not json", 0, helpWithFlags)
	for range 2 {
		if _, ok := gatewayReportOf(bin); ok {
			t.Fatal("output that is not the document was read as a report")
		}
	}
	if got := calls(t, log, "version"); len(got) != 2 {
		t.Errorf("version was asked %d times, want twice", len(got))
	}
}

// brig doctor shows how the gateway is asked: by the report, or by probes
// for a hull that has none. A runtime brig starts no gateway for, hull on
// Linux among them, has no answer to show.
func TestGatewayAnswersSaysWhichWayAHullIsAsked(t *testing.T) {
	with, _ := reportHull(t, `{"version": "v0.2.0", "capabilities": {"gateway": {"egressDefault": true}}}`, 0, helpWithFlags)
	without, _ := reportHull(t, `{"version": "v0.1.0"}`, 0, helpWithFlags)
	for name, c := range map[string]struct {
		rt   Runtime
		want string
	}{
		"a hull with a report": {&hull{bin: with}, GatewayByReport},
		"a hull with none":     {&hull{bin: without}, GatewayByProbe},
		"hull on Linux":        {&hull{bin: with, linux: true}, ""},
		"no runtime":           {nil, ""},
	} {
		if got := GatewayAnswers(c.rt); got != c.want {
			t.Errorf("%s: GatewayAnswers = %q, want %q", name, got, c.want)
		}
	}
}

// The question and the probes are brig's plumbing, so hull is told to send
// no event of its own for any of them. A hull older than the report counts
// `version` as a command unless it is told not to.
func TestTheCapabilityQuestionsSendNoHullEvent(t *testing.T) {
	t.Setenv("HULL_TELEMETRY_SUPPRESS", "")
	for name, doc := range map[string]string{
		"a hull with a report": `{"version": "v0.2.0", "capabilities": {"gateway": {"egressDefault": true, "divert": true, "divertLinkLocal": true}}}`,
		"a hull with none":     `{"version": "v0.1.0"}`,
	} {
		bin, log := reportHull(t, doc, 0, helpWithFlags)
		_ = gatewayEnforces(bin)
		_ = gatewayDiverts(bin)
		_ = probeLinkLocal(bin)
		lines := calls(t, log, "")
		if len(lines) == 0 {
			t.Fatalf("%s was asked nothing", name)
		}
		for _, line := range lines {
			if line != "" && !strings.HasSuffix(line, "suppress=1") {
				t.Errorf("%s: hull was left free to count %q", name, line)
			}
		}
	}
}

// brig doctor gives the report the bound it gives --version. A hull that has
// wedged is no report, and the row does not wait a probe's half minute.
func TestGatewayAnswersDoesNotWaitAProbesBoundOnAWedgedHull(t *testing.T) {
	bin := scriptHull(t, "[ \"$1\" = version ] && exec sleep 60\nexit 0\n")
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Fatalf("the stub runtime did not run: %v: %s", err, out)
	}
	start := time.Now()
	got := GatewayAnswers(&hull{bin: bin})
	if took := time.Since(start); took > versionTimeout+10*time.Second {
		t.Errorf("GatewayAnswers took %s on a wedged hull, want about %s", took, versionTimeout)
	}
	if got != GatewayByProbe {
		t.Errorf("GatewayAnswers = %q for a hull that never answered", got)
	}
}

// A wrapper script for hull can leave a child holding the output pipe. The
// version question ends all the same, with what the script printed.
func TestVersionIsNotHeldByAChildOfHull(t *testing.T) {
	dir := t.TempDir()
	bin, pidFile := filepath.Join(dir, "hull"), filepath.Join(dir, "pid")
	script := "#!/bin/sh\necho 'hull version 0.1.0-rc40'\nsleep 30 &\necho $! > '" + pidFile + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: bin}
	began := time.Now()
	out := h.version()
	took := time.Since(began)
	blob, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(blob)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if h.versionErr != nil || strings.TrimSpace(out) != "hull version 0.1.0-rc40" {
		t.Errorf("version = %q, %v", out, h.versionErr)
	}
	if took > 10*time.Second {
		t.Errorf("the question took %v", took)
	}
}

// Only a hull that says so passes the signals on. One whose report cannot be read
// is an error, and an upgrade in place is seen, as nothing is kept.
func TestExecTTYSignals(t *testing.T) {
	for name, c := range map[string]struct {
		doc      string
		exit     int
		want, ok bool
	}{
		"the key is true":      {`{"version": "v0.3.4", "capabilities": {"exec": {"ttySignals": true}}}`, 0, true, true},
		"the key is false":     {`{"version": "v0.3.4", "capabilities": {"exec": {"ttySignals": false}}}`, 0, false, true},
		"another key":          {`{"version": "v0.3.4", "capabilities": {"exec": {"other": true}}}`, 0, false, true},
		"no exec section":      {`{"version": "v0.3.3", "capabilities": {"run": {"hostname": true}}}`, 0, false, true},
		"no capabilities":      {`{"version": "v0.1.0"}`, 0, false, true},
		"not the document":     {`hull v0.3.4`, 0, false, false},
		"a command that fails": {`{"version": "v0.3.4", "capabilities": {"exec": {"ttySignals": true}}}`, 1, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			bin, _ := reportHull(t, c.doc, c.exit, "")
			if got, err := ExecTTYSignals(bin); got != c.want || (err == nil) != c.ok {
				t.Errorf("ExecTTYSignals = %v, %v, want %v, read %v", got, err, c.want, c.ok)
			}
		})
	}
	old, _ := reportHull(t, `{"version": "v0.3.3"}`, 0, "")
	newer, _ := reportHull(t, `{"version": "v0.3.4", "capabilities": {"exec": {"ttySignals": true}}}`, 0, "")
	if got, _ := ExecTTYSignals(old); got {
		t.Error("the old hull says that it passes signals on")
	}
	if err := os.Rename(newer, old); err != nil {
		t.Fatal(err)
	}
	if got, err := ExecTTYSignals(old); !got {
		t.Errorf("after an upgrade in place it says no (%v)", err)
	}
}

// The keys are read from the report, and everything short of a true key reads
// as not supported.
func TestPauseAndCutSupportReadTheReport(t *testing.T) {
	both := `{"version": "v9.0.0", "capabilities": {"gateway": {"cut": true}, "pause": {"hvi": true}}}`
	for name, c := range map[string]struct {
		out        string
		exit       int
		pause, cut bool
	}{
		"reports both":             {out: both, pause: true, cut: true},
		"reports pause only":       {out: `{"version": "v9.0.0", "capabilities": {"pause": {"hvi": true}}}`, pause: true},
		"reports cut only":         {out: `{"version": "v9.0.0", "capabilities": {"gateway": {"cut": true}}}`, cut: true},
		"reports both false":       {out: `{"version": "v9.0.0", "capabilities": {"gateway": {"cut": false}, "pause": {"hvi": false}}}`},
		"an older report":          {out: `{"version": "v0.3.2", "capabilities": {"gateway": {"api": true, "egressDefault": true}, "run": {"hostname": true}}}`},
		"an empty pause section":   {out: `{"version": "v9.0.0", "capabilities": {"pause": {}}}`},
		"no capabilities":          {out: `{"version": "v0.1.0"}`},
		"a probe that fails":       {out: both, exit: 1},
		"output that is no report": {out: "hull: unknown command version"},
	} {
		t.Run(name, func(t *testing.T) {
			bin, _ := reportHull(t, c.out, c.exit, helpWithFlags)
			h := &hull{bin: bin}
			if got := SupportsPause(h); got != c.pause {
				t.Errorf("SupportsPause = %v, want %v", got, c.pause)
			}
			if got := SupportsNetworkCut(h); got != c.cut {
				t.Errorf("SupportsNetworkCut = %v, want %v", got, c.cut)
			}
		})
	}
}

// The host agent outlives an upgrade of hull in place. Each question has a hull
// of its own, and is the only one asked after the upgrade: any other would
// refresh the report for it.
func TestPauseAndCutSupportSeeAnUpgradeInPlace(t *testing.T) {
	supported := func(err error) bool {
		var u *UnsupportedError
		return !errors.As(err, &u)
	}
	for name, asks := range map[string]func(*hull) bool{
		"SupportsPause":      func(h *hull) bool { return SupportsPause(h) },
		"SupportsNetworkCut": func(h *hull) bool { return SupportsNetworkCut(h) },
		// The stub lists no sandbox, so neither is confirmed once it runs.
		"Pause":  func(h *hull) bool { return supported(h.Pause(context.Background(), "brig-a")) },
		"Resume": func(h *hull) bool { return supported(h.Resume(context.Background(), "brig-a")) },
		"NetworkCut": func(h *hull) bool {
			_, err := h.NetworkCut(context.Background(), "brig-a")
			return supported(err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("BRIG_STATE_DIR", t.TempDir())
			old, _ := reportHull(t, `{"version": "v0.3.3"}`, 0, "")
			newer, _ := reportHull(t, `{"version": "v9.0.0", "capabilities": {"gateway": {"cut": true}, "pause": {"hvi": true}}}`, 0, "")
			h := &hull{bin: old}
			if asks(h) {
				t.Fatal("the old hull was read as supporting it")
			}
			if err := os.Rename(newer, old); err != nil {
				t.Fatal(err)
			}
			if !asks(h) {
				t.Error("the upgraded hull is still read as it was before")
			}
		})
	}
}

func TestAHullThatIsNotThereSupportsNeitherPauseNorCut(t *testing.T) {
	h := &hull{bin: "/nonexistent/hull"}
	if SupportsPause(h) || SupportsNetworkCut(h) {
		t.Error("a hull that could not be asked was read as supporting pause or cut")
	}
}

func TestUnsupportedErrorIsFoundThroughWrapping(t *testing.T) {
	err := fmt.Errorf("pause brig-a: %w", &UnsupportedError{Reason: "backend"})
	var u *UnsupportedError
	if !errors.As(err, &u) || u.Reason != "backend" {
		t.Fatalf("errors.As = %v, want the reason %q", u, "backend")
	}
	if got := u.Error(); got != "unsupported: backend" {
		t.Errorf("Error() = %q", got)
	}
}
