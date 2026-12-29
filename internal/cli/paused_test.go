package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/report"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// pausedProjectRuntime is a projectRuntime whose sandboxes in the state paused
// are up and paused.
type pausedProjectRuntime struct{ *projectRuntime }

func (r pausedProjectRuntime) Paused(name string) (bool, error) {
	return r.have[name] == "paused", nil
}

func (r pausedProjectRuntime) Running(name string) (bool, error) {
	return r.have[name] == "running" || r.have[name] == "paused", nil
}

func pausedTarget(t *testing.T) (*projectRuntime, wrap.ProjectSession) {
	t.Helper()
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, pausedProjectRuntime{rt})
	dev := seedTargetSession(t, rt, root, "dev", "")
	rt.have[dev.Sandbox] = "paused"
	return rt, dev
}

func TestShAndExecRefuseAPausedTarget(t *testing.T) {
	rt, _ := pausedTarget(t)
	for _, verb := range []string{"sh", "exec"} {
		_, _, err := runQuiet(t, verb, "--target", "dev", "--", "true")
		if !errors.Is(err, wrap.ErrSandboxPaused) || exitCode(err) == 0 {
			t.Errorf("%s: err = %v, want the paused refusal", verb, err)
		}
	}
	if len(rt.execs) != 0 || len(rt.stopped) != 0 || len(rt.removed) != 0 {
		t.Errorf("execs %v, stopped %v, removed %v, want none", rt.execs, rt.stopped, rt.removed)
	}
}

// containsRow reports whether the line of out that holds key also has word.
func containsRow(out, key, word string) bool {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); slices.Contains(f, key) && slices.Contains(f, word) {
			return true
		}
	}
	return false
}

func TestInfoAndLsSayPaused(t *testing.T) {
	rt, dev := pausedTarget(t)
	out, _, err := runQuiet(t, "info", "--target", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if !containsRow(out, "STATE", "paused") {
		t.Errorf("info does not say paused:\n%s", out)
	}

	// ls detects its runtime itself, so its two halves are driven here.
	list, err := rt.List()
	if err != nil {
		t.Fatal(err)
	}
	var ls bytes.Buffer
	printListing(&ls, io.Discard, sandboxRows(list, pausedProjectRuntime{rt}))
	if !containsRow(ls.String(), dev.Sandbox, "paused") {
		t.Errorf("ls does not say paused:\n%s", ls.String())
	}
}

func TestStopAndRmStillWorkOnAPausedTarget(t *testing.T) {
	for _, verb := range []string{"stop", "rm"} {
		t.Run(verb, func(t *testing.T) {
			rt, dev := pausedTarget(t)
			if _, _, err := runQuiet(t, verb, "--target", "dev"); err != nil {
				t.Fatalf("%s: %v", verb, err)
			}
			if len(rt.stopped) == 0 || rt.stopped[0] != dev.Sandbox {
				t.Errorf("stopped %v, want %s", rt.stopped, dev.Sandbox)
			}
		})
	}
}

// A paused sandbox's ports and their record stay as they are.
func TestNetworkUnpublishRefusesAPausedSandbox(t *testing.T) {
	cfg := &wrap.Config{VMName: "brig-a",
		Runtime: pausedProjectRuntime{&projectRuntime{have: map[string]string{"brig-a": "paused"}}}}
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	err := unpublishPorts(cfg, "a", nil, true, false)
	if !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("unpublish: err = %v, want the paused refusal", err)
	}
}

// unreadPauseRuntime is a projectRuntime that cannot be asked about a pause,
// nor, with down set, about anything running.
type unreadPauseRuntime struct {
	*projectRuntime
	down bool
}

func (r unreadPauseRuntime) Paused(string) (bool, error) {
	return false, errors.New("cannot connect to the daemon")
}

func (r unreadPauseRuntime) Running(name string) (bool, error) {
	if r.down {
		return false, errors.New("cannot list")
	}
	return r.projectRuntime.Running(name)
}

const unreadPause = "cannot tell whether the sandbox is paused: cannot connect to the daemon"

func TestShExecAndInfoSayTheyCannotReadThePause(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		down bool
	}{
		"sh":   {[]string{"sh", "--target", "dev", "--", "true"}, true},
		"exec": {[]string{"exec", "--target", "dev", "--", "true"}, true},
		"info": {[]string{"info", "--target", "dev"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			rt := &projectRuntime{have: map[string]string{}}
			root := projectsHost(t, unreadPauseRuntime{rt, tc.down})
			seedTargetSession(t, rt, root, "dev", "")

			_, _, err := runQuiet(t, tc.args...)
			if err == nil || !strings.HasSuffix(err.Error(), "cannot connect to the daemon") ||
				strings.Contains(err.Error(), "resume") {
				t.Errorf("err = %v, want the read error", err)
			}
			if name != "info" && (err == nil || err.Error() != unreadPause) {
				t.Errorf("err = %v, want %q", err, unreadPause)
			}
			if len(rt.execs) != 0 {
				t.Errorf("ran %v", rt.execs)
			}
		})
	}
}

// pausingTarget is runHost's runtime, with every sandbox in it paused.
type pausingTarget struct {
	*targetRuntime
	paused bool
}

func (r *pausingTarget) Paused(string) (bool, error) { return r.paused, nil }

// Nothing is approved for a sandbox that is paused.
func TestRunTargetRefusesAPausedSandboxBeforeTheApproval(t *testing.T) {
	inner := runHost(t, nil)
	rt := &pausingTarget{inner, true}
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return rt, nil })
	withRuntime(t, rt)
	asked := answer(t, strings.NewReader("y\n"))

	_, _, err := runQuiet(t, "run", "--target", "dev", "-d")
	if !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("err = %v, want the paused refusal", err)
	}
	if *asked != 0 || there(approvalsPath()) || len(inner.runs) != 0 {
		t.Errorf("asked %d, stored %v, booted %d, want none", *asked, there(approvalsPath()), len(inner.runs))
	}
}

// profileRuntime runs `brig sh claude-code` against a sandbox that is paused,
// or whose pause cannot be read.
func profileRuntime(t *testing.T, rt runtime.Runtime) (home string) {
	t.Helper()
	brigHost(t, map[string]string{})
	newFake(t)
	noTerminal(t)
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return rt, nil })
	withRuntime(t, rt)
	t.Setenv("BRIG_VERIFY", "off")
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	home = filepath.Join(t.TempDir(), "home")
	t.Setenv("BRIG_WORKSPACE", home)
	return home
}

// A paused sandbox is refused ahead of BuildEnv, which reads secrets and writes
// to the guest home: a run of a profile whose required secret is missing says
// paused, not missing.
func TestShRefusesAPausedSandboxBeforeBuildEnv(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{"brig-needy": "paused"}}
	profileRuntime(t, pausedProjectRuntime{rt})
	dir := t.TempDir()
	body := "name: needy\nimage: example.com/needy:1\nguestHome: /root\nbinary: agent\nmem: 1024\ncpus: 1\n" +
		"secrets:\n  - name: absent\n    required: true\nenv:\n  - name: TOKEN\n    ref: secrets.absent\n"
	if err := os.WriteFile(filepath.Join(dir, "needy.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_PROFILE_DIR", dir)

	_, _, err := runQuiet(t, "sh", "needy", "--network", "shared", "--", "true")
	if !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("err = %v, want the paused refusal", err)
	}
}

// A pause read that fails is not refused until the run has said its hints, so
// the run goes as far as preparing the home.
func TestShRefusesAFailedPauseReadOnlyAfterItsHints(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{"brig-claude-code": "running"}}
	home := profileRuntime(t, unreadPauseRuntime{projectRuntime: rt})

	_, _, err := runQuiet(t, "sh", "claude-code", "--network", "shared", "--", "true")
	if err == nil || err.Error() != unreadPause {
		t.Errorf("err = %v, want %q", err, unreadPause)
	}
	if entries, _ := os.ReadDir(home); len(entries) == 0 {
		t.Error("the run was refused before EnsureRunning")
	}
	if len(rt.execs) != 0 || len(rt.stopped) != 0 || len(rt.removed) != 0 {
		t.Errorf("execs %v, stopped %v, removed %v, want none", rt.execs, rt.stopped, rt.removed)
	}
}

// publisherRuntime counts the ports opened on it.
type publisherRuntime struct {
	pausedProjectRuntime
	published *int
}

func (r publisherRuntime) Publish(string, runtime.Publication) error { *r.published++; return nil }
func (r publisherRuntime) Unpublish(string, runtime.Publication) error {
	return nil
}

func TestNetworkPublishRefusesAPausedSandbox(t *testing.T) {
	published := 0
	rt := publisherRuntime{pausedProjectRuntime{&projectRuntime{have: map[string]string{"brig-a": "paused"}}}, &published}
	cfg := &wrap.Config{VMName: "brig-a", Runtime: rt, Network: wrap.NetShared}
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	err := publishPorts(cfg, "a", []string{"3000"}, false)
	if !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("publish: err = %v, want the paused refusal", err)
	}
	if recorded, _ := runtime.Publications("brig-a"); published != 0 || len(recorded) != 0 {
		t.Errorf("published %d, recorded %v, want none", published, recorded)
	}
}

// pauseReportRuntime is a reportRuntime that can pause.
type pauseReportRuntime struct {
	reportRuntime
	paused bool
	err    error
}

func (r *pauseReportRuntime) Paused(string) (bool, error) { return r.paused, r.err }

func TestReportOfAPausedSandbox(t *testing.T) {
	rt := &pauseReportRuntime{reportRuntime: reportRuntime{running: true}, paused: true}
	reportHost(t, &wrap.Config{VMName: "brig-claude-code", Network: "shared"}, rt)
	_, path := runReport(t, "claude")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"brig-claude-code (paused)", "nothing was asked of the guest: sandbox is paused"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the report does not say %q:\n%s", want, text)
		}
	}
	if rt.asked != 0 {
		t.Errorf("asked the guest %d times", rt.asked)
	}
}

// A sandbox whose pause cannot be read may be paused. With no VM status to say
// it is running, the report says why and asks the guest nothing.
func TestReportWithAPauseStateItCannotRead(t *testing.T) {
	rt := &pauseReportRuntime{reportRuntime: reportRuntime{runningErr: errors.New("cannot list")},
		err: errors.New("cannot connect to the daemon")}
	reportHost(t, &wrap.Config{VMName: "brig-claude-code", Network: "shared"}, rt)
	_, path := runReport(t, "claude")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const want = "pause state   not read, the runtime said: cannot connect to the daemon\n"
	if !strings.Contains(string(text), want) {
		t.Errorf("the report does not say %q:\n%s", want, text)
	}
	const skipped = "nothing was asked of the guest: pause state unknown, the runtime said: cannot connect"
	if !strings.Contains(string(text), skipped) {
		t.Errorf("the report does not say %q:\n%s", skipped, text)
	}
	if rt.asked != 0 {
		t.Errorf("asked the guest %d times", rt.asked)
	}
}

// hungRuntime does not answer what it is asked about a sandbox until release
// is closed. With up set it does say that the sandbox runs.
type hungRuntime struct {
	reportRuntime
	up           bool
	release      chan struct{}
	pausedCalled atomic.Int32
}

func (r *hungRuntime) Running(string) (bool, error) {
	if !r.up {
		<-r.release
	}
	return true, nil
}

func (r *hungRuntime) Paused(string) (bool, error) {
	r.pausedCalled.Add(1)
	<-r.release
	return false, nil
}

// The two questions share one deadline, so a hung runtime costs it once and
// counts as one timeout.
func TestReportAsksAHungRuntimeUnderOneDeadline(t *testing.T) {
	const deadline = 500 * time.Millisecond
	swap(t, &reportStateTimeout, deadline)
	const want = "the runtime did not answer within 500ms"
	for name, tc := range map[string]struct {
		up          bool
		pausedCalls int32
	}{
		"nothing answers":      {false, 0},
		"only running answers": {true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			rt := &hungRuntime{up: tc.up, release: make(chan struct{})}
			t.Cleanup(func() { close(rt.release) })

			var in report.Input
			start := time.Now()
			reportState(&in, rt, "brig-claude-code")
			if took := time.Since(start); took < deadline || took >= 2*deadline {
				t.Errorf("took %s, want about %s", took, deadline)
			}
			if in.TimedOut != 1 {
				t.Errorf("TimedOut = %d, want 1", in.TimedOut)
			}
			if in.Running != tc.up || (in.RunningUnknown == "") != tc.up || in.PauseUnknown != want {
				t.Errorf("running %v, unknown %q, pause unknown %q", in.Running, in.RunningUnknown, in.PauseUnknown)
			}
			if n := rt.pausedCalled.Load(); n != tc.pausedCalls {
				t.Errorf("asked about the pause %d times, want %d", n, tc.pausedCalls)
			}

			reportHost(t, &wrap.Config{VMName: "brig-claude-code", Network: "shared"}, rt)
			_, path := runReport(t, "claude")
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(text), "timed out     1 steps\n") {
				t.Errorf("the report does not count one timeout:\n%s", text)
			}
		})
	}
}
