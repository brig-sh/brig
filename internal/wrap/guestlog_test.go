package wrap

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// The log of a real failure. virtiofsd's warning is the only line with a level
// on it, and readers blamed it. The line that says what happened has none.
func TestGuestLogTailKeepsTheGuestsWords(t *testing.T) {
	log := "[2026-10-30T09:45:05Z WARN  virtiofsd::limits] Failure when trying to set the limit to 1000000\n" +
		"[2026-10-30T09:45:05Z INFO  virtiofsd] Client connected, servicing requests\n" +
		"exec sleep failed: No such file or directory\n" +
		"\n" +
		"[    0.533747] reboot: Rest[2026-10-30T09:45:05Z INFO  virtiofsd] Client disconnected, shutting down\n" +
		"arting system\n"
	got := guestLogTail(log, 5)
	want := []string{"exec sleep failed: No such file or directory", "[    0.533747] reboot: Rest", "arting system"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// Guest output reaches the host's terminal here, so nothing a terminal would
// act on may survive.
func TestGuestLogTailDropsControlSequences(t *testing.T) {
	got := guestLogTail("\x1b]0;owned\x07hello\x1b[2J\r\n", 5)
	if len(got) != 1 {
		t.Fatalf("got %q", got)
	}
	for _, r := range got[0] {
		if r < 0x20 || r == 0x7f {
			t.Errorf("a control character survived in %q", got[0])
		}
	}
}

func TestGuestLogTailKeepsTheEnd(t *testing.T) {
	got := guestLogTail("1\n2\n3\n4\n", 2)
	if want := []string{"3", "4"}; !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// deadGuest is a sandbox the runtime calls running, whose guest failed in boot.
type deadGuest struct {
	*livenessRuntime
	logged string
	probes int
	reads  int
}

func (d *deadGuest) Probe(runtime.ExecSpec) bool { d.probes++; return false }

// Output fails as Probe does: no exec lands in a guest that is not there.
func (d *deadGuest) Output(runtime.ExecSpec) (string, error) {
	d.reads++
	return "", errors.New("exit status 1: connection to guest agent lost: EOF")
}
func (d *deadGuest) Logs(spec runtime.LogsSpec) error {
	// As a runtime can answer --tail: a fragment of the last line. The line
	// that says why the guest died is only in the whole log.
	if spec.Tail >= 0 {
		_, err := io.WriteString(spec.Out, "  0.333049] reboot: Restarting system\n")
		return err
	}
	if _, err := io.WriteString(spec.Err, "[2026-10-30T09:45:05Z WARN  virtiofsd::limits] Failure\n"); err != nil {
		return err
	}
	_, err := io.WriteString(spec.Out, d.logged)
	return err
}

func deadGuestConfig(t *testing.T, running bool) (*Config, *deadGuest) {
	t.Helper()
	rt := &deadGuest{livenessRuntime: &livenessRuntime{running: running},
		logged: "exec sleep failed: No such file or directory\n"}
	c := livenessConfig(t, rt.livenessRuntime)
	c.Runtime = rt
	c.ReadyTimeout = time.Millisecond
	return c, rt
}

// Nothing was renamed on this host, and the message must not send the reader to
// look for what was. The log goes with the restart, so it is printed first.
func TestEnsureRunningDoesNotCallADeadGuestAStaleShare(t *testing.T) {
	c, rt := deadGuestConfig(t, true)
	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("a guest that never answered became ready")
	}
	said := c.Err.(*bytes.Buffer).String()
	if strings.Contains(said, "went stale") {
		t.Errorf("a guest that never answered was reported as a stale share:\n%s", said)
	}
	if !strings.Contains(said, "not answering") {
		t.Errorf("the reason for the restart is missing:\n%s", said)
	}
	if !strings.Contains(said, rt.logged[:20]) {
		t.Errorf("the guest's log is missing:\n%s", said)
	}
}

// A guest that answers with the wrong marker is the case the stale message is for.
func TestEnsureRunningStillReportsAStaleShare(t *testing.T) {
	rt := &livenessRuntime{running: true}
	c := livenessKeptConfig(t, rt)
	wrong := &wrongMarker{livenessRuntime: rt}
	c.Runtime = wrong

	_ = c.EnsureRunning(creds.Set{})

	if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, "went stale") {
		t.Errorf("a guest mounting something else was not reported as stale:\n%s", said)
	}
}

type wrongMarker struct{ *livenessRuntime }

func (w *wrongMarker) Output(runtime.ExecSpec) (string, error) { return "another workspace", nil }

// A boot that never answers says what the guest said, and the message that
// follows stays as it was.
func TestEnsureRunningShowsTheGuestLogWhenNotReady(t *testing.T) {
	c, rt := deadGuestConfig(t, false)
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "sandbox did not become ready") {
		t.Fatalf("err = %v, want the not-ready error", err)
	}
	if strings.Contains(err.Error(), "exec sleep") {
		t.Errorf("guest output reached the error, and errors reach telemetry: %v", err)
	}
	if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, rt.logged[:20]) {
		t.Errorf("the guest's log is missing:\n%s", said)
	}
}

func TestTailBufferKeepsTheEnd(t *testing.T) {
	b := &tailBuffer{limit: 4}
	for _, part := range []string{"abc", "defg"} {
		if n, err := b.Write([]byte(part)); n != len(part) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", part, n, err)
		}
	}
	if got := string(b.data); got != "defg" {
		t.Errorf("kept %q, want defg", got)
	}
}

// A console with lines on it must not hide the monitor's error. virtiofsd's own
// lines stay out of that too.
func TestWarnGuestLogShowsBothStreams(t *testing.T) {
	c, rt := deadGuestConfig(t, false)
	c.Runtime = &stderrOnly{rt}
	_ = c.EnsureRunning(creds.Set{})
	said := c.Err.(*bytes.Buffer).String()
	if !strings.Contains(said, "Cannot create virtio-fs device") {
		t.Errorf("the monitor's error is missing:\n%s", said)
	}
	if !strings.Contains(said, "exec sleep failed") {
		t.Errorf("the guest's console is missing:\n%s", said)
	}
	if strings.Contains(said, "virtiofsd::limits") {
		t.Errorf("virtiofsd's warning was shown:\n%s", said)
	}
}

type stderrOnly struct{ *deadGuest }

func (s *stderrOnly) Logs(spec runtime.LogsSpec) error {
	if _, err := io.WriteString(spec.Out, s.logged); err != nil {
		return err
	}
	_, err := io.WriteString(spec.Err, "[2026-10-30T09:45:05Z WARN  virtiofsd::limits] Failure\nCannot create virtio-fs device\n")
	return err
}

// From a real guest whose init could not start its command. The last five lines
// are registers, and the reason is above them.
func TestGuestLogTailStopsAtThePanic(t *testing.T) {
	log := "No application execute\n" +
		"Could not spawn app\n" +
		"[    0.259707] Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000100\n" +
		"[    0.262924] CPU: 0 UID: 0 PID: 1 Comm: urunit\n" +
		"[    0.267788] Call Trace:\n" +
		"[    0.284507] RBP: 00007ffe3295aee8 R08: 0000000000000000\n" +
		"[    0.292911] Kernel Offset: 0x30c00000 from 0xffffffff81000000\n"
	got := guestLogTail(log, 5)
	want := []string{"No application execute", "Could not spawn app",
		"[    0.259707] Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000100"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// The guest's own output can quote a panic, and the log goes on after it.
func TestGuestLogTailTakesTheLastPanic(t *testing.T) {
	log := "a build log says Kernel panic\n" +
		"more work\n" +
		"Could not spawn app\n" +
		"[    9.0] Kernel panic - not syncing: Attempted to kill init!\n" +
		"[    9.1] RBP: 00007ffe3295aee8\n"
	got := guestLogTail(log, 2)
	want := []string{"Could not spawn app", "[    9.0] Kernel panic - not syncing: Attempted to kill init!"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// A colour code must go whole. Dropping only ESC prints the rest of it.
func TestGuestLogTailDropsWholeSequences(t *testing.T) {
	got := guestLogTail("\x1b[0;32m  OK  \x1b[0m Started\n\x1b]0;title\x07done\n", 5)
	want := []string{"OK   Started", "done"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// One log line can hold thousands of progress updates. What a terminal would
// show is the last, and a tab separates words.
func TestGuestLogTailReadsALineAsATerminalWould(t *testing.T) {
	got := guestLogTail(strings.Repeat("pulling 10%\r", 2000)+"pulling 100%\r\na\tb\n", 5)
	want := []string{"pulling 100%", "a b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// A guest can write one very long line, and the start of it says what it is.
func TestGuestLogTailCapsALine(t *testing.T) {
	got := guestLogTail(strings.Repeat("é", guestLogLineRunes+50)+"\n", 5)
	want := []string{strings.Repeat("é", guestLogLineRunes) + "..."}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}

// The runtime's own failure must not read as something the guest said.
func TestWarnGuestLogHeadsEachStream(t *testing.T) {
	c, rt := deadGuestConfig(t, false)
	c.Runtime = &stderrOnly{rt}
	c.warnGuestLog()
	said := c.Err.(*bytes.Buffer).String()
	guest := strings.Index(said, "the log of the sandbox ends with")
	own := strings.Index(said, "the runtime's error output ends with")
	if guest < 0 || own < 0 {
		t.Fatalf("a heading is missing:\n%s", said)
	}
	if got := strings.Index(said, "exec sleep failed"); got < guest || got > own {
		t.Errorf("the guest's line is not under its heading:\n%s", said)
	}
	if got := strings.Index(said, "Cannot create virtio-fs device"); got < own {
		t.Errorf("the runtime's line is not under its heading:\n%s", said)
	}
}

// With nothing on one stream, its heading has nothing to introduce.
func TestWarnGuestLogSkipsAnEmptyStream(t *testing.T) {
	c, _ := deadGuestConfig(t, false)
	c.warnGuestLog()
	said := c.Err.(*bytes.Buffer).String()
	if strings.Contains(said, "the runtime's error output") {
		t.Errorf("a heading with nothing under it (virtiofsd's lines are left out):\n%s", said)
	}
}

// -q asks for no warnings, and this one is only a warning.
func TestWarnGuestLogHonoursQuiet(t *testing.T) {
	c, rt := deadGuestConfig(t, false)
	c.Verbosity = Quiet
	c.warnGuestLog()
	if said := c.Err.(*bytes.Buffer).String(); strings.Contains(said, rt.logged[:20]) {
		t.Errorf("-q printed the guest's log:\n%s", said)
	}
}

// A runtime that fails partway has still said something, and the log it wrote is
// the only account there will be, since the restart removes it.
func TestWarnGuestLogKeepsWhatArrivedBeforeAFailure(t *testing.T) {
	c, rt := deadGuestConfig(t, false)
	c.Runtime = &failingLogs{rt}
	c.warnGuestLog()
	if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, rt.logged[:20]) {
		t.Errorf("the lines before the failure are missing:\n%s", said)
	}
}

type failingLogs struct{ *deadGuest }

func (f *failingLogs) Logs(spec runtime.LogsSpec) error {
	_, _ = io.WriteString(spec.Out, f.logged)
	return errors.New("exit status 1")
}

// A run on its way to a failure must not hang on the runtime, and a read cut off
// partway says nothing about how the log ends.
func TestWarnGuestLogGivesUpOnAStuckRuntime(t *testing.T) {
	was := guestLogTimeout
	guestLogTimeout = time.Millisecond
	t.Cleanup(func() { guestLogTimeout = was })
	c, rt := deadGuestConfig(t, false)
	c.Runtime = &stuckLogs{rt}
	c.warnGuestLog()
	if said := c.Err.(*bytes.Buffer).String(); strings.Contains(said, "partway") {
		t.Errorf("a read cut off was shown as the end of the log:\n%s", said)
	}
}

type stuckLogs struct{ *deadGuest }

func (s *stuckLogs) Logs(spec runtime.LogsSpec) error {
	_, _ = io.WriteString(spec.Out, "partway through\n")
	<-spec.Ctx.Done()
	return spec.Ctx.Err()
}

// A guest killed while it wrote a title leaves an OSC with no end. The lines
// after it are still the end of the log.
func TestGuestLogTailSurvivesAnUnterminatedSequence(t *testing.T) {
	got := guestLogTail("\x1b]0;half a title\nexec sleep failed\nreboot\n", 5)
	want := []string{"exec sleep failed", "reboot"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("guestLogTail = %q, want %q", got, want)
	}
}
