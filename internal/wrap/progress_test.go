package wrap

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	brt "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/ttytest"
	"github.com/brig-sh/brig/internal/verify"
)

// phasedRuntime boots the way hull does, slowly enough to be seen: it reports
// a pull on the notice writer, and its guest answers only on a later probe.
type phasedRuntime struct {
	*livenessRuntime
	// unready is how many probes fail before the guest answers.
	unready int
	probes  int
	runErr  error
}

func (r *phasedRuntime) Run(spec brt.RunSpec) error {
	_ = r.livenessRuntime.Run(spec)
	if s, ok := spec.Notice.(brt.Spinner); ok {
		s.Spin("pulling img")()
	}
	return r.runErr
}

func (r *phasedRuntime) Probe(brt.ExecSpec) bool {
	r.probes++
	return r.probes > r.unready
}

// phasedConfig is a run on a phasedRuntime whose guest answers on the second
// probe.
func phasedConfig(t *testing.T) (*Config, *phasedRuntime) {
	t.Helper()
	rt := &phasedRuntime{livenessRuntime: &livenessRuntime{}, unready: 1}
	c := livenessConfig(t, rt.livenessRuntime)
	c.Runtime = rt
	c.ReadyTimeout = 10 * time.Second
	return c, rt
}

// onTerminal points the run's narration and warnings at a pseudo-terminal, as
// brig's stderr is at a prompt, and returns what the terminal received.
func onTerminal(t *testing.T, c *Config) (said func() string) {
	t.Helper()
	master, tty := ttytest.Pair(t)
	t.Setenv("TERM", "xterm-256color")
	// The pseudo-terminal is not the test binary's controlling terminal, so
	// the driver cannot say which group is in front.
	old := inForeground
	inForeground = func(uintptr) bool { return true }
	t.Cleanup(func() { inForeground = old })
	c.Progress, c.Err = tty, tty

	var mu sync.Mutex
	var buf bytes.Buffer
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			mu.Lock()
			buf.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
}

// settled waits for the terminal to show everything written to it, which has
// ended once its output ends in suffix. It fails the test when the output does
// not end in suffix within 5s, so a suffix that never matches is not a sleep.
func settled(t *testing.T, said func() string, suffix string) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if strings.HasSuffix(said(), suffix) {
			return said()
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the terminal did not end in %q within 5s: %q", suffix, said())
	return ""
}

// noControl fails when out holds a control sequence or a spinner frame.
func noControl(t *testing.T, name, out string) {
	t.Helper()
	if strings.ContainsAny(out, "\r\x1b") || strings.ContainsAny(out, strings.Join(spinnerFrames, "")) {
		t.Errorf("%s holds a control character or a frame: %q", name, out)
	}
}

// interleaved returns a frame that shares its line with other output: a
// frame is ended by the "\r" of the next frame or of the clear.
func interleaved(out string) string {
	for _, piece := range strings.Split(out, "\r") {
		rest, ok := strings.CutPrefix(piece, "\x1b[K")
		if !ok || !strings.ContainsAny(rest, strings.Join(spinnerFrames, "")) {
			continue
		}
		if strings.Contains(rest, "\n") || strings.Contains(rest, "brig: ") {
			return piece
		}
	}
	return ""
}

// idle fails unless the run's spinner shows nothing and has no goroutine.
func idle(t *testing.T, c *Config) {
	t.Helper()
	if c.spin == nil {
		return
	}
	c.spin.mu.Lock()
	defer c.spin.mu.Unlock()
	if len(c.spin.phases) != 0 || c.spin.ticking {
		t.Errorf("the spinner is still showing %d phases, ticking %v", len(c.spin.phases), c.spin.ticking)
	}
	if c.spin.gone != nil {
		t.Error("the spinner's goroutine was not stopped")
	}
}

// Off a terminal a run prints what it printed before the progress line
// existed: CI logs, pipes and brigd read these bytes.
func TestTheProgressLineStaysOffAFile(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	old := inForeground
	inForeground = func(uintptr) bool { return true }
	t.Cleanup(func() { inForeground = old })

	for _, tc := range []struct {
		level Verbosity
		want  string
	}{
		{Normal, ""},
		{Verbose, "brig: starting sandbox brig-liveness...\n"},
	} {
		c, _ := phasedConfig(t)
		c.Verbosity = tc.level
		log, err := os.Create(filepath.Join(t.TempDir(), "log"))
		if err != nil {
			t.Fatal(err)
		}
		c.Progress = log
		if err := c.EnsureRunning(creds.Set{}); err != nil {
			t.Fatalf("level %d: %v", tc.level, err)
		}
		_ = log.Close()
		got, err := os.ReadFile(log.Name())
		if err != nil {
			t.Fatal(err)
		}
		noControl(t, "the narration", string(got))
		noControl(t, "the warnings", c.Err.(*bytes.Buffer).String())
		if string(got) != tc.want {
			t.Errorf("level %d narrated %q, want %q", tc.level, got, tc.want)
		}
		if c.spin != nil {
			t.Errorf("level %d made a spinner for a file", tc.level)
		}
	}
}

// The phases a boot shows, in order, with hull's pull nested in the boot.
// The line is clear when EnsureRunning returns, which is when the agent's
// terminal takes over.
func TestTheProgressLineNamesEachPhaseInOrder(t *testing.T) {
	c, _ := phasedConfig(t)
	said := onTerminal(t, c)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	out := settled(t, said, "\r\x1b[K")

	at := 0
	for _, want := range []string{
		"⠋ starting sandbox brig-liveness...",
		"pulling img...",
		"starting sandbox brig-liveness...",
		"⠋ waiting for sandbox brig-liveness to answer...",
	} {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("%q is not shown after byte %d: %q", want, at, out)
		}
		at += i + len(want)
	}
	if !strings.HasSuffix(out, "\r\x1b[K") {
		t.Errorf("the line was not cleared before the agent starts: %q", out)
	}
	if piece := interleaved(out); piece != "" {
		t.Errorf("a frame shares its line with other output: %q", piece)
	}
	idle(t, c)
}

// A boot that fails leaves no frame for the error to land after.
func TestAFailedBootClearsTheProgressLine(t *testing.T) {
	c, rt := phasedConfig(t)
	rt.runErr = errors.New("read-only file system")
	said := onTerminal(t, c)
	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("the boot failure was not returned")
	}
	out := settled(t, said, "\r\x1b[K")
	if !strings.Contains(out, "starting sandbox brig-liveness...") {
		t.Errorf("the boot was not shown: %q", out)
	}
	if !strings.HasSuffix(out, "\r\x1b[K") {
		t.Errorf("the line was not cleared before the error: %q", out)
	}
	idle(t, c)
}

// -q asked for identifiers and errors, --verbose prints a line per step, and
// a --json run is read by a program. None of them gets a frame.
func TestNoProgressLineUnderQuietVerboseOrJSON(t *testing.T) {
	for _, tc := range []struct {
		name      string
		level     Verbosity
		noSpinner bool
	}{
		{"-q", Quiet, false},
		{"--verbose", Verbose, false},
		{"--json", Normal, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := phasedConfig(t)
			c.Verbosity, c.NoSpinner = tc.level, tc.noSpinner
			said := onTerminal(t, c)
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			// The pseudo-terminal turns "\n" into "\r\n", so only the escape
			// and the frames are looked for.
			time.Sleep(100 * time.Millisecond)
			out := said()
			if strings.Contains(out, "\x1b[K") || strings.ContainsAny(out, strings.Join(spinnerFrames, "")) {
				t.Errorf("%s drew a frame: %q", tc.name, out)
			}
			if c.spin != nil {
				t.Errorf("%s made a spinner", tc.name)
			}
		})
	}
}

// A failed check prints a warning and may ask a question. The phase of the
// check has ended by then, so neither shares a line with a frame.
func TestTheImageCheckEndsItsPhaseBeforeItSpeaks(t *testing.T) {
	isolateState(t)
	c := verifyConfig(t, "ghcr.io/brig-sh/claude-code-stock:root", verify.Require)
	said := onTerminal(t, c)
	old := checkTag
	t.Cleanup(func() { checkTag = old })
	var during []string
	checkTag = func(verify.Policy, string) verify.Result {
		c.spin.mu.Lock()
		for _, p := range c.spin.phases {
			during = append(during, p.what)
		}
		c.spin.mu.Unlock()
		return verify.Result{Outcome: verify.Failed, Detail: "no matching signatures"}
	}
	if err := c.verifyImage(); err == nil {
		t.Fatal("a failed check under require was not refused")
	}
	// The failed check's warning is the last thing written, and it ends in the
	// check's detail. A bare newline is not enough: the stub runtime's digest
	// alert comes first and ends in one too (#800). The terminal turns "\n"
	// into "\r\n".
	out := settled(t, said, "no matching signatures\r\n")
	if strings.Join(during, ",") != "verifying ghcr.io/brig-sh/claude-code-stock:root" {
		t.Errorf("the check ran under the phases %q", during)
	}
	if piece := interleaved(out); piece != "" {
		t.Errorf("a frame shares its line with the warning: %q", piece)
	}
	if !strings.Contains(out, "verifying ghcr.io/brig-sh/claude-code-stock:root...\r\x1b[K") {
		t.Errorf("the frame was not cleared before the warning: %q", out)
	}
	idle(t, c)
}

// An operation inside another one shows while it runs, and the outer one
// comes back when it ends.
func TestANestedSpinShowsAndGivesTheLineBack(t *testing.T) {
	stubSpinSignals(t, false)
	s := &spinner{w: &bytes.Buffer{}}
	outer := s.Spin("starting sandbox x")
	inner := s.Spin("pulling img")
	inner()
	before := s.said()
	outer()

	if !strings.HasSuffix(before, "\r\033[K⠋ pulling img...\r\033[K⠋ starting sandbox x...") {
		t.Errorf("the outer phase did not come back after the inner one: %q", before)
	}
	if got := s.said(); !strings.HasSuffix(got, "\r\033[K") {
		t.Errorf("the line was not cleared: %q", got)
	}
}

// A phase shows its seconds once it has taken spinnerElapsed, and a short one
// shows none.
func TestAPhaseShowsItsSecondsAfterTwo(t *testing.T) {
	stubSpinSignals(t, false)
	old := spinnerTick
	spinnerTick = time.Hour
	t.Cleanup(func() { spinnerTick = old })

	now := time.Unix(1000, 0)
	var mu sync.Mutex
	s := &spinner{w: &bytes.Buffer{}, now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }}
	stop := s.Spin("verifying img")
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
	advance(1500 * time.Millisecond)
	s.redraw()
	if strings.Contains(s.said(), "(1s)") {
		t.Errorf("a phase under 2 s showed its seconds: %q", s.said())
	}
	advance(1700 * time.Millisecond)
	s.redraw()
	stop()
	if !strings.Contains(s.said(), "⠋ verifying img... (3s)") {
		t.Errorf("a phase of 3.2 s did not show 3s: %q", s.said())
	}
}

// Ctrl-C with two phases up clears the line and ends brig. The phases still
// end afterwards, and nothing is drawn after the clear.
func TestASignalDuringNestedPhasesClearsTheLine(t *testing.T) {
	delivered, raised := stubSpinSignals(t, false)
	s := &spinner{w: &bytes.Buffer{}}
	outer := s.Spin("starting sandbox x")
	inner := s.Spin("pulling img")
	delivered() <- syscall.SIGINT
	select {
	case got := <-raised:
		if got != syscall.SIGINT {
			t.Errorf("raised %v again, want SIGINT", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the signal was not raised again")
	}
	cleared := s.said()
	inner()
	outer()
	if !strings.HasSuffix(cleared, "\r\033[K") {
		t.Errorf("the frame was left on screen: %q", cleared)
	}
	if got := s.said(); got != cleared {
		t.Errorf("a frame was drawn after the signal: %q", strings.TrimPrefix(got, cleared))
	}
}

// Each run of phases starts one goroutine and stop waits for it to end.
func TestAStoppedSpinnerLeavesNoGoroutine(t *testing.T) {
	stubSpinSignals(t, false)
	old := spinnerTick
	spinnerTick = time.Millisecond
	t.Cleanup(func() { spinnerTick = old })

	before := runtime.NumGoroutine()
	s := &spinner{w: &bytes.Buffer{}}
	for range 20 {
		outer := s.Spin("starting sandbox x")
		inner := s.Spin("pulling img")
		time.Sleep(2 * time.Millisecond)
		inner()
		outer()
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("%d goroutines before the phases and %d after", before, after)
	}
}
