package runtime

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const pauseReportTrue = `{"version": "v9.0.0", "capabilities": {"pause": {"hvi": true}}}`

// pauseHull is a stand-in for hull that answers `version --json` with report
// and runs the shell given for pause, resume and ps. The log it returns holds
// one line of arguments for each call other than the version question.
func pauseHull(t *testing.T, report, pause, resume, ps string) (h *hull, log string) {
	t.Helper()
	log = t.TempDir() + "/argv"
	return &hull{bin: stubBin(t, "#!/bin/sh\n"+
		"[ \"$1\" = version ] || echo \"$*\" >> '"+log+"'\n"+
		"case \"$1\" in\n"+
		"version) echo '"+report+"' ;;\n"+
		"pause) "+pause+" ;;\n"+
		"resume) "+resume+" ;;\n"+
		"ps) "+ps+" ;;\n"+
		"*) exit 64 ;;\n"+
		"esac\n")}, log
}

// lists is a `ps` that lists brig-a in state.
func lists(state string) string {
	return "printf 'NAME STATE\\nbrig-a " + state + "\\n'"
}

const (
	succeeds = "exit 0"
	fails    = "echo 'cannot signal the VMM' >&2; exit 1"
	// exec, so that the kill reaches the sleep and no process is left behind.
	hangs = "exec sleep 30"
)

// verbs runs each half of Pauser.
var verbs = map[string]func(*hull) error{
	"pause":  func(h *hull) error { return h.Pause(context.Background(), "brig-a") },
	"resume": func(h *hull) error { return h.Resume(context.Background(), "brig-a") },
}

func wantNotConfirmed(t *testing.T, verb string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), verb+" not confirmed") {
		t.Errorf("err = %v, want %q", err, verb+" not confirmed")
	}
}

// wantCalls checks the whole of a pauseHull log, in order.
func wantCalls(t *testing.T, log, want string) {
	t.Helper()
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestPauseNeedsTheReadBackToSayPaused(t *testing.T) {
	h, log := pauseHull(t, pauseReportTrue, succeeds, fails, lists("paused"))
	if err := h.Pause(context.Background(), "brig-a"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, log, "pause brig-a\nps\n")

	for name, ps := range map[string]string{
		"still running":  lists("running"),
		"stopped":        lists("stopped"),
		"not listed":     "echo 'NAME STATE'",
		"ps that failed": fails,
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := pauseHull(t, pauseReportTrue, succeeds, fails, ps)
			wantNotConfirmed(t, "pause", h.Pause(context.Background(), "brig-a"))
		})
	}
}

// hull lists a process whose state it cannot read as paused, so a `ps` that
// says paused does not make up for a `hull pause` that failed.
func TestAFailedPauseIsNotConfirmedThoughPsSaysPaused(t *testing.T) {
	h, _ := pauseHull(t, pauseReportTrue, fails, succeeds, lists("paused"))
	err := h.Pause(context.Background(), "brig-a")
	wantNotConfirmed(t, "pause", err)
	if err != nil && !strings.Contains(err.Error(), "cannot signal the VMM") {
		t.Errorf("hull's explanation was dropped: %v", err)
	}
}

func TestResumeNeedsTheExitAndTheReadBack(t *testing.T) {
	h, log := pauseHull(t, pauseReportTrue, fails, succeeds, lists("running"))
	if err := h.Resume(context.Background(), "brig-a"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, log, "resume brig-a\nps\n")

	for name, c := range map[string]struct{ resume, ps string }{
		"a resume that failed": {fails, lists("running")},
		"still paused":         {succeeds, lists("paused")},
		"stopped":              {succeeds, lists("stopped")},
		"not listed":           {succeeds, "echo 'NAME STATE'"},
		"ps that failed":       {succeeds, fails},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := pauseHull(t, pauseReportTrue, fails, c.resume, c.ps)
			wantNotConfirmed(t, "resume", h.Resume(context.Background(), "brig-a"))
		})
	}
}

func TestHullExitSevenIsUnsupportedWithItsReason(t *testing.T) {
	const refuses = "echo 'a warning first' >&2; echo 'unsupported: backend' >&2; exit 7"
	for verb, run := range verbs {
		h, _ := pauseHull(t, pauseReportTrue, refuses, refuses, lists("paused"))
		err := run(h)
		var u *UnsupportedError
		if !errors.As(err, &u) || u.Reason != "backend" {
			t.Errorf("%s: err = %v, want an UnsupportedError with the reason %q", verb, err, "backend")
		}
	}
}

// A hull that never returns must not hold the caller, whether it is the verb
// or the read-back that hangs. The signal may have been sent, so the answer is
// that nothing was confirmed.
func TestAHungHullIsNotConfirmed(t *testing.T) {
	old := pauseCallTimeout
	pauseCallTimeout = time.Second
	t.Cleanup(func() { pauseCallTimeout = old })

	for name, c := range map[string]struct{ verb, pause, resume, ps string }{
		"hull pause":            {"pause", hangs, succeeds, lists("paused")},
		"hull resume":           {"resume", succeeds, hangs, lists("running")},
		"the read after pause":  {"pause", succeeds, succeeds, hangs},
		"the read after resume": {"resume", succeeds, succeeds, hangs},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := pauseHull(t, pauseReportTrue, c.pause, c.resume, c.ps)
			start := time.Now()
			err := verbs[c.verb](h)
			wantNotConfirmed(t, c.verb, err)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want a deadline", err)
			}
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("%s took %s against a hung hull", c.verb, elapsed)
			}
		})
	}
}

// hull exits 0 for a pause of a paused sandbox and a resume of a running one.
// Neither is an error, and each is still read back.
func TestPausingTwiceAndResumingARunningSandboxSucceed(t *testing.T) {
	for verb, state := range map[string]string{"pause": "paused", "resume": "running"} {
		h, log := pauseHull(t, pauseReportTrue, succeeds, succeeds, lists(state))
		for range 2 {
			if err := verbs[verb](h); err != nil {
				t.Fatalf("%s: %v", verb, err)
			}
		}
		if got := calls(t, log, "ps"); len(got) != 2 {
			t.Errorf("%s: %d read-backs, want 2", verb, len(got))
		}
	}
}

func TestAHullThatDoesNotReportPauseIsNotAskedTo(t *testing.T) {
	for name, report := range map[string]string{
		"an older report": `{"version": "v0.3.2", "capabilities": {"run": {"hostname": true}}}`,
		"no report":       "unknown command",
	} {
		for verb, run := range verbs {
			h, log := pauseHull(t, report, succeeds, succeeds, lists("paused"))
			var u *UnsupportedError
			if err := run(h); !errors.As(err, &u) {
				t.Errorf("%s, %s: err = %v, want an UnsupportedError", name, verb, err)
			}
			if got := calls(t, log, verb); len(got) != 0 {
				t.Errorf("%s: hull was run all the same: %q", name, got)
			}
		}
	}
}
