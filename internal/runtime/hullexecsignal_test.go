package runtime

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// expireWhenReady makes the deadline of every agent call in this test fall
// as soon as the file ready exists, which the stand-in for hull writes once
// it catches the signal.
//
// The tests used to shorten agentCallTimeout to half a second instead. On a
// loaded machine the shell had not reached its trap by then, the signal
// killed it before it could record anything, and the test failed for a
// reason that had nothing to do with which signal brig sends. Waiting for
// the stand-in rather than for a time removes the race: the call always
// expires, and never before the stand-in can tell one signal from another.
func expireWhenReady(t *testing.T, ready string) {
	t.Helper()
	old := agentCallDeadline
	agentCallDeadline = func(parent context.Context) (context.Context, context.CancelFunc) {
		d := &readyDeadline{Context: parent, done: make(chan struct{}), stop: make(chan struct{})}
		go func() {
			tick := time.NewTicker(2 * time.Millisecond)
			defer tick.Stop()
			// A stand-in that never gets to ready must not hang the package.
			// When the wait runs out the deadline falls anyway, and
			// trapWasSet then fails the test by name.
			giveUp := time.NewTimer(readyWait)
			defer giveUp.Stop()
			for {
				if _, err := os.Stat(ready); err == nil {
					d.expire(context.DeadlineExceeded)
					return
				}
				select {
				case <-parent.Done():
					d.expire(parent.Err())
					return
				case <-giveUp.C:
					d.expire(context.DeadlineExceeded)
					return
				case <-d.stop:
					return
				case <-tick.C:
				}
			}
		}()
		var once sync.Once
		// cancel ends the context too, as WithTimeout's does, so a caller
		// that cancels a call still in flight ends the command.
		return d, func() {
			once.Do(func() {
				d.expire(context.Canceled)
				close(d.stop)
			})
		}
	}
	t.Cleanup(func() { agentCallDeadline = old })
}

// readyWait is how long expireWhenReady waits for the stand-in before it
// lets the deadline fall regardless. A var so a test of the wait itself need
// not take this long.
var readyWait = 30 * time.Second

// readyDeadline is a context whose deadline passes when expire is called. To
// the command it bounds it is a deadline like any other: Done closes and Err
// reports context.DeadlineExceeded. A parent that is cancelled first ends it
// with the parent's error, and its own cancel ends it with context.Canceled,
// as with a context made by WithTimeout. Deadline is the parent's: no time
// is known ahead for this one.
type readyDeadline struct {
	context.Context
	done chan struct{}
	stop chan struct{}

	mu  sync.Mutex
	err error
}

func (d *readyDeadline) expire(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err == nil {
		d.err = err
		close(d.done)
	}
}

func (d *readyDeadline) Done() <-chan struct{} { return d.done }

func (d *readyDeadline) Err() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

// signalHull writes a stand-in for hull that hangs in exec, the way a real
// one does while it waits for the guest's agent, and writes TERM to termed
// if it is sent SIGTERM. SIGKILL cannot be caught, so termed stays absent
// when hull is killed outright. It catches SIGTERM first and writes ready
// after that, so a test can tell a hull killed outright from one signalled
// before it could catch anything.
//
// The stand-in is this test binary and not a shell with a trap. A shell that
// gets the signal just before it blocks in wait runs the trap only when wait
// returns. The backstop killed it by then, and about one run in a thousand
// said that no SIGTERM was sent.
func signalHull(t *testing.T) (bin, termed, ready string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin, termed, ready = filepath.Join(dir, "hull"), filepath.Join(dir, "termed"), filepath.Join(dir, "ready")
	script := "#!/bin/sh\n" +
		signalHullDir + "='" + dir + "' exec '" + self + "' -test.run='^TestSignalHullHelperProcess$'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, termed, ready
}

// signalHullDir names the directory that TestSignalHullHelperProcess writes
// to, and makes it act as the stand-in.
const signalHullDir = "BRIG_TEST_SIGNAL_HULL_DIR"

// TestSignalHullHelperProcess is the stand-in of signalHull, and no test.
func TestSignalHullHelperProcess(t *testing.T) {
	dir := os.Getenv(signalHullDir)
	if dir == "" {
		t.Skip("run by signalHull")
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-term:
		if err := os.WriteFile(filepath.Join(dir, "termed"), []byte("TERM\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Exit(143)
	case <-time.After(5 * time.Minute):
		t.Fatal("nobody ended the stand-in")
	}
}

// trapWasSet fails the test unless signalHull's stand-in had set its trap
// before the call ended it, so what termed says is about the signal sent.
// The deadline waits for the trap, so this fails only when the stand-in
// never got that far and expireWhenReady gave up on it.
func trapWasSet(t *testing.T, ready string) {
	t.Helper()
	if _, err := os.Stat(ready); err != nil {
		t.Fatalf("the stand-in was ended before it set its trap, so the signal cannot be told: %v", err)
	}
}

// A call that times out on Linux ends hull with SIGTERM (#575). There the
// shim's `urunc exec` holds the guest connection, and a hull killed outright
// leaves the command running in the guest, its exec process in the shim and
// its FIFOs on the host. hull ends all three on SIGTERM once the exec has
// started. The stand-in exits on TERM at once, so this checks the signal
// brig sends, not what hull does with it while it waits for the guest's
// agent. Probe, Output and Feed all build their command in agentCall.
func TestLinuxHullEndsATimedOutCallWithSIGTERM(t *testing.T) {
	bin, termed, ready := signalHull(t)
	expireWhenReady(t, ready)
	h := &hull{bin: bin, linux: true}

	if h.Probe(ExecSpec{Name: "vm", Cmd: []string{"/bin/true"}}) {
		t.Fatal("a guest that never answered was reported ready")
	}
	trapWasSet(t, ready)
	if b, err := os.ReadFile(termed); err != nil || strings.TrimSpace(string(b)) != "TERM" {
		t.Errorf("hull was not sent SIGTERM when the call timed out: %q, %v", b, err)
	}
}

// Output sets its own Cancel, to tell a guest that never answered from a
// command that failed. It must keep the SIGTERM agentCall chose for hull on
// Linux, and still report the timeout as one.
func TestLinuxHullOutputEndsATimedOutCallWithSIGTERM(t *testing.T) {
	bin, termed, ready := signalHull(t)
	expireWhenReady(t, ready)
	h := &hull{bin: bin, linux: true}

	_, err := h.Output(ExecSpec{Name: "vm", Cmd: []string{"/bin/true"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a guest that never answered was not reported as a timeout: %v", err)
	}
	trapWasSet(t, ready)
	if b, rerr := os.ReadFile(termed); rerr != nil || strings.TrimSpace(string(b)) != "TERM" {
		t.Errorf("hull was not sent SIGTERM when Output timed out: %q, %v", b, rerr)
	}
}

// The macOS hull is still killed outright. Nothing leaks there, since the
// guest ends a session whose connection drops, and SIGTERM would cost a
// second on every probe that times out: hull passes it to the guest command,
// and with no agent listening yet it stays up until the backstop kills it.
func TestMacOSHullKillsATimedOutCall(t *testing.T) {
	bin, termed, ready := signalHull(t)
	expireWhenReady(t, ready)
	h := &hull{bin: bin}

	if h.Probe(ExecSpec{Name: "vm", Cmd: []string{"/bin/true"}}) {
		t.Fatal("a guest that never answered was reported ready")
	}
	// Without the trap in place, a SIGTERM would kill it as surely as a
	// SIGKILL, and the check below would pass whatever was sent.
	trapWasSet(t, ready)
	if _, err := os.Stat(termed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the macOS hull was sent SIGTERM when the call timed out: %v", err)
	}
}

// SIGTERM asks, and a hull that does not answer it is still killed, so the
// call keeps its promise to return. Without the backstop a hull ignoring
// SIGTERM would hang the readiness loop, which is the bug agentCall exists
// to prevent.
func TestLinuxHullCallReturnsWhenHullIgnoresSIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	dir := t.TempDir()
	bin, ready := filepath.Join(dir, "hull"), filepath.Join(dir, "ready")
	// The deadline waits for ready, written once SIGTERM is ignored. A
	// signal that came before that would end the shell, and the call would
	// return without the backstop this test is about. exec keeps the
	// ignored SIGTERM, and leaves nothing behind once killed.
	script := "#!/bin/sh\ntrap '' TERM\n: > '" + ready + "'\nexec sleep 300\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	expireWhenReady(t, ready)
	h := &hull{bin: bin, linux: true}

	done := make(chan bool, 1)
	go func() { done <- h.Probe(ExecSpec{Name: "vm", Cmd: []string{"/bin/true"}}) }()

	select {
	case ok := <-done:
		if ok {
			t.Fatal("a guest that never answered was reported ready")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Probe never returned from a hull that ignores SIGTERM")
	}
}

// A stand-in that never writes ready does not hang the test: the wait runs
// out, the deadline falls, and the call returns.
func TestExpireWhenReadyGivesUpOnAStandInThatNeverStarts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	old := readyWait
	readyWait = 200 * time.Millisecond
	t.Cleanup(func() { readyWait = old })
	dir := t.TempDir()
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 300\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	expireWhenReady(t, filepath.Join(dir, "never-written"))
	h := &hull{bin: bin}

	done := make(chan bool, 1)
	go func() { done <- h.Probe(ExecSpec{Name: "vm", Cmd: []string{"/bin/true"}}) }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a guest that never answered was reported ready")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the call never returned: the wait for the stand-in has no ceiling")
	}
}
