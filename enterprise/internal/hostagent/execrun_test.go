// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// fakeHull is a hull that runs an exec's command as a local process, with the
// environment it was given, and records the command line of each exec.
type fakeHull struct{ bin, calls string }

func newFakeHull(t *testing.T) fakeHull {
	t.Helper()
	dir := t.TempDir()
	h := fakeHull{bin: filepath.Join(dir, "hull"), calls: filepath.Join(dir, "calls")}
	// exec, so a signal to hull reaches the command, as the real one passes
	// it on.
	h.write(t, `
if [ "$1" = --version ]; then echo "hull version 0.1.0-rc40 (go1.26.4, linux/amd64)"; exit 0; fi`, `exec "$@"`)
	return h
}

// write writes the script of h: versions answers for its versions, and run runs
// the command of an exec.
func (h fakeHull) write(t *testing.T, versions, run string) {
	t.Helper()
	script := `#!/bin/sh` + versions + `
[ "$1" = ps ] && exit 0
[ "$1" = exec ] || exit 64
echo "$*" >> '` + h.calls + `'
while [ "$1" != -- ]; do shift; done
shift
` + run + "\n"
	if err := os.WriteFile(h.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// macOS makes h a macOS hull whose `version --json` has report for its
// capabilities, or fails when report is "". Without ttySignals in it, h does what
// the real one does with a terminal: it dies of the signal and passes nothing on.
func (h fakeHull) macOS(t *testing.T, report string) {
	t.Helper()
	answer, run := "exit 1", `"$@"; exit $?`
	if report != "" {
		answer = `echo '{"version":"v0.3.3","capabilities":` + report + `}'; exit 0`
	}
	if report == passesSignals {
		run = `exec "$@"`
	}
	h.write(t, `
if [ "$1" = version ]; then `+answer+`; fi
if [ "$1" = --version ]; then echo "hull v0.3.3 (4f5b4cb, 2026-12-09, go1.27.5, darwin/arm64)"; exit 0; fi`, run)
}

// passesSignals is the report of a hull that passes the signals of a terminal on.
const passesSignals = `{"exec":{"ttySignals":true}}`

// execs are the command lines of the execs run so far.
func (h fakeHull) execs(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(h.calls)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// argv is the command line of a supervisor that runs on h: this test binary,
// which TestMain makes one.
func (h fakeHull) argv(t *testing.T, dir, sandbox string) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return []string{exe, ExecSupervisorCommand, dir, sandbox, h.bin}
}

// supervised runs job under a supervisor to its outcome, and returns that and
// its output.
func (h fakeHull) supervised(t *testing.T, job execsup.Job) (execsup.Outcome, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "job")
	if err := execsup.Start(dir, job, h.argv(t, dir, managedSandbox)); err != nil {
		t.Fatal(err)
	}
	var st execsup.State
	if !waitFor(t, func() bool {
		var err error
		if st, err = execsup.Inspect(dir); err != nil {
			t.Fatal(err)
		}
		return st.Status != execsup.Running
	}) || st.Status != execsup.Finished {
		t.Fatalf("the exec ended as %+v", st)
	}
	out, _, err := execsup.ReadOutput(dir, 0, execsup.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	return st.Outcome, string(out)
}

// The supervisor runs the command in the sandbox through hull with both
// streams spooled, and a value reaches the command by hull's environment:
// only its name is on hull's command line, with BRIG_ENV_ARGV set too.
func TestSuperviseExecRunsThroughHull(t *testing.T) {
	t.Setenv("BRIG_ENV_ARGV", "1")
	h := newFakeHull(t)
	const secret = "s3cr3t-value"
	o, out := h.supervised(t, execsup.Job{
		Argv: []string{"sh", "-c", `echo "got ${#API_TOKEN} $API_TOKEN"; echo err >&2; exit 3`},
		Env:  []execsup.Var{{Name: "API_TOKEN", Value: execsup.NewValue(secret)}},
	})
	if o.ExitCode != 3 || o.Failure != "" || out != "got 12 [masked]\nerr\n" {
		t.Errorf("outcome %+v, output %q", o, out)
	}
	calls := h.execs(t)
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "exec --env API_TOKEN "+managedSandbox+" -- sh -c ") {
		t.Fatalf("hull was run as %q", calls)
	}
	if strings.Contains(calls[0], secret) {
		t.Errorf("the value is on hull's command line: %q", calls[0])
	}
}

// A script runs under sh, and the hull the agent named is used even when a
// value of the job makes the supervisor lose the settings that name it.
func TestSuperviseExecRunsAScriptOnTheAgentsHull(t *testing.T) {
	h := newFakeHull(t)
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", h.bin)
	o, out := h.supervised(t, execsup.Job{Script: "echo one; echo two; exit 4"})
	if o.ExitCode != 4 || out != "one\ntwo\n" {
		t.Errorf("outcome %+v, output %q", o, out)
	}
	o, _ = h.supervised(t, execsup.Job{Argv: []string{"true"},
		Env: []execsup.Var{{Name: "KIND", Value: execsup.NewValue("hull")}}})
	if o.ExitCode != 0 || o.Failure != "" || len(h.execs(t)) != 2 {
		t.Errorf("outcome %+v after %q", o, h.execs(t))
	}
}

// hull gets the containerd selectors the agent has even when a value of the
// job is in them, so it looks for the sandbox where the agent checked it.
func TestSuperviseExecKeepsTheAgentsContainerd(t *testing.T) {
	h := newFakeHull(t)
	t.Setenv("CONTAINERD_NAMESPACE", "brig-prod")
	t.Setenv("CONTAINERD_ADDRESS", "/run/prod/containerd.sock")
	t.Setenv("ROOTLESSKIT_STATE_DIR", "/run/prod/rootless")
	o, out := h.supervised(t, execsup.Job{
		Script: `echo "$CONTAINERD_NAMESPACE $CONTAINERD_ADDRESS $ROOTLESSKIT_STATE_DIR"`,
		Env:    []execsup.Var{{Name: "STAGE", Value: execsup.NewValue("prod")}},
	})
	// The value is masked in the output, as in any other.
	if want := "brig-[masked] /run/[masked]/containerd.sock /run/[masked]/rootless\n"; o.ExitCode != 0 || out != want {
		t.Errorf("outcome %+v, output %q, want %q", o, out, want)
	}
}

// At its timeout the command is ended, and not left to run on.
func TestSuperviseExecEndsTheCommandAtItsTimeout(t *testing.T) {
	h := newFakeHull(t)
	began := time.Now()
	o, _ := h.supervised(t, execsup.Job{Argv: []string{"sleep", "30"}, Timeout: 200 * time.Millisecond})
	if !o.TimedOut || o.ExitCode != 124 {
		t.Errorf("outcome %+v, want the timeout", o)
	}
	if d := time.Since(began); d > execEndDelay {
		t.Errorf("the command was not ended by the signal: it took %v", d)
	}
}

// psAnswers has h answer `ps` with the shell commands in answer.
func (h fakeHull) psAnswers(t *testing.T, answer string) {
	t.Helper()
	b, err := os.ReadFile(h.bin)
	if err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(string(b), `[ "$1" = ps ] && exit 0`, `[ "$1" = ps ] && { `+answer+`; exit 0; }`, 1)
	if err := os.WriteFile(h.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// The job's timeout is the command's: a pause read that takes longer than it
// does not stop the command from starting, nor from reaching the timeout.
func TestSuperviseExecTimesTheCommandAndNotThePauseRead(t *testing.T) {
	h := newFakeHull(t)
	h.psAnswers(t, "sleep 1.5")
	o, _ := h.supervised(t, execsup.Job{Argv: []string{"sleep", "30"}, Timeout: time.Second})
	if !o.TimedOut || o.ExitCode != 124 || o.Failure != "" {
		t.Errorf("outcome %+v, want the timeout", o)
	}
}

// Only a command that was not started is an error: execsup records that as not
// started. One that ran and exited 0 on the signal is not one.
func TestRunIntoFailsOnlyWhenNothingStarted(t *testing.T) {
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		// The trap is set once the command has printed.
		defer cancel()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if fi, err := os.Stat(out.Name()); err == nil && fi.Size() > 0 {
				return
			}
		}
	}()
	argv := []string{"sh", "-c", "trap 'exit 0' TERM; echo ready; i=0; while [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done; exit 9"}
	if code, err := runInto(ctx, argv, os.Environ(), out); code != 0 || err != nil {
		t.Errorf("a command that exits 0 on the signal: %d, %v, want 0 and no error", code, err)
	}
	if _, err := runInto(ctx, argv, os.Environ(), out); !errors.Is(err, context.Canceled) {
		t.Errorf("a command whose context had ended: %v, want the context's error", err)
	}
	if b, err := os.ReadFile(out.Name()); err != nil || string(b) != "ready\n" {
		t.Errorf("the output is %q, %v, want that of one run", b, err)
	}
}

// A value for a name the runtime reads for itself would go on the command
// line, so the exec does not start.
func TestSuperviseExecNeverPutsAValueInArgv(t *testing.T) {
	h := newFakeHull(t)
	o, _ := h.supervised(t, execsup.Job{Argv: []string{"true"},
		Env: []execsup.Var{{Name: "HOME", Value: execsup.NewValue("/home/s3cr3t")}}})
	if o.Failure == "" || len(h.execs(t)) != 0 {
		t.Errorf("outcome %+v, execs %q, want a command that did not start", o, h.execs(t))
	}
}

// namedRuntime is a runtime of the kind and binary given.
type namedRuntime struct {
	brigruntime.Runtime
	kind, bin string
}

func (r namedRuntime) Kind() string { return r.kind }
func (r namedRuntime) Bin() string  { return r.bin }

// The supervisor's command line names the hidden subcommand, the directory,
// the sandbox and the agent's hull. Any runtime but hull has none, and
// neither has the ExecFunc: it runs nothing there.
func TestExecIsServedOnHullAlone(t *testing.T) {
	argv, err := sandboxOps{rt: namedRuntime{kind: "hull", bin: "/opt/hull"}}.supervisorArgv("/d", managedSandbox)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv[1:], " "); got != "host exec-supervisor /d "+managedSandbox+" /opt/hull" {
		t.Errorf("argv = %q", argv)
	}
	other := namedRuntime{kind: "other", bin: "/opt/other"}
	const want = "exec is not supported on other"
	if _, err := (sandboxOps{rt: other}).supervisorArgv("/d", managedSandbox); err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
	// Attach on the embedded nil runtime would panic.
	if _, err := execInSandbox(t.Context(), other, managedSandbox, execsup.Job{Argv: []string{"true"}}, nil); err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
	if _, err := (sandboxOps{}).supervisorArgv("/d", managedSandbox); err == nil {
		t.Error("a supervisor for no runtime")
	}
}

// A managed exec does not enter a paused sandbox.
func TestAnExecInAPausedSandboxIsRefused(t *testing.T) {
	h := newFakeHull(t)
	h.psAnswers(t, "echo '"+managedSandbox+" paused'")
	o, _ := h.supervised(t, execsup.Job{Argv: []string{"true"}})
	const want = "the command could not be started: sandbox is paused: resume it first"
	if o.Failure != want || len(h.execs(t)) != 0 {
		t.Errorf("outcome %+v after %q, want %q", o, h.execs(t), want)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", h.bin)
	if _, err := execRuntime(t.Context(), managedSandbox, h.bin, preStartLimit); !errors.Is(err, wrap.ErrSandboxPaused) {
		t.Errorf("err = %v, want the paused refusal", err)
	}
}

// The job's timeout does not cover the pause read, so the read has a bound of
// its own, and one that does not answer refuses the exec.
func TestAPauseReadThatDoesNotAnswerRefusesTheExec(t *testing.T) {
	h := newFakeHull(t)
	h.psAnswers(t, "exec sleep 2")
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", h.bin)
	const want = "cannot tell whether the sandbox is paused: no answer in 100ms"
	if _, err := execRuntime(t.Context(), managedSandbox, h.bin, 100*time.Millisecond); err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
}

// A Stop ends the context of the supervisor's work ahead of the command, which
// returns then, whichever question hull has not answered.
func TestAPauseReadOrDetectionEndsWithItsContext(t *testing.T) {
	for _, question := range []string{"ps", "--version"} {
		t.Run(question, func(t *testing.T) {
			if question == "--version" && goruntime.GOOS != "linux" {
				t.Skip("only a Linux host asks hull for its version")
			}
			h := newFakeHull(t)
			asked := filepath.Join(t.TempDir(), "asked")
			script := "#!/bin/sh\n[ \"$1\" = " + question + " ] && { echo $$ > '" + asked + ".new'; mv '" +
				asked + ".new' '" + asked + "'; exec sleep 30; }\n"
			if err := os.WriteFile(h.bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_RUNTIME", "hull")
			t.Setenv("BRIG_RUNTIME_BIN", h.bin)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			returned := make(chan error, 1)
			go func() {
				_, err := execRuntime(ctx, managedSandbox, h.bin, time.Minute)
				returned <- err
			}()
			var pid int
			if !waitFor(t, func() bool {
				b, err := os.ReadFile(asked)
				if err != nil {
					return false
				}
				pid, err = strconv.Atoi(strings.TrimSpace(string(b)))
				return err == nil
			}) {
				t.Fatalf("hull was not asked %s", question)
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			cancel()
			// Under the 5 s that hull's version question is given.
			select {
			case err := <-returned:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("err = %v, want the context's", err)
				}
			case <-time.After(3 * time.Second):
				t.Error("it did not return when its context ended")
			}
		})
	}
}
