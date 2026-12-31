// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package execsup supervises one long command in a sandbox from a process of
// its own, so the command and its output outlive a restart of the host agent
// that asked for it.
//
// The agent calls Start, which launches the supervisor in a session of its own
// and hands it the Job on a pipe. The supervisor calls Run, which runs the
// command through an injected ExecFunc, copies its output through a masker into
// out.log, and writes exit.json when it ends. After any restart the agent reads
// the directory back with Inspect, ReadOutput and Stop.
//
// Brig hands the environment values of a Job to the supervisor only on that
// pipe. Its environment is the agent's less every variable that names or holds
// a value, except the names the runtime reads for itself (PATH, HOME, TMPDIR,
// XDG_*): a value the agent's own setting of one of those already holds stays
// there, as the runtime cannot start without it. The masker
// replaces each exact value of 4 bytes or more in the output with [masked]. A
// shorter value, or one the command prints encoded (base64, URL-escaped,
// split by other output), is not caught.
//
// At the timeout, or on SIGTERM, the supervisor cancels the context it gave
// ExecFunc and waits KillGrace for it to return, then records the outcome
// either way. That ends the host-side client, which is not proof that the
// process inside the guest ended: a caller that must be sure stops the sandbox.
package execsup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/brig-sh/brig/internal/runtime"
)

const (
	// MaxSpool is the most of the output out.log holds. The agent streams the
	// output from there, and the Control Room keeps at most 64 MiB of a
	// stream, so a smaller spool would cut a stream short of that. It is also
	// the disk that one command can take on the host until its directory is
	// pruned.
	MaxSpool = 64 << 20
	// KillGrace is how long the supervisor waits for ExecFunc to return once
	// it has cancelled it.
	KillGrace = 10 * time.Second
	// maxJob bounds what the supervisor reads from its standard input.
	maxJob = 8 << 20
	// redacted is how a Value prints.
	redacted = "[redacted]"
)

// Overridden by the tests, which cannot wait the real durations.
var (
	killGrace       = KillGrace
	spoolCap  int64 = MaxSpool
)

// Job is the one command a supervisor runs. Exactly one of Argv and Script is
// set. A Timeout of zero is none.
type Job struct {
	Argv    []string
	Script  string
	Timeout time.Duration
	Env     []Var
}

// Var is one environment variable for the command.
type Var struct {
	Name  string
	Value Value
}

// Value is an environment value. It prints as [redacted] however it is
// formatted or logged, and json.Marshal refuses it: the pipe to the
// supervisor is the one place it is written, so a log line or a stray
// Marshal cannot carry it anywhere else.
type Value struct{ s string }

// NewValue wraps s.
func NewValue(s string) Value { return Value{s} }

// Reveal returns the value, for the ExecFunc that hands it to the runtime.
func (v Value) Reveal() string { return v.s }

func (Value) String() string               { return redacted }
func (Value) GoString() string             { return redacted }
func (Value) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, redacted) }
func (Value) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Value) MarshalJSON() ([]byte, error) { return nil, errMarshal }
func (Value) MarshalText() ([]byte, error) { return nil, errMarshal }

// errTimedOut is the cause of the command's context when its timeout fires.
var errTimedOut = errors.New("execsup: the job timed out")

var errMarshal = errors.New("execsup: a value is written only to the supervisor's pipe")

// ExecFunc runs the job's command and returns its exit code. It makes the
// command's stdout and stderr both out, and ends the command when ctx is
// cancelled. An error means the command was not started, whatever the state of
// ctx: the outcome then says so, and not that a signal or the timeout ended it.
type ExecFunc func(ctx context.Context, job Job, out *os.File) (exitCode int, err error)

// PreStart is what Run does before it starts the command: after a Stop is
// caught, and before the job's timeout starts. It returns once ctx is done,
// which a Stop does. An error means the command is not to start. Its text is
// recorded in the outcome, so it holds nothing of the job, which it is not
// given.
type PreStart func(ctx context.Context) error

func (j Job) validate() error {
	if (len(j.Argv) == 0) == (j.Script == "") {
		return errors.New("execsup: a job has exactly one of argv and a script")
	}
	if j.Timeout < 0 {
		return errors.New("execsup: the timeout is negative")
	}
	// JSON carries the job, and replaces what is not UTF-8 without an error:
	// the command would run on other input, and the masker look for another
	// value.
	valid := utf8.ValidString(j.Script)
	for _, a := range j.Argv {
		valid = valid && utf8.ValidString(a)
	}
	for _, v := range j.Env {
		if v.Name == "" || strings.ContainsAny(v.Name, "=\x00") || strings.ContainsRune(v.Value.s, 0) {
			return errors.New("execsup: an environment variable is not valid")
		}
		valid = valid && utf8.ValidString(v.Name) && utf8.ValidString(v.Value.s)
	}
	if !valid {
		return errors.New("execsup: the job holds text that is not UTF-8")
	}
	return nil
}

func (j Job) values() []string {
	var vs []string
	for _, v := range j.Env {
		vs = append(vs, v.Value.s)
	}
	return vs
}

// wireJob is the job as it crosses the pipe.
type wireJob struct {
	Argv    []string  `json:"argv,omitempty"`
	Script  string    `json:"script,omitempty"`
	Timeout int64     `json:"timeout_ns"`
	Env     []wireVar `json:"env,omitempty"`
}

type wireVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// writeJob is the one place a value is marshalled: onto the supervisor's pipe.
func writeJob(w io.Writer, j Job) error {
	wj := wireJob{Argv: j.Argv, Script: j.Script, Timeout: int64(j.Timeout)}
	for _, v := range j.Env {
		wj.Env = append(wj.Env, wireVar{v.Name, v.Value.s})
	}
	blob, err := json.Marshal(wj)
	if err != nil {
		return errors.New("execsup: cannot encode the job")
	}
	_, err = w.Write(blob)
	return err
}

// readJob decodes the job. Its errors are fixed text: a decoder's message can
// quote the input, and the input holds the values.
func readJob(r io.Reader) (Job, error) {
	blob, err := io.ReadAll(io.LimitReader(r, maxJob+1))
	var wj wireJob
	if err != nil || len(blob) > maxJob || json.Unmarshal(blob, &wj) != nil {
		return Job{}, errors.New("execsup: cannot read the job")
	}
	j := Job{Argv: wj.Argv, Script: wj.Script, Timeout: time.Duration(wj.Timeout)}
	for _, v := range wj.Env {
		j.Env = append(j.Env, Var{v.Name, Value{v.Value}})
	}
	return j, j.validate()
}

// Start launches argv, the supervisor, in a session of its own, so a signal to
// the agent's process group does not reach it. It records the supervisor's
// pid, then hands it job on its standard input and does not wait for it.
func Start(dir string, job Job, argv []string) error {
	if len(argv) == 0 {
		return errors.New("execsup: no supervisor command line")
	}
	// The supervisor runs in /, where a relative dir is another directory.
	if !filepath.IsAbs(dir) {
		return errors.New("execsup: the directory is not an absolute path")
	}
	if err := job.validate(); err != nil {
		return err
	}
	root, err := openDir(dir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := unused(root); err != nil {
		return err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	defer pw.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = "/"
	cmd.Env = launchEnv(os.Environ(), job)
	cmd.Stdin = pr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	pr.Close()
	if err != nil {
		return fmt.Errorf("execsup: cannot start the supervisor: %w", err)
	}
	// Reaped, or its zombie keeps the pid and start time and reads as running.
	go func() { _ = cmd.Wait() }()
	// The pid is claimed before the job is sent, so it is on disk before the
	// command can start, and a second Start on dir loses here.
	if err := claim(root, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	if writeJob(pw, job) != nil || pw.Close() != nil {
		return errors.New("execsup: cannot hand the job to the supervisor")
	}
	return nil
}

// launchEnv is the agent's environment for the supervisor, less any variable
// that names or holds a value of the job, so a value the agent's own
// environment holds does not pass to the supervisor in any other name.
//
// The names the runtime reads for itself always stay, even when they hold a
// value: without PATH, HOME, TMPDIR or XDG_RUNTIME_DIR it cannot find itself,
// its store or its sockets, and a job's GUEST_DIR=/usr is in most PATHs. Such
// a value was in the agent's environment already, and the supervisor's is no
// wider than that. The names that say which containerd holds the sandbox stay
// too: see selectsContainerd. A runtime's other settings, such as
// HULL_BOOT_ASSETS or CNI_PATH, are not among them: a job that names one, or
// holds a value found in it, drops it, and the runtime then uses its default.
func launchEnv(environ []string, job Job) []string { return LaunchEnv(environ, job.Env) }

// LaunchEnv is launchEnv for the values of vars. It is exported for the other
// supervisor of the host agent (internal/termsup), so that the names that stay
// are one list.
func LaunchEnv(environ []string, vars []Var) []string {
	var env []string
	for _, kv := range environ {
		name, val, _ := strings.Cut(kv, "=")
		if runtime.ReadsForItself(name) || selectsContainerd(name) || !holdsVar(name, val, vars) {
			env = append(env, kv)
		}
	}
	return env
}

// selectsContainerd reports whether a variable of this name says which
// containerd, namespace or rootless state the runtime uses. Without the
// agent's own setting the runtime would use its default, and run the command
// in a sandbox of the same name there, which the agent never checked.
func selectsContainerd(name string) bool {
	switch name {
	case "CONTAINERD_NAMESPACE", "CONTAINERD_ADDRESS", "ROOTLESSKIT_STATE_DIR":
		return true
	}
	return false
}

func holdsVar(name, val string, vars []Var) bool {
	for _, v := range vars {
		// A value too short to mask is not looked for: a "1" would take every
		// setting that is 1 from the supervisor.
		if name == v.Name || (len(v.Value.s) >= minMask && strings.Contains(val, v.Value.s)) {
			return true
		}
	}
	return false
}

// Run is the supervisor: it reads the job from stdin, runs it through exec
// with its output spooled to out.log, and writes exit.json. It returns an
// error only when it could not do that bookkeeping; the command's own failure
// is in exit.json. Each of before runs in turn ahead of exec, up to the first
// that fails.
func Run(ctx context.Context, dir string, stdin io.Reader, exec ExecFunc, before ...PreStart) error {
	// SIGTERM, or the caller's ctx, ends the command as the timeout does. It is
	// caught before anything else: Inspect reports running from the claimed
	// pid, so a Stop can come before the job is read.
	//
	// A Stop earlier still is not caught. Start records the pid as soon as the
	// supervisor is launched, and from then until this line runs (the exec,
	// the Go runtime's start, the caller's main) SIGTERM takes its default
	// action and ends the supervisor before it reads the job: the command
	// never starts, and Inspect reports Lost with Began false. The window is
	// there by construction. Start writes the pid from another process and
	// cannot know when this line has run; only a handshake back from the
	// supervisor before the pid is recorded would close it.
	sctx, stopSignal := signal.NotifyContext(ctx, syscall.SIGTERM)
	defer stopSignal()
	root, err := openDir(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	job, err := readJob(stdin)
	if err != nil {
		return err
	}
	if err := claimed(root); err != nil {
		return err
	}
	// Ahead of the spool: a supervisor that dies in here reads as one that
	// never began the command.
	var refused error
	for _, check := range before {
		if refused = check(sctx); refused != nil {
			break
		}
	}
	spool, err := root.OpenFile(outName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer spool.Close()
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	defer pr.Close()
	defer pw.Close()

	sink := &capWriter{w: spool, room: spoolCap}
	m := newMasker(sink, job.values())
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		buf := make([]byte, 32<<10)
		for {
			n, err := pr.Read(buf)
			_, _ = m.Write(buf[:n])
			if err != nil {
				_ = m.flush()
				return
			}
		}
	}()

	// The cause of ectx is latched when it first fires, so a stop that lands
	// in the grace after the timeout does not turn the timeout into a kill.
	ectx := sctx
	if job.Timeout > 0 {
		var cancel context.CancelFunc
		ectx, cancel = context.WithTimeoutCause(sctx, job.Timeout, errTimedOut)
		defer cancel()
	}
	out := Outcome{StartedAt: time.Now().UTC()}
	var code int
	var execErr error
	// inTime is whether exec returned before anything cancelled it: its exit
	// code is then the command's own, however close the stop or the deadline.
	var inTime bool
	// why is what a PreStart said, when its refusal is why nothing ran.
	var why string
	done := make(chan struct{})
	if sctx.Err() != nil {
		// Stopped before the command began, so it never begins: a runtime
		// may start it whatever the state of its context.
		execErr = context.Cause(sctx)
		close(done)
	} else if refused != nil {
		execErr, why = refused, ": "+refused.Error()
		close(done)
	} else {
		go func() {
			code, execErr = exec(ectx, job, pw)
			inTime = ectx.Err() == nil
			close(done)
		}()
	}
	select {
	case <-done:
	case <-ectx.Done():
	}
	ended := true
	if ectx.Err() != nil {
		select {
		case <-done:
		case <-time.After(killGrace):
			ended = false
		}
	}
	// inTime, code and execErr are read only when exec has returned.
	switch {
	case ended && execErr != nil:
		// Also when a stop came first: recorded as killed, a command that
		// never ran would be answered as one that did.
		out.ExitCode, out.Failure = -1, failNotStarted+why
	case ended && inTime:
		out.ExitCode = code
	case context.Cause(ectx) == errTimedOut:
		out.TimedOut, out.ExitCode = true, 124
	default:
		out.Killed, out.ExitCode = true, 143
	}
	// A process the command left behind can hold the pipe open, so the spool
	// is drained for a bounded time, and not at all once exec is abandoned.
	pw.Close()
	drain := killGrace
	if !ended {
		drain = 0
	}
	_ = pr.SetReadDeadline(time.Now().Add(drain))
	<-copied
	out.Truncated = sink.truncated
	out.EndedAt = time.Now().UTC()
	return writeExit(root, out)
}
