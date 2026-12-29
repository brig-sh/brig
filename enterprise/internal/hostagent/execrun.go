// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// ExecSupervisorCommand is the hidden brig host subcommand that supervises
// one managed exec. The agent starts it; a person has no reason to.
const ExecSupervisorCommand = "exec-supervisor"

// execEndDelay is how long hull may take to end the guest's command after its
// SIGTERM before it is killed. It is under execsup.KillGrace, so the
// supervisor sees hull gone before it gives up on it.
const execEndDelay = 5 * time.Second

// pauseReadLimit bounds the pause read of a managed exec, which comes before
// the job's timeout starts and so is not bounded by it.
const pauseReadLimit = 10 * time.Second

// supervisorArgv is the command line of the supervisor of one exec: this
// binary, the hidden subcommand, the exec's directory, the sandbox and the
// hull the agent drives. An execsup.Job names no sandbox, and the supervisor
// may not find the agent's hull by itself: execsup drops a setting of the
// agent's that holds one of the job's values, BRIG_RUNTIME_BIN included.
//
// Only hull is served: its Attach takes a Relay, which is what lets the
// output go to the spool and the exec end when it is cancelled.
func (o sandboxOps) supervisorArgv(dir, sandbox string) ([]string, error) {
	if o.rt == nil {
		return nil, errors.New(noRuntime(o.rtErr).Detail)
	}
	full, ok := o.rt.(brigruntime.Runtime)
	if !ok {
		return nil, errors.New("exec is not supported on the runtime found on this host")
	}
	if kind := full.Kind(); kind != "hull" {
		return nil, fmt.Errorf("exec is not supported on %s", kind)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// The supervisor runs in /, where a relative path is another file.
	bin, err := filepath.Abs(full.Bin())
	if err != nil {
		return nil, err
	}
	return []string{exe, "host", ExecSupervisorCommand, dir, sandbox, bin}, nil
}

// SuperviseExec is the hidden subcommand: args are the exec's directory, its
// sandbox and the hull binary, and the job comes on standard input. It returns
// once the exec's outcome is recorded.
func SuperviseExec(args []string) error {
	if len(args) != 3 {
		return errors.New("the exec supervisor takes a directory, a sandbox and a hull binary")
	}
	dir, sandbox, bin := args[0], args[1], args[2]
	// The job is taken off the pipe first, so the agent, which writes it
	// there, does not wait for the pause read.
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return errors.New("the exec supervisor cannot read the job")
	}
	// Ahead of execsup.Run, which starts the job's timeout: that time is the
	// command's alone. A refusal is returned from the exec, so that it is
	// recorded as a command that was not started.
	rt, refused := execRuntime(sandbox, bin, pauseReadLimit)
	return execsup.Run(context.Background(), dir, bytes.NewReader(input), func(ctx context.Context, job execsup.Job, out *os.File) (int, error) {
		if refused != nil {
			return 0, refused
		}
		return execInSandbox(ctx, rt, sandbox, job, out)
	})
}

// execRuntime is the runtime an exec of sandbox runs on, the hull at bin. It
// is an error when the sandbox is paused, or when that is not known within
// limit.
func execRuntime(sandbox, bin string, limit time.Duration) (brigruntime.Runtime, error) {
	// The agent's hull, whatever this process was left of the settings that
	// name it.
	for name, value := range map[string]string{"BRIG_RUNTIME": "hull", "BRIG_RUNTIME_BIN": bin} {
		if err := os.Setenv(name, value); err != nil {
			return nil, err
		}
	}
	rt, err := brigruntime.Detect()
	if err != nil {
		return nil, err
	}
	// The read takes no context, so one past limit is left behind. Its `ps`
	// is not killed, and may outlive this process.
	read := make(chan error, 1)
	go func() { read <- wrap.PausedRefusal(rt, sandbox) }()
	select {
	case err := <-read:
		return rt, err
	case <-time.After(limit):
		return nil, fmt.Errorf("cannot tell whether the sandbox is paused: no answer in %v", limit)
	}
}

// execInSandbox runs job in sandbox through hull, with the command's stdout
// and stderr both out, and ends it when ctx is cancelled.
//
// Each value is marked Secret, so it travels in hull's own environment and
// only its name is on a command line, whatever BRIG_ENV_ARGV says. A name the
// runtime reads for itself, such as HOME, cannot travel so, and the runtime
// refuses it.
func execInSandbox(ctx context.Context, rt brigruntime.Runtime, sandbox string, job execsup.Job, out *os.File) (int, error) {
	// A runtime that ignored the Relay would run the command on this
	// process's own streams, deaf to ctx.
	if rt.Kind() != "hull" {
		return 0, fmt.Errorf("exec is not supported on %s", rt.Kind())
	}
	argv := job.Argv
	if job.Script != "" {
		argv = []string{"sh", "-c", job.Script}
	}
	spec := brigruntime.ExecSpec{Name: sandbox, Cmd: argv, Relay: func(argv, env []string) (int, error) {
		return runInto(ctx, argv, env, out)
	}}
	for _, v := range job.Env {
		spec.Env = append(spec.Env, brigruntime.Var{Name: v.Name, Value: v.Value.Reveal(), Secret: true})
	}
	return rt.Attach(spec)
}

// runInto runs argv with env, no input, and both its output streams on out,
// and returns its exit code. When ctx is cancelled it sends SIGTERM, which
// hull passes on to the guest's command, and SIGKILL after execEndDelay: a
// hull killed outright on Linux leaves the command running in the guest. An
// error means argv was not started.
func runInto(ctx context.Context, argv, env []string, out *os.File) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = execEndDelay
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	err := cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		if cmd.ProcessState != nil {
			// Wait returns ctx's error for a hull that exits 0 after the
			// signal. Passed on, it would say that the command never started.
			return cmd.ProcessState.ExitCode(), nil
		}
		return 0, err
	}
	// A hull that a signal ended has no exit code of its own; the shell's
	// convention gives it one.
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return ee.ExitCode(), nil
}
