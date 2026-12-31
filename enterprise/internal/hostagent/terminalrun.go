// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/session"
	"github.com/brig-sh/brig/internal/wrap"
)

// TerminalSupervisorCommand is the hidden brig host subcommand that supervises
// the interactive program of one boot. The agent starts it; a person has no
// reason to.
const TerminalSupervisorCommand = "terminal-supervisor"

// terminalExec is what a terminal_start runs: the command line of the
// supervisor, and the program with its environment, which go to the supervisor
// on its standard input alone.
type terminalExec struct {
	supervisor []string
	argv       []string
	env        []execsup.Var
}

// terminalSpec is the exec that brig run would hand its terminal to for the
// sandbox of rec: the program of its profile with the arguments, the user, the
// directory and the environment of a run. The profile and the name come from the
// host's record, and home is the guest home the agent keeps for the sandbox. The
// load is that of the create, so no credential of this host is in it.
func (o sandboxOps) terminalSpec(rec sandboxRecord, home string) (brigruntime.ExecSpec, error) {
	ref, err := session.ParseRef(rec.SandboxRef)
	if err != nil {
		return brigruntime.ExecSpec{}, err
	}
	cfg, err := o.loadConfig(createRequest{Ctx: context.Background(), Profile: ref.Agent, Name: ref.Label, Home: home,
		// The policy is in force at the gateway of the sandbox since its boot,
		// and an exec does not touch it. An empty set keeps the load away from
		// the policy directory of this host.
		Policies: &wrap.PolicySet{}, NoHostCredentials: true})
	if err != nil {
		return brigruntime.ExecSpec{}, err
	}
	if cfg.VMName != rec.Sandbox {
		return brigruntime.ExecSpec{}, fmt.Errorf("the profile resolves to the sandbox %s, not %s", cfg.VMName, rec.Sandbox)
	}
	if !cfg.NoHostCredentials {
		return brigruntime.ExecSpec{}, errors.New("the program would start with the credentials of this host that its profile names")
	}
	set, err := cfg.BuildEnv()
	if err != nil {
		return brigruntime.ExecSpec{}, err
	}
	return cfg.AgentExec(set)
}

// terminalExec is terminalSpec for a supervisor on dir. As for an exec, the
// supervisor is told the sandbox and the agent's hull. The directory and the
// user are on its command line too, as they are on hull's.
//
// Only hull is served, for the reason supervisorArgv gives.
func (o sandboxOps) terminalExec(rec sandboxRecord, home, dir string) (terminalExec, error) {
	argv, err := o.supervisorArgv(dir, rec.Sandbox)
	if err != nil {
		return terminalExec{}, err
	}
	spec, err := o.terminalSpec(rec, home)
	if err != nil {
		return terminalExec{}, err
	}
	exe, bin := argv[0], argv[len(argv)-1]
	last := rec.Terminal.last()
	if last != nil && rec.Workspace.holds(last.Workspace) {
		spec.Cwd = guestWorkspace
	}
	out := terminalExec{argv: spec.Cmd,
		supervisor: []string{exe, "host", TerminalSupervisorCommand, dir, rec.Sandbox, bin, spec.Cwd, spec.User}}
	native := last.native()
	if native {
		out.argv = isolated(withSettings(spec.Cmd))
	}
	for _, v := range spec.Env {
		if native && signsIn(v.Name) {
			continue
		}
		out.env = append(out.env, execsup.Var{Name: v.Name, Value: execsup.NewValue(v.Value)})
	}
	return out, nil
}

// SuperviseTerminal is the hidden subcommand: args are the termsup directory,
// the sandbox, the hull binary, and the directory and the user in the sandbox.
// The job comes on standard input. It returns once the program's end is recorded
// and read.
func SuperviseTerminal(args []string) error {
	if len(args) != 5 {
		return errors.New("the terminal supervisor takes a directory, a sandbox, a hull binary, a directory in the sandbox and a user")
	}
	dir, sandbox, bin, cwd, user := args[0], args[1], args[2], args[3], args[4]
	if !filepath.IsAbs(dir) {
		return errors.New("the terminal supervisor takes an absolute directory")
	}
	return termsup.Run(context.Background(), dir, os.Stdin,
		func(ctx context.Context, job termsup.Job, slave *os.File, started func(*os.Process)) (termsup.Exit, error) {
			rt, err := execRuntime(ctx, sandbox, bin, preStartLimit)
			if err != nil {
				return termsup.Exit{}, err
			}
			return terminalInSandbox(ctx, rt, brigruntime.ExecSpec{Name: sandbox, Cwd: cwd, User: user}, job, slave, started)
		})
}

// terminalInSandbox runs the program of job in the sandbox of spec, through
// hull's own interactive exec on slave.
//
// Each value is marked Secret, as execInSandbox does, so that only its name is
// on a command line, whatever BRIG_ENV_ARGV says. A name the runtime reads for
// itself, such as HOME, cannot travel so: it goes where brig run puts it, on
// hull's command line. ReadsForItself says that none of those is a credential.
func terminalInSandbox(ctx context.Context, rt brigruntime.Runtime, spec brigruntime.ExecSpec, job termsup.Job, slave *os.File, started func(*os.Process)) (exit termsup.Exit, err error) {
	// A runtime that ignored the Relay would run the program on this process's
	// own streams.
	if rt.Kind() != "hull" {
		return termsup.Exit{}, fmt.Errorf("a terminal is not supported on %s", rt.Kind())
	}
	spec.Cmd, spec.TTY, spec.Counted = job.Argv, true, true
	for _, v := range job.Env {
		spec.Env = append(spec.Env, brigruntime.Var{Name: v.Name, Value: v.Value.Reveal(), Secret: !brigruntime.ReadsForItself(v.Name)})
	}
	spec.Relay = func(argv, env []string) (int, error) {
		exit, err = termsup.RunOn(ctx, slave, argv, env, started)
		return exit.Code, err
	}
	_, err = rt.Attach(spec)
	return exit, err
}
