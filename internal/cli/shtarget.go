package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/stack"
	"github.com/brig-sh/brig/internal/wrap"
)

// `brig sh --target`, `brig exec --target` and `brig info --target`: the
// verbs that reach a session of a Brigfile target that is already there.
//
// They find the session as stop and rm do, from the project root, the target
// and the session name, and they do not read the Brigfile. So they reach a
// session whose Brigfile is gone or has lost the target.
//
// They never boot. A run of a target boots only what you approved, and the
// approval is asked by `brig run --target`, which reads the Brigfile. A sh
// that started a stopped session would boot a configuration nobody looked at,
// so a session that is not running is refused, naming the run that starts it.
//
// A command run here is handed no credential. The profile that names them is
// in the Brigfile, which is not read, and reading it would hand the guest
// what the repository says now, which the guest can write. So no binding is
// resolved from the host, and no route or MCP token is minted for it. It is
// handed the project as its working directory, BRIG_PROJECT and the HOME the
// run recorded. The sandbox keeps the environment it was booted with, which
// can hold what the run bound, and a runtime may give that to every process in
// it. That is the run's, approved with it, and the same
// command run through `brig sh <ref>` sees it too.

// shTarget is `brig sh --target` and `brig exec --target`.
func shTarget(verb string, opts options, tail []string, wantJSON bool) error {
	// Before the runtime is asked anything, as `brig sh <ref>` reads its
	// command before anything boots.
	if verb == "sh" {
		if err := checkShellCommand(tail); err != nil {
			return err
		}
	} else if len(tail) == 0 {
		return usagef("exec needs a command, for example `brig exec --target dev -- ls`")
	}
	if err := refuseBootFlags(verb, opts); err != nil {
		return err
	}
	at, err := findProjectSession(opts, true)
	if err != nil {
		return err
	}
	cfg, ref := at.cfg, at.ref
	cfg.TTY = opts.ttyMode
	cfg.ExecUser, cfg.ExecCwd = opts.user, opts.cwd
	// Refused for every target, before the policy source is asked.
	cfg.ExecEnv = opts.env
	if err := cfg.ExecEnvRefusal(); err != nil {
		return err
	}
	if err := askPolicySource(cfg, ref); err != nil {
		return err
	}
	if jsonRun != nil {
		jsonRun.ref, jsonRun.sandbox = ref.String(), cfg.VMName
		cfg.NoSpinner = true
	}
	// Before the runtime is asked about the sandbox: this runtime cannot see
	// a sandbox another one booted. See (*Config).RuntimeRefusal.
	if err := cfg.RuntimeRefusal(); err != nil {
		return err
	}
	if err := wrap.PausedRefusal(cfg.Runtime, cfg.VMName); err != nil {
		return err
	}
	running, err := cfg.Runtime.Running(cfg.VMName)
	if err != nil {
		return err
	}
	if !running {
		return notFoundf("%s is not running, and `brig %s --target` does not start it: a run of a target "+
			"boots only what you approve. `%s` starts it", ref, verb, ref.command("run"))
	}
	// As `brig sh <ref>` does: a change the guest made to the project's .git
	// is named before the reader follows with git on the host.
	wrap.CheckSandboxGit(cfg.VMName, verbosity)

	// Empty, and on purpose. See the comment at the top of this file.
	var set creds.Set
	profileName := cfg.Profile.Name
	if verb == "sh" {
		if wantJSON {
			code, err := cfg.ShellAttached(set, tail, shellTTY(cfg, tail))
			if err != nil {
				return err
			}
			return emitAgentRun(code)
		}
		if relayAs(cfg, ref.String(), profileName) {
			code, err := cfg.ShellAttached(set, tail, shellTTY(cfg, tail))
			if err != nil {
				return err
			}
			return &agentExit{code: code}
		}
		return cfg.Shell(set, tail, shellTTY(cfg, tail))
	}
	if relayAs(cfg, ref.String(), profileName) {
		code, err := cfg.ExecAttached(set, tail, execTTY(cfg))
		if err != nil {
			return err
		}
		return &agentExit{code: code}
	}
	return cfg.Exec(set, tail, execTTY(cfg))
}

// askPolicySource asks the build's policy source about the session, as
// `brig sh <ref>` asks it through Load. A build that embeds brig can refuse a
// run there, as an enterprise build does for a host whose lease is refused,
// and a command into a running sandbox is refused with it. What the source
// supplies is not used: nothing boots, so there is no policy to apply. The
// run asks with the same names a run of the target does.
func askPolicySource(cfg *wrap.Config, ref projectRef) error {
	if policySourceHook == nil {
		return nil
	}
	run := wrap.PolicyRun{Profile: cfg.Profile.Name, Sandbox: cfg.VMName, Project: cfg.Project,
		Target: ref.target, Verbosity: verbosity}
	if _, err := policySourceHook(context.Background(), run); err != nil {
		var refusal *wrap.PolicyRefusal
		if errors.As(err, &refusal) {
			return err
		}
		return fmt.Errorf("the policy source failed, so the command did not run: %w", err)
	}
	return nil
}

// refuseBootFlags refuses a flag that only shapes a boot, on a line that
// reaches a session of a target. Nothing boots there, and a flag that does
// nothing is worse than a refusal: `brig sh --target dev --mem 8192` would
// read as a shell with more memory.
func refuseBootFlags(verb string, opts options) error {
	o := opts.load
	var name string
	switch {
	case o.Image != "":
		name = "--image"
	case o.Mem != 0:
		name = "--mem"
	case o.CPUs != 0:
		name = "--cpus"
	case opts.offline:
		name = "--offline"
	case o.Network != "":
		name = "--network"
	case o.Isolation != "":
		name = "--isolation"
	case len(o.Publish) > 0:
		name = "--publish"
	case o.Skills:
		name = "--skills"
	case opts.detach:
		name = "-d"
	default:
		return nil
	}
	return usagef("%s goes with `brig run --target <name>`, not `brig %s --target`, which reaches a "+
		"session that is already running and boots nothing", name, verb)
}

// infoTarget is `brig info --target`: what brig knows about a session of a
// target without reading its Brigfile. `brig plan --target` is what a run of
// it gets, which needs the Brigfile.
func infoTarget(opts options, wantJSON bool) error {
	if err := refuseBootFlags("info", opts); err != nil {
		return err
	}
	at, err := findProjectSession(opts, true)
	if err != nil {
		return err
	}
	cfg, ref := at.cfg, at.ref
	d, err := targetSessionData(cfg, ref)
	if err != nil {
		return err
	}
	if wantJSON {
		return writeJSONDocument(cfg.Out, "TargetSession", d)
	}
	printTargetSession(cfg.Out, d, ref)
	return nil
}

// TargetSessionDocument is the TargetSession payload of `brig info --target
// --json`. Every field is a fact brig recorded or the runtime reported. None
// is read from the Brigfile, and none carries a credential.
type TargetSessionDocument struct {
	Target  string `json:"target"`
	Session string `json:"session,omitempty"`
	Sandbox string `json:"sandbox"`
	// State is running, paused or stopped. A session that is not there is a
	// not-found, not a state.
	State   string               `json:"state"`
	Runtime string               `json:"runtime"`
	Project TargetSessionProject `json:"project"`
	Home    TargetSessionHome    `json:"home"`
	Profile string               `json:"profile,omitempty"`
	// Brigfile is the file the session was last started from, when brig
	// recorded one. It may be gone.
	Brigfile string `json:"brigfile,omitempty"`
	// Services are the services of its stack that brig started. Omitted when
	// there are none.
	Services []TargetSessionService `json:"services,omitempty"`
}

// TargetSessionService is one service of the session's stack.
type TargetSessionService struct {
	Name    string `json:"name"`
	Sandbox string `json:"sandbox"`
	// State is running or stopped.
	State string `json:"state"`
}

// TargetSessionProject is where the project is on the host and in the guest.
type TargetSessionProject struct {
	Host  string `json:"host"`
	Guest string `json:"guest"`
}

// TargetSessionHome is the session's guest home on the host, and where it is
// mounted in the guest when brig recorded that.
type TargetSessionHome struct {
	Host  string `json:"host"`
	Guest string `json:"guest,omitempty"`
}

func targetSessionData(cfg *wrap.Config, ref projectRef) (TargetSessionDocument, error) {
	if err := cfg.RuntimeRefusal(); err != nil {
		return TargetSessionDocument{}, err
	}
	present, err := projectSandboxPresent(cfg.Runtime, cfg.VMName)
	if err != nil {
		return TargetSessionDocument{}, err
	}
	if !present {
		return TargetSessionDocument{}, notFoundf("brig has a record of %s, but the runtime has no sandbox %s. "+
			"`%s` starts it again, and `%s` forgets it", ref, cfg.VMName, ref.command("run"), ref.command("rm"))
	}
	running, err := cfg.Runtime.Running(cfg.VMName)
	if err != nil {
		return TargetSessionDocument{}, err
	}
	state := "stopped"
	if running {
		state = "running"
	}
	if pr, ok := cfg.Runtime.(runtime.PauseReader); ok {
		paused, err := pr.Paused(cfg.VMName)
		if err != nil {
			return TargetSessionDocument{}, err
		}
		if paused {
			state = "paused"
		}
	}
	started, err := stack.Of(cfg.VMName)
	if err != nil {
		return TargetSessionDocument{}, err
	}
	var services []TargetSessionService
	for _, svc := range started {
		s := TargetSessionService{Name: svc.Service, Sandbox: svc.Name, State: "stopped"}
		if up, err := cfg.Runtime.Running(svc.Name); err != nil {
			return TargetSessionDocument{}, err
		} else if up {
			s.State = "running"
		}
		services = append(services, s)
	}
	tg, _ := cfg.TargetOf()
	return TargetSessionDocument{
		Target:   ref.target,
		Session:  ref.session,
		Sandbox:  cfg.VMName,
		State:    state,
		Runtime:  cfg.Runtime.Kind(),
		Project:  TargetSessionProject{Host: cfg.Project, Guest: cfg.GuestProject},
		Home:     TargetSessionHome{Host: cfg.Workspace, Guest: cfg.Profile.GuestHome},
		Profile:  cfg.Profile.Name,
		Brigfile: tg.Brigfile,
		Services: services,
	}, nil
}

func printTargetSession(w io.Writer, d TargetSessionDocument, ref projectRef) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	row := func(k, v string) { fmt.Fprintf(tw, "%s\t%s\n", k, v) }
	row("TARGET", d.Target)
	if d.Session != "" {
		row("SESSION", d.Session)
	}
	row("SANDBOX", d.Sandbox)
	row("STATE", d.State)
	row("RUNTIME", d.Runtime)
	if d.Profile != "" {
		row("PROFILE", d.Profile)
	}
	row("PROJECT", d.Project.Host+" (mounted at "+d.Project.Guest+")")
	home := d.Home.Host
	if d.Home.Guest != "" {
		home += " (mounted at " + d.Home.Guest + ")"
	}
	row("HOME", home)
	if d.Brigfile != "" {
		row("BRIGFILE", d.Brigfile)
	}
	for _, s := range d.Services {
		row("SERVICE", s.Name+" "+s.State+" (sandbox "+s.Sandbox+")")
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\n`%s` shows what a run of it gets. `%s` runs a command in it, and hands it no credential.\n",
		ref.command("plan"), ref.command("sh"))
}
