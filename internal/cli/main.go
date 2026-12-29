// Package cli is the brig command, which runs a coding agent in a sandbox.
// cmd/brig is only a main that calls Main, so that another build of brig can
// link the same command line.
//
// The sandbox is a microVM, and brig is not: it resolves your credentials on
// the host, forwards them in per exec, mounts a workspace as the agent's home,
// verifies the guest image, and delegates every mechanical operation to hull
// underneath, on macOS and on Linux. The product logic lives in internal/wrap
// and is shared by both, so the two operating systems cannot drift apart.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/session"
	"github.com/brig-sh/brig/internal/telemetry"
	"github.com/brig-sh/brig/internal/wrap"
)

// sandboxPrefix is how brig recognises its own sandboxes in a runtime that
// may be running other things. It is the same mark wrap stamps onto every
// sandbox name, taken from there so the two cannot drift: ls and `rm --all`
// select on exactly what Load refuses to let BRIG_NAME drop.
const sandboxPrefix = wrap.NamePrefix

const usage = `brig -- run a coding agent in a sandbox

usage:
  brig run  <ref> [project] [args...]            start the sandbox and run it. A
                                                 project is mounted at
                                                 /work/<name>, and the agent
                                                 starts there
  brig run  --target NAME [-f PATH] [-- args...]  run a target of this repository's
                                                 Brigfile, once you approve what
                                                 it runs. A bare brig run runs
                                                 its default target
  brig sh   <ref> [command...]                   a login shell inside the sandbox,
                                                 or one command in it
  brig sh   <ref> -c '<script>'                  a script, run by the login shell
  brig stop <ref>                                stop the sandbox, keep it
  brig rm   <ref> [--dry-run]                    stop and remove the sandbox
  brig rm   <ref> --forget [--dry-run]           forget a session whose runtime
                                                 is gone, and keep its home
  brig rm   --all [--dry-run] [-y]               list every brig sandbox, confirm,
                                                 then stop and remove them
  brig ls   [-q]                                 list sandboxes; -q prints the refs
  brig logs <ref> [--follow] [--tail N] [--raw]  stream the sandbox's log
  brig logs --gateway [<ref>]                    the gateway's log: the shared
                                                 one, or with a ref the gateway
                                                 serving that sandbox alone
  brig info <ref>                                print the execution envelope and the
                                                 full environment, by name. Fails
                                                 if a required secret is missing
  brig plan <ref> [project]                      the mounts, network, policies
                                                 and credentials by name that a
                                                 run gets. Opens no secret, and
                                                 marks a missing one unresolved
  brig plan --target NAME [-f PATH]              the same for a target of this
                                                 repository's Brigfile
  brig network ls        <ref>                   the ports a sandbox publishes
  brig network publish   <ref> PORT...           open a guest port on the host
  brig network unpublish <ref> PORT...|--all     close one again
  brig agent ls|show|new|edit|rm|import|export   the agents you can run
  brig policy ls|create|edit|show|rm             manage policies
  brig policy attach|detach <policy> <profile>   bind or unbind a policy,
                                                 [-n NAME] for one session
                                                 instead of every run
  brig policy check <profile> [-n NAME]          what is bound to a run, and
                                                 whether brig can enforce it
  brig secret create|read|update|delete|ls       keep secrets in your keyring
  brig secret import <profile>                   fill a profile's secrets from
                                                 your host, once
  brig broker revoke|reinstate <sandbox>         revoke a sandbox's broker
                                                 access until it is reinstated
  brig broker revoked                            list the revoked sandboxes
  brig broker grant|ungrant <sandbox>            place a credential with the
                                                 broker for one route or MCP
                                                 server, or revoke it
  brig telemetry status|on|off                   report what is counted, or
                                                 turn the counting on or off
  brig target ls [-f PATH]                       the targets of this repository's
                                                 Brigfile
  brig config [--target NAME] [-f PATH]          what the Brigfile declares, and
                                                 where each part comes from
  brig init [-f PATH]                            write a starter Brigfile
  brig doctor [<agent>]                          check the host, runtime and, given an agent, its image
  brig report [<ref>]                            write a diagnostic report to attach to an issue
  brig completion bash|zsh|fish                  a completion script for your shell
  brig version

A <ref> is the session. claude is that agent's default session, and
claude@refactor is a session of its own, with its own guest home, its own
sandbox, and the label reaching the agent as its display name. A label brig
would have to rewrite is refused rather than rewritten. brig ls prints the ref
of every sandbox, and every verb above takes one.

global flags (left of the command, as in: brig -q run claude):
      --verbose          the execution envelope, brig's own progress and the
                         runtime's own output. No short form: -v belongs to
                         the agents
  -q, --quiet            identifiers and errors only, for a script. It drops
                         brig's warnings; with ls it prints the refs, one per
                         line. A verification that did not hold is printed
                         even here
      --json             machine-readable output, for the read verbs: ls, info,
                         plan, agent ls, secret ls, target ls, config, doctor,
                         version and the network verbs. Also accepted after
                         the verb (brig ls --json). Every other verb refuses it
      --json (with run)  run the agent as a child and, after it exits, print one
                         JSON line with its exit status, so a script can tell
                         "brig refused" from "the agent failed"
Within one apiVersion the JSON only ever gains fields, never renames or drops
one, and no field carries a credential value. A script written against it
keeps parsing, and a machine-readable dump stays a place a secret cannot leak.

flags (before the agent's own arguments; -- ends brig's parsing):
      --image IMAGE      guest image to boot
      --home PATH        host directory to mount as the guest home
      --no-project       with run or plan: this session's project is not
                         mounted, whatever it ran with last
      --new              with run: start a new session, and refuse with exit 9
                         when it exists
      --mem MB           guest memory
      --cpus N           guest vCPUs
  -d, --detach           with run: start the sandbox and exit
      --skills           copy your own ~/.claude skills and plugins into the
                         guest home; the host copy is never written
                         (or BRIG_SKILLS=1)
      --network MODE     shared, isolated or offline (or BRIG_NETWORK)
      --offline          shorthand for --network offline: the agent runs, the
                         workspace is there, nothing leaves
      --tty              run the command on a guest terminal, even when brig's
                         stdin or stdout is a pipe
      --no-tty           run the command on plain pipes, even at a terminal:
                         stdout and stderr stay apart and bytes are unchanged
      --user USER        with sh: run the command as this guest user, a name
                         or a number, optionally USER:GROUP
      --workdir DIR      with sh: run the command in this guest directory
      --instance ID      with sh, stop and rm: act only on this boot of the
                         sandbox, and refuse with exit 9 when it is another.
                         brig --json run and brig --json ls print the ID
      --pass-env NAME    with sh: give the command this variable of brig's own
                         environment; repeatable. A name, never NAME=value
      --isolation MODE   microvm: refuse the run unless brig can show the guest
                         gets a kernel of its own. No variable sets it, so
                         none can weaken it
      --publish PORT     open a guest port on the host. Repeatable. No short
                         form: -p belongs to the agents

A published port is 3000 (the same port on both sides), 8080:80 (a host port
and the guest port behind it), 127.0.0.1:8080:80 (an explicit host address) or
5353:53/udp. It binds to 127.0.0.1 unless the address says otherwise, so the
port is reachable from this machine and not from the network this machine is
on. Every one of them is named in the execution envelope. A port stays with
the sandbox until brig network unpublish, so a later run offers it again.

By default a run prints what you have to act on, then the agent: warnings,
errors, and one line saying verification held. The execution envelope, brig's
own progress and the runtime's output wait for --verbose. A boot that fails
quotes what the runtime said whether or not you asked. brig info prints the
envelope on demand, without booting anything.

The sandbox keeps running between commands, so a second run is immediate.
The guest home is a host directory. It survives brig stop, and brig rm
deletes it unless you named it with --home or BRIG_WORKSPACE.

Any Linux CLI in an OCI image runs under brig, if the image also carries the
utilities brig uses to set the sandbox up and deliver the credential: a shell
(sh and bash), plus cat, stat, chown, mkdir, mount and /bin/true. A stock
distro image has them; a scratch image with only your binary does not. An
agent entry just saves you spelling out the image and its credential variables
every time: copy the closest one and edit it, with
  brig agent new mine --from claude, then brig agent edit mine
Building an image for one is documented at
  https://github.com/brig-sh/community-images/blob/main/docs/bring-your-own-image.md

settings (BRIG_<AGENT>_<KEY> wins over BRIG_<KEY>; docs/cli.md has them all):
  BRIG_WORKSPACE       host directory mounted as the guest home
  BRIG_IMAGE           guest image
  BRIG_PULL            missing (default) | always | never
  BRIG_SKILLS          1 to copy your ~/.claude skills and plugins into the guest
  BRIG_FORWARD_ENV     replaces the env-sourced bindings, space-separated
  BRIG_GIT_CONFIG      1 to write the guest git-over-HTTPS files
  BRIG_VERIFY          warn (default) | require | off: guest image signature
  BRIG_PROFILE_DIR     where your own profiles live
  BRIG_RUNTIME         hull
`

// Options are what one build of brig adds to the command line every build
// shares.
type Options struct {
	// Edition names the build, "community" or "enterprise". brig version
	// prints it.
	Edition string
	// Commands are the verbs this build adds.
	Commands []Command
	// Attach, when set, is asked before each attached run on a runtime that
	// can hand the attached exec to a relay. It returns the function that
	// runs that exec, or nil for a run that goes the way it always has. It
	// must touch neither the network nor the disk, and may wait a bounded time
	// for the keychain: the runtime calls the
	// function it returns only once the exec's command is built, and that
	// function may return ErrRelayDeclined before it runs anything.
	// Brig Community sets none.
	Attach func(AttachedRun) func(argv, env []string) (int, error)
	// PolicySource, when set, supplies policies for each run that starts a
	// sandbox: brig run, brig sh and brig exec, with a profile or with
	// --target. It is called once per run, before the sandbox boots or is
	// reused. wrap.PolicySource says what the set it returns owns and what
	// of the run's own policies stays. A nil set leaves them as they are,
	// and an error stops the run. brig plan, info and the other verbs do
	// not call it. Brig Community sets none.
	PolicySource wrap.PolicySource
	// MCPCredential, when set, supplies the credential of a run's preset MCP
	// servers. brig run, sh and exec, with a profile or with --target, call
	// it to start the run. brig plan and info call it with Preview set, so a
	// preview shows the source the run would use. A build that sets none
	// refuses a preset server that names no credential. See
	// wrap.MCPCredential.
	MCPCredential wrap.MCPCredential
	// Booted, when set, is told of each sandbox a run boots: brig run, sh and
	// exec, with a profile or with --target, on every runtime, attached or
	// not. It is called once per boot, before brig waits for the guest to
	// answer, and never for a sandbox the run found up. brig plan, info, stop
	// and the other verbs boot nothing and never call it. Brig Community sets
	// none. See wrap.Options.Booted.
	Booted func(wrap.BootedRun)
}

// Command is a verb that a build adds to the command line.
type Command struct {
	// Verb is the word that runs the command.
	Verb string
	// Synopsis is the command's lines in brig help, set in that text's
	// columns and ending in a newline.
	Synopsis string
	// Usage is what brig <verb> --help and brig help <verb> print.
	Usage string
	// Complete returns the words that may stand at the cursor, which holds
	// cur, after the words rest. nil offers nothing.
	Complete func(rest []string, cur string) []string
	// Run runs the command with the words after the verb, and prints its
	// output to out.
	Run func(out io.Writer, args []string) error
	// Uncounted keeps telemetry from counting the command, as it does not
	// count brig telemetry or brig completion. Leave it false for a command
	// that a person runs and the event should name.
	Uncounted bool
	// Hidden keeps the command out of brig help and completion, and gives it
	// no brig help <verb> text; dispatch still runs it. It is for a command
	// that another program runs, which a person has no reason to type. A
	// hidden command whose verb is one every build has, which a build adds
	// to stand in for that verb, may set Usage to replace the verb's text:
	// without it, brig <verb> --help and brig help <verb> answer with the
	// core's text before the command runs, and never say what it added.
	Hidden bool
}

// The build's additions, which Main records before it reads the line.
var (
	// edition is the build brig version names.
	edition = "community"
	// commands are the verbs the build added, keyed by verb.
	commands = map[string]Command{}
	// policySourceHook is the build's PolicySource, nil for a build that sets
	// none.
	policySourceHook wrap.PolicySource
	// mcpCredentialHook is the build's MCPCredential, nil for a build that
	// sets none.
	mcpCredentialHook wrap.MCPCredential
	// bootedHook is the build's Booted, nil for a build that sets none.
	bootedHook func(wrap.BootedRun)
	// usageText is usage with the added verbs' lines.
	usageText = usage
)

// previewMCPCredential wraps hook for a verb that only reports a run: it
// sets Preview, so the hook knows that the run never reaches its Prepare.
func previewMCPCredential(hook wrap.MCPCredential) wrap.MCPCredential {
	if hook == nil {
		return nil
	}
	return func(ctx context.Context, run wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
		run.Preview = true
		return hook(ctx, run)
	}
}

// usageAnchor is the line of usage that the added verbs' lines go above.
const usageAnchor = "  brig telemetry status|on|off"

// register records o, so that dispatch runs each added verb, and help and
// completion name it as they name the verbs every build has, unless it is
// hidden.
func register(o Options) {
	if o.Edition != "" {
		edition = o.Edition
	}
	attachHook = o.Attach
	policySourceHook = o.PolicySource
	mcpCredentialHook = o.MCPCredential
	bootedHook = o.Booted
	for _, c := range o.Commands {
		commands[c.Verb] = c
		if c.Hidden {
			if _, core := verbUsages[c.Verb]; core && c.Usage != "" {
				verbUsages[c.Verb] = c.Usage
			}
			continue
		}
		verbs = append(verbs, c.Verb)
		verbUsages[c.Verb] = c.Usage
		usageText = strings.Replace(usageText, usageAnchor, c.Synopsis+usageAnchor, 1)
	}
	slices.Sort(verbs)
}

// enterpriseOnly are the verbs only Brig Enterprise has, each with what it
// does. A build that does not add one answers it with a hint rather than as
// an unknown word, since the reader typed a real command.
var enterpriseOnly = map[string]string{
	"login":  "log in to NOFire AI",
	"logout": "log out of NOFire AI",
	"host":   "show the host record of a NOFire AI deployment",
}

// enterpriseOnlyf is the refusal of a verb only Brig Enterprise has.
func enterpriseOnlyf(verb string) error {
	return fmt.Errorf("brig %s is part of Brig Enterprise, and this is Brig Community. Install Brig Enterprise to %s",
		verb, enterpriseOnly[verb])
}

// Main runs brig on os.Args with what o adds, and exits the process.
func Main(o Options) {
	register(o)
	defer func() {
		if r := recover(); r != nil {
			handlePanic(r)
		}
	}()
	startTelemetry = telemetry.Start
	telemetry.SpawnUploader = spawnUploader
	err := run(os.Args[1:])
	if err == nil {
		finishTelemetry(nil)
		return
	}
	// The agent ran under --json: its own exit status is brig's, its output has
	// already gone to the inherited streams, and runAgent has already printed the
	// one-line Run object. brig adds nothing -- no "brig:" line, no second object
	// -- it just returns what the agent returned.
	var ae *agentExit
	if errors.As(err, &ae) {
		finishTelemetry(err)
		os.Exit(ae.code)
	}
	wrap.Stderr.Error(err.Error())
	// After the message, so whatever the event waits for is not in front of
	// it.
	finishTelemetry(err)
	// The exit status is a stable, documented set: a script can tell "you
	// asked for the wrong thing" from "it ran and failed" from "the sandbox
	// could not be verified" without parsing the message. exitCode owns the
	// mapping; docs/cli.md documents it. A run refused for any reason still
	// exits non-zero, so a stop or a boot that removed or started nothing
	// never reads as success.
	os.Exit(exitCode(err))
}

// run is the entry point dispatch is wrapped in, so the --json run/sh path has
// one place to print its Run object when brig refuses.
//
// A refusal -- an unknown agent, a boot that would not come up -- returns from
// deep inside dispatch as an ordinary error, at a depth that knows nothing about
// --json. The success and detach paths print their own object, where the exit
// status and the sandbox name are known; this catches the other half, so every
// --json run ends in exactly one Run line whether the agent started or not. The
// object carries stage "brig" and the reason, and brig's exit is the class the
// error maps to -- the object is what tells "brig refused" from "the agent
// exited non-zero", not the number.
//
// jsonRun is nil unless this invocation is a --json run or sh, so an ordinary
// command's errors are untouched.
func run(args []string) error {
	jsonRun = nil
	err := dispatch(args)
	if err == nil || jsonRun == nil {
		return err
	}
	var ae *agentExit
	if errors.As(err, &ae) {
		// The agent ran; its object is already printed. Leave it to main.
		return err
	}
	_ = writeRunObject("brig", exitCode(err), err.Error(), "")
	return err
}

// usageError is a command that was typed wrong: an unknown flag, a stray
// argument, a token in a place nothing consumes it. It carries the exit code
// apart from an ordinary failure, and its message names the token at fault so
// the reader knows which word to fix.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// usagef builds a usageError the way fmt.Errorf builds an ordinary one.
func usagef(format string, a ...any) error { return &usageError{fmt.Sprintf(format, a...)} }

// Usagef is usagef, for a command a build adds: its error exits 2 as every
// usage error does.
func Usagef(format string, a ...any) error { return usagef(format, a...) }

// notFoundError is a name that resolves to nothing: a profile brig does not
// have, or a sandbox that is not there. It carries its own exit code so a
// script can tell "no such thing" apart from a run that started and failed.
type notFoundError struct{ msg string }

func (e *notFoundError) Error() string { return e.msg }

// notFoundf builds a notFoundError the way fmt.Errorf builds an ordinary one.
func notFoundf(format string, a ...any) error { return &notFoundError{fmt.Sprintf(format, a...)} }

func dispatch(args []string) error {
	// The global position first, so a flag written left of the verb is named
	// rather than read as a command.
	g, verbLine, err := parseGlobal(args)
	if err != nil {
		return err
	}
	// And how much this invocation says, before anything says it. That is what
	// the global position buys: `brig -q run claude` is quiet from the first
	// line, the notices about profiles below included.
	verbosity = g.verbosity()
	globalJSON = g.json
	if len(verbLine) == 0 {
		// No verb: a bare `brig`, or global flags and nothing to do with them.
		fmt.Print(usageText)
		return nil
	}
	verb, rest := verbLine[0], verbLine[1:]
	// Asking a verb for help is a question, not a mistake, so it is answered
	// before the verb runs -- from the same text `brig help <verb>` reads, so
	// the two spellings cannot drift. A help flag is read wherever brig's own
	// flags can stand before the ref: `brig run -d --help` asks the same
	// question as `brig run --help`. Once the ref is named, `--help` is the
	// agent's word and is forwarded, which is what keeps
	// `brig run <ref> --help` working.
	if text, ok := verbUsages[verb]; ok && helpRequested(verb, rest) {
		fmt.Print(text)
		return nil
	}
	// rm's --dry-run, read off the line in the switch below and acted on where
	// the run line reaches rm, after the ref has been resolved to a sandbox.
	rmDryRun := false
	rmForget := false

	// Completion is answered before the notices below, and that ordering is the
	// whole of its output contract: a profile that would not parse, a legacy
	// directory, a retiring key -- every one of them is a line on stderr, and a
	// line printed on a keystroke lands in the middle of what is being typed.
	// The engine loads the profiles it needs itself, silently.
	if verb == completeVerb {
		// The scripts pass `--` before the words they collected, so that a
		// current word spelled like a flag reaches the engine as a word rather
		// than being read as one of brig's own. It is a guard, not one of those
		// words, so it is dropped here -- a `--` the reader actually typed
		// stands further along the line and still ends brig's parsing.
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		completeCmd(os.Stdout, rest)
		return nil
	}

	// A removed verb is refused before anything else reads the line, so it
	// loads no profile, is not answered by the --json refusal below, and
	// starts nothing. A usage error rather than an unknown command: the word
	// was brig's own, and the reader needs the one that replaced it.
	if now, ok := removedVerbs[verb]; ok {
		return removedf("brig "+verb, now)
	}

	// Before the profiles are read, because it decides where they are read
	// from: a directory brig no longer reads is refused rather than replaced
	// with the built-ins in silence.
	if err := profile.RemovedDirSetting(); err != nil {
		return err
	}
	// A setting of the runtime brig no longer drives is refused the same way,
	// before anything boots, rather than left unread.
	if err := runtime.RemovedSettings(); err != nil {
		// A --json run or sh still ends in a Run object, as one refused for
		// BRIG_RUNTIME does.
		startJSONRun(verb, rest)
		return err
	}
	// Profiles are read before anything looks a name up, so a file can stand
	// in for a built-in. A broken file is reported and skipped rather than
	// taking down the profile you were actually asking for.
	if err := profile.Load(profile.Dir()); err != nil {
		warnf("%s", err)
	}
	// Files left in the pre-profile directory are read by nothing and look
	// exactly like files that work: the profile they were pinning silently
	// reverts to brig's own. Nothing is moved for you -- these name credential
	// variables, and there is no safe guess about which you still want.
	if hint := profile.LegacyHint(); hint != "" {
		warnf("%s", hint)
	}
	// After the profiles, which a bare ref is looked up in, and before
	// anything boots: the question, when there is one, comes first.
	beginTelemetry(verb)
	// --json in the global position is refused here, before the verb runs, when
	// the verb has no JSON form. The run-line spelling is refused later, where
	// opts.json is known; this catches the canonical position. See
	// jsonUnsupportedf.
	if globalJSON && !verbTakesGlobalJSON(verb, rest) {
		return jsonUnsupportedf(verb)
	}

	if c, ok := commands[verb]; ok {
		return c.Run(os.Stdout, rest)
	}
	if _, ok := enterpriseOnly[verb]; ok {
		return enterpriseOnlyf(verb)
	}

	switch verb {
	case "-h", "--help", "help":
		// `brig help <verb>` names a verb and answers with that verb's usage,
		// the text `brig <verb> --help` prints. A bare `brig help`, or a word
		// that is not a verb, is the global text: the command list and the
		// flags the verbs share.
		if len(rest) > 0 {
			if text, ok := verbUsages[rest[0]]; ok {
				fmt.Print(text)
				return nil
			}
		}
		fmt.Print(usageText)
		return nil
	case "version", "--version":
		return versionCmd(verb, rest)
	case "agent":
		return agentCmd(rest)
	case "policy":
		return policyCmd(rest)
	case "secret":
		return secretCmd(os.Stdout, rest)
	case "telemetry":
		return telemetryCmd(os.Stdout, rest)
	case "broker":
		return brokerCmd(os.Stdout, rest)
	case "doctor":
		return doctorCmd(os.Stdout, rest)
	case "report":
		return reportCmd(os.Stdout, os.Stderr, rest)
	case "completion":
		return completionCmd(os.Stdout, rest)
	case "logs":
		return logsCmd(rest)
	case "target":
		return targetCmd(rest)
	case "config":
		return configCmd(rest)
	case "init":
		return initCmd(rest)
	case "ls":
		// The global -q reaches ls as its own meaning: refs and nothing else.
		// The two readings agree -- bare refs ARE identifiers only -- and ls
		// still reads -q after the verb itself, which is the spelling the
		// round-trip test consumes.
		return listSandboxes(rest, verbosity <= wrap.Quiet, globalJSON)
	case "rm":
		// rm's own flags are read here rather than on the run line. --all names
		// no session, so split would refuse it as a brig flag standing where
		// brig's own flags go; --dry-run and -y stay out of brigFlags so that
		// `brig run opencode --dry-run` keeps reaching opencode, whose flag it
		// is. Without --all this falls through to the run line and removes the
		// one sandbox the ref names.
		others, o, err := takeRemoveFlags(rest)
		if err != nil {
			return err
		}
		if o.all {
			// --forget names one session; --all is every sandbox of this
			// runtime, and forgets no session of another.
			if o.forget {
				return usagef("--forget forgets one session, and goes with a ref, not with --all")
			}
			return removeAll("brig rm --all", others, o)
		}
		// One sandbox is removed without a question, so an answer given in
		// advance is a flag that would do nothing. Refused by name rather
		// than read past.
		if o.yes != "" {
			return usagef("%s answers a question `brig rm <ref>` does not ask; "+
				"it goes with --all", o.yes)
		}
		rmDryRun, rmForget = o.dryRun, o.forget
		rest = others
	case "run", "sh", "stop", "info", "plan":
		// The taught lifecycle spellings. They fall through to the run line
		// below, which is where the ref and the flags are read.
	case "network":
		// The subcommands take a ref, so they continue on the run line below.
		// The verb keeps the group's name, and every message that names the
		// verb then names the line the reader typed.
		sub, err := networkSub(rest)
		if err != nil || sub == "" {
			return err
		}
		verb, rest = "network "+sub, rest[1:]
	case "exec":
		// exec keeps its own branch below. sh runs its argv under a login
		// shell, and exec runs it directly, with no profile sourced first. A
		// script that relies on that environment keeps it -- a rename must not
		// change what a working line does.
		deprecated("brig exec", "brig sh")
	default:
		// A bare ref with no verb, and it is tried last on purpose. A token
		// becomes a ref only once it has matched no verb, so a verb is always a
		// verb: install an agent called `ls` and `brig ls` is still the listing.
		// Read the other way round, brig's own vocabulary would depend on which
		// agents happen to be on the host, and the same command line would mean
		// two things on two machines.
		//
		// Deliberately in no help text and no example. Two spellings of one
		// thing is what the rest of this change is undoing; this one exists
		// because `brig claude@refactor` is what people type, not because brig
		// is teaching it.
		ref, refErr := session.ParseRef(verb)
		_, known := profile.Lookup(ref.Agent)
		if (refErr != nil || !known) && !session.IsRefShaped(verb) {
			// A bare word that failed is reported as a command and not as a
			// ref. The reader typed it where a command goes, and it is a
			// mistyped verb as readily as a mistyped agent -- so the ref
			// parser's complaint would answer a question nobody asked.
			return fmt.Errorf("unknown command %q (try `brig help`)", verb)
		}
		// A token carrying the separator is a ref that did not work, because
		// nothing else it could be has an '@' in it. Answering that with the
		// vocabulary of commands would send the reader looking for a verb they
		// did not type, past a diagnosis that already names what is wrong with
		// the ref.
		//
		// Classed as a usage error, the same way split wraps the identical
		// ParseRef failure on the verbed line: nothing ran, so this is a token
		// in the wrong place rather than a run that started and failed. The
		// message is refErr's own, untouched, so the two spellings still read
		// the same word for word -- only the exit code joins them.
		if refErr != nil {
			return usagef("%s", refErr)
		}
		// An agent brig does not have falls through to the run line rather
		// than being reported here, which is where the verbed form reports it
		// too. One message, not two spellings of one that have to be kept in
		// step.
		verb, rest = "run", verbLine
	}

	// The Run object has to be there for a refusal that happens inside parse
	// too -- a ref that will not parse is the common one -- so the context is
	// made before parse, off the token the reader typed, and refreshed below
	// with the resolved ref once parse has one. Without this a typo in the ref
	// left stdout empty under --json, and a script's rule that the last line
	// of stdout is brig's held for every refusal but that one.
	startJSONRun(verb, rest)
	// plan, stop and rm --target name a target with the flag, so a bare word
	// on the line is a second answer to the same question. Refused before
	// parse, which would read the word as a ref and refuse it as one.
	if readsTarget(verb) {
		if err := checkTargetLine(verb, rest); err != nil {
			return err
		}
	}
	// The verbs that reach a session by ref alone say so, rather than call
	// --target a flag that does not exist.
	if err := refuseTarget(verb, rest); err != nil {
		return err
	}
	opts, profileName, tail, err := parse(verb, rest)
	if err != nil {
		return err
	}
	// --json on a run-line verb. info and plan answer it with a report; run and
	// sh answer it by running the agent as a child and printing a Run object
	// after it (see #110 and runAgent); every other verb here has no JSON form
	// and refuses it by name. The global position was already refused above for
	// the verbs that have none; this catches `brig run claude --json`, where
	// --json is brig's own token rather than the agent's, so it is named rather
	// than forwarded. Both spellings fold into one decision.
	wantJSON := globalJSON || opts.json
	switch {
	case !wantJSON:
	case verb == "info" || verb == "plan":
	// All three answer with what the sandbox publishes.
	case onPortLine(verb):
	case verb == "run" || verb == "sh":
		// The state main needs to print the Run object once dispatch returns. The
		// sandbox name is not known until Load below; the ref is what was typed.
		jsonRun = &jsonRunContext{ref: refDisplay(profileName, opts)}
	default:
		return jsonUnsupportedf(verb)
	}
	// Both at once asks for two contradictory things, and either winner would
	// be silent about the other: the directory would be mounted with
	// --no-project ignored, or dropped with the word the line names ignored.
	if opts.load.Project != "" && opts.load.NoProject {
		return usagef("--no-project and the project %q ask for different things; "+
			"drop one", opts.load.Project)
	}
	// --all is read on every network line, but only unpublish acts on it.
	if opts.all && verb != "network unpublish" {
		return usagef("--all goes with `brig network unpublish`, not `brig %s`", verb)
	}
	if err := refuseExecFlags(verb, opts); err != nil {
		return err
	}
	// --no-project is run's, like the positional it answers, and plan's, which
	// previews that run. Elsewhere it is a flag that does nothing, which is
	// worse than one that is refused.
	if opts.load.NoProject && !readsProject(verb) {
		return usagef("--no-project belongs to `brig run` and `brig plan`, not `brig %s`. "+
			"A session runs without its project from the next `brig run --no-project` onwards", verb)
	}
	// A verb that ignored --new would do to an existing session what the line
	// asked not to.
	if opts.fresh && verb != "run" {
		return usagef("--new goes with `brig run`, not `brig %s`", verb)
	}
	if opts.fresh && opts.recreate {
		return usagef("--new and --recreate ask for different things: --new refuses a session that " +
			"exists, and --recreate boots one again; drop one")
	}
	if opts.instanceGiven && !readsInstance(verb) {
		return usagef("--instance goes with `brig sh`, `brig stop` and `brig rm`, not `brig %s`", verb)
	}
	if opts.instanceGiven && rmForget {
		return usagef("--forget forgets a session whose sandbox this runtime does not have, so there is " +
			"no instance to check: drop --instance")
	}
	if err := rejectTail(verb, tail); err != nil {
		return err
	}
	// -f names the Brigfile a target is read from. With no target there is
	// nothing to read it for, and a plan of a profile that ignored it would
	// look like a plan of the file. --session names a session of a target.
	// --approve and --recreate decide whether a run of a target boots, and
	// on what. Anywhere else they would do nothing, which is worse than a
	// refusal.
	if (opts.approveGiven || opts.recreate) && !(verb == "run" && opts.targetLine) {
		return usagef("--approve and --recreate go with `brig run --target <name>`, not `brig %s`", verb)
	}
	// A run line that names no ref reads the Brigfile's default target, so
	// -f and --session stand without --target there. See runTarget.
	runsTarget := verb == "run" && opts.targetLine
	if opts.fileGiven && !opts.targetGiven && !runsTarget {
		return usagef("-f names the Brigfile of --target; `brig %s -f <path>` needs --target <name> too", verb)
	}
	if opts.sessionGiven && !opts.targetGiven && !runsTarget {
		return usagef("--session names a session of a Brigfile target; `brig %s --session <name>` "+
			"needs --target <name> too. A session of a profile is <profile>@<name>", verb)
	}
	// The run line is read, and nothing has booted: the question, when
	// there is one, comes now.
	askTelemetry(wantJSON)
	if runsTarget {
		return runTarget(opts, tail, wantJSON)
	}
	if opts.targetGiven {
		switch verb {
		case "plan":
			return planTarget(opts, wantJSON)
		case "sh", "exec":
			return shTarget(verb, opts, tail, wantJSON)
		case "info":
			return infoTarget(opts, wantJSON)
		}
		return projectLifecycle(verb, opts, rmDryRun, rmForget)
	}
	t, ok := profile.Lookup(profileName)
	if !ok {
		if profileName == "" {
			return fmt.Errorf("%s needs a profile, for example `brig %s claude`. "+
				"`brig agent ls` lists them", verb, verb)
		}
		// rm reaches a sandbox whose profile is not loaded through the
		// session that recorded it. See removeUnloaded and forgetUnloaded.
		if verb == "rm" {
			label := session.Slug(opts.load.Name)
			ref := session.Ref{Agent: profileName, Label: label}.String()
			handled, err := false, error(nil)
			if rmForget {
				handled, err = forgetUnloaded(ref, rmDryRun)
			} else {
				handled, err = removeUnloaded(ref, opts.instance, rmDryRun)
			}
			if handled {
				return err
			}
		}
		return notFoundf("unknown profile %q. `brig agent ls` lists them", profileName)
	}
	telemetry.SetAgent(t.Name, profile.Embedded(t.Name))
	if verb == "run" && !wantJSON {
		brigfileHint(opts.load.Project)
	}
	// A graphical profile hands the console to its app, and brig runs no
	// command of the reader's there, so the terminal flags decide nothing.
	if verb == "run" && t.IsGUI() && opts.ttyMode != wrap.TTYAuto {
		return usagef("%s decides the terminal of a command, and %s runs in its own window: drop the flag",
			ttyFlagName(opts.ttyMode), t.Name)
	}
	// sh, and run on a shell profile, hand their words to the login shell.
	// Read them before anything boots, so a -c missing its script is a usage
	// error and a script typed as one word gets its hint up front. run -d
	// runs nothing once the sandbox is up, so there is nothing to read.
	if verb == "sh" || (verb == "run" && t.IsShell() && !opts.detach) {
		if err := checkShellCommand(tail); err != nil {
			return err
		}
	}
	// Say why up front. Without this the pull fails against the registry
	// with a 404 that reads like an outage rather than a decision.
	if t.Unpublished && opts.load.Image == "" {
		return fmt.Errorf("we do not publish an image for %q, so there is nothing to boot.\n"+
			"Build it yourself and point brig at it:\n"+
			"  brig %s %s --image <your-image>\n"+
			"%s explains how to build one", t.Name, verb, t.Name, profile.BringYourOwnImageDoc)
	}

	rt, err := detectRuntimeFor(runtime.Preference{Bin: t.RuntimeBin})
	if err != nil {
		// brig info is the report worth giving when the runtime is the thing
		// that is broken: only one of its lines comes from the runtime, and the
		// person most likely to run it is the one whose runtime is not on PATH.
		// So it carries on without one, and the report marks that single line
		// unavailable. plan is a preview of the same kind and answers the same
		// way. rm --forget touches no runtime, and a host whose runtime is
		// gone is the one it is for; forgetSession decides what it forgets.
		// Every other verb needs the runtime to do its work, so they
		// still fail here, naming what is missing.
		//
		// But only "no runtime on PATH" is a state the report should paper
		// over. An unknown BRIG_RUNTIME or a runtimeBin that is not there is a
		// mistake to fix, and this is the verb people run to find it -- so those
		// surface here as they do for run, naming the real cause. Match the
		// sentinel, not any error, or a future error type silently rejoins the
		// swallow.
		reports := verb == "info" || verb == "plan" || (verb == "rm" && rmForget)
		if !reports || !errors.Is(err, runtime.ErrNoRuntime) {
			return err
		}
		rt = nil
	}
	sayFallback(rt)
	opts.load.Verbosity = verbosity
	// Every verb below that can boot or restart a sandbox asks the hook. exec
	// does too: it reaches EnsureRunning, so a revoked host would otherwise
	// boot one, or restart a lease-bound one under local rules.
	if verb == "run" || verb == "sh" || verb == "exec" {
		opts.load.PolicySource = policySourceHook
		opts.load.MCPCredential = mcpCredentialHook
		opts.load.Booted = bootedHook
	}
	if verb == "plan" || verb == "info" {
		opts.load.MCPCredential = previewMCPCredential(mcpCredentialHook)
	}
	cfg, err := wrap.Load(t, opts.load, rt)
	if err != nil {
		return err
	}
	cfg.TTY = opts.ttyMode
	cfg.ExecUser, cfg.ExecCwd = opts.user, opts.cwd
	// Before the store is opened and before anything boots: a line whose
	// --pass-env is refused runs nothing.
	cfg.ExecEnv = opts.env
	if err := cfg.ExecEnvRefusal(); err != nil {
		return err
	}
	// Every verb reads the store `brig secret ls` lists, through the same
	// seam, so a run looks for a route's secret where the import put it.
	cfg.OpenStore = func() (creds.SecretReader, error) { return openStore() }
	// The slug is sanitised, so the directory a named session gets does not
	// always read back as the name typed. Say which directory it actually is
	// whenever the two differ. A name that sanitises onto another session's
	// sandbox is refused later, at EnsureRunning; this only names the directory.
	if cfg.RawName != "" && cfg.RawName != cfg.Slug {
		warnf("session %q uses %s (sandbox %s)", cfg.RawName, cfg.Workspace, cfg.VMName)
	}
	// The sandbox name for the Run object, now that Load has resolved it. A
	// refusal before this point (an unknown agent) prints the object with the
	// name still empty, which is honest: no sandbox was named yet.
	if jsonRun != nil {
		jsonRun.sandbox = cfg.VMName
		jsonRun.instance = cfg.BootedInstance
		// A program reads a --json run, so it gets no progress line.
		cfg.NoSpinner = true
	}
	// Ahead of everything below that reads or writes the session: a run that
	// requires a new one leaves one that exists as it is.
	if opts.fresh {
		if err := cfg.ClaimNew(); err != nil {
			return err
		}
		defer cfg.ReleaseNew()
	}
	// The same for a line that names an instance. Each verb asks again under
	// the lock it acts under.
	cfg.Instance = opts.instance
	if err := checkInstance(verb, cfg); err != nil {
		return err
	}
	// Ahead of the .git look, which is recorded, and of BuildEnv, which writes
	// to the guest home: a paused sandbox is left exactly as it is. A pause read
	// that fails is EnsureRunning's to refuse, after the run's hints.
	if verb == "run" || verb == "sh" || verb == "exec" {
		if err := wrap.KnownPaused(cfg.Runtime, cfg.VMName); err != nil {
			return err
		}
	}
	// Before the verb does anything, so a change the guest made to the
	// project's .git is named ahead of the stop or rm a user is likely to
	// follow with git, and the look a boot compares against is taken before
	// the guest can write. See (*Config).CheckProjectGit.
	if checksProjectGit(verb) {
		cfg.CheckProjectGit()
	}

	// Stopping and removing need nothing but the instance name, and are
	// handled ahead of any credential resolution so they cannot raise the
	// keychain prompt that reading the host login may bring up.
	switch verb {
	case "stop":
		// Deliberately not gated on the sandbox existing: stopping one that was
		// never running is the end state stop asks for, not a failure. See
		// Config.Stop. rm and logs below are the opposite -- there is nothing to
		// remove and nothing to read -- which is why only they check first.
		return cfg.Stop()
	case "rm":
		// The slug, not the name as typed: ParseRef refuses a label that is not
		// already its own slug, so naming RawName here would print a ref brig
		// would then turn away. The index is keyed by the slug too.
		ref := session.Ref{Agent: profileName, Label: cfg.Slug}.String()
		if rmForget {
			return forgetSession(cfg, ref, "brig rm "+ref, rmDryRun, nil)
		}
		return removeSandbox(cfg, ref, rmDryRun)
	case "network ls":
		return reportPorts(cfg, refDisplay(profileName, opts), wantJSON)
	case "network publish":
		return publishPorts(cfg, refDisplay(profileName, opts), tail, wantJSON)
	case "network unpublish":
		return unpublishPorts(cfg, refDisplay(profileName, opts), tail, opts.all, wantJSON)
	case "plan":
		// Ahead of BuildEnv, which reads every needed secret and fails on a
		// missing one. The plan lists the store instead, the one `brig secret
		// ls` lists, so the two agree about what is there.
		d := cfg.Plan()
		if wantJSON {
			return writeJSONDocument(cfg.Out, "Plan", d)
		}
		cfg.PrintPlan(d)
		return nil
	}

	set, err := cfg.BuildEnv()
	if err != nil {
		return err
	}
	// A --pass-env name the resolved set already carries is refused here, before
	// EnsureRunning starts a stopped sandbox for a line that then runs nothing.
	if err := cfg.ExecEnvSetRefusal(set); err != nil {
		return err
	}

	// The execution envelope: the boundary this run is about to trust, printed
	// before the sandbox boots so the user sees it before it matters.
	//
	// Behind --verbose. Nine rows of boundary before the agent says anything is
	// the machinery a quiet default is meant to remove. It is not
	// gone and it is not harder to reach -- `brig info` is the command whose
	// whole output it is, it answers without booting anything, and --verbose
	// puts it back on a run. Do not restore it to the default: that is the
	// user's decision, not an oversight.
	//
	// What a default run still says about the boundary is the part nobody can
	// be asked to go and look up: a verification that did not hold prints at
	// every level, and one that did prints above -q. See alertf and
	// sayVerified.
	//
	// Only run. sh continues an existing session, and
	// when there is no sandbox yet it lets EnsureRunning start one without
	// printing the block, so a scripted `brig sh` is not interrupted.
	if showsEnvelope(verb, verbosity) {
		cfg.PrintPreRunEnvelope(set)
	}

	switch verb {
	case "info":
		// info boots nothing, so a requirement it was given used to pass
		// unseen: `info --isolation microvm` printed the row and exited 0 on a
		// host where run exits 7, and a script that used info as its no-boot
		// check read that as a go-ahead. It refuses on the ground run does, with
		// the same error and the same code, before it prints. Only this
		// requirement: info does not start refusing for the other reasons run
		// has, so the flag this line added is the only thing made to bite.
		if err := cfg.IsolationRefusal(); err != nil {
			return err
		}
		if wantJSON {
			// The Info kind of the shared envelope, built from the same Config the
			// text report reads -- see (*Config).InfoData. Written to Out, which is
			// stdout, the way `doctor --json` writes its report.
			return writeJSONDocument(cfg.Out, "Info", cfg.InfoData(set))
		}
		cfg.Info(set)
		return nil
	case "sh":
		// One command or none, which is the whole of sh's grammar: Shell runs
		// the trailing words through a login shell and opens one when there are
		// no trailing words.
		if err := cfg.EnsureRunning(set); err != nil {
			return err
		}
		// Under --json, down the child path so brig survives the shell and reports
		// its exit status on a Run line, the same handover an agent gets.
		if jsonRun != nil {
			code, err := cfg.ShellAttached(set, tail, shellTTY(cfg, tail))
			if err != nil {
				return err
			}
			return emitAgentRun(code)
		}
		if relayRun(cfg, t) {
			code, err := cfg.ShellAttached(set, tail, shellTTY(cfg, tail))
			if err != nil {
				return err
			}
			return &agentExit{code: code}
		}
		return cfg.Shell(set, tail, shellTTY(cfg, tail))
	case "exec":
		if len(tail) == 0 {
			return errors.New("exec needs a command, for example `brig exec claude -- ls`")
		}
		if err := cfg.EnsureRunning(set); err != nil {
			return err
		}
		// Asked as sh asks, so a command typed at a terminal into a running
		// sandbox is recorded like a shell. The hook declines a run whose stdin
		// and stdout are not one terminal before it reads a token or touches the
		// network, so an exec driven over a pipe, by a script or as another
		// tool's transport, is handed over exactly as before.
		if relayRun(cfg, t) {
			code, err := cfg.ExecAttached(set, tail, execTTY(cfg))
			if err != nil {
				return err
			}
			return &agentExit{code: code}
		}
		return cfg.Exec(set, tail, execTTY(cfg))
	}
	return runAgent(cfg, set, t, tail, opts.detach, jsonRun != nil)
}

// checkInstance refuses a line whose --instance is not the boot of the sandbox
// that is there, before the verb reads or writes anything of the session.
func checkInstance(verb string, cfg *wrap.Config) error {
	if cfg.Instance == "" {
		return nil
	}
	// This runtime cannot see a sandbox of another, and would call it gone.
	if err := cfg.RuntimeRefusal(); err != nil {
		return err
	}
	if verb == "sh" || verb == "exec" {
		return cfg.CheckInstanceUp()
	}
	return cfg.CheckInstance()
}

// showsEnvelope reports whether this invocation prints the execution envelope
// before it boots. Two rules, and they are independent: which verbs have a
// boundary worth naming, and whether the reader asked to see it.
//
// A function rather than a condition at the call site because both rules have
// caught something: a scripted `brig sh` on a cold sandbox printed a block
// nobody was reading, and the level moved after that.
func showsEnvelope(verb string, v wrap.Verbosity) bool {
	switch verb {
	case "run":
		return v >= wrap.Verbose
	}
	return false
}

// checksProjectGit reports whether this verb looks at the project's .git: the
// ones that start, enter, stop or remove a session's sandbox. The previews,
// info and plan, change nothing and record nothing, so a look they took would
// move the baseline past a change nobody acted on.
func checksProjectGit(verb string) bool {
	switch verb {
	case "run", "sh", "exec", "stop", "rm":
		return true
	}
	return false
}

func runAgent(cfg *wrap.Config, set creds.Set, t profile.Profile, tail []string, detach, wantJSON bool) error {
	// A windowed agent owns its own console, so there is nothing to pass
	// through and nothing to exec into: starting it IS the command.
	if t.IsGUI() && len(tail) > 0 {
		return fmt.Errorf("%s is a graphical agent, so it takes no arguments "+
			"(use `brig sh %s` or `brig stop %s`)", t.Name, t.Name, t.Name)
	}
	if err := cfg.EnsureAgent(set); err != nil {
		return err
	}
	return handOver(cfg, set, t, tail, detach, wantJSON)
}

// handOver is what a run does once its sandbox is up: leave it, show its
// window, or hand the terminal to the agent or the shell.
func handOver(cfg *wrap.Config, set creds.Set, t profile.Profile, tail []string, detach, wantJSON bool) error {
	// Each branch below has a --json form: the object stands in for the text it
	// would otherwise print, because a script asked for one machine-readable line
	// and a bare name or a warning beside it would be the noise --json exists to
	// remove. stage says which branch spoke -- gui, detached, or the agent having
	// run -- so the reader need not infer it from the exit status.
	switch {
	case t.IsGUI():
		// The window is up; there is nothing to attach to.
		if wantJSON {
			_ = writeRunObject("gui", exitOK, "", "")
			return nil
		}
		warnf("sandbox %s is running in the %s window", cfg.VMName, t.GUITitle)
		return nil
	case detach:
		// The sandbox is up and will stay up; print the name so a script can
		// exec into it.
		if wantJSON {
			_ = writeRunObject("detached", exitOK, "", "")
			return nil
		}
		fmt.Println(cfg.VMName)
		return nil
	case t.IsShell():
		// The "agent" is the guest shell itself, so a bare run is a login
		// shell and trailing words are one command.
		if wantJSON {
			code, err := cfg.ShellAttached(set, tail, shellTTY(cfg, tail))
			if err != nil {
				return err
			}
			return emitAgentRun(code)
		}
		if relayRun(cfg, t) {
			code, err := cfg.ShellAttached(set, tail, shellTTY(cfg, tail))
			if err != nil {
				return err
			}
			return &agentExit{code: code}
		}
		return cfg.Shell(set, tail, shellTTY(cfg, tail))
	}
	argv := append([]string{t.Binary}, agentArgs(cfg, t, tail)...)
	if wantJSON {
		code, err := cfg.ExecAttached(set, argv, commandTTY(cfg))
		if err != nil {
			return err
		}
		return emitAgentRun(code)
	}
	if relayRun(cfg, t) {
		code, err := cfg.ExecAttached(set, argv, commandTTY(cfg))
		if err != nil {
			return err
		}
		return &agentExit{code: code}
	}
	return cfg.Exec(set, argv, commandTTY(cfg))
}

// agentArgs is the agent's arguments, as wrap.Config.AgentArgs adds to them.
func agentArgs(cfg *wrap.Config, t profile.Profile, tail []string) []string {
	return cfg.AgentArgs(t, mcpConfigOf(cfg), tail)
}

// mcpConfigOf is the seam a test replaces to give a run an MCP
// configuration without loading a policy that declares a server.
var mcpConfigOf = (*wrap.Config).MCPConfig

// options are brig's own flags for one invocation.
type options struct {
	load      wrap.Options
	nameGiven bool
	detach    bool
	// fresh is --new: start the session, and refuse one that exists.
	fresh   bool
	offline bool
	// tty and noTTY are --tty and --no-tty. parse refuses the two together
	// and leaves the answer in ttyMode.
	tty, noTTY bool
	ttyMode    wrap.TTYMode
	// user and cwd are --user and --workdir; the Given pair says the flag was on
	// the line, so an empty value is refused and not read as "not set".
	user, cwd           string
	userGiven, cwdGiven bool
	// env is --pass-env, once per variable: names read from brig's environment
	// for the one command `brig sh` runs.
	env []string
	// instance is --instance, the boot of the sandbox the line is for.
	instance      string
	instanceGiven bool
	json          bool
	// all is `brig network unpublish --all`, which withdraws every port this
	// sandbox offers.
	all bool
	// target, session and file are `--target <name> [--session <name>]
	// [-f <path>]` on plan, stop and rm, and targetGiven says --target was on
	// the line, whatever its value.
	target       string
	session      string
	file         string
	targetGiven  bool
	fileGiven    bool
	sessionGiven bool
	// targetLine is a run line that names no ref: `brig run --target <name>`,
	// or a bare `brig run`. argsGiven says it had a --, after which the
	// agent's arguments replace the target's own, even when there are none.
	targetLine bool
	argsGiven  bool
	// approve is the digest --approve gave, and recreate is --recreate. Only
	// a run of a target reads them.
	approve      string
	approveGiven bool
	recreate     bool
}

// repeated collects a flag written more than once, in the order it was
// written. The flag package keeps only the last value of a StringVar, and
// --publish is a set rather than a setting.
type repeated struct{ dst *[]string }

func (r repeated) String() string {
	if r.dst == nil {
		return ""
	}
	return strings.Join(*r.dst, ",")
}

func (r repeated) Set(v string) error {
	*r.dst = append(*r.dst, v)
	return nil
}

// position is where on a brig command line a flag is legal.
//
// A brig line has three places a token can stand -- left of the verb, between
// the verb and the session ref, and right of the ref -- and they are not the
// same kind of place. In the first two brig owns the vocabulary, so a token it
// does not recognise is a mistake to name. In the third the vocabulary is the
// agent's, so the same token is a word to forward untouched. Which set a flag
// belongs to is therefore what decides how an unknown neighbour of it is read,
// and that is why the table below carries it rather than leaving the boundary
// to a single "have I seen the profile yet".
//
// The zero value is no position at all, so an entry has to say which one it
// means. Defaulting would put a new flag in whichever set the zero value
// happened to be, and both wrong answers are silent: a flag that is
// accidentally global is refused everywhere it is documented to work, and one
// that is accidentally on the run line is handed to the agent, which does not
// have it.
type position int

const (
	// posGlobal is left of the verb: `brig -q run claude`. A closed set --
	// --verbose, -q and --json -- and a token in it that brig does not own is a
	// mistake to name; see splitGlobal.
	posGlobal position = iota + 1
	// posRun is the run line, from the verb to the ref. Every flag that shapes
	// a run is here.
	posRun
	// posPublish is the line of the `brig network` verbs, which take a ref
	// and their own small set. A position of their own because those verbs
	// shape no run: --mem or --image on one of them is a mistake
	// to name, and the ports they take are bare words rather than flags.
	posPublish
	// posAny matches a flag wherever brig would have read it. Only the tail
	// warning uses it: right of the ref every token is the agent's whatever
	// position brig would otherwise read it in, so what matters there is that
	// the token is brig's at all, not where.
	posAny
	// posTarget is --target, --session and -f on the line of `brig plan`,
	// which plans a target of the Brigfile instead of a profile, and of `brig
	// stop` and `brig rm`, which reach a session of one. A position of its
	// own rather than posRun, so the line of every other verb reads them as
	// it did before: -f after the ref of `brig run` is still the agent's, and
	// brig says nothing about it. See oursFor.
	posTarget
)

// brigFlags is what brig owns, and where. Everything else on a run line
// belongs to the agent, so this table is also the boundary: split consults it
// to find where brig's arguments stop, which is why it records whether a flag
// takes a value. Adding a flag here and registering it in parse -- or in
// parseGlobal, for a global one -- are the two halves of adding a flag at all.
var brigFlags = []struct {
	long     string
	short    string
	value    bool // takes a value, so the next argument may belong to it
	position position
	// undocumented marks a spelling the help text does not teach, so that
	// completion does not offer it. It is not deprecated and not retiring:
	// --memory is the older name of --mem and still writes the same value, and
	// a line that has it keeps working. Offering it would put two spellings of
	// one flag in front of a reader who has typed neither.
	undocumented bool
	// runOnly marks a run-line flag that only run acts on. sh and exec
	// continue a session rather than shape a fresh run, so they read such a
	// flag in no position at all. On the row rather than in a list beside the
	// table, so a new run-only flag declares itself where its position is
	// declared and honorsRunLine cannot fall behind it. On a posTarget row it
	// marks a flag that only `brig run --target` reads, and plan, stop and rm
	// do not offer it.
	runOnly bool
	// commandOnly marks a run-line flag about the command a verb runs in the
	// guest. run, sh and exec read it. A verb that runs no command refuses it;
	// see refuseExecFlags.
	commandOnly bool
	// shOnly marks a run-line flag that only sh and exec read, and that run
	// refuses with the rest.
	shOnly bool
}{
	{long: "image", value: true, position: posRun},
	// --home is the guest home. The home and the project are two directories
	// on one line, and "workspace", the word it replaced, could not say which
	// of them it meant.
	{long: "home", value: true, position: posRun},
	// --mem is the spelling; --memory is what it was called first and still
	// answers, because a line that works today keeps working. Both write one
	// value in parse, so the last one on the line wins.
	{long: "mem", value: true, position: posRun},
	{long: "memory", value: true, position: posRun, undocumented: true},
	{long: "cpus", value: true, position: posRun},
	// --no-project detaches the project a session is carrying. It takes no
	// value: a directory is what the positional says, and this says the
	// absence of one.
	{long: "no-project", position: posRun, runOnly: true},
	// --new requires that the run starts the session, and refuses one that
	// exists. See wrap.Config.ClaimNew.
	{long: "new", position: posRun, runOnly: true},
	{long: "detach", short: "d", position: posRun, runOnly: true},
	{long: "skills", position: posRun},
	{long: "network", value: true, position: posRun},
	{long: "offline", position: posRun},
	// --tty and --no-tty override what brig reads from its own stdin and
	// stdout; see wrap.GuestTTY. Read on every verb that runs something in the
	// guest, and refused on a verb that runs nothing there.
	//
	// Neither has a short form. -t was the short of --image and is refused by
	// name, and brig does not give a retired letter a second meaning. -i means
	// "keep stdin open" in docker and kubectl, which brig does on
	// every exec.
	{long: "tty", position: posRun, commandOnly: true},
	{long: "no-tty", position: posRun, commandOnly: true},
	// --user and --workdir are the guest user and the guest directory of the one
	// command `brig sh` runs. They take a value, and split has to know it, or
	// `brig sh --user nobody claude ls` reads nobody as the ref. Only sh and
	// exec act on them; every other verb refuses them by name, see
	// refuseExecFlags. No short forms: -u and -w are the agents' to use. The
	// directory is --workdir and not --cwd, which pi has as a flag of its own:
	// brig reads its flags first, so `brig run pi --cwd x` would stop reaching pi.
	{long: "user", value: true, position: posRun, shOnly: true},
	{long: "workdir", value: true, position: posRun, shOnly: true},
	// --pass-env names a variable of brig's own environment for that
	// command. It takes a name and never a value, so the value is on no
	// command line; see wrap.ExecEnvRefusal for what it refuses. It is not
	// --env, which pi has as a flag of its own, as with --workdir above.
	{long: "pass-env", value: true, position: posRun, shOnly: true},
	// --instance names the boot of the sandbox the line is for. stop and rm
	// read it too; see readsInstance.
	{long: "instance", value: true, position: posRun, shOnly: true},
	// --isolation microvm requires a boundary brig can establish, and refuses
	// the run when the ISOLATION row would say less. It is read on every verb
	// that boots or joins a sandbox, as --network is, and nowhere else, so it
	// is not runOnly: sh and exec reach the same refusal. A flag past the end
	// of brig's own is refused, not forwarded; see refuseRequirementInTail.
	{long: "isolation", value: true, position: posRun},
	// --publish opens a guest port on the host. Repeatable.
	//
	// It has NO short form, for the reason --verbose has none. -p is Claude
	// Code's print flag and docker's publish flag, and brig owns only one of
	// those readings: taking the letter would make `brig run claude -p "fix
	// the tests"` mean a port to brig and a prompt to everything the reader
	// has typed it at before. `brig network publish` takes its ports as bare words
	// instead, where there is no agent to disagree with. Do not add -p here.
	{long: "publish", value: true, position: posRun},
	// --all withdraws every port a sandbox publishes. Only on unpublish,
	// where "all of them" is a thing to ask for.
	{long: "all", position: posPublish},
	// --verbose is brig's own progress and the runtime's own output, and it is
	// global because it is a fact about the whole invocation rather than about
	// one run line.
	//
	// It has NO short form, on purpose and permanently. -v is Claude Code's
	// version flag, codex's verbose flag and Docker's volume flag: brig owns
	// none of those readings, and taking the letter would make `brig run
	// claude -v` mean one thing to brig and another to everything else the
	// reader has ever typed it at. Do not add it back as an obvious
	// convenience.
	{long: "verbose", position: posGlobal},
	// -q is global. It was on the run line too, until v0.5.0; see
	// removedFlags for what that spelling gets now.
	{long: "quiet", short: "q", position: posGlobal},
	// --json asks the read verbs -- ls, info, agent ls, secret ls, doctor -- for
	// machine-readable output rather than aligned text. Global, because which
	// form the whole invocation prints is a fact about the invocation, and left
	// of the verb is the one position that never collides with an agent's own
	// --json. No short form: -j is nobody's convention worth taking.
	//
	// Also on the run line, and not retiring there: `brig info claude --json` is
	// what people type, and -q already works in both places, so the local
	// spelling is a peer of the global one rather than a spelling on its way out.
	// It prints no notice for that reason. The global position is what the help
	// text teaches. A run-line verb with no JSON form refuses it by name -- see
	// jsonUnsupportedf -- which is why it is brig's own token here rather than one
	// forwarded to the agent; #110 defines what --json means on the run line.
	{long: "json", position: posGlobal},
	{long: "json", position: posRun},
	// And on the publish line, where the ports are bare words: without this
	// the flag falls into the tail and is read as a port.
	{long: "json", position: posPublish},
	// --target names a target of the Brigfile in place of a ref, --session
	// one of its sessions, and -f the Brigfile. plan, stop and rm read them.
	// run reads them only on a line that names no ref: after a ref they are
	// the agent's, as -f is to many agents. See runTargetLine.
	{long: "target", value: true, position: posTarget},
	{long: "session", value: true, position: posTarget},
	{long: "file", short: "f", value: true, position: posTarget},
	// --approve gives the approval of a target's run on the line, by its
	// digest, for a run with nobody to ask. --recreate boots a session whose
	// configuration changed on a new sandbox. Both are run's, on a target
	// line only, so after the ref of a profile they stay the agent's.
	{long: "approve", value: true, position: posTarget, runOnly: true},
	{long: "recreate", position: posTarget, runOnly: true},
}

// removedFlags are the run-line spellings brig no longer reads, each with what
// to write instead. #47 shipped both grammars in v0.2, the old one printed a
// notice from then on, and v0.5.0 removed it.
//
// The letters went back to the agents, which is why #47 retired them: -n,
// -m and -w are claude's, codex's, gemini's or opencode's own flags. So after
// the ref a removed spelling is the agent's, like any flag brig does not own,
// and -q there hears agentTail's notice that brig reads it left of the verb.
// Before the ref there is no agent to own it, and it is refused as a usage
// error naming its replacement rather than as an unknown flag.
//
// was is what the refusal names. It is the spelling, except for -q, whose
// spelling is current in the global position and only its place on the run
// line is gone.
var removedFlags = map[string]struct{ was, now string }{
	"-t":          {"-t", "--image"},
	"-m":          {"-m", "--mem"},
	"-n":          {"-n", "<agent>@<label>"},
	"--name":      {"--name", "<agent>@<label>"},
	"-w":          {"-w", "--home"},
	"--workspace": {"--workspace", "--home"},
	"-q":          {"brig <verb> <ref> -q", "brig -q <verb> <ref>"},
	"--quiet":     {"brig <verb> <ref> --quiet", "brig --quiet <verb> <ref>"},
}

// ours reports whether a token is one of brig's flags in the position it was
// written, and whether that flag consumes the argument after it. A token
// carrying its own value (--name=foo) consumes nothing further.
//
// The two documented spellings and no others. The flag package would answer to
// -name and --n as well, but brig forwards everything it does not own, so
// being greedier here silently eats an agent's own flag: `brig run claude
// -image x` has to stay the agent's -image.
func ours(arg string, at position) (mine bool, takesValue bool) {
	mine, takesValue, _ = oursAt(arg, at)
	return mine, takesValue
}

// oursFor is ours on the line of verb: plan, stop and rm read the flags of
// posTarget as well as those of the run line.
func oursFor(verb, arg string, at position) (mine bool, takesValue bool) {
	if mine, takesValue = ours(arg, at); mine || !readsTarget(verb) {
		return mine, takesValue
	}
	return ours(arg, posTarget)
}

// readsTarget reports whether verb reads --target, --session and -f: plan,
// which plans a target, and stop and rm, which reach a session of one. run
// reads them only on a line that names no ref, which runTargetLine decides,
// so `brig run <agent> -f x` still hands -f to the agent.
func readsTarget(verb string) bool { return verb == "plan" || verb == "stop" || verb == "rm" }

// runTargetLine reports whether a run line names a target of the Brigfile
// rather than a ref: --target stands before the first bare word, or there is
// no bare word before --. Only the flags before the first bare word count.
// After the ref every word is the agent's, so `brig run claude --target x`
// stays a run of claude that hands --target x to the agent.
//
// It walks the line the way split does, so a flag's value is never read as
// a bare word or as --target: `brig run --image --target claude` is a run of
// claude with an image called --target.
func runTargetLine(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return true
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
		name, _, inline := strings.Cut(a, "=")
		if name == "--target" {
			return true
		}
		mine, takesValue := ours(a, posRun)
		if !mine {
			mine, takesValue = ours(a, posTarget)
		}
		if mine && takesValue && !inline {
			i++
		}
	}
	return true
}

// reachesTarget reports whether verb reads --target, --session and -f when
// --target stands before its first bare word: sh and exec, which run a
// command in a running session of a target, and info, which reports one.
// None of them reads the Brigfile. See findProjectSession.
func reachesTarget(verb string) bool { return verb == "sh" || verb == "exec" || verb == "info" }

// namesTarget reports whether --target stands before the first bare word or
// --. It walks the line as runTargetLine does. Unlike a run line, a line of
// sh with neither a ref nor --target names no target: there is no default
// session of a target to open a shell in. And a --target after the ref is
// the guest command's, so `brig sh claude --target x` still hands it on.
func namesTarget(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			return false
		}
		name, _, inline := strings.Cut(a, "=")
		if name == "--target" {
			return true
		}
		mine, takesValue := ours(a, posRun)
		if !mine {
			mine, takesValue = ours(a, posTarget)
		}
		if mine && takesValue && !inline {
			i++
		}
	}
	return false
}

// ShReachesTarget reports whether a line of sh, the words after the verb,
// reaches a session of a target, which never boots. An edition that speaks
// about a boot before the verb runs asks here, so it reads the line with the
// same flag table and cannot fall behind it.
func ShReachesTarget(args []string) bool { return namesTarget(args) }

// targetWordf refuses a bare word on a line that names a target. The target
// and the session say which sandbox, and the Brigfile's directory is the
// project, so a word there is a second answer to one of them, or a command
// that was meant to follow --.
func targetWordf(verb, word string) error {
	switch verb {
	case "run":
		return usagef("unexpected argument %q; `brig run --target` runs a target of the Brigfile, which "+
			"decides the project, so it takes no profile and no project. The agent's arguments go "+
			"after --, or drop --target to run a profile", word)
	case "info":
		return usagef("unexpected argument %q; `brig info --target` reports a session of a target of the "+
			"Brigfile, so it takes no profile. Drop --target to report on a profile", word)
	}
	return usagef("unexpected argument %q; `brig %s --target` runs a command in a session of a target of "+
		"the Brigfile, so it takes no profile. The command goes after --, as in `brig %s --target <name> "+
		"-- make test`, or drop --target to reach a profile's session", word, verb, verb)
}

// tailNoun is what follows -- on a line that names a target.
func tailNoun(verb string) string {
	if verb == "run" {
		return "the agent's arguments"
	}
	return "the command's words"
}

// oursAt is ours with the position the match was found in, which only matters
// when the search was posAny: a flag brig read nowhere on this line still has a
// place it belongs, and that is what the tail notice has to name.
func oursAt(arg string, at position) (mine bool, takesValue bool, found position) {
	name, _, inline := strings.Cut(arg, "=")
	for _, f := range brigFlags {
		if at != posAny && f.position != at {
			continue
		}
		if name == "--"+f.long || (f.short != "" && name == "-"+f.short) {
			return true, f.value && !inline, f.position
		}
	}
	return false, false, 0
}

// splitGlobal finds the verb and refuses anything standing left of it.
//
// The global position is closed. --verbose, -q and --json live there, each a
// fact about the whole invocation rather than about one run line, and a token
// brig does not own is refused rather than read as something else. `brig --nope
// run claude` is a line someone will type, and the two other readings are "the
// command is --nope" and "the agent wants it": one reports a command that does
// not exist, the other hands a word to an agent that does not have it. Naming
// the token is the reading that is true.
//
// A flag-shaped verb -- -h, --help, --version -- is a verb, not a token in this
// position: those are the spellings brig has always answered to.
func splitGlobal(args []string) (mine []string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || verbSpelling(a) {
			return mine, args[i:], nil
		}
		isOurs, takesValue := ours(a, posGlobal)
		if !isOurs {
			return nil, nil, usagef("unknown flag %q before the command. "+
				"brig takes a command first: `brig run claude`, `brig ls`. "+
				"If %q is the agent's, it goes after the profile", a, a)
		}
		mine = append(mine, a)
		if takesValue && i+1 < len(args) {
			i++
			mine = append(mine, args[i])
		}
	}
	return mine, nil, nil
}

// verbSpelling reports whether a token is one of brig's verbs written as a
// flag. Only these three: they are read by the verb switch in run, and a
// fourth would be a flag.
func verbSpelling(arg string) bool {
	switch arg {
	case "-h", "--help", "--version":
		return true
	}
	return false
}

// helpRequested reports whether rest asks the verb for its usage: --help or -h
// stands among brig's own flags before the ref. It follows split's boundary --
// the first bare word names the ref and ends brig's flags, and a flag that
// takes a value consumes the argument after it -- so a --help that is a flag's
// value (`--image --help`) or stands after the ref (`run claude --help`) is
// not read here, and is left to whatever owns it.
func helpRequested(verb string, rest []string) bool {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			return false
		}
		if a == "--help" || a == "-h" {
			return true
		}
		name, _, inline := strings.Cut(a, "=")
		if !inline && helpFlagTakesValue(verb, name) {
			i++
		}
	}
	return false
}

// helpFlagTakesValue reports whether one of brig's own flags consumes the
// argument after it, for helpRequested's scan. It reads the run line's table,
// plus --tail, and -o for `brig report`, because `brig logs` and `brig
// report` parse their own lines rather than going through split.
func helpFlagTakesValue(verb, name string) bool {
	if verb == "logs" {
		return name == "--tail"
	}
	if verb == "report" {
		return name == "--tail" || name == "-o"
	}
	mine, takesValue := oursFor(verb, name, posRun)
	return mine && takesValue
}

// globals are brig's flags in the global position: how much this invocation
// says about itself, which is a property of the whole command rather than of
// the run line inside it.
type globals struct {
	quiet   bool
	verbose bool
	json    bool
}

// verbosity is the level these two flags ask for. Neither given is the default,
// which is what a person reads.
func (g globals) verbosity() wrap.Verbosity {
	switch {
	case g.quiet:
		return wrap.Quiet
	case g.verbose:
		return wrap.Verbose
	}
	return wrap.Normal
}

// parseGlobal reads brig's global flags -- the ones legal left of the verb --
// and returns them with the verb and everything after it.
//
// Registering a flag here is the second half of adding a global one; the table
// entry in brigFlags is the first. Doing only the first half fails here with
// the flag package's "not defined" rather than accepting the flag and dropping
// it on the floor.
func parseGlobal(args []string) (g globals, rest []string, err error) {
	mine, rest, err := splitGlobal(args)
	if err != nil {
		return globals{}, nil, err
	}
	fs := flag.NewFlagSet("brig", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	// No short form for --verbose, deliberately and permanently. See brigFlags.
	fs.BoolVar(&g.verbose, "verbose", false, "")
	for _, spelling := range []string{"quiet", "q"} {
		fs.BoolVar(&g.quiet, spelling, false, "")
	}
	fs.BoolVar(&g.json, "json", false, "")
	if err := fs.Parse(mine); err != nil {
		return globals{}, nil, rewriteFlagError(err)
	}
	// Both at once asks to be told more and less about the same run, and either
	// winner would leave the line reading like it asked for the opposite.
	if g.quiet && g.verbose {
		return globals{}, nil, usagef("--quiet and --verbose ask for different things; drop one")
	}
	return g, rest, nil
}

// split divides a run line into brig's own arguments, the session ref, the
// project positional, and the agent's tail.
//
// The verb is a parameter because only run and plan take a positional: on
// them the second bare word is a directory to mount, and on sh it is the start
// of the guest command. Every other verb gets that word back at the head of
// its tail, where rejectTail names it.
//
// This exists because the flag package stops at the first non-flag argument
// and treats an unknown flag as an error, and brig's line is the opposite on
// both counts: the ref sits in the middle of brig's flags, and an unrecognised
// flag after the ref is not a mistake but the agent's -- `brig run claude -p hi`
// runs the agent with -p hi. So the boundary is decided here, from the table,
// and the flag package parses what is left of it.
//
// The rule is that the first token brig does not own ends its parsing and
// everything from there is the agent's, warnings included. Before the ref brig
// owns every token, so an unknown flag there is a brig flag that does not
// exist rather than something to forward. After the ref brig still answers to
// its own flags -- `brig run claude -q` -- and on run it owns the positional
// too, so that does not end the parsing either: `brig run claude ~/proj --mem
// 4096 -d` is read by brig throughout. The next bare word after the positional
// does end it, which is where the agent's argv starts.
func split(verb string, args []string) (mine []string, ref session.Ref, word string, tail []string, err error) {
	takesProject := readsProject(verb)
	// Which vocabulary brig reads on this line. publish and unpublish shape no
	// run, so a run-line flag on one of them is a mistake to name rather than
	// a flag to honour. See posPublish.
	at := posRun
	if onPortLine(verb) {
		at = posPublish
	}
	passed := false
	// A run line that names a target has no ref, no project and no tail
	// before --. See runTargetLine. Nor has a line of sh, exec or info that
	// names one: see namesTarget.
	target := (verb == "run" && runTargetLine(args)) || (reachesTarget(verb) && namesTarget(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			// An explicit end to brig's parsing, so an agent argument spelled
			// like one of brig's flags still reaches the agent. Nothing is
			// said about what follows: the line already said it -- which is
			// also why no word after it is ever read as a project.
			//
			// A project already read stands. `brig run claude ~/proj -- pwd`
			// named one before the marker, and the marker speaks for what
			// comes after it rather than undoing what came before. The same
			// holds for ports read before it.
			return mine, ref, word, append(tail, args[i+1:]...), nil
		case !strings.HasPrefix(a, "-"):
			if target {
				return nil, session.Ref{}, "", nil, targetWordf(verb, a)
			}
			if !passed {
				if ref, err = session.ParseRef(a); err != nil {
					// A ref brig cannot read is a mistyped command, not a
					// profile to go and look up: reporting it as a missing
					// profile would name the whole token and say nothing about
					// the part that is wrong.
					return nil, session.Ref{}, "", nil, usagef("%s", err)
				}
				passed = true
				continue
			}
			// A bare word after the ref. On run and plan the first one is
			// the project, which brig owns and so reads past; anywhere else,
			// and for the next one, it is where the agent's argv starts, which
			// rejectTail refuses on a verb that forwards none.
			if takesProject && word == "" {
				word = a
				continue
			}
			// On publish and unpublish every bare word is a port. Collected
			// here rather than ending the parse: these verbs forward to no
			// agent, so a flag after a port is still brig's. Stopping at the
			// first port read `brig network publish claude 8080 --json` as
			// two of them.
			if takesPorts(verb) {
				tail = append(tail, a)
				continue
			}
			if err := refuseRequirementInTail(verb, args[i:]); err != nil {
				return nil, session.Ref{}, "", nil, err
			}
			return mine, ref, word, agentTail(verb, args[i:]), nil
		default:
			// A removed spelling before the ref is refused naming its
			// replacement, off the spelling rather than the whole token, so
			// the inline form is the same flag. After the ref it is the
			// agent's; see removedFlags. A value that reads like one never
			// gets here: `--image -t` is an image called -t.
			if spelling, _, _ := strings.Cut(a, "="); at == posRun && !passed {
				if r, ok := removedFlags[spelling]; ok {
					return nil, session.Ref{}, "", nil, removedf(r.was, r.now)
				}
			}
			isOurs, takesValue := oursFor(verb, a, at)
			// Before the ref of sh, exec or info, --session and -f are read
			// even with no --target, so the line is refused as one that left
			// --target off rather than as one with an unknown flag.
			if !isOurs && (target || (reachesTarget(verb) && !passed)) {
				isOurs, takesValue = ours(a, posTarget)
			}
			if !isOurs && target {
				if verb == "info" {
					return nil, session.Ref{}, "", nil, usagef("unknown flag %q for `brig info --target`", a)
				}
				return nil, session.Ref{}, "", nil, usagef("unknown flag %q; `brig %s --target` reads brig's "+
					"own flags, and %s go after --", a, verb, tailNoun(verb))
			}
			if !isOurs {
				// An unknown flag once the ref is named is the agent's:
				// `brig run claude --resume` runs the agent with --resume, and
				// brig forwards everything from here on. Before the ref there is
				// no agent yet to own it, so a flag brig does not recognise in
				// that position is not passed through -- it is a brig flag that
				// does not exist. Forwarding it would make the profile look like
				// the flag's value and leave the line blaming the one word on it
				// that was right, so refuse it and name it.
				if !passed {
					return nil, session.Ref{}, "", nil, usagef("unknown flag %q before the profile name. "+
						"brig's own flags come before the profile and the agent's after it; "+
						"put %q after the profile to pass it through, or -- to end brig's flags", a, a)
				}
				// On a verb with no agent behind it there is nothing for an
				// unknown flag to be. Refused by name rather than handed on as
				// a port, which would report a bad port number for a word that
				// was never a port.
				if takesPorts(verb) {
					return nil, session.Ref{}, "", nil, usagef("unknown flag %q; `brig %s` takes "+
						"a ref, the ports, and nothing else", a, verb)
				}
				if err := refuseRequirementInTail(verb, args[i:]); err != nil {
					return nil, session.Ref{}, "", nil, err
				}
				return mine, ref, word, agentTail(verb, args[i:]), nil
			}
			mine = append(mine, a)
			if takesValue && i+1 < len(args) {
				// Taken without inspection: `--image -p` means an image
				// called -p, and second-guessing that would make the
				// value of a flag depend on what it happens to look like.
				i++
				mine = append(mine, args[i])
			}
		}
	}
	return mine, ref, word, tail, nil
}

// forwardsTail reports whether a verb hands what follows the ref to the agent.
// run forwards the agent's argv; sh, and exec, the spelling it replaces, turn
// the tail into the guest command. Every other verb takes a ref and nothing
// after it.
//
// This is the one source of truth for that set. rejectTail refuses a tail on
// the verbs it excludes, and agentTail warns about brig's own flags in a tail
// only on the verbs it includes: reading the same predicate, they cannot come
// to disagree about whether a verb has an agent to hand a token to -- which is
// the two-message contradiction #123 was.
func forwardsTail(verb string) bool {
	switch verb {
	case "run", "sh", "exec":
		return true
	}
	return false
}

// takesPorts reports whether a verb reads the bare words after its ref as
// ports. `brig network publish` and `brig network unpublish` do, and nothing
// else does.
//
// Beside forwardsTail for the same reason that one is written once: split
// keeps the tail for these verbs and rejectTail must then not refuse it, and
// two predicates would be one edit away from a verb that takes an operand it
// is also told it cannot have.
func takesPorts(verb string) bool {
	switch verb {
	case "network publish", "network unpublish":
		return true
	}
	return false
}

// onPortLine reports whether a verb reads the flags of the publish line. The
// network verbs do. `brig network ls` takes no ports but shares their flags.
func onPortLine(verb string) bool {
	return takesPorts(verb) || verb == "network ls"
}

// networkUsage is the help text of `brig network`.
const networkUsage = `usage:
  brig network ls        <ref>                   the ports a sandbox publishes
  brig network publish   <ref> PORT...           open a guest port on the host
  brig network unpublish <ref> PORT...|--all     close one again

A port is 3000, 8080:80, 127.0.0.1:8080:80 or 5353:53/udp. See brig help.
`

// networkSub returns the subcommand of `brig network`, or "" when it printed
// the help text instead.
func networkSub(rest []string) (string, error) {
	if len(rest) == 0 {
		fmt.Print(networkUsage)
		return "", nil
	}
	switch rest[0] {
	case "-h", "--help", "help":
		fmt.Print(networkUsage)
		return "", nil
	case "ls", "publish", "unpublish":
		return rest[0], nil
	}
	return "", usagef("unknown network subcommand %q (ls, publish or unpublish)", rest[0])
}

// checkIsolation is the refusal of an --isolation value brig does not offer.
// Only microvm is: a shim that shares the host kernel is refused without being
// asked, so container would accept the flag and refuse the one thing it could
// mean. It is added when something can use it. Anything else is refused by name
// and never read as no requirement.
func checkIsolation(v string) error {
	switch v {
	case wrap.IsolationMicroVM:
		return nil
	case "container":
		return usagef("--isolation %q is not offered: brig already refuses a shim that "+
			"shares the host kernel without being asked, so there is nothing for it to allow. "+
			"The one value is %s", v, wrap.IsolationMicroVM)
	}
	return usagef("--isolation needs %s, not %q", wrap.IsolationMicroVM, v)
}

// refuseRequirementInTail refuses --isolation in the tail brig ended itself.
//
// A flag there is the agent's, and agentTail says so in a notice that -q
// drops. That is right for --network, where the run goes on with the posture
// the line did not get. It is wrong for a requirement: the run would boot
// without the thing it required and say so only where a script is not
// looking. So the flag is refused, and the line says where it goes.
//
// The tail on sh and on exec is the guest's command from its first word, and a
// tail after -- is the agent's by the typist's own word, so neither is read
// here. The -- can come after words brig already handed on, as in `run claude
// --resume -- --isolation`, so the scan stops at it and does not rely on the
// caller having cut the tail there.
func refuseRequirementInTail(verb string, tail []string) error {
	if !forwardsTail(verb) || verb == "sh" || verb == "exec" {
		return nil
	}
	for _, a := range tail {
		if a == "--" {
			return nil
		}
		if name, _, _ := strings.Cut(a, "="); name == "--isolation" {
			return usagef("--isolation is brig's flag and stands here in the agent's arguments, "+
				"where brig would not read it and the run would boot without the requirement. "+
				"Put it before the profile: brig %s --isolation %s <profile> ...",
				verb, wrap.IsolationMicroVM)
		}
	}
	return nil
}

// agentTail hands the tail back as the agent's, saying so for any of brig's own
// flags in it -- but only on the verbs that forward a tail at all.
//
// Right of the boundary brig reads nothing, and that is the surprise worth
// naming: `brig run claude -p hi --quiet` has always run the agent with
// --quiet and left the envelope printed, and the line reads like it asked for
// the opposite. So brig says which token it did not read. It does not take it:
// a line that works today has to keep working, and capturing the token would
// change what runs rather than explain it.
//
// A verb that forwards no tail says nothing here. It has no agent to hand a
// token to, so the token is not the agent's and calling it that would only
// contradict rejectTail, which gives the one correct message: what the verb
// takes, and that nothing more goes after it.
//
// Only the tail brig ended itself. A tail after -- was declared the agent's by
// the person typing it, and there is nothing to point out about a decision
// already made.
func agentTail(verb string, tail []string) []string {
	if !forwardsTail(verb) {
		return tail
	}
	// On sh the first bare word starts the guest command, and every word from
	// there on is the guest's own: `ulimit -n` and `curl -m 5` are not brig's
	// flags in disguise. brig's own flags stand left of that word, where brig
	// reads them, so there is nothing here to point out (#475).
	if verb == "sh" {
		return tail
	}
	for _, a := range tail {
		mine, _, found := oursAt(a, posAny)
		if !mine {
			continue
		}
		// A flag brig reads only on the publish line stands nowhere on this
		// one, so the agent's own --all is the agent's. The same holds for
		// plan's --target and -f: -f is an agent's flag as often as not.
		if (found == posPublish && !takesPorts(verb)) || found == posTarget {
			continue
		}
		name, _, _ := strings.Cut(a, "=")
		where, readable := tailAdvice(verb, a)
		if !readable {
			// The flag stands in no position this verb reads, so there is
			// nowhere to send the reader. --no-project and -d belong to run
			// alone; on sh, sending them "before the profile" would only earn a
			// second refusal. Say that instead.
			warnf("%s", notice.New(name+" is one of brig's own flags, but here it is the agent's").
				Note("brig stopped reading the line at the argument before it").
				Note("`brig %s` reads %s in no position, so there is nowhere to put it", verb, name))
			continue
		}
		warnf("%s", notice.New(name+" is one of brig's own flags, but here it is the agent's").
			Note("brig stopped reading the line at the argument before it").
			Do(fmt.Sprintf("for brig to read it, put %s %s", name, where), ""))
	}
	return tail
}

// tailAdvice names the position where verb would read a flag found in its tail,
// or reports that verb reads it in no position at all.
//
// A flag can hold more than one position -- --json is global and run-line --
// so every entry for the spelling is consulted rather than the first the
// table lists. A global flag stands left of the verb and belongs to every
// invocation, so it is always readable there. A run-line flag stands between
// the verb and the ref, but only the verb that acts on it reads it there (see
// honorsRunLine): -d is run-only, so on sh it is read in no position and gets
// no position to move to.
func tailAdvice(verb, arg string) (where string, readable bool) {
	name, _, _ := strings.Cut(arg, "=")
	runLine, global := false, false
	for _, f := range brigFlags {
		if name != "--"+f.long && !(f.short != "" && name == "-"+f.short) {
			continue
		}
		switch f.position {
		case posRun:
			if honorsRunLine(verb, f.long) {
				runLine = true
			}
		case posGlobal:
			global = true
		}
	}
	switch {
	case runLine:
		return "before the profile", true
	case global:
		return "before the command", true
	default:
		return "", false
	}
}

// honorsRunLine reports whether verb reads a run-line flag in the position
// between the verb and the ref. It is asked only for the tail-forwarding verbs.
//
// run reads every run-line flag it has. The other verbs continue a session
// rather than shaping a fresh run, so a flag marked runOnly in brigFlags is
// read in no run-line position on them. The table is the one source: a flag
// that only run acts on says so on its row, the way its position does.
func honorsRunLine(verb, long string) bool {
	// --user and --workdir are sh's, and --tty and --no-tty belong to the verbs
	// that run a command. Asked first: run reads every other run-line flag,
	// and it refuses the first pair.
	for _, f := range brigFlags {
		if f.long != long || f.position != posRun {
			continue
		}
		switch {
		case f.long == "instance":
			return readsInstance(verb)
		case f.shOnly:
			return verb == "sh" || verb == "exec"
		case f.commandOnly:
			return runsACommand(verb)
		}
	}
	if verb == "run" {
		return true
	}
	// --no-project is run-only, and plan reads it too. See readsProject.
	if long == "no-project" && readsProject(verb) {
		return true
	}
	for _, f := range brigFlags {
		if f.long == long && f.position == posRun && f.runOnly {
			return false
		}
	}
	return true
}

// readsInstance reports whether verb reads --instance: the verbs that act on a
// sandbox that is there. run may boot one, which gives it another instance.
func readsInstance(verb string) bool {
	return verb == "sh" || verb == "exec" || verb == "stop" || verb == "rm"
}

// readsProject reports whether verb reads a project: the bare word after the
// ref, and --no-project. run mounts it. plan reads it too, because it
// previews that run, and the first `brig run claude ~/src/x` is the one most
// worth previewing: before it, no session remembers the directory.
func readsProject(verb string) bool { return verb == "run" || verb == "plan" }

// rejectTail refuses a token a verb has no use for, rather than dropping it.
//
// The verbs that forward a tail keep whatever follows the ref; the rest take a
// ref and nothing after it, or plan a ref and a project, so a word left there
// is a mistake to name, not an operand to swallow. forwardsTail is the same
// set agentTail stays silent for, so the two never disagree about which
// message a stray tail should get.
func rejectTail(verb string, tail []string) error {
	if forwardsTail(verb) || takesPorts(verb) {
		return nil
	}
	if len(tail) > 0 {
		// plan reads one project word after the ref, so what it takes is
		// that and no more. run reads one too, and forwards the rest.
		if readsProject(verb) {
			return usagef("unexpected argument %q; `brig %s` takes a ref and a project directory, "+
				"and nothing more", tail[0], verb)
		}
		return usagef("unexpected argument %q; `brig %s` takes a ref and nothing more", tail[0], verb)
	}
	return nil
}

// parse reads brig's own flags off the run line in any order and leaves
// whatever remains for the agent. split decides where brig's arguments end;
// the flag package turns them into values.
func parse(verb string, args []string) (o options, profileName string, tail []string, err error) {
	mine, ref, word, tail, err := split(verb, args)
	if err != nil {
		return options{}, "", nil, err
	}
	o.load.Project = word

	fs := flag.NewFlagSet("brig", flag.ContinueOnError)
	// The flag package's own output is a usage dump on every error. brig's
	// errors name the flag and what it wanted instead, and main prints them.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	var mem, cpus number
	var isolation struct {
		set   bool
		value string
	}
	for _, f := range []struct {
		long, short string
		fn          func(name string)
	}{
		{"image", "", func(n string) { fs.StringVar(&o.load.Image, n, "", "") }},
		{"home", "", func(n string) { fs.StringVar(&o.load.Workspace, n, "", "") }},
		// Two long spellings of one value: --mem is the one the usage text
		// gives, --memory is what it was called first. They share mem, so the
		// last one on the line wins and the error names the one that carried
		// the bad value.
		{"mem", "", func(n string) { fs.Var(numberFlag{spell(n), &mem}, n, "") }},
		{"memory", "", func(n string) { fs.Var(numberFlag{spell(n), &mem}, n, "") }},
		{"cpus", "", func(n string) { fs.Var(numberFlag{spell(n), &cpus}, n, "") }},
		{"detach", "d", func(n string) { fs.BoolVar(&o.detach, n, false, "") }},
		// Opt-in, and only ever opt-in: this hands the guest the user's real
		// skills and plugins, read-only.
		{"skills", "", func(n string) { fs.BoolVar(&o.load.Skills, n, false, "") }},
		// Run this session with no project, whatever it ran with last.
		{"no-project", "", func(n string) { fs.BoolVar(&o.load.NoProject, n, false, "") }},
		{"new", "", func(n string) { fs.BoolVar(&o.fresh, n, false, "") }},
		// The posture this run takes: shared or offline. Refused by name later
		// if it is neither, in the one place every source of it is resolved.
		{"network", "", func(n string) { fs.StringVar(&o.load.Network, n, "", "") }},
		// Recorded rather than stored, so that --isolation= and --isolation ""
		// are a flag that was set to nothing and not a flag that was not set:
		// a requirement dropped by an empty value is the failure this flag is
		// for. Validated once the line is read, below.
		{"isolation", "", func(n string) {
			fs.Func(n, "", func(v string) error { isolation.set, isolation.value = true, v; return nil })
		}},
		// Sugar for --network offline, which is the word the request is usually
		// phrased in.
		{"offline", "", func(n string) { fs.BoolVar(&o.offline, n, false, "") }},
		{"tty", "", func(n string) { fs.BoolVar(&o.tty, n, false, "") }},
		{"no-tty", "", func(n string) { fs.BoolVar(&o.noTTY, n, false, "") }},
		{"user", "", func(n string) { fs.StringVar(&o.user, n, "", "") }},
		{"workdir", "", func(n string) { fs.StringVar(&o.cwd, n, "", "") }},
		{"pass-env", "", func(n string) { fs.Var(repeated{&o.env}, n, "") }},
		{"instance", "", func(n string) { fs.StringVar(&o.instance, n, "", "") }},
		// The run-line spelling of --json. info answers it; every other run-line
		// verb refuses it by name -- see the run() dispatch. Its being brig's own
		// token here rather than the agent's is what makes that refusal possible.
		{"json", "", func(n string) { fs.BoolVar(&o.json, n, false, "") }},
		// A guest port opened on the host. Repeatable, so it collects rather
		// than overwriting; see repeated.
		{"publish", "", func(n string) { fs.Var(repeated{&o.load.Publish}, n, "") }},
		// Only unpublish reads it, and split only lets it through there.
		{"all", "", func(n string) { fs.BoolVar(&o.all, n, false, "") }},
		// Only plan, stop and rm read these, and split only lets them
		// through there.
		{"target", "", func(n string) { fs.StringVar(&o.target, n, "", "") }},
		{"session", "", func(n string) { fs.StringVar(&o.session, n, "", "") }},
		{"file", "f", func(n string) { fs.StringVar(&o.file, n, "", "") }},
		// Only a run of a target reads these, and split only lets them
		// through on a line that names one.
		{"approve", "", func(n string) { fs.StringVar(&o.approve, n, "", "") }},
		{"recreate", "", func(n string) { fs.BoolVar(&o.recreate, n, false, "") }},
	} {
		// Both spellings write the same variable, so whichever the user typed
		// lands in one place and the last one on the line wins.
		f.fn(f.long)
		if f.short != "" {
			f.fn(f.short)
		}
	}

	if err := fs.Parse(mine); err != nil {
		// A missing target or Brigfile is a word left off the line, and
		// `brig config --target` calls it a usage error, so plan does too.
		if name, ok := strings.CutPrefix(err.Error(), "flag needs an argument: "); ok &&
			(name == "-target" || name == "-session" || name == "-file" || name == "-f" || name == "-approve") {
			return options{}, "", nil, usagef("%s", rewriteFlagError(err))
		}
		return options{}, "", nil, rewriteFlagError(err)
	}
	o.targetGiven, o.fileGiven = seen(fs, "target"), seen(fs, "file", "f")
	o.sessionGiven = seen(fs, "session")
	o.userGiven, o.cwdGiven = seen(fs, "user"), seen(fs, "workdir")
	if err := checkExecFlags(o); err != nil {
		return options{}, "", nil, err
	}
	// An empty value above all: `brig rm --instance "$ID" <ref>` with ID unset
	// must not remove whatever is there.
	o.instanceGiven = seen(fs, "instance")
	if o.instanceGiven && !wrap.ValidInstance(o.instance) {
		return options{}, "", nil, usagef("--instance needs an instance ID as `brig --json run` and "+
			"`brig --json ls` print it, 16 hexadecimal digits, not %q", o.instance)
	}
	o.approveGiven = seen(fs, "approve")
	if verb == "run" && runTargetLine(args) {
		o.targetLine, o.argsGiven = true, hasArgsMarker(args)
	}
	if o.sessionGiven {
		if err := checkTargetSession(o.session); err != nil {
			return options{}, "", nil, err
		}
	}
	// Positive, not merely numeric: a guest with zero CPUs is a boot failure
	// several layers down, where the number no longer appears in the message.
	// Decimal, too: --memory 010 asks for ten, and a guest a fifth of the size
	// boots without a word about why.
	for _, c := range []struct {
		got *number
		dst *int
	}{{&mem, &o.load.Mem}, {&cpus, &o.load.CPUs}} {
		if !c.got.set {
			continue
		}
		n, convErr := strconv.Atoi(c.got.raw)
		if convErr != nil || n <= 0 {
			// One message for both, quoting the argument as written: a value
			// that is not a number and one that is not a useful number are the
			// same mistake to whoever has to spot their own input in it.
			return options{}, "", nil, fmt.Errorf("%s needs a positive number, not %q",
				c.got.as, c.got.raw)
		}
		*c.dst = n
	}
	if isolation.set {
		if err := checkIsolation(isolation.value); err != nil {
			return options{}, "", nil, err
		}
		o.load.Isolation = isolation.value
	}
	// --offline is shorthand for one --network value, so the two agreeing is
	// fine and the two disagreeing is a mistake worth naming: a silent winner
	// would leave the run with a posture the line does not read like.
	if o.offline {
		if o.load.Network != "" && o.load.Network != "offline" {
			return options{}, "", nil, fmt.Errorf(
				"--offline and --network %s ask for different things; --offline is --network offline",
				o.load.Network)
		}
		o.load.Network = "offline"
	}
	// A line with both has no reading: one asks for a guest terminal and the
	// other refuses it. The last one winning would give a script whichever its
	// wrapper happened to append.
	switch {
	case o.tty && o.noTTY:
		return options{}, "", nil, usagef("--tty and --no-tty ask for opposite things; give one")
	case o.tty:
		o.ttyMode = wrap.TTYAlways
	case o.noTTY:
		o.ttyMode = wrap.TTYNever
	}
	// The label is the session, and it lands in the session name, the one
	// path everything downstream reads -- the slug, the workspace, the sandbox
	// name, the display name the agent is given.
	if ref.Label != "" {
		o.load.Name, o.nameGiven = ref.Label, true
	}
	return o, ref.Agent, tail, nil
}

// hasArgsMarker reports whether a run line that names a target has a -- where
// brig reads flags. It walks the line as runTargetLine does, so a -- that is
// a flag's value is not the marker.
func hasArgsMarker(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return true
		}
		_, _, inline := strings.Cut(a, "=")
		mine, takesValue := ours(a, posRun)
		if !mine {
			mine, takesValue = ours(a, posTarget)
		}
		if mine && takesValue && !inline {
			i++
		}
	}
	return false
}

// number is one of brig's numeric flags as it was given: the text typed, and
// the spelling it was typed under. The flag package keeps neither -- IntVar
// hands back a parsed int, in which -0, 0x0 and 0 are all indistinguishable,
// and it names a flag by whichever spelling it was registered under rather
// than the one on the line. Both are what the error about a bad value has to
// quote back, so the parsing waits until parse has them.
type number struct {
	set     bool
	raw, as string
}

// numberFlag binds one spelling of a numeric flag to the value behind it. The
// two spellings share a number, so the last one on the line still wins, and it
// is the one the error names.
type numberFlag struct {
	as  string
	dst *number
}

func (f numberFlag) String() string {
	if f.dst == nil {
		return ""
	}
	return f.dst.raw
}

func (f numberFlag) Set(raw string) error {
	*f.dst = number{set: true, raw: raw, as: f.as}
	return nil
}

// seen reports whether a flag was given under any of its spellings.
//
// Visit walks only what was set, which is the distinction a zero value cannot
// carry: an empty --name and no --name at all are different lines that mean
// different things.
func seen(fs *flag.FlagSet, spellings ...string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) {
		for _, s := range spellings {
			if f.Name == s {
				given = true
			}
		}
	})
	return given
}

// rewriteFlagError puts brig's wording on the flag package's errors, which
// name the flag with one dash however it was typed.
func rewriteFlagError(err error) error {
	msg := err.Error()
	// "flag needs an argument: -image"
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: "); ok {
		return fmt.Errorf("%s needs a value", spell(name))
	}
	// `invalid boolean value "garbage" for -detach: parse error`. The flags
	// this can name are the ones written bare, so say that rather than leave
	// the reader to guess what a valid one looks like.
	if rest, ok := strings.CutPrefix(msg, "invalid boolean value "); ok {
		// From the right: the value is quoted into the message ahead of the
		// separator, so a value that contains " for " itself would tear the
		// message in half at its own text.
		raw, tail := rest, ""
		if i := strings.LastIndex(rest, " for "); i >= 0 {
			raw, tail = rest[:i], rest[i+len(" for "):]
		}
		name, _, _ := strings.Cut(tail, ":")
		return fmt.Errorf("%s is either given or not, so it takes true or false, not %s",
			spell(name), raw)
	}
	return err
}

// spell writes a flag the way the usage text does: one dash for the short
// form, two for the long one. The flag package prints a single dash whichever
// was typed, which turns --memory into -memory in the error for it.
func spell(name string) string {
	name = strings.TrimLeft(name, "-")
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// listSandboxes shows what is running, and what is merely holding a name. A
// stopped sandbox still owns its name, which is exactly the thing to see
// before wondering why a name is taken.
//
// It leads with the ref, which is what every other verb takes: a listing whose
// identifier no verb accepts is a listing a reader cannot act on, and copying
// what it printed used to be an error.
func listSandboxes(args []string, quiet, jsonOut bool) error {
	// ls names no session, and -q and --json are the only flags it has, so
	// anything else here is a token it would otherwise read and discard --
	// `brig ls claude` looks like it filters to one agent and does not. Refuse it
	// rather than answer a question that was not asked.
	//
	// Read here rather than through the flag package because ls is dispatched
	// before the run line is parsed: it has no ref to parse, and the run line's
	// parser exists to find where brig's arguments stop, which on this verb is
	// immediately. Both spellings of each, because -q/--quiet and the global and
	// local --json are one flag everywhere else brig reads them. --json after the
	// verb prints no notice: it is a peer of the global spelling, not one
	// retiring in favour of it.
	for _, a := range args {
		switch a {
		case "-q", "--quiet":
			quiet = true
		case "--json":
			jsonOut = true
		default:
			return usagef("unexpected argument %q; `brig ls` takes no arguments "+
				"other than -q and --json", a)
		}
	}
	rt, err := runtime.Detect()
	if err != nil {
		if !errors.Is(err, runtime.ErrNoRuntime) {
			// An unknown BRIG_RUNTIME is a mistake, not an empty list: reading a
			// typo as "you have no sandboxes" hides it. Fail with the value
			// named, exactly as run does, rather than answering a question that
			// was not asked.
			return err
		}
		// No runtime, so no sandboxes and none holding a name. --json says exactly
		// that -- an empty list, the runtime marked unavailable -- and exits 0, the
		// same answer the text form gives without the prose a parser would have to
		// skip.
		//
		// But the sessions the index records are still listed, as ls lists the
		// sessions of another runtime: a host whose runtime is gone is the one
		// where a reader needs to find a session to forget. Nothing is pruned,
		// since there is no listing to prune against.
		rows := recordedRows()
		if jsonOut {
			return writeJSONDocument(os.Stdout, "SandboxList", sandboxListData(rows, nil))
		}
		// No runtime on PATH means nothing is running and nothing is holding a
		// name: there is nothing to list. Answer the question that was asked --
		// there are no sandboxes -- and exit 0, rather than failing a read-only
		// query with the error of the thing it would have queried.
		// Print the same header the runtime-present empty case does, so the
		// shape of `brig ls` does not change with the runtime, and surface the
		// platform-specific way to get one -- the hint run gives -- so a fresh
		// box is told how rather than only that there is nothing.
		//
		// Except under -q, which is read by a script: no sandboxes is an empty
		// list, and the note about why would be a line the loop reading this had
		// to recognise and skip.
		if quiet {
			return nil
		}
		if len(rows) == 0 {
			printSandboxes(os.Stdout, nil)
			fmt.Println("(none -- no runtime found on PATH, so there are no sandboxes)")
			fmt.Printf("  %s\n", strings.TrimPrefix(err.Error(), "no runtime found on PATH: "))
			return nil
		}
		// Rows follow, so "there are no sandboxes" would not be true.
		fmt.Println("(none -- no runtime found on PATH, so brig lists no sandbox, only the sessions it records)")
		fmt.Printf("  %s\n", strings.TrimPrefix(err.Error(), "no runtime found on PATH: "))
		if slices.ContainsFunc(rows, func(r sandboxRow) bool { return !r.projectSandbox }) {
			fmt.Println()
			printSandboxes(os.Stdout, rows)
		}
		printProjects(os.Stdout, rows)
		return nil
	}
	// ls -q is read by a script and does not lower verbosity, so it is
	// checked here. The note is a line a loop reading refs has to skip.
	if !quiet {
		sayFallback(rt)
	}
	list, err := rt.List()
	if err != nil {
		return err
	}
	// The one verb that knows what the runtime actually has, so the one place
	// an entry for a sandbox that went away without going through `brig rm`
	// can be dropped. See wrap.PruneSessions. Not under brig report, which
	// runs ls to show the listing and nothing else.
	pruneUnlessKept(rt, list)
	rows := sandboxRows(list, rt)
	// --json before either text form, so `brig -q --json ls` is JSON and not the
	// -q refs: the two answer different readers, and asking for both asks for the
	// machine-readable one.
	if jsonOut {
		return writeJSONDocument(os.Stdout, "SandboxList", sandboxListData(rows, rt))
	}
	if quiet {
		printRefs(os.Stdout, rows)
		return nil
	}
	printListing(os.Stdout, os.Stderr, rows)
	return nil
}

// printListing writes what `brig ls` shows a reader: your own sandboxes, the
// sessions of Brigfile targets, and a line on errw when the project index
// could not be read. Separate from listSandboxes so a test can drive it
// with rows and no runtime.
func printListing(w, errw io.Writer, rows []sandboxRow) {
	printSandboxes(w, rows)
	// Counted without the sessions of Brigfile targets, which have a table
	// of their own below: a host with only those would otherwise show the
	// header of this table and nothing under it.
	if !slices.ContainsFunc(rows, func(r sandboxRow) bool { return !r.projectSandbox }) {
		fmt.Fprintln(w, "(none -- `brig run claude` starts one)")
	}
	printProjects(w, rows)
	// Without the index every session of a target reads as one brig has no
	// record of, and the fix for that row is to remove it. Saying which file
	// could not be read points at the cause instead.
	if err := wrap.ProjectIndexProblem(); err != nil {
		fmt.Fprintf(errw, "brig: %v\n", err)
	}
}

// sandboxRows turns what the runtime has into the listing: brig's own
// sandboxes, in name order, each with the ref and the workspace it answers to.
//
// Separate from listSandboxes because it is the whole of what the listing
// decides, and the only part of it a test can drive without a runtime: what the
// two printers below are handed is exactly this.
//
// A session of a Brigfile target is a row too, with what the project index
// records about it and no ref, since no verb takes one for it. A sandbox of
// a target that the index has no record of is listed all the same, as one
// brig cannot place. A session the index records and the runtime did not
// list is listed as unlisted: it still owns a guest home, and `brig rm
// --target` is how to be rid of it.
func sandboxRows(list []runtime.Instance, rt runtime.Runtime) []sandboxRow {
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	rows := make([]sandboxRow, 0, len(list))
	projects := map[string]wrap.ProjectSession{}
	for _, ps := range wrap.ProjectSessions() {
		projects[ps.Sandbox] = ps
	}
	// One read of the session index for the whole listing, not one for each row.
	recorded := wrap.RefsBySandbox()
	for _, inst := range list {
		if !strings.HasPrefix(inst.Name, sandboxPrefix) {
			continue
		}
		if wrap.IsProjectSandbox(inst.Name) {
			row := sandboxRow{name: inst.Name, state: inst.State, projectSandbox: true}
			if ps, ok := projects[inst.Name]; ok {
				row.project, row.workspace = &ps, ps.Home
				delete(projects, inst.Name)
			}
			rows = append(rows, row)
			continue
		}
		rows = append(rows, sandboxRow{
			ref:       refFrom(inst.Name, recorded[inst.Name]),
			name:      inst.Name,
			state:     inst.State,
			workspace: workspaceOf(inst.Name, rt),
		})
	}
	// The sessions the index records on another runtime, which this one
	// cannot list. A session of a target among them is shown as that, not as
	// unlisted: its sandbox may be running there, and rm --target is refused.
	elsewhere := map[string]string{}
	if rt != nil {
		listed := map[string]bool{}
		for _, inst := range list {
			listed[inst.Name] = true
		}
		for _, s := range wrap.OtherRuntimeSessions(rt.Kind()) {
			switch {
			case listed[s.Sandbox]:
			case wrap.IsProjectSandbox(s.Sandbox):
				elsewhere[s.Sandbox] = s.Runtime
			default:
				rows = append(rows, sandboxRow{ref: s.Ref, name: s.Sandbox, state: stateOtherRuntime,
					workspace: s.Home, runtime: s.Runtime})
			}
		}
	}
	unlisted := make([]sandboxRow, 0, len(projects))
	for _, ps := range projects {
		row := sandboxRow{name: ps.Sandbox, state: stateUnlisted, workspace: ps.Home, projectSandbox: true, project: &ps}
		if on := elsewhere[ps.Sandbox]; on != "" {
			row.state, row.runtime = stateOtherRuntime, on
		}
		unlisted = append(unlisted, row)
	}
	sort.Slice(unlisted, func(i, j int) bool { return unlisted[i].name < unlisted[j].name })
	return append(rows, unlisted...)
}

// recordedRows is the listing with no runtime: every session the index
// records, each as a session of another runtime, the rows sandboxRows makes
// for them when a runtime is found. A target's session carries what the
// project index records about it.
func recordedRows() []sandboxRow {
	projects := map[string]wrap.ProjectSession{}
	for _, ps := range wrap.ProjectSessions() {
		projects[ps.Sandbox] = ps
	}
	var rows []sandboxRow
	for _, s := range wrap.OtherRuntimeSessions("") {
		row := sandboxRow{ref: s.Ref, name: s.Sandbox, state: stateOtherRuntime, workspace: s.Home, runtime: s.Runtime}
		if wrap.IsProjectSandbox(s.Sandbox) {
			row.projectSandbox = true
			if ps, ok := projects[s.Sandbox]; ok {
				row.project, row.workspace = &ps, ps.Home
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// stateUnlisted is the state of a session of a target that the project index
// records and the runtime did not list.
const stateUnlisted = "unlisted"

// lsKeepIndexEnv, set, makes `brig ls` list without pruning the session
// index. brig report sets it on the ls it runs.
const lsKeepIndexEnv = "BRIG_LS_KEEP_INDEX"

// pruneUnlessKept prunes the session index against what rt lists, unless
// lsKeepIndexEnv is set.
func pruneUnlessKept(rt runtime.Runtime, list []runtime.Instance) {
	if os.Getenv(lsKeepIndexEnv) == "" {
		pruneSessionIndex(rt.Kind(), list)
	}
}

// pruneSessionIndex hands the session index every instance the runtime has, so
// that an entry naming a sandbox that is not among them goes. The record of
// the network each sandbox booted on is pruned against the same list.
//
// Every instance and not only brig's own: a sandbox brig would not recognise
// still exists, and the question the index is asking is whether the sandbox is
// there at all. For the same reason a sandbox the index records on another
// runtime than kind counts as there: kind's runtime cannot list it, and it may
// still be running.
func pruneSessionIndex(kind string, list []runtime.Instance) {
	live := make([]string, 0, len(list))
	for _, inst := range list {
		live = append(live, inst.Name)
	}
	live = append(live, sandboxesElsewhere(kind)...)
	wrap.PruneSessions(live)
	runtime.PruneBootedNets(live)
	wrap.PruneBoots(live)
}

// sandboxesElsewhere names the sandboxes a listing on kind cannot see and a
// prune must count as present: those the session index records on another
// runtime, and those it records on kind in another containerd place.
func sandboxesElsewhere(kind string) []string {
	return append(wrap.SandboxesOfOtherRuntimes(kind), wrap.SandboxesOfOtherPlaces(kind, runtime.ContainerdPlace(kind))...)
}

// sandboxRow is one line of the listing, gathered before anything is printed
// so the two variable-width columns can be sized to what they will hold.
//
// ref is the session this sandbox is carrying, and empty when brig has none to
// print for it -- see refOf. It is a string rather than a session.Ref because
// the listing only ever writes it out, and an empty string is the one state a
// Ref cannot hold: a Ref with an empty agent is not a ref, and it would have to
// be checked for at every use rather than once, here.
type sandboxRow struct {
	ref       string
	name      string
	state     string
	workspace string
	// projectSandbox marks the sandbox of a Brigfile target, and project is
	// what the project index records about it, or nil when it has no record.
	projectSandbox bool
	project        *wrap.ProjectSession
	// runtime is the runtime the session index records the session on, set
	// only for a session of another runtime than the one listing. Its state
	// is stateOtherRuntime. See wrap.OtherRuntimeSessions.
	runtime string
}

// stateOtherRuntime is the state of a session the index records on another
// runtime. The table shows "on <runtime>" in its place.
const stateOtherRuntime = "other-runtime"

// stateCell is a row's state as a table prints it.
func stateCell(r sandboxRow) string {
	if r.runtime != "" {
		return "on " + r.runtime
	}
	return r.state
}

// sandboxListJSON is `brig ls` as data, the SandboxList payload. The runtime
// sits once beside the list rather than on every row -- it is the same runtime
// for all of them -- and image is left out, unlike #7's sketch: it is not in
// hand for a listing and loading every profile to fill it would make ls pay for
// a column a reader can get from `brig info`. What a sandbox actually booted
// is a different fact, recorded at its boot, and each sandbox's boot carries
// it. See sandboxListData.
type sandboxListJSON struct {
	Runtime   sandboxRuntimeJSON `json:"runtime"`
	Sandboxes []sandboxJSON      `json:"sandboxes"`
}

// sandboxRuntimeJSON is the runtime the listing ran against, or one marked
// unavailable when none is on PATH -- the case the text form answers with a
// note and an empty table.
type sandboxRuntimeJSON struct {
	Kind      string `json:"kind,omitempty"`
	Bin       string `json:"bin,omitempty"`
	Available bool   `json:"available"`
}

// sandboxJSON is one sandbox as data. agent and label are the parsed ref, so a
// consumer need not split it; both are omitted, with ref, for a sandbox brig has
// no ref to print -- and sandbox is set even then, so the JSON shows the sandbox
// exists the way the table's placeholder row does.
//
// project is set only for the sandbox of a Brigfile target, so a sandbox of a
// profile is the same object it always was.
type sandboxJSON struct {
	Ref   string `json:"ref,omitempty"`
	Agent string `json:"agent,omitempty"`
	Label string `json:"label,omitempty"`
	// RecordedRef is the ref the session index holds for the sandbox, whether
	// or not brig has the profile it names. ref is the word a verb takes, so
	// it is omitted when the profile is not loaded: a run with BRIG_PROFILE_DIR
	// unset, or a profile file that was deleted. A program that started the
	// sandbox still has to find it again in that listing, and the sandbox name
	// alone cannot say which of its dashes parted the agent from the label.
	// Omitted for a sandbox with no entry in the index.
	RecordedRef string              `json:"recordedRef,omitempty"`
	Sandbox     string              `json:"sandbox"`
	State       string              `json:"state"`
	Workspace   string              `json:"workspace,omitempty"`
	Project     *sandboxProjectJSON `json:"project,omitempty"`
	// RecordedRuntime is the runtime the session is recorded on, set only
	// when it is not the runtime that listed it. state is then other-runtime.
	RecordedRuntime string `json:"recordedRuntime,omitempty"`
	// Boot is what the sandbox was last booted with: the image digest, the
	// signature decision and the policies bound. Omitted for a sandbox booted
	// by a release that kept no record. See wrap.BootRecord.
	Boot *wrap.BootRecord `json:"boot,omitempty"`
}

// sandboxProjectJSON is the session of a Brigfile target a sandbox carries.
// recorded is false for a sandbox of a target that the project index has no
// record of, and then nothing else is known.
type sandboxProjectJSON struct {
	Recorded bool   `json:"recorded"`
	Target   string `json:"target,omitempty"`
	Session  string `json:"session,omitempty"`
	Root     string `json:"root,omitempty"`
	Brigfile string `json:"brigfile,omitempty"`
}

// sandboxListData turns the rows the table prints into the SandboxList payload.
// It reads the same sandboxRows the two text printers do, so the JSON and the
// table cannot come to list different sandboxes. rt is nil when no runtime is on
// PATH, which marks the runtime unavailable rather than omitting it.
func sandboxListData(rows []sandboxRow, rt runtime.Runtime) sandboxListJSON {
	out := sandboxListJSON{Sandboxes: []sandboxJSON{}}
	if rt != nil {
		out.Runtime = sandboxRuntimeJSON{Kind: rt.Kind(), Bin: rt.Bin(), Available: true}
	}
	boots := wrap.BootRecords()
	recordedRefs := wrap.RefsBySandbox()
	for _, r := range rows {
		s := sandboxJSON{Sandbox: r.name, State: r.state, Workspace: r.workspace, RecordedRuntime: r.runtime}
		// A record with a home and nothing else is of a boot that has only begun.
		if b, ok := boots[r.name]; ok && (!b.BootedAt.IsZero() || b.Image.Ref != "" || b.NoHostCredentials) {
			s.Boot = &b
		}
		if r.projectSandbox {
			s.Project = &sandboxProjectJSON{}
			if ps := r.project; ps != nil {
				*s.Project = sandboxProjectJSON{Recorded: true, Target: ps.Target, Session: ps.Session,
					Root: ps.Root, Brigfile: ps.Brigfile}
			}
		}
		// A ref brig has for the sandbox carries its agent and label, split here so
		// the consumer does not. A row with none is included ref-less: the sandbox
		// is real, and the table shows it too.
		if r.ref != "" {
			if ref, err := session.ParseRef(r.ref); err == nil {
				s.Ref, s.Agent, s.Label = r.ref, ref.Agent, ref.Label
			}
		}
		// What the index recorded, not what a verb would take: see the field.
		// Checked as a ref all the same, so a key written by hand or by a fault
		// is not printed under a name that says it is one.
		if recorded := recordedRefs[r.name]; recorded != "" {
			if _, err := session.ParseRef(recorded); err == nil {
				s.RecordedRef = recorded
			}
		}
		out.Sandboxes = append(out.Sandboxes, s)
	}
	return out
}

// noRef is what the table shows for a sandbox with no ref to print.
//
// A dash rather than a blank, because the two say different things to whoever
// is reading: an empty cell in a column that is full on every other line reads
// as brig having lost the value, and this is brig saying it has none. Nothing
// is guessed into the gap -- see refOf for what is derived and where the
// deriving stops -- and the SANDBOX column beside it still names the thing, so
// `brig rm --all` remains the way to be rid of it.
const noRef = "-"

// refCell is the ref as the table prints it, placeholder included.
func refCell(ref string) string {
	if ref == "" {
		return noRef
	}
	return ref
}

// printSandboxes writes the listing, header included, with the ref and name
// columns each as wide as what is in it.
//
// The ref leads, because it is the column that is also the identifier: it is
// what every other verb takes, so it is the word a reader is here to copy. The
// sandbox name is beside it for recognising brig's own sandboxes in the
// runtime's output, which is the only thing that name is good for.
//
// The width was a constant, and no constant is right: a sandbox is named after
// its profile plus a session slug, so brig-claude-desktop with a ten-character
// slug is already 30 characters against the 28 that were reserved -- and a
// profile read from a file can be called anything, so a wider constant only
// moves where it breaks. Measuring the values costs a pass over a list brig has
// in hand and cannot be outgrown.
//
// Sessions of Brigfile targets are not in this table. They have no ref, and
// printProjects lists them below it.
func printSandboxes(w io.Writer, rows []sandboxRow) {
	rows = slices.DeleteFunc(slices.Clone(rows), func(r sandboxRow) bool { return r.projectSandbox })
	ref, name := len("REF"), len("SANDBOX")
	for _, r := range rows {
		if n := len(refCell(r.ref)); n > ref {
			ref = n
		}
		if len(r.name) > name {
			name = len(r.name)
		}
	}
	fmt.Fprintf(w, "%-*s %-*s %-10s %s\n", ref, "REF", name, "SANDBOX", "STATE", "WORKSPACE")
	for _, r := range rows {
		fmt.Fprintf(w, "%-*s %-*s %-10s %s\n",
			ref, refCell(r.ref), name, r.name, stateCell(r), r.workspace)
	}
}

// printProjects writes the sessions of Brigfile targets, after a blank line,
// with a header of their own: the target, the session, the sandbox, its state
// and the project. It writes nothing when there are none, so a host with no
// such session lists what it always listed.
//
// A sandbox of a target that the project index has no record of has no
// target, session or project to show, and says so.
func printProjects(w io.Writer, rows []sandboxRow) {
	type line struct{ target, session, name, state, project string }
	var lines []line
	widths := [4]int{len("TARGET"), len("SESSION"), len("SANDBOX"), len("STATE")}
	for _, r := range rows {
		if !r.projectSandbox {
			continue
		}
		l := line{target: noRef, session: noRef, name: r.name, state: stateCell(r),
			project: "unknown: brig has no record of this session"}
		if ps := r.project; ps != nil {
			l.target, l.project = shown(ps.Target), shown(ps.Root)
			if ps.Session != "" {
				l.session = ps.Session
			}
		}
		for i, v := range []string{l.target, l.session, l.name, l.state} {
			widths[i] = max(widths[i], len(v))
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return
	}
	fmt.Fprintln(w)
	format := fmt.Sprintf("%%-%ds %%-%ds %%-%ds %%-%ds %%s\n", widths[0], widths[1], widths[2], widths[3])
	fmt.Fprintf(w, format, "TARGET", "SESSION", "SANDBOX", "STATE", "PROJECT")
	for _, l := range lines {
		fmt.Fprintf(w, format, l.target, l.session, l.name, l.state, l.project)
	}
}

// printRefs writes the refs and nothing else, one to a line: `brig ls -q`, the
// form a script reads.
//
// A row with no ref is left out rather than printed as the table's placeholder.
// Every line of this output is meant to be a word another verb takes, and a
// loop reading it must not be handed one that is not -- which is the promise the
// round-trip test pins. The table is where a person sees that the sandbox is
// there at all.
func printRefs(w io.Writer, rows []sandboxRow) {
	for _, r := range rows {
		// A session of another runtime too: no verb but rm --forget takes its
		// ref here, so a loop over -q would be refused on every one of them.
		if r.ref == "" || r.runtime != "" {
			continue
		}
		fmt.Fprintln(w, r.ref)
	}
}

// refOf is the ref of whichever session is carrying a sandbox: the one brig
// recorded, and otherwise the one the sandbox's own name decomposes into. Empty
// when neither answers, which is the case the table prints noRef for.
//
// The recorded ref is the answer whenever there is one: the index is filed by
// ref, so an entry naming this sandbox holds that sandbox's ref by
// construction. The derivation is for a sandbox with no entry -- one created
// before the index existed, or one whose entry was pruned -- and it is the same
// decomposition the workspace column has always fallen back to.
//
// Deriving beats leaving the column empty because the derived ref cannot
// address a sandbox other than the one on its row: a sandbox is named
// <prefix><agent>-<slug>, so resolving the ref it decomposes into builds that
// same name straight back. The ambiguity in a sandbox name -- claude-code plus
// the slug "refactor" reads equally as an agent called claude-code-refactor
// with no slug -- picks between two refs that reach the one sandbox either way.
// What it can get wrong is which agent, and so which workspace the session
// resolves to by default, and the cost of that is one restart.
//
// Whatever comes out is then checked rather than trusted, on both counts the
// listing promises: it has to parse as a ref, and its agent has to be one brig
// still has. A sandbox named through BRIG_NAME can decompose into a label no
// verb would accept, and an agent whose file has been deleted leaves a ref that
// every verb answers "unknown profile" to. Neither is a word to hand a script,
// so neither is printed, and the check is what makes that structural instead of
// something to remember.
func refOf(vmName string) string {
	return refFrom(vmName, wrap.RefOfSandbox(vmName))
}

// refFrom is refOf for a caller that has already read what the session index
// records for the sandbox, which is "" when it records nothing. The listing
// reads the index once and asks here for each row.
func refFrom(vmName, recorded string) string {
	// The sandbox of a Brigfile target carries no ref. Its key in the session
	// index is not one, and no profile name starts with the dash after the
	// prefix, so the name decomposes into none either.
	if wrap.IsProjectSandbox(vmName) {
		return ""
	}
	ref := recorded
	if ref == "" {
		agent, slug, ok := splitSandboxName(vmName)
		if !ok {
			return ""
		}
		ref = session.Ref{Agent: agent, Label: slug}.String()
	}
	parsed, err := session.ParseRef(ref)
	if err != nil {
		return ""
	}
	if _, ok := profile.Lookup(parsed.Agent); !ok {
		return ""
	}
	return ref
}

// splitSandboxName reads a sandbox name back into the profile and the session
// slug it was built from, and reports whether any profile brig has fits.
//
// Longest profile name first, so claude-code wins over a hypothetical claude
// when both could prefix-match. An unnamed sandbox is named exactly after its
// profile, so there is no slug to recover: without the equality case here,
// TrimPrefix would leave the profile name intact and the caller would answer
// about a session called "claude-code", which is not the one running.
func splitSandboxName(vmName string) (profileName, slug string, ok bool) {
	rest := strings.TrimPrefix(vmName, sandboxPrefix)
	names := profile.Names()
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, name := range names {
		switch {
		case rest == name:
			return name, "", true
		case strings.HasPrefix(rest, name+"-"):
			return name, strings.TrimPrefix(rest, name+"-"), true
		}
	}
	return "", "", false
}

// workspaceOf recovers the workspace for a sandbox: what it was started with
// if brig recorded that, and otherwise the path the profile it was named after
// would derive. A sandbox brig did not name has none to report.
//
// The recorded path wins over the derivation, and over an ambient
// BRIG_WORKSPACE that the derivation would otherwise pick up. This column says
// what a sandbox is mounting, not what a run started from this shell would
// mount: a session created with -w has a directory neither of those two can
// name, and reporting the derived one was reporting the wrong directory with
// no sign that it was wrong.
func workspaceOf(vmName string, rt runtime.Runtime) string {
	if ws := wrap.WorkspaceOfSandbox(vmName); ws != "" {
		return ws
	}
	name, slug, ok := splitSandboxName(vmName)
	if !ok {
		return ""
	}
	t, _ := profile.Lookup(name)
	cfg, err := wrap.Load(t, wrap.Options{Name: slug}, rt)
	if err != nil {
		return ""
	}
	return cfg.Workspace
}

// removeOpts is what rm reads for itself before the run line: --all, --dry-run
// and the -y that answers --all's question in advance.
type removeOpts struct {
	all    bool
	dryRun bool
	// forget is --forget: forget the session of a sandbox on another runtime.
	// See forgetSession.
	forget bool
	// yes is the spelling of -y as typed, or "" when it was not. The spelling
	// rather than a bool so the refusal on `brig rm <ref> -y` can name the
	// token the reader wrote.
	yes string
}

// takeRemoveFlags reads rm's own flags off a command line and hands back what
// is left, in order.
//
// --all is a flag on rm rather than a verb of its own, because it is the same
// removal: `brig rm <ref>` takes one sandbox and `brig rm --all` takes every
// one. The long spelling only -- a short -a would be a second way to ask for
// the most destructive thing brig does, and #47 is retiring short flags rather
// than adding them. -y has its short form because it is the spelling `brig
// secret delete` and `brig agent rm` already answer to.
//
// What is left of the line is handed back rather than dropped, so removeAll can
// refuse it by name: `brig rm claude --all` is two different requests written on
// one line, and picking either would act on something the line does not read
// like. An `=` form is refused: none of these takes a value, and `--all=1` is
// not a line brig should guess at.
func takeRemoveFlags(args []string) (rest []string, o removeOpts, err error) {
	for _, a := range args {
		switch a {
		case "--all":
			o.all = true
		case "--dry-run":
			o.dryRun = true
		case "--forget":
			o.forget = true
		case "-y", "--yes":
			o.yes = a
		default:
			if spelling, _, ok := strings.Cut(a, "="); ok {
				switch spelling {
				case "--all", "--dry-run", "--forget", "--yes":
					return nil, removeOpts{}, usagef("%s takes no value", spelling)
				}
			}
			rest = append(rest, a)
		}
	}
	return rest, o, nil
}

// forgetSession is `brig rm --forget <ref>`: forget the session of a sandbox
// that brig records on another runtime, and touch nothing on any runtime.
//
// A session recorded on another runtime is refused by every verb, which names
// the setting that reaches that runtime. When the runtime is gone there is no
// such setting, and ls keeps the entry, since it cannot tell gone from out of
// reach. --forget is the way past, and it is asked for rather than inferred:
// a runtime brig reaches through BRIG_RUNTIME_BIN or a profile's runtimeBin is
// not on PATH, and inferring it gone would revoke the tokens and forget the
// session of a sandbox still running on it. After that the next run deletes
// its home as one no session owns, which is what the refusal exists to stop.
//
// It forgets what rm forgets of a session whose sandbox the runtime reports
// missing: the broker's tokens, the published ports, the session, its network
// record and its slug claim. A guest home brig created stays, and the next
// run of the ref deletes it. A session of this runtime is refused: rm is the
// way to remove it, and --forget would leave its sandbox running unrecorded.
//
// command is the rm line that removes the session instead. forgetProject is
// the extra step of a target's session, which a target's rm also forgets, and
// nil for a profile's session.
func forgetSession(cfg *wrap.Config, ref, command string, dryRun bool, forgetProject func() error) error {
	// Read before the entry that names the home goes.
	return forgetRecorded(cfg, ref, command, dryRun, forgetNotes(cfg, ref), forgetProject)
}

// forgetRecorded is forgetSession with what stays on the host, as notes, read
// by the caller: a session whose profile is not loaded has no Config to read
// it from. See forgetUnloaded.
func forgetRecorded(cfg *wrap.Config, ref, command string, dryRun bool, stays []string, forgetProject func() error) error {
	err := cfg.RuntimeRefusal()
	if cfg.Runtime == nil {
		// RuntimeRefusal refuses nothing with no runtime, so plan and info
		// answer on such a host. Here that would forget every session.
		err = noRuntimeRefusal(cfg, ref, command)
	}
	var other *wrap.OtherRuntimeError
	if !errors.As(err, &other) {
		if err != nil {
			return err
		}
		return usagef("--forget forgets a session that brig records on another runtime, and %s is not one. "+
			"`%s` removes it", ref, command)
	}
	if dryRun {
		fmt.Printf("would forget %s (sandbox %s, recorded on %s), and touch no sandbox\n", ref, cfg.VMName, other.Recorded)
		for _, n := range stays {
			warnf("%s", n)
		}
		return nil
	}
	if err := revokeRoutes(cfg.VMName); err != nil {
		warnf("the credential broker could not revoke the session tokens of %s: %v", cfg.VMName, err)
	}
	runtime.ForgetPublications(cfg.VMName)
	if forgetProject != nil {
		if err := forgetProject(); err != nil {
			return fmt.Errorf("brig could not forget the session of %s: %w", ref, err)
		}
	}
	if _, err := wrap.ForgetSandbox(cfg.VMName); err != nil {
		return fmt.Errorf("brig could not forget the session of %s: %w", ref, err)
	}
	runtime.ForgetBootedNet(cfg.VMName)
	wrap.ForgetBoot(cfg.VMName)
	wrap.ForgetSlugClaim(cfg.VMName)
	warnf("%s", notes(notice.New("forgot "+ref+", which "+other.Recorded+" booted; no sandbox was touched"), stays))
	return nil
}

// noRuntimeRefusal is RuntimeRefusal for --forget when no runtime is found.
// It is an OtherRuntimeError when the session is recorded on a runtime brig no
// longer drives, a refusal when it is recorded on hull, and nil when no entry
// names the sandbox.
//
// A hull off PATH is not a hull gone: BRIG_RUNTIME_BIN may reach it, and its
// sandbox may still be running. Forgetting its session would leave that
// sandbox running with no record, and the next run would delete its home as
// one no session owns.
func noRuntimeRefusal(cfg *wrap.Config, ref, command string) error {
	const drives = "hull"
	recorded, ok := wrap.RecordedOn(cfg.VMName, drives)
	if !ok {
		return nil
	}
	if recorded == drives {
		return fmt.Errorf("%w: %s is recorded on hull, so its sandbox may still be running and --forget "+
			"would leave it with no record. Put hull back on PATH, or point BRIG_RUNTIME_BIN at it, "+
			"and `%s` removes it", runtime.ErrNoRuntime, ref, command)
	}
	return &wrap.OtherRuntimeError{Sandbox: cfg.VMName, Recorded: recorded, Current: drives}
}

// removeSandbox is `brig rm <ref>`: be rid of the one sandbox the ref names.
//
// It asks the runtime whether that sandbox is there before handing over, so the
// case the runtime used to answer with its own "instance not found" -- there is
// nothing to remove -- is reported as a not-found (exit 3), the code docs/cli.md
// gives a name that resolves to nothing, rather than as a removal that ran and
// failed (exit 1). A List that itself fails is a runtime that could not be asked
// (exit 4), a different fact the exit table keeps apart, so it comes back
// untouched rather than being read as absence.
//
// --dry-run says what the removal would be -- the ref, the sandbox, and the
// workspace it would leave behind -- and stops. It is still a not-found when
// there is nothing to remove: "would remove" about a sandbox that is not there
// is a preview of nothing. When brig still has a session for it, the preview
// says rm would forget that session.
func removeSandbox(cfg *wrap.Config, ref string, dryRun bool) error {
	// Before the runtime is asked: one that does not have the sandbox reports
	// it absent, and rm would then revoke the tokens and forget the session of
	// a sandbox still running on another runtime. See wrap.RuntimeRefusal.
	if err := cfg.RuntimeRefusal(); err != nil {
		return err
	}
	// Before the runtime is asked, too: it does not list a sandbox that is
	// still booting, and rm would forget the records of one that then comes up.
	if !dryRun {
		unlock, err := cfg.LockForRemoval()
		if err != nil {
			return err
		}
		defer unlock()
	}
	present, err := sandboxPresent(cfg.Runtime, cfg.VMName)
	if err != nil {
		return err
	}
	if !present {
		// The broker forgets the sandbox first, whatever the runtime says
		// about it below, so its tokens are refused from the next request
		// on. Forget starts nothing, and brig stop and Remove call it first
		// too.
		if !dryRun {
			if err := revokeRoutes(cfg.VMName); err != nil {
				warnf("the credential broker could not revoke the session tokens of %s: %v", cfg.VMName, err)
			}
		}
		// Published ports go whatever the index holds. `brig network publish`
		// records a port for a sandbox that has never booted, and the next run
		// would open it.
		if ports, err := runtime.Publications(cfg.VMName); err == nil && len(ports) > 0 && !dryRun {
			runtime.ForgetPublications(cfg.VMName)
			warnf("dropped the ports recorded for %s", ref)
		}
		// A session whose sandbox went away outside brig is forgotten here,
		// with its slug claim and network record, once the runtime reports
		// no sandbox of this name, stopped or running. The listing above is
		// not enough: hull without ps -a lists only running sandboxes.
		// Forgetting only part of a session is worse than either: an entry
		// with no network record makes the next flagless run ask the runtime,
		// and hull cannot tell a removed VM from an unreadable one, so that
		// run is refused. A home brig created is deleted by the next run,
		// which finds no session owning it.
		//
		// The report is not proof that the sandbox is gone: hull also says
		// "instance not found" for an instance whose metadata it cannot read
		// (see hull.Exists). rm acts on it anyway, because the reader asked
		// to be rid of this sandbox. If hull does still hold the instance,
		// the next run deletes the home and then fails on the taken name,
		// which is where `brig ls` already leads when it prunes the entry.
		//
		// The session goes first, and the record and slug claim only once
		// that write went through. A record dropped from a session that stays
		// is the state the next run refuses, and an rm that could not forget
		// the session leaves it whole.
		//
		// --dry-run asks the same question, since `hull inspect` changes
		// nothing, and says what rm would forget.
		if ex, ok := cfg.Runtime.(runtime.Exister); ok {
			if exists, err := ex.Exists(cfg.VMName); err == nil && !exists {
				// Read before the entry that names the home goes.
				stays := forgetNotes(cfg, ref)
				if dryRun {
					if wrap.RefOfSandbox(cfg.VMName) == "" {
						return noSandboxf(ref)
					}
					for _, n := range stays {
						warnf("%s", n)
					}
					return notFoundf("no sandbox for %s; the runtime reported none, "+
						"so `brig rm %s` would forget its session", ref, ref)
				}
				forgot, err := wrap.ForgetSandbox(cfg.VMName)
				if err != nil {
					return fmt.Errorf("no sandbox for %s; the runtime reported none, "+
						"but brig could not forget its session: %w", ref, err)
				}
				runtime.ForgetBootedNet(cfg.VMName)
				wrap.ForgetBoot(cfg.VMName)
				// You asked to be rid of it, which ends its boot. See
				// wrap.EndedBoot.
				if err := wrap.MarkBootEnded(cfg.VMName); err != nil {
					warnf("could not record that brig ended the boot of %s: %v", cfg.VMName, err)
				}
				wrap.ForgetSlugClaim(cfg.VMName)
				if forgot {
					for _, n := range stays {
						warnf("%s", n)
					}
					return notFoundf("no sandbox for %s; the runtime reported none, so brig forgot its session", ref)
				}
			}
		}
		return noSandboxf(ref)
	}
	if dryRun {
		// The preview is the command's output and goes where output goes; the
		// workspace sentence is a notice, on stderr like the one the real
		// removal prints, so -q and a redirect treat both paths the same.
		if home := wrap.EphemeralHomeOf(cfg.VMName); home != "" {
			fmt.Printf("would remove %s (sandbox %s) and its guest home %s\n",
				ref, cfg.VMName, home)
			for _, n := range kept(cfg, false) {
				warnf("%s", n)
			}
		} else {
			fmt.Printf("would remove %s (sandbox %s)\n", ref, cfg.VMName)
			for _, n := range kept(cfg, true) {
				warnf("%s", n)
			}
		}
		return nil
	}
	if err := cfg.Remove(); err != nil {
		return err
	}
	// rm is the verb whose name suggests the reader's work might have gone.
	// Say what went and what stays, every time.
	switch {
	case cfg.HomeErr != nil:
		for _, n := range kept(cfg, false) {
			warnf("%s", n)
		}
		return fmt.Errorf("removed %s, but %w. The next run of %s deletes what is left",
			ref, cfg.HomeErr, ref)
	case cfg.RemovedHome != "":
		warnf("%s", notes(notice.New("removed "+ref+" and its guest home "+cfg.RemovedHome), kept(cfg, false)))
	default:
		warnf("%s", notes(notice.New("removed "+ref), kept(cfg, true)))
	}
	return nil
}

// kept is what rm leaves on the host, as notes: the guest home, when home
// asks and there is one, and the project. An ephemeral home that was never
// created is not mentioned, since there is nothing on the host to find.
// brig never deletes a project, whichever kind of guest home the session has,
// and whether or not this run could mount it.
//
// Notes rather than a block, because the preview prints its heading on
// stdout and these on stderr, and an rm that fails has an error instead.
func kept(cfg *wrap.Config, home bool) []string {
	var out []string
	if home {
		if _, err := os.Stat(cfg.Workspace); err == nil || !cfg.EphemeralHome {
			out = append(out, "the guest home "+cfg.Workspace+" stays on the host")
		}
	}
	if p := cfg.KeptProject(); p != "" {
		out = append(out, "the project "+p+" stays on the host")
	}
	return out
}

// forgetNotes is what rm leaves on the host when it forgets the session of a
// sandbox the runtime reported missing, as notes.
//
// A guest home brig created stays. rm deletes one only with its sandbox, and
// here the runtime's answer may come from metadata hull cannot read. The next
// run of the ref deletes it, once it finds no session owning it, and until
// then the reader can still copy work out of it. The boot notice said rm
// deletes that home, so rm says where it is and what will.
func forgetNotes(cfg *wrap.Config, ref string) []string {
	if home := wrap.EphemeralHomeOf(cfg.VMName); home != "" {
		return append([]string{"the guest home " + home + " stays on the host; the next run of " +
			ref + " deletes it"}, kept(cfg, false)...)
	}
	return kept(cfg, true)
}

// notes adds each of lines to b as a note.
func notes(b *notice.Block, lines []string) *notice.Block {
	for _, l := range lines {
		b.Note("%s", l)
	}
	return b
}

// sandboxPresent reports whether the runtime has a sandbox of this name at all,
// running or stopped.
//
// It is how rm and logs tell "there is nothing here" -- a not-found, exit 3 --
// from a runtime that could not be asked -- its own error. The two are
// different facts and docs/cli.md's exit table keeps them apart, so a List that
// fails is returned as is rather than folded into absence. That error carries
// no runtime sentinel, so it exits 1, not 4.
func sandboxPresent(rt runtime.Runtime, name string) (bool, error) {
	list, err := rt.List()
	if err != nil {
		return false, err
	}
	for _, inst := range list {
		if inst.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// noSandboxf is the not-found a ref'd verb gives when the runtime has no sandbox
// for the ref. It names the ref the reader typed -- the word `brig ls` prints
// and the one they will reach for next -- rather than the sandbox name they
// never chose.
func noSandboxf(ref string) error {
	return notFoundf("no sandbox for %s. `brig ls` lists them", ref)
}

// removeWithoutConfig stops and removes the sandbox name on rt, and clears what
// brig keeps about it: its session tokens, a guest home brig created, its
// session, its slug claim, its published ports and its boot record. home is
// the guest home it deleted, or "", and homeErr is why one could not be
// deleted. err is the runtime's, from the removal.
//
// A sandbox the runtime failed to remove and still has keeps those records, as
// in wrap.Config.Remove: they still describe it. stayed reports that case.
//
// It is the removal `brig rm --all` does for each sandbox, in the same order,
// and `brig rm <ref>` does it for a session whose profile is not loaded. Both
// work from a sandbox name: a sandbox need not correspond to a profile brig
// can still look up, so neither has a Config to ask.
func removeWithoutConfig(rt runtime.Runtime, name, instance string) (home string, homeErr error, stayed bool, err error) {
	cfg := &wrap.Config{VMName: name, Runtime: rt, Err: os.Stderr, Verbosity: verbosity, Instance: instance}
	unlock, err := cfg.LockForRemoval()
	if err != nil {
		return "", nil, true, err
	}
	defer unlock()
	// First, as brig stop does, so a sandbox that will not stop holds no
	// token that still works. LockForRemoval did it before it waited, if it
	// had to, and a boot can have registered the sandbox since.
	if err := revokeRoutes(name); err != nil {
		warnf("the credential broker could not revoke the session tokens of %s: %v", name, err)
	}
	_ = rt.Stop(name)
	err = rt.Remove(name)
	// The same deletion and pruning `brig rm` of one sandbox does, for the
	// same reason and on the same terms.
	if err == nil {
		home, homeErr = wrap.DropEphemeralHome(name)
	}
	if err != nil && wrap.SandboxStays(rt, name) {
		return home, homeErr, true, err
	}
	wrap.ForgetSandbox(name)
	wrap.ForgetSlugClaim(name)
	runtime.ForgetPublications(name)
	runtime.ForgetBootedNet(name)
	wrap.ForgetBoot(name)
	if err != nil {
		return home, homeErr, false, err
	}
	// Removed because you asked, which ends its boot. See wrap.EndedBoot.
	if err := wrap.MarkBootEnded(name); err != nil {
		warnf("could not record that brig ended the boot of %s: %v", name, err)
	}
	return home, homeErr, false, nil
}

// unloadedSession is the session the index records for ref, whose profile brig
// does not have, and false when rm has none to act on.
func unloadedSession(ref string) (wrap.RecordedSession, bool) {
	rec, ok := wrap.RecordedSandbox(ref)
	if !ok || !strings.HasPrefix(rec.Sandbox, sandboxPrefix) {
		return wrap.RecordedSession{}, false
	}
	// BRIG_NAME names the sandbox of this line, whatever the ref records. A
	// line that names another sandbox is not asking about the recorded one.
	if asked := os.Getenv("BRIG_NAME"); asked != "" && asked != rec.Sandbox {
		return wrap.RecordedSession{}, false
	}
	return rec, true
}

// unloadedStays is what rm of a recorded session leaves on the host, as rm of
// a loaded profile says it: a guest home you named, and the project.
func unloadedStays(rec wrap.RecordedSession) []string {
	var stays []string
	if !rec.Ephemeral && rec.Home != "" {
		stays = append(stays, "the guest home "+rec.Home+" stays on the host")
	}
	if rec.Project != "" {
		stays = append(stays, "the project "+rec.Project+" stays on the host")
	}
	return stays
}

// forgetUnloaded is `brig rm --forget <ref>` for a ref whose profile brig does
// not have. handled is false when the session index records no sandbox for the
// ref, and the caller then answers "unknown profile".
//
// The refusal of a session on a runtime brig no longer drives names --forget as
// the way past, and no setting reaches that runtime. With the profile file
// deleted, asking for the profile first left a session nothing could clear.
// What it forgets, and what it refuses, is forgetSession's.
func forgetUnloaded(ref string, dryRun bool) (handled bool, err error) {
	rec, ok := unloadedSession(ref)
	if !ok {
		return false, nil
	}
	rt, err := detectRuntime()
	if err != nil {
		// As for a loaded profile: a missing runtime is the case --forget is
		// for, and a broken setting is a mistake to fix.
		if !errors.Is(err, runtime.ErrNoRuntime) {
			return true, err
		}
		rt = nil
	}
	stays := unloadedStays(rec)
	if home := wrap.EphemeralHomeOf(rec.Sandbox); home != "" {
		// Not only "the next run deletes it", as for a loaded profile: with no
		// profile, that run answers "unknown profile".
		profile, _, _ := strings.Cut(ref, "@")
		stays = append([]string{"the guest home " + home + " stays on the host; delete it yourself, or run " + ref +
			" with the directory of profile " + profile + " in BRIG_PROFILE_DIR, which deletes it"}, stays...)
	}
	cfg := &wrap.Config{VMName: rec.Sandbox, Runtime: rt}
	return true, forgetRecorded(cfg, ref, "brig rm "+ref, dryRun, stays, nil)
}

// removeUnloaded is `brig rm <ref>` for a ref whose profile brig does not
// have. handled is false when the session index records no sandbox for the
// ref that the runtime still holds, and the caller then answers "unknown
// profile" as every verb does.
//
// A program that boots a sandbox of its own profile, and a person who deleted
// a profile file, were both left with a sandbox no single rm could reach:
// `brig rm mytool@a` exited 3 with the sandbox still running, and only
// `brig rm --all` removed it, with every other sandbox. The session index
// names the sandbox of the ref without the profile, so rm reads it there.
//
// Only rm does this. Every other verb needs the profile to do its work: the
// image, the mounts and the credentials are the profile's. Removing needs a
// name and a runtime.
//
// The runtime is the one brig finds. A profile that set its own runtimeBin
// may have booted the sandbox on another binary of the same kind; the index
// does not record the binary, and `brig rm --all` has the same limit. A
// session recorded on another kind of runtime is refused by name, as rm of a
// loaded profile refuses it.
func removeUnloaded(ref, instance string, dryRun bool) (handled bool, err error) {
	rec, ok := unloadedSession(ref)
	if !ok {
		return false, nil
	}
	name := rec.Sandbox
	profile, _, _ := strings.Cut(ref, "@")
	// The record matched, so the ref is known, and what stops the removal is
	// the runtime: say that, as rm of a loaded profile does. "Unknown profile"
	// here hid a BRIG_RUNTIME that names a removed runtime.
	rt, err := detectRuntime()
	if err != nil {
		return true, err
	}
	if err := wrap.RuntimeRefusalFor(name, rt); err != nil {
		return true, err
	}
	if !recordedSandboxPresent(rt, name) {
		return false, nil
	}
	sayFallback(rt)
	if err := (&wrap.Config{VMName: name, Runtime: rt, Err: os.Stderr, Verbosity: verbosity,
		Instance: instance}).CheckInstance(); err != nil {
		return true, err
	}
	unloaded := "profile " + profile + " is not loaded; using the sandbox recorded for " + ref
	stays := unloadedStays(rec)
	if dryRun {
		if home := wrap.EphemeralHomeOf(name); home != "" {
			fmt.Printf("would remove %s (sandbox %s) and its guest home %s\n", ref, name, home)
		} else {
			fmt.Printf("would remove %s (sandbox %s)\n", ref, name)
		}
		warnf("%s", notes(notice.New(unloaded), stays))
		return true, nil
	}
	// Before the removal forgets the look brig took at the project's .git,
	// as `brig rm --all` does.
	wrap.CheckSandboxGit(name, verbosity)
	home, homeErr, _, err := removeWithoutConfig(rt, name, instance)
	if err != nil {
		return true, fmt.Errorf("could not remove %s (sandbox %s): %w", ref, name, err)
	}
	stays = append([]string{unloaded}, stays...)
	switch {
	case homeErr != nil:
		for _, n := range stays {
			warnf("%s", n)
		}
		// Not "the next run deletes it", as rm of a loaded profile says: with
		// no profile, that run answers "unknown profile".
		return true, fmt.Errorf("removed %s, but %w. Delete it yourself, or run %s again "+
			"with the directory of profile %s in BRIG_PROFILE_DIR, which deletes what is left",
			ref, homeErr, ref, profile)
	case home != "":
		warnf("%s", notes(notice.New("removed "+ref+" and its guest home "+home), stays))
	default:
		warnf("%s", notes(notice.New("removed "+ref), stays))
	}
	return true, nil
}

// recordedSandboxPresent reports whether rt holds the sandbox name, running
// or stopped. The listing is asked first. hull's listing can leave stopped
// sandboxes out, so a runtime that can say whether one exists is asked too.
// An error from either is "not shown to be there": rm of an unloaded profile
// then answers "unknown profile" and removes nothing.
func recordedSandboxPresent(rt runtime.Runtime, name string) bool {
	if present, err := sandboxPresent(rt, name); err == nil && present {
		return true
	}
	if ex, ok := rt.(runtime.Exister); ok {
		if exists, err := ex.Exists(name); err == nil && exists {
			return true
		}
	}
	return false
}

// removeAll stops and removes every sandbox brig started, and the guest homes
// brig created for them. Guest homes named with --home and projects are left
// alone: they are the user's directories.
//
// It says what it is about to remove and asks first. Without a terminal there
// is nobody to answer, and assuming yes would make the scripted case the one
// that cannot be stopped, so it refuses and names -y -- the shape confirmDelete
// uses, for the same reason. --dry-run prints the same list and stops there.
//
// spelling is the command as it was typed, for the messages.
// revokeRoutes is the seam a test replaces to see which sandboxes rm and rm
// --all revoke.
var revokeRoutes = wrap.RevokeRoutes

// revokeAllRoutes is the seam a test replaces to see that rm --all revokes
// what the broker still holds.
var revokeAllRoutes = wrap.RevokeAllRoutes

func removeAll(spelling string, args []string, o removeOpts) error {
	// This stops and removes every brig sandbox, so a flag typed to make it
	// safer must not be read past and ignored, which is exactly how a command
	// meant to preview ends up removing everything. Its flags were taken off
	// the line already; refuse anything left so a flag that gains a meaning
	// later is one this release declined rather than silently swallowed.
	if len(args) > 0 {
		return usagef("unexpected argument %q; `%s` takes --dry-run and -y, and removes "+
			"every brig sandbox", args[0], spelling)
	}
	rt, err := detectRuntime()
	if err != nil {
		return err
	}
	sayFallback(rt)
	list, err := rt.List()
	if err != nil {
		return err
	}
	var mine []runtime.Instance
	for _, inst := range list {
		if strings.HasPrefix(inst.Name, sandboxPrefix) {
			mine = append(mine, inst)
		}
	}
	if o.dryRun {
		// The list is the command's whole output, so it goes where output
		// goes; the sentence about workspaces is a notice, and goes with the
		// other notices.
		fmt.Print(removalList(mine))
		warnf("%s", notes(notice.Newf("would remove %d sandbox(es)", len(mine)), homes(mine)))
		return nil
	}
	if err := confirmRemoveAll(spelling, mine, o.yes != ""); err != nil {
		return err
	}
	// Before anything is removed, and before the loop below forgets each
	// sandbox's look at its project: the look is what a planted hook is
	// compared against, and this is the last command that has it. -q hides the
	// warning here as it does everywhere, and the removal then takes the
	// baseline with it: there is no later command for this sandbox to say it.
	for _, inst := range mine {
		wrap.CheckSandboxGit(inst.Name, verbosity)
	}
	removed, homesGone := 0, 0
	var stays []string
	for _, inst := range mine {
		home, homeErr, stayed, err := removeWithoutConfig(rt, inst.Name, "")
		if homeErr != nil {
			warnf("%v", homeErr)
		}
		if home != "" {
			homesGone++
		}
		if stayed {
			stays = append(stays, inst.Name)
		}
		if err != nil {
			warnf("could not remove %s: %v", inst.Name, err)
			continue
		}
		fmt.Println(inst.Name)
		removed++
	}
	// The broker can hold sandboxes the list above lacks: a sandbox of a
	// runtime other than the detected one, or a run that registered and
	// failed before its sandbox existed. Their tokens go too.
	if ids, err := revokeAllRoutes(); err != nil {
		warnf("the credential broker could not revoke the session tokens it still holds: %v", err)
	} else if len(ids) > 0 {
		warnf("revoked the session tokens the credential broker still held for %s", strings.Join(ids, ", "))
	}
	warnf("%s", notice.Newf("removed %d sandbox(es) and %d guest home(s) brig created", removed, homesGone).
		Note("%s", namedHomesStay))
	// The shared network gateway too, once nothing is on it. Apart from the
	// list below, for the reason on runtime.SharedNetworkPruner. It runs with
	// an empty list as well, which is the host after an upgrade: every
	// sandbox gone and the old gateway still up.
	if p, ok := rt.(runtime.SharedNetworkPruner); ok {
		p.PruneSharedNetwork()
	}
	// A network whose sandbox was removed outside brig is not reachable
	// through Remove, because that sandbox is not in the list any more. This is
	// the one command that leaves nothing behind, so it prunes those too. Only
	// the runtimes that make a network per sandbox implement this; the rest are
	// skipped rather than asked.
	//
	// Asked again rather than reusing the list above: that one was taken
	// before the removals, so every sandbox just removed would still look live
	// and nothing would be pruned. What matters here is what survived, which is
	// a sandbox whose removal failed and whose network is therefore still in
	// use.
	after, err := rt.List()
	if err != nil {
		// Pruning needs to know what is still running. Without that answer,
		// every network and every published port would look abandoned, so
		// nothing is pruned.
		return nil
	}
	var live []string
	for _, inst := range after {
		live = append(live, inst.Name)
	}
	// A sandbox of another runtime or another containerd place was not in the
	// list, and was not removed. Its gateway, its ports and its records stay.
	live = append(live, sandboxesElsewhere(rt.Kind())...)
	// Nor is one whose removal failed always in the list: hull's can leave a
	// stopped sandbox out.
	live = append(live, stays...)
	if p, ok := rt.(runtime.NetworkPruner); ok {
		p.PruneNetworks(live)
	}
	// The same for published ports, which also covers a sandbox that was
	// given a port and never booted, and for the network each one booted on.
	runtime.PrunePublications(live)
	runtime.PruneBootedNets(live)
	wrap.PruneBoots(live)
	return nil
}

// removalList is what `rm --all` is about to act on, one sandbox per line: the
// ref, which is the word `brig ls` prints and the one a reader would type at
// `brig rm` to take just that one; the sandbox name, which is the word the
// removal itself prints, so the two lists can be matched; and its state. A
// sandbox whose ref brig cannot derive -- one named through BRIG_NAME, or
// whose agent is gone -- is removed all the same, so it is listed under `-`
// in the ref column, the way `brig ls` shows it, rather than left off a list
// the reader is about to agree to.
func removalList(list []runtime.Instance) string {
	ref, name := 0, 0
	refs := make([]string, len(list))
	for i, inst := range list {
		refs[i] = refCell(refOf(inst.Name))
		ref = max(ref, len(refs[i]))
		name = max(name, len(inst.Name))
	}
	var b strings.Builder
	for i, inst := range list {
		fmt.Fprintf(&b, "%-*s  %-*s  %s", ref, refs[i], name, inst.Name, inst.State)
		// A session of a Brigfile target has no ref, so the line names what
		// it is instead: the reader is about to agree to remove it.
		if wrap.IsProjectSandbox(inst.Name) {
			b.WriteString("  " + projectLabel(inst.Name))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// homes are the notes on which guest homes removing list deletes and which it
// keeps, for the question and the preview of `rm --all`.
func homes(list []runtime.Instance) []string {
	n := 0
	for _, inst := range list {
		if wrap.EphemeralHomeOf(inst.Name) != "" {
			n++
		}
	}
	return []string{
		fmt.Sprintf("%d guest home(s) brig created go with them", n),
		namedHomesStay,
	}
}

// namedHomesStay is what rm --all leaves alone, said by its preview, its
// question and its summary.
const namedHomesStay = "guest homes named with --home and projects stay on the host"

// confirmRemoveAll names every sandbox `rm --all` is about to remove and asks.
// Nothing to remove is nothing to ask about, and -y is the answer given in
// advance. Everything goes to stderr, so a removal inside a pipeline still asks
// where a person can see it.
func confirmRemoveAll(spelling string, list []runtime.Instance, yes bool) error {
	if len(list) == 0 || yes {
		return nil
	}
	if !wrap.IsTerminal(os.Stdin) {
		return fmt.Errorf("`%s` would remove %d sandbox(es), and there is no terminal to ask on. "+
			"Pass -y to answer in advance: %s -y, or --dry-run to see the list", spelling, len(list), spelling)
	}
	wrap.Stderr.Say(notes(notice.Newf("`%s` removes %d sandbox(es)", spelling, len(list)), homes(list)).String())
	fmt.Fprint(os.Stderr, removalList(list))
	wrap.Stderr.Ask("remove them?")
	line, err := readAnswer(os.Stdin)
	if err != nil {
		// EOF is the answer a closed stdin gives, and it is not yes.
		return fmt.Errorf("aborted: nothing was removed. To answer in advance: %s -y", spelling)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return nil
	}
	return errors.New("aborted: nothing was removed")
}

// listProfiles prints the merged set: embedded and file-backed together, one
// namespace. It is a view of what brig will actually run, not a directory
// listing -- so it says where each profile came from, because "the image is
// not what I expected" and "there is a file I forgot about" are the same
// question.
func listProfiles(jsonOut bool) error {
	all := profile.All()
	if jsonOut {
		return writeJSONDocument(os.Stdout, "AgentList", agentListData(all))
	}
	// The short spellings, in a column of their own: `brig run claude` runs
	// claude-code, and this listing is where someone finds that out. The
	// column is as wide as the spellings in it and absent when there are none,
	// because a column that is empty on every line says nothing and costs
	// every description the width.
	//
	// The name column is measured the same way, floored at the width it has
	// always had. A profile from a file can be called anything, and a name
	// past the floor used to push its own description out; now it would push
	// the alias out with it.
	alias := make(map[string]string, len(all))
	nameWidth, aliasWidth := 15, 0
	for _, p := range all {
		alias[p.Name] = strings.Join(profile.Aliases(p.Name), " ")
		if len(p.Name) > nameWidth {
			nameWidth = len(p.Name)
		}
		if len(alias[p.Name]) > aliasWidth {
			aliasWidth = len(alias[p.Name])
		}
	}
	// A gutter inside the column: the widest spelling is desktop, and without
	// this it ends up against the description it is meant to be read apart
	// from.
	if aliasWidth > 0 {
		aliasWidth++
	}
	// What a profile's own lines are indented by, so they sit under the
	// description rather than in the alias column, where they would read as
	// more spellings of the name.
	indent := nameWidth + 1
	if aliasWidth > 0 {
		indent += aliasWidth + 1
	}
	pad := strings.Repeat(" ", indent)
	for _, p := range all {
		suffix := ""
		switch {
		case profile.OverridesBuiltIn(p.Name):
			suffix = "  (file, overrides built-in)"
		case profile.IsCustom(p.Name):
			suffix = "  (file)"
		}
		if p.Unpublished {
			suffix += "  (no published image)"
		}
		head := fmt.Sprintf("%-*s", nameWidth, p.Name)
		if aliasWidth > 0 {
			head += fmt.Sprintf(" %-*s", aliasWidth, alias[p.Name])
		}
		fmt.Printf("%s %s%s\n", head, p.Desc, suffix)
		fmt.Printf("%simage %s, home %s\n", pad, p.Image, p.GuestHome)
		if len(p.Env) > 0 {
			names := make([]string, 0, len(p.Env))
			for _, b := range p.Env {
				names = append(names, b.Name)
			}
			fmt.Printf("%senvironment: %s\n", pad, strings.Join(names, " "))
		}
		// Listed separately from the bindings above because these are the ones
		// you have to create before the sandbox will start at all.
		if len(p.Secrets) > 0 {
			fmt.Printf("%ssecrets: %s\n", pad, strings.Join(profile.SecretNames(p.Secrets), " "))
			// Which ones brig can fill from your host and which ones only you
			// can: the old single line said "create them" for both, which for
			// an importable secret is the long way round.
			//
			// Both lines are the command plus the names it covers, which is
			// what makes them comparable at a glance. Import takes the PROFILE
			// -- one command fills every importable name on this line -- while
			// create takes a name at a time.
			if importable := importableNames(p); len(importable) > 0 {
				fmt.Printf("%s  from your host: brig secret import %s (%s)\n", pad,
					p.Name, strings.Join(importable, " "))
			}
			if hand := handCreatedNames(p); len(hand) > 0 {
				fmt.Printf("%s  by hand: brig secret create <name> (%s)\n", pad,
					strings.Join(hand, " "))
			}
		}
		if len(p.Deny) > 0 {
			fmt.Printf("%snever forwarded: %s\n", pad, strings.Join(p.Deny, " "))
		}
	}
	fmt.Printf("\nan unmarked profile is built in; your own live in %s\n", profile.Dir())
	fmt.Printf("to override one:  brig agent new claude-code --from claude-code, then brig agent edit claude-code\n")
	fmt.Printf("to add your own:  brig agent new mytool --from claude-code, then brig agent edit mytool\n")
	fmt.Printf("to build an image for one: %s\n", profile.BringYourOwnImageDoc)
	return nil
}

// agentLsJSON reads `brig agent ls`'s own arguments: --json, and nothing else.
// ls names no agent and has no other flag, so any other token is one it would
// read and discard -- the same refusal `brig ls` makes, for the same reason.
func agentLsJSON(args []string) (bool, error) {
	jsonOut := false
	for _, a := range args {
		switch a {
		case "--json":
			jsonOut = true
		default:
			return false, usagef("unexpected argument %q; `brig agent ls` takes no "+
				"arguments other than --json", a)
		}
	}
	return jsonOut, nil
}

// agentJSON is one agent as data, the AgentList row. aliases is the short
// spellings brig answers to; file is the path only for a file-backed profile,
// absent for a built-in that has no file. builtIn and overridesBuiltIn are the
// two the text listing marks in prose: whether brig ships it, and whether a file
// of yours is shadowing one brig ships.
type agentJSON struct {
	Name             string   `json:"name"`
	Aliases          []string `json:"aliases,omitempty"`
	Kind             string   `json:"kind"`
	Image            string   `json:"image"`
	BuiltIn          bool     `json:"builtIn"`
	OverridesBuiltIn bool     `json:"overridesBuiltIn"`
	Unpublished      bool     `json:"unpublished"`
	Reserved         bool     `json:"reserved"`
	File             string   `json:"file,omitempty"`
}

// agentListData turns the merged profile set into the AgentList payload, from
// the same registry views the text listing reads: profile.All for the set,
// Aliases for the spellings, IsCustom and OverridesBuiltIn for the origin, and
// Path for the file behind a file-backed one.
func agentListData(all []profile.Profile) []agentJSON {
	out := make([]agentJSON, 0, len(all))
	for _, p := range all {
		// The default applied: Parse leaves an agent's Kind empty because agent is
		// the zero value, and a listing that omitted the kind of every ordinary
		// agent would be reporting an absence rather than the fact.
		kind := string(p.Kind)
		if kind == "" {
			kind = string(profile.KindAgent)
		}
		row := agentJSON{
			Name:             p.Name,
			Aliases:          profile.Aliases(p.Name),
			Kind:             kind,
			Image:            p.Image,
			BuiltIn:          !profile.IsCustom(p.Name),
			OverridesBuiltIn: profile.OverridesBuiltIn(p.Name),
			Unpublished:      p.Unpublished,
			Reserved:         p.Reserved,
		}
		// Only a file-backed profile has a file; a built-in is compiled in and has
		// none, so the field is absent rather than an empty path.
		if path, ok := profile.Path(p.Name); ok {
			row.File = path
		}
		out = append(out, row)
	}
	return out
}

// importableNames and handCreatedNames split a profile's requirement list the
// way the two commands that fill it do. A secret with no sources is
// hand-created by definition, so the listing points at the command that can
// actually supply it rather than at whichever one the reader tries first.
func importableNames(p profile.Profile) []string {
	var names []string
	for _, d := range p.Secrets {
		if d.Importable() {
			names = append(names, d.Name)
		}
	}
	return names
}

func handCreatedNames(p profile.Profile) []string {
	var names []string
	for _, d := range p.Secrets {
		if !d.Importable() {
			names = append(names, d.Name)
		}
	}
	return names
}

// agentUsage is what `brig agent --help` prints. Held here rather than in the
// top-level usage text for the same reason secretUsage is: it names the flags
// of seven verbs, which is more than the one line the command list can give
// them.
const agentUsage = `brig agent -- the agents you can run

usage:
  brig agent ls                          list the agents you can run
  brig agent show <agent> [--json]       print one, to read or to pipe
  brig agent new <name> --from <agent>   copy one under a name of your own
  brig agent edit <name>                 open yours in $VISUAL or $EDITOR
  brig agent rm <name> [-y]              delete yours, after asking
  brig agent import <file>               add one of your own (- reads stdin)
  brig agent export <agent> [name]       print one, or save it as <name>

flags:
      --from AGENT  with new: the agent to copy
      --json        with show, export and new: JSON rather than YAML
  -f, --force       with new and export: replace a file that is already there
  -y, --yes         with rm: the answer, given in advance

An agent brig ships is built in and has no file. new gives you a copy that
does, under a name of your own and with that name written into it, so
` + "`brig agent edit`" + ` and ` + "`brig run`" + ` both reach it by the name you picked.

A destination is a name and never a path: brig writes one directory of its own
and nowhere else, because that is the only place one of these files does
anything. Redirect ` + "`brig agent show`" + ` to put a copy anywhere of your own.

An agent entry saves you spelling out the image, the guest home and the
credential variables on every run. Copy the closest one and edit it. Building
an image for one is documented at
  ` + profile.BringYourOwnImageDoc + `
`

// agentCmd groups the verbs that manage the agents brig can run.
//
// One noun, one verb set: ls, show, new, edit, rm, import, export. The group
// was called profile and its listing was also a top-level `brig profiles`,
// while show and new were two shapes of one `brig export` -- three ways of
// spelling the same group, none of which told a reader which of the three the
// next command would want. v0.5.0 removed the old spellings, and each is
// refused naming the one here that replaced it.
//
// The noun is the CLI's alone. internal/profile, BRIG_PROFILE_DIR and
// ~/.brig/profiles/ keep their names: renaming them is a mechanical diff
// across the tree that would land on top of this one and compete with it for
// review, and it changes nothing anyone types.
func agentCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("agent needs a subcommand: ls, show, new, edit, rm, import or export")
	}
	var err error
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Print(agentUsage)
		return nil
	case "ls":
		jsonOut, err := agentLsJSON(args[1:])
		if err != nil {
			return err
		}
		return listProfiles(jsonOut || globalJSON)
	case "show":
		err = showAgent(args[1:])
	case "new":
		err = newAgent(args[1:])
	case "export":
		err = exportProfile(args[1:])
	case "import":
		err = importProfile(args[1:])
	case "edit":
		err = editProfile(args[1:])
	case "rm":
		err = removeProfile(args[1:])
	// The undocumented second spellings, removed in v0.5.0 after a release
	// of notices. Refused by name, so a script that still has one is told
	// the word to type instead.
	case "list":
		return removedf("brig agent list", "brig agent ls")
	case "save":
		return removedf("brig agent save", "brig agent export")
	case "load":
		return removedf("brig agent load", "brig agent import")
	default:
		return fmt.Errorf("unknown agent subcommand %q "+
			"(ls, show, new, edit, rm, import, export)", args[0])
	}
	// A verb's own parser reports --help as an error, because that is how the
	// flag package says it. Asking for help is not a mistake, so it is answered
	// with the help and an exit code of zero -- the same translation the secret
	// group makes, and for the same reason.
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(agentUsage)
		return nil
	}
	return err
}

// rejectAgentTail refuses a word a brig agent subcommand has no place for,
// rather than dropping it the way the group used to: ls printed its listing and
// ignored what followed, and edit and import acted on their first word and let
// the second fall on the floor. Every other verb in brig names a stray token --
// see rejectTail on the run line and the check `brig ls` makes -- so this says
// it the same way, naming the command the reader typed and what it takes, so a
// mistake reads the same wherever it is made.
//
// show, new and export are not routed through here: they take flags as well as
// words, so parseExportLine reads their lines and each refuses a word too many
// against what it accepts -- a destination on show, two names on new, a second
// destination on export -- with a message that names the command that wanted it
// instead. rm is the same, through nameAndYes.
func rejectAgentTail(command, takes string, tail []string) error {
	if len(tail) > 0 {
		return usagef("unexpected argument %q; `%s` %s", tail[0], command, takes)
	}
	return nil
}

// editProfile opens a file-backed profile in your editor.
//
// It creates nothing: a profile that is still embedded has no file, so edit
// says so and names the command that would make one. Materialising a copy
// instead would mean quitting the editor unchanged left a file identical to
// the built-in -- an override in every mechanical sense, frozen at that
// version and no longer picking up a deny entry added in a later release.
func editProfile(args []string) error {
	if len(args) == 0 {
		return errors.New("edit needs a name, for example `brig agent edit mine`")
	}
	if err := rejectAgentTail("brig agent edit", "takes one agent and nothing more", args[1:]); err != nil {
		return err
	}
	name := args[0]
	p, ok := profile.Lookup(name)
	if !ok {
		return notFoundf("unknown profile %q. `brig agent ls` lists them", name)
	}
	path, ok := profile.Path(p.Name)
	if !ok {
		return fmt.Errorf("%s is built in, so there is no file to edit.\n"+
			"To override it:\n"+
			"  brig agent new %s --from %s\n"+
			"  brig agent edit %s",
			p.Name, p.Name, p.Name, p.Name)
	}

	editor := editorCommand()
	cmd := exec.Command(editor[0], append(editor[1:], path)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", editor[0], err)
	}

	// Check what was saved, and leave it alone whatever the answer. brig never
	// discards someone's edits to make its own state tidy: a non-zero exit and
	// the parser's own message are enough for a person to fix it, and the next
	// invocation reports it as an unusable profile and carries on with the
	// others.
	if _, err := profile.Read(path); err != nil {
		return fmt.Errorf("%s no longer parses, and has been left as you saved it:\n  %w",
			path, err)
	}
	fmt.Printf("%s updated\n", path)
	return nil
}

// editorCommand is the editor to run, and any arguments it was given: VISUAL,
// then EDITOR, then vi. VISUAL first is the convention, and honouring the
// arguments is what makes `code -w` work -- without the wait flag the editor
// returns immediately and brig would validate a file nobody had edited yet.
func editorCommand() []string {
	for _, v := range []string{os.Getenv("VISUAL"), os.Getenv("EDITOR")} {
		if fields := strings.Fields(v); len(fields) > 0 {
			return fields
		}
	}
	return []string{"vi"}
}

// importProfile adds a profile of your own. Reading from - lets it come out of
// a pipe, which is what makes `brig agent show x | edit | brig agent import -`
// work.
func importProfile(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("import needs a file, for example `brig agent import mine.yaml` "+
			"(or - to read stdin). See %s", profile.BringYourOwnImageDoc)
	}
	// Named before the file is read, so `brig agent import a b` reports b rather
	// than importing a and dropping it -- one file is imported, never the first
	// of several.
	if err := rejectAgentTail("brig agent import", "takes one file and nothing more", args[1:]); err != nil {
		return err
	}
	var blob []byte
	var err error
	if args[0] == "-" {
		blob, err = io.ReadAll(os.Stdin)
	} else {
		blob, err = os.ReadFile(args[0])
		// `brig import claude` is someone reaching for `brig secret import
		// claude`: this verb takes a file, that one takes a profile, and the
		// word they typed is a profile that already exists. Saying so costs
		// one branch, and the alternative is "no such file or directory" for
		// a command that was nearly right.
		if os.IsNotExist(err) {
			if p, ok := profile.Lookup(args[0]); ok {
				return fmt.Errorf("there is no file %q, and %s is a profile brig already has. "+
					"To fill its secrets from your host: brig secret import %s",
					args[0], p.Name, p.Name)
			}
		}
	}
	if err != nil {
		return err
	}
	dir := profile.Dir()
	p, path, err := profile.Import(blob, dir)
	if err != nil {
		return fmt.Errorf("%w\n\nA profile needs at least a name, an image, a guest home, "+
			"a binary, mem and cpus. `brig agent show claude-code` prints a working one "+
			"to start from, and %s explains how to build the image", err, profile.BringYourOwnImageDoc)
	}
	fmt.Printf("imported %s -> %s\n", p.Name, path)
	fmt.Printf("run it with: brig run %s\n", p.Name)
	if !strings.HasPrefix(p.Image, "ghcr.io/brig-sh/") {
		fmt.Printf("note: %s is not one of our images, so brig cannot verify its "+
			"signature. It will say so on every boot.\n", p.Image)
	}
	return nil
}

// exportLine is one line of show, new or export after parsing: the bare words
// in the order they were typed, and the flags that were set.
//
// The three verbs are one operation with different lines around it -- render a
// profile, to stdout or into the profile directory -- so they share a parser
// rather than keeping three copies of the loop below. Which flags a verb offers
// is passed in, because the message an unknown flag gets has to name that
// verb's own set: telling `brig agent show` it takes --force would advertise a
// flag it does not have.
type exportLine struct {
	words  []string
	asJSON bool
	force  bool
	from   string
}

// exportFlags is which of the optional flags a verb offers, and the prose that
// names them when one is mistyped.
type exportFlags struct {
	force bool
	from  bool
	takes string
}

// parseExportLine reads a render verb's arguments.
//
// Parse stops at the first bare word, so a flag written after one -- `export
// codex mine --json`, the order the docs use -- would otherwise be left
// sitting in Args. Lift the word and parse on.
//
// Unlike the run line, nothing here passes through to another program, so an
// unrecognised flag is a mistake rather than someone else's argument and the
// flag package can reject it outright. Without that, a mistyped flag falls
// through to the destination and export writes a file called --jsonn.
func parseExportLine(verb string, args []string, offers exportFlags) (exportLine, error) {
	var line exportLine
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.BoolVar(&line.asJSON, "json", false, "")
	if offers.force {
		fs.BoolVar(&line.force, "force", false, "")
		fs.BoolVar(&line.force, "f", false, "")
	}
	if offers.from {
		fs.StringVar(&line.from, "from", "", "")
	}
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return line, err
			}
			// The unknown flag is this group's own case: on the run line one
			// never reaches the flag package, because it belongs to the agent.
			// Every other error the parser can raise here is one the run line
			// already says in brig's voice, so say it the same way.
			msg := err.Error()
			if name, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
				msg = "unknown flag " + spell(name)
			} else {
				msg = rewriteFlagError(err).Error()
			}
			return line, fmt.Errorf("%s (%s takes %s)", msg, verb, offers.takes)
		}
		if fs.NArg() == 0 {
			return line, nil
		}
		line.words = append(line.words, fs.Arg(0))
		rest = fs.Args()[1:]
	}
}

// showAgent prints one agent entry and writes nothing. It is the spelling
// `brig export <profile>` had, under the noun it belongs to.
//
// A second word is refused rather than read as a destination, which is the one
// place show and the old top-level export differ: `brig export claude mine`
// wrote a file, so anyone with that in their fingers gets the command that took
// the job over rather than a file they did not ask for.
func showAgent(args []string) error {
	line, err := parseExportLine("show", args, exportFlags{takes: "--json"})
	if err != nil {
		return err
	}
	switch len(line.words) {
	case 0:
		return errors.New("show needs an agent, for example `brig agent show claude-code`")
	case 1:
	default:
		return fmt.Errorf("show prints one agent and writes nothing, so it takes no "+
			"destination. To copy one under a name of your own: brig agent new %s --from %s",
			line.words[1], line.words[0])
	}
	return renderProfile(line.words[0], "", line.asJSON, false)
}

// newAgent copies an agent entry under a name of your own, which is the
// spelling `brig export <profile> <name>` had.
//
// --from rather than a second bare word, because the two words are not
// interchangeable and the old line gave a reader no way to tell which order it
// wanted. The name comes first here for the same reason it does in
// `brig secret create <name>`: the thing being made is the operand.
//
// The name is written into the file, not just onto it -- see profile.ExportAs.
// That is the defect this rename fixes: the recipe brig prints failed on its
// own second step, because the copy still declared the profile it came from
// and `brig agent edit <name>` had nothing of that name to open.
func newAgent(args []string) error {
	line, err := parseExportLine("new", args,
		exportFlags{force: true, from: true, takes: "--from, --json and --force"})
	if err != nil {
		return err
	}
	switch len(line.words) {
	case 0:
		return errors.New("new needs a name, for example " +
			"`brig agent new mine --from claude-code`")
	case 1:
	default:
		// Both words are named and neither is guessed at. `new mine codex` and
		// `new codex mine` are both lines someone types -- the second is the
		// old `brig export codex mine` order -- and picking one would send half
		// of them a corrected command with the two words the wrong way round.
		return fmt.Errorf("new takes one name and takes the agent it copies from --from, "+
			"so it cannot have both %q and %q: brig agent new <name> --from <agent>",
			line.words[0], line.words[1])
	}
	if line.from == "" {
		return fmt.Errorf("new copies an agent, so it needs one: "+
			"brig agent new %s --from claude-code. `brig agent ls` lists them", line.words[0])
	}
	return renderProfile(line.from, line.words[0], line.asJSON, line.force)
}

// exportProfile prints a profile, or writes it to a file: the verb `brig agent
// export` is, and the one `brig profile export` and the top-level `brig export`
// were. show and new are the taught spellings of its two halves; this is kept
// because it is the line already in everyone's scripts, word for word.
func exportProfile(args []string) error {
	line, err := parseExportLine("export", args,
		exportFlags{force: true, takes: "--json and --force"})
	if err != nil {
		return err
	}
	var name, dest string
	switch len(line.words) {
	case 0:
	case 1:
		name = line.words[0]
	case 2:
		name, dest = line.words[0], line.words[1]
	default:
		return fmt.Errorf("export takes an agent and at most one destination, not %q",
			line.words[2])
	}
	if name == "" {
		return errors.New("export needs an agent, for example `brig agent export claude-code`")
	}
	return renderProfile(name, dest, line.asJSON, line.force)
}

// renderProfile is what show, new and export all do: look one profile up and
// render it, to stdout or into the profile directory. YAML by default, because
// the result is meant to be edited; --json for anything consuming it
// programmatically.
//
// A destination is a name, never a path: `brig agent new mine --from codex`
// writes mine.yaml into the profile directory, because that is the only place
// a profile file does anything. See profile.ExportPath, which owns the rule.
//
// The destination is also the name written into the file. brig keys on the
// name: field rather than on the file name, so the two disagreeing is the
// difference between an agent of your own and a copy of someone else's under
// a misleading file name -- see profile.ExportAs.
//
// With no destination it prints, which is what keeps
// `brig agent show x | brig agent import -` working, what stops the command
// writing anything you did not ask for, and how you get a copy anywhere else:
// redirect it.
func renderProfile(name, dest string, asJSON, force bool) error {
	p, ok := profile.Lookup(name)
	if !ok {
		return notFoundf("unknown profile %q. `brig agent ls` lists them", name)
	}
	path, err := profile.ExportPath(dest, asJSON)
	if err != nil {
		return err
	}
	// The name the rendered profile carries: the file's own stem when there is
	// a file, so that `brig agent new mytool --from claude-code` writes a profile
	// called mytool and `brig agent edit mytool` can then open it. With no
	// destination there is no file to agree with, and what is printed is the
	// profile as it stands.
	as := p.Name
	if path != "" {
		as = stemOf(path)
	}
	// The same collision profile.Import refuses, refused here for the same
	// reason: a name that a reserved profile already answers to would take a
	// workspace that is not its own. Export can reach it now that it writes the
	// name rather than copying one that was already checked.
	if owner, reserved := profile.Reserved(as); reserved && as != owner {
		return fmt.Errorf("a profile named %q would collide with the %s profile, which "+
			"reserves that word. Copy it under another name", as, owner)
	}
	// An alias is the same collision one step further out: the word is already
	// how people spell a profile, and a profile of that name wins the lookup,
	// so the copy takes every run of the name it was copied from. Refused
	// rather than warned about, because the export that causes it is the first
	// step of the recipe brig prints and the shadowing shows up much later, as
	// a run booting an image nobody chose.
	if owner, ok := profile.Alias(as); ok {
		return fmt.Errorf("a profile named %q would collide with %s, which is what brig "+
			"already runs for that word. Copy it under another name", as, owner)
	}
	render := profile.ExportAs
	if asJSON {
		render = profile.ExportJSONAs
	}
	blob, err := render(p, as)
	if err != nil {
		return err
	}
	if path == "" {
		_, err = os.Stdout.Write(blob)
		return err
	}
	// An export is generated bytes: it has none of the edits that are the
	// whole reason the file exists, so overwriting one silently is how an
	// afternoon of tuning a deny list disappears. --force is the way to say
	// you meant it.
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists. Edit it where it is, or pass --force "+
				"to replace it with a fresh export of %s", path, p.Name)
		}
	}
	// The directory may not exist yet: `brig agent edit` points a first-time
	// user straight here, and on a fresh install nothing has created it. 0700
	// per the XDG spec, and the right mode for files naming credentials.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, blob, 0o644); err != nil {
		return err
	}
	if as == p.Name {
		fmt.Printf("wrote %s -> %s\n", p.Name, path)
	} else {
		fmt.Printf("wrote %s as %s -> %s\n", p.Name, as, path)
	}
	// Embedded is asked about the name the file now declares rather than the
	// one it was copied from: an export under a new name shadows nothing, and
	// saying it overrode the built-in it started from would be exactly wrong.
	if profile.Embedded(as) {
		fmt.Printf("it is in your profile directory, so it now overrides the built-in %s\n", as)
	}
	// The name agrees with the file, and nothing else does yet: the image, the
	// guest home and every comment in there still describe the profile this was
	// copied from. Say so where it is actionable, and name the command that
	// opens it, which is the next step of the recipe brig prints.
	if as != p.Name {
		fmt.Printf("its image, guest home and comments still describe %s\n", p.Name)
	}
	fmt.Printf("edit it with: brig agent edit %s\n", as)
	return nil
}

// stemOf is a file's base name without its extension, which is what a profile
// file would be called if it were named after the profile it declares.
func stemOf(path string) string {
	base := filepath.Base(path)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

// removeProfile deletes a profile of your own. A built-in is compiled in and
// cannot be removed, only shadowed -- say so rather than reporting a missing
// file.
//
// -y is the answer to the question below, given in advance, and it is spelled
// the way the secret verbs spell it.
func removeProfile(args []string) error {
	name, yes, err := nameAndYes("rm", "brig agent rm mine", args)
	if err != nil {
		return err
	}
	// Resolve through the registry rather than trusting the argument: it takes
	// aliases, and it names the file actually loaded, which need not be
	// <name>.yaml -- a file someone renamed by hand is an override whose
	// basename says nothing about which profile it serves.
	p, ok := profile.Lookup(name)
	if !ok {
		return notFoundf("no profile of your own named %q", name)
	}
	if _, ok := profile.Path(p.Name); !ok {
		return fmt.Errorf("%s is a built-in profile, so there is nothing to remove. "+
			"Import a profile of the same name to shadow it", p.Name)
	}
	// Before the question about files, so nobody answers it and is then
	// refused. An override of a built-in is skipped: once its file is gone the
	// name resolves to the built-in, and `brig rm <ref>` still reaches every
	// sandbox of it. An override that set its own runtimeBin is a gap this
	// leaves: the built-in then drives the runtime on PATH, which need not be
	// the one that holds the sandbox.
	guard := !profile.OverridesBuiltIn(p.Name)
	if guard {
		if err := refuseWhileSandboxesExist(name, p); err != nil {
			return err
		}
	}
	asked, err := confirmRemoveProfile(name, p.Name, profile.Files(p.Name), yes)
	if err != nil {
		return err
	}
	// The question waits for as long as the person takes, and a sandbox of the
	// profile can boot in that time. So the check runs again once it is
	// answered, as the last step before the delete. A sandbox that boots
	// between this check and the delete is still stranded. Closing that gap
	// takes a lock every boot would have to hold, which is out of proportion
	// to a window this short.
	if guard && asked {
		if err := refuseWhileSandboxesExist(name, p); err != nil {
			return err
		}
	}
	// Every file that declares the name, not just the one that loaded: see
	// profile.Remove. Two of them is a mistake brig reports at load time and
	// does not otherwise prevent, and an rm that leaves the profile listed is
	// worse than the mistake.
	removed, err := profile.Remove(p.Name)
	for _, f := range removed {
		fmt.Printf("removed %s\n", f)
	}
	return err
}

// refuseWhileSandboxesExist refuses to remove a profile while the runtime
// still holds a sandbox of it, running or stopped, and names the `brig rm` for
// each.
//
// Every verb that takes a ref resolves its agent through the profile set. Once
// the file is gone, `brig ls` prints `-` for the ref and every verb but rm
// answers "unknown profile". `brig rm mytool` still removes a sandbox the
// session index records, on the runtime brig finds (see removeUnloaded), but
// without the file's runtimeBin, and a sandbox with no record is left to
// `brig rm --all`, which removes every other one too (#367). The sandboxes
// have to go first, so rm asks for that order. -y does not skip this. It
// answers the question about files, and this is not a question.
//
// Whose sandbox is whose comes from refOf, the same reading `brig ls` gives.
// The recorded ref wins, and a name falls back to the longest profile that
// prefixes it, so removing mine does not claim brig-mine-two from a mine-two
// profile.
//
// The runtime is the one `brig rm <ref>` uses for this profile, so the check
// looks where the suggested command acts. No runtime on PATH means no
// sandboxes, which is how `brig ls` reads it too. Any other failure refuses:
// brig cannot tell whether a sandbox exists, and deleting the file is the step
// that cannot be undone.
//
// The profile's own runtimeBin is asked only once the index holds a session of
// the profile. runtimeBin is a field of the file, and a profile imported from
// someone else can name any executable on this host. A run executes it because
// the person asked to run that profile. rm is how someone gets rid of a profile
// they chose not to run, and without a session there it asks the runtime on
// PATH, the one `brig ls` asks.
func refuseWhileSandboxesExist(arg string, p profile.Profile) error {
	var pref runtime.Preference
	if p.RuntimeBin != "" && hasSession(p.Name) {
		pref.Bin = p.RuntimeBin
	}
	rt, err := detectRuntimeFor(pref)
	if errors.Is(err, runtime.ErrNoRuntime) {
		return nil
	}
	// The cause is wrapped, so the exit code stays the runtime's. The words
	// say why an rm of a file asked the runtime at all.
	cannotTell := func(err error) error {
		return fmt.Errorf("cannot tell whether a sandbox of %s exists, so the "+
			"profile stays: %w", p.Name, err)
	}
	if err != nil {
		return cannotTell(err)
	}
	list, err := rt.List()
	if err != nil {
		return cannotTell(err)
	}
	var lines []string
	for _, inst := range list {
		if !strings.HasPrefix(inst.Name, sandboxPrefix) {
			continue
		}
		ref := refOf(inst.Name)
		parsed, err := session.ParseRef(ref)
		if ref == "" || err != nil {
			continue
		}
		if owner, ok := profile.Lookup(parsed.Agent); !ok || owner.Name != p.Name {
			continue
		}
		lines = append(lines, fmt.Sprintf("  %sbrig rm %s  (%s, %s)",
			brigNameFor(inst.Name, p.Name, parsed.Label), ref, inst.Name, inst.State))
	}
	if len(lines) == 0 {
		return nil
	}
	return fmt.Errorf("%s still has sandboxes, and `brig rm` cannot reach them once the "+
		"profile is gone. Remove them first, then run `brig agent rm %s` again:\n%s",
		p.Name, arg, strings.Join(lines, "\n"))
}

// hasSession reports whether the session index holds a session of the named
// profile. The index is keyed by the resolved profile name, so an alias does
// not reach here.
func hasSession(name string) bool {
	for _, ref := range wrap.SessionRefs() {
		if parsed, err := session.ParseRef(ref); err == nil && parsed.Agent == name {
			return true
		}
	}
	return false
}

// brigNameFor is the naming variable a `brig rm <ref>` needs to reach vmName,
// or nothing when the name is the one brig builds in this shell.
//
// A sandbox booted under BRIG_NAME carries that name plus the session slug.
// `brig rm <ref>` builds the name from the naming variables again and does not
// read it back from the index, so without the same value it answers "no
// sandbox" for a sandbox that is there. The printed line runs in the shell
// that ran agent rm, so the comparison is with what that shell builds: a
// BRIG_NAME exported there makes even the default name need the prefix. The
// variable named is the one that wins in that shell, since BRIG_<AGENT>_NAME
// outranks BRIG_NAME.
func brigNameFor(vmName, agent, label string) string {
	suffix := ""
	if label != "" {
		suffix = "-" + session.Slug(label)
	}
	base, ok := strings.CutSuffix(vmName, suffix)
	if !ok {
		return ""
	}
	env := wrap.NewEnv(agent, nil)
	if base == env.String("NAME", sandboxPrefix+agent) {
		return ""
	}
	return env.SettingName("NAME") + "=" + base + " "
}

// confirmRemoveProfile names the files an rm is about to delete, and asks
// before deleting one the argument did not name.
//
// rm resolves the argument through the registry, which is what lets it work on
// an alias and on a file whose basename says nothing about the profile inside
// it. That resolution is also how `brig agent rm claude-code` could delete a
// file called mytool.yaml and exit 0 without a word: the file the person had a
// name for and the file brig found were different files, and only brig knew
// which.
//
// So the question is whether brig had to work anything out, and there are two
// ways it does. The argument may not be the profile's own name, which is the
// alias case: `brig agent rm claude` deletes whatever backs claude-code, and
// a file called claude.yaml declaring claude-code carries the stem the
// argument spells while being a profile the argument never said. And a file's
// basename may not be the argument at all, which is the renamed-by-hand case
// and the second-file-shadowing-the-first case. `brig agent rm mytool`
// against mytool.yaml declaring mytool is the one combination that is exactly
// what was typed -- what export writes, and the only case where nothing can
// surprise you.
//
// The message names every file profile.Remove will take rather than only the
// ones that raised the question: what is being agreed to is the delete, and a
// list one file short of it is the wrong thing to agree to.
//
// Without a terminal there is nobody to answer, and assuming yes would make
// the scripted case the one that cannot be stopped, so it refuses and names
// the flag that answers in advance -- the shape confirmDelete already uses,
// for the same reason.
//
// asked reports whether a person was asked. The answer can take any time, so
// the caller checks for sandboxes again after it.
func confirmRemoveProfile(arg, resolved string, files []string, yes bool) (asked bool, err error) {
	surprising := arg != resolved
	for _, f := range files {
		if stemOf(f) != arg {
			surprising = true
		}
	}
	if !surprising {
		return false, nil
	}
	list := strings.Join(files, ", ")
	// A verb that agrees with the list, because two files declaring one profile
	// is a case this message exists for rather than a curiosity.
	declares := "declares"
	if len(files) > 1 {
		declares = "declare"
	}
	// Named on stderr either way, so an rm inside a pipeline still says which
	// files it means where a person can see them. A run that answered in
	// advance is told rather than asked, because -y is an answer to this
	// question and not a reason to stop naming the files.
	if yes {
		wrap.Stderr.Say(fmt.Sprintf("removing %s, which %s the %s profile", list, declares, resolved))
		return false, nil
	}
	if !wrap.IsTerminal(os.Stdin) {
		return false, fmt.Errorf("removing %q would delete %s, which brig worked out from the "+
			"name you typed rather than being told, and there is no terminal to ask on. "+
			"Pass -y to answer in advance: brig agent rm %s -y", arg, list, arg)
	}
	wrap.Stderr.Ask(fmt.Sprintf("removing %q deletes %s, which %s the %s profile. Remove it?",
		arg, list, declares, resolved))
	line, err := readAnswer(os.Stdin)
	if err != nil {
		// EOF is the answer a closed stdin gives, and it is not yes.
		return true, fmt.Errorf("aborted: nothing was removed. To answer in advance: "+
			"brig agent rm %s -y", arg)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return true, errors.New("aborted: nothing was removed")
}

// deprecated notes an old spelling once, on stderr so it never lands in
// something being piped.
//
// brig exec is the one retired spelling left, and it names no release. It runs
// its command without a guest pty, and until brig sh can do the same (#335) it
// is the only way to pipe a command's output cleanly. A date it could not keep
// would repeat what v0.3 and v0.4 did. When #335 lands, its notice names a
// release at least one release ahead.
func deprecated(old, replacement string) {
	warnf("%s", notice.Newf("`%s` is now `%s`", old, replacement).
		Note("the old spelling stays until `brig sh` can pipe a command's output"))
}

// removedVerbs are verbs brig no longer runs, each with the line that replaced
// it. Every one spent at least a release as a retired spelling first, so a
// script that still has one is told what to type instead of that the command
// does not exist. shell went in v0.3.0 and the rest in v0.5.0.
var removedVerbs = map[string]string{
	"shell":    "brig sh <ref> [command...]",
	"profiles": "brig agent ls",
	"agents":   "brig agent ls",
	"profile":  "brig agent <verb>",
	"template": "brig agent <verb>",
	"import":   "brig agent import",
	"export":   "brig agent export",
	"policies": "brig policy ls",
	"create":   "brig run -d <ref>",
	"env":      "brig info <ref>",
	"reset":    "brig rm --all",
}

// removedf is the refusal of a removed spelling: a usage error, exit 2, that
// names the spelling and the one that replaced it. The removed verbs and
// subverbs all say it the same way.
func removedf(old, now string) error {
	return usagef("`%s` was removed; use `%s`", old, now)
}

// verbosity is how much this invocation says about itself, read off the global
// position before anything prints. See wrap.Verbosity for the rule.
//
// Package state rather than a value threaded through, because every notice
// below is at the top of its own call chain: there is nothing above them
// holding a writer to hand in, and they are lines brig prints about a command
// rather than values a command returns. run sets it on every invocation, so a
// test that drives run twice does not inherit the first one's level.
var verbosity = wrap.Normal

// globalJSON is whether --json was given left of the verb, read off the global
// position with verbosity and for the same reason: which form the whole
// invocation prints is a fact about the invocation, known before any verb runs.
// A package var rather than a threaded value because the read verbs are reached
// through four different dispatch paths -- ls inline, agent and secret through
// their groups, doctor through its own parser -- and a parameter on each would
// be a parameter most of them ignore. run sets it every invocation, so a test
// driving run twice does not inherit the first one's setting.
var globalJSON bool

// verbTakesGlobalJSON reports whether the verb in the global position has a
// --json form to ask for. The read verbs do; run and sh do since #110,
// where --json runs the agent as a child and prints its outcome; agent and
// secret only in their ls subcommand, which is the one that lists. Everything
// else -- stop, rm, and the verbs that manage rather than list -- has none, so
// --json left of it is a usage error rather than a flag dropped on the floor.
func verbTakesGlobalJSON(verb string, rest []string) bool {
	switch verb {
	case "ls", "info", "plan", "doctor", "version", "--version", "run", "sh", "config":
		return true
	case "agent", "secret", "target":
		return len(rest) > 0 && rest[0] == "ls"
	case "network":
		return len(rest) > 0 && onPortLine("network "+rest[0])
	}
	return false
}

// jsonUnsupportedf is the refusal a verb with no JSON form gives to --json: a
// usage error (exit 2) that names the verbs that do have one, so the reader
// moves the flag rather than guessing which command it belongs on.
func jsonUnsupportedf(verb string) error {
	return usagef("`brig %s` has no --json output. --json is for the read verbs: "+
		"ls, info, plan, agent ls, secret ls, target ls, config, doctor, version and the "+
		"network verbs, and for run and sh", verb)
}

// jsonRun is the state the --json run/sh path needs to print its one-line Run
// object. It is package state for the same reason globalJSON is: the object is
// printed at the top of the call chain, and the values in it -- the ref, the
// sandbox name -- become known at different depths of dispatch. nil means this
// invocation is not a --json run, so run() prints nothing on the way out.
var jsonRun *jsonRunContext

// startJSONRun makes the Run context of a --json run or sh, off the token the
// reader typed, and does nothing for any other line.
func startJSONRun(verb string, rest []string) {
	if verb != "run" && verb != "sh" {
		return
	}
	if wantJSON, operand := peekRunLine(rest); globalJSON || wantJSON {
		jsonRun = &jsonRunContext{ref: operand}
	}
}

// jsonRunContext carries the two fields every Run object names whatever its
// stage: the ref that was typed and the sandbox it resolved to.
type jsonRunContext struct {
	ref     string
	sandbox string
	// instance answers with the boot the command made or found, once it has.
	// Asked when the object is printed, so a run that failed after its boot
	// still names the sandbox it left.
	instance func() string
}

// detectRuntimeFor is the seam the run-line tests replace, so a test can drive a
// full run against a fake runtime with none on PATH. Everything else calls
// runtime.DetectFor. It is the run-line sibling of detectRuntime, which the read
// verbs already use for the same reason.
var detectRuntimeFor = runtime.DetectFor

// runData is the payload of a Run object: what a --json run says about itself
// once the agent has run, or once brig has refused to run it.
//
// error and signal are omitempty because each names a case that did not always
// happen: error only on a brig refusal, signal only on an agent the kernel
// killed. ref and sandbox are always present, so a consumer reads them
// unconditionally. See #110 and the field rule in jsonout.go.
type runData struct {
	Ref     string `json:"ref"`
	Sandbox string `json:"sandbox"`
	// Instance is the boot that the command made or found, omitted when it got
	// to neither or brig has no record of it.
	Instance string `json:"instance,omitempty"`
	Stage    string `json:"stage"`
	Exit     int    `json:"exit"`
	Error    string `json:"error,omitempty"`
	Signal   string `json:"signal,omitempty"`
}

// writeRunObject prints one Run object to stdout, compact, on its own line. It
// reads the ref and sandbox off jsonRun, so every caller names them the same way
// and none has to thread them through.
func writeRunObject(stage string, exit int, errMsg, signal string) error {
	instance := ""
	if jsonRun.instance != nil {
		instance = jsonRun.instance()
	}
	return writeJSONLine(os.Stdout, "Run", runData{
		Ref:      jsonRun.ref,
		Sandbox:  jsonRun.sandbox,
		Instance: instance,
		Stage:    stage,
		Exit:     exit,
		Error:    errMsg,
		Signal:   signal,
	})
}

// emitAgentRun prints the Run object for an agent that ran and returns the
// agentExit that carries its status up to main. stage is "agent"; the signal is
// derived from the status, since a child the kernel killed comes back as 128
// plus the signal number.
func emitAgentRun(code int) error {
	_ = writeRunObject("agent", code, "", signalName(code))
	return &agentExit{code: code}
}

// refDisplay is the ref a Run object names: the agent, and the session label
// when one was given. It is what the reader typed, reconstructed from the parsed
// parts, so it reads back as a ref every verb takes.
func refDisplay(agent string, o options) string {
	if o.nameGiven && o.load.Name != "" {
		return agent + "@" + o.load.Name
	}
	return agent
}

// peekRunLine reads a run line only as far as its first bare word: whether
// --json stands among brig's own flags before the ref, and what that word is.
// It exists because parse can refuse the ref before it has told anyone about
// the flags left of it, and the Run object for that refusal still has to be
// printed and still has to name what was typed. A flag that takes a value skips
// the value, the way split does, so `--mem 4096` is not read as the ref.
func peekRunLine(rest []string) (wantJSON bool, operand string) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			if a != "--" {
				operand = a
			}
			return wantJSON, operand
		}
		name, _, inline := strings.Cut(a, "=")
		if name == "--json" {
			wantJSON = true
		}
		if mine, takesValue := ours(name, posRun); mine && takesValue && !inline {
			i++
		}
	}
	return wantJSON, ""
}

// signalName maps a 128+n exit status back to the signal that produced it, for
// the Run object's signal field. Empty for an ordinary exit -- a status at or
// below 128 is the program's own -- so the field is present only when a signal
// actually killed the agent. Only the signals a child is plausibly killed by are
// named; an unrecognised one leaves the field empty rather than inventing a
// name.
func signalName(code int) string {
	if code <= 128 {
		return ""
	}
	switch syscall.Signal(code - 128) {
	case syscall.SIGHUP:
		return "SIGHUP"
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGQUIT:
		return "SIGQUIT"
	case syscall.SIGILL:
		return "SIGILL"
	case syscall.SIGABRT:
		return "SIGABRT"
	case syscall.SIGFPE:
		return "SIGFPE"
	case syscall.SIGKILL:
		return "SIGKILL"
	case syscall.SIGSEGV:
		return "SIGSEGV"
	case syscall.SIGPIPE:
		return "SIGPIPE"
	case syscall.SIGALRM:
		return "SIGALRM"
	case syscall.SIGTERM:
		return "SIGTERM"
	}
	return ""
}

// warnf prints one of brig's own notices to stderr: a warning, a deprecation, a
// word about what a line now means.
//
// It stays in the default output -- a warning is an action -- and goes only
// under -q, which is a script asking for identifiers and errors. An error is
// never printed through here: errors are returned, and main prints them at
// every level.
func warnf(format string, a ...any) {
	if verbosity < wrap.Normal {
		return
	}
	wrap.Stderr.Say(fmt.Sprintf(format, a...))
}

// guestUserRE is what --user takes: a name or a number, and optionally a group
// after a colon, as the runtimes' own exec flag reads it. The value reaches
// the runtime as one argument, so nothing here is shell syntax. The pattern
// keeps out an empty half and a leading dash, which the runtime would read as
// a flag of its own.
var guestUserRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?$`)

// checkExecFlags refuses a --user or --workdir value no guest could mean, before
// anything boots. Whether the user exists and the directory is there is the
// guest's to say, when the command starts.
func checkExecFlags(o options) error {
	if o.userGiven && !guestUserRE.MatchString(o.user) {
		return usagef("--user needs a guest user, as a name or a number, optionally with a group: "+
			"nobody, 1000 or 1000:1000, not %q", o.user)
	}
	if o.cwdGiven && !strings.HasPrefix(o.cwd, "/") {
		return usagef("--workdir needs an absolute directory in the guest, such as /work, not %q", o.cwd)
	}
	if err := wrap.ExecEnvNamesError(o.env); err != nil {
		return usagef("%s", err)
	}
	return nil
}

// refuseExecFlags refuses --user and --workdir on a verb that runs no command of
// the reader's. They are read in every run-line position, because split has
// to know they take a value, so a verb that ignored them would accept a flag
// and do nothing with it.
//
// run is refused too. The user an agent runs as is the profile's, and the
// directory is the project's: a run line that changed either would start a
// session the plan and the approval of a target do not describe.
func refuseExecFlags(verb string, opts options) error {
	// --tty and --no-tty decide the terminal of a command. On a verb that
	// runs none they would be accepted and do nothing.
	if opts.ttyMode != wrap.TTYAuto && !runsACommand(verb) {
		return usagef("%s goes with `brig run` and `brig sh`, which run a command in a sandbox, "+
			"not `brig %s`", ttyFlagName(opts.ttyMode), verb)
	}
	// run -d boots the sandbox and runs nothing in it. sh reads -d and
	// ignores it, so its command still runs and the flags still apply.
	if verb == "run" && opts.ttyMode != wrap.TTYAuto && opts.detach {
		return usagef("%s decides the terminal of a command, and -d runs none: drop one",
			ttyFlagName(opts.ttyMode))
	}
	if !opts.userGiven && !opts.cwdGiven && len(opts.env) == 0 {
		return nil
	}
	if verb == "sh" || verb == "exec" {
		return nil
	}
	name := "--user"
	switch {
	case opts.userGiven:
	case opts.cwdGiven:
		name = "--workdir"
	default:
		name = "--pass-env"
	}
	return usagef("%s goes with `brig sh`, which runs one command in a sandbox, not `brig %s`", name, verb)
}

// ttyFlagName is the flag that set mode, for a refusal to name.
func ttyFlagName(mode wrap.TTYMode) string {
	if mode == wrap.TTYNever {
		return "--no-tty"
	}
	return "--tty"
}

// runsACommand reports whether verb runs a command in the guest, which is
// what --tty and --no-tty are about.
func runsACommand(verb string) bool { return verb == "run" || verb == "sh" || verb == "exec" }

// isTerminal reports whether stdin is a tty. It decides the guest terminal for
// `brig exec` only; see execTTY. Every other verb asks commandTTY or shellTTY.
func isTerminal() bool { return wrap.IsTerminal(os.Stdin) }

// execTTY is the guest terminal of `brig exec`, the retired spelling. It keeps
// the rule it always had, stdin alone, because a tool that uses exec as a
// transport was written against that rule and exec is on its way out. --tty
// and --no-tty are read on its line as on every other, so they decide first:
// a flag brig accepted and then ignored would be worse than either answer.
func execTTY(cfg *wrap.Config) bool {
	switch cfg.TTY {
	case wrap.TTYAlways:
		return true
	case wrap.TTYNever:
		return false
	}
	return isTerminal()
}

// commandTTY reports whether an agent brig runs in the guest gets a guest
// terminal. See wrap.GuestTTY for the rule and the reason stdout is part of
// it.
func commandTTY(cfg *wrap.Config) bool {
	return wrap.GuestTTY(cfg.TTY, false, wrap.IsTerminal(os.Stdin), wrap.IsTerminal(os.Stdout))
}

// shellTTY is commandTTY for the shell path, where no words after the ref
// mean a login shell. That shell keeps its terminal when brig's stdin is one,
// and reads a script from stdin without a terminal when it is not.
func shellTTY(cfg *wrap.Config, command []string) bool {
	return wrap.GuestTTY(cfg.TTY, len(command) == 0, wrap.IsTerminal(os.Stdin), wrap.IsTerminal(os.Stdout))
}

// publishPorts is `brig network publish`: open a guest port on the host, and
// print what the sandbox publishes afterwards.
func publishPorts(cfg *wrap.Config, ref string, ports []string, wantJSON bool) error {
	if len(ports) == 0 {
		return usagef("`brig network publish` needs a port, for example "+
			"`brig network publish %s 3000`. `brig network ls %s` lists what is open", ref, ref)
	}
	add, err := runtime.ParsePublications(ports)
	if err != nil {
		return err
	}
	// Before the record is written. A backend that cannot open a port must
	// refuse here, where the port is still on the command line, rather than at
	// the next run of a sandbox whose record the user cannot see.
	if err := cfg.CanPublish(add); err != nil {
		return err
	}
	// A paused sandbox's ports and their record stay as they are.
	if err := wrap.PausedRefusal(cfg.Runtime, cfg.VMName); err != nil {
		return err
	}
	running, err := cfg.Runtime.Running(cfg.VMName)
	if err != nil {
		return fmt.Errorf("cannot tell whether the sandbox %s is running, so brig cannot "+
			"publish a port from it: %w", cfg.VMName, err)
	}
	if !running {
		// Recorded rather than refused. The next boot reads this record and
		// publishes what is in it, so asking for a port on a sandbox that is
		// down is answered rather than turned away.
		if _, err := runtime.RecordPublications(cfg.VMName, add); err != nil {
			return err
		}
		warnf("%s", notice.New(cfg.VMName+" is not running, so nothing is listening on the host yet").
			Note("brig publishes these ports when it starts"))
		return reportPorts(cfg, ref, wantJSON)
	}
	publisher, ok := cfg.Runtime.(runtime.Publisher)
	if !ok {
		return fmt.Errorf("%s fixes a sandbox's published ports when it is created, so a "+
			"port cannot be opened on one that is already running. Remove the sandbox with "+
			"`brig rm %s` and run it again with --publish %s", cfg.Runtime.Kind(), ref, add[0])
	}
	for _, p := range add {
		if err := publisher.Publish(cfg.VMName, p); err != nil {
			return err
		}
	}
	return reportPorts(cfg, ref, wantJSON)
}

// unpublishPorts is `brig network unpublish`: close a port again.
//
// A port is named by its host side, which is the half the person typing this
// can see. `brig network unpublish claude@web 8080` withdraws whatever 8080
// carries, and the guest port is not asked for.
func unpublishPorts(cfg *wrap.Config, ref string, ports []string, all, wantJSON bool) error {
	if all && len(ports) > 0 {
		return usagef("--all withdraws every port, so naming %q as well asks for two "+
			"different things; drop one", ports[0])
	}
	if err := wrap.PausedRefusal(cfg.Runtime, cfg.VMName); err != nil {
		return err
	}
	var drop []runtime.Publication
	switch {
	case all:
		var err error
		if drop, err = runtime.Publications(cfg.VMName); err != nil {
			return err
		}
	case len(ports) == 0:
		return usagef("`brig network unpublish` needs a port, for example "+
			"`brig network unpublish %s 8080`, "+
			"or --all to withdraw every one", ref)
	default:
		named, err := runtime.ParseHostSides(ports)
		if err != nil {
			return err
		}
		// Resolved against the record rather than taken literally. A port
		// written without an address names whatever is published on it, and
		// one written as the HOST column prints it, ADDR:PORT, names the one
		// on that address. Neither needs the guest port spelled out.
		have, err := runtime.Publications(cfg.VMName)
		if err != nil {
			return err
		}
		var missing []string
		for i, want := range named {
			found := false
			for _, p := range have {
				if p.Matches(want) {
					drop = append(drop, p)
					found = true
				}
			}
			if !found {
				missing = append(missing, ports[i])
			}
		}
		// Named and not there is worth saying. Silence would read as a
		// withdrawal that happened, and the next `brig network ls` would
		// be the only place the port turned up again.
		if len(missing) > 0 {
			return fmt.Errorf("%s publishes nothing on %s. `brig network ls %s` lists what it does",
				ref, strings.Join(missing, ", "), ref)
		}
	}
	// Withdrawn through the runtime when there is one that can, so the gateway
	// and the record are corrected together. A sandbox that is not running has
	// only the record to correct, on either runtime.
	running, err := cfg.Runtime.Running(cfg.VMName)
	if err != nil {
		return fmt.Errorf("cannot tell whether the sandbox %s is running, so brig cannot "+
			"withdraw a port from it: %w", cfg.VMName, err)
	}
	publisher, ok := cfg.Runtime.(runtime.Publisher)
	switch {
	case !running:
		if _, _, err := runtime.ForgetSomePublications(cfg.VMName, drop); err != nil {
			return err
		}
	case !ok:
		return fmt.Errorf("%s fixes a sandbox's published ports when it is created, so one "+
			"cannot be withdrawn from a running sandbox. Remove it with `brig rm %s` and run "+
			"it again without that port", cfg.Runtime.Kind(), ref)
	default:
		for _, p := range drop {
			if err := publisher.Unpublish(cfg.VMName, p); err != nil {
				return err
			}
		}
	}
	return reportPorts(cfg, ref, wantJSON)
}

// portRow is one published port as `brig network ls` prints it.
type portRow struct {
	Host     string `json:"host"`
	Guest    int    `json:"guest"`
	Protocol string `json:"protocol"`
	// Live reports whether the gateway is forwarding this port now. False on a
	// sandbox that is not running, which will publish it again when it starts.
	//
	// Null where the runtime cannot be asked. A runtime that implements no
	// Publisher cannot say, and false there would report every port as shut
	// while it is open.
	Live *bool `json:"live"`
}

// reportPorts is `brig network ls`, and what publish and unpublish print after
// the change.
//
// The list comes from the gateway when the sandbox is running, and from brig's
// record when it is not. A stopped sandbox publishes these again on its next
// boot.
//
// Two sources, and the difference between them is the point: the record is
// what the sandbox will offer, and the gateway is what is listening this
// moment. A port in the record that the gateway does not have is a sandbox
// that is not running, and the row says so rather than claiming a host port
// that nothing answers on.
func reportPorts(cfg *wrap.Config, ref string, wantJSON bool) error {
	want, err := runtime.Publications(cfg.VMName)
	if err != nil {
		return err
	}
	// Keyed by protocol and guest port as well as address: one number can
	// carry a tcp and a udp forward, and a forward to another guest port is
	// not the publication the record names.
	//
	// Nil until something answers, so a runtime with no Publisher and one that
	// reports nothing forwarded stay apart. A sandbox that is not running
	// forwards nothing, and the gateway is not asked.
	key := func(p runtime.Publication) string {
		return fmt.Sprintf("%s/%s/%d", p.Proto(), p.Local(), p.GuestPort)
	}
	var live map[string]bool
	if publisher, ok := cfg.Runtime.(runtime.Publisher); ok && len(want) > 0 {
		running, err := cfg.Runtime.Running(cfg.VMName)
		switch {
		case err != nil:
			warnf("%s", notice.Newf("cannot tell whether %s is running: %v", ref, err).Note("its ports read unknown"))
		case !running:
			live = map[string]bool{}
		default:
			have, err := publisher.Published(cfg.VMName)
			if err != nil {
				warnf("%s", notice.Newf("could not ask the gateway what %s forwards: %v", ref, err).Note("its ports read unknown"))
				break
			}
			live = map[string]bool{}
			for _, p := range have {
				live[key(p)] = true
			}
		}
	}
	rows := make([]portRow, 0, len(want))
	for _, p := range want {
		row := portRow{Host: p.Local(), Guest: p.GuestPort, Protocol: p.Proto()}
		if live != nil {
			open := live[key(p)]
			row.Live = &open
		}
		rows = append(rows, row)
	}
	if wantJSON {
		return writeJSONDocument(cfg.Out, "Ports", struct {
			Sandbox string    `json:"sandbox"`
			Ports   []portRow `json:"ports"`
		}{cfg.VMName, rows})
	}
	if len(rows) == 0 {
		fmt.Fprintf(cfg.Out, "%s publishes no ports\n", ref)
		return nil
	}
	printPorts(cfg.Out, rows)
	return nil
}

// printPorts writes the rows with the columns lined up, measured rather than
// fixed so a long host address widens the column instead of breaking it. The
// same shape printSandboxes uses.
func printPorts(w io.Writer, rows []portRow) {
	host := len("HOST")
	for _, r := range rows {
		if len(r.Host) > host {
			host = len(r.Host)
		}
	}
	fmt.Fprintf(w, "%-*s %-6s %-6s %s\n", host, "HOST", "GUEST", "PROTO", "STATE")
	for _, r := range rows {
		state := "unknown"
		if r.Live != nil {
			state = "pending"
			if *r.Live {
				state = "open"
			}
		}
		fmt.Fprintf(w, "%-*s %-6d %-6s %s\n", host, r.Host, r.Guest, r.Protocol, state)
	}
}
