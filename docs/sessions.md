# Sessions, homes and projects

Each session of an agent has its own guest home and its own sandbox.

Run a second session of the same agent, next to the default one:

```bash
brig run claude@refactor ~/code/demo
brig ls                    # lists claude-code and claude-code@refactor
brig rm claude@refactor    # removes that session only
```

Keep the guest home of a session after `brig rm`, by naming it:

```bash
brig run --home ~/brig-homes/claude claude ~/code/demo
```

Brig creates the directory if it is missing, and never deletes it. A
session with a label appends it: `--home ~/brig-homes/claude` on
`claude@refactor` uses `~/brig-homes/claude-refactor`.

<p align="center">
  <img alt="What the built-in claude-code profile mounts. The project you name, ~/code/demo, is mounted read-write at /work/demo. The guest home, ~/.brig/homes/brig-claude-code, is mounted as the agent's home. Other projects, your documents, your keychain and your SSH agent do not reach the sandbox." src="../assets/sandbox-mounts.svg" width="820">
</p>

## The ref

Every ref is `<agent>` or `<agent>@<label>`. A ref with no label names the
default session of the agent. `claude` and `claude@refactor` are two
independent sessions of one agent.

Brig resolves three aliases:

| Alias | Agent | Why it exists |
| --- | --- | --- |
| `claude` | `claude-code` | a short name |
| `desktop` | `claude-desktop` | a short name |
| `herd` | `herdr` | the name of that profile in v0.5.0 and v0.5.1. See [migration.md](migration.md) |

An agent wins over an alias. If you create your own profile named `claude`,
that name runs your profile. The built-in `claude-code` is then reachable
only by its full name.

A label selects the guest home and the sandbox name, for every agent.
`brig run` of `claude-code` also passes the label to the agent as its
display name. `brig sh` does not, and no other profile receives it.

## The guest home

The guest home is a host directory mounted as the agent's home. `brig ls`
and `brig info` print it as `WORKSPACE`, and `BRIG_WORKSPACE` sets it. Both
names mean the guest home.

To keep the guest home, name it with `--home <dir>` or `BRIG_WORKSPACE`. If
the run names none, Brig creates one under its own state directory:

```
~/.brig/homes/<sandbox name>
```

The sandbox name is `brig-<resolved agent name>[-<label>]`. An alias that
you typed does not change it.

| Ref | Guest home |
| --- | --- |
| `claude` | `~/.brig/homes/brig-claude-code` |
| `claude@refactor` | `~/.brig/homes/brig-claude-code-refactor` |

| Guest home | What happens to it |
| --- | --- |
| You named it | Brig never deletes it. It survives every command described here. A named session appends `-<label>` to it. |
| Brig created it | It belongs to the sandbox. It survives `brig stop` and a host reboot, and `brig rm` deletes it. |

After `brig rm` deletes a guest home, the next `brig run` of the same session
starts from an empty home. The first run of a session whose guest home Brig
created says so on stderr.

Brig also deletes a guest home that it created in two other cases. In both,
Brig first confirms that no sandbox of that name exists, stopped or running.

- A first run whose boot fails deletes the home it created.
- A home can remain after a sandbox was removed outside Brig, or after a run
  was killed before its sandbox booted. Brig deletes that home before the
  next run of that session boots, and says so on stderr.

<details>
<summary>Sessions from releases before 0.3.0</summary>

Releases before 0.3.0 kept the default guest home in
`~/brig/<resolved agent name>[-<label>]`. Such a session keeps that home
while its sandbox exists. After you remove the sandbox, pass
`--home ~/brig/<resolved agent name>` to continue to use it.

</details>

## The project

Name a directory on the run line:

```bash
brig run claude ~/code/demo
```

Brig mounts `~/code/demo` read-write at `/work/demo`, and the agent starts
there.

| Run line | Project that Brig mounts |
| --- | --- |
| Names a directory | That directory |
| Names no project | The project this session last ran with, read back from its session index |
| `--no-project` | None |

Brig refuses `--no-project` together with a project named on the same line.
Only `run` and `plan` accept `--no-project`. Every other verb refuses it.

A change of project recreates the sandbox. Brig warns you, stops and
removes the sandbox, and starts a new one with the new project mounted.
This occurs in three cases:

- You run a session against a different project than it last used.
- You name a project for the first time on a session that had none.
- `--no-project` drops the project that the session had.

The new sandbox keeps nothing from inside the old guest, so a `claude-code`
login held in memory is lost.

If a remembered project no longer exists on disk, the run continues with no
project. The restart warning names the missing directory.

## What survives

`claude-code`, `claude-desktop` and `herdr` declare a memory-backed mount.
For a profile that declares none, an in-guest login lands on host disk and
survives every stop. `brig rm` deletes it when Brig created the guest home.

| Event | Guest home | Memory-backed mount (`claude-code`, `claude-desktop`, `herdr`) | The sandbox | What Brig recorded |
| --- | --- | --- | --- | --- |
| The agent exits | kept | kept, the sandbox is still up | still running | unchanged |
| `brig stop` | kept | gone with the sandbox | stopped, still named in `brig ls` | kept |
| `brig rm` | deleted if Brig created it, kept if you named it | gone | removed | dropped |
| `brig rm --all` | as `brig rm`, every session | gone | every sandbox removed | dropped, every session |
| The sandbox is removed outside Brig, then `brig rm` | kept, and the next run of the ref deletes it if Brig created it | gone with the sandbox | already gone, and `rm` exits `3` | dropped |
| A host reboot | kept, an ordinary host directory | gone, guest memory cannot survive a reboot | depends on the runtime | kept as host files |

`brig stop` and `brig rm` do not touch a project. The `/work` of a target
with [`projectDir: none`](brigfile.md#the-project-of-a-target) is not a host
directory: it goes with the sandbox, at the first stop.

A host reboot loses everything inside the sandbox, including a `claude-code`
login held in memory. If the sandbox is gone after the reboot, the next
`brig ls` or `brig rm` of its ref forgets it, and the next run boots a new
sandbox.

Brig keeps its own records under `~/.brig`. That layout is not a stable
interface. Do not script against its files.

## Two commands on one session

Several `brig sh` and `brig run` commands can use one sandbox at the same
time. Only one command at a time starts or removes it, and the others wait. A
command that waits for more than a second says so.

| Command | While another command starts the sandbox |
| --- | --- |
| `brig run`, `brig sh` | waits, then uses the sandbox that came up |
| `brig rm` | stops the sandbox at once, waits, then removes it |
| `brig stop` | does not wait. Run it again if the sandbox comes up after it |

A run that waited exits `1` and says to run it again in two cases: both
commands were the first run of the session, or it waited to restart a sandbox
that another command restarted.

This holds for commands that share a state directory, `~/.brig` or
`BRIG_STATE_DIR`, and not for the commands of the runtime itself, such as
`hull rm`.

## Start a session only once

`brig run --new` starts a session, and refuses when the session exists. When
several scripts start the same session with `--new`, at most one of them gets
it, and the others know that they did not:

```bash
brig run --new -d claude@build-42 ~/code/demo
case $? in
  0) echo "this script started it" ;;
  9) echo "another command has it" ;;
  *) echo "the start failed" ;;
esac
```

With `-d`, an exit of `9` always comes from Brig. Without it, the agent can
exit `9` too.

| The session | `brig run --new` |
| --- | --- |
| is not there | starts it |
| is running, paused or stopped | exits `9` |
| is on record, and its sandbox is gone | exits `9`. `brig rm` forgets the session |
| is being started, used or removed by another command | exits `9` at once, and does not wait |

A refused run changes nothing: not the sandbox, the guest home or the records
of the session. After a start that failed before its sandbox booted, the
session is not there, and `--new` can start it. Once the sandbox booted, the
session exists, also when the run then failed.

`brig run --target <name> --new` does the same for a
[session of a target](#sessions-of-a-brigfile-target). It checks before it asks
for your approval, and it holds the session while it waits for your answer.

The limits of [Two commands on one session](#two-commands-on-one-session) hold
here too.

## Act on one boot of a sandbox

A ref names whatever sandbox the session has now. Another command can remove
the session and start it again, and the ref then names a new sandbox. To act
only on the sandbox that you started, name its instance:

```bash
id=$(brig --json run -d claude@build-42 ~/code/demo | jq -r .data.instance)
brig sh --instance "$id" claude@build-42 make test
brig rm --instance "$id" claude@build-42
```

Each boot has an instance ID of its own, which is random. A sandbox that you
stop and start again has a new one, and so has a sandbox that Brig restarts.
`brig --json run`, `brig --json sh` and `brig --json ls` print it, `ls` as
`boot.instance`.

| Command | With `--instance` |
| --- | --- |
| `brig sh` | runs the command only in that boot. It starts and restarts nothing |
| `brig stop` | stops only that boot |
| `brig rm` | removes only that boot, with the guest home as `brig rm` does. That boot can be stopped |

| Exit | When |
| --- | --- |
| `9` | the sandbox is another boot. For `brig sh`, also when it is not running or needs a restart. Also when Brig has no record of the boot, as when an older release made it |
| `3` | the sandbox is not there |
| `2` | the ID is empty or is not an instance ID, so a variable that is not set never removes a sandbox |

Brig clears the ID of the old boot before it starts the sandbox again. When it
cannot write that record, as on a full disk, it does not start the sandbox.

`brig sh` also exits with the status of the command it ran, so a `9` or a `3`
can be the command's own. Under `--json`, `data.stage` is `brig` when Brig
refused and `agent` when the command ran.

A refused command changes nothing. It revokes no session token either.

With `--instance`, `stop` and `rm` wait for a command that is starting or
removing the sandbox, since they cannot tell before then which boot it is. To
end a sandbox at once, leave the flag out.

`--instance` keeps commands of yours apart. It does not protect a sandbox from
a program that runs as you, and these cases get past it:

- `brig sh` checks, and then the runtime finds the sandbox by name. A sandbox
  replaced between the two gets the command.
- Brig does not see a sandbox that was replaced with `hull` itself.
- The limits of [Two commands on one session](#two-commands-on-one-session).

## Sessions of a Brigfile target

A target of a [Brigfile](brigfile.md) has sessions of its own.
`brig run --target <name>` starts one, once you
[approve](brigfile.md#the-approval) what it runs. Their sandbox names start
with `brig--`, and no ref names them. `brig run claude` in a checkout with a
Brigfile is a session of the profile, with its own guest home, and not a
session of a target. See
[Sessions of a target](brigfile.md#sessions-of-a-target).

## What a label can contain

Brig turns a label into a slug:

- It makes the label lowercase.
- It replaces every character outside `[A-Za-z0-9._-]` with a dash.
- It collapses runs of dashes.
- It trims leading and trailing dots and dashes.

Brig shortens nothing.

The `<agent>@<label>` form is strict. Brig refuses each of these:

- a label that is not already its own slug (Brig names the slug it maps to)
- more than one `@`
- a ref that names no agent
- a trailing `@` with no label
- a label with no usable characters
- an agent and a label that join, with a dash, into the name of a profile
  marked `reserved: true`, such as `claude-desktop`. See
  [`reserved`](profiles.md#reserved)

## Printing the ref

| Output | The ref it prints | Example |
| --- | --- | --- |
| `brig ls` | The agent's own name plus the label | A session started as `claude@refactor` shows as `claude-code@refactor` |
| The Run object of `run --json` | The ref as typed | `brig --json run claude` reports `"ref": "claude"` |

A script that reads both outputs sees two different strings for the same
session.
