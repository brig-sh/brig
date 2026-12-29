# Sessions, homes and projects

Each session of an agent has its own sandbox, and so its own guest home.

Run a second session of the same agent, next to the default one:

```bash
brig run claude@refactor ~/code/demo
brig ls                    # lists claude-code and claude-code@refactor
brig rm claude@refactor    # removes that session only
```

The guest home is in the sandbox and goes when it stops. What you want to
keep goes in the project, which is a directory on your host:

```bash
brig run claude ~/code/demo    # ~/code/demo is /work/demo in the sandbox
```

<p align="center">
  <img alt="What the built-in claude-code profile mounts. The project you name, ~/code/demo, is mounted read-write at /work/demo. The guest home is in the sandbox, and only the paths the profile keeps are on the host, in ~/.brig/persist/brig-claude-code. Other projects, your documents, your keychain and your SSH agent do not reach the sandbox." src="../assets/sandbox-mounts.svg" width="820">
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

A label selects the sandbox name, for every agent.
`brig run` of `claude-code` also passes the label to the agent as its
display name. `brig sh` does not, and no other profile receives it.

## The guest home

The guest home is the profile's `guestHome`, a directory on the sandbox's
own disk. No host directory is mounted as it. Brig makes the sandbox again
at every boot, so the home starts from the image each time: a file in it is
gone after `brig stop` and `brig run`, after a resize, and after any restart
Brig makes.

Two things outlive a boot:

- The project. It is a host directory, and Brig never deletes it.
- The paths the profile keeps, which it names in
  [`volumes`](profiles.md#volumes) as `kind: hostmount`. `claude-code` keeps
  eight paths under `~/.claude`: the conversation, your settings and memory,
  plugins, skills and the agent's own state file. The `codex`, `gemini`,
  `grok`, `opencode`, `pi`, `cursor` and `ubuntu` profiles keep nothing, so
  a login made in one of those guests lasts until the sandbox stops.

Brig keeps those paths under its own state directory:

```
~/.brig/persist/<sandbox name>
```

The sandbox name is `brig-<resolved agent name>[-<label>]`. An alias that
you typed does not change it.

| Ref | Kept paths |
| --- | --- |
| `claude` | `~/.brig/persist/brig-claude-code` |
| `claude@refactor` | `~/.brig/persist/brig-claude-code-refactor` |

`brig ls` prints that directory as `WORKSPACE`, and `brig info` prints it in
the `KEPT` row, for a profile that keeps something. The directory belongs to
the sandbox. It survives `brig stop` and a host reboot, and `brig rm`
deletes it. The first run of a session says on stderr that the home is in
the sandbox, and what is kept.

Brig also deletes that directory in two other cases. In both, Brig first
confirms that no sandbox of that name exists, stopped or running.

- A first run whose boot fails deletes the directory it created.
- A directory can remain after a sandbox was removed outside Brig, or after
  a run was killed before its sandbox booted. Brig deletes it before the
  next run of that session boots, and says so on stderr.

<details>
<summary>Sessions from releases before 0.8.0</summary>

Releases before 0.8.0 mounted a host directory as the guest home:
`~/.brig/homes/<sandbox name>`, a directory named with `--home` or
`BRIG_WORKSPACE`, or `~/brig/<resolved agent name>[-<label>]` before 0.3.0.
Brig no longer mounts, reads or deletes those directories. See
[The guest home](migration.md#the-guest-home).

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

`claude-code`, `claude-desktop` and `herdr` declare a memory-backed mount,
and keep some paths under it on the host. For every profile, the rest of the
guest home is on the sandbox's own disk, and an in-guest login there lasts
until the sandbox stops.

| Event | Guest home | Kept paths (`claude-code`, `claude-desktop`, `herdr`) | Memory-backed mount (the same profiles) | The sandbox | What Brig recorded |
| --- | --- | --- | --- | --- | --- |
| The agent exits | kept, the sandbox is still up | kept | kept, the sandbox is still up | still running | unchanged |
| `brig stop` | gone at the next boot | kept | gone with the sandbox | stopped, still named in `brig ls` | kept |
| `brig rm` | gone | deleted | gone | removed | dropped |
| `brig rm --all` | gone, every session | deleted, every session | gone | every sandbox removed | dropped, every session |
| The sandbox is removed outside Brig, then `brig rm` | gone | kept, and the next run of the ref deletes them | gone with the sandbox | already gone, and `rm` exits `3` | dropped |
| A host reboot | gone at the next boot | kept, an ordinary host directory | gone, guest memory cannot survive a reboot | depends on the runtime | kept as host files |

`brig stop` and `brig rm` do not touch a project. The `/work` of a target
with [`projectDir: none`](brigfile.md#the-project-of-a-target) is not a host
directory: it goes with the sandbox, at the first stop.

A host reboot loses everything inside the sandbox, including a `claude-code`
login held in memory. If the sandbox is gone after the reboot, the next
`brig ls` or `brig rm` of its ref forgets it, and the next run boots a new
sandbox.

Brig keeps its own records under `~/.brig`. That layout is not a stable
interface. Do not script against its files.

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
