# Moving off the retired spellings

Brig v0.5.0 removed the retired spellings, with two exceptions. `brig exec`
stays until `brig sh` can pipe the output of a command, and its notice says
that instead of a release. v0.7.0 removed the flat form of a
[policy document](#policy-documents). v0.8.0 removed the
[nerdctl runtime](#the-nerdctl-runtime) and
[the guest home on the host](#the-guest-home), and no release before it
printed a notice of either. `brig run` is never removed.
[Stability](stability.md#retired-spellings) has the rule.

Brig refuses a removed command or subcommand as a usage error, with exit code
2. The refusal names the replacement, and nothing runs:

```
brig: `brig profiles` was removed; use `brig agent ls`
```

A removed [flag](#flags) is refused the same way before the ref, and after
the ref it is the agent's own. A removed [profile key](#profile-keys) fails
the profile, and the error names the key that replaced it.

To find removed spellings in a script, run
[`script/check-retired-spellings.sh`](../script/check-retired-spellings.sh)
over it.

Six changes are not spellings:

- A word on the `brig run` line
  [changed meaning](#one-word-whose-meaning-changed), and Brig prints no
  notice.
- New sandboxes use a different [network default](#network-defaults).
- `brig sh` passes its words to the guest command as arguments, so a script
  typed as one quoted word does not run. See
  [A quoted script on `brig sh`](#a-quoted-script-on-brig-sh).
- The [boot bundle moved](#boot-assets) to another repository.
- Brig drives hull alone. [The nerdctl runtime](#the-nerdctl-runtime) says
  what to do before and after that upgrade.
- The guest home is in the sandbox, and no host directory is mounted as it.
  [The guest home](#the-guest-home) says where the old homes are and what
  persists now.

## Verbs

| Removed in | Spelling | Current |
| --- | --- | --- |
| 0.3.0 | `brig shell <ref>` | `brig sh <ref>` |
| 0.5.0 | `brig profiles`, `brig agents` | `brig agent ls` |
| 0.5.0 | `brig profile <verb>` | `brig agent <verb>` |
| 0.5.0 | `brig template <verb>` | `brig agent <verb>` |
| 0.5.0 | `brig import` | `brig agent import` |
| 0.5.0 | `brig export` | `brig agent export` |
| 0.5.0 | `brig policies` | `brig policy ls` |
| 0.5.0 | `brig create <ref>` | `brig run -d <ref>` |
| 0.5.0 | `brig env <ref>` | `brig info <ref>` |
| 0.5.0 | `brig reset` | `brig rm --all` |

`brig rm --all` asks before it removes anything. Without a terminal to answer
on, it refuses unless you pass `-y`. A script that ran `brig reset`
unattended needs `brig rm --all -y`.

### The one retired verb left

| Retired | Current |
| --- | --- |
| `brig exec <ref> -- <cmd>` | `brig sh <ref> <cmd>` |

`brig exec` still works, and prints a notice on stderr that names its
replacement:

```
brig: `brig exec` is now `brig sh`
  ↳ the old spelling stays until `brig sh` can pipe a command's output
```

When stderr is not a terminal, both lines start with `brig:`.

`brig sh <ref> <cmd>` pipes the output of a command cleanly. `brig exec`
reads `--tty` and `--no-tty` too. See [A command on `brig sh` without a terminal](#a-command-on-brig-sh-without-a-terminal).
Two differences remain:

- `sh` runs the command under a login shell, and `exec` does not.
- `exec` decides the guest terminal on stdin alone. Typed at a terminal with
  stdout redirected, `brig exec` still gives the command a guest terminal, and
  `brig sh` does not.

## Subverbs

| Removed in | Spelling | Current |
| --- | --- | --- |
| 0.5.0 | `brig agent list` | `brig agent ls` |
| 0.5.0 | `brig agent save` | `brig agent export` |
| 0.5.0 | `brig agent load` | `brig agent import` |
| 0.5.0 | `brig policy list` | `brig policy ls` |
| 0.5.0 | `brig secret list` | `brig secret ls` |
| 0.5.0 | `brig secret rm` | `brig secret delete` |

## Flags

| Removed in | Spelling | Current |
| --- | --- | --- |
| 0.5.0 | `-t IMAGE` | `--image IMAGE` |
| 0.5.0 | `-m MB` | `--mem MB` |
| 0.5.0 | `-n NAME`, `--name NAME` | `<agent>@<label>` |
| 0.5.0 | `-w PATH`, `--workspace PATH` | `brig run <ref> <dir>`, a project. See [The guest home](#the-guest-home) |
| 0.8.0 | `--home PATH` | `brig run <ref> <dir>`, a project. See [The guest home](#the-guest-home) |

These letters went back to the agents: `-n`, `-m` and `-w` are flags of
Claude Code, Codex, Gemini or opencode. After the ref, each is the agent's
own, as any flag that Brig does not own is. `brig run claude -w x` passes
`-w x` to Claude Code.

Before the ref there is no agent to own one, and Brig refuses it as a usage
error that names its replacement. The inline form (`-t=myimage:1`) is the
same flag:

```
brig: `-t` was removed; use `--image`
```

`--home` is the exception: Brig refuses it wherever it is on the line, and
never hands it to the agent. A script that named a guest home would
otherwise start the agent with a flag it does not know.

`--memory` is a current spelling of `--mem`. The help text does not show it,
and completion does not offer it.

## One flag whose position changed

`-q` and `--quiet` moved to the global position, left of the verb. v0.5.0
removed the run-line spelling:

```bash
brig -q run claude      # current
brig run -q claude      # refused
brig run claude -q      # -q goes to the agent
```

Before the ref, Brig refuses it and names where it went:

```
brig: `brig <verb> <ref> -q` was removed; use `brig -q <verb> <ref>`
```

After the ref it is the agent's, and Brig says that it did not read it:

```
brig: -q is one of brig's own flags, but here it is the agent's
  ↳ brig stopped reading the line at the argument before it
  → for brig to read it, put -q before the command
```

`--json` is accepted on both sides of the verb and prints no notice.

## One word whose meaning changed

The second bare word on a `brig run` line is the project directory that Brig
mounts, and the agent starts in it. Older prereleases of 0.1.0 passed that
word to the agent.

```bash
brig run claude ~/code/demo   # mounts ~/code/demo at /work/demo
brig run claude -- src        # passes src to the agent
```

To keep the old meaning, put the word after `--`. `--` ends Brig's parsing,
so anything after it reaches the agent untouched.

Brig prints no notice for a line that has the old meaning, such as
`brig run claude src`:

| `src` | What Brig does |
| --- | --- |
| is a directory | mounts it read-write at `/work/src` and starts the agent there. At the default verbosity, Brig prints nothing about the mount |
| is not a directory | refuses the run and says to put `src` after `--` |

`brig info claude` shows the mounted project and runs nothing.
`brig --verbose run` prints the project before the boot.

`script/check-retired-spellings.sh` cannot find these lines, because each
line is still valid. Look for `brig run` lines with a second bare word after
the agent. The later prereleases of 0.1.0, and Brig 0.2.0, printed a notice
about this change on every run that named a project. Current releases print
no notice.

## A quoted script on `brig sh`

`brig sh <ref> <command...>` passes each word to the guest as one argument,
as `brig exec <ref> -- <cmd>` does. Older releases joined the trailing words
with spaces and gave the result to `bash -lc` as a script. The join lost
every argument boundary, so `brig sh ubuntu sh -c 'echo FIRST; echo SECOND'`
printed a blank line and `SECOND`.

`brig run` on a `kind: shell` profile such as `ubuntu` runs its trailing
words as `sh` does, and changed with it.

A line that passed shell syntax as a single quoted word now fails in the
guest. Brig prints a hint that names `-c` first. Put `-c` in front of the script. `-c` runs the script under the login
shell, as the join did:

```bash
brig sh claude 'ls /work | wc -l'      # no longer runs
brig sh claude -c 'ls /work | wc -l'   # runs it as a script
```

A variable assignment in front of the command is also shell syntax, even
unquoted. `brig sh claude FOO=bar npm test` now looks for
a command named `FOO=bar` and exits 127. Pass the variable through `env`,
which keeps the words as they are, or write the line as a script:

```bash
brig sh claude FOO=bar npm test          # no longer runs
brig sh claude env FOO=bar npm test      # runs npm test with FOO set
brig sh claude -c 'FOO=bar npm test'     # the same, as a script
```

The command still runs under a login shell, so its environment is unchanged.
A shell builtin such as `ulimit` still works as the first word. So does a
function that the login profile defines, such as `nvm`.

A first word that starts with `-` is a command name, and the line exits 127
when no such command exists. The exception is `-c`, alone or combined as in
`-ec`. It runs the next word as a script.

One difference from `brig exec` remains. `sh` runs the command under a login
shell, and `exec` does not.

<details><summary>Login profiles that change the command</summary>

Bash stays running as the parent of the command in two cases: the first word
is a profile function, or the login profile sets a trap. A `SIGTERM` sent to
the session then ends bash and leaves the command running until the sandbox
stops.

The words are positional parameters. A login profile that runs a top-level
`shift` or `set --` rewrites them, and so rewrites the command. This applies
to `/etc/profile` in the image. It also applies to a `.bash_profile` in the
guest home, which is the image's own.
Move the `shift` or `set --` into a function, where bash scopes it to the
call. See [Guest image](guest-image.md).

</details>

## A command on `brig sh` without a terminal

`brig sh <ref> <command...>` runs the command on a guest terminal only when
Brig's stdin and stdout are both terminals. Older releases always used a
guest terminal. On hull, that terminal changed the output on its way out:
each line ended in CRLF, and stderr arrived on stdout.

| Line | Guest terminal |
| --- | --- |
| `brig sh claude vim f`, typed at a terminal | yes |
| `brig sh claude cat f > out` | no |
| `brig sh claude ls \| less` | no |
| `echo data \| brig sh claude wc -c` | no |
| `brig sh claude`, with no command, typed at a terminal | yes |
| `brig sh claude < script.sh`, with no command | no |

Without a guest terminal, stdout and stderr stay separate, the bytes arrive
unchanged, and the command sees the end of its stdin when Brig's stdin
closes. A script that removed `\r` from the output of `brig sh`, or that
separated stderr from stdout itself, no longer needs to.

A run of a `kind: shell` profile such as `ubuntu` follows the same rule, and
so does `--json` on each.

`--tty` asks for a guest terminal whatever Brig is attached to. `--no-tty`
runs the command without one. Both stand between the verb and the ref.

`--tty` through a pipe runs the command, and its output comes through that
guest terminal: lines end in CRLF, and stderr arrives on stdout.

## An agent run through a pipe

An agent run follows the same rule as a command on `brig sh`. Older releases
checked stdin only, so `brig run claude -p 'x' > out` wrote CRLF line endings
on hull.

A line that pipes the output of an interactive agent now runs it without a
guest terminal. Add `--tty` to keep the terminal:

```bash
brig run claude 2>&1 | tee log          # no guest terminal
brig run --tty claude 2>&1 | tee log    # the terminal session, as before
```

## Profile names

| Renamed in | Profile | Current |
| --- | --- | --- |
| 0.5.2 | `herd` | `herdr` |

The profile that runs Claude Code with a herdr server is named after the
tool, `herdr`, and so is its image, `ghcr.io/brig-sh/herdr-stock`. `herd`
stays as an alias, so `brig run herd` starts a `herdr` sandbox and
`brig policy attach <policy> herd` attaches to `herdr`.

A sandbox made under the old name is not carried over. Its name on the
runtime starts with `brig-herd-`, which no profile owns any more, so
`brig ls` prints `-` for its ref and only `brig rm --all` removes it. Run
`brig rm herd@<label>` for each one before you upgrade, or `brig rm --all`
after. A policy attached to `herd` in `attachments.yaml` does not apply to
`herdr` runs: attach it again. A profile made with `--from herd` keeps
`image: ghcr.io/brig-sh/herd-stock:latest`, which no longer updates; edit
it to `herdr-stock`. An `~/.ssh/config` block for `Host herd*+*` still
matches `herdr+<label>`, but its `ProxyCommand` names `herd-sshd`, which
the new image does not have: [herdr.md](herdr.md) has the current block.

## Session names

A session is part of the ref, which replaced `--name`:

```bash
brig run claude@refactor          # current
brig run --name refactor claude   # refused
```

`brig run claude` is the default session of the `claude-code` agent.
`claude@refactor` is a second session, with its own sandbox and its own
guest home. [Sessions](sessions.md) explains what each session keeps
separate.

`--name` is also Claude Code's own flag. Since v0.5.0, Brig does not read a
`--name` after the ref, so `brig run claude --name x` sends `--name x` to
Claude Code, as `brig run claude -- --name x` does.

## Profile keys

v0.5.0 removed `shell:`, `gui:`, `forward:` and `statePaths:`. Brig refuses a
profile that still has one, as it refuses any field that it does not know,
and the error names the key that replaced it.
`brig agent export claude-code` prints a current profile, and its header
comment documents every field.

| Removed in | Key | Current |
| --- | --- | --- |
| 0.3.0 | `hostCredential:` | declare the credential under `secrets:` and run `brig secret import <agent>` |
| 0.5.0 | `shell:`, `gui:` booleans | `kind:` |
| 0.5.0 | `forward:` | `env:`, with `ref: env.<name>` |
| 0.5.0 | `statePaths:` | `volumes:` |

`forward: [GH_TOKEN]` is this `env:` entry, which reads the variable from
Brig's own environment when it is set:

```yaml
env:
  - name: GH_TOKEN
    ref: env.GH_TOKEN
```

`statePaths:` named what persists and enforced nothing, so a profile that
drops it persists what it did before. `volumes:` is the list Brig acts on.

## Network defaults

A new sandbox on `hvi` or Linux defaults to `isolated`, which is its own
network. It still reaches the internet. This change separates sandbox
networks. It adds no egress policy and makes no new claim about access to
host services.

| Sandbox | Posture |
| --- | --- |
| existing | the posture recorded when it started. An upgrade does not restart it to apply the new profile default |
| one that the runtime confirms is absent | the default for a new sandbox |
| existing, when the runtime cannot establish its posture | Brig refuses a run that names no posture. Name the one you want with `--network` or `BRIG_NETWORK`, and Brig recreates the sandbox with it |

To move a sandbox to another posture, run:

```bash
brig run claude --network isolated
```

That command restarts the sandbox and disconnects any session that uses it.
If one sandbox must reach another, start both with `--network shared`, set
`BRIG_NETWORK=shared`, or put `network: shared` in their profiles.

The shipped profiles name these postures:

| Profile | Posture |
| --- | --- |
| [the `hvi` profiles](profiles.md#the-hvi-profiles) | `isolated`, named explicitly |
| the graphical `claude-desktop` profile | `shared`, for `vz` |
| the unpublished `cursor` profile | unset. It isolates on Linux and `hvi`, and takes the shared fallback on `vz` or `qemu` |
| any profile without a network choice | falls back to `shared` on `vz` or `qemu`, and `brig info` reports why |

Brig still refuses an explicit `isolated` on `vz` and `qemu`. If you override
an `hvi` profile to `vz` or `qemu`, also override its explicit isolated
posture. For example, on macOS 14:

```bash
BRIG_HYPERVISOR=vz brig run claude --network shared
```

An exported profile is a copy, and it keeps the `network:` that it names. To
make a custom profile keep a posture for new sessions, add that field.
[Network postures](policies.md#network-postures) covers the precedence,
backend exceptions and resource costs.

<details><summary>Older sessions with no posture record</summary>

For an older session with no posture record, Brig inspects the runtime
configuration of its sandbox. It recovers `shared`, `isolated` or `offline`
when possible.

An unrecorded Hull gateway named `sandbox-*.sock` recovers as isolated when
a readable, nonempty `.spec` remains beside its recorded socket path. Without
that evidence, the posture stays unknown. `brig stop` removes the spec, so a
missing spec does not mean shared.

For an unknown posture, restore the posture record or name a posture with
`--network`. See the [recovery limits](policies.md#network-postures),
including the ambiguity of stale specs left beside old shared overrides.

</details>

## Policy documents

A policy document uses the Kubernetes envelope: `kind: Policy`, `metadata:`
and `spec:`. v0.7.0 removed the flat form, with `name:`, `desc:` and
`egress:` at the top level. Brig refuses a file in the flat form, and a run
bound to it does not start:

```
brig: ignoring 1 unusable policy file(s):
  locked-down.yaml: the flat policy form, a document with no `kind:`, was removed in v0.7.0; use `kind: Policy` with `metadata:` and `spec:`, and move `name:` to `metadata.name`, `desc:` to `metadata.description` and `egress:` to `spec.egress`
```

v0.5.0 to v0.6.x read the flat form and printed a notice from
`brig policy check`.

| Flat form | Envelope |
| --- | --- |
| no `kind:` | `kind: Policy` |
| `name:` | `metadata.name:` |
| `desc:` | `metadata.description:`, which is one line. Join the lines of a longer `desc:` with spaces |
| `egress:` | `spec.egress:` |

`apiVersion:` does not change. For instance, this flat document:

```yaml
apiVersion: brig.sh/v1alpha1
name: locked-down
desc: only Anthropic's API
egress:
  default: deny
  allow:
    - host: api.anthropic.com
```

is this envelope:

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: locked-down
  description: only Anthropic's API
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
```

`brig policy show <name>` no longer reads a flat file. Convert it by hand
with the table, or run `brig policy show <name>` with v0.6.x and save its
output over the file.

### A preset on another upstream

Up to v0.5.2, a route that moved `github-token` to another `upstream` kept
the preset's git rewrites, `https://github.com/` and `git@github.com:`. From
the next release, the rewrites follow the upstream:

| The route writes | Up to v0.5.2, git is rewritten for | Now |
| --- | --- | --- |
| `preset: github-token` | `github.com` | `github.com` |
| `preset: github-token` and `upstream: https://ghe.example.com` | `github.com` | `ghe.example.com` |
| the same, with `guest.git.insteadOf` written out | what the route lists | what the route lists |

If a policy of yours moves the preset and relies on the `github.com`
rewrites, for a mirror in front of `github.com`, write them out:

```yaml
routes:
  - name: github
    preset: github-token
    upstream: https://mirror.example.com
    credential: {secretRef: {name: gh-token}}
    guest:
      git:
        insteadOf: ["https://github.com/", "git@github.com:"]
```

`brig policy show <name>` prints the rewrites that a policy gets.

## Settings

| Removed in | Setting | Current |
| --- | --- | --- |
| 0.2.0 | `BRIG_CREDENTIALS_CMD` | declare the credential under `secrets:`, then run `brig secret import <agent> <name> --from-command '<command>'` |
| 0.5.0 | `BRIG_TEMPLATE_DIR` | `BRIG_PROFILE_DIR` |
| 0.8.0 | `BRIG_WORKSPACE` | unset it, and name a project on the run line. See [The guest home](#the-guest-home) |
| 0.8.0 | `BRIG_RUNTIME=nerdctl` | unset `BRIG_RUNTIME`, or set it to `hull`. See [The nerdctl runtime](#the-nerdctl-runtime) |
| 0.8.0 | `BRIG_RUNTIME=docker` | unset `BRIG_RUNTIME`, or set it to `hull` |
| 0.8.0 | `BRIG_CONTAINERD_RUNTIME` | unset it. `io.containerd.urunc.v2` is still accepted. hull boots every sandbox through `io.containerd.urunc.v2` |

Brig refuses to start while `BRIG_TEMPLATE_DIR` is set and
`BRIG_PROFILE_DIR` is not, rather than read the built-in profiles in place of
the directory it named. Set `BRIG_PROFILE_DIR` to the same directory. Beside
`BRIG_PROFILE_DIR`, which always won, it is ignored. Brig refuses a run that
still sets `BRIG_CREDENTIALS_CMD`. While `BRIG_RUNTIME` names `nerdctl` or
`docker`, it refuses every verb that needs a runtime. While
`BRIG_CONTAINERD_RUNTIME` names a shim other than `io.containerd.urunc.v2`, it
refuses every verb.

## Boot assets

The boot bundle moved from `ghcr.io/nofireai/hull-assets` to
`ghcr.io/brig-sh/boot-assets`. Brig's default names a release,
`<version>-<os>-<arch>`, and no longer the moving `<os>-<arch>` tag.

- A `BRIG_BOOT_ASSETS_REF` that names `ghcr.io/nofireai/hull-assets` is no
  longer verified, because the trust policy for the bundle covers the new
  repository only. Under `warn` that bundle boots unchecked, and under
  `require` the run is refused. Both messages say to unset the variable, or
  to point it at a tag of `ghcr.io/brig-sh/boot-assets`.
- hull v0.2.0, and the main-channel builds that predate the move, boot the
  old repository. Brig refuses such a hull by its version before it fetches
  or boots anything, and says which hull it needs: 0.3.0 or later, with
  `brew upgrade --cask hull` for a hull Homebrew installed. See
  [hull is older than this Brig needs](troubleshooting.md#hull-is-older-than-this-brig-needs).
  `hull assets show` names the repository a hull boots.

## The nerdctl runtime

v0.8.0 removed the nerdctl runtime, and docker with it. Brig drives hull on
macOS and on Linux. On Linux, hull boots each sandbox through containerd and
the urunc shim `io.containerd.urunc.v2`. With one runtime everywhere, the
network and run paths are written, tested and documented once. No release
before v0.8.0 printed a notice of this removal. See
[Stability](stability.md#retired-spellings).

### Before you upgrade

Do these steps with the Brig that you have now, which still drives nerdctl.

1. List the sandboxes that nerdctl booted:

   ```bash
   BRIG_RUNTIME=nerdctl brig ls
   ```

   On a host with no nerdctl on `PATH`, that Brig took docker, and the same
   command lists the sandboxes of docker.

2. Remove each one:

   ```bash
   BRIG_RUNTIME=nerdctl brig rm <ref>
   ```

   `brig rm` removes the container with its network and, for a sandbox under
   an egress policy, its nftables table and resolver. After the upgrade,
   nothing removes them for you.

3. Unset `BRIG_RUNTIME` if it says `nerdctl`, and unset
   `BRIG_CONTAINERD_RUNTIME`. Take both out of your shell profile.

4. Upgrade, and install the current runtime bundle with Brig. Run
   `install.sh` again, as [Linux](install.md#linux) describes. Runtime
   bundles up to v0.1.0-rc23 set `BRIG_RUNTIME=nerdctl` from their launcher,
   so under one of them v0.8.0 refuses to run even when you set nothing.

### After the upgrade

v0.8.0 refuses `BRIG_RUNTIME=nerdctl` on every verb that needs a runtime,
`brig ls` included, with exit code 4:

```
brig: runtime unavailable: BRIG_RUNTIME=nerdctl was removed in v0.8.0, and brig drives hull alone. Unset BRIG_RUNTIME. If you did not set it, your runtime bundle did: install the current one (https://github.com/brig-sh/brig/blob/main/docs/install.md#linux)
```

`BRIG_RUNTIME=docker` is refused as an unknown value:
`unknown BRIG_RUNTIME "docker" (want hull)`. A `BRIG_CONTAINERD_RUNTIME` that
names a shim other than `io.containerd.urunc.v2` is refused too, on every verb
and with exit code 4:

```
brig: runtime unavailable: BRIG_CONTAINERD_RUNTIME was removed in v0.8.0 with the nerdctl runtime: hull boots every sandbox through io.containerd.urunc.v2. Unset it
```

If you upgraded before you removed your nerdctl sandboxes, `brig ls` still
lists each session, as `on nerdctl` in place of its state. In
`brig --json ls`, its `state` is `other-runtime` and its `recordedRuntime` is
`nerdctl`. A session that docker booted reads `docker` in the same places.
hull cannot reach that sandbox, and Brig does not boot a second one on the
same guest home, so there is nothing to reattach to. A run, `brig sh`,
`brig stop` and `brig rm <ref>` of the session are refused with exit code 1.
`brig plan` prints the same refusal and exits 0, as it does for every run that
would be refused:

```
brig: the sandbox brig-ubuntu-x1 was booted on nerdctl, which brig no longer drives. If it still runs, remove it with nerdctl itself first. Then `brig rm <ref> --forget` forgets the session. It touches no sandbox, but the next run of the ref deletes a guest home that brig created
```

To clear the session, forget it:

```bash
brig rm <ref> --forget
```

`--forget` works under hull, on a host with no runtime at all, and for a
session whose profile you deleted. It keeps the guest home of that session,
which Brig no longer mounts or deletes. See
[The guest home](#the-guest-home).

### What `--forget` leaves on the host

`--forget` touches no sandbox, and Brig no longer cleans up after nerdctl.
These stay until you remove them:

- The container. Its name is the `SANDBOX` column of `brig ls`, such as
  `brig-ubuntu-x1`.
- Its network, under the same name, for a sandbox that had a network of its
  own.
- For a sandbox under an egress policy, or one that reached
  `brig.internal`: an nftables table `inet brig_egress_<name>`, where
  `<name>` is the sandbox name without `brig-`, and a resolver process,
  `brig __egress-resolver --table brig_egress_<name> ...`. The resolver does
  not remove its table when it exits.
- The records of that resolver, in `~/.brig/egress`, or in the `egress`
  directory under `BRIG_GATEWAY_DIR` when that is set: `<sandbox>.pid`,
  `<sandbox>.spec`, `<sandbox>.log`, the lock file `<sandbox>`, and the
  control socket `ctl/<sandbox>.api`.

The runtime bundle still carries nerdctl, though Brig does not use it.
`brig-ctl env` prints the environment that the bundle's launcher sets: its
`bin` directory on `PATH`, `CONTAINERD_NAMESPACE=brig`, and the address of
its containerd. Remove the container and its network:

```bash
eval "$(brig-ctl env)"
nerdctl ps -a --filter name=^brig-
nerdctl rm -f brig-ubuntu-x1
nerdctl network rm brig-ubuntu-x1
```

For a sandbox that docker booted, run `docker rm -f` and `docker network rm`
in place of the two nerdctl commands.

Stop the resolver, then delete its table. Run these as the user that ran
Brig. On a root install the table is in the host's network namespace:

```bash
pkill -f -- '__egress-resolver --table brig_egress_ubuntu-x1 '
nft list tables | grep brig_egress_
nft delete table inet brig_egress_ubuntu-x1
```

On a rootless install the table is in the network namespace of the rootless
containerd. Enter it as Brig did:

```bash
d="${ROOTLESSKIT_STATE_DIR:-$XDG_RUNTIME_DIR/containerd-rootless}"
nsenter -U --preserve-credentials -t "$(cat "$d/child_pid")" -n -- \
    nft delete table inet brig_egress_ubuntu-x1
```

If `$d/netns` exists, pass
`--net=/proc/<child_pid>/root$d/netns` in place of `-n`.

Then remove the records:

```bash
cd ~/.brig/egress
rm -f brig-ubuntu-x1.pid brig-ubuntu-x1.spec brig-ubuntu-x1.log brig-ubuntu-x1 ctl/brig-ubuntu-x1.api
```

### What hull on Linux does not do

Brig passed these runs to nerdctl. hull on Linux refuses them, or they do not
boot. See
[Limitations of hull on Linux](runtimes.md#limitations-of-hull-on-linux).

- hull refuses an image whose `USER` is a name. Build the image with
  `USER 0`.
- An image with a numeric non-root `USER` does not boot with a network.
- A run with a network boots only on the `hvi` monitor.
- A run on `firecracker` is refused.
- No other containerd shim can be chosen.

## The guest home

v0.8.0 keeps the guest home in the sandbox. Before it, every sandbox got a
host directory mounted read-write as its home: `~/.brig/homes/<sandbox>`, or
one you named with `--home` or `BRIG_WORKSPACE`. That share was the one
place where a sandbox could influence what Brig writes on the host, it put
whatever a process wrote in the home on host disk, and a guest user other
than root could not write it on a rootful Linux install. No release before
v0.8.0 printed a notice of this removal. See
[Stability](stability.md#retired-spellings).

### What changed

- `HOME` is the profile's `guestHome` on the sandbox's own disk. It starts
  from the image at every boot, so a file in it is gone after `brig stop`
  and `brig run`, after a resize, and after any restart Brig makes.
- The project you name on the run line is shared at `/work/<name>`, as
  before. Keep your work there.
- A profile keeps a path of the home across boots with a `volumes:` entry
  of `kind: hostmount`. Those paths live in `~/.brig/persist/<sandbox>`, and
  `brig rm` deletes them with the sandbox. `claude-code` keeps eight paths
  under `~/.claude`. The `codex`, `gemini`, `grok`, `opencode`, `pi`,
  `cursor` and `ubuntu` profiles keep nothing, so a login made in one of
  those guests lasts until the sandbox stops. See
  [Volumes](profiles.md#volumes).
- The `ubuntu` profile's `guestHome` is `/root`. It was `/root/work`, where
  the host directory was mounted.
- Tool caches, shell history and dotfile changes in the home go at each
  boot, as a package installed outside the home always did.

### `--home` and `BRIG_WORKSPACE`

There is no way to keep a host directory as the guest home. `--home` is a
usage error, with exit code 2, wherever it is on the line:

```
brig: `--home` was removed: the guest home is in the sandbox, and brig shares no host directory as it. To keep work on the host, name a project: `brig run <ref> <dir>`. See docs/migration.md
```

A run with `BRIG_WORKSPACE` set is refused too. Unset it, and take it out of
your shell profile:

```
brig: BRIG_WORKSPACE has been removed: brig no longer shares a host directory as the guest home. The home is in the sandbox and lasts until it stops. To keep work, name a project (brig run <ref> <dir>), which is shared at /work/<name>; a profile keeps the paths its volumes: name as kind: hostmount. See docs/migration.md
```

### The homes of older releases

Brig leaves every old guest home where it is. It does not mount it, read it
or delete it.

| The session was started | Its home is |
| --- | --- |
| with no `--home`, by v0.3.0 or later | `~/.brig/homes/<sandbox>` |
| with `--home` or `BRIG_WORKSPACE` | the directory you named |
| by a release before v0.3.0 | `~/brig/<profile>`, or `~/brig/<profile>-<label>` |

The first run of such a session names the old home once. `brig rm` leaves it
and says where it is:

```
brig: removed claude-code and its kept files in /Users/alex/.brig/persist/brig-claude-code
  ↳ the guest home /Users/alex/.brig/homes/brig-claude-code, which an older brig mounted, stays on the host; delete it yourself once you have what you need from it
```

Before v0.8.0, `brig rm` deleted a home under `~/.brig/homes`. Now you
delete it, once you have copied out what you need.

A sandbox that an older Brig left running still has its home mounted. The
next command for it restarts it, and says so. For a profile that keeps
nothing, Brig restarts it when the guest home it finds is a mount.

### Carry Claude Code's state over

The eight paths that `claude-code` keeps were in `.claude` of the old home.
To keep your conversations, settings and plugins, run the session once with
v0.8.0, which creates the persist directory, stop it, and copy them in:

```bash
brig run -d claude
brig stop claude
old=~/.brig/homes/brig-claude-code/.claude
new=~/.brig/persist/brig-claude-code/.claude
for p in .claude.json settings.json CLAUDE.md history.jsonl \
         sessions projects plugins skills; do
  [ -e "$old/$p" ] && cp -R "$old/$p" "$new/"
done
```

Copy while the sandbox is stopped, and after that first run: Brig deletes a
persist directory that no session owns before it boots on it. Copy only
files you trust: a sandbox wrote the old home. Brig refuses a
symlink at any of these paths. See
[Writing into the persist directory](security.md#writing-into-the-persist-directory).

## The words `agent` and `profile`

Both words are current, and they name different things. Only the commands
have new names:

- **agent** is the CLI noun: `brig agent ls`, `brig agent edit`, and the
  `<ref>` that every verb takes.
- **profile** is the file format, the directory and the environment variable.
  A profile is a YAML file in `$XDG_CONFIG_HOME/brig`, or in the directory
  that `BRIG_PROFILE_DIR` names.

To change an agent, edit its profile file. [Profiles](profiles.md) is the
reference for the file format.
