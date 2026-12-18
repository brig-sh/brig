# The runtimes Brig drives

Brig boots a sandbox through a runtime: `hull` on macOS. On Linux it drives
`hull` when a `hull` is on `PATH`, and `nerdctl` otherwise.
See [A container runtime or a VMM](non-goals.md#a-container-runtime-or-a-vmm)
for the reason.

`hull` and `nerdctl` are runtimes. Under hull, `vz`, `hvi` and `qemu` are
hypervisor backends, or backends for short.

| platform | what you adopt |
| --- | --- |
| macOS | Brig and hull |
| Linux | Brig, plus three projects that Brig does not own: nerdctl, containerd and urunc |

On Linux, `install.sh` installs those three projects from the bundle that
[Linux install](install.md#linux) describes. The nerdctl and containerd in
that bundle are upstream releases. Its urunc is built from a branch. See
[What Brig requires of each](#what-brig-requires-of-each).

## What you are installing

The license column comes from the `LICENSE` file of each repository, read on
2026-08-26. Nobody checked the licenses again after that date.

| component | what it does | where it comes from | license |
| --- | --- | --- | --- |
| `brig`, `brigd` | resolves the profile, the guest home and the credentials, then drives the runtime | this repository | Apache-2.0 |
| `hull` | CLI that pulls an OCI image and boots it as a microVM on Apple Silicon | [brig-sh/hull](https://github.com/brig-sh/hull) | Apache-2.0 |
| `vz-runner` | Swift helper hull launches for its `vz` backend, which is what talks to Virtualization.framework | same repository as hull, installed beside it | Apache-2.0 |
| `hvi` | separate microVM monitor for hull's `hvi` backend, which talks to Hypervisor.framework directly | [brig-sh/hvi-vmm](https://github.com/brig-sh/hvi-vmm), a git submodule of hull, installed beside hull | Apache-2.0 |
| `nerdctl` | Docker-compatible CLI for containerd, the binary Brig drives on Linux when no `hull` is on `PATH`, or with `BRIG_RUNTIME=nerdctl` | [containerd/nerdctl](https://github.com/containerd/nerdctl) | Apache-2.0 |
| `containerd` | daemon underneath nerdctl: it holds the image store and hands each container to a shim | [containerd/containerd](https://github.com/containerd/containerd) | Apache-2.0 |
| `urunc` | the containerd shim `io.containerd.urunc.v2`, which boots the container as a microVM instead of a process | [urunc-dev/urunc](https://github.com/urunc-dev/urunc), built by the Linux runtime bundle from the `feat/unchanged_containers-exec-fixes` branch | Apache-2.0 |
| `cosign` | verifies the signature on a guest image before it boots. Optional, and verification degrades to a warning without it | [sigstore/cosign](https://github.com/sigstore/cosign) | Apache-2.0 |
| `oras` | pulls the boot bundle on Linux for a `genericBoot` profile. Optional otherwise | [oras-project/oras](https://github.com/oras-project/oras) | Apache-2.0 |
| boot bundle | the kernel, `container-initrd` and the in-guest agent that let Brig exec into an image built as an ordinary container. Published as an OCI artifact at `ghcr.io/brig-sh/boot-assets`, one tag per release and guest platform | [brig-sh/boot-assets](https://github.com/brig-sh/boot-assets), signed with keyless cosign. Fetched by hull on macOS. On Linux the runtime bundle carries its own kernel and initrd, and oras fetches this one only on a host without that bundle | Apache-2.0 for the repository that builds it. The kernel in it is Linux, GPL-2.0 |

The organization that publishes Brig also publishes hull, which also works
as a runtime without Brig, with its own command surface. nerdctl,
containerd and urunc are older than Brig and have many users outside it.
Brig calls all three with flags that any other caller can pass.

## Run paths compared

A run path is a runtime with one backend. Brig passes the backend that the
profile names, or `BRIG_HYPERVISOR` when that variable is set. Brig always
passes hull's `--hypervisor` flag, so the default of hull never decides the
backend.

| run path | how it reaches the hypervisor | when Brig uses it | graphical console (`kind: gui`) | `--network isolated` |
| --- | --- | --- | --- | --- |
| hull on `vz` | Virtualization.framework, through the `vz-runner` helper | macOS, when the profile or `BRIG_HYPERVISOR` names it, and for a graphical profile that names no backend | yes. It is the only backend that can show a graphical console | refused |
| hull on `hvi` | Hypervisor.framework directly, through the `hvi` microVM monitor | macOS, by default: when the profile or `BRIG_HYPERVISOR` names it, and when neither names a backend | refused | yes. It is the only backend that runs a network gateway of its own |
| hull on `qemu` | see the hull documentation. The source of Brig does not say which framework `qemu` uses, or what it needs on the host | macOS, when the profile or `BRIG_HYPERVISOR` names it | refused | refused |
| nerdctl with urunc | the containerd shim `io.containerd.urunc.v2`, which boots the container as a microVM | Linux, when no `hull` is on `PATH`, or with `BRIG_RUNTIME=nerdctl` | refused | yes. Brig creates a network for each sandbox |
| hull on Linux | the containerd shim `io.containerd.urunc.v2`, as nerdctl does. A networked sandbox boots on the `hvi` monitor | Linux, by default when a `hull` is on `PATH`. brig-standalone-linux carries one from v0.1.0-rc22 | refused | yes. Brig starts a network gateway for each isolated sandbox, as on `hvi` |

The built-in profiles use these defaults on macOS:

| profiles | backend | network |
| --- | --- | --- |
| [The `hvi` profiles](profiles.md#the-hvi-profiles) | `hypervisor: hvi` | `network: isolated`, so each new sandbox has a network of its own |
| `claude-desktop` | none named, and graphical, so `vz` | `shared` |
| `cursor` | none named, so `hvi` | none named, so `isolated` |

A profile with no network choice falls back to `shared` on `vz` or `qemu`.
The `NETWORK` row in `brig info` names the reason. `vz` and `qemu` still
refuse an explicit `isolated`.

The `Hypervisor.framework available` line in `brig doctor` reports on none of
the three backends. It reads the `kern.hv_support` sysctl, which says only
whether this Mac can run a microVM, and it never changes the exit status.

### Egress policy answers

Before a run that carries an egress policy, its run path answers whether it
enforces the policy: `enforced`, `cannot enforce` or `unknown`. The answer
comes from one table, shown in
[Where a policy is enforced and where it is not](policies.md#where-a-policy-is-enforced-and-where-it-is-not).

| run path | answer | condition |
| --- | --- | --- |
| hull on `hvi`, with a capability report | `enforced` | `hull version --json` says `capabilities.gateway.egressDefault` is true |
| hull on `hvi`, with a capability report | `cannot enforce` | the report says false, or has no such key |
| hull on `hvi`, with no report | `enforced` | `network-gateway --help` exits zero within 30 seconds and lists `--egress-default` |
| hull on `hvi`, with no report | `cannot enforce` | the gateway does not take `--egress-default`, so it cannot apply the rules |
| hull on `hvi`, with no report | `unknown` | the probe fails: the binary does not run, it exits non-zero, or it gives no answer within 30 seconds |
| nerdctl on any shim | `enforced` | `nft list tables` runs in the network namespace that holds its bridges. Brig enters that namespace with `nsenter` when nerdctl is rootless |
| hull on `vz` or `qemu` | `cannot enforce` | no probe runs |
| hull on Linux, on `hvi` (its default) | `enforced` | the same probe as hull on `hvi`, for the same gateway: the capability report, or else `network-gateway --help` listing `--egress-default`. A gateway that fails it answers `cannot enforce` or `unknown`, and the refusal names `hull on io.containerd.urunc.v2`. Measured on 2026-11-18 (hull `4bf76a6`, urunc `5c6bc70`, hvi 0.1.0-rc.3): `example.com` and `www.example.com` answered 200, while `github.com` and `one.one.one.one` failed with curl rc 6 and the gateway logged the refused queries. See [the manual test](manual-tests/egress-policy-hull-linux.md) |
| hull on Linux, on another monitor | `cannot enforce` | no probe runs: urunc joins only `hvi` to a network gateway |
| hull on macOS, with `--isolation process`, on a hull that reports `processProxy` | `enforced` for a `host` or `cidr` allow rule, through the sandbox's gateway proxy | the sandbox joins a gateway of its own, and Seatbelt refuses a connection that skips the proxy |
| hull on macOS, with `--isolation process`, on a hull without `processProxy` | `cannot enforce` for a `host` or `cidr` allow rule, with the reason in [Process isolation](#process-isolation). A policy with only deny rules is accepted | a process sandbox reaches no IP address but the broker's loopback port, so the rules have nothing to apply to |
| hull on Linux, with `--isolation process` | `enforced` | the same gateway answer as hull on Linux on `hvi`: brig puts the rules on the gateway the process's network namespace is joined to through a tap |
| docker on any shim | `cannot enforce` | no probe runs |
| hull on a backend that the policies table does not name | `unknown` | |

Brig boots a policy-bound run only on `enforced`. The refusal names the
property, the runtime and the backend, and Brig exits `7`. A sandbox with no
policy runs no probe.

A hull that has a capability report is asked for it, and Brig starts no
probe: `hull version --json` reads nothing but the binary and starts no
gateway. Brig believes the report when it holds `capabilities.gateway`. A
hull whose `version --json` fails, prints something else, or has no
`capabilities.gateway` is an older hull, and Brig probes it as before. `brig
doctor` ends its `runtime` row with `gateway asked by report` or `gateway
asked by probe`, for a hull on macOS.

The same report says whether `hull run` takes `--hostname`, the guest's host
name. Brig passes it only when the report holds `capabilities.run.hostname`.
An older hull refuses the flag as unknown, so it boots with its own default
name. This question waits a few seconds at most, since a run that asks no
gateway question should not wait on a probe's timeout.

The name is the sandbox name without `brig-`, then 8 hex digits of an HMAC of
the sandbox name and the guest home. A sandbox name with nothing left once
`brig-` and the characters a host name cannot carry are gone gives
`brig-<hash>`, so a host name never starts with a digit. The key is `hostname.key` in the state
directory (`~/.brig`, or `BRIG_STATE_DIR`), 32 random bytes in a 0600 file
that Brig creates on first use. Without the key, a guest could test guesses
of the host's user name against the hash.

### Route mode answers

A run bound to a policy with [routes](policies.md#routes) also asks whether
its run path serves each route's [mode](broker.md#route-modes).
`brig policy check` prints the rows of a route's mode under it, with the
transport where the mode is served.

| run path | `endpoint` |
| --- | --- |
| hull on `hvi` | `enforced` over `brig.internal`, when its gateway takes `--divert` and the run has a network |
| hull on `vz` | `cannot enforce`: vz takes its network from vmnet, and Brig routes `brig.internal` at the gateway only `hvi` uses |
| hull on `qemu` | `cannot enforce`, as on `vz` |
| hull on Linux, on `hvi` (its default) | `enforced` over `brig.internal`, as on `hvi`: the same gateway, the same probe for `--divert`, and the run has a network. A run on 2026-11-18 showed it. See [the record](manual-tests/hull-linux-gateway-2026-11-18.md) |
| hull on Linux, on another monitor | `cannot enforce`: urunc joins only `hvi` to a network gateway, so Brig refuses a networked run with a route there with exit 7 |
| nerdctl on urunc | `enforced` over `brig.internal`, when `nft` is installed. A run with a route takes the `isolated` posture |
| nerdctl on runc | `cannot enforce`: Brig boots no shim that gives the guest the host's own kernel |
| docker | `cannot enforce`: docker manages its own bridges and firewall |
| hull on macOS, with `--isolation process` | `enforced` over loopback: the broker serves the route on the one host port the process sandbox may reach. A `host`, vending or passthrough route is refused by name |
| hull on Linux, with `--isolation process` | `enforced` over `brig.internal`, as on hull on Linux: the gateway answers `brig.internal` for a process sandbox joined to it through a tap |
| hull on a backend, or nerdctl on a shim, that the table does not name | `unknown` |

This build of Brig serves the `endpoint` and `host` modes alone. A route in any other
mode is refused on every run path, with exit `7`.

A route that vends is also reached at the link-local address
`169.254.170.2` (see [Transports](broker.md#transports)). On hull on `hvi`
its run also needs a gateway that diverts that address, which needs hull
[v0.1.0](https://github.com/brig-sh/hull/releases/tag/v0.1.0) or later.
Brig asks the gateway before boot, and refuses an older hull with exit `7`.

## Where the boundary sits

<p align="center">
  <img alt="brig sandbox architecture. brig run resolves the session on the host. hull drives a microVM on macOS, urunc over KVM on Linux. Both give the guest the same contract: a guest home, a project mount, per-exec credentials, and an image whose signature brig checks" src="../assets/architecture.svg" width="900">
</p>

Brig decides the following, and the runtime never sees the reasons:

- which image, and whether its signature verified (`internal/verify`)
- which host directory is the guest home
- which credentials are resolved, which are denied for billing safety, and
  which are handed in by name and not by value
- the sandbox name, memory, CPU count, network mode, pull policy, root
  filesystem type, hypervisor backend and shared directories
- on macOS, the kernel and initrd paths for an image that carries no kernel,
  and the gateway address each sandbox takes

The runtime decides the mechanical parts:

- how it pulls and stores the image
- how it configures and boots the sandbox
- how a command gets into the guest
- what a stopped instance means

Brig links no runtime code. It runs every runtime, `cosign` and `oras` as a
subprocess. Brig has four direct Go dependencies:

- `sigs.k8s.io/yaml` for the profiles
- `golang.org/x/sys` for the terminal and process calls
- `github.com/godbus/dbus/v5` for the Linux secret store
- `github.com/brig-sh/hull/pkg/telemetry` for telemetry: the client hull
  sends through, so the two share one answer. It is a module of its own,
  apart from hull's runtime code, and depends on `golang.org/x/sys` alone

## Process isolation

`--isolation process`, `BRIG_ISOLATION=process` and a profile's
`isolation: process` run the sandbox as a host process through hull. It is not
a microVM, and the process shares the host kernel. Read
[What the boundary does not stop](security.md#process-isolation) before you
choose it.

| host | what hull runs | the boundary |
| --- | --- | --- |
| macOS | a host process under Seatbelt (`sandbox-exec`), through `hull run --isolation process` | the Seatbelt profile limits what the process opens. The process shares the host kernel |
| Linux | a runc container through containerd, joined to hull's gateway, through `hull run --isolation process` | seccomp, a capability set, `no_new_privs` and AppArmor where enforced. The process shares the host kernel |

### Choosing it

Brig resolves the isolation of a run in this order, and the first answer wins:

1. `--isolation process` on the command line.
2. `BRIG_ISOLATION=process`, or the agent-scoped name of that variable. Any
   other value is refused: `unknown isolation "<value>" in <name>: the only
   value is process`.
3. `isolation: process` in the profile.
4. The boot record of the sandbox the run joins, when hull reports that
   sandbox running. A process sandbox that is up stays one for a plain run,
   and its setting reads `the isolation sandbox <vm> was booted with`.

A boot record never chooses the isolation of a boot. A sandbox that is
stopped or gone boots from what the run names, and a run that names nothing
boots a microVM. A process sandbox that stops between Brig's look and the
boot is not booted from its record either. The run exits with
`the process sandbox <vm> stopped after brig looked at it, and its boot record
chooses nothing for a new boot; run the command again, and name --isolation
process to boot it as one`.

`--isolation microvm` comes first of all: the flag wins over
`BRIG_ISOLATION=process` and a profile's `isolation: process`, so a run that
names it boots a microVM. The microVM requirement is set by the flag alone. A
profile or a variable that names `microvm` is refused. See
[`--isolation`](cli.md#brig-run).

The isolation is fixed when a sandbox boots, and Brig never restarts a running
sandbox to change it: that would cut every other session using the sandbox. A
run whose isolation differs from the one the running sandbox was booted with
exits `7` and changes nothing. Brig reads the running sandbox's isolation from
its boot record, or asks hull when there is no record. The refusal names what
the sandbox runs as and what chose this run's isolation, and says to stop it:

```
sandbox brig-codex is running as a process sandbox, and this run asks for a microVM (--isolation microvm); brig does not restart a running sandbox to change its isolation, since that would cut every session using it. Stop it first with `brig stop codex`, and this run then boots it as a microVM
```

| this run | sandbox running as a microVM | sandbox running as a process | sandbox stopped |
| --- | --- | --- | --- |
| no flag, variable or profile field | joins it | joins it, from the record | boots a microVM |
| `--isolation process`, `BRIG_ISOLATION=process` or `isolation: process` | exit `7` | joins it | boots a process |
| `--isolation microvm`, with or without the variable and the field | joins it | exit `7` | boots a microVM |

On macOS a process sandbox does restart when a run's routes use a loopback
port its boot did not allow, which hull fixes at boot and the boot record
keeps. Its isolation stays the same.

A fresh boot takes the network posture of its own isolation. The posture
recorded for a microVM, such as the `shared` default of `vz`, does not carry
over to a process run of the same session, and a process sandbox's does not
carry over to a microVM. A sandbox with no boot record counts as a microVM.

A process run prints an `ISOLATION` row in the same form as a microVM row, with
the boundary and its detail:

```
ISOLATION    process (hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel)
ISOLATION    process (hull, a host process under runc through containerd, seccomp, capability set, no_new_privs, AppArmor where enforced: the process shares the host kernel)
```

`brig info` and `brig --verbose run` print the row. `brig ls` adds an
ISOLATION column when a process sandbox exists, and prints `process` for that
sandbox. The setting is named where a refusal needs one, such as
`this run asks for a process sandbox (BRIG_ISOLATION=process)`.

### The run hull is handed

Brig asks for `--isolation process` only when hull's version report says its
`run` takes the flag (`run.isolation`). A hull without it exits `4`. The error
names the hull's version and says to upgrade hull, or to drop
`--isolation process`. On Linux the report must also say `run.processShares`,
which a hull prints when it takes `--shared-dir` for a process sandbox. A hull
without it exits `4` in the same way, naming the key.

On macOS the run is given the flags below and nothing else. It never carries
`--mem`, `--cpus`, `--hostname`, `--hypervisor`, `--shared-dir`,
`--rootfs-type`, `--gui`, `--annotation`, `--gateway-cidr` or
`--no-boot-assets`. The sandbox is given no IP address, no published port and
no boot asset. On a hull that reports `processProxy`, an `isolated` run also
carries `--gateway-sock`, the control socket of a gateway of its own, which it
joins as a proxy member and reaches the network through, by that gateway's
HTTP proxy alone. An `offline` run, and any run on a hull without
`processProxy`, carries no gateway flag and has no network (see
[What a macOS process sees](#what-a-macos-process-sees)):

```
hull run --detach --name <name> --isolation process --net none
    --gateway-sock <sock>            isolated, on a hull that reports processProxy
    --pull <policy>                  not on an exec-host run on a hull that reports processIdleExecHost
    --allow-loopback-port <port>     one for each route port
    -v <host>[:ro]                   the workspace, the project, and an exec-host directory
    --env K=V
    <image@digest> <the end of the line, by hull's report>
```

The end of the line depends on what hull's version report says. hull
reports `run.processInit` and `run.processIdle` together, and brig passes
`--idle` only when it reports both. Any other hull gets the keepalive, as
before hull had an init:

| hull reports | the run line ends with | what runs |
| --- | --- | --- |
| `run.processInit` and `run.processIdle` | `--idle` among the run flags, and no command after the image | hull's init idles. The image's ENTRYPOINT and CMD never run, and no sleep runs. The init reaps children and forwards signals, so `brig stop` stays prompt |
| anything else | the keepalive: `sleep 2147483647` on macOS, the longest sleep macOS accepts, and `sleep infinity` on Linux | the sleep replaces the image's CMD, and hull runs the image's ENTRYPOINT with the sleep as its arguments |

On Linux the run also joins the gateway, as before. Under the keepalive a
process image must leave ENTRYPOINT empty: a darwin image, or the profile
names a host binary with `process.execHost`; a Linux image, or its
ENTRYPOINT runs the command it is handed. An ENTRYPOINT that exits on the
sleep's arguments is refused when the sandbox exits right after it starts;
one that keeps running with them is not caught, and runs in the sandbox.
Under `--idle` the image's ENTRYPOINT and CMD never run, so the image can
carry either. See
[the guest image](guest-image.md#a-darwin-entry-for-a-process-sandbox).

A macOS `process.execHost` run names no image, so nothing is pulled, and no
image is checked (see [the profile](profiles.md#isolation-and-process)). On a
hull that reports `run.processIdleExecHost`, the run is `--idle --exec-host
<real path>`, with no `--pull` and nothing after the binary. hull opens the
binary's directory for read, pins its sha256 and checks it at every `hull exec`,
and its init idles. Any other hull gets `--exec-host /bin/sleep -- 2147483647`,
and keeps `--pull`, which hull ignores on a run that names no image.
That hull starts an instance on macOS only from an image or from an
`--exec-host` binary, runs that binary as the instance's command, and refuses
`--idle` beside it.

If the sandbox exits as soon as it starts, brig removes it and prints the
first five lines of `hull logs`. See
[Troubleshooting](troubleshooting.md#a-process-sandbox-exited-right-after-it-started).

### What a macOS process sees

The posture sets the sandbox's network, and hull's report sets what the
posture can do:

- `isolated`, on a hull that reports `processProxy`, reaches the network through
  the sandbox's gateway proxy, and only the hosts and ranges its `host` and
  `cidr` allow rules name, and nothing when the policy has no egress default:
  brig gives that run a gateway that denies everything. Seatbelt refuses a connection that skips the proxy,
  so the rules hold even for a process that ignores `HTTPS_PROXY`.
- `offline` has no network to reach. Its routes still answer on the broker's
  loopback port.
- A `shared` network, `--publish`, a GUI profile, and the publishing, shared
  network, `brig.internal` and MCP paths are refused by name on a proxy member.

On a hull without `processProxy`, a process sandbox has no network but the
broker's loopback port, so brig refuses a `host` or `cidr` allow rule before
the boot. Deny rules and routes hold on either hull. A hull under `$HOME`,
where a development build usually sits, is one to check first with
`hull version --json`; see
[Troubleshooting](troubleshooting.md#host-rules-refused-on-a-hull-without-processproxy).

The agent's `HOME` is the workspace, as the guest home is in a microVM. The
workspace and the project are each a read-write volume at the same path they
have on the host, so a path the agent prints is a path you see. Brig hands
`HOME=<ws>` to hull with `--env` on the run and on every exec, and hull applies
it over its own instance home. The agent starts in the workspace, or in the
project when the run names one. The `WORKSPACE` row says so:
`<ws> (read-write, mounted at its own path, which is HOME)`.

Only a read-write host path under your home or under `/Volumes` gives its
writes back. Brig refuses any other read-write volume before the boot, as it
refuses a volume at another guest path, since hull mounts a volume at its own
path only.

Brig's own directories stay closed to the sandbox: the state directory
(`~/.brig`, or `BRIG_STATE_DIR`), which holds the broker's keys under
`host/broker` and every sandbox's home, and the gateway directory (`~/.brig`,
or `BRIG_GATEWAY_DIR`), which holds the gateways' sockets. Brig refuses a
read-only volume that is, holds or lies under one of them, and a read-write
volume that is or holds one. The workspace is a read-write volume under the
state directory, and it is the one volume there that runs. The refusal names
the volume and the directory: `the volume <path> is, holds or lies under
<dir>, brig's own state (...), which a process sandbox must not see`.

A profile path under the home is the workspace's own file. A hostmount needs
nothing: it is the workspace file at its path, and the agent writes it there,
by a rename too. A `tmpfs` with no `at:`, or with a hostmount under it, is the
workspace's directory. A value of the environment that names its `at:` names
that directory, so `CLAUDE_CONFIG_DIR=/brig/claude` of `claude-code` points at
`<ws>/.claude`, where its hostmounts are.

What must not reach the workspace goes in `brig-private` under the
instance's tmp, `<store>/instances/<id>/tmp/brig-private`, which hull removes
with the instance. Brig delivers into that directory and nothing else does. A
`tmpfs` with `at:` and no hostmount under it is a directory at
`<instance tmp>/brig-private<at>`, made 0700, and a value naming its `at:`
names that directory. A `files:` entry under it is written there with the
mode of its `mode:` field, 0600 when the entry names none, through
`hull exec` with the value on stdin and no `-u`. The file is created under
`umask 077`, so it is 0600 until the write is checked, and then takes the
entry's mode. A `mode:` of 0644 is 0644 in the sandbox. Every directory Brig
makes there is 0700.

Brig lists each path it writes in a manifest in the same directory,
`.brig-delivered`. `brig stop` and `brig rm` remove what the manifest lists,
then the directory once it is empty, through a root that follows no link the
agent may have planted. The agent can write the manifest, so Brig reads it
whole or not at all: at most 64 KiB, each line at most 1024 bytes, and each
line a clean path relative to the directory. A manifest that breaks any of
these is not read in part, and `brig-private` is removed whole instead, with
whatever the agent wrote under it, as a microVM's tmpfs goes at its stop. The
removal runs once the sandbox is stopped. It reads the manifest, not the
profile, so it needs no boot record and no profile of the run. hull removes
the whole instance tmp on `brig rm` either way.

A `files:` entry under a `tmpfs` that a process sandbox keeps in the workspace
would land on host disk, so the run is refused before anything is pulled. The
shipped `claude-code` profile is one: its login is a file under `.claude`.
Route the login through the credential broker (see [Use it](broker.md#use-it)),
and the route keeps it on the host, so no file is written:

```
the claude-code profile delivers secrets.claude-credentials as the file .claude/.credentials.json, which is under the tmpfs .claude, which has a hostmount under it. A process sandbox has no tmpfs: it keeps such a directory in the workspace, so the credential would land on host disk. Route the secret through the credential broker (docs/broker.md), give the file a tmpfs of its own with an at: and no hostmount under it, or run it as a microVM
```

With `BRIG_GIT_CONFIG=1`, git reads the workspace's `.gitconfig`, which is in
`HOME`, and the credential helper is named by its workspace path.

`brig sh <ref> /abs/path` runs the host's file. hull reads an absolute command
of an image under the image's root, so Brig runs every absolute command it
hands an exec through `sh`, which hull finds by name.

`process.execHost` names an absolute host binary, such as your agent CLI in
`~/.local/bin`. The image then needs no agent, and no image runs. On a hull
that reports `run.processIdleExecHost`, hull is handed the binary with `--idle
--exec-host`: it opens the binary's directory for read, and pins the binary.
On an older hull, hull runs `/bin/sleep` as the keepalive (`--exec-host`), and
the binary's directory is mounted read-only when it sits under your home.
Either way the agent can read every file in that directory. brig execs the
binary by the path the profile names, so when that path is a link under your
home, the directory the link sits in is mounted read-only too. `brig sh <ref>
<binary>` runs it as well, for the profile's `binary:`. Brig refuses, before
the boot, every binary hull's `--exec-host` refuses, at the path the profile
names and at its real path:
one inside the workspace or the project, which the agent could change; one
inside hull's store, `~/.hull/store`; one under your home or `/Volumes`
whose directory is or holds your home, `/Volumes` or the store, which hull
would open whole; and one whose directory is, holds or lies under Brig's state
directory or its gateway directory. Each refusal starts with
`process.execHost <path>:` and says which. Brig records the binary's
sha256 in the boot record, and every exec into the sandbox, `brig sh` included, checks the file against
it first. A run that joins the sandbox checks it too, before the sandbox is
asked anything, so a hull that refuses the probe for the changed binary does
not get the sandbox restarted under it. A changed binary is refused with
``the agent binary <path> changed since the sandbox was booted (recorded <sha>,
now <sha>); `brig stop <ref>` and run again, which pins it anew``. A stop
keeps the workspace, so nothing is lost. A hull that pins the binary checks it
at every `hull exec` too. Brig keeps its own check beside it: an older hull
pins nothing, and a profile edited since the boot to name another binary is
one hull's pin does not cover.

An endpoint route reaches the broker over its loopback port. hull opens that one
port with `--allow-loopback-port`, and the guest environment names it as
`http://127.0.0.1:<port>`. The broker's routes stay on that loopback transport
behind a proxy member too, and hull keeps the loopback address in `NO_PROXY`, so
the proxy never sees them. See [Transports](broker.md#transports).

The gateway directory, `~/.brig` or `BRIG_GATEWAY_DIR`, holds every gateway's
socket, and brig and hull both require it owner-only. brig creates a missing
one at 0700. A directory another user or group can enter is refused before any
socket is started, and the error names its mode or owner and the remedy. The
default `~/.brig` is tightened to 0700 when its owner is you, and a directory
named by `BRIG_GATEWAY_DIR` must be made 0700 by hand.

`process.execHostDir` names the directory that holds an `execHost` binary. It is
a Linux field: hull's `run` on macOS does not take it, so brig refuses the field
there before the boot. See [the profile](profiles.md#isolation-and-process).

Claude Code keeps its temporary files in `claude-<uid>` and its messaging
socket in `cc-socks/<pid>.sock`, under `/tmp` unless `CLAUDE_CODE_TMPDIR`
names another directory. A process sandbox cannot write `/tmp`, and Claude
Code sessions outside any sandbox keep their sockets there. So brig sets
`CLAUDE_CODE_TMPDIR` to the instance's tmp on every exec into a process
sandbox on macOS, `brig run`'s agent included, unless the profile or your
environment sets it. hull allows the instance its own unix sockets under its
home and its tmp, so the socket listens at
`<store>/instances/<id>/tmp/cc-socks/<pid>.sock`. A process sandbox on Linux
has a `/tmp` of its own, and brig sets nothing there.

Claude Code also runs `/bin/ps` to look for its other sessions. Seatbelt
refuses to exec a setuid binary from any sandboxed process, and `ps` is one,
so Claude Code logs `EPERM` for it. That is not fatal: `claude -p` answers as
usual.

### What a Linux process sees

hull on Linux mounts the workspace at the profile's guest home with
`--shared-dir`, and the project beside it, as for a microVM. Brig asks for
that only when hull's report says `run.processShares`, and refuses a process
run on Linux by that name otherwise. `HOME` is the guest home, so the
workspace is the agent's home as in a microVM, and a profile path under it is
the workspace's own, as on macOS.

A user namespace. When hull reports `run.processUserns` and the host maps one
for the container, the sandbox runs in it, and `brig info` says
`user namespace on`. Otherwise the sandbox runs without one and `brig info`
names the fallback reason: `no user namespace: <reason>`. Brig never reports an
address or a port on that row.

Brig still changes the owner of its own writes to the `SUDO_UID` user, even
with a user namespace on. A namespace covers what the container does, and the
files brig writes as root on the host, in the workspace, are written outside
it, so the namespace does not map them to the user for it.

`process.execHost` on Linux runs inside the image. On a hull that reports
`run.processIdleExecHost`, brig hands hull the binary by its real path, with
`--idle --exec-host <real path>`, and with `--exec-host-dir <dir>` when the
profile names `process.execHostDir`. hull binds the file alone, or that
directory without the mounts below it, read-only, `nosuid` and `nodev`, at its
real path. It pins the binary's sha256 and checks it at every `hull exec`.
brig refuses before the boot a binary hull would refuse there: one in hull's
or containerd's state, in Brig's state or gateway directory, under a
read-write share, or under the mount point of a read-write share. A binary
bound alone shows the sandbox nothing else of its directory, so the directory
rules below apply to `process.execHostDir` alone on that hull.

On an older hull, brig shares a directory read-only at its real path instead,
with `--shared-dir D:D:ro`: the directory the binary's real path sits in, or the
directory named by `process.execHostDir` when the profile names one, with its
links resolved, where hull would bind `--exec-host-dir`. The share is not that
bind. hull binds the `--exec-host-dir` directory without the mounts below it,
`nosuid` and `nodev`, while a `--shared-dir` share binds the directory with
every mount below it, read-only and without either flag: the sandbox sees what
is mounted under the directory, and a setuid file or a device node there is left
to `no_new_privs` and the device cgroup. Name a directory with nothing mounted
below it, and nothing setuid or a device in it. On either hull, brig execs the
binary by its real path and pins that file, so an `execHost` that is a link runs
as hull's `--exec-host` runs one. The directory must hold the binary's real
path. brig refuses it before the boot when it is `/`, a system directory such as
`/usr`, `/etc` or `/var`, a user's home directory, hull's or containerd's store,
Brig's state or gateway directory, or a directory that holds or lies under one
of those, and it refuses a read-write share that holds the directory or lies
inside it. The refusal names the rule. The homes are hull's: every home `getent
passwd` enumerates or `/etc/passwd` lists, `$HOME`, and the homes of `SUDO_USER`
and of the user brig runs as, each looked up through `getent`, so an SSSD or
LDAP user counts. A host whose passwd database brig cannot read is refused, as
hull refuses it. A containerd root or state set in `/etc/containerd/config.toml`
is refused like the defaults, `/var/lib/containerd` and `/run/containerd`. On an
older hull brig shares the directory with `--shared-dir`, so hull's own check
against the directories the daemon reports does not run: a layout set any other
way is not checked, and `execHostDir` must not hold it. hull's `--exec-host`
runs that check.

hull runs the container as the user it was run for: under `sudo`, the user
from `SUDO_UID` and `SUDO_GID`. With no user namespace that uid is a uid on
the host. Brig run as root through `sudo` gives that user the workspace, every
file it writes there, and what an earlier microVM run of the sandbox left
root's in it, such as `.claude` and its `.claude.json`, so the agent can write
its own `HOME`. An image whose `USER` names another user runs as that user, and
the workspace must be writable by it.

Brig runs as root in a tree the agent writes, so it never changes an owner by
name. It opens each entry relative to a directory it already holds, without
following a link, reads what it opened with `fstat`, and changes the owner of
that descriptor (`fchownat` with `AT_EMPTY_PATH`). An agent that swaps a name
for a hard link or a symlink to a file of root's between the look and the
change moves a name, not what Brig changes. Brig gives the user only entries
of root's: a directory, or a regular file or a link with one name. A file
with a second name could be a file of root's from elsewhere on the disk, and
a device, a fifo or a socket is nothing Brig writes, so those stay root's and
the run names them in a warning:

```
brig: the workspace <ws> holds entries of root's that brig does not give to uid <uid>: <path>, ...
brig:   ↳ each has a second name or is not a file, a directory or a link, so the agent cannot write it
brig:   ↳ remove them, or change their owner yourself once you know what they are
```

An entry that is not root's is left as it is, and a directory of a third
user is not walked into. The walk runs once a run, when the workspace is
first opened, and looks at every entry of the workspace, so a run under `sudo`
of a large workspace takes longer to start.

What must not reach the workspace goes in the container's `/dev/shm`, a tmpfs
of the container's own, which is gone when the container stops. A `tmpfs` with
`at:` and no hostmount under it is a 0700 directory at `/dev/shm<at>`, its
`files:` entries are written there with their `mode:`, 0600 when they name
none, as on macOS, and a value naming its `at:` names it there. The brig CA
and the MCP configuration of a run that has them are at `/dev/shm/brig/ca`
and `/dev/shm/brig/mcp`, and the variables that name them say so. Each is a
0644 file in a 0755 directory, as in a microVM, under `/dev/shm/brig`, which
is 0700. Brig writes all of them through `hull exec` as the instance's user:
hull refuses `hull exec --user root` in a process instance with shares. They
are the agent's own files, so the agent can change them. The manifest Brig
keeps there, `/dev/shm/.brig-delivered`, is the agent's to change as well, and
Brig reads nothing back from it: the tmpfs goes with the container, and Brig
removes nothing on the host from what the agent could write. A `tmpfs` that a
process sandbox keeps in the workspace is refused for a `files:` entry, as on
macOS. Routes reach the guest over `brig.internal`, as they do on hull on
Linux.

A process sandbox that boots and then fails any later step, such as
recording the ports it publishes or delivering a file, is stopped and removed
again, on both hosts. The run exits with the error and leaves nothing running.
The boot record and the network posture the run wrote go with the sandbox, so
the next run of the name boots from what its own line says. The workspace, the
session and the ports the sandbox publishes stay. On macOS a boot whose record
cannot be written is taken down too when the profile names
`process.execHost`: every exec checks the binary against the record.

From the boot to the end of the run, a process boot holds a lock on the
sandbox's name, `boot-locks/<sandbox>.lock` in the state directory. Every run
looks at whether the sandbox is running under the same lock, so a run that
finds the sandbox up in that window waits for the boot to end. It never joins
a sandbox that is then taken down: it finds the sandbox ready, or gone and
boots its own. Two state directories that drive one hull store do not share
the lock.

### What is refused, by name, before anything is pulled

Brig checks a process run before it pulls an image, and names the setting that
the run cannot carry.

| on macOS | refused by name |
| --- | --- |
| the run | a GUI profile, a `shared` network, `--publish`, a `host` or `cidr` allow rule on a hull without `processProxy`, a `process.execHostDir`, a route in `host` mode, a vending or passthrough route, a guest service or an MCP server (both are at `brig.internal`), a share at another guest path, a read-write share outside your home and `/Volumes`, a share of Brig's state or gateway directory, a path that is not printable, a `process.execHost` that hull's `--exec-host` would refuse or whose directory touches Brig's state or gateway directory, a `files:` entry under a `tmpfs` kept in the workspace, and `process:` without `isolation: process` |
| the sandbox | publishing a port with `brig network`, which needs a gateway a process sandbox does not have |

| on Linux | refused by name |
| --- | --- |
| the run | a GUI profile, a share of Brig's state or gateway directory, a `process.execHost` in hull's or containerd's state, in Brig's state or gateway directory, or under a read-write share, a directory the sandbox reads for it that is a system directory, a home, hull's or containerd's state, or Brig's state or gateway directory, a read-write share that holds that directory, a `files:` entry under a `tmpfs` kept in the workspace |
| the run, when it needs a route or a gateway | a networked run with no gateway, a route in a mode the gateway does not serve, and a publish with no gateway |
| the runtime | nerdctl and docker, which say `runs no process sandbox: process isolation is hull's` |
| the hull | a hull whose version report does not say its `run` takes `--isolation`, and on Linux one that does not say `run.processShares`. Exit `4` |

Process isolation is hull's. nerdctl and docker run no process sandbox.

### Errors

- `hull booted <name> as <boundary>, and brig asked for process isolation; the
  sandbox was stopped and removed`. A sandbox that hull booted as another
  boundary is stopped and removed, and the run stops.
- `the process sandbox <name> stopped after brig looked at it, and its boot
  record chooses nothing for a new boot`. The sandbox stopped between the
  look and the boot. Run the command again, with `--isolation process` to
  boot a process sandbox.
- `the volume <path> is, holds or lies under <dir>, brig's own state` and
  `process.execHost <path>: hull opens the binary's directory <dir> for read,
  and it is, holds or lies under <dir>, brig's own state`. Share another
  directory, or keep the binary outside Brig's state and gateway directories.
- `the process sandbox <name> exited right after it started`. See
  [Troubleshooting](troubleshooting.md#a-process-sandbox-exited-right-after-it-started).
- `the community images carry no darwin entry yet`. Brig adds this hint when
  hull's platform error names `darwin/`. See
  [Troubleshooting](troubleshooting.md#the-community-images-have-no-darwin-entry).

## Every command Brig runs

On macOS, from `internal/runtime/hull.go` unless another file is named:

```
hull --version                          # is this hull 0.3.0 or later? (hullminimum.go)
hull assets show                        # which bundle does this hull boot? (hullbundle.go)
hull assets pull [--force]              # HULL_BOOT_ASSETS=<dir> in the environment
hull assets dir
hull ps
hull ps -a                              # falls back to `hull ps` if -a is refused
hull inspect <name>                     # does this sandbox exist, stopped or running?
                                        # and its network: networkinspect.go
hull run --detach --name <name>
     --hypervisor <vz|hvi|qemu> --net <shared|none>   # none is --network offline
     --pull <missing|always|never> --mem <MB> --cpus <n>
     [--hostname <name>-<hash>]         # when version --json says capabilities.run.hostname
     [--rootfs-type <block|virtiofs|9pfs>]
     [--annotation com.urunc.unikernel.bootKernel=<path>]
     [--annotation com.urunc.unikernel.bootInitrd=<path>]
     [--gateway-sock <path> --gateway-cidr <cidr>]
     [--shared-dir <host>:<guest>[:ro]]...
     [--gui [--gui-title <title>]]
     [--env <NAME>|<NAME>=<value>]... <image>
                                        # HULL_ROOTFS_MODE=overlay-block in its environment
                                        # on a generic boot with an overlay root
hull exec [-t] [--cwd <dir>] [-u <user>] [--env <NAME>|<NAME>=<value>]... <name> -- <cmd>...
hull logs [--follow] [--tail <n>] <name>
hull stop <name>
hull rm <name>
hull version --json                     # what can this hull do? Asked first.
                                        # A hull whose answer holds capabilities.gateway
                                        # gets none of the next three. One whose answer
                                        # holds capabilities.run.hostname gets --hostname.
hull network-gateway --help             # does this hull enforce a policy? (--egress-default)
                                        # does it route brig.internal? (--divert)
hull network-gateway --socket <tmp>/p.sock      # does it divert 169.254.170.2? Asked
     --divert 169.254.170.2:80=<tmp>/p.sock     # before a run with a route that vends.
     --divert 169.254.170.2:80=<tmp>/p.sock     # "diverted twice" is yes, "link-local" no
hull network-gateway --socket <path> --qemu-socket <path>.qemu   # internal/runtime/gateway.go
     --subnet 198.18.0.0/24 --gateway-ip 198.18.0.1 --api <api socket>
hull network-gateway --socket <path> --qemu-socket <path>.qemu
     --subnet <a /30 of its own> --gateway-ip <first address on it>
     --api <api socket>
     [--egress-default <allow|deny>]                  # an isolated sandbox, or one
     [--egress-allow <rule>]... [--egress-deny <rule>]...   # carrying a policy
     [--divert <gateway-ip>:443=<divert socket>           # a guest that reaches
      --host brig.internal=<gateway-ip>]                   # brig.internal
     [--host <route>.brig.internal=<gateway-ip>]...       # each host route
     [--divert 169.254.170.2:80=<divert socket>]          # a route that vends
```

Every exec goes through `hull exec`, and every kind of exec builds the same
argv (`execArgs`). The terminal handover replaces the Brig process with
hull, so the guest gets a real terminal. `brig logs <ref>` runs
`hull logs <name>`, and Brig names that command when a sandbox does not come
up.

Brig takes the gateway subnets from 198.18.0.0/15, the range that RFC 2544
reserves for network benchmarking. The public internet never routes that
range and almost nothing uses it, so a sandbox network is unlikely to
collide with a network that you need to reach. Brig does not use the
sibling 198.19.0.0/16, because OrbStack uses it.

On Linux, from `internal/runtime/nerdctl.go`:

```
nerdctl image inspect --format {{index .RepoDigests 0}} <ref>   # the digest to pin
nerdctl ps --filter name=^<name>$ --format {{.Names}}
nerdctl ps -a --format {{.Names}}\t{{.Status}}
nerdctl inspect --format {{json .}} <name>   # its network: networkinspect.go
nerdctl network ls --format {{.Name}}
nerdctl network create <name>            # --network isolated: a network per sandbox
nerdctl network inspect --mode native <name>   # its bridge, under a policy
nerdctl network rm <name>                # with the sandbox, and by rm --all
nerdctl run --detach --name <name>
     --runtime io.containerd.urunc.v2         # BRIG_CONTAINERD_RUNTIME overrides
     --memory <MB>m --cpus <n>
     --hostname <name>-<hash>                 # the guest's host name
     [--pull <missing|always|never>]
     [--network none | --network <name>]      # offline, or isolated
     [--publish <addr>:<host port>:<guest port>/<proto>]...
     [--annotation com.urunc.unikernel.bootKernel=<path>]
     [--annotation com.urunc.unikernel.bootInitrd=<path>]
     [--annotation com.urunc.unikernel.hypervisor=<hvi|cloud-hypervisor|qemu|firecracker>]
     [--annotation com.urunc.unikernel.rootfsMode=overlay-block]   # an overlay root
     [-v <host>:<guest>[:ro]]... [--tmpfs <path>:<options>]...
     [-e <NAME>|<NAME>=<value>]... <image> sleep infinity
nerdctl exec -i [-t] [-w <dir>] [-u <user>] [-e <NAME>|<NAME>=<value>]... <name> <cmd>...
nerdctl logs [--follow] [--tail <n>] <name>
nerdctl stop <name>
nerdctl rm <name>
```

The container runs `sleep infinity`, because a container exits when its
command exits. The sandbox must outlive the exec that used it.
`brig logs <ref>` runs `nerdctl logs <name>`.

Two more tools run on the same paths:

```
oras pull ghcr.io/brig-sh/boot-assets:<version>-<os>-<arch> --output <dir>
                                                # internal/runtime/bootfetch.go
cosign triangulate <image>                      # internal/verify/verify.go
cosign verify --certificate-identity-regexp <identity>
     --certificate-oidc-issuer <issuer> <image>
cosign verify-blob --certificate <cert> --signature <sig>
     --certificate-identity-regexp <identity>
     --certificate-oidc-issuer <issuer> <file>  # internal/verify/record.go
```

### Telemetry variables

Every runtime command carries `HULL_TELEMETRY_PRODUCT=brig` and
`HULL_TELEMETRY_SUPPRESS=1` in its environment. Brig sends its own command
event, so hull never sends one for a call Brig makes.

Brig marks three operations as counted: a boot, the terminal handover and a
stop. For those, and only once someone has answered yes, Brig sets
`HULL_TELEMETRY_SUPPRESS=command` instead. hull then sends the start, the
lifetime and the resource use of the sandbox, and nothing else. Brig does so
only for a hull at 0.1.0-rc31 or later. An older hull reads that value as no
suppression, and counts the command a second time. A hull built from source
gets `HULL_TELEMETRY_SUPPRESS=1`, because its version does not say which it
is. Brig also sets `HULL_TELEMETRY_VERSION` to its own version, which those
events report. hull never asks the consent question under Brig.

`DO_NOT_TRACK` and `HULL_TELEMETRY_DISABLED` pass through unchanged and win.
[Telemetry](telemetry.md) describes what each event carries.

### Forwarded values

Forwarded values travel in the environment of the runtime command. Only the
bare variable name goes in argv, so nothing readable in `ps` carries a
secret.

| value | where it travels |
| --- | --- |
| an ordinary value with `BRIG_ENV_ARGV=1` | the command line. Use this for a runtime build that cannot take a bare `--env NAME` |
| a value that Brig resolved for you | the environment, also with `BRIG_ENV_ARGV=1` |
| the `HOME`, `PATH`, `TMPDIR` and `XDG_*` of the guest | the command line, as `--env NAME=value` (`-e NAME=value` for nerdctl), because the runtime reads those names for itself |

See [Not in argv](security.md#not-in-argv).

## How Brig finds the runtime

Brig finds the runtime in this order (`internal/runtime/runtime.go`):

1. `BRIG_RUNTIME` names the runtime, `hull` or `nerdctl`. Brig refuses any
   other value by name. If the variable is unset, the runtime is `hull` on
   macOS. Everywhere else it is `hull` when a `hull` is on `PATH`, and
   `nerdctl` otherwise.
2. `BRIG_RUNTIME_BIN` is the executable to run. Brig takes a path as it
   stands, and looks up a bare name on PATH. If the executable is missing or
   not executable, Brig reports that against the variable before anything
   runs. Brig also refuses an executable that is the other runtime: under
   `hull`, one named `nerdctl` or `docker`, or one of another name than
   `hull` whose `--version` names one of them; under `nerdctl`, one named
   `hull`.
3. A `runtimeBin` in a profile does the same thing without a variable in each
   shell. `BRIG_RUNTIME_BIN` wins over it. Brig expands a leading `~`. If the
   path is missing or not executable, Brig reports that against the profile
   that named it. `runtimeBin` does no PATH lookup, so Brig refuses a bare
   `docker` there as missing.
4. Otherwise Brig searches PATH: `hull` for the hull runtime, and `nerdctl`
   then `docker` for the other runtime.

If PATH has no `nerdctl` and Brig takes `docker`, Brig says so in one line:
`brig` on stderr, `brigd` in the warnings of the response. To make docker
your choice and remove that line, name `docker` in `BRIG_RUNTIME_BIN`, or its
full path in `runtimeBin`.

A session stays on the runtime that booted it. Brig records that runtime
with the session, and refuses a run, `brig sh`, `brig stop`, `brig rm <ref>`
or `brig rm --target` of the session under another runtime. The refusal
names the setting that selects the session's runtime. If that runtime is
gone, `brig rm --forget <ref>` forgets the session, touches no sandbox and
keeps its guest home. Brig never decides by itself that a runtime is gone: a
runtime that `BRIG_RUNTIME_BIN` or a profile's `runtimeBin` reaches need not
be on `PATH`, and its sandbox may still run. The runtimes do not see each
other's sandboxes, so another runtime would boot a second VM on the same
guest home. `brig ls` lists the sandboxes of the runtime that Brig finds,
and the sessions of the other runtimes as `on <runtime>`. `brig rm --all`
removes only the sandboxes of the runtime that Brig finds, and keeps the
sessions of the other runtimes, but it revokes every session token the
credential broker holds, including those of sandboxes that run on another
runtime.

An older release recorded no runtime with a session. On Linux every such
session was booted on nerdctl, the default then. So hull on Linux refuses it
as a session of nerdctl, and its `brig ls` lists it as `on nerdctl`.
`BRIG_RUNTIME=nerdctl` reaches it, and a run there records nerdctl with it.
On macOS such a session belongs to whichever runtime reads it.

`brig info <ref>` prints the runtime that Brig found, as
`runtime hull (/opt/homebrew/bin/hull)`. `brig doctor` reports the version of
the runtime.

Brig asks the runtime few questions about itself:

| question | command |
| --- | --- |
| where do the boot assets live? They are under the store of hull, and a path compiled into Brig can go out of date | `hull assets dir` |
| which boot bundle does this hull boot? Asked only before Brig hands hull a bundle that Brig chose | the `reference:` line of `hull assets show`, with `HULL_BOOT_ASSETS_REF` removed from its environment |
| which sandboxes exist, and in what state? | `ps`, on either runtime |
| which network does a sandbox have? | `inspect`, on either runtime |
| is this hull at least the release Brig needs, and can it pin a digest? Asked once per command | `hull --version` |
| does this hull enforce a policy? | `version --json`, and `network-gateway --help` on a hull with no capability report. See [Egress policy answers](#egress-policy-answers) |
| does this hull route `brig.internal`? | `version --json`, and on a hull with no capability report whether `network-gateway --help` lists `--divert`. See [Route mode answers](#route-mode-answers) |

On an old build, Brig refuses a hull release older than the one it needs,
and otherwise drops one feature at a time:

| build | what Brig does |
| --- | --- |
| a hull release older than 0.3.0 | Brig refuses it with exit `4`, before it verifies or fetches anything |
| hull 0.3.0 or later | hull boots a digest reference from its own store, so Brig pins the image that it verified |
| a hull with an unreadable `hull --version` answer | Brig pins the image |
| a hull without `assets dir` | Brig falls back to `~/.hull/assets` |
| a runtime without `ps -a` | Brig falls back to the plain listing |
| a gateway that cannot enforce a policy | Brig refuses a run that carries a policy |
| on macOS, a hull that boots `ghcr.io/nofireai/hull-assets`, on a host that has to fetch the boot bundle | Brig refuses the fetch and says to upgrade hull. On Linux Brig fetches the bundle itself, with oras, and does not ask hull. That hull refuses Brig's bundle as foreign, and starts an initrd through an early init that the boot-assets initrd no longer carries |
| a hull too old for a flag that Brig passes | the run fails at that flag, with the message of hull |

## What Brig requires of each

**hull** must accept the verbs and flags in
[Every command Brig runs](#every-command-brig-runs), and three more things:

- A bare `--env NAME`, which takes the value from the environment of hull.
  Without it, the only way to forward a credential is `BRIG_ENV_ARGV=1`,
  which puts values where `ps` can read them. hull must also take
  `--env NAME=value`.
- `exec -u root`. Brig uses it to mount a tmpfs inside a running sandbox.
  Container runtimes get their tmpfs at create time
  (`internal/wrap/secretfiles.go`).
- `network-gateway`, for the `hvi` backend, which has no egress of its own,
  and for every networked sandbox on hull on Linux, which urunc joins to the
  gateway through `hvi`. Brig starts one gateway for each isolated sandbox
  and one shared gateway for the sandboxes that request `shared`, and assigns
  the addresses on those networks. Guests on one shared gateway can reach
  each other. `brig rm --all` stops the shared gateway once no guest is on
  it. On Linux the process table does not show the guests, so Brig asks the
  gateway (`GET /members`) and checks that hull lists no instance on it. A
  gateway from a hull too old to answer, or one whose API socket is gone,
  goes once hull lists no instance on it. Brig keeps a gateway whose answer
  fails, and one it cannot check.
  On Linux, hvi joins the gateway as the image's user, and only the user
  who runs Brig may write to the gateway's socket. A guest whose image user
  maps to another host user boots with no network. On a rootless install
  that is any image with a non-root `USER`. hull warns and the boot goes on,
  and Brig prints that warning. Letting the image's user join is hull's and
  urunc's to change.
  See
  [Things Brig does not claim](security.md#things-brig-does-not-claim) for the
  answer per backend.

The `hvi` profiles also set `genericBoot: true`
(`internal/profile/specs`). So the default macOS path needs the `hvi`
binary beside hull, a working gateway and the boot bundle.
`BRIG_HYPERVISOR=vz` with `BRIG_NETWORK=shared` moves those profiles to
`vz`, and overrides the isolation that `vz` cannot provide.

<details><summary>A gateway that cannot publish a port</summary>

A gateway that an older Brig started has no API socket, so it cannot publish
a port. On macOS, the next boot replaces that gateway when no sandbox is on
it and no other boot is starting on it.

On Linux, a boot reuses the shared gateway that it finds, and an upgrade of
hull leaves a running gateway in place. A gateway there that cannot publish
is one from a hull without the `/forwards` API, or one whose API socket is
gone. `brig rm --all` removes every sandbox of the runtime, then stops that
gateway once hull lists no instance on it. The next boot starts a new one.
An isolated sandbox has a gateway of its own, which `brig stop` stops with
the sandbox. With no sandbox running, stop the gateway process. Its pid is in
`sandbox-<name>.pid` beside the gateway socket. The refusal names the path.

</details>

**nerdctl** must carry `--annotation` through to the shim, take `--runtime`,
and honor `-v`, `--tmpfs` and a bare `-e NAME`.

Brig accepts `docker` in place of nerdctl for an image that carries its own
kernel. docker does not pass annotations to the runtime, so a `genericBoot`
sandbox has no kernel to boot on it, and Brig refuses the profile.

Under an egress policy, nerdctl must also report the bridge of a sandbox
network in `network inspect --mode native` and take `--dns`. The host must
have `nft` and `nsenter`. Brig probes `nft` in the network namespace that
holds the bridge, and starts its own resolver there, which installs the
rules. See
[How nerdctl enforces a policy](policies.md#how-nerdctl-enforces-a-policy).

A guest that reaches `brig.internal` needs the same, with or without a
policy, and the `isolated` posture. Brig refuses it on docker. The table
redirects port 80 of `169.254.170.2` to the same relay on a run with a route
that vends. See [Routing brig.internal](policies.md#routing-briginternal).

That bridge is the Linux enforcement point. It is the first hop outside the
guest that all of the sandbox's traffic crosses, and Brig owns it. The
network belongs to the sandbox, and the user owns its namespace, rootless or
not. The bridge covers any shim that attaches the sandbox to it. A filter
inside the guest is one that the guest can remove, and the user-mode
gateway of hull is not on nerdctl's path.

**urunc** must read `com.urunc.unikernel.bootKernel` and
`com.urunc.unikernel.bootInitrd` from the OCI spec of the container, and boot
the image with them. hull takes the same pair on its command line. Brig also
passes `com.urunc.unikernel.hypervisor` on every `genericBoot` run: `hvi`
unless `BRIG_HYPERVISOR` names another monitor urunc runs. So urunc must know
that monitor and find its binary. An overlay root adds
`com.urunc.unikernel.rootfsMode=overlay-block`, which needs the urunc of the
`feat/linux-overlay-block` branch. See
[The guest root of a generic boot](#the-guest-root-of-a-generic-boot).

On hull on Linux, a networked sandbox joins its network gateway through
`com.urunc.unikernel.netSocket`, `netAddress` and `netGateway`, which
urunc reads from urunc-dev/urunc@5c6bc70 on. The runtime bundle
v0.1.0-rc21 carries an older urunc, which ignores them. hull then refuses
the start, so on that bundle no networked sandbox boots on hull.

> [!WARNING]
> No urunc release reads the pair, v0.8.0 included. On a host that brings its
> own urunc (`BRIG_INSTALL_RUNTIME=0`), use a build from the
> `feat/unchanged_containers-exec-fixes` branch of
> [urunc-dev/urunc](https://github.com/urunc-dev/urunc).

A urunc release looks for a `urunc.json` in the image instead. A stock
image has none, so the sandbox never becomes ready, while `brig doctor`
still reports the runtime and the boot assets as `ok`. The runtime bundle
builds its urunc from the branch that implements the pair, and its
`container-initrd` from the same commit.

**containerd** must run with the urunc shim installed.
`BRIG_CONTAINERD_RUNTIME` can point at another microVM shim. Brig refuses a
shim that it knows shares the host kernel: `runc`, `crun` or the runc shim
binaries `containerd-shim-runc-v1` and `-v2`, by name or by path.
[security.md](security.md) explains why a kernel of its own for the guest
is the boundary that Brig provides.

### The guest root of a generic boot

A `genericBoot` profile boots an ordinary image. By default, Brig boots its
root as an overlay on two disks wherever the host can build them. The lower
disk is a read-only ext4 image of the image, built once per image. The upper
is the sandbox's own ext4 disk, and it takes every write to the root. It is
sparse with an apparent size of 16 GiB, grows as the guest writes, never
shrinks, and goes away when the sandbox is removed.

Brig asks hull for it with `HULL_ROOTFS_MODE=overlay-block`, on `vz` and
`hvi`. hull formats the disks with
`/opt/homebrew/opt/e2fsprogs/sbin/mke2fs`, so the host needs
`brew install e2fsprogs`. An exported `HULL_ROOTFS_MODE` or
`HULL_HVI_ROOTFS_UPPER` chooses the layout of the root itself, so Brig asks
hull for no overlay while either is set.

Brig asks urunc for it with the `com.urunc.unikernel.rootfsMode` annotation,
on `hvi`, `cloud-hypervisor` and `qemu`. urunc builds the disks from the
overlayfs snapshot of the container and refuses any other snapshotter. So
the host needs the overlayfs snapshotter and `mke2fs`, on `PATH` or in
`/usr/sbin`. Brig reads the
snapshotter the way nerdctl does: `CONTAINERD_SNAPSHOTTER`, then the
`snapshotter` key of the `nerdctl.toml` that `NERDCTL_TOML` names, then
overlayfs. The runtime bundle sets both to overlayfs, and
`CONTAINERD_SNAPSHOTTER=devmapper` turns the overlay off.

Where the host cannot build the overlay, Brig passes no mode, and the runtime
boots its own root, which is virtio-fs under both. It does the same for a
`rootfsType` of `block` or `9pfs`, for docker, for a shim other than urunc,
and for a monitor that does not take the overlay (`qemu` under hull,
`firecracker` under urunc). `brig doctor` says whether the overlay is
available and, if not, what is missing. `BRIG_ROOTFS_MODE=overlay-block`
insists on the overlay and
refuses the run where it is not available. `BRIG_ROOTFS_MODE=virtiofs` keeps
the runtime's own root.

The `ISOLATION` row names the root that boots, for instance:

```
ISOLATION    microVM (hull, hvi backend, rootfs overlay-block)
ISOLATION    microVM (nerdctl over containerd, io.containerd.urunc.v2, hypervisor hvi, rootfs urunc default)
```

Writes to the guest root do not survive `brig stop` in either mode. A stopped
sandbox is recreated on the next run. Brig does not checkpoint a sandbox, so
hull's refusal to checkpoint an overlay root does not apply.

### Versions and pins

The source of Brig pins no version of hull, nerdctl, containerd or urunc, and
verifies no digest of any of them. The pin is on the install path.

| platform | the pin |
| --- | --- |
| macOS | the hull cask in `brig-sh/homebrew-brig` names one release tarball and its sha256. The Brig cask depends on that cask, so `brew install --cask brig` gets the build that the tap names |
| Linux | `RUNTIME_VERSION` in `install.sh` names one release of the runtime bundle |

On macOS, the hull cask is written by hand while hull is in its prerelease
series. Read `Casks/hull.rb` for the build that an install gives you.

On Linux with cosign available, `install.sh` checks the signature on the
`checksums.txt` of that release before it runs the installer of the bundle.
The `pins.env` of the bundle records the urunc commit that it was built from,
and `brig-ctl version` prints that commit.

The boot bundle also has a digest:

| host | how the kernel and initrd arrive | what is verified |
| --- | --- | --- |
| macOS | Brig delegates the whole fetch of the boot bundle to hull | hull verifies the signature with cosign against the publishing workflow before it writes the bundle, and records the digest that it verified |
| Linux with the runtime bundle | the boot bundle is not used. The launcher points `BRIG_BOOT_ASSETS` at the kernel and initrd that the runtime bundle carries | the release of the runtime bundle signs a record of their digests. The installer keeps that record beside them |
| Linux without the runtime bundle | the boot bundle arrives through `oras` | `oras` checks no signature itself. `BRIG_BOOT_ASSETS_REF` is how you pin a version or point at a mirror |

On both platforms, Brig compares the kernel and initrd with the listed
digests before it boots them. The list is in the verified bundle or in that
signed record. See
[The kernel, not only the image](security.md#the-kernel-not-only-the-image).

Brig fetches the boot bundle by the digest whose signature it verified, and
not by the tag:

- hull gets `repo@sha256:...` as `HULL_BOOT_ASSETS_REF`, and oras pulls the
  same reference. A tag that moves between the check and the fetch cannot
  deliver a bundle that nobody checked.
- After an oras fetch by digest, Brig writes a `provenance.json` of the shape
  that hull writes. A later run can then tell an older bundle from a changed
  file.
- `BRIG_BOOT_ASSETS_REF` pins a version of `ghcr.io/brig-sh/boot-assets` the
  same way.
- hull refuses a reference in any other repository unless
  `HULL_BOOT_ASSETS_ALLOW_FOREIGN` is set. Brig does not set it.
- The minimum hull is 0.3.0, on macOS and for hull on Linux. It is the
  first release that boots `ghcr.io/brig-sh/boot-assets` through the
  `/init` that its bundles carry. hull 0.2.0 boots
  `ghcr.io/nofireai/hull-assets`. Before anything is verified, fetched or
  booted, Brig reads `hull --version` and refuses an older release with exit
  `4`, and `brig doctor` fails its `runtime` line. A build from a channel or
  from source after a release counts as that release. A build that names
  no release is not refused. See
  [hull is older than this Brig needs](troubleshooting.md#hull-is-older-than-this-brig-needs).
- The version is not the whole line. A build that names no release can be
  built from a tree before the move. So before it hands hull a bundle that it
  chose, Brig also reads the bundle hull boots from `hull assets show`, and
  refuses a hull in another repository with exit `4`. A
  `BRIG_BOOT_ASSETS_REF` goes to hull as written, and hull's own rules
  decide.
- With no verified digest and `BRIG_BOOT_ASSETS_REF` unset, Brig drops any
  `HULL_BOOT_ASSETS_REF` from the environment that it gives hull.

## Limitations of hull on Linux

Two limits come from hull and urunc, not from Brig. Until they are fixed
there, run a root image.

- hull refuses an image whose `USER` is a name. Its message says that hull on
  Linux takes only a numeric uid and gid, or root, since resolving the name
  would mean reading the image's files. The non-root tags of the community
  images name their user, so they cannot run on hull on Linux, and the shipped
  profiles pin the `:root` tags there.
- A numeric non-root user joins the gateway as that user, and cannot write the
  gateway's socket. The guest boots with no network. hull warns, and Brig
  prints the warning after the boot.

hull is the Linux default when a `hull` is on `PATH`. For an image these limits
refuse, `BRIG_RUNTIME=nerdctl` runs it on nerdctl, which takes a named user.

## Swapping one out

These swaps need no code:

| swap | how |
| --- | --- |
| a different build of the same runtime | `BRIG_RUNTIME_BIN`, or `runtimeBin` in a profile |
| docker in place of nerdctl | docker is already in the PATH search. Brig refuses a `genericBoot` profile on it |
| a different containerd shim | `BRIG_CONTAINERD_RUNTIME`. Any shim that reads the two boot annotations can replace urunc. Brig refuses the runc and crun shims that [containerd](#what-brig-requires-of-each) lists |
| a different hypervisor backend under hull | `BRIG_HYPERVISOR`, or `hypervisor:` in a profile |

The `ISOLATION` row of the envelope names the shim that you set. For a shim
that is not urunc and that Brig cannot place, that row calls the boundary
unknown and does not call it a microVM.

A third runtime in place of hull or nerdctl is a code change. Implement the
`Runtime` interface in `internal/runtime/runtime.go`, and add a case to
`DetectFor`. A runtime must name itself and its isolation, list sandboxes,
read the digest of an image, run a sandbox, exec into it in several ways,
stop it, remove it and show its logs. A replacement for hull is a program
that boots an OCI image as a microVM and can exec into it. Guest homes,
credentials and profiles sit above that interface. They are written once for
both operating systems and do not change.

The rest of what Brig asks of a runtime is in optional interfaces in
`internal/runtime`. Brig checks for each one separately:

- `Exister` and `NetworkInspector`: whether a sandbox exists, and its
  network.
- `RunChecker`: what the backend refuses before a boot, such as a policy it
  cannot enforce. Brig never asks a runtime without it, so it refuses
  nothing there.
- `NetworkChecker`, `NetworkPruner` and `SharedNetworkPruner`: a network
  that went stale, and networks left behind.
- `Publisher`: ports opened on a running sandbox.
- `BootResolver`: the boot assets, fetched before the boot.
- `FeedLimiter` and `FallbackReporter`: a size limit on stdin, and a
  stand-in binary such as docker.

### Shared and Brig-only parts

| shared with | what |
| --- | --- |
| other projects | containerd, nerdctl, urunc, cosign and oras |
| hull | the boot bundle, the on-disk layout it lands in, and the two annotation names. A machine that ran either runtime already has the other one seeded |
| nobody (Brig only) | profiles, the secret store and its provenance records, the credential forwarding rules, the billing denylist, the guest home contract, the image verification policy and `brigd` |

## Building hull from source on macOS

This section is for people who work on hull. To build Brig from source, you
need none of it. Brig holds no entitlement and drives the hull that it finds.

A from-source hull can boot a microVM only when it is signed with an Apple
identity. The helper binaries talk to the hypervisor, and each one needs an
entitlement:

| binary | talks to | entitlement |
| --- | --- | --- |
| `vz-runner` | Virtualization.framework | `com.apple.security.virtualization` |
| `hvi` | Hypervisor.framework | `com.apple.security.hypervisor` |

The identity must be an Apple Development or Developer ID Application
certificate. With an ad-hoc signature (`codesign --sign -`), macOS honors
the entitlement only with AMFI disabled, which needs SIP disabled and a boot
argument. A copy of an entitled binary loses its signature, so sign the
binary again after every build and every copy.

The `make macos` target of hull builds and signs all three binaries when you
give it a `CODESIGN_IDENTITY`. The hull README documents the entitlement
plists. The shipped Brig profiles ask for the `hvi` backend, so a from-source
build needs a signed `hvi` binary and a signed `vz-runner`.

The released hull is signed, notarized and stapled. `brew install --cask brig`
gives you a runtime that boots without these steps.
