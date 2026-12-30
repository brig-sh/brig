# The runtimes Brig drives

Brig boots a sandbox through a runtime: `hull`, on macOS and on Linux.
See [A container runtime or a VMM](non-goals.md#a-container-runtime-or-a-vmm)
for the reason.

`hull` is the runtime. Under hull, `vz`, `hvi` and `qemu` are hypervisor
backends, or backends for short.

| platform | what you adopt |
| --- | --- |
| macOS | Brig and hull |
| Linux | Brig and hull, plus two projects that Brig does not own: containerd and urunc |

On Linux, `install.sh` installs hull, containerd and urunc from the bundle
that [Linux install](install.md#linux) describes. hull has no Linux release
of its own, so that bundle is where hull on Linux comes from. The containerd
in it is an upstream release. Its urunc is built from a branch. See
[What Brig requires of each](#what-brig-requires-of-each).

## What you are installing

The license column comes from the `LICENSE` file of each repository, read on
2026-08-26. Nobody checked the licenses again after that date.

| component | what it does | where it comes from | license |
| --- | --- | --- | --- |
| `brig`, `brigd` | resolves the profile, the guest home and the credentials, then drives the runtime | this repository | Apache-2.0 |
| `hull` | CLI that pulls an OCI image and boots it as a microVM, on Apple Silicon and, through containerd and urunc, on Linux | [brig-sh/hull](https://github.com/brig-sh/hull) | Apache-2.0 |
| `vz-runner` | Swift helper hull launches for its `vz` backend, which is what talks to Virtualization.framework | same repository as hull, installed beside it | Apache-2.0 |
| `hvi` | separate microVM monitor for hull's `hvi` backend, which talks to Hypervisor.framework directly | [brig-sh/hvi-vmm](https://github.com/brig-sh/hvi-vmm), a git submodule of hull, installed beside hull | Apache-2.0 |
| `containerd` | daemon underneath hull on Linux: it holds the image store and hands each container to a shim | [containerd/containerd](https://github.com/containerd/containerd) | Apache-2.0 |
| `urunc` | the containerd shim `io.containerd.urunc.v2`, which boots the container as a microVM instead of a process | [urunc-dev/urunc](https://github.com/urunc-dev/urunc), built by the Linux runtime bundle from the `feat/unchanged_containers-exec-fixes` branch | Apache-2.0 |
| `cosign` | verifies the signature on a guest image before it boots. Optional, and verification degrades to a warning without it | [sigstore/cosign](https://github.com/sigstore/cosign) | Apache-2.0 |
| `oras` | pulls the boot bundle on Linux for a `genericBoot` profile. Optional otherwise | [oras-project/oras](https://github.com/oras-project/oras) | Apache-2.0 |
| boot bundle | the kernel, `container-initrd` and the in-guest agent that let Brig exec into an image built as an ordinary container. Published as an OCI artifact at `ghcr.io/brig-sh/boot-assets`, one tag per release and guest platform | [brig-sh/boot-assets](https://github.com/brig-sh/boot-assets), signed with keyless cosign. Fetched by hull on macOS. On Linux the runtime bundle carries its own kernel and initrd, and oras fetches this one only on a host without that bundle | Apache-2.0 for the repository that builds it. The kernel in it is Linux, GPL-2.0 |

The organization that publishes Brig also publishes hull, which also works
as a runtime without Brig, with its own command surface. containerd and
urunc are older than Brig and have many users outside it. hull calls both
the way any other containerd client can.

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
| hull on Linux | the containerd shim `io.containerd.urunc.v2`, which boots the container as a microVM. A networked sandbox boots on the `hvi` monitor | Linux, always. The runtime bundle carries hull | refused | yes. Brig starts a network gateway for each isolated sandbox, as on `hvi` |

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
| hull on `vz` or `qemu` | `cannot enforce` | no probe runs |
| hull on Linux, on `hvi` (its default) | `enforced` | the same probe as hull on `hvi`, for the same gateway: the capability report, or else `network-gateway --help` listing `--egress-default`. A gateway that fails it answers `cannot enforce` or `unknown`, and the refusal names `hull on io.containerd.urunc.v2`. Measured on 2026-11-18 (hull `4bf76a6`, urunc `5c6bc70`, hvi 0.1.0-rc.3): `example.com` and `www.example.com` answered 200, while `github.com` and `one.one.one.one` failed with curl rc 6 and the gateway logged the refused queries. See [the manual test](manual-tests/egress-policy-hull-linux.md) |
| hull on Linux, on another monitor | `cannot enforce` | no probe runs: urunc joins only `hvi` to a network gateway |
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

The same report says which resource budgets a sandbox has enforced, under
`capabilities.budgets`: `tasks`, `disk`, `stdoutBytes` and `wallTime`, each
true or false. No hull prints that section yet, so Brig reports no budget on
hull. A hull whose `version --json` fails, prints something else, or has no
`capabilities.budgets` also reports none, and a key the section leaves out
is a budget the hull does not enforce. `brig info`
names the answer in its `BUDGETS` row.

Two more keys say what a hull can do to a sandbox that is running:
`capabilities.pause.hvi` says `hull pause` and `hull resume` work on an `hvi`
instance, and `capabilities.gateway.cut` says the network gateway takes
`--cut` and serves `/cut`. A missing key and a report without the section
mean the hull does not support it. A hull whose `version --json` fails gives
no answer either way: Brig counts on neither, and a call to pause or cut is
`not confirmed` rather than unsupported.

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
| hull on a backend that the table does not name | `unknown` |

This build of Brig serves the `endpoint` and `host` modes alone. A route in any other
mode is refused on every run path, with exit `7`.

A route that vends is also reached at the link-local address
`169.254.170.2` (see [Transports](broker.md#transports)). On hull on `hvi`
its run also needs a gateway that diverts that address, which needs hull
[v0.1.0](https://github.com/brig-sh/hull/releases/tag/v0.1.0) or later.
Brig asks the gateway before boot, and refuses an older hull with exit `7`.

## Cutting a sandbox's network

Brig on hull can cut one sandbox off its network and restore it, while the
sandbox keeps running. This is the `NetworkCutter` interface of
`internal/runtime`. No `brig` command calls it yet.

The cut is made on the sandbox's own network gateway, so it needs a sandbox
that has one: an [isolated](#run-paths-compared) sandbox, which every sandbox
under a policy is, on `hvi` or on hull on Linux.

| sandbox | answer |
| --- | --- |
| on a gateway of its own | cut and restored on that gateway |
| with no network (`--network offline`) | counts as cut once recorded |
| stopped | recorded, and boots cut |
| on the shared network | refused, `unsupported_shared_network`. The network stays open |
| on `vz`, on `qemu`, or on the CNI bridge of an old sandbox on Linux | refused, `unsupported_backend_no_gateway` |
| on a hull without `capabilities.gateway.cut`, or behind a running gateway from before it | refused, `unsupported_runtime_too_old` |

The gateway keeps the cut in memory. Brig keeps a record of it, one file for
each sandbox, mode 0600, in `host/netcut` under the state directory
(`~/.brig`, or `BRIG_STATE_DIR`). Every later boot of the sandbox starts its
gateway with `--cut`, and boots the guest only when the gateway says the
network is cut. A stop, a restart and a recreate keep the record. `brig rm`
drops it once the sandbox is gone.

Each answer fails closed:

- A cut is confirmed only when the gateway says the network is cut. A restore
  is confirmed only when the gateway says it is not, and the record is gone.
  Anything else is `not confirmed`, and the state is then unknown.
- A record that cannot be read counts as cut.
- A boot with a record is refused when hull does not say it can cut, or when
  the run would put the sandbox on the shared network or on a backend with no
  gateway.
- A hull that does not answer `version --json` is not one that cannot cut, so
  the answer is `not confirmed` and not `unsupported_runtime_too_old`. A cut
  still writes the record and cuts a gateway of the sandbox's own. A restore
  changes nothing.
- hull says `instance not found` of a sandbox it cannot read too, so that
  alone does not make a sandbox stopped. Brig looks for what it holds for the
  name: an address on the shared network, a network of its own, or the record
  of its boot. With one of these, a cut writes the record and is
  `not confirmed`, and `NetworkCut` returns an error. A live gateway of the
  sandbox's own is still cut and read back, unless a shared address is held
  too.
- A restore is not blocked by these when no gateway of the sandbox's own
  answers, because no cut is then in force. It drops the record and is
  confirmed. It stays `not confirmed` when Brig cannot read what it holds.
- A failed boot, or a sandbox removed outside `brig rm`, can leave such a
  trace behind. `brig ls`, `brig rm <ref>` or a successful boot clears the
  record of a boot. A successful boot also ends the doubt that a held address
  or network raises.
- Each cut or restore takes at most 10 seconds. One made while the same
  sandbox is booting waits for the boot's lock, and if that takes too long it
  is not confirmed and records nothing. Make the call again.

The limits:

- A published port keeps its listener on the host.
- Bytes the gateway had already read may still arrive.
- The record follows the state directory. A boot with another
  `BRIG_STATE_DIR` does not see it.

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
hull images --json                      # which old versions are still in the store?
hull rmi <digest>...                    # remove them (hullimages.go)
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
     [--cut]                                              # a sandbox recorded as cut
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

On Linux, hull boots with another `hull run`, from `linuxRunArgs` in
`internal/runtime/hull.go`. It does not ask `hull assets`: oras fetches the
boot bundle. The other commands are the ones above.

```
hull run --detach --name <name>
     --net <shared|none> --pull <missing|always|never> --mem <MB> --cpus <n>
     [--hostname <name>-<hash>]
     [--hypervisor <hvi|cloud-hypervisor|qemu>]       # a generic boot
     [--annotation com.urunc.unikernel.bootKernel=<path>]
     [--annotation com.urunc.unikernel.bootInitrd=<path>]
     [--annotation com.urunc.unikernel.rootfsMode=overlay-block]   # an overlay root
     [--no-boot-assets]                               # an image with its own kernel
     [--gateway-sock <path> --gateway-cidr <cidr>]    # every networked run
     --snapshotter <name>
     [--shared-dir <host>:<guest>[:ro]]...
     [--env <NAME>|<NAME>=<value>]... <image> sleep infinity
```

The container runs `sleep infinity`, because a container exits when its
command exits. The sandbox must outlive the exec that used it.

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
| the `HOME`, `PATH`, `TMPDIR` and `XDG_*` of the guest | the command line, as `--env NAME=value`, because the runtime reads those names for itself |

See [Not in argv](security.md#not-in-argv).

## How Brig finds the runtime

Brig finds the runtime in this order (`internal/runtime/runtime.go`):

1. `BRIG_RUNTIME` names the runtime. The one value it takes is `hull`, and
   Brig refuses any other value by name, with exit `4` on every verb. For
   `nerdctl` the refusal says to unset the variable, and to install the
   current [runtime bundle](install.md#linux) if the bundle set it.
2. `BRIG_RUNTIME_BIN` is the executable to run. Brig takes a path as it
   stands, and looks up a bare name on PATH. If the executable is missing or
   not executable, Brig reports that against the variable before anything
   runs. Brig also refuses an executable that is another runtime: one named
   `nerdctl` or `docker`, or one of another name than `hull` whose
   `--version` names one of them.
3. A `runtimeBin` in a profile does the same thing without a variable in each
   shell. `BRIG_RUNTIME_BIN` wins over it. Brig expands a leading `~`. If the
   path is missing or not executable, Brig reports that against the profile
   that named it. `runtimeBin` does no PATH lookup.
4. Otherwise Brig looks for `hull` on PATH. On a Linux host with none, the
   error names the runtime bundle, which carries one, and `BRIG_RUNTIME_BIN`.

A session stays on the runtime that booted it. Brig records that runtime
with the session. A session recorded on `nerdctl` or `docker`, runtimes that
Brig no longer drives, is refused under hull by a run, `brig sh`,
`brig plan`, `brig stop`, `brig rm <ref>` and `brig rm --target`, with exit
`1`. hull does not see that sandbox, and booting it again would put a second
VM on the same guest home. `brig rm --forget <ref>` forgets the session,
touches no sandbox and keeps its guest home. A sandbox that still runs has
to be removed with nerdctl itself: see
[The nerdctl runtime](migration.md#the-nerdctl-runtime). `brig ls` lists those
sessions as `on nerdctl` or `on docker`. `brig rm --all` keeps them, but it
revokes every session token the credential broker holds, theirs included.

An older release recorded no runtime with a session. On Linux every such
session was booted on nerdctl, the default then. So hull on Linux refuses it
as a session of nerdctl, and its `brig ls` lists it as `on nerdctl`. On
macOS such a session is hull's.

`brig info <ref>` prints the runtime that Brig found, as
`runtime hull (/opt/homebrew/bin/hull)`. `brig doctor` reports the version of
the runtime.

Brig asks the runtime few questions about itself:

| question | command |
| --- | --- |
| where do the boot assets live? They are under the store of hull, and a path compiled into Brig can go out of date | `hull assets dir` |
| which boot bundle does this hull boot? Asked only before Brig hands hull a bundle that Brig chose | the `reference:` line of `hull assets show`, with `HULL_BOOT_ASSETS_REF` removed from its environment |
| which sandboxes exist, and in what state? | `hull ps` |
| which network does a sandbox have? | `hull inspect` |
| is this hull at least the release Brig needs, and can it pin a digest? Asked once per command | `hull --version` |
| does this hull enforce a policy? | `version --json`, and `network-gateway --help` on a hull with no capability report. See [Egress policy answers](#egress-policy-answers) |
| does this hull route `brig.internal`? | `version --json`, and on a hull with no capability report whether `network-gateway --help` lists `--divert`. See [Route mode answers](#route-mode-answers) |
| which resource budgets does this hull enforce? Asked by `brig info` and the envelope of `brig --verbose run` | `version --json`, under `capabilities.budgets`. No report means no budget |

On an old build, Brig refuses a hull release older than the one it needs,
and otherwise drops one feature at a time:

| build | what Brig does |
| --- | --- |
| a hull release older than 0.3.0 | Brig refuses it with exit `4`, before it verifies or fetches anything |
| hull 0.3.0 or later | hull boots a digest reference from its own store, so Brig pins the image that it verified |
| a hull with an unreadable `hull --version` answer | Brig pins the image |
| a hull without `assets dir` | Brig falls back to `~/.hull/assets` |
| a hull without `ps -a` | Brig falls back to the plain listing |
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
- `exec -u root`. Brig uses it to mount a tmpfs inside a running sandbox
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
  who runs Brig may write to the gateway's socket. When the image's user maps
  to another host user, hvi is refused and exits, so the sandbox does not
  boot. On a rootless install that is any image with a non-root `USER`. hull
  warns before the boot. Letting the image's user join is hull's to change.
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

**urunc** must read `com.urunc.unikernel.bootKernel` and
`com.urunc.unikernel.bootInitrd` from the OCI spec of the container, and boot
the image with them. hull takes the same pair on its command line. On every
`genericBoot` run Brig also names the monitor with hull's `--hypervisor`:
`hvi` unless `BRIG_HYPERVISOR` names another monitor urunc runs. So urunc
must know that monitor and find its binary. An overlay root adds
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

**containerd** must run with the urunc shim installed. hull boots every
sandbox through `io.containerd.urunc.v2`, and Brig names no other shim.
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
`/usr/sbin`. Brig reads the snapshotter setting of the runtime bundle:
`CONTAINERD_SNAPSHOTTER`, then the `snapshotter` key of the `nerdctl.toml`
that `NERDCTL_TOML` names, then overlayfs. It passes that snapshotter to hull
with `--snapshotter`. The runtime bundle sets both to overlayfs, and
`CONTAINERD_SNAPSHOTTER=devmapper` turns the overlay off.

Where the host cannot build the overlay, Brig passes no mode, and the runtime
boots its own root, which is virtio-fs under both. It does the same for a
`rootfsType` of `block` or `9pfs`, and for `qemu` on macOS, which does not
take the overlay. `brig doctor` says whether the overlay is
available and, if not, what is missing. `BRIG_ROOTFS_MODE=overlay-block`
insists on the overlay and
refuses the run where it is not available. `BRIG_ROOTFS_MODE=virtiofs` keeps
the runtime's own root.

The `ISOLATION` row names the root that boots, for instance:

```
ISOLATION    microVM (hull, hvi backend, rootfs overlay-block)
ISOLATION    microVM (hull over containerd, io.containerd.urunc.v2, hypervisor hvi, rootfs overlay-block)
```

Writes to the guest root do not survive `brig stop` in either mode. A stopped
sandbox is recreated on the next run. Brig does not checkpoint a sandbox, so
hull's refusal to checkpoint an overlay root does not apply.

### Versions and pins

The source of Brig pins no version of hull, containerd or urunc, and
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

### Old image versions

On macOS, Brig removes the old versions of an image after a newer version
boots. It does this in the background once the sandbox answers. It needs hull
0.3.1 or later, or a build of hull that reports no release.

Brig removes a version only when all of these are true:

- Brig booted it earlier under the same image name, such as
  `ghcr.io/brig-sh/claude-code-stock:root`. `images.json` in the state
  directory holds that list.
- No sandbox refers to it, running or stopped.
- Its last boot was more than an hour ago.
- It is not the latest version that Brig booted under another name.

To keep a version, set `BRIG_IMAGE` to its digest and boot it once. The index
digest and the manifest digest both work.

Each state directory has its own list, and all of them share one hull store. If
you use more than one `BRIG_STATE_DIR`, a version that you keep in one can be
removed by a run in another. Brig pulls it again at its next boot.

The list starts with the first boot of a Brig that keeps it. To clear images
from before that, run `hull prune --all`. It removes every image that no
sandbox uses, including images that you pulled yourself.

To return the freed space to the Mac, run `hull store compact`.

## Limitations of hull on Linux

Two limits come from hull and urunc, not from Brig. Until they are fixed
there, run a root image.

- hull refuses an image whose `USER` is a name. Its message says that hull on
  Linux takes only a numeric uid and gid, or root, since resolving the name
  would mean reading the image's files. The non-root tags of the community
  images name their user, so they cannot run on hull on Linux, and the shipped
  profiles pin the `:root` tags there.
- A numeric non-root user joins the gateway as that user, and cannot write the
  gateway's socket. hvi exits, and a sandbox with a network does not boot.

Build such an image with `USER 0`.

Brig refuses three more runs on hull on Linux, before anything boots:

- A run with a network on a monitor other than `hvi`. urunc joins only `hvi`
  to a network gateway. Unset `BRIG_HYPERVISOR`, or run with
  `--network offline`.
- A run on `firecracker`. Every run shares at least its workspace, and
  firecracker has no shared filesystem.
- A run with `BRIG_CONTAINERD_RUNTIME` set to anything but
  `io.containerd.urunc.v2`. hull boots every sandbox through that shim, so no
  other can be chosen.

## Swapping one out

These swaps need no code:

| swap | how |
| --- | --- |
| a different build of the same runtime | `BRIG_RUNTIME_BIN`, or `runtimeBin` in a profile |
| a different hypervisor backend under hull | `BRIG_HYPERVISOR`, or `hypervisor:` in a profile |

Another runtime in place of hull is a code change. Implement the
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
- `Pauser` and `NetworkCutter`: pause and resume a sandbox, and cut and
  restore its network.
- `BootResolver`: the boot assets, fetched before the boot.
- `ImageRemover`: old versions of an image, removed after a boot.
- `FeedLimiter` and `FallbackReporter`: a size limit on stdin, and a line
  that says the run is not the one the reader set up.

### Shared and Brig-only parts

| shared with | what |
| --- | --- |
| other projects | containerd, urunc, cosign and oras |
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
