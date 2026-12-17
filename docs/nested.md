# Running brig inside brig

A nested sandbox is a sandbox that can run brig inside it. Its guest gets a
virtual CPU with the host's virtualization extensions, so the guest has a
`/dev/kvm` of its own and the brig inside it boots sandboxes on it.

A profile asks for one with `nested: true`, and that field is the only
switch. Every run of that profile is nested, and a run of any other profile
is not.

Inside that sandbox, `brig run claude` works as it does on the host.

## Ask for one

Copy the agent under a name of your own, set `nested: true` in the copy,
and run the copy:

```bash
brig agent new claude-nested --from claude
```

Brig writes `claude-nested.yaml` into the profile directory,
`~/.config/brig` by default. `brig agent edit claude-nested` opens it. Add
the line:

```yaml
nested: true
```

Then run it:

```bash
brig run claude-nested
```

The copy keeps the `nestedImage` of the agent it came from, so
`claude-nested` boots `localhost:5055/brig/claude-code-nested:root`.
`brig agent ls` lists it with the other agents, and `claude-nested@work` is
a session of it like any other.

A session label is a name. `claude@nested` is a session of `claude` like
`claude@refactor`, with a guest home and a sandbox of its own, and it is
not nested.

`brig info` and `brig plan` print a `NESTED` row under `ISOLATION`, with the
backend and the source of the request. Their JSON carries a `nested`
object, with `backend` and `source`. When the backend is not the one the run
asked for, the row ends with the reason and the object carries it as
`reason`. A run that is not nested has neither.

```text
NESTED     yes, on vz with nested virtualization (from the profile's nested: true); on vz: this hvi cannot nest (...)
```

## What changes

| Item | A nested run |
| --- | --- |
| Backend | the run's own: `hvi` by default, or `vz` on macOS when the `hvi` cannot nest. hull gets `--nested-virt` |
| Network | the posture the run names, as for any other sandbox |
| Image | `--image`, then `BRIG_NESTED_IMAGE`, then the profile's `nestedImage`, then the image of an ordinary run |
| Memory | at least 6144 MiB, unless `--mem` or `BRIG_MEM` names a value. The profile's `mem` counts when it is higher |
| vCPUs | at least 4, unless `--cpus` or `BRIG_CPUS` names a value. The profile's `cpus` counts when it is higher |

The floor covers the profile's own `mem` and `cpus`, because a copy made
with `brig agent new --from` carries the values of the agent's ordinary
runs, and `claude` has 4096 MiB.

A nested run boots on the backend an ordinary run of it would boot on. The
built-in `claude` asks for `hvi`.

| Host | Backends that nest | Default |
| --- | --- | --- |
| macOS | `hvi`, `vz` | `hvi` when the `hvi` can nest, else `vz` |
| Linux | `hvi` | `hvi` |

On macOS Brig asks the `hvi` that hull boots, the one beside `hull` or else
the one on `PATH`, with `hvi caps --json`. It asks once per run, and only
for a nested run that would boot on `hvi`. When `nestedVirt.supported` is
not true, the run boots on `vz`, and the `NESTED` row says why. An `hvi`
built before `--nested-virt` has no `caps`, and cannot nest.
`BRIG_HYPERVISOR=vz` boots on `vz` without asking. `BRIG_HYPERVISOR=hvi` on
an `hvi` that cannot nest refuses the run, and names the two fixes: an `hvi`
with nested virtualization, or `BRIG_HYPERVISOR=vz`.

A `BRIG_HYPERVISOR`, or a profile `hypervisor`, that names a backend that
cannot nest refuses the run: `qemu` on macOS, and on Linux every monitor but
`hvi`. Brig does not boot `cloud-hypervisor` nested yet, so
`BRIG_HYPERVISOR=cloud-hypervisor` on a nested run is refused, and the
refusal says so.

The guest root keeps its default. The runtime inside the guest keeps its own
state on a disk image of its own.

The built-in `claude` names `localhost:5055/brig/claude-code-nested:root` as
its `nestedImage`, which a nested copy of it boots. That image is built locally and served by a local registry. It
carries no signature of Brig's, so Brig treats it as a third party's image:
the default `BRIG_VERIFY=warn` warns and boots it, and `BRIG_VERIFY=require`
refuses it. Brig publishes no nested image yet, so this name is a local one,
and the published name will replace it. Until then, `BRIG_NESTED_IMAGE` or a
profile's `nestedImage` names another.

## Requirements

| Host | Needs |
| --- | --- |
| macOS | macOS 15 or later on an Apple M3 or later, and hull with `--nested-virt`. `hvi` needs an `hvi` with `caps` that says `supported`; `vz` needs nothing more |
| Linux | hull on `hvi`, and KVM with nested virtualization on |

On Linux, KVM's module parameter says whether it is on:

```bash
cat /sys/module/kvm_amd/parameters/nested    # or kvm_intel
sudo modprobe -r kvm_amd && sudo modprobe kvm_amd nested=1
```

A nested run on Linux needs hull. nerdctl has no way to ask for nested
virtualization, and refuses the run. hull takes `--nested-virt` with `hvi`
on x86_64 hosts only. `hvi` passes KVM's supported CPUID to the guest, SVM
or VMX included, so it needs only the nested kernel.

A nested sandbox on Linux is on Brig's network gateway, as any other `hvi`
sandbox is. So it takes every posture: `isolated` by default, `shared` and
`offline`. A policy, a published port, a route and
`brig.internal` apply as on any other run.

The ordinary x86_64 guest kernel has no KVM. A nested run on Linux boots the
nested-capable kernel and initrd of the runtime bundle, in its
`share/guest-nested`. Brig looks for that directory beside the `share/guest`
that `BRIG_BOOT_ASSETS` names, in the bundle around the `brig` that runs, in
`~/.local/share/brig/data` (or `$XDG_DATA_HOME/brig/data`), and in
`/var/lib/brig/data`. `BRIG_NESTED_BOOT_ASSETS` names another directory. A
host with none refuses the nested run before anything boots. Brig checks the
files against the `SHA256SUMS` beside them, as it checks `share/guest`.

`brig doctor` prints a `nested` line: whether a nested sandbox can run on
this host, and if not, why. On a Mac that can, it also names the backend:
`on hvi`, or `on vz` with the reason the `hvi` cannot nest. The line does
not change the exit status. A nested run on a host that cannot nest is
refused before anything boots, with the same reason. When Brig cannot read
the host, for example an unknown CPU brand, the run proceeds and the backend
decides.
