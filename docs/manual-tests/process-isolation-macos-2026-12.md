# Process isolation, live runs (2026-12)

**Status: passed on 2026-12-12**, on a Mac (macOS 27, `darwin/arm64`) and on a
Linux host (Ubuntu, kernel 6.8, `linux/amd64`), with the binaries below and
nothing rebuilt for the runs.

The design under test: the agent's `HOME` is the workspace, on both hosts.
Brig links nothing into hull's instance home and syncs nothing back. What
must not reach the workspace goes in a directory private to the instance:
`brig-private` under hull's instance tmp on macOS, and the container's
`/dev/shm` on Linux. See [Process isolation](../runtimes.md#process-isolation).

Paths are written with `$HOME` for the home of the account that ran them.
`<e2e>` is a scratch directory under it, which held the run's state
(`BRIG_STATE_DIR=<e2e>/s`), its gateway directory (`BRIG_GATEWAY_DIR=<e2e>/gw`),
its profiles and policies, and hull's store (`hull --store-dir <e2e>/hs`), so
the account's own `~/.brig`, `~/.hull` and running sandboxes were not touched.
The secrets were dummies. The anthropic key was a string Anthropic answers
with 401.

## Environment

- brig: the process-isolation branch, built with `go build ./cmd/brig`
  (`brig`, `brigd`, `brig-broker`) for both hosts, `CGO_ENABLED=0`.
- hull: hull's process-isolation branch, commit `bbbda2b`
  (`v0.3.4-0.20261211181824-bbbda2b890c4`), for both hosts. `brig doctor`
  reads `ok runtime hull 0.3.4-0.20261211181824-bbbda2b890c4 at ..., process
  isolation available`.
- images: `localhost:5055/agent-test:latest`, an index whose `darwin/arm64`
  entry has no ENTRYPOINT and holds `/opt/agent/bin/probe`, and
  `localhost:5055/agent-bash:latest` for Linux, from a registry on the Mac
  tunnelled to each host.
- Linux: brig run as root through `sudo` (`SUDO_UID=1000`), a containerd of
  the run's own, and an in-memory Secret Service on a session bus of the
  run's own.

## The live tests (macOS)

```
PATH=<hull-dir>:$PATH BRIG_LIVE=1 \
  GOWORK=off go test ./internal/wrap -run TestLiveProcess -v -count=1
--- PASS: TestLiveProcessSandboxStaysUpAndReportsProcess
--- PASS: TestLiveProcessSandboxSeesOnlyItsWorkspaceAndTheBrokerRoute
--- PASS: TestLiveProcessSandboxCannotReachAnotherLoopbackPort
--- PASS: TestLiveProcessClaudeCodeProfileRoutesAndKeepsItsStateInTheWorkspace
--- PASS: TestLiveProcessSandboxIsNotRestartedForAnotherIsolation
--- PASS: TestLiveProcessTheAgentsRenamedStateIsTheWorkspaces
--- PASS: TestLiveProcessExecRefusesAChangedAgentBinary
```

From inside the sandbox (`TestLiveProcessSandboxSeesOnlyItsWorkspaceAndTheBrokerRoute`):

```
read-workspace ALLOWED          write-workspace ALLOWED      read-project ALLOWED
read-beside-workspace DENIED    read-other-sandbox-workspace DENIED
read-home-ssh DENIED            read-home DENIED
route http://127.0.0.1:<port>/brig-process-test-live-a/r/anthropic answered 200
route with a forged token answered 401
```

`TestLiveProcessSandboxCannotReachAnotherLoopbackPort`: the broker's port
`ALLOWED`, another loopback port and `localhost` on it `DENIED`, and
`1.1.1.1:443` `DENIED`, which the host reaches.

## macOS, end to end

### A probe sandbox

```
$ brig run --isolation process -d e2e-pt <e2e>/proj
brig-e2e-pt
$ brig ls
REF    SANDBOX     STATE      ISOLATION WORKSPACE
e2e-pt brig-e2e-pt running    process   <e2e>/s/homes/brig-e2e-pt
$ brig info e2e-pt
ISOLATION    process (hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel)
WORKSPACE    <e2e>/s/homes/brig-e2e-pt (read-write, mounted at its own path, which is HOME)
PROJECT      <e2e>/proj (read-write, mounted at <e2e>/proj)
NETWORK      isolated (no IP network: the sandbox reaches only the broker's loopback port)
$ brig sh e2e-pt -c 'echo "HOME=$HOME PWD=$PWD"'
HOME=<e2e>/s/homes/brig-e2e-pt PWD=<e2e>/proj
```

From inside, with `brig sh`:

```
write-project ALLOWED     write-workspace ALLOWED
read-home-ssh DENIED      read-home-documents DENIED   read-home-zshrc DENIED
read-home-dir DENIED      read-real-brig-state DENIED  read-hull-default-store DENIED
write-home-file DENIED    keychain-brig-item DENIED    keychain-list DENIED
egress-1.1.1.1-443-nc DENIED   egress-1.1.1.1-443-curl DENIED   dns-example.com DENIED
```

`brig sh e2e-pt /bin/echo sh-ok` runs the host's `/bin/echo`. After
`brig stop e2e-pt` no process of the instance runs. The boot record still
says `process`, and `brig info e2e-pt` with no flag reads
`ISOLATION    microVM (hull, hvi backend, ...)`: the record chooses nothing
for the next boot. `brig rm` removes the instance and the guest home. The
md5 of the account's own `~/.brig/networks.json` was the same before and
after.

### A route with a dummy key

The probe profile with a policy whose route `anthropic` (preset
`anthropic-api-key`) holds the dummy key:

```
ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/brig-e2e-pt/r/anthropic
token length: 170
env matches: 0                       (the dummy key, in the sandbox's environment)
argv matches (ps inside): 0
--- through the route with the session token
HTTP/1.1 401 Unauthorized            (Anthropic's, with its request-id)
--- forged token
HTTP/1.1 401 Unauthorized            (the broker's)
--- no token
no-token HTTP 401
direct-api.anthropic.com-https DENIED
```

No file in the instance tmp, the state directory, the workspace or the
project holds the dummy key. After `brig rm`, the route's port refuses the
connection.

### A claude-code-shaped run

A profile shaped like `claude-code`, with the host's `claude` (2.1.341) as
`process.execHost`, the dummy route, and one dummy secret delivered as a file
into a `tmpfs` at `/brig/probe` with no hostmount under it:

```
HOME=<e2e>/s/homes/brig-e2e-claude
CLAUDE_CONFIG_DIR=<e2e>/s/homes/brig-e2e-claude/.claude
PROBE_DIR=<e2e>/hs/instances/brig-e2e-claude/tmp/brig-private/brig/probe
TMPDIR=<e2e>/hs/instances/brig-e2e-claude/tmp
```

On the host, the file is in `brig-private`, 0600 in 0700 directories, with
the manifest beside it, and nothing of it is in the workspace:

```
<instance tmp>:               drwx------ brig-private
<instance tmp>/brig-private:  -rw------- .brig-delivered   drwx------ brig
<instance tmp>/brig-private/brig/probe:  -rw------- token
.brig-delivered:  brig/probe
                  brig/probe/token
```

`brig sh e2e-claude claude --version` prints `2.1.341 (Claude Code)`.
`brig run e2e-claude <e2e>/proj -- -p hello` reaches the route, and the broker's
audit logs `route=anthropic ... status=401`; claude prints
`Invalid API key`. claude writes `.claude.json`, `backups`, `plugins` and
`telemetry` under the workspace's `.claude`. After `brig stop` the instance
tmp is empty, and `brig rm` removes the instance.

### Refusals

```
$ brig run --isolation process -d e2e-claude-state <e2e>/proj      # process.execHost: <e2e>/s/tools/agent
brig: process.execHost <e2e>/s/tools/agent: hull opens the binary's directory <e2e>/s/tools for read, and it is, holds or lies under <e2e>/s, brig's own state (the credential broker's keys, the gateways' sockets, every sandbox's home), which a process sandbox must not see; put the binary elsewhere
[exit 1, nothing booted]

$ brig run --isolation process -d e2e-claude-file <e2e>/proj       # the login as a file under .claude
brig: the e2e-claude-file profile delivers secrets.e2e-probe-token as the file .claude/.credentials.json, which is under the tmpfs .claude, which has a hostmount under it. ...
[exit 1, nothing booted, no file in the workspace]

$ brig run --isolation microvm -d e2e-pt <e2e>/proj                 # over the running process sandbox
brig: sandbox brig-e2e-pt is running as a process sandbox, and this run asks for a microVM (--isolation microvm); ...
[exit 7, the same pid before and after]
```

### A boot that fails after hull started it

`BRIG_RUNTIME_BIN` pointed at a wrapper of the same hull that refuses the exec
that makes brig's private directories, so the run fails after the boot:

```
brig: could not make <e2e>/hs/instances/brig-e2e-pf/tmp/brig-private/brig/probe in the process sandbox brig-e2e-pf: exit status 1
[exit 1]
$ hull ps -a
No instances found
```

No instance directory and no process of the instance were left, `boots.json`
held no record of `brig-e2e-pf`, and `brig ls` listed nothing. The next run
through the plain hull booted, and the sandbox read its token.

## Linux, end to end

### A claude-code-shaped run under sudo

```
ISOLATION    process (hull, a host process under runc through containerd (seccomp, capability set, no_new_privs, AppArmor where enforced): the process shares the host kernel)
WORKSPACE    <e2e>/s/homes/brig-e2e-cl (read-write)
NETWORK      isolated (a network of this sandbox's own)
```

Inside: `uid=1000`, `HOME=/root`, `CapEff: 0000000000000000`,
`NoNewPrivs: 1`, `Seccomp: 2`. `/dev/shm` is the container's tmpfs:

```
/dev/shm:            -rw------- 1000 .brig-delivered   drwx------ 1000 brig
/dev/shm/brig:       drwxr-xr-x 1000 ca                drwx------ 1000 probe
/dev/shm/brig/ca:    -rw-r--r-- 1000 brig.pem          -rw-r--r-- 1000 bundle.pem
/dev/shm/brig/probe: -rw------- 1000 token
```

The agent renames `.claude.json` in `CLAUDE_CONFIG_DIR` (`/root/.claude`) and
writes `HOME`. The route with the session token and a forged token both get
401, and `api.anthropic.com` does not resolve. On the host the workspace and
what the agent wrote are uid 1000. After `brig rm` no container, task, network
namespace, gateway or broker of the run is left.

### Root's leftovers in the workspace

A workspace (`--home`) holding a `.claude` and `.claude.json` of root's, as an
earlier microVM run leaves them, a file of root's with a second name outside
the workspace, and a fifo of root's:

```
brig: the workspace <e2e>/wsl holds entries of root's that brig does not give to uid 1000: fifo, linked
brig:   ↳ each has a second name or is not a file, a directory or a link, so the agent cannot write it
brig:   ↳ remove them, or change their owner yourself once you know what they are
```

After the boot the workspace, `.claude` and `.claude.json` are uid 1000, and
`fifo`, `linked` and the file outside it stay root's. The agent writes
`.claude.json` and `HOME`, and is refused `linked`.

### A boot that fails after hull started it

The same wrapper as on macOS:

```
brig: could not make /dev/shm/brig/ca in the process sandbox brig-e2e-cl: exit status 1
[exit 1]
after: netns=9 containers=0 tasks=0            (the baseline)
```

`hull ps -a` lists nothing, `boots.json` holds no record of the sandbox, and
the gateway's `networks.json` and `sandbox-nets.json` are `{}`. No gateway or
broker of the run is left. The next run through the plain hull booted, and
the sandbox read its token.
