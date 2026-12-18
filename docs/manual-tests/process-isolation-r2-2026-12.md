# Process isolation r2, live runs (2026-12)

**Status: passed on 2026-12-18**, on a Mac (macOS 27.0.1, `darwin/arm64`) and
on a Linux host (Ubuntu, kernel 6.8, `linux/amd64`), with the binaries below
and nothing rebuilt for the runs. One case failed in hull, not in brig: a
`process.execHostDir` with a mount below it does not boot under a user
namespace (see [Found](#found)).

This record covers what brig takes from hull r2: hull's init and its idle
mode, the HTTP proxy a macOS process sandbox reaches its gateway through, the
user namespace on Linux, `process.execHost` bound and pinned by hull on both
hosts, and the owner-only gateway directory. The first record,
[process-isolation-macos-2026-12.md](process-isolation-macos-2026-12.md),
covers the workspace, the private directory and the refusals that did not
change.

Paths are written with `<e2e>` for the run's scratch directory. It held the
run's state (`BRIG_STATE_DIR=<e2e>/s`), its gateway directory
(`BRIG_GATEWAY_DIR=<e2e>/gw`, mode 0700), its profiles and policies, and on
the Mac hull's store (`hull --store-dir <e2e>/hs`). The account's own
`~/.brig`, `~/.hull`, its running sandboxes and its `claude-credentials`
keychain item were not touched. The secrets were dummies. The anthropic key
was a string Anthropic answers with 401. Ports are written as `<port>`, the
login name as `<user>`, and the subuid range as `<subuid>` (the first id) and
`<count>`.

## Environment

- brig: the process-isolation r2 branch at `043fbe70`
  (`v0.7.6-0.20261218043841-043fbe7071bd`), built from `git archive` with
  `CGO_ENABLED=0` (`brig`, `brigd`, `brig-broker`) for both hosts. The branch
  head differs from it only in this record and in docs/claims.md.
- hull: `08baf56` (`v0.3.4-0.20261218034030-08baf569a40d`), at
  `/opt/homebrew/var/hull-proc-test/bin/hull` on the Mac, outside the home,
  and a static `linux/amd64` build at `<e2e>/bin/hull` on Linux. Each ran
  through a wrapper that logged the argv of every `hull run`. The "hull run
  brig made" blocks below are that log, with the `--env GIT_*` names cut.

  | host | `capabilities.run` |
  | --- | --- |
  | Mac | `processInit`, `processIdle`, `processIdleExecHost`, `processProxy`, `processShares` |
  | Linux | `processInit`, `processIdle`, `processIdleExecHost`, `processUserns`, `processShares` |

- images, from a registry on another Mac tunnelled to each host:
  `localhost:5055/brig-live-cmd:latest`, whose `darwin/arm64` config has no
  ENTRYPOINT and a CMD that writes a `cmd-marker` file and sleeps;
  `localhost:5055/agent-test:latest`, named by the claude profile and never
  pulled; and `localhost:5055/agent-bash:latest` for Linux.
- claude: 2.1.341, the Mac's own install at
  `$HOME/.local/share/claude/versions/2.1.341`.
- Linux: brig run as root through `sudo` (`SUDO_UID=1000`, one subuid range
  for `<user>`), a containerd of the run's own, and an in-memory Secret
  Service on a session bus of the run's own. The host had 7 network
  namespaces before the runs.

## The gate and the tests

On the Mac, in the branch's worktree at `043fbe70`:

```
$ bash brig-gate.sh <worktree>        # make vet build, go test ./..., GOOS=linux go vet, golangci-lint (darwin, linux)
ok  	github.com/brig-sh/brig/internal/cli	38.976s
ok  	github.com/brig-sh/brig/internal/runtime	73.320s
ok  	github.com/brig-sh/brig/internal/wrap	155.062s
...
0 issues.
0 issues.
BRIG GATE PASS

$ GOWORK=off HOME=<scratch> script/smoke.sh
  ok   --isolation microvm over a running process sandbox exits 7 and says to stop it
  ok   an image CMD never runs in a process sandbox (idle)
  ok   a proxy-capable macOS process run passes --gateway-sock and no --gateway-cidr
  ok   a bound execHost run is --idle --exec-host with no image, under BRIG_VERIFY=require
...
PASS

$ script/check-tests-kept.sh feat/process-isolation
every test present at 63dca9b8 is still here
```

On the Linux host, from `git archive` of the same commit, with go1.26.11 from
the module cache:

```
$ GOWORK=off HOME=$(mktemp -d) go test -count=1 ./internal/runtime/... ./internal/wrap/... ./internal/cli/... ./internal/profile/... ./internal/brigfile/... ./internal/hullstub/...
ok  	github.com/brig-sh/brig/internal/runtime	64.377s
ok  	github.com/brig-sh/brig/internal/wrap	33.209s
ok  	github.com/brig-sh/brig/internal/cli	3.006s
ok  	github.com/brig-sh/brig/internal/profile	0.133s
ok  	github.com/brig-sh/brig/internal/brigfile	0.187s
?   	github.com/brig-sh/brig/internal/hullstub	[no test files]

$ GOWORK=off HOME=$(mktemp -d) script/smoke.sh
...
PASS
```

## macOS, end to end

`brig doctor`:

```
  ok  runtime   hull 0.3.4-0.20261218034030-08baf569a40d at <e2e>/bin/hullw, gateway asked by report, process isolation available (init, idle, proxy)
```

### Idle under hull's init

The profile `e2e-idle`: the `brig-live-cmd` image, `binary: sh`,
`isolation: process`, `network: isolated`, no policy. brig passes `--idle` and
no command, and the instance is hull's init alone:

```
$ brig run -d e2e-idle <e2e>/proj
brig: pulling localhost:5055/brig-live-cmd:latest...
brig: localhost:5055/brig-live-cmd:latest pulled
brig-e2e-idle
exit=0
### the hull run brig made
run --detach --name brig-e2e-idle --isolation process --idle --net none --gateway-sock <gw>/<sock> --pull missing -v <e2e>/s/homes/brig-e2e-idle -v <e2e>/proj --env HOME=<e2e>/s/homes/brig-e2e-idle --env BRIG_PROJECT localhost:5055/brig-live-cmd:latest
$ brig info e2e-idle
ISOLATION    process (hull, a host process under Seatbelt (sandbox-exec), under hull's init, egress through its gateway's HTTP proxy: the process shares the host kernel)
NETWORK      isolated (a gateway of this sandbox's own, reached through its HTTP proxy; a connection that skips the proxy is refused)
hull inspect: init 'hull'  pid 56494  proxyAddr set
### the instance's process tree (pid 56494 and below)
 56494      1 /opt/homebrew/var/hull-proc-test/bin/hull __init --hold-fd 4 --stop-sandbox
### sleep processes of the instance: 0
### the image's CMD would write cmd-marker into the project and HOME; any there?
(find done)
```

A child that a `brig sh` left running in the background exited, and the init
had no child left, zombie or not. `brig stop` was prompt and left no process
of the instance:

```
stop exit=0 in 0.22s
pid 56494 gone
no instance processes
brig: removed e2e-idle and its guest home <e2e>/s/homes/brig-e2e-idle
No instances found
```

### Egress through the proxy, the route, and another isolation

The profile `e2e-net` (the same image) with the policy `e2e-net`:

```yaml
spec:
  egress:
    default: deny
    allow:
      - host: example.com
  routes:
    - name: anthropic
      preset: anthropic-api-key
      credential:
        secretRef: { name: e2e-dummy-anthropic }
```

```
### the hull run brig made
run --detach --name brig-e2e-net --isolation process --idle --net none --gateway-sock <gw>/<sock> --pull missing --allow-loopback-port <port> -v <e2e>/s/homes/brig-e2e-net -v <e2e>/proj --env HOME=<e2e>/s/homes/brig-e2e-net --env ANTHROPIC_API_KEY --env ANTHROPIC_BASE_URL --env BRIG_PROJECT localhost:5055/brig-live-cmd:latest
POLICY       e2e-net (egress default: deny)
### the gateway, in the 0700 BRIG_GATEWAY_DIR
drwx------
srw------- sandbox-brig-e2e-net.api
srwxr-xr-x sandbox-brig-e2e-net.sock
srwxr-xr-x sandbox-brig-e2e-net.sock.qemu
/opt/homebrew/var/hull-proc-test/bin/hull --store-dir <e2e>/hs network-gateway --socket <gw>/... --subnet 198.18.1.0/30 --gateway-ip 198.18.1.1 --api <e2e>/gw/sandbox-brig-e2e-net.api --egress-default deny --egress-allow host=example.com
hull inspect: init 'hull' proxyAddr set
```

From inside, with `brig sh e2e-net`
(curl `-w '%{http_code} connect=%{http_connect}'`):

```
HTTPS_PROXY set (http://127.0.0.1:<port>)  NO_PROXY=127.0.0.1,localhost
ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/brig-e2e-net/r/anthropic
--- through the proxy
allowed host  https://example.com/: 200 connect=200 (exit 0)
denied host   https://www.example.org/: curl: (56) CONNECT tunnel failed, response 403
000 connect=403 (exit 56)
denied host   https://api.github.com/: curl: (56) CONNECT tunnel failed, response 403
000 connect=403 (exit 56)
--- past the proxy
direct        https://example.com/ (--noproxy): curl: (6) Could not resolve host: example.com
000 connect=000 (exit 6)
direct        https://<example.com ip>/ (--noproxy): curl: (7) Failed to connect to <example.com ip> port 443 after 0 ms: Couldn't connect to server
000 connect=000 (exit 7)
nc: connectx to <example.com ip> port 443 (tcp) failed: Operation not permitted
nc exit=1
--- DNS inside
dig (system resolver) exit=10
dig @1.1.1.1 exit=10
dscacheutil printed 0 address lines
--- the route, on the broker's loopback port (NO_PROXY)
session token: HTTP 401
{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"},"request_id":"<id>"}
forged token:  HTTP 401
brig broker: the session token was refused
dummy key in env: 0
```

Seatbelt refuses the socket dig opens. In the claude sandbox below, `dig`
printed:

```
.../bind9/lib/isc/unix/socket.c:5580: bind: Operation not permitted
/usr/bin/dig: isc_socket_bind: unexpected error
```

The broker's audit holds Anthropic's 401 for the session token and its own
for the forged one:

```
level=INFO msg=broker workload=spiffe://brig.local/brig/profile/e2e-net sandbox=brig-e2e-net route=anthropic method=POST path=/v1/messages status=401 dur=234.782916ms
level=INFO msg=broker method=POST status=401 dur=28.833µs check=token
```

With the sandbox running, a run that asks for a microVM exits 7 and changes
nothing:

```
$ brig run --isolation microvm -d e2e-net <e2e>/proj
brig: sandbox brig-e2e-net is running as a process sandbox, and this run asks for a microVM (--isolation microvm); brig does not restart a running sandbox to change its isolation, since that would cut every session using it. Stop it first with `brig stop e2e-net`, and this run then boots it as a microVM
exit=7
pid 56625 still running (not restarted)
hull runs after the refusal: 1
```

`brig stop` took 0.21s. After `brig rm`, no gateway process of the run was
left and `<e2e>/gw` held no socket.

### claude via `process.execHost`

A profile shaped like `claude-code`, with the Mac's claude 2.1.341 as
`process.execHost`, the dummy route (policy `e2e-route`, egress default
deny), and `BRIG_VERIFY=require`. hull reports `processIdleExecHost`, so brig
hands it the binary with `--idle --exec-host`, with no image and no `--pull`.
`brig plan` and `brig info`, text and JSON, say no image boots:

```
### the binary: 2.1.341 (Claude Code), sha256 d8764aa714ef64a5...
$ brig plan e2e-claude <e2e>/proj
IMAGE        none: process.execHost $HOME/.local/share/claude/versions/2.1.341 runs from the host in its place, and nothing is pulled
VERIFY       no image to check; brig pins process.execHost by its sha256 and checks it before every exec
plan json: image {"execHost": "$HOME/.local/share/claude/versions/2.1.341"} verify {"mode": "no-image", "policy": "execHost"}
$ brig run -d e2e-claude <e2e>/proj
brig-e2e-claude
exit=0
### the hull run brig made
run --detach --name brig-e2e-claude --isolation process --idle --net none --gateway-sock <gw>/<sock> --allow-loopback-port <port> -v <e2e>/s/homes/brig-e2e-claude -v <e2e>/proj --env HOME=<e2e>/s/homes/brig-e2e-claude --env IS_SANDBOX --env CLAUDE_CONFIG_DIR --env ANTHROPIC_API_KEY --env ANTHROPIC_BASE_URL --env BRIG_PROJECT --exec-host $HOME/.local/share/claude/versions/2.1.341
info json: image {"execHost": "$HOME/.local/share/claude/versions/2.1.341"} verify {"mode": "no-image", "policy": "execHost"}
### hull inspect: the instance's source
{"hostBinaryDigest": "sha256:d8764aa714ef64a5b11dfc56015586a1c93f9d013444c721a86d9bc8b1fbebcd", "imageDigest": "", "init": "hull", "source": {"path": "$HOME/.local/share/claude/versions/2.1.341", "sha256": "d8764aa714ef64a5b11dfc56015586a1c93f9d013444c721a86d9bc8b1fbebcd", "type": "host"}}
### the instance's processes: the init, idle
56841     1 /opt/homebrew/var/hull-proc-test/bin/hull __init --hold-fd 4 --stop-sandbox
sleep processes: 0
brig ls boot: {"image": {"ref": "localhost:5055/agent-test:latest", "verification": {"mode": "require", "outcome": "no-image"}}, "agentBinary": {"path": "$HOME/.local/share/claude/versions/2.1.341", "sha256": "d8764aa714ef64a5b11dfc56015586a1c93f9d013444c721a86d9bc8b1fbebcd"}}
$ brig sh e2e-claude claude --version
2.1.341 (Claude Code)
$ brig run e2e-claude <e2e>/proj -- -p hello
Invalid API key · Fix external API key
exit=1
### broker audit
level=INFO msg=broker workload=spiffe://brig.local/brig/profile/e2e-claude sandbox=brig-e2e-claude route=anthropic method=POST path=/v1/messages status=401 dur=240.183542ms
stop exit=0 in 0.22s
```

hull's store held one image before the boot and after the `brig rm`, the
`brig-live-cmd` of the runs above. `agent-test` was never pulled:

```
REPOSITORY                    TAG     DIGEST               SIZE     CREATED
localhost:5055/brig-live-cmd  latest  sha256:9409761eeef0  116.0 B  just now
```

The negative ran on a copy of the same binary in `<e2e>/xh`, so the Mac's
install stayed as it was. The first exec ran. Then a different file, claude
2.1.340, was moved over the copy, and both brig and hull refused the next
exec:

```
run --detach --name brig-e2e-claude-x --isolation process --idle --net none --gateway-sock <gw>/<sock> --allow-loopback-port <port> -v <e2e>/s/homes/brig-e2e-claude-x -v <e2e>/proj --env HOME=<e2e>/s/homes/brig-e2e-claude-x --env IS_SANDBOX --env CLAUDE_CONFIG_DIR --env ANTHROPIC_API_KEY --env ANTHROPIC_BASE_URL --env BRIG_PROJECT --exec-host <e2e>/xh/claude
### exec before the change
2.1.341 (Claude Code)
exit=0
### replace xh/claude with claude 2.1.340 (a new file moved over it)
sha256 now 20acc3551e32efeb...
$ brig sh e2e-claude-x claude --version
brig: the agent binary <e2e>/xh/claude changed since the sandbox was booted (recorded d8764aa714ef64a5b11dfc56015586a1c93f9d013444c721a86d9bc8b1fbebcd, now 20acc3551e32efebaca0a3baba9902a3215545fe0b50fa692de593b3fb31b91f); `brig stop e2e-claude-x` and run again, which pins it anew
exit=1
$ hull exec brig-e2e-claude-x -- <e2e>/xh/claude --version
error: --exec-host <e2e>/xh/claude changed since the run recorded it (sha256 sha256:20acc3551e32efebaca0a3baba9902a3215545fe0b50fa692de593b3fb31b91f, recorded sha256:d8764aa714ef64a5b11dfc56015586a1c93f9d013444c721a86d9bc8b1fbebcd)
exit=1
```

### Cleanup

```
deleted e2e-dummy-anthropic
dummy gone from keychain
claude-credentials item present (untouched)
no e2e processes
no hull-proc-test processes
e2e files in the real ~/.brig: 0
detached <e2e>/hs
brig-e2e mounts left: 0
removed <e2e>
```

### claude's tmp under `CLAUDE_CODE_TMPDIR`

A second run, later on 2026-12-18, with hull `a39ef03`
(`v0.3.4-0.20261218081754-a39ef030f6cf`), which allows an instance its own
unix sockets under its home and its tmp. brig was the branch with
`CLAUDE_CODE_TMPDIR` set on every exec, and claude was the Mac's 2.1.350. The
setup was the one above: the same scratch directories, the dummy route and a
`claude-code` shaped profile with claude as `process.execHost`. The wrapper
logged `hull exec` as well as `hull run`. `<inst>` is the instance directory
`hull inspect` names, `<e2e>/hs/instances/brig-e2e-claude`.

brig hands `CLAUDE_CODE_TMPDIR` as a bare `--env`, with the instance's tmp as
its value:

```
$ brig sh e2e-claude -c 'printf "CLAUDE_CODE_TMPDIR=%s\nTMPDIR=%s\n" "$CLAUDE_CODE_TMPDIR" "$TMPDIR"'
CLAUDE_CODE_TMPDIR=<inst>/tmp
TMPDIR=<inst>/tmp
### the hull exec of the agent
exec --cwd <e2e>/proj --env HOME=<e2e>/s/homes/brig-e2e-claude --env IS_SANDBOX --env CLAUDE_CONFIG_DIR --env ANTHROPIC_API_KEY --env ANTHROPIC_BASE_URL --env BRIG_PROJECT --env CLAUDE_CODE_TMPDIR brig-e2e-claude -- $HOME/.local/share/claude/versions/2.1.350 -p hello --debug
```

`brig run e2e-claude <e2e>/proj -- -p hello --debug` printed `Invalid API
key`, and the route answered 401. claude's debug log, timestamps cut, has the
socket in the instance's tmp, and one `EPERM`, for `/bin/ps`. Nothing under `/tmp` is named, and
`/tmp/claude-501` and `/tmp/cc-socks`, which the Mac's own sessions use, kept
their mtimes:

```
[INFO] [uds-messaging] Listening: <inst>/tmp/cc-socks/61602.sock
[DEBUG] [uds-messaging] Shutting down
[ERROR] execFileNoThrow spawn failed: EPERM EPERM: operation not permitted, posix_spawn '/bin/ps'
count EPERM lines: 1
Invalid API key · Fix external API key
### what the agent left in the instance tmp
<inst>/tmp/claude-501
<inst>/tmp/cc-socks
### broker audit
route=anthropic method=POST path=/v1/messages status=401
```

`ps` is setuid, and Seatbelt refuses to exec one from any sandboxed process.
`TestLiveProcessClaudeCodeTmpdirIsTheInstanceTmp` checks the same
environment, and binds a socket under it. The cleanup output matched the one
above, and the account's running sandbox stayed up.

## Linux, end to end

`brig doctor` under sudo:

```
  ok  runtime   hull 0.3.4-0.20261218034030-08baf569a40d at <e2e>/bin/hullw, process isolation available (init, idle, user namespaces)
```

### The user namespace, the init, egress and the route

The profile `e2e-cl`: the `agent-bash` image, `isolation: process`,
`network: isolated`, and the policy `e2e-net` above. `brig run` and the
`brig sh` that wrote the agent's files ran under
`strace -f -y -b execve -e trace=chown,fchown,fchownat,lchown,...`, so the
trace holds brig's own calls and stops at each program brig executes.

```
$ sudo brig run -d e2e-cl <e2e>/proj
brig: pulling localhost:5055/agent-bash:latest...
brig: localhost:5055/agent-bash:latest pulled
brig-e2e-cl
exit=0
### the hull run brig made
run --detach --name brig-e2e-cl --isolation process --idle --net shared --pull missing --mem 512 --cpus 1 --hostname e2e-cl-9e83961a --gateway-sock <gw>/<sock> --gateway-cidr <cidr> --snapshotter overlayfs --shared-dir <e2e>/s/homes/brig-e2e-cl:/root --shared-dir <e2e>/proj:/work/proj --env HOME=/root --env ANTHROPIC_API_KEY --env ANTHROPIC_BASE_URL --env SSL_CERT_FILE --env NODE_EXTRA_CA_CERTS --env REQUESTS_CA_BUNDLE --env BRIG_PROJECT localhost:5055/agent-bash:latest
$ sudo brig info e2e-cl
ISOLATION    process (hull, a host process under runc through containerd (seccomp, capability set, no_new_privs, AppArmor where enforced), under hull's init, in a user namespace when the host maps one: the process shares the host kernel; user namespace on)
WORKSPACE    <e2e>/s/homes/brig-e2e-cl (read-write)
NETWORK      isolated (a network of this sandbox's own)
POLICY       e2e-net (egress default: deny)
### hull inspect brig-e2e-cl
init: 'hull'  userns: 'on'  usernsFallback: None  pid: 1446029
### the container's processes, from the host: the init and its children
    PID    PPID USER     COMMAND
1446029 1445993 <subuid>   /dev/.hull-init __init --status /dev/.hull-init-status
### /proc/<init>/uid_map and gid_map
         0     <subuid>      <count>
         0     <subuid>      <count>
### sleep processes on the host: 0
```

From inside, with `brig sh e2e-cl`:

```
id: uid=0(root) gid=0(root) groups=0(root) HOME=/root PWD=/work/proj
uid_map:  0 <subuid> <count>
PID 1: /dev/.hull-init __init --status /dev/.hull-init-status
CapEff:	00000000800004fb NoNewPrivs:	1 Seccomp:	2
wrote /root/written-by-agent
wrote /root/agent-dir/f
wrote the project file
--- orphans: a child whose parent exits is reparented to PID 1 and reaped
orphan pid 138
orphan 138 ppid 1
zombies after it exited: 0
--- egress through the gateway
https://example.com ALLOWED
https://www.example.org DENIED
https://api.github.com DENIED
http://1.1.1.1 DENIED
direct api.anthropic.com DENIED
--- the route with the session token (dummy key upstream)
ANTHROPIC_BASE_URL=https://brig.internal/brig-e2e-cl/r/anthropic
  HTTP/1.1 401 Unauthorized
wget: server returned error: HTTP/1.1 401 Unauthorized
--- a forged token
  HTTP/1.1 401 Unauthorized
wget: server returned error: HTTP/1.1 401 Unauthorized
dummy key in env: 0
```

The gateway carried the policy, and the broker's audit says which 401 is
whose: the upstream's for the session token (`route=anthropic`), the
broker's own for the forged one (`check=token`):

```
<e2e>/bin/hull network-gateway --socket <gw>/<sock> --subnet 198.18.1.0/30 --gateway-ip 198.18.1.1 --api <api> --egress-default deny --egress-allow host=example.com --divert 198.18.1.1:443=<e2e>/s/host/broker/divert/<id>.sock --host brig.internal=198.1...
level=INFO msg=broker workload=spiffe://brig.local/brig/profile/e2e-cl sandbox=brig-e2e-cl route=anthropic method=POST path=/v1/messages status=401 dur=201.370089ms arrived=brig-e2e-cl
level=INFO msg=broker method=POST status=401 dur=11.008µs check=token arrived=brig-e2e-cl
```

On the host, what the agent wrote is `SUDO_UID`'s, through hull's id-mapped
shares. Brig's only chown calls were at the boot, on the workspace directory
it made and its `.brig-workspace` marker. The exec that wrote the files made
none:

```
### host ownership (SUDO_UID=1000)
1000:1000 drwxr-xr-x <e2e>/s/homes/brig-e2e-cl
1000:1000 -rw-r--r-- <e2e>/s/homes/brig-e2e-cl/written-by-agent
1000:1000 drwxr-xr-x <e2e>/s/homes/brig-e2e-cl/agent-dir
1000:1000 -rw-r--r-- <e2e>/s/homes/brig-e2e-cl/agent-dir/f
1000:1000 -rw-r--r-- <e2e>/proj/written-by-agent-in-project
### chown-family syscalls brig made: the boot, then the exec that wrote the files
brig     fchownat(7<<e2e>/s/homes/brig-e2e-cl>, "", 1000, 1000, AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH) = 0
brig     fchown(7<<e2e>/s/homes/brig-e2e-cl/.brig-workspace>, 1000, 1000) = 0
chown-family calls: 2 (by brig: 2)
chown-family calls: 0 (by brig: 0)
```

`brig stop` was prompt, and `brig rm` left nothing of the run:

```
netns during=8
stop exit=0 in 0.22s
init gone
brig: removed e2e-cl and its guest home <e2e>/s/homes/brig-e2e-cl
rm exit=0
No instances found
containers=0 tasks=0
after rm: netns=7 (baseline 7)
(no broker, gateway or init above = clean)
no gateway sockets in <e2e>/gw
mounts under the e2e dir: 0
```

### `process.execHost` on Linux

A static test binary, `e2e-agent`, in `/brig-e2e-exechost`, a root-owned 0755
directory outside the refused roots. It prints who it runs as and writes a
file in `HOME`. The directory also held `sibling.txt` and an empty `sub/`,
with a tmpfs holding a `marker` file mounted on `sub/` for the bound run. The
profile `e2e-exec` (`network: offline`) names the binary alone:

```yaml
process:
  execHost: /brig-e2e-exechost/e2e-agent
```

hull binds the file alone, read-only, `nosuid` and `nodev`, at its real path,
and pins its sha256:

```
### the hull run brig made
run --detach --name brig-e2e-exec --isolation process --idle --net none --pull missing --mem 512 --cpus 1 --hostname e2e-exec-ffb5cbc0 --snapshotter overlayfs --shared-dir <e2e>/s/homes/brig-e2e-exec:/root --shared-dir <e2e>/proj:/work/proj --exec-host /brig-e2e-exechost/e2e-agent --env HOME=/root --env BRIG_PROJECT localhost:5055/agent-bash:latest
hull inspect: {"hostBinaryDigest": "sha256:21a0a7f3e37d9adee6ed7613e159328bb8c17a9b19989b81052fbd41adeadd1d", "init": "hull", "source": {"path": "/brig-e2e-exechost/e2e-agent", "sha256": "21a0a7f3e37d9adee6ed7613e159328bb8c17a9b19989b81052fbd41adeadd1d", "type": "host"}, "userns": "on"}
host sha256 of the binary: 21a0a7f3e37d9adee6ed7613e159328bb8c17a9b19989b81052fbd41adeadd1d
### inside
PID 1: /dev/.hull-init __init --status /dev/.hull-init-status
ls /brig-e2e-exechost:
drwxr-xr-x    2 root     root          4096 Dec 18 04:43 .
drwxr-xr-x    1 root     root          4096 Dec 18 04:43 ..
-rwxr-xr-x    1 nobody   nobody     2565210 Dec 18 04:43 e2e-agent
/brig-e2e-exechost/e2e-agent ro,nosuid,nodev,relatime,idmapped
$ sudo brig run e2e-exec <e2e>/proj -- hello
e2e-agent /brig-e2e-exechost/e2e-agent: uid=0 gid=0 HOME=/root args=["hello"]
uid_map: 0 <subuid> <count>
wrote /root/written-by-e2e-agent
exit=0
1000:1000 <e2e>/s/homes/brig-e2e-exec/written-by-e2e-agent
```

The sandbox sees no `sibling.txt` and no `sub/`. Then a copy of the binary
with one byte appended was moved over it on the host, and both brig and hull
refused the next exec:

```
host sha256 now: 9f07a6c5c3ebdc0e572462c9ec1d074aef5d4736f9dbedf97bd20c0f9b91521a
$ sudo brig run e2e-exec <e2e>/proj -- hello
brig: the agent binary /brig-e2e-exechost/e2e-agent changed since the sandbox was booted (recorded 21a0a7f3e37d9adee6ed7613e159328bb8c17a9b19989b81052fbd41adeadd1d, now 9f07a6c5c3ebdc0e572462c9ec1d074aef5d4736f9dbedf97bd20c0f9b91521a); `brig stop e2e-exec` and run again, which pins it anew
exit=1
$ sudo hull exec brig-e2e-exec -- /brig-e2e-exechost/e2e-agent direct
error: instance brig-e2e-exec: --exec-host /brig-e2e-exechost/e2e-agent changed since the run recorded it (sha256 sha256:9f07a6c5c3ebdc0e572462c9ec1d074aef5d4736f9dbedf97bd20c0f9b91521a, recorded sha256:21a0a7f3e37d9adee6ed7613e159328bb8c17a9b19989b81052fbd41adeadd1d)
exit=1
stop exit=0 in 0.09s
No instances found
containers=0 tasks=0
```

With `process.execHostDir: /brig-e2e-exechost` and nothing mounted below it,
brig adds `--exec-host-dir`, and hull binds the directory read-only, `nosuid`
and `nodev`:

```
run --detach --name brig-e2e-execd --isolation process --idle --net none --pull missing --mem 512 --cpus 1 --hostname e2e-execd-af90351b --snapshotter overlayfs --shared-dir <e2e>/s/homes/brig-e2e-execd:/root --shared-dir <e2e>/proj:/work/proj --exec-host /brig-e2e-exechost/e2e-agent --exec-host-dir /brig-e2e-exechost --env HOME=/root --env BRIG_PROJECT localhost:5055/agent-bash:latest
### inside
-rwxr-xr-x    1 nobody   nobody     2565210 Dec 18 04:43 e2e-agent
-rw-r--r--    1 nobody   nobody           8 Dec 18 04:43 sibling.txt
drwxr-xr-x    2 nobody   nobody        4096 Dec 18 04:43 sub
/brig-e2e-exechost ro,nosuid,nodev,relatime,idmapped
touch: /brig-e2e-exechost/x: Read-only file system
$ sudo brig run e2e-execd <e2e>/proj -- hello-dir
e2e-agent /brig-e2e-exechost/e2e-agent: uid=0 gid=0 HOME=/root args=["hello-dir"]
uid_map: 0 <subuid> <count>
wrote /root/written-by-e2e-agent
exit=0
```

### Cleanup

```
deleted e2e-dummy-anthropic
containers=0 tasks=0
no gateway sockets in <e2e>/gw
no e2e daemons left
removed /brig-e2e-exechost
removed <e2e>
netns=7 (baseline 7)
(no hull/brig processes above)
```

## Found

With a mount below the `process.execHostDir` directory, hull 08baf56 does not
boot the sandbox under a user namespace. brig hands it the same argv as
above, and runc fails the id-mapped bind:

```
brig: could not start the sandbox: <e2e>/bin/hullw run: exit status 1
  error: create the task of brig-e2e-execd: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: failed to fulfil mount request: open_tree(OPEN_TREE_CLONE) /brig-e2e-exechost: invalid argument
```

The mount was a tmpfs that root mounted on the host, in the host's mount
namespace. `mount --bind` of the directory on the host worked, without the
tmpfs. `hull run` asked directly, with no brig, fails the same way. With
`hull run --userns off`, the sandbox boots and sees `sub/` empty:

```
brig: the sandbox runs without a user namespace: --userns off
brig-e2e-execd
e2e-agent sibling.txt sub
sub/: []
/brig-e2e-exechost ro,nosuid,nodev,relatime
```

So the failure is in hull's id-mapped bind of a directory with mounts below
it. Most probably the kernel refuses a non-recursive `open_tree` clone of a
tree whose child mounts are locked where runc opens it. The run fails closed:
nothing boots, and nothing is left behind. A directory with no mount below
it, and a binary bound alone, boot as recorded above.
