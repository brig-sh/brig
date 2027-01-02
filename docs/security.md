# What Brig protects

Brig runs an agent in a microVM. On the host, the agent can reach its guest
home, the credentials you deliver to it, and any project you name on the run
line, or the project of a Brigfile target you approved. No other host
directory is mounted.

A run reads no host credential source. See [Credentials](#credentials).

Network reach has weaker limits. See
[Things brig does not claim](#things-brig-does-not-claim). That section is
also the line between a vulnerability and a known limitation.

[Claims and the tests behind them](claims.md) ties promises here to the tests
that defend them. To report a flaw in a boundary privately, see
[SECURITY.md](../SECURITY.md).

## What the agent can reach

The guest can reach:

- its guest home, read-write
- the project you name on the run line, read-write at `/work/<name>`. For a
  [Brigfile target](#brigfile-targets), the project is the directory that
  holds the Brigfile, or the target's `projectDir` inside it. A target with
  `projectDir: none` has no host project
- the credentials you deliver to it
- the internet, on either `isolated` or `shared` (see
  [Network egress](#network-egress) and [Host services](#host-services))
- a port another sandbox listens on, when both use `shared`, on `hvi` and on
  Linux (see [Sandbox to sandbox](#sandbox-to-sandbox))
- any hostmount volume a profile declares (see [The boundary](#the-boundary))

The guest cannot reach:

- any other host directory
- your keychain
- your SSH agent
- your secret manager, with the keyring store. With a remote store that Brig
  reaches with the machine's identity, only where the guest cannot reach the
  metadata server (see [The secret store](#the-secret-store))
- an environment variable a profile's `deny` list refuses. A `deny` list does
  not cover a `files:` binding (see
  [file delivery](#what-file-delivery-buys-and-what-it-costs)).

The guest gets only the credentials you deliver to it.

Brig Enterprise has one case where the agent can use an identity that you did
not name for the run. On a host that is enrolled with a NOFire AI deployment,
the organization can give the agent your NOFire AI identity for the tools it
lists. No credential reaches the guest for it. See
[The host lease](#the-host-lease).

The host can reach the guest only on a port you publish. See
[Published ports](#published-ports).

The agent changes your real files in the guest home and in the project, not a
copy of them. It can send anything it reads there over the network. It can
use a delivered credential, as any holder can, for as long as it holds it.

### Network posture

| Case | Posture |
| --- | --- |
| New sandbox on `hvi`, or on Linux | `isolated` |
| The graphical `claude-desktop` profile | `shared`, set explicitly in the profile |
| The unpublished `cursor` profile, which leaves its posture unset | `isolated` on `hvi` and on Linux. The backend fallback on `vz` or `qemu` |
| Custom profile without a network choice, on `vz` or `qemu` | `shared`. `brig info` names that fallback |
| Existing sandbox | Its recorded posture |
| Existing sandbox from an older session with no record | The actual posture, inspected from the runtime |

Brig refuses a flagless run if it cannot establish the posture of an existing
sandbox.

`isolated` separates sandbox networks. It does not restrict internet access
or settle whether host services are reachable. See
[Sandbox to sandbox](#sandbox-to-sandbox) for what it guarantees, and
[Network postures](policies.md#network-postures) for overrides and backend
limits.

## The boundary

The sandbox is a microVM on macOS and on Linux.

| Host | How the microVM boots |
| --- | --- |
| macOS | [hull](https://github.com/brig-sh/hull) boots it. Its `hvi` backend uses Hypervisor.framework, and [the `hvi` profiles](profiles.md#the-hvi-profiles) ask for it. Its `vz` backend uses Virtualization.framework, and `claude-desktop` runs on `vz`. `cursor` names no backend and gets `hvi`. `BRIG_HYPERVISOR` overrides the profile. See [Run paths compared](runtimes.md#run-paths-compared). `brew install --cask brig` installs hull |
| Linux | Brig drives `hull`, which hands the container to the urunc shim (`io.containerd.urunc.v2`). The guest gets its own kernel |

A container that shares the host kernel is not the boundary Brig provides.

`--isolation microvm` refuses every run whose `ISOLATION` row is not
`microVM`, with exit `7`. The flag is the only way to state the requirement.
No variable sets it, so none can weaken it. A profile cannot name it yet,
because the profile format has no schema version to name it in.

The `ISOLATION` row of the execution envelope names the boundary this run
resolved. `brig info` prints it and boots nothing. `brig --verbose run`
prints it before the boot:

```
ISOLATION    microVM (hull, hvi backend, rootfs overlay-block)
ISOLATION    microVM (hull, vz backend, rootfs block)
ISOLATION    microVM (hull over containerd, io.containerd.urunc.v2, hypervisor hvi, rootfs overlay-block)
ISOLATION    microVM (hull over containerd, io.containerd.urunc.v2, hypervisor urunc default)
```

The row also names the guest root. See
[The guest root of a generic boot](runtimes.md#the-guest-root-of-a-generic-boot).

Inside Brig, the guest has your guest home mounted as its home, read-write.
Name a project on the run line and that project is a second host directory,
also mounted read-write, at `/work/<name>`.

Each hostmount volume in the profile is one more share. Every hostmount
volume in a shipped profile is inside the guest home, so it exposes nothing
more. A hostmount that your own profile declares outside a tmpfs cover is a
host path the guest can see.

Beyond those, the guest does not have your keychain, your SSH agent, your
secret manager, or any other directory on the host, except that with a
remote secret store reached with the machine's identity, it lacks your secret
manager only where it cannot reach the metadata server. With the keyring
store, the guest cannot fetch a credential for itself, so you must deliver
each credential explicitly. With a remote store reached with the machine's
identity, that holds only where the guest cannot reach the metadata server
(see [The secret store](#the-secret-store)). See
[Credentials](#credentials).

### Published ports

Nothing on the host can open a connection into the sandbox until you publish
a port. To publish a port, use `--publish` on a run. On macOS, `brig network
publish` also opens one on a sandbox that is up, and so does hull on
Linux. `brig network unpublish` closes the port.

**The port binds to loopback by default.** A published port binds to
`127.0.0.1` unless you write an address, so it is reachable from this
machine and not from the network this machine is on. To ask for the wider
binding, write the address, as in `0.0.0.0:8080:80`.

**The execution envelope names the port.** The `PORTS` row lists every port
the sandbox publishes. `brig info` prints it, and `brig --verbose run` prints
it before the boot:

```
NETWORK      isolated (a network of this sandbox's own)
PORTS        127.0.0.1:8080 -> 80
             0.0.0.0:443 -> 443 (reachable from the network this host is on)
```

A publication outlives the run that made it, so the row can list ports this
command line did not ask for. A row with an address other than loopback says
so.

**No egress rule applies to the port.** A policy decides where the guest can
open a connection *to*, not a connection opened *into* the guest. A sandbox
under a strict egress policy is still reachable on a port it publishes.

## Credentials

You choose how the agent gets a login. Log in inside the sandbox, or import
your host login once:

```bash
brig run claude-code               # log in inside the sandbox, or:
brig secret import claude-code     # carry the host login in, once
```

`brig secret import <profile>` puts your host login into Brig's own store.
Every run afterwards reads only [that store](#the-secret-store).

**A run reads no host credential source.** Nothing on the
`brig run`, `sh` or `exec` path reaches a keychain item Brig did not write.
Nothing on that path reaches a credential file outside the guest home, or a
host command that produces one.

Two host reads can happen on a run:

1. Brig runs `git config` once in the directory you invoked it from, for
   `user.name` and `user.email`. The answers give the commit identity that
   Brig forwards into the guest. `BRIG_GIT_IDENTITY=0` stops the read of
   both. `BRIG_GIT_NAME` stops the read of `user.name`, and `BRIG_GIT_EMAIL`
   the read of `user.email`.
2. With `BRIG_GIT_CONFIG=1`, the same `git config` also reads `github.user`.
   If it is empty, Brig reads the `user:` line from the stanza for your git
   host in gh's `hosts.yml`, under `$GH_CONFIG_DIR` or `~/.config/gh`. That
   line names the login that pairs with the forwarded token. The file
   usually holds gh's own OAuth token too. Brig takes only the login.
   `BRIG_GIT_USER` changes the name Brig uses. It does not stop these reads.

A run that needs none of the three keys does not run `git`.

A credential reaches the guest by one of two channels, which the profile
picks for each secret. A third channel, `broker`, keeps the credential on
the host. A policy's [route](policies.md#routes) names the secret, and the
guest gets a session token for the route in its place. Routes work on `hvi`,
and on Linux. A route can also take a credential that
is in no store of yours, placed with the broker while the sandbox runs. See
[Granted credentials](#granted-credentials), which says how that moves the
second promise.

| Channel | What it does |
| --- | --- |
| `files:` | Writes the credential into the guest at the path the agent already reads |
| `env:` | Binds the credential as an environment variable, for a credential whose consumer offers no file interface |
| `broker` | Keeps the credential in `brig-broker`, which adds it to each request the guest sends through the route. The client certificate, private key and CA bundle of a route's `inject.tls` stay there too. The guest gets a session token and the route URL. A `files:` or `env:` binding of the same secret is dropped, and so are `GH_TOKEN` and `GITHUB_TOKEN` on a run with a `github-token` or `github-api` route to GitHub |

`brig info --json` names the channel of each credential as its `source`:
`environment`, `secret`, `file` or `broker`.

For an `env.<name>` binding, Brig reads the named variable from its own
environment, so whatever sets that environment can supply the value.

Brig reads values again on every exec, so the sandbox picks up a rotated
credential without a restart. Nothing is written into the guest home from the
host for this.

Brig applies these rules when it resolves a secret:

- Brig skips a variable that is unset or empty, so it cannot shadow a value
  baked into the image.
- A `scheme://` value read from the environment is refused as an unresolved
  secret-manager reference. A `value:` literal or a value from Brig's own
  secret store skips this check. `BRIG_ALLOW_REFS=1` forwards an ambient
  reference anyway.
- A variable on the profile's `deny` list is refused, with the reason.

`brig info <agent>` reports the guest's environment by name, and never a
value. It fails the same way a run does if a required secret cannot be
resolved. A variable from a secret is annotated, for example
`GH_TOKEN(secret)`. A credential delivered as a file is not in that list.

On a Linux host with no keyring there is no
[secret store](#the-secret-store):

| Profile secrets | Result |
| --- | --- |
| *Optional*, as in `claude-code` | The run boots and the agent asks for a login |
| **Required** | The run fails, because that host has no place to read the secret from |

### What file delivery buys, and what it costs

A credential delivered as a file:

- stays out of `/proc/<pid>/environ`
- is not inherited by processes the agent spawns
- can be rewritten under a running agent, so a rotated secret can reach a
  live session. No environment variable can do that.
- lands on a memory-backed mount and does not reach your disk (see
  [What reaches host disk](#what-reaches-host-disk))

It also has costs:

- **Brig stores and hands over a refresh token.** Without one, Claude Code
  fails to refresh and prompts for a login. So a compromised agent inside
  the sandbox can mint access tokens indefinitely, even after the host's own
  token expires. In exchange, a long session does not break
  every few hours.
- **Brig's copy is less protected than the item it came from.** The host's
  Claude item is ACL-scoped to the application that wrote it, so it raises a
  dialog the first time something else reads it. Brig's copy has the default
  ACL, like every secret in [the secret store](#the-secret-store). The only
  real mitigation is to keep the stored copy low-value, and a refresh token is
  not low-value. When you do not use the copy, delete it:
  `brig secret delete claude-credentials`.
- **The `deny` list covers only environment variables.** A `files:` binding
  bypasses the deny check. A profile can deliver a metered API key inside a
  `settings.json`, and nothing sees it. `deny` exists to catch an
  **accident**: an ambient variable from your shell swept into the guest. A
  file binding needs an explicit stored secret and an explicit binding the
  profile author wrote.
- **The stored copy does not rotate.** A credential renewed on the host does
  not update Brig's copy. A credential *revoked* on the host stays valid in
  Brig's store until you import it again or delete it. Brig warns before boot
  when the stored copy is expired, and names the command that refreshes it.
  Brig cannot see a revocation. The reverse also happens: when Claude Code on
  the host or in the sandbox refreshes its login, the copy Brig holds stops
  working, with no warning. See
  [A spent Claude Code login](secrets.md#a-spent-claude-code-login).

A `0600` file is still readable by anything that runs as the agent's uid
inside the sandbox. File delivery narrows the exposure. It does not make a
boundary. See [What is still exposed](#what-is-still-exposed).

### What reaches host disk

The credential file does not reach host disk while the agent runs with
`CLAUDE_CONFIG_DIR`. That variable points the agent at a `tmpfs` mount at
`/brig/claude`, which is not on the home share. Brig checks that the mount
is `tmpfs` with no swap before it writes anything. `brig stop` removes that
mount with the sandbox, so an in-sandbox login on this profile does not
outlive a stop. The limits are under
[What is still exposed](#what-is-still-exposed).

Eight paths are hostmounted from `~/.claude` in the guest home into
`/brig/claude`. They are on host disk, and they persist across boots:

| Paths | Contents |
| --- | --- |
| `settings.json`, `CLAUDE.md` | Your permission allowlist and your user-level memory, written by hand or by the agent on your instruction |
| `sessions`, `projects`, `history.jsonl` | The conversation |
| `plugins`, `skills` | Plugins and skills. `--skills` copies your own here, so that flag does nothing if a profile leaves either off |
| `.claude.json` | The agent's global state: onboarding, trust and per-project settings |

Anything else under `/brig/claude` is ephemeral, including anything a future
Claude Code version starts to write there. The source of this list is the
`volumes:` block of the `claude-code` profile.

### Not in argv

Forwarded values go into the runtime process's own environment, and only the
variable *name* appears on its command line. So other processes on the host
cannot read a forwarded credential in `ps`.

`HOME`, `PATH`, `TMPDIR` and any `XDG_` variable are the exception. Brig
passes these on the command line as `NAME=value` on every run, because the
runtime reads them for itself. None of these variables carries a
credential, and Brig refuses a stored secret bound to one of these names.

`BRIG_ENV_ARGV=1` puts forwarded values back on the command line, for a
runtime that cannot take a variable by name alone. A value read from the
environment then loses this guarantee. A value from Brig's own secret store
stays off the command line either way. The guest agent logs the argv of
every exec. On some backends that log is a file on host disk, and a value on
the command line stays in it after the exec ends.

### A variable for one command

`brig sh --pass-env NAME` hands one command a variable from Brig's own environment.
It is a second way into the guest, and it is held to what decides the first.
`brig sh --pass-env` refuses a name on the profile's `deny` list, and the command does not run.
It also refuses a name the session sets, a name a route or a brokered secret
keeps on the host, the GitHub token under a route to GitHub, and the variables
that select another AWS or Google identity under a route that vends one.
A line with `--target` refuses `--pass-env`, because the approval of a target lists
the host variables its run reads. [`brig sh`](cli.md#brig-sh) has the whole
list.

The value follows the rule above: it goes to the runtime in its environment,
and only the name is on a command line, unless `BRIG_ENV_ARGV=1` is set.
Anything in the guest that can read the command's environment can read the
value while the command runs. The command starts from a login shell, so a
profile file the agent changed in the guest home runs first, with the value in
its environment, and can keep it.

### What is still exposed

Give the agent a narrow credential. Prefer a fine-grained `GH_TOKEN` scoped
to the repositories you want reachable, over a classic PAT that carries your
whole account.

Anything that runs alongside the agent inside the sandbox can read the
credential, because the sandbox cannot use a credential it cannot see. Brig
limits the blast radius. It does not use a sentinel value or a host-side
proxy (see
[A TLS-terminating host proxy](non-goals.md#a-tls-terminating-host-proxy)).
A [route](policies.md#routes) is the exception. There the sandbox sees a
session token, which works through its route until it expires or the
sandbox is stopped or [revoked](broker.md#revocation). On a run with a
route, the guest also trusts the brig
CA, for `brig.internal` and its subdomains. The CA's name constraint already
allowed subdomains, so the trust boundary does not move. The `aws` route is not such an exception: its
guest holds temporary AWS keys. See [The aws route](#the-aws-route).

A route with a client certificate gives the token the certificate's
identity. The guest never holds the key, but whoever holds the route's
session token can send requests that the upstream sees as the certificate
holder's. Only the route's `request.allow` limits them, so make it as narrow
as the certificate's purpose.

A `github-api` route with `request.allow.graphql` limits the GraphQL
operations the session token can run, and makes the REST API read-only.
With `repos`, it also limits the repository a query starts at and the
repository of each node ID a mutation names: the broker looks up each ID
before it forwards the mutation, and refuses an ID it cannot place in a
listed repository. For a pull request, both its base and its head
repository must be listed. It does not limit what a query or a mutation's
response reads by following edges into other repositories, or an issue that
a closing keyword such as `Fixes other/repo#5` closes on merge. The token's
scope is the limit there. See [GraphQL requests](broker.md#graphql-requests).

On an Anthropic route, `request.body` checks `POST /v1/messages` for the
model, the tool names, `max_tokens` and every string in the body. The string
check skips only a model or a tool name that an allow list of the rule names
exactly. A model that a `*` entry let through is read as text. The broker
rewrites a denied `tool_use` block in the answer to that call. The route
refuses every other call except `GET /v1/models` and `GET /v1/models/{id}`.
The patterns read the path and the query of every call the route serves as
well. With `models` set, a `GET /v1/models/{id}` is refused for a model the
rule does not take. A pattern finds text as it is written, so it does not
stop an agent that encodes the text first. The rewrite guards against the
model asking for a tool. It does not stop a process in the guest from
running that tool itself.

A passthrough route forwards a key that the guest holds. Its `request.allow`
and `request.body` hold only while egress refuses the upstream to the guest.
Otherwise the guest can send the same key to the upstream directly. Brig
refuses a run whose merged egress would let the guest reach the upstream's
host past the broker. It refuses one with no `spec.egress`, one under
`default: allow`, one with an `allow` glob that covers the host, and one with
any `allow` cidr. A pod on a node broker is not a Brig run, so its own
network policy has to refuse the upstream. See [Passthrough
routes](broker.md#passthrough-routes).

The `claude-code` credential stays off host disk only while the agent has
`CLAUDE_CONFIG_DIR`. Brig hands it to every process it starts in the sandbox.
A `claude` started without it, under `sudo -i`, `su -` or `env -i` for
example, writes `.credentials.json` to `~/.claude` in the guest home, which
is on the home share and so on host disk.

The `herdr` profile writes the forwarded environment into the guest. Each
SSH session into a herdr sandbox copies everything it received to
`/run/herdr/env` for herdr panes. That includes the route's session token
and an exported `GH_TOKEN`. The file is on `tmpfs`, mode `0600`, owned by
root, so it does not reach host disk. It holds the values of the latest
connection until the next one or a stop. Only a shell that sshd started
reads it, so `brig sh` keeps the token it was given. A pane that does not
start `bash` has no `CLAUDE_CONFIG_DIR`, and a `claude` started there writes
its credential to the home share as above. See [herdr.md](herdr.md).

On `hvi`, the guest root is itself a share of a directory on the host. If
something on the host renames or replaces the directory under
`/brig/claude` there while the sandbox runs, the guest drops the `tmpfs`. A
credential the agent writes before Brig's next command then lands on host
disk until `brig rm`. Brig's next command mounts the `tmpfs` again.

### The aws route

The `aws` route hands the guest real AWS keys. Every other route keeps its
credential on the host. AWS signs each request with the secret key, so the
broker cannot add a credential on the way out. The route instead answers the
guest's AWS SDK with temporary keys, and the guest calls AWS itself. See
[The aws preset](policies.md#the-aws-preset).

**What the guest holds.** An access key id, a secret access key and a
session token. They work anywhere AWS answers, outside the sandbox too,
until they expire. In role mode they last 30 minutes, or 25 minutes to an
hour with `brig secret import --session-duration`. In self mode they expire
when the credentials of your AWS profile do. In scoped mode they last 30
minutes, or 25 minutes to an hour with `--session-duration`, and never longer
than the credentials of your AWS profile. The broker fetches new keys
before the ones it holds run out. It refuses credentials with no expiry,
such as the long-lived keys of an IAM user.

The broker keeps the keys in memory and writes none of them to the secret
store or to a file. The audit line names the access key id it handed out,
and never the secret key or the session token.

**What the keys can do.** The keys can do what the identity behind them can
do. In role mode that is the role's policy, so give the sandbox a role with
a narrow policy. Session policies from `brig secret import --policy-arns`
narrow it further: the keys get what both the role and those policies
allow. In self mode it is your whole identity in that profile: the
sandbox can do what you can. In scoped mode it is your own identity, limited
to what both your identity and the scope policy in the secret allow. AWS
enforces the policy. It stays in the broker and is never sent to the guest.
Self mode is never a default: `brig secret import` refuses an import that
names no mode, or more than one. Each run and exec prints a line that names
the role and its session policies, says that the sandbox has your own
identity narrowed by a scope policy, or says that it has your own identity.
`brig info` names the same while the sandbox runs.

**Credentials that win over the route.** An AWS SDK reads its environment
and `~/.aws` before the container credential provider. A run with a route
that vends is refused when the profile or `BRIG_FORWARD_ENV` also hands the
guest `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, `AWS_CONFIG_FILE`,
`AWS_SHARED_CREDENTIALS_FILE`, `AWS_WEB_IDENTITY_TOKEN_FILE`,
`AWS_ROLE_ARN`, or an `AWS_CONTAINER_*` variable. A profile or
`BRIG_FORWARD_ENV` that sets `HOME` to anything but the guest home is
refused too, since `HOME` moves `~/.aws` away from the guest home that Brig
checks. It is also refused when
`~/.aws` would be in the guest: a guest home that already holds
`.aws/credentials` or `.aws/config` (for example `--home ~`), or a profile
volume, `files:` binding, onboarding file or host config seed at `.aws`, a
host config seed into the guest home itself, or a seed copied from your own
`~/.aws` or a directory that holds it. Brig checks the guest home when a
sandbox boots on it, or when a run recreates one. A run or `brig sh` that
attaches to a running sandbox is let past an identity in its home only when
the sandbox booted on that same home with this check in force: the identity
appeared after the check passed, as a `.aws/credentials` that
`aws configure` wrote in the guest does. Any other attach is refused as a
boot is, before Brig writes to the home. Brig compares `.aws` as a macOS file
system can: with the case folded, and with a letter that is not ASCII taken
for the ASCII letters it could fold into. The CLI's own cache in
`~/.aws/cli`, which the
`aws` CLI in the guest writes itself, is allowed. Brig does not check the
image: an `AWS_*` variable baked into it wins over the route.

**Self mode.** The keys are the role credentials that the `aws` CLI caches
from your SSO login in `~/.aws/cli/cache`, the same ones your host uses, so
CloudTrail cannot tell the sandbox's calls from yours. They last as long as
the permission set's session, up to 12 hours. Revoking them revokes your own
host session too.

**Scoped mode.** The broker gets the keys with STS `GetScopedCredentials`,
which returns keys of your own session narrowed by the scope policy. A scoped
secret never yields unscoped keys: the broker fetches its keys only with
`aws sts get-scoped-credentials`, always with the policy, and a call that
fails hands out nothing. The guest still holds real AWS keys, and these
limits apply:

- CloudTrail records the sandbox's calls under your own principal. The
  `GetScopedCredentials` event carries the sandbox id as its session
  description. The sandbox's later calls carry only the access key id that
  event returned.
- The keys cannot be revoked alone. Revoking them revokes your host session.
- A scope policy that allows `sts:AssumeRole`, or another call that returns
  credentials, lets the guest take a role and leave the scope.
- A resource policy in the same account does not grant what the scope policy
  leaves out.
- Some services do not accept scoped keys, MemoryDB and CloudSearch among
  them.
- The host needs `aws` 2.41.2 or later, and the profile needs a region. With
  no region the call goes to the STS global endpoint, which refuses it.

**Revocation.** `brig stop` revokes the sandbox's session tokens, so it can
fetch no more keys until its next exec registers it again. `brig broker
revoke` keeps it from the route until `brig broker reinstate`: every later
run and exec of it is refused. See [Revocation](broker.md#revocation). A
revocation for one boot, which a tool that manages the host can send, ends
sooner. See [A revocation for one boot](#a-revocation-for-one-boot).
A secret you import again with another role, mode or scope policy takes
effect at the next fetch: the broker does not serve keys it fetched for the
old secret, and fetches again. Keys already handed out stay valid until
they expire. To cut them off sooner, change the role's policy or revoke its
sessions in AWS.

**The SSO session.** The route keeps working after your SSO login lapses,
for as long as the credentials the `aws` CLI cached from it last, up to 12
hours. When `aws` can get no credentials, a new run is refused with exit
`6`, and a request from a running guest that needs new keys gets a 502. Both
name the fix: `aws sso login --profile <profile>`, run on the host. The
guest keeps the keys it holds until they expire. To cut the route off
sooner, run `aws sso logout` on the host, run `brig broker revoke` on the
sandbox, or revoke the sessions in AWS.

**The session token.** The guest fetches keys with its session token for the
route. Brig mints one on every exec, and it lasts 12 hours. An agent process
older than that cannot fetch keys again. The next exec gets a new token.

**The link to the broker.** The guest fetches keys in plain HTTP from
`169.254.170.2`, and not over TLS at `brig.internal`, because the AWS SDKs
accept no other form there. So the session token of the route and the keys
the broker answers with cross the virtual link between the VM and the host
in clear text. The token is bound to one sandbox, and only the broker
accepts it. The request never leaves the virtual link for a network. The
broker serves only a route that vends on that path, and refuses any other
route before it reads the token. See [Transports](broker.md#transports).

**The link to a broker on a node.** A broker on a Kubernetes node, started
with `--listen`, has no virtual link and no divert socket. A pod reaches it
at `brig.internal` over the pod network, with TLS. That broker refuses this
route, and a `gcp` route whose secret is a gcloud pointer, because both run a
CLI on the host. It serves the other routes, with these limits. See
[Running the broker on a node](broker.md#running-the-broker-on-a-node).

- **The source IP binds a token to its sandbox.** The broker binds each
  request to the sandbox registered with the IP the connection came from.
  The rule holds only where the pod network delivers each pod's own address.
- **The token is the only client credential.** The TLS is server-only. A
  request carries no identity besides its session token and its source IP.
- **A shared source address names no pod.** Pods behind one address, such as
  behind SNAT, cannot be told apart. Neither can a pod with `hostNetwork`,
  which has the node's address. The broker refuses a loopback or link-local
  sandbox address for that reason.
- **A pod IP is reused.** A registration has no lifetime, and the CNI gives
  the IP of a pod that is gone to a new pod. If the shim misses the removal
  of the first pod, the new pod's requests are bound to the old sandbox. A
  token of the old sandbox then works from the new pod while the token
  lives. A registration that carries the pod UID replaces a registration of
  the same address with another UID, and the tokens of the old sandbox stop
  working. That needs a shim that sends the UID.
- **The secret files are readable by the broker's group.** The files of
  `--secret-dir` are mounted with `defaultMode: 0440` or the Secret's
  `fsGroup`. Any process on the node with that group reads every credential
  the broker serves.
- **A renewed credential lives in memory only.** The secret directory is
  read-only, so a credential the broker renews is not written back. A
  restart starts again from the file. A provider that rotates the refresh
  token at renewal can leave the file with one that no longer works, and
  the Secret must then be updated.

**Named, not ambient.** You name the AWS profile when you run
`brig secret import`. The secret holds that pointer and no key. Brig does
not read `~/.aws` or the AWS SSO cache itself. `brig-broker` runs the host's
`aws` CLI, which does, on every fetch. The broker uses the first `aws` on
its own `PATH`. The broker runs `aws` with every `AWS_` variable removed
from its environment, so a variable in your shell, such as `AWS_PROFILE` or
`AWS_ACCESS_KEY_ID`, never decides which identity a sandbox gets. The import
applies the same rule. That also drops `AWS_CONFIG_FILE`, so keep your AWS
configuration in its default place. No package on the run path links the
code that runs `aws`. A run still reads no host credential source. The
broker, a separate process, reads one through `aws`.

### The gcp route

The `gcp` route forwards requests to several Google APIs with one session
token. See [The gcp preset](policies.md#the-gcp-preset).

**What the guest holds.** The guest holds only the session token of the
route. The Google access token stays on the host, and the broker injects it
on the way out. The session token works only through the broker, for this
sandbox. The broker checks each request against the `request.allow` of the
service it names.

**What the route can do.** The reach is the IAM of the identity behind the
access token, narrowed by each service's `request.allow`. With a gcloud
pointer imported with `--impersonate-service-account`, that identity is the
service account, so its IAM roles cap what the sandbox can do. With
`--identity self`, or with a static access token that you store, it is your
own identity: the sandbox can do what you can, and Google's audit logs cannot
tell its calls from yours. Self mode is never a default: `brig secret import`
refuses a `gcloud` import that names neither mode, or both. A static token
expires, usually in an hour, and is not replaced.

**Minted on the host.** For a gcloud pointer, `brig-broker` runs the host's
`gcloud` CLI to mint the access token. It sends the token to Google's
tokeninfo endpoint from the host to learn its expiry. It holds minted
tokens in memory, per sandbox and route, and writes none of them to the
secret store, to a file, to a log or to a command line.
A token lives as long as `gcloud` makes it, about an hour, and the broker
mints a new one when it has less than 2 minutes left. A minted token is sent
only on a route with `services`, to its Google APIs. A pointer on any other
route is refused with `check=credential.gcponly`. See
[Minted tokens](broker.md#minted-tokens).

**Named, not ambient.** You name the gcloud configuration and the service
account when you run `brig secret import`. A self-mode pointer also names
the account of the login, and a token for any other account is refused. In
impersonate mode, a token that tokeninfo does not name as the service account
is refused. The
secret holds that pointer and no token. Brig does not read
`~/.config/gcloud` itself. `brig-broker` runs the host's `gcloud`, which
does, on every mint. The broker uses the first `gcloud` on its own `PATH`.
It runs `gcloud` without `GOOGLE_APPLICATION_CREDENTIALS`,
`CLOUDSDK_CORE_ACCOUNT`, `CLOUDSDK_ACTIVE_CONFIG_NAME` and every
`CLOUDSDK_AUTH_*` variable, so a variable in its environment does not decide
which identity a sandbox gets. The import applies the same rule. Neither
keeps `CLOUDSDK_CONFIG`, so both read the logins under
`$HOME/.config/gcloud`, and the import refuses while `CLOUDSDK_CONFIG` is
set. No package on the run path links the code that runs `gcloud`.

**Identities besides the route's.** A Google login in the guest is an
identity the run did not name. gcloud uses it whenever the guest has not
pointed it at the route's token file, and a Google client library, which
never reads that file, uses it to reach Google directly wherever egress
allows. A run with a gcp route is refused when the profile or
`BRIG_FORWARD_ENV` also hands the guest `GOOGLE_APPLICATION_CREDENTIALS`,
`CLOUDSDK_CONFIG`, `CLOUDSDK_CORE_ACCOUNT`, `CLOUDSDK_ACTIVE_CONFIG_NAME`, a
`CLOUDSDK_AUTH_*` variable or a `GCE_METADATA_*` variable. That includes
`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`: Brig sets it to the route's token file
itself, and from the profile it could name another token. A profile that
sets `HOME` to anything but the guest home is refused too, since `HOME`
moves `.config/gcloud` as `CLOUDSDK_CONFIG` does. It is also refused when a
gcloud identity would be in the guest: a guest home that already holds a
`credentials.db` or `access_tokens.db` with a row in it,
`application_default_credentials.json` or `legacy_credentials` under
`.config/gcloud` (for example `--home ~`), or a `.config/gcloud` that is a
link, or a profile volume, `files:` binding, onboarding file or host config
seed at `.config/gcloud` or `.config`, a host config seed into the guest
home itself, or a seed copied from your own `~/.config/gcloud` or a
directory that holds it. gcloud creates both stores
with no rows whenever it opens them, and an empty store is allowed; a store
Brig cannot read as empty is refused. A gcloud configuration in
`.config/gcloud/configurations`, or the legacy `.config/gcloud/properties`,
that sets an `[auth]` property is refused, since `credential_file_override`
or `impersonate_service_account` there points gcloud at an identity
elsewhere; one Brig cannot read is refused too. Brig reads only `[auth]` and
`[DEFAULT]`: a credential in another section, such as `core/api_key` or the
HMAC keys `storage/gs_xml_access_key_id` and
`storage/gs_xml_secret_access_key`, or in its `CLOUDSDK_` variable, is not
refused. A tmpfs at
`.config/gcloud` or `.config` is allowed: it carries nothing from the host.
Brig compares `.config/gcloud` and `.config` as a macOS file system can:
with the case folded, and with a letter that is not ASCII taken for the
ASCII letters it could fold into.
The rest of `.config/gcloud`, which gcloud in the guest writes itself, is
allowed. Brig checks the guest home when a sandbox boots on it, or when a
run recreates one. A run or `brig sh` that attaches to a running sandbox is
let past an identity in its home only when the sandbox booted on that same
home with this check in force: the identity appeared after the check
passed, as a login that `gcloud auth login` made in the guest does. Any
other attach, such as one to a sandbox that booted before a gcp route was
attached, is refused as a boot is, before Brig writes to the home.

These checks cover what the host hands the guest. A guest that gets another
identity in some other way, such as `gcloud auth login` in the guest, still
reaches the listed services only through the broker, which takes the
session token alone. With `egress: default: deny` and no `allow` for Google's
hosts, it reaches no Google host directly. Brig does not check the image: a
credential baked into it is not refused.

**Revocation.** `brig stop` revokes the sandbox's session tokens, so its
requests get no more Google tokens until its next exec registers it again.
`brig broker revoke` keeps it from the route until `brig broker reinstate`:
every later run and exec of it is refused. See
[Revocation](broker.md#revocation). A revocation for one boot ends sooner.
See [A revocation for one boot](#a-revocation-for-one-boot). A secret you
import again with another configuration, mode or service account takes
effect at the next request.
The guest never holds a Google token, so nothing it holds outlives the
session token. A token the broker has minted stays valid at Google until it
expires. To cut a service account off sooner, remove its roles or the
`serviceAccountTokenCreator` grant in IAM.

**The gcloud login.** The route works while the login of the configuration
works. When `gcloud` can mint no token, a new run is refused with exit `6`,
and a request from a running guest gets a 502. Both name the fix:
`gcloud auth login --configuration <c>`, run on the host, with the
pointer's account named in self mode. An upstream 401 to a minted token
goes back to the guest, with no new mint and no retry. The broker's
`gcloud` runs with the broker's `PATH` and `HOME`, and with no other
variable of your shell, such as `CLOUDSDK_PYTHON`. A `gcloud` that needs one
of them works at import and can fail in the broker.

**Downloads and uploads without the route prefix.** gcloud sends a Cloud
Storage download or upload to `brig.internal` without
`/<sandbox>/r/<route>`: it takes the path of an object's `mediaLink`, of
its own upload paths and of an upload's `Location`, and puts the host of
its endpoint override in front. The broker serves `GET` and `HEAD` under
`/download/storage/v1/`, and `POST` and `PUT` under `/upload/storage/v1/`
and `/resumable/upload/storage/v1/`, on bare `brig.internal`, and no other
path or method without the prefix. Such a request is served only for the
sandbox whose divert socket it arrived on, or, on the address listener, the
sandbox that registered its IP, never one it names, and only on that
sandbox's route with `services`, whose session token it must carry. A
token of another sandbox or another route is refused with a 401, and a
request on the loopback port or the link-local address gets a 404, before
the credential is read. Every other check applies as to the same path with
the prefix, the `storage` service's `request.allow` included, so the path
without the prefix reaches nothing the path with it does not.

The broker passes the `Location` of a resumable upload to the guest as
Cloud Storage sent it. Its `upload_id` authorizes the rest of that one
upload without a credential, so a guest that reaches
`storage.googleapis.com` directly can finish the upload without the broker.
With `egress: default: deny` and no `allow` for Google's hosts, it can send
the upload only through the broker.

**What `request.allow` does not narrow.**

- `request.allow` matches methods and paths, and `*` also matches a `:verb`
  suffix. A service that allows `POST` has to list paths that name their verb
  exactly, such as `/v2/entries:list`. `methods: [GET, POST]` with
  `/v1/projects/*` also allows `POST /v1/projects/x:setIamPolicy`.
- Without `rules`, every method of a `request.allow` applies to every
  path of it. A `storage` list that allows `PUT` for uploads and lists
  `/storage/v1/b/<bucket>/o/*` for reads also allows the object update,
  which can change an object's ACL. With `/storage/v1/b/<bucket>` it also
  allows the bucket update, which can change the bucket's ACLs, lifecycle
  rules and retention. `request.allow.rules` gives each path its own
  methods, so `PUT` can be held to the upload paths. A rule that allows a
  method on a path still allows every call of that method there: only the
  IAM of the credential narrows what one call can change. For example, an
  upload can set the new object's ACL with the `predefinedAcl` query
  parameter.
- The logging read names its project in the JSON body, so only the IAM of the
  credential narrows which project's logs are read.
- The broker does not read request bodies, so a method override in a
  form-encoded body is not refused.
- The broker serves HTTP/1.1 REST APIs. gRPC clients are not supported.
- The broker takes an escaped slash in one place: a Cloud Storage object
  name in the JSON API, `o/dir%2Ffile`, which that API reads as one name.
  Another Google API may read `%2F` as a separator after `request.allow`
  matched it as part of a segment, so the broker refuses it there. A name
  with a `.`, `..` or empty piece, such as `a/../b`, gets a 400. A name
  that ends in `/`, such as a folder placeholder, is a name.
- `request.allow` matches the path only. A rule that limits objects by a
  name prefix does not limit an upload, which names the object in the query
  or the body, a compose, which names its sources in the body, or a
  listing, which returns every name in the bucket.

**Refused outright.** The broker refuses the method-override headers
`X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`, the query
parameters `$httpMethod` and `httpMethod`, and batch requests. Each one
carries a request that `request.allow` does not see.

**The token file.** gcloud reads its access token from a file, so Brig
writes the route's session token to `/brig/gcp/token` and points
`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` at it. It is the token the guest already
has in `BRIG_GCP_TOKEN`, and no Google token. Brig writes it, through stdin,
on every exec. The file is owned by the guest user, or by root when the
guest has no account of that name, mode `0600`, in a directory of root's
outside the guest home, so another user in the guest that is not root
cannot read it. It is on the sandbox's own disk, not on `tmpfs`, until the
next exec replaces it or the sandbox is removed. `brig stop` revokes the
token it holds.

`brig sh --user` is the exception. It changes the guest user of one command
and withholds no credential: that command has `BRIG_GCP_TOKEN`, and every
other variable and token the session binds, in its environment. The file's
mode protects the token from a process that was not given it.

`brig sh --user` keeps the session's `HOME`. A command run as root that way
starts under a login shell that reads the startup files of the profile's
guest user, and the agent can write those files. Whatever the agent put there
then runs as root in the guest.

**Not yet done.** A
`CLOUDSDK_API_ENDPOINT_OVERRIDES_<SERVICE>` for a service the route does not
list is refused on another route's `guest.env`, but not when it comes in
through the variables you forward. Brig's own overrides win for the services
it lists. An override that points elsewhere sends gcloud a session token that
no other host takes. A run does not print which Google identity the sandbox
acts as, as the aws route does. `brig secret import` prints it. Brig does not
set a minted token's lifetime.

### A revocation for one boot

A tool that manages the host, such as the host agent of a deployment, can
revoke a sandbox for one boot of it. The broker refuses the sandbox as it
refuses any revoked one until that boot ends. The boot ends only when Brig
stops or removes the sandbox because you asked: `brig stop`, `brig rm`,
`brig rm --all`, or `brig run --target <name> --recreate`. The first run
after that lifts the revocation. A guest that powers itself off, a stop
that the runtime or a host agent makes, and a restart that Brig makes on
its own do not end the boot, and the revocation stays. Like a kill, a
managed stop or remove, which the Control Room sends to a managed host,
does not end the boot, so a revocation for that boot stays.

The guest home outlives the boot. What the contained guest wrote there
runs again in the next boot, which gets its credentials once the
revocation is lifted. Look through the home before you run the sandbox
again, or remove the sandbox with `brig rm`, which deletes a guest home
that Brig created. See
[A revocation for one boot](broker.md#a-revocation-for-one-boot).

### Granted credentials

A route or an MCP server whose policy sets `credential.grant: required`
names no secret. Its credential is a grant: a value that a process on the
host places with the broker on its control socket, for that one target of
one registered sandbox, while the sandbox runs. See [Granted
credentials](policies.md#granted-credentials) and
[Grants](broker.md#grants).

This moves the second promise. Everywhere else the credentials of a run are
the ones you name, and each is a secret that you put in Brig's store. A
grant is a credential that somebody other than the person at the keyboard
can place. You name the target in a policy. Whoever places the grant chooses
the value, and the requests of that target then act as whoever the value
belongs to. A target takes a grant only when its policy asks for one, so a
run whose policies do not set `credential.grant` is not affected.

**Who can place one.** Any process that reaches the broker's control socket
can place, replace and revoke a grant. The socket is `control.sock`, with
mode `0600`, in a directory that Brig and the broker refuse unless it is
yours and closed to your group and to others. The mode of that file is the
only gate: a process that runs as you, or as root, can connect, and no other
can. The broker does not ask the kernel which process connected, and no call
is signed. The broker cannot tell `brig`, a control plane and any other
program of yours apart, and the audit line of a grant records the sandbox,
the target, the grant id and the expiry, and not who placed it.

So a process that runs as you can do these things to a granted target:

- Place a value of its own choosing. The agent's requests then go upstream
  with that value, under an identity you did not pick.
- Replace or revoke a live grant, which also cuts the requests in flight on
  it.
- Use a live grant without reading it. The same socket mints a session
  token for any route of a registered sandbox, and the route then sends the
  granted value for whoever holds that token. That is true of a route with a
  secret too.

No control call answers with a value, so the socket does not give a grant
back. A registration of other routes under the sandbox's name, such as one
that points the route at another upstream, drops the grants of the sandbox
when the broker takes it. Until they are dropped the broker refuses them to
the requests of the new registration, so the new upstream does not receive a
value that was placed for the earlier one. A registration that the broker
refuses as not valid changes nothing: the registration before it keeps
serving, with its grants. A registration of routes that the broker takes
and then cannot open a socket for is answered with an error: the broker
removes the routes of the sandbox, and the grants of those routes go with
them.

**What a grant is bound to.** A grant is bound to the registration of the
sandbox under its name, and to one route or one MCP server of it. The broker
knows a sandbox by its name and knows no boot of it. A grant placed for a
name applies to the sandbox that is registered under that name, until the
grant is revoked or expires, the sandbox is removed or revoked, or other
routes or servers are registered under the name. Removing the sandbox,
revoking it, or registering other routes or servers under its name drops its
grants, and a broker that stops or restarts holds none. `brig stop`, `brig
rm` and every boot that Brig makes remove the sandbox from the broker first,
so they drop its grants. A request that the broker authorized under one
registration never uses a grant that was placed for another: the broker
refuses it with `check=grant.registration` and sends nothing upstream. That
covers a request the guest holds on its body while other routes or servers
are registered under the name and a grant is placed for them.

These limits follow:

- **The same registration again keeps the grant.** Every `brig sh` and exec
  into a running sandbox registers it again with the same routes, and the
  grant stays. So a guest that something other than Brig restarts, under
  the same name and policy, is served by a grant that was placed for the
  guest before it, until the grant expires or is revoked. Whoever places
  grants should revoke them when the sandbox they meant is gone, and keep
  the expiry short. A grant lasts at most 24 hours.
- **A name is not a boot.** A sandbox with no name of its own is named after
  its profile. Between the moment a control plane decides to place a grant
  and the moment the broker takes it, another sandbox can have registered
  under the name with the same granted target, and the grant is then its
  grant. Give each sandbox a name of its own where that matters.
- **The broker does not check the value.** It refuses an empty value, one
  over 16 KiB, one with a control character or with white space at either
  end, one that is not valid UTF-8, and a JSON document. Whether the value is a credential, whose it is
  and what it allows is up to whoever placed it and the service that issued
  it.

**The guest never holds the value.** The guest gets the session token of the
route, or the MCP token, as it does for a secret. The broker adds the value
on the host and replaces it with `[redacted]` in a response that echoes it.
No profile binding can deliver it, since a binding names a secret of the
store and a grant is in none. A server with a grant never takes a credential
the build supplies: Brig sends no source for it, and the broker refuses a
registration that carries one.

**The value is in memory only.** The value is never written to disk, to the
secret store, to a log, to the audit log, to an error, or to the answer of
any control call. It is never in argv or the environment of any process the
broker starts. `brig broker grant` reads the value from standard input and
from nowhere else: no flag and no environment variable carries it. A target
with a granted credential resolves only from a live grant: with none, the
broker refuses the request with `check=grant.missing`, sends nothing
upstream and does not read the secret store. At its expiry a grant ends as a
revoked one does, with no call: the next request is refused, the requests in
flight on it end, and the upstream connections opened with it are closed. A
revoke answers that the grant is revoked only after the requests in flight
on it have ended and the upstream connections opened with it are closed.

What memory only does not mean:

- A process that can read the broker's memory can read a live grant, as it
  can read the key of a client certificate.
- The broker clears its own copy of the value when the grant has ended and
  the last request that held it is done. It cannot clear the copies the Go
  runtime made on the way, such as the decoded body of the call and the
  header of each upstream request. They stay in the broker's memory until
  that memory is used again.
- Brig does not lock the broker's memory and does not turn off its core
  dumps. A host that swaps, hibernates or dumps the broker's memory can
  write the value to disk.
- Whoever placed the grant holds the value too, and how it got to the
  socket is theirs. A value typed into a shell command, in place of piped
  in, is in that shell's history and in `ps`.

A grant adds no way in from the network. The control socket is a unix socket
on the host, the broker opens no listener for grants, and a broker started
with `--listen` serves routes on its address and no control call. A control
plane on another machine needs an agent of its own on the host, which runs
as you and is then one of the processes above.

## The secret store

`brig secret` is the **only** store a run reads, and the one place where Brig
stores a value. A profile names the secrets it wants under `secrets:`. `brig
secret import` puts a host login in.

Prefer the store to a value you compose into Brig's environment. A value from
the store stays off the command line the host logs, whatever anyone sets
later. An ambient value does not (see [Not in argv](#not-in-argv)).

[Keeping secrets in your keyring](secrets.md) covers how to use the store.
[Secrets and env](profiles.md#secrets-and-env-for-a-credential-brig-resolves-itself)
covers the profile side.

On macOS the backend is the login keychain. Every item is a generic password
under the service `sh.brig.secret`, with the secret's name as the account:

```bash
printf %s "$TOKEN" | brig secret create gh-token
brig secret create deploy-key -f ~/.ssh/id_ed25519
brig secret ls
```

**The value never appears in argv.** A secret is two keychain items. The
key item is written through a pipe, so its key is not on any command line.
The sealed item is written through command arguments, which hold the
ciphertext and the secret's name.

**Each item has the default ACL.** `security` created these items, so
`security` can read them back with no keychain dialog. **Anything that can
run `/usr/bin/security` as you can read them back too.** That is the same
boundary as your own shell, and it is weaker than a per-application ACL.
Brig neither widens nor narrows the default.

**The keychain holds the key in one item and the sealed value in another.**
[Where a value lives](secrets.md#where-a-value-lives) has the layout and the
reason for it. It changes nothing in the threat model. Any process that
runs as you can read Brig's items, so it reads the key and opens the sealed
item. A copy of the keychain file without the login password holds
two encrypted items it cannot open. Keychain Access shows a base64 key and
base64 ciphertext, not the secret.

**`brig secret ls` never decrypts.** It reads attributes only, so a listing
raises no access prompt and shows names and dates but never values. The
read is wider than Brig's own items. The listing has no service filter,
so `ls` reads the attributes of every item in your keychain
*search list*. On a stock Mac that is your login keychain **and the System
keychain**. `security list-keychains` shows yours. Nothing is decrypted and
nothing leaves the process. Names and dates of other applications and of
the system do pass through Brig before it discards them.

**Brig writes only under its own service.** `brig secret` creates, changes
and removes items only under `sh.brig.secret`. `brig login` uses its own
service, `sh.brig.login`; see [The NOFire AI login
token](#the-nofire-ai-login-token). The service name is a label, not an
authenticity check. Another process that runs as you can add an item under
that service, and Brig then reads, updates and deletes that item as its own.
Two checks limit this. `read` reports a value that is not in Brig's
encoding, and `ls` skips a name outside Brig's grammar. So an item Brig did
not write is reported or skipped, and is not presented as yours.

**`brig secret import` reads another application's item and never writes
it.** Claude Code's own item is one example. That read raises a keychain
dialog, because `security` did not create the item. The dialog appears once,
when you run the import. A run never performs that read.

On Linux the store is a Secret Service keyring on your session bus,
gnome-keyring or KWallet (see [Linux](secrets.md#linux)). A host with no
keyring has no store. `brig secret` says which half is missing. It does not
fall back to a file.

**A remote store moves the value off the host, and widens who can read it.**
With `BRIG_SECRET_STORE=gcp-secret-manager`, every secret Brig keeps lives in
Google Cloud Secret Manager, in the project the setting names, and not on the
host's disk (see [A server with no keyring](secrets.md#a-server-with-no-keyring)).
The login token and the host record of Brig Enterprise move with it. Brig
reaches the store as the VM's service account, with a token from the VM's
metadata server that it holds in memory. It sends that token and every
value directly, ignoring the proxy variables, and verifies Google's
certificates against the roots Go loads. On Linux Go reads `SSL_CERT_FILE`
and `SSL_CERT_DIR` for those roots, and the store honours them, so it can be
used with a deployment's own trust store. So whoever can set `SSL_CERT_FILE`
or `SSL_CERT_DIR` in the environment of a Brig process that uses this store
can intercept its calls to Secret Manager, and read every secret and the
access token in transit. Brig does not ask before it trusts them.
Anything that can act as that
service account can read every secret in the store: a process on the host
that can reach the metadata server, another VM or workload that runs as the
same service account, and any principal that the project's IAM lets access
secret versions. The prefix keeps names apart and is not an access boundary.
Reading is not all. Whatever can act as that service account, and any
principal that the project's IAM lets write or delete secrets, can delete the
host record of Brig Enterprise, or replace it with one it made. A run on a
host with no record is a run on a host that is not enrolled: it asks for no
lease and goes under your local policies, and nothing on the host says the
record went. At most, on a host that is also enrolled with another deployment,
the run prints a line that names both. That line says the host is not enrolled,
not that a record was deleted. A replaced record can
pin a signing key of its maker's choosing, so a lease that key signs
verifies, and it can hold another host key or another trust store. The lease
binds a host only against people who cannot act as the VM's service account.
They can delete or replace the login token as well, so a run finds no
sign-in.
An update destroys the older versions of the secret once its new version is
in, so a superseded value does not stay readable. A destroy that fails
does not fail the update: the older version stays readable until the next
update of that secret, and under a role without the destroy permission every
superseded version stays readable. `brig doctor` cannot see that. The setting
names no store but the keyring and this one, and Brig never falls back from
one to the other.

**A guest that reaches the metadata server gets that identity.** A request
from the guest to `metadata.google.internal` (`169.254.169.254`) that
arrived would return the VM's token, and with it every secret in the store,
not only the ones a run is given. Brig makes no claim that its default
network keeps a guest from that address: see [Host services](#host-services),
which names the one control, an egress policy on `hvi` with
`default: deny`. A run does not forward the store's settings into a guest
unless you name one to forward. They hold no credential.

## Writing into the workspace

Brig refuses a symlink in the guest home that it is about to write through.
The run fails before anything is written, and the error names the link and
its target. Remove the link, or point the guest home somewhere else.

The guest home is mounted read-write, so the sandbox chooses its contents.
Brig also writes into it from the host on every invocation, for example the
onboarding seed, the guest git files and the skills that `--skills` copies
in. So the guest home is the one place where the sandbox can influence what
happens on the host.

Brig runs as you and outside the sandbox. A guest can plant a symlink where
Brig writes next, aimed at a host path the guest itself cannot reach, such
as your `~/.ssh` or your shell profile. The microVM boundary does not stop
that write, because the write is on the host side of the boundary.

So every host-side read and write Brig makes inside the guest home goes
through an `os.Root` opened on it. There is no window between the check and
the open in which the guest can swap the file.

| Symlink | On a write | On a read |
| --- | --- | --- |
| Escapes the guest home | Refused | Refused |
| Stays *inside* the guest home | Refused. Brig writes only regular files where a state file belongs | Followed. A `.gitconfig` symlinked to your own dotfiles, inside the guest home, keeps working |
| At the guest home, or on the way to it | Refused before anything is created (see [The path to the guest home](#the-path-to-the-guest-home)) | Refused |

A fifo, socket, device or directory where a regular file belongs is refused
too.

A refusal looks like this:

```console
$ brig run claude
brig: refusing to write /Users/alex/.brig/homes/brig-claude-code/.claude/.claude.json:
it is a symlink to "/Users/alex/.ssh/authorized_keys", and brig writes only
regular files inside the workspace. The workspace is mounted read-write as the
sandbox's home, so that link was put there from inside the sandbox, to have
brig -- which runs as you, on the host -- reach a file the sandbox cannot.
Nothing was written; inspect
/Users/alex/.brig/homes/brig-claude-code/.claude/.claude.json and remove it before
running brig again: a symlink leads out of a directory brig is checking
```

Brig does not create the links it writes through, so a link in the way is
yours or the sandbox's. Do not retry the run with the link in place.

`--home` pointed at a symlink is refused for the same reason, with the same
kind of message, and is fixed by naming the real directory.

### The path to the guest home

Brig also checks the path to the guest home, before it creates anything.
The guest writes as you, so it can swap an entry only inside a directory you
can write. Brig splits the path at the first such directory.

| Part of the path | What Brig does with a link |
| --- | --- |
| Above the split | Follows it. The guest cannot reach these entries, and links such as `/tmp` and `/var` on macOS come from the system or an administrator |
| From the split down | Refuses it |

The guest home is always in the lower part, so a link there is refused
wherever it is. A directory counts as one you can write if your user, any of
your groups or an ACL can write it, or if you own it.

A link above the split whose target passes through a directory you can write
is refused, like any other link the guest can reach. A root-owned `/data`
that points into your home is one example. Name the real directory instead.

<details>
<summary>When Brig runs as root</summary>

The guest's writes are root's too, so ownership tells Brig nothing. Brig
then trusts only the entries of `/`, which it never mounts. The system's own
links there, such as `/tmp` on macOS or `/home` on an ostree system, still
resolve. Below them, a link on the way to the guest home or the project is
refused.

</details>

### Deleting a guest home

`brig rm` deletes a guest home Brig created. It never deletes a guest home
you named with `--home` or `BRIG_WORKSPACE`, wherever that home is.

The tree that `brig rm` deletes is the guest's, so the delete has limits:

- It takes only a direct child of `~/.brig/homes`.
- Nothing it does can resolve outside that directory.
- It removes a symlink as a link and never descends into it, so the target
  of a symlink the guest left stays untouched.

A first run whose boot fails deletes the home it created the same way.

## Mounting a project

Name a project on the run line and Brig mounts it read-write at
`/work/<name>`. The sandbox can replace every component at or below it.

Brig refuses a project path that goes through a symlink. The run fails before
anything is mounted, and the error names the link and its target. Name the
real directory instead:

```console
$ brig run claude ~/lab/monorepo/frontend
brig: refusing to use /Users/alex/lab/monorepo/frontend as this run's
project: it is a symlink to "/Users/alex/escape-target", and the project is
mounted read-write into the sandbox, so brig will not hand a guest a
directory reached through a link. Name the real directory instead: a symlink
leads out of a directory brig is checking
```

For a link further up the path, the error names the component that is a link,
not the directory you typed:

```console
$ brig run claude ~/lab/monorepo/frontend/src
brig: refusing to use /Users/alex/lab/monorepo/frontend/src as this run's
project: /Users/alex/lab/monorepo/frontend on the way to it is a symlink to
"/Users/alex/escape-target", so the sandbox would be handed a directory other
than the one you named. Name the real directory instead: a symlink leads out
of a directory brig is checking
```

A link you made yourself is refused too. Brig cannot tell it from a planted
link.

The project of a [Brigfile target](brigfile.md#the-state-directory) may not
hold Brig's state directory, and may not be inside it. Brig keeps its record
of sessions and their guest homes there, and the guest could change them.
Brig does not check this for a project that you name on the run line of a
profile.

A guest home or a project may hold Brig's gateway directory (`~/.brig`, or
`BRIG_GATEWAY_DIR`), on vz, hvi, qemu or Linux. hull shares a
directory into the microVM over virtio-fs or 9p. A socket file on such a
share has no socket behind it in the guest's kernel, so the guest cannot
connect to a host socket through it. `--home ~` therefore runs on hull.

The `PROJECT` row in the run envelope reports the directory the path resolved
to, not the path as typed. On macOS a project under `/tmp` prints as
`/private/tmp`, the directory the sandbox gets.

### Why a link is refused

The host resolves a share path, outside the microVM, so a planted link
exports the directory it points at.

The risk needs a second sandbox with write access to the path, such as the
sandbox of an earlier run, or one from another session that still runs with
an overlapping project. An agent there replaces a subdirectory with a link
to another place on the host. You later narrow a run to that subdirectory,
and the new sandbox gets the directory the agent chose.

So Brig checks the project path the same way as the path to the guest home
(see [The path to the guest home](#the-path-to-the-guest-home)). The boot
checks again and refuses a path that no longer names the directory it holds.

A hostmount volume source is checked the same way, when the run begins and
again on a restart. A source swapped for a link is refused and is not
exported.

### The handover gap

> [!WARNING]
> The path walk does not close the handover. The share is a string that the
> VMM resolves later, on its own time.

A sandbox from another session that still runs with an overlapping project
can swap a component in that window. One example is `~/monorepo` while this
run names `~/monorepo/frontend`. The guest home has the same gap, and so does
a hostmount volume source. To close the gap, the runtime must accept a
directory handle and not a path.

### What the host runs from the project

Brig mounts the whole project, `.git` included. Git on the host runs
programs that the repository names, so a file the agent writes into `.git`
runs on the host, as you, at your next git command in that directory:

- a hook in `.git/hooks`, for example `post-checkout` at `git checkout .`
- a program that `.git/config` names, for example `core.fsmonitor` at
  `git status` and `git diff`. `core.hooksPath`, `core.pager`, filter, diff
  and merge drivers, and aliases that start with `!` work the same way.

`core.fsmonitor` runs before you have read anything: at the first
`git diff`, or when an editor or a shell prompt runs `git status` in that
directory.

Reading the diff does not catch either one. `.git` is not part of the working
tree, so neither `git diff` nor `git status` shows a new hook or a changed
config. Git's `safe.directory` check does not apply, because you still own
the repository. Your global git config does not help, because the
repository's config overrides it.

Files in the working tree can run on the host later too: CI workflows,
editor task files and package scripts. Those show in the diff, but they run
when a tool runs them, not when you read them.

After a run, before any other git command in the project on the host, do
one of these:

- Read the repository's config and hooks with commands that run nothing:
  `git config --local --list` and `ls -la .git/hooks`.
- Continue from a fresh clone, and leave the directory the agent worked in.

Brig warns when these files change. `brig run`, `sh`, `exec`, `stop` and
`rm` record what the project's `.git/config`, `.git/config.worktree`,
`.git/commondir`, `.git/hooks` and `.git/info` hold. The next of them for
the same sandbox names each file added, changed or removed since:

```console
$ brig stop claude
brig: /Users/alex/code/demo/.git changed while brig-claude-code could write to it
  ↳ git on the host runs these files as you, at your next git command there
  ↳ added .git/hooks/post-checkout
  → read them with commands that run nothing:  git config --local --list; ls -la .git/hooks
                                               ↳ or continue from a fresh clone
```

When stderr is not a terminal, every line starts with `brig:`.

A `.git/commondir` is named on every command that finds one. git then reads
config, hooks and info from the directory it names, which Brig does not look
at.

When `.git/config` sets `core.hooksPath` to a directory inside the project,
Brig looks at that directory too. husky does this with `.husky/_`, and ignores
everything in it, so `git status` does not show a hook changed there either.

The warning is a look between two brig commands, not a guard:

- A foreground run hands the terminal to the agent, so Brig is not there
  when it ends. Nothing is said until the next brig command for that
  sandbox, and a git command you run before that runs whatever is there. A
  recorded run of Brig Enterprise keeps Brig as the parent while it runs, but
  it makes no look when the run ends either.
- It does not stop the write, and the guest can write again after the look.
- It names a change, not who made it. A hook manager or a `git push -u` on
  the host changes the same files.
- `-q` and `--json` hide it, and the next command that prints warnings
  names the change instead.
- Submodules keep their hooks and config under `.git/modules`, which is not
  looked at.
- A file that `.git/config` already includes, with `include.path` or
  `includeIf`, is not looked at unless it is one of the paths above. The
  guest can set `core.fsmonitor` or `core.hooksPath` there without
  `.git/config` changing.
- The first look at a sandbox has nothing to compare against: the first
  command for it, and the first after an upgrade from a Brig that did not
  look. Whatever the guest had planted by then is recorded with no warning.
- A hook that is a symlink is recorded by where it points, not by what that
  file holds. After the first warning, the guest can change the file it
  points to, an ignored one in the working tree for instance, and no second
  warning comes.
- The look hashes the first 8 MiB of a file and 64 MiB in all. A change
  past a file's first 8 MiB that keeps its size is not named. A file reached
  after the 64 MiB is recorded by its mode and size only, so a change that
  keeps both is not named. The look stops after 4096 entries and 32
  levels of directories, and what is past either is not looked at. A look
  that stopped says so in the warning.
- A `.git` that is a file, whose `gitdir:` names a directory inside the
  project (`git init --separate-git-dir`), is watched as the file only. The
  config and hooks in that directory are not looked at.
- A symlinked `.git/hooks`, or a symlinked `core.hooksPath` directory, is
  recorded by where it points. Edits to the directory it points to are not
  seen, whether or not it is inside the project.
- An entry under `.git/hooks` or `.git/info` that Brig cannot read, a
  directory the guest made mode 000 for instance, stops the look with an
  error. Until it is gone, that command names no change at all. A
  `core.hooksPath` that cannot be read does not do this: it is recorded as
  unreadable and the look goes on.
- Reading `core.hooksPath` needs git 2.18 or newer. With an older git, or
  any other git error, the directory is not watched, and nothing says so. A
  `core.hooksPath` set in `.git/config.worktree` is not read. An absolute
  one that reaches the project by another name than the one Brig holds,
  `/private/var` for `/var` on macOS, is not recognized as inside it and is
  not watched.

## Brigfile targets

A [Brigfile](brigfile.md) is in the repository, and so is every profile and
policy file it names. The agent in a sandbox can change all of them. So
reading a Brigfile allows nothing. `brig run --target` boots a target only
when an approval you gave covers the run.

### What a Brigfile can ask for

A target can ask for:

- its project: the directory that holds the Brigfile, or a directory inside
  it that its `projectDir` names, mounted read-write at `/work/<name>`. A
  `projectDir` cannot leave that directory, through `..` or through a
  symlink. A target with `projectDir: none` mounts no host directory as its
  project.
- a profile Brig ships, or a profile the repository wrote, with its image,
  its size and the credential bindings it names
- policies: egress rules, and routes that send requests to an upstream the
  repository names, with a secret from your store that the repository names
- MCP servers, through a preset, with a secret from your store that the
  repository names
- agent plugins, from a GitHub repository that the repository names
- the arguments the agent gets

A profile the repository wrote cannot name a host path, a host program, the
source of a secret, a variable from your environment, the shared network or a
hypervisor. See
[What a repository profile may not set](brigfile.md#what-a-repository-profile-may-not-set).

**A route of a repository policy may take over git only for the host it
sends to.** A prefix under `guest.git.insteadOf` that names another host is
refused, so git that the agent addresses to one host does not go, with the
route's secret, to another.

**A repository policy may not declare a passthrough route.** The broker
would forward the guest's own credential to an upstream that the repository
names. See
[What a repository policy may not set](brigfile.md#what-a-repository-policy-may-not-set).

**A repository policy may not change how a preset sends its secret.** It
names the secret. It may move `github-token` to another host, and the
preset's git rewrites move with it. It may not move a preset that the guest
finds through a variable. See
[What a repository policy may not set](brigfile.md#what-a-repository-policy-may-not-set).

### What reading a Brigfile does

**A file that a Brigfile names must lie inside the project.** A path that is
absolute or climbs out with `..` is refused. A link that leaves the project
is refused, and the file it points to is not loaded. A link that stays inside
the project is accepted.

**`builtin:` takes the profile Brig ships.** It ignores a profile file of the
same name in your profile directory.

**Your attachments and your settings for a profile name do not follow a
name the repository chose.** The policies you attached to a built-in profile
apply to a target on that profile only. A profile the repository wrote gets
none of them, and reads none of the settings you keep for a profile of the
same name.

**Each session of a target has its own sandbox and its own guest home.** Two
checkouts of one repository, and two targets of one checkout, never share
either.

**`brig target ls` and `brig config` write nothing, and `brig init` writes
only the Brigfile.** None of them looks for a runtime, opens your secret
store or starts a sandbox.

### What the approval authorizes

**A run of a target boots only a configuration you approved.** A run with
a stored approval for the same configuration boots. Any other run shows the
plan and asks. With no terminal to ask on, it boots nothing and exits `8`.

**The approval covers what the run may do.**
[What an approval covers](brigfile.md#what-an-approval-covers) lists each
part. A change to any part asks again.

**What boots is what was approved.** The run reads the Brigfile and the
files it names once, and builds both the approval and the boot from that
read. A change to the Brigfile or to a file it names while Brig asks does not
reach the boot.

**Brig reads no value from your secret store before the approval.** Before
it asks, the run lists the names in your store. It reads a value from the
store only after you approve.

**Brig keeps each approval in its state directory, outside the project.** A
project that holds the state directory, or lies inside it, is refused before
Brig asks.

**Only `brig run --target` starts the sandbox of a target.** brigd, and every
other path that boots a sandbox, refuses one.

### Limits of the approval

- **A secret in your store can go to an upstream the repository names.** The
  plan shows each route with its upstream and its secrets, and the approval
  covers each pair. Read those rows before you approve.
- **A route sets variables in the guest, and Brig does not judge what they
  mean.** A route can give the guest a variable that an agent reads as the
  address of a service. The row lists the git URLs that the route takes over
  and the guest variables that it sets. Brig holds the git URLs of a
  repository's route to its upstream. It cannot do the same for a variable.
- **A secret in your store can go to an MCP server preset.** A repository
  policy may declare an MCP server only through a preset, so the secret goes
  only to the preset's fixed address. It may name any secret in your store.
  The plan shows each server with its secret and its tools, and the approval
  covers each. Read those rows before you approve.
- **An image named by a tag can change after you approve.** The approval
  covers the reference, not the bytes. The prompt says so when the image is a
  tag. [Image verification](#guest-images) runs at every boot, as for any
  other run. To fix the bytes, name the image by digest.
- **An approval given with `--approve` is only as safe as the place the
  digest comes from.** If the repository holds the digest, whoever changes the
  repository can change the Brigfile and the digest together. Keep the digest
  outside the repository.
- **The policies of a built-in profile, and the ones you attached to it,
  apply to a target on it.** The plan and the approval include them.
- **An approval does not limit what the agent does once it runs.** The rest
  of this page applies to it, as to a run of a profile.
- **The git identity is not part of the approval.** Brig reads `user.name`
  and `user.email` with `git config` in the directory you run it from, and
  `github.user` when guest git over HTTPS is on, as for any run (see
  [Credentials](#credentials)). In the project of a target, the
  repository's `.git/config` can set them. They reach the guest as the
  commit identity and the user name of the git helper. They do not decide
  which host gets a token.
- **Two Brig processes that write approvals at the same moment can lose
  one.** The next run asks again.

## Guest images

An image is code that runs with your credentials, so Brig checks where it
came from before it boots it. The check is cosign's keyless verification. It
asks whether that workflow, in that repo, built the image. You can run the
same check:

```bash
cosign verify \
  --certificate-identity-regexp \
    '^https://github\.com/brig-sh/community-images/\.github/workflows/build-images\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/brig-sh/claude-code-stock:root
```

The command needs no login. `:root` is a multi-arch index. The
per-architecture tags (`:arm64`, `:amd64`) and the immutable `:<arch>-<sha>`
pins are signed the same way and verify with the same command.

The identity is anchored on the repository and the workflow file. A
signature from anywhere else fails, including one from another workflow in
the same repository.

### Verification modes

`BRIG_VERIFY` sets the mode.

| Mode | Behaviour |
| --- | --- |
| `warn` (the default) | Reports what it found, then boots. It stops for an image under `ghcr.io/brig-sh/` that fails the check or cannot be checked, and for boot assets whose signature fails. The next table lists each case |
| `require` | Refuses anything it cannot positively verify, third-party images included |
| `off` | Skips the check |

A typo in `BRIG_VERIFY` refuses the run and names the three values.

What `warn` does with the answer:

| situation | behaviour |
| --- | --- |
| image under `ghcr.io/brig-sh/`, signature verifies | one line saying so, boots |
| image published by somebody else | warning, boots |
| cosign not installed | warning, boots |
| image under `ghcr.io/brig-sh/`, signature fails | stops and asks `[y/N]`. Refuses when there is no terminal |
| image under `ghcr.io/brig-sh/`, registry cannot be reached or cosign does not answer | stops and asks, as above. See [Digest pinning](#digest-pinning) |
| boot assets, signature fails | refuses, with no question |

Bring-your-own images are a supported way to use Brig, so `warn` boots them.
An image under our registry whose signature does not verify stops the boot,
under `warn` too. An image of ours that Brig cannot check, because the
registry or cosign does not answer, stops it the same way.

`claude-desktop` points at a `ghcr.io/nofireai/` image, and `ubuntu` at
`docker.io/library/ubuntu`. Brig has no signing policy for either registry, so
both warn on every boot until those images move.

If you publish signed images yourself, point `BRIG_VERIFY_REGISTRY`,
`BRIG_VERIFY_IDENTITY` and `BRIG_VERIFY_ISSUER` at your own registry and
workflow.

`brig --json ls` keeps, for each sandbox, the digest it booted, the mode, the
outcome and the trust policy of the check. See [`brig ls`](cli.md#brig-ls).

### Digest pinning

Brig boots the bytes that cosign checked. Before the check, Brig resolves
the tag to the digest the registry serves, verifies that digest and boots
it. The object cosign checked is the object that runs, and the success
line names the digest instead of the tag it came from.

| Case | Under `warn` | Under `require` |
| --- | --- | --- |
| The local store holds a different digest under the tag | Stops and asks, like the signature-failure row. A yes boots the verified digest, not the copy on disk | Refuses |
| The registry cannot be reached | Stops in the same way, because the image was not checked | Refuses |

Every cosign call is bounded, so an outage fails in seconds and does not hang
the boot.

Brig runs one cosign at a time for each Sigstore cache, which is `TUF_ROOT` or
`~/.sigstore/root`, because a cosign that finds its cache in use fails. The
other starts wait for their turn, for at most 2 minutes each time. A check that
does not get its turn is one that cosign did not answer. The lock is a file in
`~/.brig/locks`.

Pinning is for images under `ghcr.io/brig-sh/`. An image Brig did not publish
carries no signature of ours, so Brig makes no cosign call for it. It boots
by tag, with one line that says whose image it is.

Pinning works on Linux, and on macOS on every hull that Brig boots on. A
hull too old to boot a digest from its own store, before 0.1.0-rc23, is
also older than hull 0.3.0, the oldest that Brig boots on, and Brig refuses
it before it verifies anything (see
[Every command Brig runs](runtimes.md#every-command-brig-runs)).

Two things are narrower on macOS than on Linux:

- After a hull upgrade, the first pinned boot of an image pulled under the
  older hull pulls it once more. Under `BRIG_PULL=never` it fails until the
  image is pulled again.
- The report that the local copy differs from what the registry serves is
  Linux-only for now. The boot is pinned on both platforms.

### The kernel, not only the image

Every one of [the `hvi` profiles](profiles.md#the-hvi-profiles) boots a
kernel and an initrd that Brig downloads. Brig checks that bundle too, under
the same [`BRIG_VERIFY` mode](#verification-modes), as a second check with its
own trust root.

`cursor` and `claude-desktop` boot the kernel in their own image, so nothing
in this section applies to them. `cursor` has no published image today.
`brig agent ls` marks it `(no published image)`, and a run of it fails before
any of these checks.

| Trust root of the bundle | Value |
| --- | --- |
| Registry prefix | `ghcr.io/brig-sh/boot-assets` |
| Signing identity | The `build-assets.yml` workflow in `brig-sh/boot-assets`, on `main` |
| Issuer | The same issuer as the image check |

The kernel's identity is fixed. `BRIG_VERIFY_REGISTRY`, `BRIG_VERIFY_IDENTITY`
and `BRIG_VERIFY_ISSUER` repoint the image's trust policy only.

A signature that fails stops the boot, in every mode except `off`, with no
`[y/N]` prompt.

The signature covers the bundle's manifest, which lists a sha256 for each
file. Before the boot, Brig reads the manifest by the verified digest and
compares the kernel and initrd it boots with that list.
`brig: image and boot assets verified` appears only after both files match.

A process that starts many sandboxes, such as `brigd`, remembers in memory
that the signature of a bundle verified, and the digests its manifest lists,
for at most 5 minutes after that check. So a bundle tag that moves, or a
signature that is withdrawn, is noticed at most 5 minutes late by a process
that already verified that bundle. It remembers in the same way that the
signature on the signed record of
[the Linux runtime bundle](#the-linux-runtime-bundle) verified.

- Only a signature that verified is remembered, for the same reference,
  digest, mode and trust policy. Every other result is checked again on the
  next start.
- For a signed record, the directory takes the place of the reference, and the
  sha256 of `checksums.txt`, of its signature and of its certificate that of
  the digest. Every start reads and hashes those three files, so a change in
  any of them is checked again.
- The kernel and initrd on disk are still hashed on every start. A file that
  differs ends the remembered check, and that start checks the signature
  again. A file that differs from the signed record refuses before the
  signature is asked about.
- Nothing is written to disk, so a `brig run` of its own always makes the
  whole check.
- A directory named in `BRIG_BOOT_ASSETS` is never remembered. The one
  exception is the `share/guest` of an installed Linux runtime bundle, which
  the bundle's own launcher puts there, and only its signed record is.

Brig refuses a registry answer that is not that digest, an index, a
redirect loop, or a token realm or redirect over plain http.

On macOS, when Brig cannot read the manifest, it reads hull's
`provenance.json` in the asset directory instead. It accepts only a record
that names the verified digest. Anything that can rewrite the kernel there
can rewrite the record to match. So files that differ from the record still
count as a difference, and files that match it are "cannot check", never
verified. A registry answer Brig refused gets no fallback.

What a difference does depends on who chose the directory.

**`BRIG_BOOT_ASSETS` unset.** Brig chose the directory and fetches into it,
by the digest whose signature verified.

- Files of an older bundle are replaced with the verified bundle. They come
  from an earlier Brig, which named an earlier release, or from a
  `BRIG_BOOT_ASSETS_REF` tag that has moved since.
- Any other file that differs refuses the run under `warn` and `require`, and
  nothing is fetched over it. The refusal names the file, its digest and the
  digest the bundle lists. To fetch the bundle again, delete the two files.
- hull's store is this case, wherever `HULL_BOOT_ASSETS` puts it.

**`BRIG_BOOT_ASSETS` set.** The directory is someone's build.

- `warn` states the difference and boots it, and nothing vouches for that
  kernel.
- `require` refuses.
- A [Linux runtime bundle](#the-linux-runtime-bundle) from before its signed
  record is this case. Under `require` its directory refuses until
  `install.sh` installs a newer bundle.
- A named copy of hull's directory with a changed file still fails under
  `warn`, because hull checks it too.

**Digests Brig cannot check.** `warn` states it and boots. `require` refuses.
The cases are:

- no manifest and no record of the verified bundle
- a registry answer Brig refused
- a record with no entry for one of the files
- files that match only hull's record

`BRIG_VERIFY=off` skips the signature and the digest checks, and one line
says so. A `BRIG_BOOT_ASSETS_REF` under `ghcr.io/brig-sh/boot-assets` is checked the
same way against its own digest. Any other reference has no signature of ours,
so there is no digest to bind. That includes `ghcr.io/nofireai/hull-assets`,
where the bundles lived before, and for it the warning or the refusal says to
unset the variable or point it at `ghcr.io/brig-sh/boot-assets`.

#### The Linux runtime bundle

The Linux runtime bundle ships its own kernel and initrd, and its signed
release lists their checksums in a `SHA256SUMS`. On Linux, when the
directory `BRIG_BOOT_ASSETS` names holds a `SHA256SUMS`, Brig checks that
record instead of the boot bundle's signature. On any runtime, so does a
directory that holds a release's complete signed record, as the last
paragraph of this section says:

1. The kernel and initrd must hash to what `SHA256SUMS` lists.
2. The release's `checksums.txt` must list that `SHA256SUMS`.
3. cosign checks the signature on `checksums.txt` against the release
   workflow of `NOFireAI/brig-standalone-linux`, on a tag, with the same
   issuer as the image check. `BRIG_VERIFY_RUNTIME_IDENTITY` and
   `BRIG_VERIFY_RUNTIME_ISSUER` point it at a fork's release workflow
   instead.

| Result | `warn` | `require` |
| --- | --- | --- |
| A file the record does not list, a record the release does not list, or a signature that does not verify | Refuses | Refuses |
| Files match a record Brig cannot check (no cosign, no signature files beside it, no answer from Sigstore, or a cosign that could not set itself up) | States it and boots | Refuses |

The bundle chose those files, so the first row refuses under both modes. To
put the files back, reinstall the bundle with `install.sh`.

The first two checks need no network, so a changed file refuses even where
the signature cannot be checked.

Brig counts a cosign that failed as one that could not check only when its
error says that it ended before it judged the signature: it got no answer, or
could not fetch its keys or open its own cache. Every other failure, one that
Brig does not know among them, is a signature that does not verify.

On hull on Linux, a `SHA256SUMS` alone takes a named
directory to this check, so a bundle with a signature file missing is
reported as one that cannot be checked. On hull on macOS, Brig reads the record only when all four files are beside the
kernel, each a regular file: `SHA256SUMS`, `checksums.txt`,
`checksums.txt.sig` and `checksums.txt.pem`. A `SHA256SUMS` alone, such as
hull keeps in its own asset directory, is ignored there, and the directory
gets the boot bundle's check. The macOS introspection package of Brig
Enterprise keeps a complete record beside its guest; see
[cli-enterprise.md](cli-enterprise.md).

#### After the check

The comparison happens before the runtime starts. The runtime opens the
files later, after the image pull, which can take minutes the first time.
Something that can write to the asset directory in that time
can still swap a file:

- the host's own user
- a sandbox, only when it mounts that directory. A user install keeps its
  asset directory under `$HOME`, and `brig run claude ~` shares `$HOME`
  read-write.

On macOS hull checks each file against its `provenance.json` again, so a
swap has to rewrite the record too. On Linux nothing checks the files
again after Brig does.

## Brig's own binaries

Releases are signed with keyless cosign. The certificate is short-lived,
bound to the release workflow's identity, and recorded in a public
transparency log.
To verify a release yourself:

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp \
    '^https://github\.com/brig-sh/brig/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

shasum -a 256 -c checksums.txt --ignore-missing
```

The first command vouches for the checksum file, and the second ties every
archive to it. Each archive also ships an SPDX SBOM.

The macOS binaries are also signed with a Developer ID certificate and
notarized with Apple. Nothing strips the quarantine
attribute from the files Homebrew installed. Gatekeeper accepts them because
they are notarized.

```bash
spctl -a -vv -t install "$(which brig)"  # source=Notarized Developer ID
xattr -l "$(which brig)"                 # com.apple.quarantine, still there
```

A from-source build is neither signed nor notarized. You trust it because you
built it.

## The NOFire AI login token

`brig login` adds one host credential: a token for a NOFire AI deployment. A
sandbox never receives it, and nothing in the core's run path reads it. One
part of Brig Enterprise does read it while a run goes on: the session
recorder, which [the next section](#session-recording) describes. Only Brig
Enterprise has `brig login`; Brig Community does not link the login store.

- **Where it is stored.** The token is stored in the OS keychain under the
  service `sh.brig.login`, one item for each deployment, with the fixed
  label `brig login`. Brig has no plaintext fallback. With no keychain,
  `brig login` fails before it contacts the server. If Brig cannot store a
  token it was issued, or you press Ctrl-C after the server issued it, it
  revokes the token. If that revocation fails, the token stays valid until it
  expires, and Brig says so.
- **A guest never receives it.** Brig does not forward the token to a guest,
  and does not write it into the guest home. A profile cannot name a
  keychain service named `sh.brig` or `sh.brig.*` as a source. The run-path
  packages that the architecture test lists (`internal/wrap`,
  `internal/creds`, `internal/injector`, `cmd/brigd` and `cmd/brig-broker`)
  cannot import the login store, and `internal/secret/login/arch_test.go`
  fails if one does. The same test fails if a file other than
  `enterprise/internal/login/login.go` imports the store. That file serves
  the login verbs and one accessor, `AccessToken`, which the recorder calls.
  A test in `enterprise/internal/recordings` fails if any other code calls it.
- **Logging in again** replaces the stored token and revokes the previous
  one. If that revocation fails, the login still succeeds, and Brig prints a
  note to revoke the earlier token from the dashboard.
  `brig logout` revokes the token on the server first, then deletes it from
  the keychain. If the server does not confirm the revocation, Brig still
  deletes the token, exits `1`, and says to revoke it from the dashboard.

Brig refuses a deployment URL that can look like another host or hide where a
request goes:

- a URL with user information, a query or a fragment
- a host that is not ASCII, or that has an `xn--` (punycode) label
- a host label that starts or ends with `-`
- a host whose last label is a number, such as `2130706433` or `0x7f.1`. A
  resolver reads such a host as an IP address. Write an IP address in
  dotted-decimal form.
- a path segment with a character other than a letter, a digit, `.`, `_`, `~`
  or `-`, or with any percent-encoding
- `http`, except to a loopback IP address

Brig also refuses a server that answers for another deployment. Before it
opens a browser or prints a code, it checks that:

- the issuer in the server's metadata equals the deployment URL
- every endpoint and verification URI is on the origin of the deployment
- the authorization response names the same issuer in its `iss` parameter
  (RFC 9207), so a response from another server is refused
- a verification URI holds only printable ASCII with no space, and a user
  code only 4 to 16 capital letters, digits and hyphens, so neither can
  carry extra text or a lookalike character

Brig does not put the sign-in URL on a command line. The URL carries the
state and the PKCE challenge, and on Linux any user of the host can read a
command line. With both, another user could finish the sign-in with an
account of their own, and Brig would store a token for that account. Brig
writes a page that redirects to the URL into a new directory that only you
can read, opens that page, and removes the directory when the login ends.
The terminal still shows the URL, so that you can open it yourself when no
browser opens. Anyone who can read your terminal, or a log of it, can still
use the URL in the same way.

The device flow has no such protection. Brig checks the
verification URI it prints, but it cannot see where that page sends your
browser. A hostile deployment can redirect its page to the real NOFire AI
page, with a code it requested there for itself. If you approve, the hostile
deployment gets a token for your account. So Brig prints
`Approve only on a page at <origin>. If the page is anywhere else, stop.`,
where the origin is the deployment's. A relayed page is at another address,
such as `https://my.nofire.ai` when you logged in to another deployment.
Brig cannot detect this; only you can see which page you approve on.

A deployment from `BRIG_NOFIRE_URL` is the one a repository's `.envrc` can
set. Unless it is the default, `brig login` asks
`Continue logging in to <URL>? [y/N]` before it sends anything. Without a
terminal it refuses, and a script passes the URL as an argument.

Brig talks to the deployment over TLS and trusts the system trust store. A
deployment behind an internal CA works only when that CA is installed in the
store. On Linux, Go also reads `SSL_CERT_FILE` and `SSL_CERT_DIR`. A
repository's `.envrc` can set them as easily as `BRIG_NOFIRE_URL`. With a CA
of its own, whoever sets them can read the sign-in and the token, and, with a
proxy, answer a logout's revocation and keep the token valid. So when either
is set, `brig login` and `brig logout` name it and ask before they contact
any deployment, and refuse without a terminal. They also ask on macOS, where
Go ignores the variables, so the rule is the same on both. If you answer yes
to `brig login`, Brig keeps the name and absolute path of each variable with the
token, so that [session recording](#session-recording) can tell what you
accepted from what was set since.

`brig host enroll` enrolls a server, where nobody is signed in, with a one-time
token an administrator mints. It has nobody to ask, so it refuses when either
variable is set unless `--trust-env` accepts it. It reads the token only from a
file that the user it runs as owns and that only its owner can read, or from
standard input that is not a terminal, never from an argument, and it prints, logs and keeps no part of it.
An argument of `brig host` that holds the token's prefix, `crenr_`, anywhere is
refused before the command and the flags are parsed, so no error can quote it.
Before it sends the token, it reads the store that will keep the host record,
then writes and deletes an item there that holds nothing secret. It waits at
most 30 seconds for both, so a keyring that cannot keep the record fails before
the token is spent.

The host's own key, which signs what the host reports, is a composite of
ML-DSA-87 and ECDSA P-384. On Linux `brig host enroll` makes the ECDSA half in
the TPM 2.0, and the record keeps the ML-DSA-87 half and a reference to the TPM
key. A stolen copy of the record, a backup or a disk image then cannot sign as
the host: the ECDSA half never leaves the TPM, and Brig refuses to sign with
the ML-DSA half alone. It does not protect against root on the running host, or
against any user there who can open `/dev/tpmrm0` and has a copy of the record:
the TPM key has no password, so both can ask the TPM to sign. Membership of the
`tss` group usually gives that access. Only the ECDSA half is in the TPM, as
Brig does not put ML-DSA keys in a TPM. When Brig cannot use a TPM, it makes
the key in software, in the record, and says so and why; then a copy of the
record can sign as the host.
`--require-tpm` refuses that, and a TPM that fails refuses the enrollment unless
`--software-key` asks for software. Every such refusal comes before the token is
spent. A new key of either kind signs a test message that Brig verifies with
its own public half before the request. On macOS the key is in software.

The Control Room of the deployment can create a sandbox on a managed host. This
moves the second promise. The sandbox gets the credentials that its profile
names, as on any run, read from the secret store of the user that
`brig host serve` runs as and from the environment of its service. But the
Control Room picks the profile, so it chooses which of those credentials reach
a guest it creates, and nobody on the host is asked. Keep in that store and in
that environment only what every sandbox of the deployment may have. A version 1
create asks for none of them: see
[below](#a-managed-sandbox-with-no-host-credential).

This holds after an upgrade too. A host enrolled with a Brig that could only
stop and remove sandboxes and revoke their credentials starts to take creates
once its agent runs a Brig that can create them. It starts to take execs, with
their environment values, once its agent runs a Brig that can run them. Nobody
is asked again, and the host record does not say which text was accepted. To see
the current text, enroll the host again with `brig host enroll` and a new token.
To take no creates and no execs, stop the agent: it takes no other command then
either. A kill or credential revoke that has not yet run when a signal tells the
agent to stop is left for the next agent. Until that agent runs it, the sandbox
keeps running with its credentials. So does one that waits while the deployment
refuses the host: the agent then exits, and no next agent runs it. One that
waits while the lease does not allow commands is delivered again once a lease
does, and the sandbox keeps its credentials until then. A kill or credential
revoke is also not run while the host's command journal cannot be read: it is
delivered again on each poll, and the sandbox keeps its credentials until the
journal reads.

The first promise holds for such a sandbox too. It mounts one host directory, a
guest home that the host agent makes for it under Brig's state directory. A
create never takes over a session that Brig remembers for a person on the host:
it is refused, and it mounts neither their `--workspace` directory nor the guest
home of their run. One run is not covered: that of a person who resumed the
guest home the agent made, once `boots.json` holds no boot for the name. Nothing
then shows that the files in that home are a person's. A later create or remove
of the name from the Control Room deletes the home with the files of their run,
and a new sandbox starts on an empty one. The boot is missing in each of these
cases:

- Their sandbox was removed with the runtime's own tool, and then someone ran
  `brig ls` or `brig rm --all`. `brig ls` drops the session and the boot of a
  sandbox that the runtime does not list. `brig rm --all` drops the boot and
  leaves the session.
- `brig rm` of the name ran, whether it removed their sandbox or found it gone,
  or `brig rm --all` removed it. Each drops the session and the boot, and leaves
  the home. Copy the files out of that home before you run it.
- A later `brig run` of the name dropped the boot that it replaces, and then its
  sandbox did not start.
- Brig could not write the boot of their run to `boots.json`, and only warned.

`brig host leave` stops the reporting agent, deletes a managed host's stored
leases and its record, and sends nothing to the deployment. It prints
the host name and the connector id from the record, never the host key, a
signing key or a token. Until an administrator revokes the host in the Control
Room, the deployment still accepts the host key that the record held. It
refuses a record that `brig login` made, and deletes one that it cannot read
only with `--unreadable`.

On a managed host the Control Room can run a command in a sandbox that the agent
created, and can give it environment values. The agent hands a value to the
command only when it matches a keyed digest in the signed command. The value
goes to the command's supervisor on a pipe, and to the runtime in its
environment, never on a command line, whatever `BRIG_ENV_ARGV` says. The agent
writes no value to its log, and its journal and what it sends can hold one only
inside the command's output. That output leaves the host while the command runs:
the agent sends it to the Control Room about once a second, and its last 32 KiB
in the answer. It sends output during the run only while the managed lease
allows it to report. While the lease does not, the stream falls silent and the
Control Room may move the exec to `outcome_unknown` after 2 minutes. The signed
answer is still sent, with those last 32 KiB, and settles the exec. The
supervisor replaces a value of 4 bytes or more in that output with `[masked]`
before it writes it to disk, and the agent sends only what is on disk. The
Control Room masks what it gets again. A shorter value, or one that the command
prints encoded, is not caught by the supervisor. It can stay in the output kept
on the host, and so in what the agent sends and in the done line of the journal,
which holds the answer. Anything else the command prints, such as a file of the
sandbox, is sent as it is. A process that runs as the same user on the host can
read the values while the command runs.

Those values reach the guest through hull's environment on the host, so a name
that changes how a host process loads or behaves would act on hull too. The
agent refuses an exec that signs one, and runs nothing: a name that starts with
`LD_`, `DYLD_`, `HULL_`, `BRIG_` or `XDG_`, or with `MALLOC` in any letter case,
a setting of the Go runtime or of glibc such as `GODEBUG` or `GLIBC_TUNABLES`, a
proxy setting such as `HTTPS_PROXY` in any letter case, `SSL_CERT_FILE`,
`SSL_CERT_DIR`, `HOME`, `PATH` and `TMPDIR`, and the names that choose which
containerd, namespace, rootless state and CNI config hull uses:
`CONTAINERD_NAMESPACE`,
`CONTAINERD_ADDRESS`, `ROOTLESSKIT_STATE_DIR`, `CNI_PATH` and `NETCONFPATH`. Any
other name that a host tool reads is still applied to hull.

A proxy from `HTTPS_PROXY` or `HTTP_PROXY` gets a notice and no question:
`brig login` and `brig logout` print `Using the proxy <URL> (from <variable>)`,
without the proxy's credentials. TLS runs end to end through the proxy, so
the proxy sees which host Brig connects to and when, but not what Brig sends,
unless the trust store was also replaced, which Brig confirms. Brig
never follows a redirect, limits each response body, and shows server text
only after it removes control characters and cuts it to one line of at most
200 characters. The same cleaning applies to every error `brig login` and
`brig logout` print, including network and TLS errors, which can quote a
response header or the names in a certificate. Such an error is printed as
one line.

Limits: a process that runs as you can read the token, as it can read your
other keychain items. The token authenticates you to NOFire AI only. No
sandbox uses it. A signed-in `brig run` on Brig Enterprise uses it to talk to
the deployment, as the next section says.

### A managed sandbox with no host credential

A version 1 create carries `host_credentials: none`, and keeps the second
promise whole: the sandbox gets no credential of the host, whichever profile the
Control Room picks. Brig decides by a list of what may enter, so a source that a
later Brig adds stays out until somebody puts it on that list.

What enters the sandbox's environment is `HOME`, `BRIG_PROJECT` when there is a
project, `GIT_TERMINAL_PROMPT=0`, and each `env` entry that the profile writes
out with `value:`. What stays out is each stored secret, each variable of Brig's
own environment, `BRIG_FORWARD_ENV` and `GIT_TERMINAL_PROMPT` included, each
file binding, each broker route and MCP server, the host's git configuration and
identity, and the host's own agent configuration. A policy that declares a route
or an MCP server makes the create fail rather than run without it.

Brig writes this to its record of the boot, in `boots.json`, before it starts the
sandbox, and boots nothing when it cannot. Every later command of Brig reads it
while the sandbox is there, running or stopped. So a person's `brig run` or
`brig sh` in that sandbox passes it no credential either, and `--pass-env` is
refused. A restart that fails leaves no sandbox, and the next run boots on the
same guest home: it passes no credential either, until `brig rm`. The
same holds for
[the interactive program](cli-enterprise.md#the-interactive-program-of-a-sandbox)
that the Control Room starts there: it gets the environment of such a run.

When `boots.json` is there and Brig cannot read it, Brig cannot tell which
sandbox this holds for. It then refuses each command that would pass a
credential into a sandbox that exists or that it remembers a session for, and
the error names the file and says what to do. Brig never replaces such a file.

These are its limits:

- **The text of a profile is configuration, not a credential.** A `value:` entry,
  the onboarding settings and the plugins of a profile enter the sandbox. Do not
  write a secret into a profile.
- **It covers what Brig does.** Somebody on the host can still copy a file into
  the guest home, or run the runtime's own tool with a secret on its command
  line. Anything that runs as the same user can also edit `boots.json`.
- **It ends with the sandbox.** A new sandbox of the same name, made by a person
  or by a version 0 create, gets the credentials of its profile. When the sandbox
  was removed with the runtime's own tool, run `brig rm` of it first: until then
  Brig remembers its session, and a run of the name gets no credential. `brig ls`
  drops that session too.
- **It says nothing of what the guest makes itself.** Somebody who signs in
  inside the sandbox leaves that sign-in in its guest home, unless the program is
  Claude Code: see the next section.

The host stops such a sandbox by itself at the time the Control Room signed, but
only while its agent runs. A sandbox runs past that time when the host service
was stopped or disabled, and when the host itself was down. It can also do so
after the agent has ended for good: an image pull that still goes on 10 minutes
after the stop time ends in a boot that nothing stops, until an agent runs on
the host again. The limits are in
[A create with no host credential](cli-enterprise.md#a-create-with-no-host-credential).

### The terminal connection of a managed host

A person can use the interactive program of a managed sandbox from a browser.
Only `brig host serve` opens this connection, for a sandbox whose program the
Control Room started. See
[how it works](cli-enterprise.md#the-terminal-connection-of-a-managed-host). It
moves neither promise: it reaches no host directory, and what it brings into
the guest is what a person types.

- **A signed grant lets a person type into the guest.** The host takes a grant
  only when the deployment signed it for this host, sandbox, boot and session, and
  for this minute. So whoever holds the deployment's signing key can type into the
  sandbox, as they can already run a command there.
- **The host dials out only.** The agent opens no listener, and connects to the
  host and port of the deployment alone. It follows no redirect.
- **The managed lease holds the terminal as it holds an exec.** While the lease
  has expired or does not grant what a command needs, the host opens no
  attachment, and nothing that is typed reaches the program and nothing that it
  prints leaves the host. Its browsers are only told that the host is there, and
  how much output there is. The program goes on, as a running exec does, and the
  host's model of the screen answers what it asks of its terminal. An attachment
  that is open waits. When the lease allows it again before the last grant of the
  attachment ends, at most a minute and a few seconds later, the attachment goes
  on with what waited. Otherwise it ends, what was typed is dropped, and the
  browser can attach again once the lease allows it. A window size that it asked
  for meanwhile is still set then. What the supervisor of the program took before
  is not held back.
- **The browser, the host and the guest can read what is typed and printed. The
  relay cannot**, and it cannot change it unseen. It does see the header of
  each frame, which is not encrypted: its type, the id of the attachment, the
  numbers of the program's run and of the writer, a counter, a position in the
  output or the input, and the length. So it knows when a person types, resizes
  or interrupts, and how much. It sees the size and the time of every frame, and
  it can hold frames back. The web page comes from the deployment, and its code
  handles the plaintext.
- **The agent keeps none of it on disk.** It holds the last 1 MiB of the output
  and a model of the screen in memory, which a host that swaps can swap. No log
  line holds what was typed or printed, a grant, a key or a signature.
- **Input that was acknowledged can still be lost.** The host acknowledges input
  once it handed it to the supervisor of the program. When the connection to that
  supervisor breaks before the program has read it, it is gone. The host never
  sends input twice.

### The workspace of a managed sandbox

The Control Room can have the host put a repository in a managed sandbox before its
program starts. See
[how it works](cli-enterprise.md#the-workspace-of-a-sandbox). The repository is
untrusted, and git runs programs that a repository and its config name. So:

- **No git runs on the host.** The host reads a git bundle from the deployment and
  checks its size and digest against the signed command. No byte of the bundle
  reaches the guest before all of it was checked. The host does not look into it.
- **The host keeps no copy.** While it checks the bundle, the bytes are in a file
  that has no name and that only the agent's user can read, outside every directory
  a guest sees. The system frees it once the agent and the `hull exec` that it
  started for the guest have ended, however they end.
- **The workspace is in the sandbox's root filesystem**, not in a shared directory
  of the host. It goes with the sandbox. The runtime keeps that filesystem in its
  own storage on the host's disk.
- **Git in the guest runs nothing of the repository or of the image's git config
  during the checkout**: no hook, no `core.fsmonitor`, no filter, no credential
  helper, no submodule and no network transport. It starts a new repository, and
  refuses a directory that is there already.
- **The workspace has no remote and no credential.**
- **The host does not take the guest's word for the commit.** It compares what the
  guest answers with the signed commit, and repeats nothing else of the answer.

A person who may type in the terminal can also ask for the
[diff of the workspace](cli-enterprise.md#the-diff-of-a-workspace). By then the
program had the repository to itself, and could change all of it:

- **Git makes the diff in the guest too, and not with the repository's own
  settings.** It gets an empty repository of its own for each diff, and reads only
  the objects of the workspace's one. So no `core.fsmonitor`, external diff,
  textconv, pager, filter or hook that the program put in `.git/config` runs, and
  its index and `HEAD` change nothing in the diff. The workspace is left as it was.
- **The commit is the signed one**, from the host's own record.
- **The output is untrusted bytes.** The host counts them, holds at most 5 MiB for
  a session in memory, and sends them to the browser that asked. Past 5 MiB, or
  after 2 minutes, it ends the command. It writes the diff to no file and no log
  line.
- **Only a browser that may write gets one**, and no diff goes to another
  attachment than the one that asked.

These are its limits:

- **This is about the checkout and the diff alone.** The program that starts in the workspace
  can run anything in it: a later git command runs with the config of the image and
  the guest home, and a coding agent can read settings and hooks from the
  repository. All of it runs in the guest.
- **A hostile guest can lie.** The program's user can be root in the guest, so
  something that runs there can change the workspace, or answer with the right
  commit without having it. It can also replace git, the objects or the output, so a
  diff shows what the guest says that it changed. Read it as such, and expect
  terminal sequences in it.
- **The diff leaves things out**: ignored files, files with a name that git refuses,
  the content of binary files and what is inside a nested repository. A `.gitignore` or `.gitattributes` that the
  program wrote counts for that. The diff need not show that file: a new
  `.gitignore` can list itself, or the `.gitattributes` beside it. So a file that is
  missing from the diff can still be in the workspace.

### A sign-in inside a managed sandbox

A person can sign in to Claude Code inside such a sandbox, with their own
account. The Control Room asks for it with `auth: native` in a `terminal_start`.
The CLI is the unmodified one of the image, and the person signs in with its own
login. Brig does not read that sign-in, copy it, refresh it or log it. It has no
store for it and takes no part in the login.

Where the sign-in is kept:

- In a sandbox with no host credential, Brig binds no path of the `claude-code`
  profile's state directory to the host. The history, the sessions, the projects,
  the plugins, the skills, the settings and `.claude.json` start empty or from
  Brig's own seed, in guest memory, and are gone when the sandbox stops.
- `~/.config/anthropic`, where the CLI keeps a sign-in through an Anthropic
  profile, is guest memory there too. So is `~/.brig-plugins`, Brig's note of
  the plugins it installed, as the plugins go at a stop.
- Every other run of the profile keeps its mounts.

What the CLI starts with:

- The last step before it, in the guest, takes `ANTHROPIC_*`,
  `CLAUDE_CODE_USE_*`, `CLAUDE_CODE_OAUTH_*`, `GH_TOKEN` and `GITHUB_TOKEN` out of
  its environment, whatever set them, and sets the limit of a core dump to 0.
- `/etc/claude-code/managed-settings.json` turns off the connectors of the
  person's account and Remote Control. The host agent writes the file in a
  directory of its own. The guest sees that directory through a read-only mount,
  which hull makes. Brig writes nothing there from inside the guest.

Just before the start, Brig asks the guest where those directories are mounted,
which digest the settings file has, which version the CLI is, and whether the
settings in the guest home name another sign-in. A start that does not hold to
all of it is refused as `auth_not_isolated`. See
[A native sign-in](cli-enterprise.md#a-native-sign-in).

Brig then asks the CLI whether somebody is signed in, and keeps one word of the
answer. The e-mail address, the organization and the plan in the answer are in no
log, report, command result or file of the host.

These are its limits:

- **Other code in the guest can read the sign-in.** Everything that runs as the
  same guest user can. The hooks, the settings and the plugins of a checkout run
  as that user, so use only workspaces that you trust.
- **A guest process that is root can change what it runs itself.** It can mount
  over the settings, run another program under the name `claude`, or forge what
  Brig is told. The guest user of this profile is root. The check finds a sandbox
  that was set up wrong, not one that is hostile.
- **The settings bind the unmodified CLI and no other code in the guest.**
- **Remote Control uses the same address as the model**, so no network rule can
  stop it. The setting is what turns it off.
- **A stop removes the guest's copy and does not revoke the sign-in at
  Anthropic.** To revoke it, sign out in the CLI before the stop, or end the
  session in the account.
- **Brig does not show that a network rule for the address of the connectors
  works.** The setting turns the connectors off. No rule was tested for it.
- **The guest home is still a directory of the host.** What the CLI, or a command
  it runs, writes there outside the two directories above is on the host's disk
  until the sandbox is removed.
- **The memory at `~/.config/anthropic` can come loose.** Its place is in the
  guest home, which is a directory of the host. When something on the host
  renames or replaces the directory under it, the guest kernel can drop it, and a
  sign-in through an Anthropic profile would then go to the host's disk. Brig
  looks at this only before a start. The CLI's own directory, where the login of
  a claude.ai account goes, is in no directory of the host.
- **Guest memory can reach the host's swap.** Brig refuses a guest that has swap
  of its own. It does not control the swap or the hibernation of the host, nor
  who can read the memory of the virtual machine there.
- **What the program prints goes through the host**, which keeps the last 1 MiB
  of the terminal in memory. A code or a link that the CLI shows for the login is
  in it, and so is what the person types.

## The host lease

In Brig Enterprise, a host that `brig login` enrolled asks its NOFire AI
deployment for a lease at the start of `brig run`, `brig sh` and `brig exec`. <!-- retired-ok -->
The lease can carry a policy from the organization that runs the deployment.
It is the one policy on the host that you did not write, so this section
says what it can put into a run. Brig Community has no lease.
[The host lease](cli-enterprise.md#the-host-lease) has the verbs, the answers
and the messages.

Brig takes two things from the policy in a lease:

- **`egress`.** Under a lease that carries egress, the egress of the run is
  the lease's, and your own egress rules do not apply. It can be wider or
  narrower than yours.
- **`mcp`, for the `nofire` preset.** An organization can give the agent your
  NOFire AI identity for the tools it lists. A lease `mcp` entry is taken
  only when it names the `nofire` preset and lists its tools one by one.
  Brig drops an entry with a `url`, an `inject`, a `credential`, another
  preset or the wildcard `*`, and names it as not enforced. The presets that
  a lease may name are a list in Brig, and `nofire` is the only one on it. A
  preset that Brig ships later is not a lease's to name until a release adds
  it to that list.

A lease can also carry a relaxation, which the organization approved for a
while. It can hold egress, digests of Brigfile routes, and tools for the
lease's `nofire` server. See [Relaxing the
egress](cli-enterprise.md#relaxing-the-egress-brig-policy-relax).

What this does to the two promises:

- No host directory is added to the guest.
- A lease cannot add a route, bind a secret of your host or name an upstream.
  Brig drops `routes`, and every key other than `egress` and `mcp`, and names
  them as not enforced. The part of Brig that binds the run checks this again: a
  policy from a lease that held a route, or a server with a credential or an
  address of its own, would stop the run before it starts.
- The credential of the lease's server is your own sign-in to the deployment
  that signed the lease, exchanged for a token that is good for MCP only, as
  for a `nofire` server of your own. Brig takes that deployment from the host
  record the lease was verified against, never from `BRIG_NOFIRE_URL` or
  another login. So a lease from one deployment cannot use your sign-in to
  another. The address of the server is the one that deployment publishes.
- The token stays with the broker. The guest gets the MCP token of its
  sandbox, as for any MCP server, and no secret from your store is read for
  the lease's server. [MCP servers](#mcp-servers) covers the token, the
  broker and the tool list.
- Your routes and your other MCP servers stay as in a run with no lease: the
  broker serves them with your secrets, which stay on the host. That holds
  for an MCP server of yours that names a `url`, whatever host the `url`
  names: the broker reaches it from the host, and the egress of the lease
  does not decide whether it does.
- A policy that a Brigfile declares is the repository's, not yours. Under a
  lease that carries egress, the routes of a Brigfile's policy do not apply,
  and neither do its MCP servers, except a route that an active relaxation
  approved. A Brigfile can declare an MCP server only
  through a preset, and the broker reaches the server of a preset from the
  host, with your login or your secret, as it reaches the upstream of a
  route. So a preset server of a Brigfile is left out with the rest. The
  secret that each one names stays on the host. Brig names each one, and the
  policy it came from, in the line it prints. Under a lease with no egress,
  they apply as in a run with no lease. A lease that names `nofire` still
  takes the place of a Brigfile's `nofire` server, as it does of yours. A
  route or an MCP server that you want under a lease goes in a policy of your
  own on the host: for a target that runs a profile Brig ships, attach the
  policy to that profile with `brig policy attach`.
- A relaxation carries no route, only digests. A digest lets a route apply
  that the Brigfile of the run already declares, when the row of that route in
  the run plan has the digest. The row names the route, its upstream, its
  secrets, the policy it is from, its preset, its git rewrites and its guest
  variables. It also carries a digest of the whole route, so any edit that
  changes the route drops it. The rules for a repository's routes still hold
  for it. The secret is one that the Brigfile names, from your store, and it
  stays on the host with the broker. A route that vends cloud keys never
  applies through a relaxation, even when its digest is listed.
- The broker ends an approved route at the relaxation's `not_after`, with no
  Brig process alive. An early end reaches a running sandbox through the
  reporting agent. Brig never adds a route or a tool to a sandbox that was
  started before the approval.
- A passthrough route of yours does not apply when the egress of the lease
  lets the guest reach the route's host past the broker. Brig names the route
  and the host, and the run starts. With no lease, Brig refuses that run and
  tells you to narrow your egress. Under a lease the egress is not yours to
  narrow. [Passthrough routes](policies.md#passthrough-routes) says why the
  route needs that egress.
- Under a lease that names `nofire`, your own `nofire` server does not apply:
  the lease's does, with the lease's tool list. The secret your own `nofire`
  server names stays on the host. The name of the lease's server stays the
  lease's while that server cannot be served: a server of yours with the same
  name is not served in its place, and Brig says that the lease has the name.
  A lease whose `mcp` entries were all dropped takes no server from you.
- A run of another profile gets no MCP server from a lease and is not isolated
  for it. Only `claude-code` takes MCP servers.

What it does not do:

- **The agent acts as you at NOFire AI.** The organization chooses the tools,
  and you do not approve them. The agent calls them with your identity at the
  deployment, so it can read what NOFire AI lets you read through those tools,
  and it can send that anywhere its egress allows. The broker enforces which
  tools run. It does not read their arguments or their answers.
- **A run of a profile tells you, and does not ask you.** When the lease's
  server changes the network of a run, or takes the place of a policy of
  yours, Brig prints one line. It does not wait for an answer. The approval
  of a [Brigfile target](#brigfile-targets) covers every policy the run is
  bound to, the lease's among them. It covers the lease's server as the lease
  declares it: its name, its preset and its tools. It also covers the
  deployment that the server signs in at, which Brig takes from the host
  record and knows without asking the deployment. A target that you approved
  while the host was enrolled with one deployment is asked again once the host
  is enrolled with another, even when both hand out the same policy. The
  approval does not cover the address that the deployment publishes for the
  server, which Brig learns only when the deployment answers.
- **The approval of a route does not carry over to an edited route.** The row
  also carries a digest of the whole route, with its preset applied. That
  covers how the credential is sent (`inject`), the `request` rules and the
  values of `guest.env`, so an edit to one of those drops the route as an edit
  to its upstream does. A Brig version that changes the preset of the route
  drops it too. The row shows the approver a digest of those parts, not their
  text.
- **The tools of a relaxation can outlast it.** The broker holds no end for a
  tool. A running agent keeps the added tools past `not_after`, until the next
  `brig` call into the sandbox registers the lease's own list, or the sandbox
  stops.
- **An early end needs a fresh lease on the host.** While the host cannot get
  one, an approved route applies until the kept lease expires and the
  reporting agent ends it, or until `not_after`, whichever comes first. If
  the agent is killed, `not_after` is what ends the route. The same holds when
  the agent exits because it could not read the machine id, until the next run
  starts an agent. A sandbox that has passed to another deployment by then
  loses its approved routes when the agent exits. An agent that stops only to
  be restarted leaves the relaxed egress of the other sandboxes in force, and
  puts back the base egress of a sandbox that has moved to another deployment.
  So does an agent that finds the host enrolled again under a new host key, an
  agent that is stopped with `SIGTERM`, and a `brig host serve` that is stopped
  with `SIGINT`. The agent that a run starts ignores `SIGINT`.
- **`brig plan` and `brig info` do not ask for the lease.** They show your own
  policies as they would apply with no lease. The lines that `brig run` prints
  are where you see what the lease changed.
- **A lease's egress does not cover a route or an MCP server of yours.** The
  broker reaches the upstream of a route from the host, with your secret,
  under a lease as without one. It reaches an MCP server of yours that names
  a `url` in the same way. If the lease's egress denies a host that a route
  or an MCP server of yours reaches, the agent still reaches it through the
  broker: through that route, or through the tools that server allows. A
  lease's egress bounds what the guest's own network reaches, and what a
  repository asks the broker to reach. It does not bound what your own
  policies on the host broker for the guest. A route that a Brigfile
  declares, or an MCP server that it declares, does not apply under a lease
  with egress, as said above.
- **A server that cannot be served is left out.** If the deployment cannot be
  reached for its MCP address, or publishes none, the run starts without the
  lease's server and says so. An offline run starts without it too. Your own
  `nofire` server stays out of that run as well, so the run does not fall back
  to a wider tool list.
- **An outage does not change what a run is approved for.** A run whose
  lease's server cannot be served keeps the isolated network and the lease's
  policy, and only the server is missing. The approval of a Brigfile target
  covers what the lease declares, not what the deployment could serve at
  that moment. So a target that you approved is not asked again while the
  deployment is unreachable. A lease that adds a tool or a server is asked
  again, in an outage too.
- **An outage does not take the server from a running sandbox.** A call into
  a sandbox that was started with the lease's server, made while the
  deployment is unreachable, leaves the broker's registration as it is, so
  the agent that is already running keeps its MCP token. A lease that no
  longer names the server, or names another tool list, replaces the
  registration at the next call, in an outage too.
- **An outage does not leave the lease's server to another credential.** The
  broker keeps a registration through an outage only when its credential was
  registered for the lease's server, signing in at the deployment the lease
  names. A sandbox can hold another one for the same server: your own
  identical `nofire` server from before the lease named it, served with your
  `brig login`, or the lease's server from a deployment the host was
  enrolled with before. The broker refuses to keep either one. Brig then
  removes the registration, which revokes the MCP token of the agent that is
  already running, and says that the server does not stay. The server is
  served again by the first call that reaches the lease's deployment.
- **The lease binds a person who cooperates.** Whoever runs Brig on the host
  can leave the lease behind. See
  [What the lease does not do](cli-enterprise.md#what-the-lease-does-not-do).

## Session recording

Brig Enterprise can record the terminal output of a run for the organization
that runs the NOFire AI deployment you signed in to. Brig Community records
nothing. This section says what is captured, who decides, what leaves the
machine, and what the recording does not promise.

**What is captured.** The recording holds the bytes the run writes to your
terminal, the terminal's size when it changes, a marker where Brig dropped
output it could not keep up with, and the exit status. Brig does not capture
keystrokes. A terminal echoes most of what you type, though, so most typed
text is in the output. Text typed where the terminal does not echo, such as a
password, is not. Anything the agent prints, a credential it prints
included, is in the recording. A run whose input or output is not a terminal,
or whose stdin and stdout are different terminals, is not recorded and runs
exactly as it does without recording. So is a run on a runtime other than hull.

**Where it is captured.** On your host, outside the guest. Brig is the parent
of the attached command and owns its terminal, so the guest cannot see the
recorder or turn it off. Brig Community does not link the recorder, and a run
with no recorder hook has no relay and goes the way it always did.

**Who decides.** The organization's setting at the deployment decides, for a
person who signed in to that deployment with `brig login`. Brig records no
run of a person who has not. At the start of every recorded run Brig prints
`brig: this run is recorded for your organization` to stderr. No flag,
variable, profile key or Brigfile key exists to turn recording on or off. A
deployment that is down, slow or says no leaves the run unrecorded, so an outage
cannot stop a sandbox from booting.

**What leaves the machine, and where to.** Brig sends to the deployment you
signed in to, over HTTPS, with the login token as a bearer header. `http` works
only for a loopback address. The first request says what the run is: the
sandbox name, the agent and the session name, the profile, your host name
(printable ASCII, at most 128 bytes), the runtime, the Brig version, the
terminal size, the start time and a random key. After that Brig sends the
captured output in compressed batches, then the exit status. A run sends your
token only to the deployment it was stored for. The requests go to that
deployment's URL, path included: for `https://example.com/nofire` Brig calls
`https://example.com/nofire/api/v2/control-room/recordings`, never the root of
the host. If `BRIG_NOFIRE_URL` names a deployment you did not sign in to, Brig
finds no token for it and sends nothing. If `SSL_CERT_FILE` or `SSL_CERT_DIR`
is set and was not accepted when you signed in with the same value, Brig does
not record, because with a CA of its own whoever set the variable could read
the token, and a run cannot ask you as `brig login` does, except in the pause for an expired sign-in, described below. When `brig login`
asks about the variable and you answer yes, Brig stores the variable's name and
value, made an absolute path against the directory you ran it in, in the same
keychain item as the token. `brig logout` removes them with it, and the next
`brig login` replaces them. A run makes the variable's value an absolute,
cleaned path against its own working directory and compares that, so a relative
path from another directory, such as a cloned repository's own `certs/ca.pem`,
is not what you accepted. `SSL_CERT_FILE` is one path. Only `SSL_CERT_DIR` is a
list, split at `:` as Go reads it. A value with a `..` element is never
accepted, because the kernel resolves `..` through symlinks and a cleaned path
can name another file: `brig login` does not ask about it and says so, and a
run treats it as not accepted whatever is stored. Brig does not resolve
symlinks and does not read the file, so the content of the file is not pinned:
a certificate file replaced under the same path is still trusted. A signed-in
terminal run on hull with a variable that was not accepted prints one line to
stderr at its start that says Brig could not check whether the run is recorded,
names the variable, never its value, and says that `brig login` accepts it. A
run that is not a terminal session, and a person who is not signed in, get no
line.

**An expired sign-in.** The token has a lifetime and there is no refresh
token. A terminal run on hull whose stored token for the deployment has expired
pauses before the command starts, prints a line that names the deployment, and
runs the sign-in `brig login` runs, in the same code: the same flow, the same
questions about a deployment from `BRIG_NOFIRE_URL` and about a trust store from
the environment, the same storage and the default lifetime. This pause is the
one place a run asks about a trust store from the environment: the sign-in
prints "Trusting certificates from" with the path and asks the question
`brig login` asks. A yes accepts that value and stores it with the new token,
and the sign-in trusts it. An answer other than yes ends the sign-in, and the
run goes unrecorded. That sign-in is the one other place Brig writes the login
store, and it writes it only for the
deployment whose token expired. If it succeeds, the run goes on as a signed-in
run does. If it fails, times out or you press Ctrl-C, Brig prints the sign-in's error,
cleaned as `brig login` cleans it, then one line that says the sign-in did not
finish and names `brig login`, sends nothing to the recording routes, and the
run goes unrecorded. The error can say that a token the deployment issued is
still valid and must be revoked from the dashboard. Ctrl-C ends the sign-in only: it
does not end Brig and the command does not receive it. A SIGINT that Brig
inherited as ignored is ignored again when the sign-in ends. The line says that
Ctrl-C runs the command without recording. Two runs with the same expired login do not
undo each other: a sign-in that finds an unexpired stored token, before it
starts or when it comes to save, keeps that token and revokes only the one it
obtained, so both runs use the stored token. The sign-in waits at most 30 seconds for each
keychain call, and Ctrl-C ends the wait. A token that is not stored by then is
revoked, and the sign-in has failed. A run that cannot be
recorded for any local reason, such as a pipe, two terminals, another runtime
or `--json`, does not pause and starts no sign-in. The pause is always on the
terminal the run uses: when stderr is not that terminal, because it is a file, a
pipe or another terminal, everything the pause prints goes to stdout instead,
so a redirected stderr cannot hide a sign-in that waits for you.

**The token.** A recorded run reads the login token. One small package of
Brig Enterprise reads it and hands it to the recorder as a value. It learns
that a stored token has expired and nothing else about a login it cannot use.
The
recorder cannot open the login store. The token still never reaches a
sandbox. The token is not in the argv or the environment of the recorded
command, in the spool, or in anything Brig prints. A recording is sent only to
the deployment the token was stored for, and Brig does not follow a redirect
from it. A run waits at most 3 seconds for the keychain to give up the login, so a
locked keychain that shows an unlock prompt nobody sees cannot hold a run. On
timeout the run goes on unrecorded, with one line on stderr that says so.
`brig recordings flush` waits up to 30 seconds.

**The host lease.** On a host enrolled by `brig login`, the same package also
hands the token to the lease request at the start of `brig run`, `brig sh` and
`brig exec`, as a value, with the same rules: no token for a trust store that was not <!-- retired-ok -->
accepted, a bounded wait for the keychain, and no redirect followed. The token
goes only to the deployment it was stored for, and no line Brig prints holds it
or the host key. A lease is trusted only when its signature verifies, over the
bytes as received, with the signing key pinned at enrollment. The signature is
hybrid, ML-DSA-87 together with ECDSA on P-384 (RFC 10073,
`mldsa87-ecdsa-p384`), and both halves must verify. Brig verifies no lease
signed with Ed25519. A host enrolled before this algorithm pinned an Ed25519
key, and starts no run until you run `brig logout`, then `brig login`. A lease
kept on disk is verified again each time it is loaded.
[The host lease](#the-host-lease) says what the policy in a lease can put into
a run and what it cannot.

**The spool.** Brig writes what it captures to `recordings` in the state
directory (`~/.brig`, or `BRIG_STATE_DIR`) as the run goes, and uploads it from
there. The state directory is the one Brig keeps out of every project, so a
sandbox that mounts a project cannot write the spool. The spool directory is 0700 and its files are
0600. Brig does not encrypt the spool. Anyone who can read your home as you can
read it. A spool holds at most 512 MiB. The limit counts all the output of a
run. A run that writes more is recorded only up to the limit, and the rest is
not recorded. A sandbox can do this on purpose by printing a lot. At the limit
Brig adds a marker, stops recording, closes the recording with the end reason
`spool_cap`, which the deployment can show as cut short, and prints a line to
stderr when the run ends. A write error on the spool ends the recording the
same way, with the end reason `recorder_error`. The spool is removed when the
deployment has the whole recording, or says not to record. A deployment that
refuses the recording for good while the run goes on stops it at once: Brig
removes the spool and writes no more of the run's output to disk. What the network did
not take stays there until the next recorded run, or `brig recordings flush`,
sends it. Before it sends anything, Brig asks the deployment, with the login
stored now, whether the recording is that login's. If the deployment says it
has no such recording, Brig sends nothing and opens no recording, so output
recorded under one login never goes into a recording of another. A spool is
removed after 30 days only when the deployment says the recording is not that
login's, its details file cannot be used, or the deployment names a position
outside the spool. A spool that only lacks a usable
login stays however old it is. If Brig is stopped between removing a
recording's details file and its spool, the spool stays on disk and is never
sent. A later flush removes it once it is 30 days old. The file with a
recording's details holds no token.

**What the deployment is trusted with.** Only the decision whether to record.
A recording id, a batch size or an offset that the deployment sends is checked
before Brig uses it. An id must be a short token that fits one URL path
segment. A size past a fixed limit refuses the recording. An offset outside
what the spool holds, or an answer that claims more than Brig sent, ends the
upload. A 200 whose body is not the deployment's JSON reply, as a proxy or a
captive portal can send, counts as no answer: Brig waits and sends again, and
does not end the upload or remove the spool for it. Brig prints no text the
deployment sends.

Limits:

- The recorder runs on your own machine. Someone who controls the machine can
  stop it, kill Brig, edit the spool, or send a false recording. A recording is
  not tamper-proof evidence of what happened.
- A run is recorded only when these hold: it is a terminal session, which is
  `brig run` or `brig sh` on hull with your stdin and stdout on the same
  terminal; you are signed in to the deployment, or your sign-in expired and
  you finish the sign-in Brig starts; and no trust-store variable was left
  unaccepted. These are not recorded: a run whose stdin or stdout is a
  pipe or a file, or whose stdin and stdout are different terminals; a run on a
  runtime other than hull, which `BRIG_RUNTIME` can select; a run under
  `--json`, with `--detach`, or for a GUI agent; `brig exec`, which hands over <!-- retired-ok -->
  no terminal; a run for a deployment you did not sign in to, such as one that
  `BRIG_NOFIRE_URL` names; and a run with a trust-store variable that was not
  accepted. No setting exists to turn recording on or off. These exist for
  other reasons, and each leaves a run unrecorded.
- Your stdin and stdout must be the same terminal device. A run started with
  `</dev/tty` uses a different device that names the same terminal, and is not
  recorded.
- A recording can end early. At the spool limit Brig adds a marker to the
  recording, closes it and says so when the run ends. When the deployment says
  not to record, Brig says so when the run ends.
- A recorded run keeps Brig between you and the command, so two things differ
  from an unrecorded run. If your stderr is not the same terminal as your stdout
  (a file, a pipe or another terminal), the command's stderr stays that file,
  pipe or terminal, and it is not recorded. Ctrl-Z does not stop the command:
  your terminal is in raw mode, so the key reaches the command's own
  pseudo-terminal as a byte, and the stop signal that terminal raises is
  discarded because the command is the leader of its own session. In an
  unrecorded run the terminal itself sends Ctrl-Z to the run's foreground
  process group, which holds hull, so the signal reaches hull.
- A process that runs as you can read the token and the spool.
- Brig Community records nothing.

## Telemetry

`brig telemetry off` (or `DO_NOT_TRACK=1`) turns telemetry off everywhere it
runs. Brig sends anonymous usage events and crash reports to NOFire AI, on
macOS and Linux. On macOS, hull also reports the boot, lifetime and resource
use of the sandboxes Brig runs. [Telemetry](telemetry.md) shows how to check
the current state, and lists what an event carries field by field.

Telemetry must not cross the boundary that Brig protects. Brig's own events
carry the fields [Telemetry](telemetry.md) lists. The events hull sends
follow
[hull's stated commitment](https://github.com/brig-sh/hull/blob/main/docs/telemetry.md),
which this repository does not verify. Together they:

- exclude host paths, repository names, command arguments and agent prompts
- exclude secret names and values, image references, network destinations
  and file metadata
- send the name of an agent profile of your own only as a salted hash, which
  anyone who guesses the name can compute too
- drop IP addresses at ingestion and keep raw events for a year

To check that yourself:

- `HULL_TELEMETRY_DEBUG=1` prints payloads to stderr and does not send them,
  for Brig's events and hull's alike.
- The install identifier is a random value stored in
  `~/.hull/telemetry.json`. Delete the file to rotate the identifier.
- Crash reports queue in `~/.hull/crashes/`, and events not yet sent in
  `~/.hull/outbox/`. You can read or delete them there before they are
  uploaded.

If you find an excluded item in a payload, that is a bug. Report it as
[SECURITY.md](../SECURITY.md) describes.

## Things brig does not claim

### Network egress

To restrict egress, attach a policy on `hvi`, or on Linux.
`--network offline` is the one posture with no route out at all, on every
backend.

Brig does not sandbox the agent from the network by default, on any backend.
A sandbox with no policy has unrestricted egress, and that is what
`brig run <agent>` gets on a fresh install.

| Backend | Where a policy is enforced |
| --- | --- |
| `hvi`, hull on Linux | At the network gateway Brig gives that sandbox |
| `vz`, `qemu` | No policy is available. Outbound traffic is whatever the runtime allows |

That enforcement point is outside the guest's kernel.

The runtime Brig ships refuses to boot a policy it cannot enforce, and does
not boot that sandbox unconstrained (see
[Networking and egress policy](policies.md)). That refusal is the adapter's
own choice, not a guarantee Brig imposes on every runtime it will ever
drive. The one exception is `--network offline`: a sandbox with a policy and
no route out satisfies every rule set, so no backend refuses it.

### Host services

The one control is an egress policy on `hvi`, with
`default: deny` and no `cidr` allow for the host's own ranges.

Brig does not say whether the guest can reach services bound on the host
itself, such as a dev server, a local model, an MCP server or a metadata
endpoint. With no policy bound, Brig adds nothing to narrow that. What the
guest's network reaches is the runtime's default. Whether that includes the
host is unmeasured on every backend.

A run with a route reaches one host service by design: the credential
broker, at `brig.internal` on port 443. A run with a route that vends also
reaches the broker at `169.254.170.2` on port 80. Brig adds no `allow`
rule for it. The rest of `169.254.0.0/16` is refused on `hvi`. A connection to `169.254.170.2`
reaches only the broker. See [Transports](broker.md#transports).

### Sandbox to sandbox

If two agents must not reach each other, run both with `--network isolated`
on `hvi`, or on Linux. On `vz` and on `qemu`, where that
posture is refused, run them on separate hosts.

`isolated` is the guarantee. It is the default for new `hvi` and
hull on Linux sandboxes unless another posture is named (see
[Network posture](#network-posture)). `--network isolated` also moves an
existing shared sandbox onto it.

`isolated` gives the sandbox a network of its own. No other sandbox is on
that network, whatever the backend does with a shared one. A sandbox that
carries an egress policy is isolated whether or not it asked to be.

`isolated` is **refused** on `vz` and on `qemu`, where Brig owns no network
to give. A run that asks for it there is stopped and told which backend
implements it. It is never booted onto the shared network under a row that
claims otherwise.

hull on Linux gives each networked sandbox a hull network gateway, as `hvi`
does on macOS: one of its own when it is isolated, and one shared gateway for
every `shared` sandbox. Brig never puts a sandbox on hull's own CNI bridge,
where every sandbox is on one L2 segment whatever its posture. A gateway
needs `hvi`, so a networked run on another monitor is refused. hvi joins the
gateway as the image's user, and only the user who runs Brig may write to
its socket. So a guest whose image user maps to another host user has no
network at all. On a rootless install that is any image with a non-root
`USER`. Brig prints hull's warning when that happens.

An egress policy is enforced on that gateway, as on `hvi`. A run on
2026-11-18 on brig-standalone-linux v0.1.0-rc22 (hull `4bf76a6`, urunc
`5c6bc70`, hvi 0.1.0-rc.3) served `example.com` and `www.example.com` and
refused `github.com` and `one.one.one.one`, and the gateway logged the
refused queries. See
[the measurement](manual-tests/egress-policy-hull-linux.md). A divert,
`brig.internal` and a published port ride the same gateway, as on `hvi`.
The same run showed the gateway answering `brig.internal` with its own
address, diverting its port 443 and `169.254.170.2:80` to their sockets,
refusing a gateway port with no divert, and installing and withdrawing a
published port through its API. See
[the record](manual-tests/hull-linux-gateway-2026-11-18.md).

The guarantee is about reachability, not resources. An isolated sandbox
costs one more network on the host. `brig rm --all`
prunes them.

Brig bounds a sandbox's memory and CPU count, and the ulimits a profile sets
on hull on macOS. It bounds no task count, disk use, stdout volume or wall
time for the sandbox as a whole. `brig info` names, in its `BUDGETS` row, the
budgets the runtime enforces. On hull that is none today.

Brig does not promise that one sandbox cannot reach another under a `shared`
network. A sandbox gets `shared` in these cases:

- A flag, a setting or a profile chooses it.
- An older sandbox keeps it, if it was recorded or recovered from the
  runtime.
- `vz` and `qemu` use it when no posture is named.

Whether the shared network forwards traffic from one guest to another is the
runtime's behaviour, not Brig's. The measurements are in
[Manual test: can one sandbox reach another?](manual-tests/sandbox-reachability.md).

| backend | can one sandbox reach another? |
| --- | --- |
| `hvi` on macOS | **yes.** Measured on 2026-09-27 with brig v0.3.0 ([#364](https://github.com/brig-sh/brig/issues/364)): one sandbox fetched a file over HTTP that only the other served. With `--network isolated` on both, the same request timed out. An earlier hull release gave "no" on the shared network. What changed the answer is not known |
| `vz` on macOS | not measured on a current hull |
| `qemu` on macOS | not measured. It takes its network from vmnet, as `vz` does |
| Linux, hull/urunc microVMs | **yes** on `shared`. Measured on 2026-11-16 with hull `28f4238`, urunc `5c6bc70` and the `hvi` of brig-standalone-linux v0.1.0-rc21: one microVM fetched the other's marker over the shared gateway. With each on a gateway of its own, the same request timed out while an outbound connection and the listener's self-check passed. Before Brig moved hull on Linux to the gateway, a sandbox was on hull's CNI bridge, where one sandbox reached another's listener whatever posture either had |
| Linux, nerdctl/urunc microVMs | **yes** on `shared`. On 2026-09-30, one microVM fetched the other's HTTP marker. On separate isolated networks, the same request timed out while connection controls passed. The [ARM run](manual-tests/sandbox-reachability.md#2026-09-30-linux-arm64-under-qemu) used documented console and runtime setup workarounds. The [amd64 run](manual-tests/sandbox-reachability.md#2026-10-02-linux-amd64-with-the-stock-runtime) on 2026-10-02 gave the same results with the shipped runtime, unmodified |

So on Linux and on `hvi`, two agents on `shared` that you gave *different*
credentials can each reach whatever the other is listening on. That is a real
hole in the [narrow blast radius](#what-is-still-exposed), which is narrow
per guest home and per token, not per sandbox.

The `hvi` answer changed between two measurements, and nothing in Brig
noticed at the time. Do not treat any answer about `shared` in the table as a
property of Brig.

### MCP servers

A policy can attach remote MCP servers to a `claude-code` run with
`spec.mcp`. See [MCP servers](policies.md#mcp-servers). The broker holds the
credential of each server and the guest holds an MCP token. The plan, and the
approval prompt of a target, list each server with its upstream, its secret
and its tools.

What this does to the two promises:

- No host directory is added to the guest. A server is reached over HTTPS at
  `brig.internal`, and the broker holds its connection.
- The credential of a server is never in the guest: not in the environment,
  in argv, in `/brig/mcp/mcp.json`, in the guest home or in a response body
  that echoes it. A profile that binds the secret of an MCP credential has
  the binding dropped. The MCP token is a capability for the MCP servers of
  one sandbox. It is signed with a key of its own, `mcpkey`, so it is no
  route token, and a route token is no MCP token. It
  lasts at most 12 hours, travels in the environment of one exec and never
  in argv, and `brig stop`, `brig rm` and a fresh boot of the sandbox revoke
  it. So does the next exec after the policy is detached, and an exec whose
  policies name other servers revokes it before it registers them. See
  [the broker](broker.md#mcp-servers).
- A build can supply the credential of a preset server in place of a
  secret. The broker gets the token by running the `brig` installed beside
  it, and only if that file, its directory and every directory above it are
  owned by you or root and no other user can write them. The registration
  does not name the helper. The broker runs a private copy of the `brig` it
  verified when the run registered from the host, because a sandbox that can
  write the original, such as through a checkout mounted read-write, writes
  it as you. The broker sends the supplied token only to a preset server, never
  to a server with a `url` you wrote, to another server or to a route. The
  address it sends to is the build's, and must be one a policy could name.
  The broker holds the supplied token in memory until shortly before it
  expires, and drops it when a sandbox registers its source again and when
  the last sandbox that uses it is removed or revoked. The broker replaces the supplied token in a response, as it does
  any credential. A secret that a supplied credential replaces stays out of
  the guest. A run whose build supplies no credential refuses a preset server
  with no `credential.secretRef`.
- A server can take a granted credential in place of a secret. Then the
  build supplies none for it, and somebody other than you can place the
  value. See [Granted credentials](#granted-credentials).
- The plan and the approval show the source's name and its address, with
  any character a terminal would not show as itself escaped. A step of the
  build that may ask you something runs only after the approval.
- In Brig Enterprise, the `nofire` preset sends a token derived from your
  `brig login` instead of a secret from your store. The helper exchanges the
  login only for the MCP URL that the deployment publishes. The helper prints
  only the derived token, and no login token appears in its output or its
  errors. The broker and the guest cannot open the login store. A
  deployment's MCP URL that is not printable ASCII is refused. [The NOFire AI
  login token](#the-nofire-ai-login-token) covers the login.
- NOFire AI enforces the scope of the derived token and its cutoff at
  logout. It is scoped to MCP, NOFire AI's API refuses it, and it cannot be
  exchanged again. NOFire AI checks the login on every MCP call, so `brig
  logout` ends it on the next call. Brig does not check the scope.
- The lifetime cap is enforced by both. NOFire AI issues the derived token
  for at most 168 hours and never beyond the login. Brig holds it for at most
  168 hours whatever lifetime NOFire AI states.
- A tool the policy does not name never reaches the server. `tools/call`
  checks the tool, `tools/list` is cut down to the allowed tools, and the
  broker refuses any method that could act around the list.
- The `nofire` preset sends NOFire AI the name of the sandbox that makes each
  call, in a `Brig-Sandbox` header, such as `Brig-Sandbox: brig-7f3a`. It is
  the name in the `SANDBOX` column of `brig ls`, which the broker writes on
  the sandbox's audit lines. It lets NOFire AI tell which sandbox made a
  call, and match it to the sandboxes Brig Enterprise reports. No other
  server gets the header: not another preset, and not a server with a `url`
  you wrote. No policy field turns it on. The broker never forwards a
  `Brig-Sandbox` that the guest sends, on any server, whatever
  `inject.headers.allow` says.

What it does not do:

- **The server sees whatever the agent sends it.** The broker enforces which
  tools run. It does not read the arguments. An agent that holds a
  credential, or that a prompt-injected page steers, can send a tool's
  arguments to the server, and the server's answer goes back to the agent. A
  tool that an MCP server runs on the data it is given is the server's.
- **The sandbox name is a name the host states, not proof.** The broker
  takes it from the sandbox's registration, never from the guest, and signs
  nothing. It tells NOFire AI which sandbox the host says made a call. It
  does not prove that the host told the truth: a process that runs as you
  can register a sandbox under a name of its choosing and call through it.
- **`"*"` allows a tool the server adds later.** `tools.allow: ["*"]` is the
  one wildcard. It allows every tool the server has at the time of a call,
  including a tool added after you read the list. `brig policy check` warns
  for it. Name the tools instead.
- **Redaction catches an echo, not an encoding.** The broker replaces the
  credential in a response when the server echoes it back, in the spellings
  a JSON string gives it. A server that encodes the credential on purpose,
  such as in base64, is not caught, and it already holds the credential.
- **A repository policy can name any secret in your store.** It can attach an
  MCP server only through a preset, and a preset's destination is fixed, so
  the secret goes only to that address. A credential the build supplies goes
  to the build's address instead. Which secret it names is the
  repository's choice. The plan and the approval show the secret's name.
  [Limits of the approval](#limits-of-the-approval) has the rest.
- **The helper check trusts root and the admin group.** A directory that
  root's group, or on macOS the `admin` group, can write passes the check,
  since their members can become root. Another user who can write the
  helper, its directory or a directory above it, by mode or by a macOS ACL
  entry, fails it. Install `brig` and `brig-broker` in a directory that only
  you or root can write.
- **What a supplied token grants is not Brig's.** Brig checks where the token
  goes and that the helper is yours. What the token allows, and how long it
  lasts, is up to the build and the service that issued it. A process that
  runs as you can run the helper too.
- **A process that runs as you can ask for the NOFire AI MCP token.** It can
  run the helper, or read the login from the keychain, as it can read your
  other keychain items. The derived token is the weaker of the two: NOFire
  AI scopes it to the MCP server, and it lasts until you run `brig logout`,
  up to its 168 hours.
- **`stdio` and OAuth MCP servers are not supported yet.** A server with
  `transport: stdio` is refused. A server that signs in with OAuth cannot be
  given a static token. An MCP server that you add to the guest by hand holds
  its own credential in the guest, outside both promises.

### Agent plugins

A profile or a Brigfile target can list agent plugins. See
[`plugins`](profiles.md#plugins). A plugin is code and instructions from a
repository that someone else may control. Brig runs the agent's installer in
the guest and never downloads or reads the repository on the host, so a
plugin reaches what the agent reaches and no more. Neither promise moves.

What it does not do:

- **Brig does not check what a plugin contains.** A plugin can carry hooks
  that run commands and instructions that steer the agent. It can use every
  credential and route that the agent can.
- **A full commit SHA in `ref` pins the repository, not all of its code.** A
  repository can be a marketplace whose entries point at other repositories,
  and the installer takes those at the version they have then. With no ref, a
  branch or a tag, the repository itself can change too. Whoever can push to
  any of them changes what the next new guest home gets.
- **The plan and the approval show the repository and the ref**, not the other
  repositories. A profile can also bring its own install script, which need
  not install from the repository it is given. The plan says so, and the
  approval covers the script.

### Terminal output

What the agent writes to your terminal can do more than draw. A few escape
sequences make the terminal answer, and the answer lands on standard input.
An agent that read a hostile README can try any of these:

- An OSC 52 query reads the system clipboard. An OSC 52 write sets it.
- `tmux` and `screen` forward DCS sequences verbatim to the *outer* terminal.
- A cursor-position query makes the terminal type its reply onto your shell's
  standard input.

Brig itself filters nothing. Whether the bytes are filtered depends on the
runtime that gets the tty.

| Command | Filters control sequences? |
| --- | --- |
| `brig run`, `brig sh` on macOS | Yes. hull filters what reaches your terminal |
| `brig run`, `brig sh` on Linux | No. Every byte the agent emits reaches your terminal emulator unexamined |
| `brig run` with `--json` | As without it. Brig reads nothing the agent prints and writes nothing to it |
| `hull exec`, `hull logs` | Yes. hull stays in the middle of that stream |
| `brig logs` | Yes, by default. It reads a log back and does not drive a terminal. `--raw` turns the filter off and hands you the bytes with that surface intact |

hull's filter keeps a terminal agent working. Color, cursor movement, mouse
tracking, bracketed paste and the alternate screen pass through. It drops
the sequences that ask the terminal for a reply or reach past the display:
OSC 52 queries, OSC 1337, palette queries, device and status reports,
window reports, and DCS, SOS, PM and APC strings. It filters only when the
output is a terminal. A pipe or a file gets the bytes as they are. In a
recorded run of Brig Enterprise, Brig's relay sits between hull and your
terminal and copies what hull emits unchanged, so hull's filter still applies
to what you see and what is recorded.

Two things still pass on macOS:

- **OSC 52 writes.** That is how vim, tmux and agents copy, and blocking it
  broke copy and paste. A guest can set your clipboard, and what it set
  reaches whatever you paste into next.
- **C1 controls spelled as UTF-8.** hull drops them as raw bytes, but not
  yet in their two-byte UTF-8 form
  ([brig-sh/hull#17](https://github.com/brig-sh/hull/issues/17)).

`HULL_TERMINAL_FILTER=off` turns hull's filter off and gives the guest your
terminal. Use it when the filter gets in the way, and do not leave it set.

On Linux, or with the filter off, run Brig inside a terminal you are willing
to lose if terminal output matters for your threat model.

### Files the host runs later

Brig does not stop the agent from writing a file that the host runs later.
The project is mounted read-write, `.git` included, so a hook or a program
named in `.git/config` runs on the host at your next git command there. Brig
names a change to those files at the next brig command for the sandbox, and
a git command run before that is not warned about. See
[What the host runs from the project](#what-the-host-runs-from-the-project).

### Diagnostic reports

`brig report` writes a file that you can attach to a public issue. It masks
credentials by their shape: Anthropic keys, GitHub tokens, Authorization,
Bearer and Basic values, JWTs, Brig's own session tokens, secret fields in
JSON, also when the JSON is escaped inside a string, `NAME=value` where the
name ends in TOKEN, KEY, SECRET or PASSWORD in any case, and AWS key IDs. It
does not read the secret store, so it cannot mask a value by what the value
is. A credential of another shape that a log or the guest printed stays in
the file. `brig report` lists the lines that hold a string that looks random
and was not masked, but it cannot tell a credential from other random text.
Read the report before you post it.

The file is 0600, in `~/.brig/host/reports` unless `-o` names another
place. No sandbox mounts that directory. `brig report` creates the file new
each time, so it refuses a file or a link that is already at that name.

### Where a Brigfile sends a secret

Brig does not choose the upstream of a route that a repository wrote, and
does not check that the upstream is the service the route's name or its
guest variables suggest. The plan shows the upstream, the secret and the
variables, and your approval is the control. See
[Limits of the approval](#limits-of-the-approval).

### The guest home

Brig does not protect the guest home from the agent. Everything in there is
writable, because that is where the agent works.

### Spending

Brig does not stop an agent from spending your money. The `deny` list keeps a
metered key from being forwarded by accident, which is a much smaller
promise.

## Trust assumptions

Brig narrows what an agent can reach. You must still trust five things.

**The guest image, and whoever publishes it.** An image under
`ghcr.io/brig-sh/` is checked against a specific build workflow. An image Brig
did not publish boots on a warning under the default mode. `BRIG_VERIFY=off`
turns the check off for either kind (see
[Verification modes](#verification-modes)). In each case, the image is code
that runs with your credentials.

**The profile author.** A profile names the image, the volumes it hostmounts,
and any `files:` binding, the one channel the `deny` list does not cover. A
profile is only as careful as its author. For a Brigfile target, that author
is whoever wrote the repository, and the [approval](#brigfile-targets) is
where you accept what they ask for.

**hull.** The kernel boundary, whether the shared network
forwards traffic between guests, and every device and namespace decision
belong to the runtime, not to Brig. Brig reports what it resolved. It
neither hardens nor weakens what the runtime does.

**Brig itself.** Brig runs as you, on the host, outside the sandbox. A
resolved credential is in its process memory as plaintext for the run's
lifetime. Brig clears that memory on the way out, as defence in depth, not a
control. Brig does not claim to protect against a process that already
holds your credentials in memory.

**brig-broker.** The broker runs as you, on the host. It holds the private
key of a route's client certificate in its process memory, parsed, while a
registered route names the secret, and drops it when the last such route
goes. A process that can read the broker's memory can read the key. It
holds the value of each live [grant](#granted-credentials) the same way,
and takes a grant from any process that runs as you.
