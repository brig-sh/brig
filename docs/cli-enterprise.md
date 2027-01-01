# Brig Enterprise command line reference

Brig has two editions, built from the same source. Brig Community is the
Apache 2.0 edition that [Command line reference](cli.md) documents. Brig
Enterprise adds the commands on this page, which sign you in to NOFire AI and
send the recordings your organization asks for. Its source is in
[enterprise/](../enterprise/), under its own license. To install it, see
[Brig Enterprise](install.md#brig-enterprise).

`brig version` names the edition you have:

```console
$ brig version
brig v0.3.0 (91b0c7b, 2026-09-26, go1.26.0, darwin/arm64, enterprise)
```

The `nofire` MCP server of a policy also uses your sign-in, with no
`credential` in the policy. [The nofire MCP
server](#the-nofire-mcp-server) says how.

All other verbs, flags, exit codes and environment variables are the same in
both editions. One thing differs for a run: when you are signed in and your
organization turned recording on, Brig Enterprise records it. [Session
recording](#session-recording) says when.

## Verbs

### `brig login`

```bash
brig login [URL] [--browser | --device] [--ttl DURATION]
```

`brig login` signs you in to a NOFire AI deployment and stores the token in
your keychain, one token for each deployment. Brig Enterprise reads it for three
things: `brig logout`, [session recording](#session-recording), and [the nofire
MCP server](#the-nofire-mcp-server). To log an
agent in, see [Logging an agent in](authentication.md).

The deployment is the `URL` argument, else `BRIG_NOFIRE_URL`, else
`https://my.nofire.ai`. A deployment that comes from `BRIG_NOFIRE_URL`, and
is not the default, is confirmed with `Continue logging in to <URL>? [y/N]`
before Brig contacts it. Without a terminal, Brig refuses; pass the URL as
an argument instead.

These environment variables also change where the sign-in goes:

- `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the certificates Brig trusts.
  Whoever sets them can add a CA and read the sign-in. When either is set,
  Brig prints
  `Trusting certificates from <value> (from SSL_CERT_FILE)` and asks the same
  question for every deployment, including the default. It asks once, even
  when `BRIG_NOFIRE_URL` also needs confirming. Without a terminal it refuses
  with
  `SSL_CERT_FILE is set, and brig login needs a terminal to confirm it. Unset SSL_CERT_FILE, or run brig login from a terminal`. Go reads
  these variables on Linux only, but Brig asks on macOS too. If you answer
  yes, Brig keeps the name and value of each variable with the token, as an
  absolute path, and the question names that path.
  [Session recording](#session-recording) uses that, and `brig logout`
  removes it.
- `HTTPS_PROXY` (or `https_proxy`), and `HTTP_PROXY` for an `http`
  deployment, send the requests through a proxy. Brig prints
  `Using the proxy <URL> (from HTTPS_PROXY)`, without the proxy's user name
  or password, and does not ask. TLS runs end to end through the proxy, so
  the proxy sees the host Brig connects to, not what it sends.
  `NO_PROXY` is honoured. `brig logout` and `brig host enroll` print the same
  notice.

| Flag | Meaning |
| --- | --- |
| `--browser` | signs in through a browser on this host |
| `--device` | prints a code to enter on another device |
| `--ttl DURATION` | asks for a token lifetime, in `h` or `d`, such as `12h` or `30d` |

With neither `--browser` nor `--device`, Brig opens a browser. On a headless
host, an SSH session or Linux with no display, it uses the device code
instead. The flags override that choice, and cannot be combined.

A deployment can grant a shorter lifetime than `--ttl` asks for. Brig prints
the lifetime it got and exits `0`.

The token is stored in the OS keychain under the service `sh.brig.login`.
Brig has no plaintext fallback: with no keychain, `brig login` fails before it
contacts the deployment. If Brig cannot store the token, or you press Ctrl-C
after the deployment issued it, Brig revokes the token and does not store
it. If that revocation fails, the token stays valid until it expires.

A second login to the same deployment replaces the stored token and revokes
the previous one. If that revocation fails, the login still succeeds, and
Brig prints a note to revoke the earlier token from the dashboard. See [The
NOFire AI login token](security.md#the-nofire-ai-login-token) for how the
token is protected.

After the token is stored, `brig login` enrolls this host with the deployment.
It sends the host name (the OS host name, or the value of `BRIG_HOST_NAME` when
set), the OS machine id (and on macOS the hardware serial
number) and the Brig version, with the new token. The deployment answers with a
host key, which Brig keeps in the keychain under the service
`sh.brig.hostlease`, one item for each deployment, together with the host
record and the deployment's public signing key. The key is an RFC 10073
ML-DSA-87 and ECDSA P-384 composite (`mldsa87-ecdsa-p384`), and its key id
must be the first 16 hex characters of the SHA-256 of the public key bytes;
Brig refuses any other algorithm or key id. Brig pins that signing key at
the first enrollment. If a later enrollment returns another key, Brig keeps the
old record and says so. To accept the new key, run `brig logout`, then
`brig login`.

`BRIG_HOST_NAME` takes 1 to 253 ASCII letters, digits, dots, dashes or
underscores, and must start with a letter or a digit. Brig lowercases the name
before it sends it. A value that breaks the rule fails `brig login` before it
contacts the deployment, and Brig does not fall back to the OS host name.

Enrollment never fails the login. If the deployment has no enrollment route,
answers with an error or does not answer within 10 seconds, `brig login` prints
`Host enrollment skipped` with the reason, and you are still signed in. If the
deployment says it revoked this machine's enrollment, Brig keeps the sign-in
and keeps a revoked marker in the host record, with the pinned signing key and
without the host key. While the marker stands, `brig run`, `brig sh` and
`brig exec` do not start and say the host is revoked, and `brig host status` <!-- retired-ok -->
shows the lease state `revoked`. A run that gets a `host_revoked` answer to its
lease request keeps the same marker. An enrollment that the
deployment accepts later replaces the marker, and `brig logout` deletes it.

A host the deployment contained, after a kill or a credential revoke, is not
revoked: an administrator of the deployment can release it. If the deployment
says it contained this host, `brig login` keeps the sign-in and the host record
as they were, keeps no marker, and says an administrator can release the host,
after which you run `brig login` again. A run that gets a `host_revoked`
answer with the reason `contained` to its lease request does not start,
keeps no marker either, and asks the deployment again at the next run.

A host whose key the deployment turned off, by an administrator or because
two batch chains were signed with one key, is not revoked either. The
deployment answers `host_revoked` with the reason `key_off`. `brig login`
keeps the sign-in and the host record as they were and keeps no marker. A
run does not start and keeps no marker. Both say to ask an owner or an
administrator to reinstate the host. After the reinstate, run `brig login`
again: it enrolls the host with a new signing key.

If the host record for the deployment is a managed host's, made by
[`brig host enroll`](#brig-host-enroll), `brig login` keeps it, sends no
enrollment request, and prints `Host enrollment skipped` with the reason. You
are still signed in. A host record that Brig cannot read is treated the same
way, as it may be a managed host's. [`brig host leave`](#brig-host-leave)
deletes a managed host's record.

A `URL` argument chooses the deployment for that login only. When the other
commands use another deployment, because `BRIG_NOFIRE_URL` names another one
or is unset and the `URL` is not the default, `brig login` ends with a line
that says which deployment they use:

```
Other brig commands, runs included, use BRIG_NOFIRE_URL, else https://my.nofire.ai. Set BRIG_NOFIRE_URL=https://nofire.example.com for runs to ask this deployment for a lease.
```

When this login did not enroll the host, as when enrollment was skipped or
refused, the line ends after its first sentence.

## The host lease

A host that `brig login` enrolled asks the deployment for a lease at the start
of each `brig run`, `brig sh` and `brig exec`. A lease is a statement that the deployment <!-- retired-ok -->
signed with the key Brig pinned at enrollment. It names this host and this
machine, says when it was issued and when it expires, and may carry a policy
from the organization. Brig checks the signature over the bytes it received,
then the connector, the machine id and the times.

The deployment that a run asks is `BRIG_NOFIRE_URL`, else
`https://my.nofire.ai`, as for `brig login` with no argument. A login with a
`URL` argument does not change it, and `brig login` then prints the line shown
[above](#brig-login). If this host has no host record for the deployment that
the run asks, the run asks for no lease and uses your local policies. When the
host is enrolled with another deployment, the run says so in one line, which
`-q` hides:

```
brig: this host is not enrolled with https://my.nofire.ai, but it is enrolled with https://nofire.example.com. This run asks for no lease and uses your local policies. BRIG_NOFIRE_URL selects the deployment
```

To run under the lease of that deployment, set `BRIG_NOFIRE_URL` to its URL.
Brig finds the other deployments through the leases it keeps, so it prints no
line for one that never gave this host a lease. It prints none for a record
that a run could not use: one revoked by its deployment, a managed host's, one
pinned to a signing algorithm this Brig does not accept, or one made on
another machine.

### What Brig takes from a lease policy

Brig takes two keys from the policy in a lease, and drops the rest:

| In the lease policy | What Brig does |
| --- | --- |
| `egress` | Takes it. The egress of the run is the lease's, wider or narrower than your local policies allow. |
| An `mcp` entry with `preset: nofire`, a `name`, and `tools.allow` that names each tool | Takes it. The run gets the NOFire AI MCP server with those tools. |
| An `mcp` entry with a `url`, an `inject`, a `credential`, a `transport`, another preset, or `*` in `tools.allow` | Drops it, and names it as not enforced. |
| `routes`, and any other key | Drops it, and names it as not enforced. |

An organization can give the agent your NOFire AI identity for the tools it
lists. That is the one thing the policy in a lease adds to a run. It cannot
add a route, bind a secret of your host or name an upstream, so every other
credential the guest gets is still one you named for it. The presets a lease may name are a
list in Brig, and `nofire` is the only one on it.

An `mcp` entry is taken only in this form, with no other key:

```yaml
mcp:
  - name: nofire
    preset: nofire
    tools:
      allow:
        - nofire_search_entities
        - nofire_get_cluster_summary
```

The server uses your own sign-in to the deployment that signed the lease, as
[the nofire MCP server](#the-nofire-mcp-server) of a policy of yours does. Brig
takes the deployment from the host record it verified the lease against. It
does not read `BRIG_NOFIRE_URL` or another login for it, so a lease from one
deployment cannot use your sign-in to another.

If the policy has anything Brig dropped, Brig names it in one line. An `mcp`
entry is named by its place in the list, with the reason:

```
brig: the policy lease:team@12 has rules this build does not enforce on a host: mcp[1] (sets url), routes
```

A lease policy with nothing Brig takes, such as one of `routes` only, or one
whose `mcp` entries were all dropped, binds nothing. It is like a lease with
no policy, and leaves your local policies alone. A lease policy with only an
`mcp` entry that Brig takes is a policy: its server applies.

Beside the policy, a lease can carry a `relaxation`, which holds for a while
and always has an `egress`. Brig takes two optional keys from it:

| In the lease's `relaxation` | What Brig does |
| --- | --- |
| `routes`: sha256 digests of Brigfile routes | A route that the Brigfile of a run declares, and whose row of the run plan has one of these digests, applies until the relaxation's `not_after`. The lease carries no route: a digest that matches none in the Brigfile does nothing. |
| `mcp_tools`: tool names, none with a `*` | Adds the tools to the lease's `nofire` server for the runs that start a sandbox while the relaxation is active. It adds no server to a lease that has none. |

A digest of the block, `extras_digest`, covers the two lists. A list that does
not match it, an entry of another form, or a relaxation with no `egress`
refuses the whole lease. [Relaxing the
egress](#relaxing-the-egress-brig-policy-relax) says how to ask for one.

### Your local policies under a lease

The lease owns the egress of the run when it carries one, and each MCP preset
it names. Everything else in your own policies stays: those of the profile
and the attachments. A policy that a Brigfile declares is the repository's,
and the egress of a lease bounds what it asks the broker to reach.

| In the run's local policies | Under a lease |
| --- | --- |
| Egress rules | Not applied when the lease carries `egress`. Applied when it carries none. |
| A `nofire` MCP server | Not applied when the lease names the `nofire` preset. The lease's server applies, with the lease's tools. A server of yours that has the same name as the lease's is not applied either. |
| Routes of a policy of yours on the host | Applied as in a run with no lease. The broker holds their secrets on the host. |
| A passthrough route of a policy of yours on the host | Not applied when the egress of the lease reaches the route's host: under `default: allow`, or under an allow rule that covers the host. Brig names the route and the host, and the run starts. Applied otherwise. |
| Other MCP servers of a policy of yours on the host | Applied as in a run with no lease, each with its own credential on the host. That includes a server that names a `url` on a host the lease's egress denies. |
| Routes of a policy that a Brigfile declares | Not applied when the lease carries `egress`, except a route that the lease's active relaxation lists. Applied when it carries none. |
| MCP servers of a policy that a Brigfile declares | Not applied when the lease carries `egress`. A Brigfile declares a server through a preset, such as `preset: nofire`, and a preset server is left out like any other. Applied when the lease carries none, except a `nofire` server when the lease names that preset. |

A policy is yours when Brig read it from your policy directory: one that the
profile names, or one that you attached. On `brig run --target`, the policies
of the target in the Brigfile are the repository's. For a target that runs a
profile Brig ships, the policies you attached to that profile apply too, and
those are yours. A route or an MCP server that you want under a lease with
egress goes there: write the policy on the host and attach it with
`brig policy attach`.

The egress of a lease bounds two things: what the guest's own network
reaches, and what a repository asks the broker to reach. It does not bound
what your own policies on the host broker for the guest. The broker reaches
the upstream of a route of yours, and an MCP server of yours that names a
`url`, from the host. So the agent reaches that host through the broker when
the lease's egress denies it: with the requests the route allows, or the
tools the server allows. [The host lease](security.md#the-host-lease) lists
this among the limits.

A secret that a route or an MCP server names never reaches the guest under a
lease, whether Brig applies the route or the server or not. That holds for
your own `nofire` server when the lease's takes its place, and for a route or
a server of a Brigfile that the lease's egress takes out: Brig does not apply
it, and still keeps its secret on the host. A policy bound to the run that
does not load refuses the run, as it does without a lease.

When a run has local policies, Brig prints one line that says what the lease
decides and what stays yours:

```
brig: lease:team@12 decides the egress and the nofire MCP server of this run, and your policies apply for the rest: mine. Not applied: the egress of mine; the MCP server nofire of mine, whose secret nofire-mcp stays on the host (the name nofire is taken by lease:team@12)
```

A run with no local policy prints no such line.

The line says why a server of yours is not applied: the lease has its name,
or its preset when the names differ. It says so whether or not the lease's
server is served in that run. The name stays the lease's through an outage,
so a server of yours with that name does not answer in its place.

On `brig run --target` under a lease with egress, the same line names each
route and each MCP server of the Brigfile that is not applied, with the policy
it came from:

```
brig: lease:team@12 decides the egress of this run. Not applied: the route forge of repo, from brigfile repo (file:.brig/repo.yaml), whose secret forge-token stays on the host. The egress of lease:team@12 bounds what a Brigfile asks the broker to reach; a route you want under it goes in a policy of your own on this host
```

Every MCP server of the Brigfile is left out, a preset server too. The broker
would reach the address of the preset from the host, with your login, where
the lease's egress denies it:

```
brig: lease:team@12 decides the egress of this run. Not applied: the MCP server nofire of repo, from brigfile repo (file:.brig/repo.yaml). The egress of lease:team@12 bounds what a Brigfile asks the broker to reach; an MCP server you want under it goes in a policy of your own on this host
```

### The lease's MCP server and the agent

Only `claude-code` takes MCP servers, and a run with one is on an isolated
network, because the agent reaches the server through the broker. A lease
that brings the server does the same to a `claude-code` run, as a local
policy with an MCP server does. When nothing in your own policies isolates
the run, Brig prints one line that says why it is isolated:

```
brig: the network of this run is isolated, because the MCP server nofire of lease:team@12 is served by the credential broker, which the agent reaches only from an isolated network
```

In the cases below, Brig leaves the lease's server out of the run, says so in
one line, and starts the run. The egress of the lease still applies.

| Case | The line |
| --- | --- |
| The run is of another profile | `brig: the MCP server nofire of lease:team@12 is not applied: brig serves MCP servers only to claude-code, and this run is of the profile codex` |
| The run is offline (`--network offline`) | `brig: the MCP server nofire of lease:team@12 is not applied: an offline run reaches no MCP server` |
| The deployment cannot be reached for the address of its MCP server | `brig: the MCP server nofire of lease:team@12 is not applied: <deployment> could not be reached` |
| The deployment publishes no MCP server | `brig: the MCP server nofire of lease:team@12 is not applied: deployment <deployment> does not publish an MCP server` |

In the first two cases the server does not isolate the run: no run of that
profile, and no offline run, ever gets it. In the last two the run is a
`claude-code` run that gets the server as soon as the deployment answers, so
it keeps what the server needs. The network stays isolated, the lease's
policy stays among the policies of the run, and the agent is still started
with `--mcp-config`. The file it names lists the servers that are served, or
none. When nothing else isolates the run, Brig says why it is isolated:

```
brig: the network of this run is isolated, as it is when the MCP server nofire of lease:team@12 is served: a run keeps that posture while the server cannot be served
```

So a run does not change with what the deployment answers, and neither does
the approval of a [Brigfile target](brigfile.md). The approval covers the
lease's server as the lease declares it: its name, its preset and its tools.
It also covers the deployment that the server signs in at, from the host
record, and the row of the lease's server names it:

```
mcp nofire to https://mcp.example.com/mcp with NOFire AI login (https://nofire.example.com), tools nofire_search_entities, from lease:team@12, signing in at https://nofire.example.com
```

A target that you approved while the server was served starts with no
question while the deployment is unreachable, without the server. A lease
that adds a tool or a server asks again. So does the same lease from another
deployment, once the host is enrolled with it: the agent would act with your
sign-in to a deployment that you approved nothing for. If the approval is
asked for during an outage, it shows the server in a row of its own, as not
served now.

An approval that you gave under a lease with the `nofire` server before Brig
covered the deployment names none, so Brig asks for it once more.

A sandbox that is already running keeps the server it was started with. A
call into it while the deployment is unreachable prints the line above for
itself, and then says that the server stays:

```
brig: the MCP server nofire stays in this sandbox as it was started with: the credential broker keeps the registration it holds
```

Brig sends the broker the servers the lease declares, with no new credential
for the lease's server, and the broker keeps the registration it holds. The
agent that is already running keeps its MCP token. The organization can still
narrow a running sandbox: a lease that no longer names the server, or names
another tool list, replaces the registration at the next call with no
restart, and the tokens minted before it stop working. That holds in an
outage too. The narrower server is then registered when the deployment
answers again.

The broker keeps the registration only when its credential is the lease's
own: one registered for the lease's server, signing in at the deployment the
lease names. A sandbox can hold another credential for the same server. It
was started with your own identical `nofire` server before the lease named
it, or under a lease from a deployment the host was enrolled with before.
Brig does not let that credential answer for the lease's server while the
lease's deployment is unreachable. The call removes the registration and
says so:

```
brig: the MCP server nofire does not stay in this sandbox: the credential broker holds a credential for it that is not the one that signs in at https://nofire.example.com, so the registration it holds is removed
```

The MCP token of the agent that is already running stops working, and the
sandbox has no `nofire` server until a call reaches the lease's deployment.
A `brig-broker` that was started by an earlier Brig does not know how a
lease's server is marked, and refuses to register it. A `brig run` or a
`brig sh` that reached the lease's deployment then stops with an error that
says so. In an outage the call goes on without the server. The broker exits
when its last sandbox is removed, so run `brig stop` on your running
sandboxes once after an upgrade.

Your own `nofire` server stays out of the run in these cases too, so the run
does not fall back to a wider tool list. A local policy of yours that names
an MCP server still refuses a run of another profile, as it does without a
lease: you can detach it.

A `claude-code` run on a runtime that cannot route `brig.internal` to the
broker is refused under a lease with the `nofire` server, as it is with a
local MCP policy. It is refused while the deployment is unreachable too, when
the server would not be served: the run would be refused as soon as the
deployment answers. [MCP servers](policies.md#mcp-servers) says where a run
with an MCP server runs.

`brig plan` and `brig info` do not ask for the lease. They show your local
policies as they apply with no lease.

### The signature and the answers

The lease signature is hybrid: ML-DSA-87, a post-quantum signature, together
with ECDSA on the P-384 curve, as RFC 10073 defines them under the name
`mldsa87-ecdsa-p384`. A lease verifies only when both signatures verify. Brig
accepts no other algorithm, at enrollment or on a lease, and in particular no
Ed25519. A host enrolled before Brig moved to this algorithm keeps an Ed25519
key in its host record, and no lease verifies with it. On that host,
`brig run`, `brig sh` and `brig exec` do not start, and `brig login` keeps the <!-- retired-ok -->
old record and says the signing key changed. To enroll the host again, run
`brig logout`, then `brig login`.

The request is `POST <deployment>/api/v2/control-room/hosts/<connector id>/lease`
with the sign-in's access token, and it has 3 seconds. What happens next
depends on the answer:

| Answer | The run |
| --- | --- |
| A lease that verifies | Starts with the lease's policy laid over your local policies. Brig keeps the lease. |
| The deployment cannot be reached, and the kept lease has not expired | Starts under the kept lease. `-v` prints one line. |
| The deployment cannot be reached, and the kept lease has expired | Starts under the kept lease's policy and says it is out of lease, with the time it expired. |
| The deployment cannot be reached, and no lease is kept | Starts under your local policies and says no lease is held. |
| The host is revoked or marked revoked, the sign-in is not valid, the policy was revoked, the host is unknown, or a fresh lease does not verify | Does not start. Brig says why, and to run `brig login` again or ask an administrator. |
| The host is contained | Does not start. Brig says the deployment contained the host and that an administrator can release it. |

A session of a Brigfile target is not tied to the policy of its lease. A new lease policy, or none, does not stop an existing session from starting: the run is bound to the policy it resolved when it started, and the session's recorded configuration does not cover that policy.

The deployment's refusals are told apart by their JSON error code: `host_revoked` on a 403, `policy_revoked` on a 409, and `unknown_host` on a 404. A 404 with no such code, as from a proxy or a server that has no lease route, is an outage. A contained host is answered `host_revoked` too, with `"reason": "contained"` in the error, so that a Brig that does not read the reason still refuses the run; a `host_revoked` with no reason, or one Brig does not know, is a revocation.

If the host record cannot be read, because the keychain is locked or denies
access, or the record is damaged or names another deployment, there is no
pinned key to verify a lease with. The run starts under your local policies and
Brig prints one line that says the host record could not be read. Only a record
that is not there means the host is not enrolled. If Brig cannot read the
machine id, it prints one line and checks the lease against the machine only as
far as the lease itself allows.

If the sign-in has expired or the keychain does not answer, Brig sends no request and treats it as an outage, and says the sign-in could not be used. A secret store that answers with an error, such as a 403 from a remote one, is treated the same way, and Brig first prints one line that names the store's failure.

A lease that fails verification is never replaced by the kept one. A host that
is not enrolled, or a person who is not signed in, gets the stock behavior and
no output, with one exception: a run on a host that is enrolled with another
deployment prints the line shown in [The host lease](#the-host-lease), signed
in or not.

Brig also refuses a lease whose policy `head_seq` is lower than the highest one
it accepted for that deployment and scope. At that same `head_seq`, it refuses
a lease that carries a relaxation and was issued before the newest lease it
accepted there, so a replayed lease cannot bring back a relaxation the
deployment ended.

Brig keeps these files, none of them secret, in `host/` under its state
directory (`~/.brig`, or `BRIG_STATE_DIR`), as 0600 files in a 0700 directory:

| File | Holds |
| --- | --- |
| `lease-<id>.json` | The last accepted lease of a deployment: the signed bytes, the signature and the key id. Brig verifies it again each time it loads it. |
| `floor-<id>.json` | The highest `head_seq` accepted for each policy scope of a deployment, and the `issued_at` of the newest lease accepted at it. A file without `issued_at`, written by an earlier Brig, still loads. |
| `runs.jsonl` | One JSON line for each attached run that started on an enrolled host, with the sandbox, the image digest, the policy scope and revision, and the lease state (`current`, `out_of_lease` or `none`). Brig writes it when the run attaches, so a `--detach` run, a `--json` run, a graphical agent and a runtime other than hull write no line. |

`<id>` is the first 16 hex digits of the SHA-256 of the deployment URL. A
failure to write `runs.jsonl` prints one line and never stops the run. `brig
logout` deletes the lease and the floors of its deployment. It keeps
`runs.jsonl`.

### Relaxing the egress: `brig policy relax`

```bash
brig policy relax [--lift all | --allow-host HOST ... | --allow-cidr CIDR ...]
                  [--routes [--target T]] [--allow-tool NAME ...]
                  [--ttl 1h] --reason TEXT [URL]
brig policy relax status [ID] [URL]
brig policy relax end [ID] [URL]
```

`brig policy relax` asks the deployment this host is enrolled with to relax
the lease policy for a while. Give at least one flag of egress, `--routes` or
`--allow-tool`. `--lift all` lifts the egress rules; each `--allow-host` or
`--allow-cidr` allows one more destination.
`--ttl` is from 1m to 8h, 1h when omitted. `--reason` is required, at most 500
bytes. The command prints the relaxation id and the policy invocation id, then
asks for the decision every 5 seconds and prints it. Ctrl-C stops the waiting
and leaves the request filed.

`--routes` asks for the routes that the lease's egress leaves out of a run:
those of the policies that the target declares in the Brigfile of the current
directory. `--target` names the target. Without it, Brig takes the Brigfile's
`defaultTarget`. Brig prints each route it asks for and sends its row, as the
run plan describes it, with the sha256 digest of that row. The row also has
`routeDigest`, a sha256 digest of the whole route with its preset applied,
which the run plan does not print. Brig refuses the request, and sends
nothing, when:

- a route vends cloud keys, as the `aws` preset does. The guest would hold
  keys with an expiry of their own, which can outlive the relaxation
- a route has a [granted credential](security.md#granted-credentials), is a
  passthrough route, or is of a [mode](broker.md) that the broker cannot end
- the target has no route, or more than 16
- the policy in the kept lease sets no egress, so no route is left out

`--allow-tool` adds one tool to the lease's `nofire` server. A name is 1 to 128
of `A-Z`, `a-z`, `0-9`, `_`, `.` and `-`, so there is no wildcard. Repeat the
flag for more, up to 16.

`brig policy relax status` shows a relaxation, with its routes and tools, and `brig policy relax end`
ends one early. With no ID, both take the request this host filed last, until
it ends or a lease carries it, else the relaxation in the kept lease.

A sandbox always boots under the base policy. The relaxation reaches it by an
egress swap, with the relaxation's `not_after` as a deadline that the
sandbox's egress enforcer holds: at `not_after` the base comes back with no
Brig process alive. Only a sandbox that booted under the lease policy's scope
is relaxed. A sandbox that booted under your local policies is not.

The swap needs a runtime that can make it:

| Runtime | Swaps egress |
| --- | --- |
| hull on Linux, from the runtime bundle `install.sh` installs | from bundle `v0.1.0-rc27`, which builds hull `91932d8` |
| hull on macOS | from a hull built at or after `1dc8510`; the `v0.3.3` release cannot |
| a sandbox on the shared network, on any runtime | no, since its rules cover every sandbox on that network |

A sandbox keeps the gateway it booted with. After `install.sh` moves the Linux
runtime bundle to rc27, a sandbox that was already running still cannot swap:
stop it and boot it again.

On a runtime that cannot swap, the sandbox keeps the base egress, and the run
prints the egress-only line shown below.

A run applies the relaxation only when the kept lease grants the `report`
capability and no stop marker stands for the reporting agent, since only that
agent can end a relaxation early. Otherwise the run stays on the base policy,
and Brig prints one line that says the relaxation was not applied and why.
The run writes its `runs.jsonl` line, which names the relaxation, before the
swap. If that line cannot be written, there is no swap, and Brig ends the
relaxation's routes, with one line for each route it ends. When the runtime
was found, Brig also prints that the run is on the base policy; when it was
not, Brig prints the egress-only line below instead.

If only the swap is not possible, because the runtime cannot be found or
refuses it, the line names the egress alone. The relaxation's routes still
apply when the boot was given them and the kept lease still holds them:

```
brig: the relaxed egress of <id> was not applied to <sandbox> by this run (<reason>)
```

The line is about this run only. When the failure was the run's own, such as a
runtime it could not find, and the run's journal line was written, the
reporting agent can still put the relaxed egress in force on its next tick.
When the runtime cannot swap at all, or the journal line was not written, the
egress stays on the base policy: the agent relaxes only the boots it finds in
the journal.

While a sandbox is live and the kept lease carries a relaxation, or a request
this host filed has not ended and no lease carries it yet, the reporting agent
renews the lease every 60 seconds instead of at half its lifetime. A request
filed more than 8 hours ago no longer holds this cadence. On each tick, every 10
seconds, the agent puts the relaxation in force on the running sandboxes that
booted under the lease's scope. It reverts a running sandbox whose
`runs.jsonl` line names a relaxation that is no longer the kept lease's active
one, including when the lease has none, and sends a `reverted` line for it.
After `brig logout`, a refusal, a revocation, a failed gate check, or a new
`brig login`, the agent puts the base back on the sandboxes it relaxed before
it exits.

A secret store that does not answer, such as a remote store that is down, is
not a failed gate check. The agent goes on with the host record it holds, still
checks the stop marker, the lease and the machine, and logs what failed. A
sign-in it cannot read for that reason is retried on the renewal back-off. If
the deployment refuses the agent while the store fails, the agent exits
without writing the stop marker, so the next run starts one that asks again.

An early end reaches the host only through a fresh lease. While none can be
fetched, as with an expired sign-in or the deployment out of reach, the
relaxation stays until the kept lease expires, when the agent stops and puts
the base back, or until the relaxation's `not_after`, whichever comes first.

#### The routes and tools of a relaxation

Brig decides them once, when a run starts its sandbox. A sandbox that was
running before the approval gets neither, and the run that joins it says so.
The run also says so when the sandbox was started under the same relaxation but
without a route that the relaxation allows and the Brigfile declares. To get
them, stop the sandbox with `brig stop` and run it again.

A run that has to restart a running sandbox decides them again, by the
relaxation that is active then. A route that the relaxation no longer lists is
not registered. When the restart is for a change of `--network`, the run gets
what a first run would. For any other restart, such as a sandbox that does not
answer, the run of a profile gets the added tools. It gets no route that it left
out when it began, and Brig says to stop the sandbox and run it again for those
that the Brigfile declares. The run of a target gets only what it was approved
with, and Brig says how to be asked for the rest.

If another run starts the sandbox again while this one waits, for example at a
prompt, and the two do not have the same routes and tools of a relaxation, Brig
refuses this run and registers nothing. Run the command again.

A Brigfile route applies when the digest of its row is in the relaxation. It
must also pass the [rules for a repository's
routes](brigfile.md#what-a-repository-policy-may-not-set), as in a run with no
lease. The row carries a digest of the whole route, so any edit that changes
the route after the approval drops it, and that route only. The line that
starts with `Not applied` names it.
The run prints which routes and tools it got and the `not_after`. A target
whose approval did not cover the route or the tool is asked again.

A target is asked again after the relaxation ends, too. A run that joins the
sandbox then declares the lease's own tools, and a run that starts one declares
neither the routes nor the tools, so the approval digest is another one. At a
terminal, Brig shows the plan and asks once. Under `--json`, or with no
terminal, the run is refused until you pass the new digest with `--approve`. A
relaxation that added only routes does not change the digest of a run that joins
the sandbox.

The broker holds the `not_after` of each route and refuses its requests from
then on. See [The end of a route](broker.md#the-end-of-a-route). When the
relaxation ends early or changes, the reporting agent ends the routes that the
kept lease no longer holds, on the same tick that puts the egress back. It ends
them too when it exits for one of the reasons above, except for a failed gate
check that can pass the next time, such as a machine id that could not be read.
The agent then exits and leaves the routes, because an ended route does not come
back. It still ends the routes of a sandbox that a run has since attached to for
another deployment, because the next agent does not know of that sandbox. The
same holds when the agent exits for another one to follow it: when it stops only
to be restarted, when it finds that the host was enrolled again under a new host
key, or when a signal stops it. `SIGTERM` stops both the agent that a run starts
and `brig host serve`. `SIGINT` stops only `brig host serve`, because the agent
that a run starts ignores it. In these cases it
also leaves the relaxed egress of this deployment's sandboxes in force, and puts
back the base egress of a sandbox that has moved. The next agent ends the
routes that the kept lease no longer holds. Until then, only `not_after` ends
them. Your own routes and the sandbox go on. A run that
joins the sandbox later goes on without the ended route. The route stays in the
registration, so that the tokens of a running agent stay valid, but the run gets
no token for it. The run does not need a secret that only the ended route names,
so you can delete that secret. If the active relaxation lists the route again,
the run needs the secret.

A route ended this way stays ended after `brig stop` and a new run. It needs a
new approval, with another `not_after`, to apply again. The broker keeps the
record of the end for 8 hours past `not_after`. Until then, the record also
holds for a run that registers the same route of the same policy with no
deadline, as after `brig logout` or under a lease with no `egress`. The broker
refuses the route with `route.ended`, and the run goes on without it. A route
that reached its `not_after` is refused in the same way.

A run gets no routes and no tools from a relaxation when the lease does not
grant the `report` capability, when a stop marker stands for the reporting
agent, or when `not_after` is more than 8 hours away, the longest the broker
holds a route. Brig prints one line that says why.

A run that cannot serve the lease's `nofire` server gets no tools from the
relaxation. The sandbox was started with the tools declared, and the approval of
a target covers them. So the next run into it that can serve the server gets
the tools, if the relaxation still holds, and a target is not asked again.

The tool list of a running sandbox does not change by itself. After the
relaxation ends, the agent keeps the added tools until the next `brig` call
into the sandbox, which registers the lease's own list.

### What the lease does not do

The lease binds a cooperating person on an enrolled, signed-in host. It is not
a control against a person who works against it. Whoever runs Brig on the host
can reach the stock behavior by setting `BRIG_NOFIRE_URL` to another
deployment, running `brig logout`, deleting the sign-in token, making the
machine id unreadable, deleting the floor file, or blocking the network while
no lease is kept. Brig does not try to stop any of these.

### `brig logout`

```bash
brig logout [URL]
```

`brig logout` revokes the token on the deployment, then deletes it from the
keychain. It picks the deployment as `brig login` does, but it does not ask
about a deployment from `BRIG_NOFIRE_URL`: it sends a token only to the
deployment the token was stored for. If the deployment does not confirm the
revocation, Brig still deletes the token, exits `1`, and says to revoke it
from the dashboard. A stored login that is damaged is deleted without a
revocation, as there is no token to send. A store that does not answer, such
as a remote store that times out, is not a damaged login: `brig logout` keeps
the login, sends nothing, exits `1` and says what failed, so the next
`brig logout` can still revoke it. `brig login` keeps a stored login that it
cannot read for the same reason, and revokes the token it just obtained.

`brig logout` also deletes the host record for that deployment from the
keychain. It keeps a managed host's record, made by
[`brig host enroll`](#brig-host-enroll), and says so: that record is not the
sign-in's, and [`brig host leave`](#brig-host-leave) deletes it. A host record
that it cannot read may be a managed host's, so `brig logout` keeps that one
too. It stops the reporting agent, which can be a laptop's, and says how to
remove the record later: run `brig logout` again once the keychain can read
it, or run `brig host leave URL --unreadable`, which deletes the `brig host`
item with the account that the message names. It still logs out of the
sign-in. If the record turns out to be a managed host's, the next
`brig logout` that can read it removes the stop marker it wrote. A store that
does not answer, or does not open, says nothing about the record, which may be
there and intact. That includes a keyring that cannot be opened, as in a
session with no D-Bus session bus. `brig logout` then keeps the record and the
stored leases, writes no stop marker, leaves the reporting agent running, says
what failed, and goes on with the sign-in. Run `brig logout` again once the
store answers.

`SSL_CERT_FILE` and `SSL_CERT_DIR` are confirmed as for `brig login`, with
`Continue logging out of <URL>? [y/N]`. Whoever sets them can answer the
revocation with their own CA and keep the token valid. If you answer no, or
there is no terminal, Brig sends nothing, keeps the token, and exits `1`.

### `brig host`

```bash
brig host status [URL] [--json]
brig host env [URL]
brig host introspection status|enable|disable [URL]
brig host enroll URL --token-file PATH [--trust-env]
                 [--require-tpm | --software-key]
brig host serve URL
brig host leave [URL] [--unreadable]
```

`brig host` shows what the host record that `brig login` keeps holds. The
deployment is `URL`, else `BRIG_NOFIRE_URL`, else `https://my.nofire.ai`.

`brig host status` prints the deployment, the host name, the connector id, the
teams (or `none`), whether the host key can only report, when the host enrolled
and the signing key id with its algorithm. It never prints the host key or the
public signing key. A host is in every team of the person who signed in, so
`Teams:` lists them all, separated by `, `. The list is as of the last
`brig login`: a change of team on the deployment shows after the next login. A
record written by an older Brig, or enrolled with an older deployment, holds one
team, and status shows that one. A managed host has no owner and is in one team,
which status shows as `Team:`.
With `--json` it prints one object in the `apiVersion`, `kind` and `data`
envelope, with the same fields and no key. `teams` is the list as an array;
`team` stays for readers written before the list. The `--json` flag goes after
`status`: `brig --json host status` is refused. If this host has no record,
`brig host status` says that the host is not enrolled and that `brig login`
enrolls it, and exits `0`. The lease state, lease expiry, policy scope and
policy revision come from the lease Brig kept. Brig verifies it with the signing
key the host record pinned before it shows it, and sends no request. The state
is `current`, `expired`, `none` or `revoked`. A lease that is missing, or does
not verify, is `none`, and its other fields are `none` too. A lease with no
policy has `none` for the policy fields.

Once the host's agent has taken or refused a kill or credential revoke, status
shows the last one as `Last command:`, and `--json` has it in `last_command`. If
the journal of those commands cannot be read, the row says so and why, and
`--json` puts the reason in `last_command_unread`. The agent leaves every kill
and credential revoke unanswered while that lasts.

For a managed host, the lease is the managed lease that
[`brig host serve`](#brig-host-serve) keeps, verified the same way. Its policy
fields are `none`: a managed lease carries a policy for each sandbox, not one
for the host.

For a managed host, `brig host status` also says where the host's own key is,
`TPM` or `software`, and its custody, and `--json` has `key_location` set to
`tpm` or `software`. For a key in the TPM it opens the TPM to check that the
TPM still holds the key. If the TPM no longer holds it, the row says so and
says what to do, and `--json` sets `key_gone`. If the TPM fails, cannot be
opened (no `/dev/tpmrm0`, or no access to it), or does not answer within 10
seconds, the row says the key was not checked and why, and
`--json` puts the reason in `key_unchecked`. Every other row is printed either
way. For a key in software, or a laptop's record, it does not open the TPM.

`brig host env` prints one line, `CONTROL_ROOM_BRIG_AGENT_KEY=<host key>`, for a
reporting agent to read. It prints the line only when its output is a pipe or a
file:

```bash
brig host env > "$TMPDIR/agent.env"
```

When its output is a terminal, it prints no key, says so, and exits `1`. It
also exits `1` when this host has no record. The key is never written to
standard error. Treat the file as a secret: it holds a key that lets this host
report to the deployment.

A managed host's record, made by `brig host enroll`, is shown by
`brig host status`, marked `managed`, with its team and environment.
`brig host env`, `brig host verify`, `brig host introspection` and
`brig policy relax` refuse it and exit `1`.

#### The host facts in a report

The host's agent, both the one a run starts and `brig host serve`, can tell
the control plane what the host is. It does so only for a control plane that
asks. The control plane asks with `"capabilities": ["host_facts"]` in its
answer to a sandbox report (`POST /agent/sandboxes`). This is not a capability
of the lease, and not one of those a managed host announces on its command
poll. An agent sends nothing extra to a control plane that does not ask, so one
that refuses unknown fields keeps taking its reports.

The facts go in a `host_facts` object beside `snapshot` and `sandboxes` in the
body of a sandbox report, so the batch signature covers them:

```json
{
  "snapshot": true,
  "sandboxes": [],
  "host_facts": {
    "brig_version": "v1.2.3",
    "os": "linux",
    "arch": "amd64",
    "os_version": "Ubuntu 24.04.1 LTS",
    "cpus": 8,
    "memory_mb": 16384,
    "runtime": { "kind": "hull", "version": "0.8.0" }
  }
}
```

| Field | Value |
| --- | --- |
| `brig_version` | The version `brig version` prints, of the agent's binary. |
| `os`, `arch` | The platform of the binary, such as `linux` or `darwin`, and `amd64` or `arm64`. |
| `os_version` | `PRETTY_NAME` of `/etc/os-release` on Linux, the product version on macOS. Only its first line and printable characters are sent, at most 64 of them. |
| `cpus` | The logical CPUs the agent can use. |
| `memory_mb` | The physical memory in MiB: `MemTotal` of `/proc/meminfo` on Linux, `hw.memsize` on macOS. |
| `runtime.kind` | The runtime the agent found when it started, as `brig info` names it. |
| `runtime.version` | The version number in the answer of the runtime's `--version`. The agent asks when it starts, again after an hour, and when the binary's path, size or modification time changes. When a question fails it asks again after a minute, and that wait doubles with each further failure up to an hour; while the binary is unchanged the last known version stays. It does not wait for the answer to send a report. |

A field that cannot be read is left out, and so is `runtime` when the agent
found none. The object names no user, home directory, path, host name, serial
number, machine id, network address or environment variable.

The agent sends the object with the first report after the control plane asks
for it, and again when a value changes. It looks for a change each time it sends
a snapshot, which is at least every 30 seconds while it reports. Each object
replaces the one before it. A new agent process sends it again, since the agent
keeps the last one in memory only. If a report that carries the object fails,
the next one goes without it until an answer asks again. The agent then sends
the object again, changed or not, as it does when a control plane stops asking
and later asks again.

### `brig host enroll`

```bash
brig host enroll URL --token-file PATH [--trust-env]
                 [--require-tpm | --software-key]
```

A server has no person signed in, so it cannot enroll as `brig login` enrolls
a laptop. An administrator mints a one-time enrollment token in the Control
Room, and the server enrolls with it as a managed host of the deployment `URL`.

Put the token in a file that you own and that only its owner can read, with no
group or other permission bits, and pass `--token-file PATH`, or pipe it to
`--token-file -`. Brig refuses a token file that is a symlink, is not a
regular file, belongs to another user than the one Brig runs as (root
included), or can be read by others, and refuses standard input that is a
terminal, so the token is not typed on a screen. No flag or argument takes the
token itself. An argument that holds `crenr_`, the token's prefix, anywhere is
refused before the flags are parsed, and no part of it is printed. That
includes the `--token-file` path, so the token file's name must not hold
`crenr_`.
Brig reads at most 4 KiB, trims one trailing newline, and checks that the token
is `crenr_` followed by 43 base64url characters. Each of these checks happens
before any request. The token is not printed, logged or kept.

`URL` follows the rules of `brig login`: `https`, or `http` for a loopback
address only, and no redirect followed. A server has nobody to answer a
question about `SSL_CERT_FILE` or `SSL_CERT_DIR`, so `brig host enroll`
refuses, names the variable and sends nothing when either is set, unless
`--trust-env` accepts them. Then the host record keeps their absolute paths,
as `brig login` keeps the ones you accept.

The enrollment sends what `brig login` sends, with a new signing key of the
host's own, and keeps the record only when the deployment answers `201`. A
managed host's enrollment accepts containment: once it is enrolled, the Control
Room may stop sandboxes on this host, remove them, which deletes each sandbox
and the guest home Brig made for it, and revoke their credentials. It may also
create a sandbox on it, which boots under the deployment's sandbox policy, and
run a command in a sandbox it created, with the environment values the command
carries. A sandbox it creates gets the credentials its profile names, so the
Control Room chooses which of the host's credentials reach it. See
[The NOFire AI login token](security.md#the-nofire-ai-login-token). On
success Brig says so, and prints the host name, the connector id, the team, the
environment, the pinned signing key id, and where the host's own key is and
its custody, never the token or a key.

**After an upgrade.** A host enrolled with a Brig that could not create
sandboxes starts to take creates once its agent runs a Brig that can. Brig does
not ask again, and the host record does not say which text its operator
accepted. The operator can enroll the host again with a new token, which shows
the current text, or stop the agent, which then takes no commands.

Restart `brig host serve` after each upgrade of Brig, and before you enroll the
host again: a running agent is still the Brig it started from. An agent from a
Brig that does not know the stop reason `brig host enroll` writes takes it for a
logout, exits `78`, and stays stopped in a unit with
`RestartPreventExitStatus=78`. Start it again then.

#### The host's own key and the TPM

The host's own key is a composite of ML-DSA-87 and ECDSA P-384. On Linux,
`brig host enroll` makes the ECDSA half in the TPM 2.0, through
`/dev/tpmrm0`, and its custody is `hardware`. The host record keeps the
ML-DSA-87 half and a reference to the TPM key, not the ECDSA private key, so a
copy of the record, a backup of it or an image of the disk cannot sign as the
host on another machine. On the running host, root can ask the TPM to sign, and
so can any user who can open `/dev/tpmrm0` and has a copy of the record.
Only the ECDSA half is in the TPM: Brig does not put ML-DSA keys in a TPM.

When Brig cannot use a TPM, because there is no device, the user Brig runs as
has no read and write access to `/dev/tpmrm0`, the TPM has no ECC P-384, or its
owner hierarchy has a password or is disabled, it makes the key in software, in
the host record, with custody `user-readable`, and says so and why. Access to
`/dev/tpmrm0` usually comes from the `tss` group, and every member of that group
gets it. With `--require-tpm` it refuses instead. A TPM that is there but fails
to make the key, or to sign with it, makes Brig refuse and name
`--software-key`, which makes the key in software and never opens the TPM.
Before the request, a new key, in the TPM or in software, signs a test message
that Brig verifies with the key's own public half. Each of these refusals
comes before the request, so the token is not spent. `--require-tpm` and
`--software-key` together are a usage error. On macOS the key is in software,
as before.

If the TPM is cleared, or the record is copied to another machine with a TPM,
the TPM no longer holds the key and nothing can sign as the host: run
[`brig host leave`](#brig-host-leave), then `brig host enroll` with a new
token. `brig host leave` does not open the TPM. On a machine with no TPM
device, or with the TPM off in its firmware, `brig host status` says the key
was not checked and why: turned back on, the TPM holds the key again.

`brig host enroll` does not replace a record that `brig login` made, and sends
nothing then: that record holds the policy its runs must obey. The store of host
records itself refuses to replace a record of the other kind, so a record that
`brig login` saves while the enrollment request is out is kept too, and Brig
says that the token is spent. It may enroll again over its own managed record,
with a new key of the host's own, and the signing key pinned at the first
enrollment stays pinned. To enroll with a deployment whose signing key changed,
run [`brig host leave`](#brig-host-leave) first. If the deployment enrolled the
host and Brig cannot keep the record, the answer is lost, or the answer is HTTP
500 or above, such as a gateway's 502 or 504 that can come after the deployment
enrolled the host, Brig says so: the token may be spent, and a new one is
needed. If the deployment answers that it revoked the host, Brig marks an
existing managed record revoked. If it contained the host or turned its key off,
Brig says so and marks nothing. A record that is kept clears the reporting
agent's stop marker and the shown reporting notice that an earlier enrollment or
`brig logout` left, as `brig login` does, so `brig host status` does not show
the new host as stopped. It also deletes the managed lease kept from an earlier
enrollment, so `brig host serve` asks for a new one before it reports anything.
It first stops a `brig host serve` that is still running for the deployment,
which could write that lease back, and waits up to 5 seconds for it. That agent
exits `1`, so systemd starts it again under the new enrollment. If it has not
stopped by then, Brig says so: restart it yourself. An agent that starts before
the lease is deleted exits `1` too, so it cannot load that lease.

Brig keeps the managed host record only in its secret store, never in a file of
its own. The store is the operating system's keyring by default: the login
keychain on macOS, or on Linux a Secret Service keyring, such as
`gnome-keyring` or KWallet, on the D-Bus session bus. A headless server often
runs no session bus and no keyring. Then `brig host enroll` refuses before it
sends anything, so the token is not spent, and says what is missing: the
session bus, a keyring on it, or its default collection. On a Google Cloud VM,
`BRIG_SECRET_STORE` can choose Google Cloud Secret Manager instead. See
[A server with no keyring](secrets.md#a-server-with-no-keyring).

A store that opens may still refuse a write, and on a locked collection a
missing record reads as not found without a prompt. So before the request,
Brig writes and deletes a small item of its own in the same store, which
holds nothing secret. If the write fails, or does not finish within 30
seconds, as when it waits on an unlock prompt that nobody sees, Brig refuses,
says so, and sends nothing, so the token is not spent. If only the delete of
that item fails, Brig goes on.

No run uses a managed host's record yet: `brig run` on such a host goes as on
a host with no record, and no run starts a reporting agent for it.
[`brig host serve`](#brig-host-serve) runs its agent.

### `brig host serve`

```bash
brig host serve URL
```

`brig host serve` runs the agent of a host that `brig host enroll` enrolled
with a token, in the foreground, for systemd to run. It never detaches. With
the host key it asks the Control Room for a managed lease, which it verifies
with the pinned signing key and keeps. It renews the lease midway between when
it received the lease and when the lease expires, both on the host's clock: at
half the lease's lifetime when that clock is right, and sooner when it is ahead.
An agent that restarts counts a lease it kept from the time the Control Room
issued it. It sends a heartbeat every 30 seconds and reports the host's
sandboxes. Unlike the agent a run starts, it never exits for being idle.
The snapshot lists no sandboxes yet: the agent reports only those a run
started under the host record, and no run uses a managed host's record yet.
Sandboxes show up once runs on the host use the managed record.

It serves hull, the runtime whose sandbox networking it is built against. On
any other runtime, or with none, it says what it found and exits `78`.

While it holds no unexpired lease that grants `report`, `contain` and
`manage`, it reports nothing and runs nothing new, and it asks again after 30
seconds, doubling up to 10 minutes. It logs each change of that state once.
A renewal the Control Room is slow to answer holds up no kill, poll or create:
until its answer comes, the agent goes by the lease it holds.
A renewal that was issued before the lease it holds, as after the Control Room's
clock stepped back, is not kept, and the agent asks again on that same back-off.
If the deployment refuses a heartbeat, the agent logs that and asks for a lease
at once. While the heartbeats after it are refused too, it does neither again:
it asks on the usual schedule and back-off. It asks at once in the same way for
the first command poll in a row that is refused because a grant is missing.
A new lease that verifies but grants less replaces the one it holds, so the
agent stops reporting at once. That holds for a lease it asked for because of a
create too. It asks again at half that lease's lifetime, when it is restarted,
or for a create it had already taken, and a lease that grants all three starts
it reporting again.
It takes the lock of the agent a run starts, so a second agent for the
deployment exits `1`.

While that lease is held, it polls the Control Room for commands and announces
on each poll that it can load a sandbox policy, and, when the hull of the host
[can end a program](#which-hull-it-needs), that it serves the interactive
sandboxes of [version 1](#a-create-with-no-host-credential) and
[a native sign-in](#a-native-sign-in) in them. It takes exec in a sandbox,
described below. It takes create, stop and remove of a sandbox, which it
confirms only when the runtime reads the sandbox back as running, stopped or
gone, and kill and credential revoke, which the lease's `contain` grant permits
with no consent asked, as no person owns the machine. A stop or remove of a
sandbox that Brig records on another runtime, or in another containerd namespace
or address than the agent's, is not confirmed, and nothing is stopped or
removed. A managed stop or remove, like a kill, does not end the boot of the
sandbox, so a credential revoke for that boot stays in force when the sandbox is
run again. See [A revocation for one boot](broker.md#a-revocation-for-one-boot).
A remove that fails and leaves the sandbox there keeps Brig's record of its
boot, so the agent still takes a kill or a credential revoke of it, and a later
remove retries. Creates, stops and removes run one at a time. A stop or remove
therefore waits for a create in progress, of any sandbox, until its sandbox is
up and its plugins are installed, which can take minutes. One whose `not_after`
passes meanwhile is answered `expired` and does nothing. A kill or credential
revoke is not held in that order: it waits only for a command of its own sandbox
that has already started, not for one still waiting its turn, nor for an exec
that runs. A kill or credential revoke ends a create of its sandbox, one still
waiting its turn included, which then fails and boots nothing. A second create
of a sandbox whose create is in progress or waiting is answered failed, and
starts nothing. When a kill or revoke ends a create in progress, the agent
starts no delivery of secret files and no plugin install, removes what the
create booted, and answers the create failed. Credentials that the profile
passes in the environment are part of the boot: a guest that has booted holds
them until that cleanup removes it. The kill or revoke is then confirmed when
the runtime has nothing under the name, and its answer says that it ended the
create and what the create's cleanup removed. So is one that ended a create
still waiting its turn. When a sandbox is still there, the kill or revoke runs
on it as it does on any other. Neither can cut short an image pull or boot that
the runtime has begun, so there it takes effect once the runtime returns. Only a
kill or revoke that verifies, and that the agent has not answered before, ends a
create. One first issued more than a minute before the create began is for an
earlier sandbox of the name, and does not end it. A create the agent has not
seen before began when it was issued, not when it reached the host, so a kill
issued just after it ends it even when both arrive late. Kills and credential
revokes run one at a time among themselves. The agent holds at most eight
commands at once, not counting execs, or kills and credential revokes, which
have a limit of eight of their own. A command past its limit is taken on a later
poll. The agent notes every create a poll brings before it starts any command of
that poll, so a kill or revoke that comes with the create, or while the create
is past the limit, ends it too. A create ended while past the limit, or while it
waits its turn, is recorded as failed before the kill or revoke is answered. It
starts nothing when it is delivered again, also when the agent was killed in
between. A command that does not verify against the pinned key is answered as
failed and not run. A command the agent has not seen before is answered as
failed and not run when it reaches the host at or after its `not_after`, or when
its `not_after` passes while it waits its turn. A create is also answered as
failed, and starts nothing, when its `not_after` passes while the agent prepares
the sandbox. If the lease stops allowing commands while one other than an exec
waits its turn, the agent neither runs nor answers it, and the Control Room
delivers it again once a lease allows it. A create that a kill or credential
revoke ended while it waited is recorded as failed even then, so when it is
delivered again it is answered so, and starts nothing. If an agent was killed
during that create before, what it booted is left for a stop or remove. Before
it acts, the agent records the command in a journal under its state directory,
and a command delivered again is answered from that journal rather than run
twice. The agent keeps kills and credential revokes in a journal of their own.
If the journal of a command cannot be read, the agent neither runs the command
nor answers it, a kill and a credential revoke included, and the Control Room
delivers it again. An exec that has not been started is the exception: it is
answered failed at once, as a later delivery would not carry its values. A kill
or credential revoke left that way still ends a create of its sandbox in
progress. One that comes while a create is left that way ends that create too,
and an agent started later does not start it either. If the journal cannot
record that the create ended, the kill or revoke is not answered, and the
Control Room delivers it again. Nor is it answered while the journal cannot be
read and may hold an answer for the create: a create confirmed before is then
still answered confirmed when it is delivered again. In both cases the kill or
revoke still runs when a sandbox of the name is on the host, or the agent cannot
tell, as a create an earlier agent began may have booted one. If the result of a
managed command cannot be written to the journal, the agent keeps the result in
memory while it runs, and answers a new delivery with that. The journal keeps a
command for a day after its `not_after`. It keeps a create for 30 days when it
has no answer for it yet, or answered it only after its `not_after`, so one
delivered again late is still looked at as follows, or gets the same answer
again. It keeps a confirmed remove for 30 days too, and for as long as it keeps
a create of that sandbox it has no answer for, so a create delivered again does
not undo it. A command the agent was killed during is run again only while it is
still valid, and an exec never is. For a create, the agent first looks at the
sandbox. It confirms the create when this create booted the sandbox and its
record says that the start had finished, with the secrets delivered and the
plugin installs over. That holds when the sandbox has stopped since: the answer
says its state, and nothing is removed or booted again. It does not hold when
the sandbox is no longer on the host, as when someone removed it with the
runtime's own tool: the create then runs again while it is valid, and is
answered failed after that. It removes a sandbox that any other start of this
create booted, and then runs the create again. A kill or credential revoke of a
sandbox also ends a create of it that an agent died during: the next agent
removes what that create booted, does not boot it again, and answers the create
failed. That holds whether the kill or revoke ran before the create was
delivered again or arrives while the create runs again. It holds too for a kill
or revoke that found no sandbox and was refused as `unknown_sandbox` once the
create was accepted, as while the create waits unanswered for its next delivery,
however long ago it was first issued. A remove that was confirmed since the
create was accepted ends it the same way, so a sandbox that was removed does not
run again. A create whose start had finished is confirmed as above, a sandbox
that a kill has stopped since included. A sandbox under the name that this
create did not boot is left as it is, and the create is answered failed. A
create that fails while the agent is stopping is not answered, and is run again
in the same way, unless what it booted could not be removed: that create is
answered failed, and its record stays. A create that has not started its sandbox
when the agent begins to stop does not start it.

A create names a sandbox and the policy it runs under: a scope, a revision and a
digest. The agent starts the sandbox only under that policy, as its lease
carries it. It looks for the entry with that scope and revision in the lease it
holds, and the digest must be the entry's. When the lease does not carry it, or
no longer grants `report`, `contain` and `manage`, the agent asks for one new
lease and looks again. When neither carries it, or the new lease does not grant
all three, it starts nothing and answers failed with `policy_not_loaded`. The
same answer, with the reason, goes to a create whose request the Control Room
refuses because it cannot lease the host now (`host_not_leasable`), or answers
with a lease that does not verify. Just before the start it checks again that
the lease it holds still carries that entry with that digest, and answers the
same way when it does not. When that lease has expired by then, or no longer
grants all three, the agent starts nothing and does not answer, as below. When
the request brings no lease, because it timed out, the Control Room was out of
reach or it answered another error, the agent starts nothing and does not
answer: the command stays accepted in the journal, and the create runs again
when the Control Room delivers it again, while it is still valid. After a
request that failed, or a renewal that was not kept, creates and renewals share
one back-off of 30 seconds, doubling up to 10 minutes. A create that needs a new
lease within it is left unanswered in the same way, and no request is made for
it. It never takes another policy, or another revision, in its place, and a
create that names no policy is answered `policy_not_loaded`, as is one for a
policy that holds anything but egress rules, whose egress has no `default`, or
whose `allow` list names a range that overlaps `169.254.0.0/16`. An allow-all
range such as `0.0.0.0/0` overlaps it, so it is refused on a managed host. The
egress of every managed sandbox also refuses `169.254.0.0/16`, whatever the
policy says: the agent adds that deny rule to the policy the sandbox starts
under, and the lease it keeps is left as it was signed. The sandbox starts on a
network of its own, detached. The create must name the profile itself: an alias
of one, such as `claude` for `claude-code`, is answered failed with the name to
use, and nothing is started. The agent keeps a record of each sandbox it
created, with the signed lease that carried its policy, beside the journal. It
also writes the `runs.jsonl` line that `brig run` writes for a boot, so the
sandbox is in its reports, and a kill or a credential revoke reaches it. A
create whose line cannot be written, or whose boot is not in Brig's own boot
records (`boots.json`) after the start, is answered failed. So is one whose
start failed, or whose sandbox the runtime does not list as running after it, a
list that cannot be read included. The agent then removes the sandbox, but only
when it can show that this create booted it: the agent writes the time of the
boot in its own record as soon as the runtime made it, and `boots.json` must
hold that time or, when Brig could not write or read it, no time for the name.
After the agent was killed during a create, it removes the sandbox only when
`boots.json` holds that time. When `boots.json` holds no time for the name, it
leaves the sandbox, keeps its own record, and answers the create failed. While
Brig also remembers a session for the name that is not the Control Room's, it
deletes its record instead, so no later command reaches that sandbox. When the
agent's own remove of the sandbox is not confirmed, the answer says so and the
agent keeps its record. A later stop or remove from the Control Room still
reaches the sandbox, also when `boots.json` holds no time for the name. A kill
or credential revoke reaches it then too while it runs, unless its `runs.jsonl`
line could not be written, a run for another deployment took the name since, or
Brig remembers a session for the name that is not the Control Room's. When
`boots.json` holds another boot time for the name, as when a `brig run` took the
name meanwhile, or the runtime never reported a boot, the agent leaves the
sandbox and its guest home as they are, deletes only its own record, and says so
in the answer. A name already taken by a sandbox is refused: the agent does not
take over or replace a sandbox it did not create. A stopped sandbox takes its
name too, also one that the runtime's list leaves out, and when the runtime
cannot say whether there is one, nothing is started. The agent looks before it
prepares the sandbox and again just before the start. A name that Brig records
on another runtime, or in another containerd namespace or address than the
agent's, is refused in the same way, at both looks, and nothing is started. So
is a name that Brig remembers a session for, unless that session is on the guest
home the agent keeps for the name and `boots.json` holds the boot in the agent's
record, or no boot, for the name. Another boot there is a person's run that
resumed that home, whose files stay. The answer says that the session is not the
Control Room's, and neither the directory a person gave with `--workspace` nor
the guest home of their run is mounted. A create is refused too while Brig
remembers a session of its `profile@name` under another sandbox name, as after a
run with `BRIG_NAME`: starting it would replace what Brig remembers of that run.
The answer does not give that sandbox name, and the agent's log on the host
does. `brig rm` of that session, with the same `BRIG_NAME` if it had one, frees
the name. The guest home of a created sandbox is a directory the agent makes for
it, empty and with mode `0700`, beside its record. Do not keep your own files
there. A remove from the Control Room deletes it with the sandbox, and a create
of the same name starts on a new one. A `brig rm` on the host leaves it, as it
leaves any guest home Brig did not choose itself. A person's `brig run` of the
name can resume that home, and Brig tells their session from the agent's only by
the boot in `boots.json`. Once no boot is there, a later create or remove of the
name deletes the home with the files of that run. When their sandbox was removed
with the runtime's own tool, `brig ls` drops both the session and the boot, and
`brig rm --all` drops the boot and leaves the session, which then counts as the
agent's. `brig rm` of the name drops both and leaves the home, whether it
removes their sandbox or finds it gone, and so does a `brig rm --all` that
removes it. Copy the files out of that home before you run it. The boot is
missing too when a later `brig run` of the name dropped the one it replaces and
then did not start, and when Brig could not write it. A stop, remove or exec of
a sandbox that the agent holds no such record for is answered failed, says that
this host did not create the sandbox, and does nothing: a sandbox someone runs
on the host with `brig run` is not the Control Room's to stop or remove. One
that names a sandbox the agent created as another `profile@name` is answered
failed too, and nothing is done. So is one whose sandbox is not the boot the
agent created: `boots.json` must hold the time of the boot that is in the
agent's record. The record outlives a `brig rm`, and the name may since be that
of a sandbox someone ran on the host. When the agent's record holds a boot time
and `boots.json` holds none for the name, as when Brig could not write it, a
stop or remove goes on, and an exec is refused. A stop or remove of a sandbox
that is gone has no boot to compare, and goes on: a remove whose answer was lost
because the agent was killed is confirmed when it is delivered again, and the
record goes. The agent looks again just before it acts, and when a sandbox is
under the name by then, or it cannot tell, it does nothing and answers failed.
In both cases, whether the sandbox is there or gone, it also does nothing and
answers failed while Brig remembers a session for the name on a home that is not
the agent's, or on the agent's while `boots.json` holds another boot for the
name, as after a person's own run whose sandbox went with the runtime's own
tool: a remove would make Brig forget that session. The agent's record then
stays, and the command gets the same answer until `brig rm` of that session
drops it. An exec is never let through this way.

An exec names a sandbox, a timeout, and an argument list or a script, which
runs under `sh`. The agent runs it only while it is valid, in a sandbox
that this agent created as the same `profile@name`, that reads back as running,
and that is still the boot the create made, by Brig's boot records. A sandbox
someone removed and ran again under the name, or one that booted again, gets no
exec. An exec with an argument list can also set environment variables. The
signed command holds a name and a keyed digest for each, and the Control Room
hands the values out once, beside it. Every name must have a value that matches
its digest, and no other value may come with them. An exec that fails a check
is answered failed with the reason, and nothing is run. That holds too when the
lease stops allowing commands while the exec waits its turn: its values are
handed out once, and a later delivery would not carry them. The agent writes
the values to no file of its own and never puts them on a command line, so an
exec that sets `HOME`, `PATH`, `TMPDIR` or an `XDG_` variable is answered
failed: Brig can pass those to the runtime only on its command line. A value
that the command prints can still be in its output, as said in
[docs/security.md](security.md).
An exec that sets a name that changes how a host process runs is answered
failed too, because a value reaches the guest through hull's environment on
the host. Those names are the ones that start with `LD_`, `DYLD_`, `HULL_` or
`BRIG_`, or with `MALLOC` in any letter case, and `GLIBC_TUNABLES`, `GODEBUG`,
`GOTRACEBACK`, `GOGC`, `GOMEMLIMIT`, `GOMAXPROCS`, `SSL_CERT_FILE` and
`SSL_CERT_DIR`, and
`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and `ALL_PROXY` in any letter case.
The names that choose which containerd, namespace, rootless state and CNI
config hull uses are refused too: `CONTAINERD_NAMESPACE`, `CONTAINERD_ADDRESS`,
`ROOTLESSKIT_STATE_DIR`, `CNI_PATH` and `NETCONFPATH`.
An exec sees only the variables it signs and what the runtime itself provides.
Brig sets no working directory for it, no `HOME`, and none of the profile,
broker or MCP variables that `brig exec` sets. <!-- retired-ok -->

Each exec runs under a supervisor, a process of its own that the agent starts.
The agent goes on taking commands meanwhile, for the same sandbox too. A stop
or a remove of the sandbox first ends its running execs. When the command ends,
the agent answers with its exit code: `124` when it reached its timeout, `143`
when `SIGTERM` ended it. The signal can come from a stop or a remove, a reboot
or a person on the host, and the answer does not say which. In both cases the
supervisor tells the command to end and ends its client on the host. A process
the command started, or one that ignores the signal, can go on running in the
sandbox until the sandbox stops, and the answer says so. The answer holds the
last 32 KiB of the output the supervisor kept, with stdout and stderr merged in
the order they were written, and says when something was cut. The supervisor
keeps the first 64 MiB of the output and discards the rest, so for a command
that prints more, the answer ends at that point and not at the end of the
output. A value of 4 bytes or more that the command prints as it is reads
`[masked]` there.

The agent also sends the output to the Control Room while the command runs,
about once a second and at most 1 MiB at a time. It sends what the supervisor
kept, so the same values read `[masked]`, and the Control Room masks each part
again. A part ends at a line end where it can. A line that has no end yet, such
as a prompt, is sent about a second or two later as it is. While the command
prints nothing, the agent sends an empty part every 30 seconds, as the Control
Room gives up on an exec whose output it has not heard of for 2 minutes. The
Control Room stores at most 64 MiB of the output of one exec. Once it says that
it takes no more, because a limit cut the output or because the exec has ended
for it, the agent stops sending. The command runs on, and the signed answer
still ends the exec. When the Control Room cannot take the output for now, the
agent waits and sends it again. The agent sends output, and the empty parts too,
only while it holds an unexpired lease that grants `report`, `contain` and
`manage`. Without one the command runs on and its output falls silent, and after
2 minutes the Control Room may move the exec to `outcome_unknown`. The signed
answer still settles it. Once such a lease is held again, the agent goes on from
where it stopped. When the command ends, the agent sends what is left before it
answers, for at most 5 seconds. A command that prints faster than the Control
Room takes output, 512 KiB a second for one host after the first 4 MiB, can end
with some of its output not sent. The answer holds the last 32 KiB all the same.
When a command ends just as the agent stops, the last of its output may never
reach the Control Room's stream: the answer still holds the last 32 KiB, and the
supervisor's copy on the host still holds all that it kept.

An exec survives a restart of the agent. The supervisor runs on, and the next
agent waits for it and answers. That agent asks the Control Room how much of the
output it holds and goes on from there, with what the command printed
meanwhile. It never runs an exec a second time: one that
the last agent accepted and did not start is answered failed. Under systemd
this needs `KillMode=process` in the unit, as by default systemd ends every
process of the unit when it stops the agent. The supervisor keeps the masked
output, at most 64 MiB of it for each exec, under `exec/` beside the journal.
The agent deletes it with the journal's lines, a day after the command's
`not_after` or its answer, whichever is later. It keeps an exec that it has not
answered for 30 days after it accepted it or after the command's `not_after`,
whichever is later, and for as long as the supervisor runs.

On `SIGTERM` or `SIGINT` it exits `0` and leaves the sandboxes and their execs
running. A sandbox that has moved to another deployment loses the routes and the
egress of a relaxation then, as said in [The routes and tools of a
relaxation](#the-routes-and-tools-of-a-relaxation). The agent lets a command it
has started finish first, and leaves a command still waiting its turn
unanswered, a kill and a credential revoke included, for the next agent to take.
A waiting kill or revoke that already ended a create is the exception: the agent
carries it through and journals it, and that create fails. It exits `78`
(`EX_CONFIG`) when a restart cannot help: the deployment revoked the host or
turned its key off, contained it, or no longer leases it as a managed host. On
the lease route a revoked host and a turned-off key get the same HTTP 401, and
Brig marks the record revoked for both. A `host_revoked` answer with the reason
`contained` or `key_off` does not mark the record. It also exits `78` when the
record is missing, damaged, revoked or one that `brig login` made, or a stop
marker stands, and when the command line has no URL, more than one, a URL that
is not valid, an unknown flag or an argument that holds `crenr_`, the prefix of
an enrollment token. A unit with `RestartPreventExitStatus=78` then stays
stopped. When the deployment revoked or contained the host, turned its key off,
or no longer leases it as a managed host, Brig also deletes the managed lease it
kept, so an agent started later, as by a reboot or after the host is enrolled
again, asks for a new one before it reports anything. The agent drops the lease
it holds in memory at the same moment and takes no other, so a create still
waiting its turn or being prepared then starts nothing. A create that has begun
its start is ended as a kill ends one: the agent starts no delivery of secret
files, removes what the create booted, and answers it failed. A guest that has
booted holds the credentials of its boot environment until then. An image pull or a boot
that the runtime has begun is not cut short, and is removed once it returns.
The agent also ends every exec that still runs, with `SIGTERM` as a stop does:
it polls no more, so no later stop could reach one. As at a timeout, a process
that such an exec started can go on running in the sandbox, which itself stays
up.
A Control Room that cannot lease the host yet, because it has no environment
or its team has no live team policy, is no exit: the agent keeps asking. Any
other failure exits `1`, for systemd to restart it. That includes a keyring
that cannot be opened when the agent starts, as when systemd starts it before
the session bus is up, and a TPM that fails or does not answer in time. A
keyring that stops answering while the agent runs does not end it: the agent
goes on with the record it holds and reads the keyring again a minute later.

If `brig host enroll` enrolls the host again while the agent runs, it tells the
agent to stop. The agent exits `1`, so that systemd starts one that uses the new
host key. An agent that was not told, or was still busy, exits `1` within a
minute, once it finds the new key. That holds too when the deployment refuses
the old key first, whatever the reason, and the refusal does not mark the new
record revoked. Execs that still run are ended by such a refusal all the same,
and the next agent answers them with `143`. If the keyring cannot be read when
the deployment revokes the key, Brig marks nothing and exits `1`.

An HTTP 401 counts as a revocation only when it is the Control Room's own
answer for a host key it does not accept. The lease route gives that answer
both for a revoked host and for a key that was turned off, and does not say
which. For both, Brig marks the record revoked and clears the host key. A
managed host's key cannot be turned back on: to bring the host back, enroll it
again with `brig host enroll` and a new token. Any other 401, such as one from
a proxy in front of the Control Room, is an outage: Brig keeps the host key and
asks again.

#### A create with no host credential

A version 1 create, of type `brig.managed-host-command/v1`, asks for a sandbox
that holds no credential of the host and that the host stops by itself at a
signed time. Everything above about a create holds for it too. It holds to five
things more, and boots nothing when it cannot:

- **No credential of the host enters.** Brig starts the sandbox without the
  secrets, the forwarded variables, the file bindings and the routes that its
  profile names. This holds for every later command of Brig in that sandbox
  too, one that a person runs on the host included. See
  [A managed sandbox with no host credential](security.md#a-managed-sandbox-with-no-host-credential).
  When Brig cannot keep one out, the create is answered
  `credentials_not_excluded`.
- **Its egress denies by default.** A policy whose default is `allow` is
  answered `policy_not_loaded`.
- **It has a boot id.** The host makes 32 hex characters, writes them to its
  record of the sandbox before the boot, and answers them as `boot_id` when the
  create is confirmed. A create that is delivered again answers the same one.
- **It has a stop time**, `stop_at`. The host writes it to the same record
  before the boot, and reads it back. When that fails, or the time has passed,
  the create is answered `stop_at_not_armed`. That word also covers a time that
  passed before the sandbox was up: the host then ends the start and removes what
  it booted.
- **`HULL_INTROSPECT` attaches no introspection sensor.** The sensor writes what a
  sandbox sends and receives to a file of the host. The create is answered
  `introspection_attached` when the environment of the agent or the profile sets
  the variable. An empty value and `0` are off, and every other one is on,
  `false` too. To go on, take it out of the environment of the host service, or
  out of the profile. `brig host introspection enable` is refused on a managed
  host, but on a Mac that had it before, Brig still sets the variable itself: also
  delete `host/introspection-runtime.json` under the state directory. Then restart
  the service.

A version 1 create boots at most once. When the agent dies once the record is
written, the next agent confirms a create whose start had finished. It answers
any other one failed, removes what that one booted when it can show so, and
does not boot it again, also while the create is still valid. A create that the
agent died before recording runs as usual.

The agent looks every 10 seconds for a sandbox past its stop time, and stops it
as a kill does. It goes by its records on disk and the wall clock of the host
alone. So the stop does not wait for the Control Room, for a lease or for a
command in progress, and an agent that starts, after a restart or a reboot,
first stops what is past its time. A stop that fails is tried again until the
runtime lists the sandbox as stopped, and a runtime command that hangs does not
hold up the next try. When the runtime has not answered with its list of
sandboxes for 20 seconds, the agent stops what is past its time without it. At
most three commands wait for the runtime at once for each sandbox. A sandbox
that someone starts again past its time is stopped again, once the runtime
answers. When the host's clock jumps, the stop moves with it. A stop that
has begun goes on, also when the clock jumps back.

These are the limits of the stop time:

- Nothing stops a sandbox while no agent runs. The next agent does.
- An agent that the deployment refuses for good, or that finds a stop marker,
  takes no more commands and stays until the sandboxes that have a stop time are
  stopped. Then it exits `78`. `SIGTERM` ends it within seconds, and so does
  `brig host enroll`, also while the runtime does not answer. Until then
  `brig host leave` can say that the agent is still stopping. It does not wait
  for a sandbox that the runtime still lists as being created 10 minutes after
  its stop time, as a runtime that was killed during the image pull leaves such an
  entry for good. A pull that still goes on has the same entry, and the agent does
  not end it. If it ends later, the sandbox boots and runs past its stop time
  until an agent runs on the host again.
- Such an agent also stays while it cannot read the runtime's list of sandboxes,
  as on a host whose runtime was removed: a sandbox may still run past its time,
  and no other agent would stop it. The log says so. To end the wait, make the
  runtime answer again, or stop the service once you have seen that no such
  sandbox runs.
- The agent keeps the stop times of every deployment this host has enrolled with,
  as the sandboxes of an earlier one are still there. So an agent that ends for
  good also waits for those.
- A person who runs the name again on a guest home of their own has a sandbox of
  their own, and the agent leaves it alone, also while it still boots: Brig
  records the guest home before the boot. One who starts the sandbox again on the
  agent's home does not.
- The runtime does the stopping. While it cannot stop the sandbox, the sandbox
  runs, and the agent's log says so.

A stop, a remove, a kill and a credential revoke act on such a sandbox as on any
other. An exec does not: it is answered failed, with `interactive_sandbox` in
the reason. The host's own record decides that, not the command.

The agent announces version 1 to the Control Room as `terminal_v1`, beside
`sandbox_policy`, on a host whose hull [can end a program](#which-hull-it-needs).
Beside that it announces `native_auth_v1` when its `claude-code` profile keeps the
state of the program in guest memory, as the shipped one does. `terminal_start`,
`terminal_end` and `workspace_prepare` are described next.

#### The interactive program of a sandbox

A `terminal_start` starts one program on a terminal in a sandbox that a version
1 create made, and a `terminal_end` ends it. The command names no program. It is
the one that `brig run` starts for the profile, with the same arguments, user,
directory and environment, less every credential of the host. A profile that is a
shell gets a login shell.

The program runs under a supervisor of its own, which `brig host serve` starts
from the same binary. So it goes on over a restart of the agent, and the next
agent finds it and does not start it twice. Under systemd this needs
`KillMode=process`, as an exec does. The supervisor holds the terminal and the
last 1 MiB of its output in memory. Nothing that is typed or printed there is in
a file, a log line, an answer or a report.

##### Which hull it needs

On Linux, each hull that Brig supports serves this. On macOS, it needs a hull
that reports `capabilities.exec.ttySignals` as `true` in `hull version --json`.
Such a hull passes the signals that end a program on to it. An earlier one dies
of them, so the host could never confirm an end. On macOS with another hull, the
agent does not announce `terminal_v1`, says so in its log, and answers a
`terminal_start` as not run. It sees a hull that is upgraded in place without a
restart.

A report can fail, on a loaded host for example. The agent then goes by the last
one that it read. While it has read none, it announces nothing and leaves a start
unanswered, so it is delivered again.

A `terminal_end` does not depend on any of this: the host ends a program that it
has on record.

##### The answers

Each boot has one session, and each program of a session has a generation, which
counts up from 1. The host writes the session, the generation and the start to
its record of the sandbox before it starts anything. The same start delivered
again, also under another command id, is answered with the program it made. A
command is judged by that record: no field of the command says which boot is the
current one, or that a sandbox is interactive.

A confirmed command answers `boot_id`, `session` and `generation`. One that is
not confirmed names the reason in `failure`:

| `failure` | Command | When |
| --- | --- | --- |
| `wrong_boot` | both | The boot id is not that of the sandbox now under the name, or the host has no such sandbox. |
| `not_interactive` | start | A version 0 create made the sandbox. |
| `wrong_generation` | both | A start whose generation is not the last one plus one, or that comes while a program runs. An end whose generation is not the last one. |
| `start_conflict` | start | The start id was used with other args, or the boot has another session. |
| `workspace_not_ready` | start | The start names a commit, and [no workspace](#the-workspace-of-a-sandbox) is ready at that commit. A start that names `empty` needs none. |
| `auth_not_isolated` | start | The start asks for `native` auth, and a condition of [a native sign-in](#a-native-sign-in) does not hold, or it asks for `none` after a `native` start in the same boot. The detail says which. |
| `start_failed` | start | The host cannot show that the program started. The sandbox does not run, is paused, or is no longer the boot of the command. Or its stop time or the command's `not_after` has passed, the runtime's client could not be started, or the supervisor died first. |
| `wrong_session` | end | The boot has no such session. |
| `end_unconfirmed` | end | The host cannot show that the program ended. |

A start that is answered `start_failed` uses its generation up, and the same
start is answered so again. A start that is refused for another reason uses
nothing up. A command that finds a record which cannot be read or written is left
unanswered, so the Control Room delivers it again.

A stop, a remove, a kill, a credential revoke and the stop time end the program
too, and do not wait for it. One that comes during a start leaves no program.
A refusal that ends the agent for good, such as a containment, ends every
program of the deployment that refused, as it does the execs.

The agent reports where the program stands in the `terminal` object of the
sandbox in a sandbox report. It sends that only to a control plane that asks for
it, with `sandbox_terminal` in the `capabilities` of its answer to a report, as
for [the host facts](#the-host-facts-in-a-report). A change is reported at once.

```json
"terminal": {
  "session": "7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7",
  "boot_id": "0123456789abcdef0123456789abcdef",
  "generation": 1,
  "state": "exited",
  "exit_kind": "exited",
  "exit_code": 0
}
```

| `state` | Meaning |
| --- | --- |
| `starting` | The start is accepted and the program does not run yet. |
| `running` | The program runs. |
| `exited` | It ended. `exit_kind` is `exited` with its status in `exit_code`, `signalled` with the number of the signal, or `not_started`, with no code, for a program that never ran. |
| `lost` | The supervisor is gone, as after a reboot or a crash, or it gave the program up. Nobody knows how the program ended, so there is no `exit_kind` and no `exit_code`. The next generation can start. |

These are its limits:

- **A start is about the runtime's client on the host too.** It is confirmed once
  that client runs. When the runtime or the guest then rejects the program, for
  example because the image does not have the binary, the start is confirmed all
  the same, and the report says `exited` with the status of the client.
- **A start that is answered `start_failed` may have run, in one case.** The
  supervisor can die after it started the client and before it recorded that.
  The answer then says that the host cannot show that the program started, an end
  is answered `end_unconfirmed`, and the report says `lost`.
- **An end is about the runtime's client on the host.** The host tells that
  client to end, with `SIGHUP`, then `SIGTERM`, then `SIGKILL`, 5 seconds apart.
  An end is confirmed when the client ended by itself. One that a signal cut off
  did not pass the signal on. The agent in the guest kills the program when the
  connection of the client drops, but the host cannot see that, so the answer is
  `end_unconfirmed`. A process that the program started can run on
  in either case. To be sure, stop the sandbox.
- **A lost program may still run in the sandbox.** The host cannot tell. The
  next generation can then run beside what is left of it.
- **The sandbox stays up** after an end, until a stop or its stop time.
- **It runs on hull alone**, and on macOS not on every hull: see
  [Which hull it needs](#which-hull-it-needs).
- **A refusal ends the programs of its own deployment.** On a host enrolled with
  two, those of the other go on. When the agent can read neither the record of a
  sandbox of its own nor one of the other deployment, it cannot tell whose the
  program is, and leaves it to the stop time of the sandbox.
- The host remembers the last 100 starts of a boot. An older one delivered again
  is answered `wrong_generation`, and starts nothing.

#### The workspace of a sandbox

A `workspace_prepare` puts a repository at one commit in a sandbox that a version
1 create made, before its program starts. A `terminal_start` that names this
commit then starts the program in it, in `/brig/workspace`. A browser can then ask
for [its diff](#the-diff-of-a-workspace).

The agent announces both to the Control Room as `workspace_v1`. It does so on a
host whose hull streams input into a sandbox, and only beside
[`terminal_transport_v1`](#the-terminal-connection-of-a-managed-host), as the diff
goes over that connection.

The command names the boot, the commit, and the size and the SHA-256 digest of a
git bundle of at most 500 MiB. The agent reads the bundle from the deployment, over
its own connection, and checks the size and the digest of all of it. A read that
breaks off, gets no answer, or is answered 429 or 5xx starts again from the first
byte, for at most 10 minutes. Only once all of it is checked does the agent hand
the bytes to the guest. Git runs in the guest alone, as the user of the
program. What it does not run there is in
[The workspace of a managed sandbox](security.md#the-workspace-of-a-managed-sandbox).

A boot takes one workspace, and none after its first `terminal_start`. The same
command delivered again, also under another command id, is answered with the first
outcome. A confirmed one answers `boot_id` and `commit`. One that is not confirmed
names the reason in `failure`, and a start that names the commit is then refused as
`workspace_not_ready`:

| `failure` | When |
| --- | --- |
| `wrong_boot` | The boot id is not that of the sandbox now under the name, the host has no such sandbox, or a version 0 create made it. |
| `bundle_unavailable` | The deployment refused the bundle, or did not send all of it within 10 minutes, or the host could not keep it. |
| `bundle_mismatch` | The bundle has another size or another digest than the command. |
| `bundle_too_large` | The bundle is larger than 500 MiB. |
| `disk_full` | The disk of the host or of the sandbox is full. |
| `checkout_failed` | Git in the guest did not end on the commit within 10 minutes, or reported an error. Also a command that is too late, a second one with other args, and a prepare that was ended. The detail says which. |

A stop, a remove, a kill, a credential revoke and the stop time do not wait for a
prepare. They end it. So does an agent that stops, or dies: the next one answers the
command as failed and does not try it again. To try again, create a new sandbox.

These are its limits:

- **The image needs `git`**, 2.29 or later, and the user of the program must be able
  to make `/brig/workspace`. The shipped profiles run as root.
- **The bundle must be complete.** One that builds on commits it does not hold, as
  one of a shallow clone can, fails.
- **Submodules and Git LFS files are not fetched.** A submodule is an empty
  directory, and an LFS file is its pointer.
- **It runs on hull alone**, and needs a hull that streams input into a sandbox.

##### The diff of a workspace

A browser whose grant lets it write can ask for the diff of the workspace over the
terminal connection. Git runs in the guest, as the user of the program, and compares
the files there with the commit that `workspace_prepare` named, whatever was
committed since. The agent passes the output on to that browser, encrypted like the
terminal. What git does not run for it is in
[The workspace of a managed sandbox](security.md#the-workspace-of-a-managed-sandbox).

The diff has what was changed, deleted and added, also files that `git add` was
never run on. It leaves these out:

- **New files that a `.gitignore` in the workspace ignores**, a new `.gitignore` too
  if it lists itself. The other places that
  git reads such rules from, `.git/info/exclude` and the user's git config, do not
  count, so a file ignored only there is in the diff.
- **New files with a name that git refuses.** A part of the path is `.git` in other
  letters, such as `.GIT`, or a name that a file system can take for it, such as
  `GIT~1`.
- **The content of binary files.** It says only that they differ. Git takes a file
  as binary by its content, or because a `.gitattributes` in the workspace says so.
  So a diff with a binary file in it cannot be applied as a patch.
- **The files of a repository inside the workspace**, a submodule too. It names the
  commit that this one is on. One without a commit is not in the diff at all.

A session makes one diff at a time, and sends it only once all of it is there. The
terminal goes on meanwhile. When there is none, the browser gets one of these:

| Code | When |
| --- | --- |
| 1, no repository | This boot has no workspace that was made ready. |
| 2, too large | The diff is larger than 5 MiB. Nothing of it is sent. |
| 3, git failed | Git in the guest failed or did not end within 2 minutes, or the sandbox does not run any more. Git fails on a file that the user of the program cannot read, and without the commit in the workspace's `.git`. The agent's log says which. |
| 4, busy | The session makes or sends another diff. |

While the host's managed lease is not valid, a request waits like input does. A
diff ends with the attachment that asked for it, and with the boot. It is not sent
to a later attachment.

#### The terminal connection of a managed host

A person can use the interactive program from a browser. The agent announces
this to the Control Room as `terminal_transport_v1`.

The agent dials out and takes no connection. For each boot that has a program it
opens one WebSocket to `/terminal-relay/host` on the host and port of the
deployment, with the trust store and the proxy of its other requests. A relay
there copies frames between the browser and the host. The connection ends with
the boot, and no stop, kill or revoke waits for it. When it breaks, the program
runs on and the agent connects again, after 1 to 30 seconds.

A browser attaches with a grant that the deployment signs for one attachment. It
names the connector, the sandbox, its boot and the session, lets the browser
read or write, lives at most a minute, and is renewed while the browser is
there. The host checks it with the key that it checks commands with. One
attachment at a time may write. A later writer ends the earlier one, and the host
has that on disk before it answers, so a restarted agent does not take the
earlier grant again. A session has at most 8 attachments.

The browser and the host agree on keys that the relay does not get. A viewer
that is too slow, or that comes back too late, is told that output is missing
and gets the screen as it is now. So does a writer that comes back to a place
before a question of the program to its terminal that was answered meanwhile. Its
own terminal would answer it again, as if the person typed the answer.

While the managed lease has expired or grants too little, the connection to the
relay stays and carries no output and no input. A new attachment is turned away
as `unavailable`, which has its browser try again. One that is open goes on when
the lease allows it in time, and otherwise ends as `unavailable` with its last
grant. See [the limits](security.md#the-terminal-connection-of-a-managed-host).

What a person types waits while the program does not read. The supervisor takes
about 1 MiB of it, and the agent holds 1 MiB more for the attachment. Past that
the agent ends the attachment as `broken_stream` and drops what it holds of its
input, and the browser can attach again.

#### A native sign-in

With `auth` set to `none`, a program starts with no sign-in, and nobody is told
whether a person makes one. After a `native` start, the host refuses a `none`
start in the same boot as `auth_not_isolated`, because the sign-in stays in guest
memory until the sandbox stops. That holds also when the program of the `native`
start did not run.

With `native`, the start is for a person who signs in to Claude Code themself, in
the terminal, and the host first makes sure that the sign-in stays in guest
memory. It runs when all of this holds, and is refused as `auth_not_isolated`
otherwise, with a fixed text for the condition that failed:

- The host announces `native_auth_v1`.
- The sandbox runs the `claude-code` profile, and Brig's boot record still marks
  it as one that holds no credential of the host.
- Its create bound no history, sessions, projects, plugins or settings from the
  host, and nothing is mounted below the CLI's state directory now.
- That directory, `/brig/claude`, is on a tmpfs, and so is
  `~/.config/anthropic`.
- `/etc/claude-code/managed-settings.json` has the digest of the file that the
  host agent wrote. The create mounts it read-only, and the start checks the
  digest alone. The CLI gets the same settings with `--settings`, because managed
  settings that the person's organization serves can take the place of this file.
  The file holds five keys:
  - `disableClaudeAiConnectors`, `true`, turns off the connectors of the person's
    account.
  - `disableRemoteControl`, `true`, turns off Remote Control, so nobody drives the
    session from elsewhere.
  - `enableArtifact`, `false`, turns off the Artifact tool. The CLI then does not
    connect the `claude-artifacts` server, which reads and writes pages of the
    account.
  - `syncClaudeAiSkills`, `false`, stops the download of the skills of the account.
  - `syncClaudeAiPlugins`, `false`, stops the download and the load of the plugins
    of the account, which can bring hooks and MCP servers.

  In such a sandbox Claude Code has no connectors, artifacts, or account skills
  and plugins.
- The CLI is version 2.1.339 or later.
- No settings file in the guest home, and none in `.claude` of the
  [workspace](#the-workspace-of-a-sandbox), names an `apiKeyHelper` or one of the
  variables below. None of them writes an ASCII letter, a digit or an underscore
  as a `\u` escape either, as that can hide such a name. There is no Anthropic
  profile in `~/.config/anthropic`.

A sandbox that an earlier Brig created does not meet them, so create it again. A
person who signed in through an Anthropic profile left one in the sandbox, so its
next native start is refused too. For a start with a sign-in, remove that sandbox
and create a new one.

The guest has 20 seconds for its part of the answer. A stop or a kill does not
wait for it. `ANTHROPIC_*`, `CLAUDE_CODE_USE_*`, `CLAUDE_CODE_OAUTH_*`, `GH_TOKEN`
and `GITHUB_TOKEN` are taken out of the program's environment as the last step
before it starts, and it writes no core dump. `DISABLE_UPDATES=1` is set, so the
CLI stays at the version in the image.

While the program runs, the agent asks it with `claude auth status`, once after
the start and then at most once a minute. The report carries one word of the
answer as `sign_in` in the `terminal` object:

| `sign_in` | Meaning |
| --- | --- |
| `signed_out` | Nobody is signed in. |
| `signed_in` | Somebody is. |
| `expired` | Somebody was, and has to sign in again. |
| `unknown` | The CLI was not asked yet, gave no answer within 10 seconds or none that Brig can read, or the program does not run. |

The key is left out for a program that was started with `none`. A change can take
a minute to show. An agent that starts again asks before its first report, which
a CLI that does not answer can hold back for 10 seconds.

[A sign-in inside a managed sandbox](security.md#a-sign-in-inside-a-managed-sandbox)
says what this protects and where it ends.

### `brig host leave`

```bash
brig host leave [URL] [--unreadable]
```

`brig host leave` deletes a managed host's record, for a server that is
retired or must enroll again, for example because the Control Room's signing
key changed. `URL` is resolved as for the other `brig host` commands. It
writes the reporting agent's stop marker and waits for a running agent as
`brig logout` does, then deletes the stored leases, then the record. Once the
record is gone and no agent runs, it removes the stop marker, so
`brig host status` says that the host is not enrolled. It does not touch
running sandboxes, and says so.

It sends nothing to the deployment. Until an administrator revokes the host in
the Control Room, the deployment still accepts the host key that the record
held, so Brig prints the host name and the connector id to revoke, before it
deletes anything: no later run can read them. It never prints a key or a token.

It asks nothing, as a server has nobody to answer, and waits at most 30
seconds for each keyring call. If the keyring does not answer, or the record
cannot be deleted, it exits `1` and says what it did and what is left. Running
it again finishes the job. With no record it says that the host is not
enrolled with that `URL`, deletes leftover leases and a leftover stop marker,
and exits `0`, so a script can run it twice. It keeps the marker, and says so,
while an agent it told to stop is still running, and exits `1` when the leases
cannot be deleted.

It refuses a record that `brig login` made, which holds the policy its runs
obey, and points to `brig logout`. It refuses the revocation marker that
`brig login` leaves, with the text `brig host enroll` uses for it. A record
that Brig cannot read may be of either kind, so it is refused too, with the
reason and the keychain account of the item. `--unreadable` deletes such a
record and nothing else. If the record was a laptop's, that throws away the
policy its runs obeyed and the signing key it pinned. Given for a record that
can be read, `--unreadable` is refused and Brig says that it is not needed.
A secret store that does not answer, such as a remote store that is down, is
not a record that Brig cannot read: the record may be there and intact, so
`brig host leave` changes nothing, with or without `--unreadable`, says what
failed and exits 1. Run it again once the store answers.

### `brig host introspection`

```bash
brig host introspection status [URL] [--json]
brig host introspection enable [URL]
brig host introspection disable [URL]
```

An introspection host runs a warden beside its sandboxes. The warden watches
each guest from the host, holds or kills a sandbox that breaks a rule, and
reports its findings and the guest's model, tool and MCP calls and broker
routes to the deployment.

`brig host introspection enable` makes this host one, when three things are
true:

- You accepted the containment question when `brig login` asked. It covers
  introspection too, because the warden can hold and kill sandboxes. The
  answer is kept in the host record. With no terminal to answer on, it is
  declined.
- The lease this host holds grants the `introspect` capability.
- The deployment describes a bundle for this host's platform. This build
  installs the rootless bundle on Linux, `linux/amd64` or `linux/arm64`, and
  the macOS package on an Apple Silicon Mac, `darwin/arm64`. The bundle's
  installer must be the one of its platform: `install.sh` on Linux,
  `install-macos.sh` on macOS. A description that names the other is refused
  before anything is pulled.

It then:

1. Asks the deployment for the bundle's description, a statement it signed with
   the key Brig pinned at enrollment, and verifies it as it verifies a lease:
   the signature over the bytes it received, the connector, the machine id and
   the times. A description with a field Brig does not know is refused.
2. Pulls the bundle, an OCI artifact on ghcr.io named by its digest, with
   `oras`, as Brig pulls its boot assets. The description may carry a
   short-lived pull token the deployment vended for it; the token goes only to
   ghcr.io, in a 0600 file, never in an argument or the environment. Your
   sign-in token never goes to a registry. A description that names another
   registry is refused.
3. Checks the publisher's keyless cosign signature on the artifact. Brig pins
   the signer: the bundle repository's release workflow, run for a release tag.
   It then checks the size and SHA-256 of the bundle and its installer against
   the description, and that the artifact's `checksums.txt` lists both.
4. Backs up the tree the installer replaces to `host/backups/`.
5. Runs the installer as your user. It gets the paths of the checked files and
   an environment with no token or key in it.
6. Makes a fresh composite key (`mldsa87-ecdsa-p384`, the scheme of the host
   lease) for the warden, and enrolls its public half with the deployment as
   the warden of this host. The request is signed with this host's reporting
   key and carries the lease it holds. The deployment answers with the warden
   connector's own key.
7. Writes the warden's Control Room settings, `control-room.env`, and its two
   keys, `control-room.key` and `control-room-signing.key`, each 0600, and
   restarts `brig-warden`. The warden signs every batch with its signing key;
   the env file names both keys by path. The host key is not given to the
   warden.

Running it again with the same description installs nothing and gives the
warden a fresh key. A new description installs again.

#### On macOS

On an Apple Silicon Mac the bundle is the macOS introspection package, and
the steps above differ in three places:

- Step 5 unpacks the checked tarball into a new private directory first.
  Brig unpacks only directories and regular files. It refuses a link, a
  device, and a path that is absolute or leaves the package, and it writes
  nothing outside that directory. It then runs the package's own
  `install-macos.sh` with `bash`, from inside the package, as
  `install-macos.sh --prefix ~/.brig-introspection`, and only when that file is
  byte for byte the installer it checked in step 3. The package keeps
  everything under that prefix. The package carries no brig. It carries hull
  with the introspection patches, `hvi`, the introspection sidecar, the
  warden, and the telemetry guest. The prefix is the package's own default,
  and not under `~/.brig` or `~/.hull`, because the package refuses a prefix
  inside either. A home directory with a space in its path cannot hold the
  package, and Brig says so.
- Step 4 backs up `~/.brig`, the package's `etc` and `share`, and the
  warden's launchd agent. The package's binaries and guest are left out,
  because the installer replaces them whole from the signed package.
- Step 7 writes the settings and keys under
  `~/.brig-introspection/state/warden/` and restarts the warden, the launchd
  agent `sh.brig.introspection.warden`, through the package's
  `bin/brig-introspection-warden restart`. It also records the package in
  `host/introspection-runtime.json` under the state directory.

From then on, your own `brig run` and `brig sh` are introspected when they
report to that deployment. There is no second brig to run. Brig
boots each sandbox on the package's hull, `~/.brig-introspection/libexec/hull`,
on `hvi`, with the package's guest (`BRIG_BOOT_ASSETS` names its `data/boot`).
It hands hull `HULL_INTROSPECT=1` and the paths of the sidecar, of the guest's
`vmlinux` and of the capture directory `state/introspect`, where the warden
reads the captures. Brig passes hull no `--store-dir`, so hull keeps its
default store, `~/.hull/store`. The sandboxes you had before stay listed,
and the warden reads the same instance records. Every verb uses that hull,
so `brig ls`, `brig doctor` and `brig info` show it as the runtime.

A run is not introspected, and runs as you asked, when you set one of these
to something other than the package's: `BRIG_RUNTIME_BIN`, the hypervisor
(other than `hvi`), `BRIG_BOOT_ASSETS` or `HULL_BOOT_ASSETS`. With a package that keeps a signed record of its guest,
as described below, the same holds for `BRIG_VERIFY_RUNTIME_IDENTITY` and
`BRIG_VERIFY_RUNTIME_ISSUER` set to anything but the package's signer. With
an older package, it holds for `BRIG_VERIFY=require` instead. These settings
are read as a run reads them, the agent's own `BRIG_<AGENT>_<KEY>`, such as
`BRIG_<AGENT>_HYPERVISOR`, before `BRIG_<KEY>`, with `<AGENT>` the profile
the run resolves: `brig run claude` and `brig claude@refactor` read
`BRIG_CLAUDE_CODE_HYPERVISOR`. `strict` is `require` under another name.
Brig does not override them. A verb that boots or joins a
sandbox says in one line that the run is not introspected, and which setting
is why. A profile's `runtimeBin` loses to the package's hull, as it loses to
`BRIG_RUNTIME_BIN`. A profile that boots on `vz`, such as a graphical one, is
refused by hull while introspection is on, because hull introspects on `hvi`
only.

If the package is not all there, for example after an uninstall by hand,
or its guest's signed record no longer matches its release, a run is not
stopped. It boots on the stock runtime, and one line says that it
is not introspected, what is missing, and that `enable` installs it again.
`enable` then installs the package again, even for the same description.
Brig refuses nothing here because the run is still bound by its lease and its
policies. Only the warden's view is missing, and every run says so.

If the lease grants introspection and you accepted it at login, but
introspection is not enabled on the host for that deployment, `brig run` and
`brig sh` boot on the stock runtime and say so in one line. That is the case
when `enable` was never run, after a `disable`, and when the last `enable` was
for another deployment:

```
brig: this run is not introspected: https://my.nofire.ai grants introspection and you accepted it, and it is not enabled on this host. brig host introspection enable turns it on
```

The package's guest is the telemetry kernel and its initrd, not Brig's
signed boot bundle. From rc13 on, the package lists both files in
`data/boot/SHA256SUMS`, and its release's `checksums.txt` lists that file.
The artifact carries `checksums.txt` with its keyless signature, made by the
same release workflow that signs the artifact. `enable` keeps the three
files beside the guest and checks them there, so a record that does not
verify fails `enable` and no run meets it. It records the signer, and every
introspected run hands it to the core as `BRIG_VERIFY_RUNTIME_IDENTITY` and
`BRIG_VERIFY_RUNTIME_ISSUER`. Before each boot, the core checks the guest
against that signed record, as it checks the
[Linux runtime bundle](security.md#the-linux-runtime-bundle). The summary
then says the boot assets verified, and `BRIG_VERIFY=require` boots the run.
A kernel or initrd that is not what the record lists, or a signature that
does not verify, refuses the run in every mode except `off`. When brig cannot
check the signature, because cosign is not installed or Sigstore cannot be
reached, `warn` says so and boots, and `require` refuses the run.

A record whose `checksums.txt` no longer lists the `SHA256SUMS` beside it,
as after the package is reinstalled by hand over an earlier one, is a
package that is not all there: the run boots on the stock runtime, says
so, and `enable` installs the package again. Brig reads only the two small
files for this, on every invocation. It does not hash the kernel on every
command; the check before each boot does. When `enable` keeps no record, it
removes any `checksums.txt` and signature files an earlier install left
beside the guest. A package that an earlier Brig installed without a record
is installed again by the next `enable`, which keeps the record.

An older package (rc11, rc12) keeps no such record, and neither does one
installed from an artifact without the signature of its `checksums.txt`. A
run treats its guest as your own build, as it does for any directory named
in `BRIG_BOOT_ASSETS`. Under the default `warn`, every run says that nothing
vouches for the kernel it boots. Under `require`, the run is not
introspected, as above, because the check would refuse the guest. See
`BRIG_VERIFY` in [cli.md](cli.md).

`brig host introspection disable` removes the record, so runs boot on the
stock runtime again. `~/.brig-introspection/share/install-macos.sh
--uninstall --prefix ~/.brig-introspection` removes the package.

While introspection is on, the warden reports every broker route, refusals
included, so the reporting agent no longer sends the broker's refusals itself:
a refusal reaches the deployment once.

Enable and disable restart the reporting agent when one is running, so it
reads the change at once: it stops leaving refusals to a warden that no longer
reports, or stops sending them beside one that now does.

`brig host introspection disable` revokes the warden connector at the
deployment, turns the warden's reporting off and removes both key files. The
bundle stays installed, and the warden goes on enforcing. On macOS the
package stays installed too, but runs boot on the stock runtime again, so the
warden sees no new run. If the deployment
cannot be reached, the files are still removed, and Brig says the warden's key
stays valid until an administrator revokes it.

`brig host introspection status` shows your answer to the containment
question, whether the lease grants introspection, and the version, digest,
expiry and reported kinds of the installed bundle, on Linux and macOS alike.
On macOS it also shows the runtime the runs boot on, introspected, or why they
are not introspected when the package is not all there. It asks no server and
prints no key.

A link in place of any file or directory these commands write is refused, and
nothing is written through it.

### `brig recordings`

```bash
brig recordings flush
```

`brig recordings flush` sends the recordings that are still waiting on this
machine and closes them. A recording waits when the network did not take it
before its run ended. It prints how many it sent and closed, how many wait for
a login or for a live run, and how many it could not send yet:

```console
$ brig recordings flush
recordings: 1 sent and closed, 0 waiting for a login or a live run, 0 not sent yet
```

When it applies, the line also counts the recordings it removed without
sending them, because the deployment said not to record them, refused them, or
their files were gone: `1 removed without being sent`.

Before it sends a recording, Brig asks the deployment whether the recording
belongs to the login stored now, with an empty request that sends no output.
If the login that recorded it is gone, for example after you signed out and
signed in to another organization on the same deployment, the deployment says
it has no such recording. Brig then sends nothing, opens no recording, and
leaves the files. The command counts these as `waiting for the login that
recorded them`. A recording that stays unsent for a reason a later
sign-in does not fix, because the deployment has no such recording for your
login, its details file cannot be used, or the deployment names a position
outside the recording, is removed after 30 days, and the
command counts it as `removed unsent after 30 days`. A recording that only has
no usable login now, because you are signed out, the login expired, a
certificate setting was not accepted or the keychain cannot be opened, is kept
however old it is, and `brig login` then lets a flush send it.

If the deployment refuses your login, the recordings stay on this machine and
Brig exits `1`. Run `brig login` again, then `brig recordings flush`. The
command also finishes a run that continued in a second recording. Telemetry
does not count it.

If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set and was not accepted when you signed
in, the command refuses, names the variable and says that `brig login`
accepts it, because it sends your token. See [the rule for a trust
store](#session-recording).

## Session recording

Brig Enterprise records the terminal output of a run when all of these are
true:

- You signed in with `brig login` to the deployment. If the token has expired,
  Brig signs you in again before the command starts (see [An expired
  sign-in](#an-expired-sign-in)). The deployment is `BRIG_NOFIRE_URL`, else
  `https://my.nofire.ai`, as for `brig login` with no argument. A token you
  stored for another deployment does not count.
- The runtime is hull. Only `brig run`, `brig sh` and `brig exec` are recorded, and <!-- retired-ok -->
  not under `--json`, with `--detach`, or for a GUI agent. `brig exec` driven <!-- retired-ok -->
  over a pipe, as a script or another tool's transport runs it, fails the
  next condition and is not recorded.
- Your stdin and stdout are the same terminal. A run whose input or output is
  a pipe or a file, or whose stdin and stdout are two terminals, is not
  recorded. Brig compares the terminal device, so a run started with
  `</dev/tty`, which is a different device that names the same terminal, is not
  recorded.
- Neither `SSL_CERT_FILE` nor `SSL_CERT_DIR` is set, or each one that is set
  has the same value that you accepted when `brig login` asked about it. Brig
  stores what you accepted with the login, and `brig logout` removes it. A run
  cannot ask, so a variable that was not accepted, or whose value changed,
  means the run is not recorded. Brig makes a relative value absolute against
  the working directory, and compares the cleaned absolute path. A relative
  path from another directory is therefore not what you accepted. A value with
  a `..` element is never accepted, and `brig login` refuses to ask about it:
  set an absolute path. `SSL_CERT_FILE` is one path, and only `SSL_CERT_DIR` is
  a list, split at `:`. Brig does not resolve symlinks and does not read the
  file.
- Your organization turned recording on at the deployment. Brig asks the
  deployment once, with a 3 second timeout.

No setting exists to turn recording on or off. A deployment you did not sign
in to, such as one `BRIG_NOFIRE_URL` names, `--json` and `brig exec` exist <!-- retired-ok -->
for other reasons, and each leaves a run unrecorded.

If any of these fails, or the deployment is down, the run goes on as it always
does, with no message and no delay beyond the timeout. Three cases print
lines to stderr at the start of a terminal run on hull. A trust-store variable
that was not accepted: `brig: could not check whether this run is recorded:
SSL_CERT_FILE is set and was not accepted when you signed in. Run `brig login`
to accept it`, which names the variable and never its value. A keychain that
does not answer within 3 seconds, such as a locked one waiting on an unlock
prompt: `brig: could not read your login within 3 seconds, so this run is not
recorded`. A sign-in that expired: see below. A run never needs the deployment to start. Brig Community records
nothing. `brig recordings flush` waits up to 30 seconds for the keychain,
because you asked for it and an unlock prompt can need a password.

### An expired sign-in

A token has a lifetime, and Brig has no refresh token. When a run could be
recorded, and you have a stored token for the deployment that has expired,
Brig pauses before the command starts and signs you in again, with the same
sign-in `brig login` runs. First it prints:

```text
brig: your sign-in to https://my.nofire.ai expired. Signing you in again so this run can be recorded. Ctrl-C runs it without recording
```

Ctrl-C at this point does not end `brig run`: it skips the sign-in and starts
the command without recording, as the line says.

Then it behaves as `brig login` with no argument does. It picks the browser or
the device flow for this host, asks the same questions about a deployment from
`BRIG_NOFIRE_URL` and about `SSL_CERT_FILE` or `SSL_CERT_DIR`, stores the token
in your keychain with the default lifetime, and revokes the expired one. The
run then goes on as a signed-in run does.

If the sign-in fails, times out, or you press Ctrl-C, Brig prints the
sign-in's error, cleaned as `brig login` cleans it, then one line, and the run
goes on unrecorded. The error can say that a token is still valid and has to be
revoked from the dashboard:

```text
brig: cannot store the token: the keychain is locked. Brig also could not revoke it, so it stays valid until it expires: the deployment is down. Revoke it from the dashboard
brig: the sign-in did not finish, so this run is not recorded. Run `brig login` to sign in
```

These lines, the sign-in's own output and its questions go to stderr. When
stderr is not the terminal the run uses, because it is a file, a pipe or another
terminal, they go to the terminal the run uses instead, so the pause is always
on your screen.

If another terminal with the same expired login signs in first, this sign-in
finds the stored token no longer expired and returns at once, or, if the other
sign-in finishes while this one is under way, keeps the stored token and
revokes the one it obtained. Both runs then use the stored token.

The sign-in waits at most 30 seconds for each keychain call, and Ctrl-C ends a
wait on the keychain. If the keychain does not store the new token in time, the
sign-in fails and Brig revokes the token the deployment issued.

Ctrl-C ends the sign-in and nothing else. It does not end Brig, and the command
does not receive it. While a question waits for your answer, Ctrl-C takes effect
once you answer. Brig does not pause or sign you in for a run that cannot be
recorded: a pipe or a file for stdin or stdout, two terminals, a runtime other
than hull, `--json`, `--detach`, or `brig exec`. <!-- retired-ok -->

### The line a recorded run prints

At the start of a recorded run, Brig prints this line to stderr:

```text
brig: this run is recorded for your organization
```

In a recorded run Brig stays the parent of the command and relays the
terminal, instead of handing the terminal over. The command and its exit
status are unchanged, but Ctrl-Z does not stop the command. If your stderr is
not the same terminal as your stdout, such as a file, a pipe or another
terminal, the command's stderr stays that file, pipe or terminal, and it is not
recorded.

A run whose stdin or stdout is not a terminal, or whose stdin and stdout are two
different terminals, such as
`echo 'fix it' | brig run claude -- -p` or `brig run claude -- -p q | jq .`, is
not recorded. It runs exactly as it does without recording, and Brig asks the
deployment nothing. So is a run on a runtime other than hull.

Nothing more is printed while the run goes on. When it ends, Brig prints one
line for each thing that happened:

- `brig: this run's recording was interrupted and continues in a second
  recording`, with the number of the recording that follows
- ``brig: the end of this run's recording is still on this machine; the next
  recorded run or `brig recordings flush` will send it``
- `brig: recording stopped before the run ended (<reason>); output after
  <time> is not recorded`, also when the deployment refused the recording
  while the run went on, or when Brig cannot send the spool it holds
- `brig: this run is not recorded after all: Brig could not set up the recorder`,
  when the recorder could not start the command. The run then goes on as an
  unrecorded run
- `brig: this run's recording stopped and the rest of it was not sent`, when
  the deployment refused the recording as the run ended
- `brig: the deployment refused your login, so the rest of this run's recording
  was not sent; sign in again with `brig login`, then run `brig recordings
  flush``, in place of the line about the next recorded run
- `brig: recording stopped part way through this run because it reached the
  limit of 512 MiB; the rest of its output is not recorded`, or, for a write
  error on the spool, `because Brig could not write the recording to disk`
- `brig: sent the rest of <n> earlier recordings`
- `brig: removed <n> earlier recordings without sending them`, when the
  deployment said not to record them, refused them, or their files were gone
- `brig: removed <n> earlier recordings that were more than 30 days old and
  could not be sent`

Brig writes the output to a file under `recordings` in the state directory
(`~/.brig`, or `BRIG_STATE_DIR`) as the run goes, and uploads it to the
deployment in batches. While a recording is open and
quiet, Brig sends an empty batch every 45 seconds so the deployment does not
close it. The deployment closes a recording that hears nothing for 2
minutes. A recorder that was cut off for longer, because the machine slept or
the network was down, continues in a new recording, with the terminal's size
at that time. A run can use more than one recording.

What the network did not take stays in that directory. The next recorded
run sends it in the background, and so does `brig recordings flush`. When a
run ends, Brig waits up to 5 seconds for the deployment before it leaves
the rest on disk. Ctrl-C, or a SIGTERM or SIGHUP, that arrives after the
command has ended, also while Brig is still reading the last of its output,
ends the wait at once, leaves the rest on disk, and Brig exits with the
command's own status. A signal that arrived while the command ran went to the
command and does not end the wait.
[Session recording](security.md#session-recording) lists
what is captured, what leaves the machine, and the limits.

## The nofire MCP server

In Brig Enterprise, a policy's MCP server with `preset: nofire` needs no
`credential`. It uses the session `brig login` stored:

```yaml
    - name: nofire
      preset: nofire
      tools:
        allow:
          - nofire_search_entities
```

[MCP servers](policies.md#mcp-servers) has the rest of the policy side. On an
enrolled host, the organization can add this server to your runs through the
lease. See [What Brig takes from a lease policy](#what-brig-takes-from-a-lease-policy).

- **The login wins.** If you are signed in, Brig uses the login even when the
  server names a `credential.secretRef`. It uses the secret only when no
  login is stored, such as in CI or for a service account. That is decided
  per server: signed out, a server with a `secretRef` keeps its secret, and
  only one without gets the login. Brig still keeps the secret out of the
  guest.
- **The address is the deployment's.** The URL comes from the
  `nofire_mcp_resource` field in the OAuth metadata of the deployment you
  signed in to, not from the preset. If the deployment does not publish the
  field, or publishes one that is not a valid MCP URL in printable ASCII,
  Brig refuses the server with `deployment <d> does not publish an MCP
  server`, unless the server has a `secretRef` to fall back on.
- **The token is for MCP only.** The broker gets a token that is scoped `mcp`
  from the Enterprise `brig`, which exchanges your login for it. NOFire AI's
  API refuses it, and it cannot be exchanged again. It lasts at most 168
  hours and never longer than the login; Brig also caps what it holds at 168
  hours. `brig logout` ends it, since the deployment checks the login on
  every MCP call. The scope and that cutoff are NOFire AI's to enforce.
- **Only this preset gets it.** Brig sends the token to a server with
  `preset: nofire`, never to a server with a `url` you wrote, to another
  server, or to a route.
- **If you are not signed in,** `brig run` on a terminal offers the sign-in,
  after the approval of a target and before the boot. Without a terminal it
  warns `the nofire MCP server will ask you to sign in; run brig login`. When
  the agent connects with no valid login, the server lists no tools, and its
  instructions say `Sign in to NOFire AI: run brig login on the host, then
  retry. Then reconnect the <name> MCP server, for example with /mcp in
  Claude Code.` After `brig login`, reconnect the server, for example with
  `/mcp`, and its tools appear. A tool call later in the session with no
  valid login fails with `Sign in to NOFire AI: run brig login on the host,
  then retry.`, and works again after `brig login` with no reconnect.
- **Plan and info do not sign in.** `brig plan` shows `NOFire AI login
  (<deployment>)` as the server's credential. Neither `brig plan` nor `brig
  info` prompts. If the deployment cannot be reached, they report the server
  without the login instead of failing.

A `brigd` session does not use the login, whichever edition started it. It
refuses a `nofire` server with no `credential`, as Brig Community does.

The broker gets the token from a hidden helper verb, `brig mcp-credential
<deployment> <url>`. It is not for you to run. It reads the login from the
keychain, exchanges it for a token scoped to MCP only, and prints that token
alone. It refuses a `<url>` other than the `nofire_mcp_resource` of the
deployment. Its errors name the step that failed and never quote the
deployment's answer, which could hold a token; `brig login` shows the
deployment's words. The broker runs only the `brig` installed beside
`brig-broker`, and only if that file and every directory above it pass the
broker's checks when the run registers. It then runs a private copy of the
file it checked, never the file itself. [A credential the build
supplies](broker.md#a-credential-the-build-supplies) lists the checks. See
[MCP servers](security.md#mcp-servers) for the limits.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `BRIG_NOFIRE_URL` | `https://my.nofire.ai` | the NOFire AI deployment `brig login` and `brig logout` use when no URL argument is given, and the one a run asks for its lease and about recording. A value other than the default is confirmed before `brig login` contacts it. A run sends your token only to a deployment you signed in to (global only) |
| `BRIG_HOST_NAME` | the OS host name | the name `brig login` and `brig host enroll` enroll this host under. 1 to 253 ASCII letters, digits, dots, dashes or underscores, starting with a letter or a digit; anything else fails `brig login` before it contacts the deployment (global only) |
