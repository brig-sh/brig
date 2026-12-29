<!--
This is user-facing text for a maintainer to move into docs/cli-enterprise.md,
which lives outside enterprise/. It documents the host reporting agent. Fix
nothing else here.
-->

# The host reporting agent

After `brig login` enrolls this host with a NOFire AI deployment, every
`brig run`, `brig sh` and `brig exec` on the host makes sure one reporting <!-- retired-ok: brig exec still starts the agent -->
agent runs for that deployment. The agent sends the host's sandbox list and
the refusals in the host's own logs to the deployment, so the Control Room can
put them on the timeline of a recording. You never start it yourself.

The first time an agent starts after an enrollment, one line is printed on the
run's standard error:

```
brig: this host reports its sandbox events to https://my.nofire.ai
```

Nothing else is printed during a run.

## What is reported

The agent reports a sandbox, and the lines filed under it, only when that
boot of the sandbox was started for this deployment. A line that names no
sandbox, such as a credential broker refusal before a token verified, is not
sent, since the deployment files each event under a sandbox. Neither is a
line or a log that names a sandbox the deployment cannot take, such as a name
with a capital letter. For each sandbox the agent sends:

- the sandbox's run journal line, which holds names, digests and times only;
- the credential broker's refusals, with secrets in the path, cause, method,
  tool and server of each redacted. An MCP message from the guest that the
  broker refused is one of them, also when the broker answered it with a
  JSON-RPC error under status 200. A Control Room too old to read such a line
  rejects it, and the agent then lets that line go and sends the rest;
- the egress refusals in the logs of the gateways and, on Linux, the
  resolvers.

A request the broker served, and a connection the egress policy allowed, are
most of those logs and never leave the host.

The sandbox list the agent sends names, for each sandbox, its ref and the
agent and label the ref holds, the digest of the image the sandbox booted
when it booted by digest, and the outcome and mode of the image signature
check Brig made when it booted. These are the facts `brig --json ls` prints
on the host. The ref is sent only when it is one the deployment can take; a
sandbox whose ref it cannot take is listed without one.

When the control plane asks for them, a sandbox report also carries a few
facts of the machine: its size, its system, and the versions of the agent's
binary and of the runtime. They name no user, path or address. See "The host
facts in a report" in `docs/cli-enterprise.md`.

When the agent skips lines of a log, as at its first start, it sends a notice
that names the log, its sandbox and how much of it was skipped. A notice goes
only for a log of one of this deployment's sandboxes, or for the broker's
audit log and the run journal, which belong to no sandbox. A sandbox name too
long for a gateway's socket path is hashed into its gateway log's name; the
agent reads that log as the sandbox's.

### Which sandboxes are this deployment's

Sandbox names repeat: a sandbox with no name of its own is named after its
profile. Some runs also write no run journal line, such as a run on a host
that was never enrolled. A name alone does not prove that a sandbox belongs
to a deployment, so the agent binds each sandbox to one boot.

Each time a run boots a sandbox, Brig tells the build, and the build writes a
run journal line that carries the boot time from Brig's boot record, as
`booted_at`. This happens on every runtime, for `brig run -d`, `--json` and
graphical runs as well as attached ones, and before the guest answers, so a
sandbox whose guest never comes up is still this deployment's. On hull, a run
that attaches to a sandbox it found up writes a line with no `booted_at`,
because that run did not start the boot. On `nerdctl`, and for a `-d`,
`--json` or graphical run on any runtime, a run that finds its sandbox up
writes no line at all. The agent takes a sandbox as this deployment's only
when all of these hold:

- the latest journal line that names the sandbox is for this deployment;
- that line, or an earlier line of this deployment for the same boot, carries
  a `booted_at`;
- Brig's boot record for the sandbox holds that same boot time now.

A line for another deployment, or for none, ends the claim. A run of this
deployment that attaches to the sandbox keeps it. A run that finds the
sandbox up and writes no line leaves the claim as it was, so it does not end
another deployment's claim, and the boot binding still has to match. These
are not this deployment's: a sandbox that booted again with no new line for
this deployment, a sandbox with a missing or unreadable boot record, and a
sandbox whose lines were all written by a build from before `booted_at`. The
agent reports none of their events, leaves them out of its snapshot, and
refuses a command for them.

`brigd`, the session daemon, does not tell the build when it boots a sandbox,
so its boots write no journal line. A sandbox that `brigd` booted is not this
deployment's: the agent does not report it, and refuses a command for it.

This rule depends on the boot record being new for each boot. Brig drops a
sandbox's old boot record before it boots the sandbox again, so while a
sandbox of the same name boots, there is no record for the agent of the
previous boot's deployment to match, and that agent does not take the new
boot as its own.

## What leaves the machine

Every request goes to the deployment's two agent routes and nowhere a redirect
points. Each batch is one statement signed with the host's own key, chained so
the deployment sees one ordered run per host and a gap or a replay stands out.
The host key and the signing key stay in your keychain; neither is ever put in
the environment or the command line of the agent.

The agent reports with the host key the enrollment stored, never with your
sign-in. It reads your sign-in for one thing only: to renew the lease while a
sandbox is live (see [The lease](#the-lease)). It works under the trust store
(`SSL_CERT_FILE`, `SSL_CERT_DIR`) you accepted at `brig login`: if the
environment sets a different one, the agent sends nothing.

## The gates

Before any request, and again every minute, the agent checks that:

- the host record is for this deployment, holds a host key and a signing key,
  is not revoked, and was made on this machine;
- the kept lease verifies with the pinned key and grants the report
  capability;
- no stop marker stands;
- the trust store in the environment is unset or the one accepted at login.

If any check fails, the agent exits, having sent nothing. A host enrolled by a
build that predates the signing key reports nothing until the next
`brig login`; `brig host status` says so.

## The files

The agent keeps its state under the host directory of brig's state directory
(`BRIG_STATE_DIR`, else `~/.brig`), one set per deployment, where `<id>` is the
same per-deployment id the lease files use:

| File | What it holds |
| --- | --- |
| `host/report-<id>.lock` | the lock a single live agent holds |
| `host/report-<id>.chain/` | the signed batch chain's head, and a batch sent but not yet answered, which the agent resends as it is before it signs another |
| `host/report-<id>.state` | how far each log was sent, and the sandboxes last seen |
| `host/report-<id>.log` | one line per notable event |
| `host/report-<id>.stopped` | why the agent stopped, when a refusal stands |
| `host/report-<id>.receipts.jsonl` | one line per batch, with the deployment's receipt for it (0600) |
| `host/nonces-<id>.json` | the nonces of the containment commands taken, until each expires |
| `host/commands.jsonl` | one line per containment command, taken or refused (0600) |

## Receipts

The deployment answers each signed batch with a receipt: its own signed word
that it accepted the batch, naming the ledger rows the batch became. The agent
verifies the receipt with the key pinned at `brig login`, then keeps it beside
the chain, one line per batch, in `host/report-<id>.receipts.jsonl`. A batch
from a deployment too old to send a receipt is kept with none, and so is a
receipt that does not verify, with the reason it was refused; neither stops the
agent from reporting. The lines are chained by a per-line digest of the line
before, so a later edit, removal or swap of a line shows when the journal is
read back. Once a day the lines older than 30 days are dropped, and when the
journal passes 64 MiB the oldest lines are dropped until it is down to 48 MiB.

### What a receipt proves, and what it does not

A receipt proves that the deployment accepted a batch. It does not prove that
the host's own journal has not since been changed: the journal is a file in
your state directory, so a host whose user account is compromised can delete or
rewrite its own receipts. The authority for what the deployment actually holds
is the deployment's checkpoints, which a compromised host cannot forge. A
checkpoint that covers a batch's ledger rows is the deployment's own record
that the batch landed, independent of anything the host kept.

### brig host verify

`brig host verify [URL] [--checkpoint FILE] [--json]` reads the kept journal
and reports, without sending any request:

- how many batches carry a receipt that verifies with the pinned key, how many
  carry none, and how many carry one that fails, with the reason for each;
- whether the line chain is intact;
- the range of batch sequence numbers, and whether a gap breaks it.

With `--checkpoint FILE`, a `{"statement","signature"}` checkpoint the
deployment published, it verifies the checkpoint with the pinned key, checks
that its account is the one the receipts carry, and reports which receipts the
checkpoint covers and which are not yet covered. It contacts no server.

It exits 0 when everything present verifies, 1 when a receipt or the checkpoint
fails to verify or the chain is broken, and 2 on a usage error.

## Stopping it

The agent exits on its own once no sandbox is live and nothing is unsent for a
minute. When the deployment refuses the key or the signature, or says
reporting is not granted, the agent writes the stop marker and exits, and no
run starts another agent until `brig login` clears the marker. `brig logout`
writes the marker and waits briefly for the running agent to stop.

`brig host status` shows whether an agent runs, when it last reported, and why
it stopped.

## The lease

A run checks the kept lease before the sandbox boots. A lease with time left
lets the run start even when the deployment cannot be reached. Once the lease
has expired and no fresh one can be fetched, the run is refused and says to get
online or run `brig login` again. A refused run writes no journal line.

So that a person who boots a sandbox online and then works offline is not
refused at the next run, the agent renews the lease while a sandbox is live,
once half its lifetime has passed. It reads the sign-in the way a run does. A
renewal that fails is tried again after 30 seconds, then twice as long each
time up to 10 minutes, and not at all after the lease expires. With no usable
sign-in the agent writes one line to its log and does not try again, since it
cannot prompt. If the deployment answers that the host is revoked, the agent
marks the host revoked and stops, as a run does.

## Containment commands

A deployment can ask the agent to act on a sandbox on this host. There are two
commands and no others:

- `kill` withdraws the sandbox's broker routes, so its session tokens are
  refused from the next request, and stops it through the runtime;
- `revoke_credentials` revokes the sandbox at the credential broker for its
  current boot. Unlike `brig broker revoke`, the revocation ends with that
  boot: a host can work for more than one deployment and sandbox names
  repeat, so a lasting revocation would refuse credentials to the next
  sandbox of the same name, whoever it is for. A sandbox that should not run
  again is refused by its deployment, which issues no lease while the host is
  contained.

The boot ends only when you stop or remove the sandbox with Brig, with
`brig stop` or `brig rm`, and the run after that lifts the revocation. A
`kill` does not end it, and neither does a guest that powers itself off: the
next run keeps the revocation and says to run `brig stop`. The guest home
outlives the boot, and what the contained guest wrote there runs again in the
next one, so look through the home before you run the sandbox again.

No command runs a program, reads a file or changes a policy.

### Consent

The agent takes commands only when both of these hold:

- you accepted at `brig login`, which asks, when the deployment offers
  containment or introspection:

  ```
  Your organization can stop sandboxes on this host, revoke their credentials, and watch them with an introspection warden. Accept? [y/N]
  ```

  One answer covers both: an introspection warden can hold and kill this
  host's sandboxes, which is what containment lets the deployment do.

- the kept lease verifies and grants the contain capability.

Answer `y` to accept. Any other answer, Enter alone included, declines. The
answer is stored with the host record, and a host that declined sends no
request to the command routes, not even a poll. Every `brig login` asks
again, so a login is also how you change the answer. With no terminal to ask
on, the answer is no.

### Verification

The agent asks the deployment for commands every 2 seconds, one at a time, and
backs off from 2 seconds to 60 seconds while the deployment cannot be reached.
If the deployment answers that this host is report-only or that containment is
not granted, the agent stops asking until it next starts; reporting goes on.

Each command is a statement signed by the deployment. The agent runs it only
when all of these hold, and refuses it otherwise:

- it carries a statement and a signature (else `unsigned`);
- the signature verifies with the key pinned at `brig login`;
- it names this host's connector and machine;
- it has not expired, its lifetime is at most 5 minutes, and it was issued no
  more than 60 seconds ahead of this host's clock;
- its nonce has not been seen before, which a replay would show;
- its operation is `kill` or `revoke_credentials`;
- the sandbox is live and its current boot was started for this deployment,
  as [above](#which-sandboxes-are-this-deployments) (else `unknown_sandbox`).
  Just before the operation runs, the agent reads the boot record and the run
  journal again. If the sandbox booted again, its record is gone, or a run for
  another deployment attached to it, the operation does not run and the
  command is refused with `unknown_sandbox`;
- the command was first issued after the sandbox's current boot (else
  `wrong_boot`): a command meant for an earlier boot does not stop a later one
  that took its name. The agent reads the time the deployment first issued the
  command, which stays the same when the deployment signs it again to deliver
  it again. It allows the same 60 seconds of clock skew, so a command first
  issued up to 60 seconds before the current boot is taken for it. Such a
  command can reach a boot that started less than a minute after the one it
  was meant for, and only a boot started for this deployment, since the check
  above admits no other.

The deployment delivers a command again until it has the result. A command
this host already handled runs once: each later delivery, after a restart too,
is answered with the result in the journal. A result that cannot be sent is
sent again at the next delivery.

### What the deployment hears

For each command the agent answers with a result, signed and chained like a
report batch. A `kill` is confirmed only when the runtime, read back after the
stop, lists the sandbox as stopped or no longer lists it; with no runtime found
it is never confirmed. A `revoke_credentials` is confirmed only when the broker's status
then lists the sandbox as revoked. A broker too old to have the revoke route,
or to revoke for one boot, fails the command and says to update Brig; the
agent never falls back to a lasting revoke.

A refused command is answered with a refused result and its reason, and is also
sent as a `command_refused` event under the sandbox it named, whose line is the
line the agent journaled.

### The journal

Every command, taken or refused, is one line in `host/commands.jsonl`: the
time, the deployment, the command id, the operation, the sandbox, who issued
it, the outcome (`confirmed`, `unconfirmed` or `refused`), the reason, the
state read back, and the command's boot id and nonce. A later delivery of the
command is answered from this line. The operation, sandbox and issuer of a refused command are
what the command claimed, which no valid signature may back.

`brig host status` shows your answer to containment and the last command since
your last `brig login`:

```
Containment:      accepted
Last command:     kill brig-a by alice@example.com at 2026-12-05T10:04:12Z: confirmed
```
