<!--
This is user-facing text for a maintainer to move into docs/cli-enterprise.md,
which lives outside enterprise/. It documents the host reporting agent. Fix
nothing else here.
-->

# The host reporting agent

After `brig login` enrolls this host with a NOFire AI deployment, every
`brig run`, `brig sh` and `brig exec` on the host makes sure one reporting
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

The agent reports a sandbox, and the lines filed under it, only when the run
journal names that sandbox under this deployment. A line that names no
sandbox, such as a credential broker refusal before a token verified, is not
sent, since the deployment files each event under a sandbox. Neither is a
line or a log that names a sandbox the deployment cannot take, such as a name
with a capital letter. For each sandbox the agent sends:

- the sandbox's run journal line, which holds names and digests only;
- the credential broker's refusals, with the path and cause of each redacted;
- the egress refusals in the logs of the gateways and, on Linux, the
  resolvers.

A request the broker served, and a connection the egress policy allowed, are
most of those logs and never leave the host.

When the agent skips lines of a log, as at its first start, it sends a notice
that names the log, its sandbox and how much of it was skipped. A notice goes
only for a log of one of this deployment's sandboxes, or for the broker's
audit log and the run journal, which belong to no sandbox. A sandbox name too
long for a gateway's socket path is hashed into its gateway log's name; the
agent reads that log as the sandbox's.

## What leaves the machine

Every request goes to the deployment's two agent routes and nowhere a redirect
points. Each batch is one statement signed with the host's own key, chained so
the deployment sees one ordered run per host and a gap or a replay stands out.
The host key and the signing key stay in your keychain; neither is ever put in
the environment or the command line of the agent.

The agent never reads your sign-in. It uses the host key the enrollment
stored, and it reports under the trust store (`SSL_CERT_FILE`,
`SSL_CERT_DIR`) you accepted at `brig login`: if the environment sets a
different one, the agent sends nothing.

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
| `host/report-<id>.chain/` | the signed batch chain's head |
| `host/report-<id>.state` | how far each log was sent, and the sandboxes last seen |
| `host/report-<id>.log` | one line per notable event |
| `host/report-<id>.stopped` | why the agent stopped, when a refusal stands |

## Stopping it

The agent exits on its own once no sandbox is live and nothing is unsent for a
minute. When the deployment refuses the key or the signature, or says
reporting is not granted, the agent writes the stop marker and exits, and no
run starts another agent until `brig login` clears the marker. `brig logout`
writes the marker and waits briefly for the running agent to stop.

`brig host status` shows whether an agent runs, when it last reported, and why
it stopped.
