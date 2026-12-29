# Stability

Brig has not reached 1.0. Some parts are stable enough to write a script
against. Other parts can change without notice.

## What a version number means

Brig releases are tagged `vMAJOR.MINOR.PATCH`. Before v0.2.0, every release
was a `v0.1.0` release candidate.

| Release | Example | What it can change |
| --- | --- | --- |
| Minor | v0.3.0 to v0.4.0 | It can remove a retired spelling and can make other breaking changes. |
| Patch | v0.3.0 to v0.3.1 | Fixes only. It is cut from a maintenance branch. It removes nothing and changes no stable surface. |
| Release candidate | | It is a preview of the minor release it names. |

The main and experimental Homebrew channels publish builds that are not
releases, and their versions promise nothing. See
[The prerelease channels](releasing.md#the-prerelease-channels) for how they
are made.

At 1.0, the stable surfaces stop changing without a new major version.

## Stable enough to script against

These surfaces change only through the [deprecation rule](#retired-spellings),
or as a breaking change that the release notes name.

**The command grammar.** Every verb and flag that [docs/cli.md](cli.md)
teaches. A retired spelling is covered only until the release that removes
it.

**The documented settings.** Every `BRIG_*` variable in
[docs/cli.md](cli.md#environment-variables), read in the order that page
gives. A variable that is not in that table, `BRIG_TEST_*` for example, is
Brig's own and can change or go without notice.

**The profile schema.** The fields that the `brig agent export` header
documents. Brig refuses a profile file with a field it does not know, so a
field that goes away becomes an error you see.

**The `--json` envelope.** Within one `apiVersion`, the JSON only gains
fields. It never renames or drops one. No field carries a credential value. `--json` works on the read
verbs. On `run` and `sh`, it reports the agent's own exit status.

**Exit codes.** `script/smoke.sh` asserts the numbers a script branches on.
See [docs/cli.md](cli.md#exit-codes) for the table. brigd reports the same
codes for the same causes.

**The brigd protocol.** Within one protocol version, `v`, a field can be
added, but none is renamed or removed. A change that breaks a client is a new
version, and brigd refuses a version it does not know.
[brigd.md](brigd.md#protocol-version) has the details.

**Where your own files are.**

| Your files | Location |
| --- | --- |
| Profiles | `$XDG_CONFIG_HOME/brig`, default `~/.config/brig` |
| Policies | The `policies` directory inside it |
| A guest home that a release before v0.8.0 kept on the host | Where it was: `~/.brig/homes/<sandbox>`, or the directory you named with `--home` or `BRIG_WORKSPACE`. Brig no longer mounts it and never deletes it. |
| Secrets | Under the service name `sh.brig.secret`: in the login keychain on macOS, and in the default collection of your Secret Service keyring on Linux |
| The NOFire AI login token | Under the service name `sh.brig.login`, in the same keychain or keyring, one item for each deployment |
| The host record of a NOFire AI enrollment | Under the service name `sh.brig.hostlease`, in the same keychain or keyring, one item for each deployment |

The host record pins the deployment's signing key with its algorithm, in the
field `signing_algorithm`. The only algorithm Brig accepts is
`mldsa87-ecdsa-p384`. A record written before Brig added the field has none,
counts as `ed25519`, and verifies no lease. On a host with such a record, run
`brig logout`, then `brig login`. `brig host status --json` shows the
algorithm as `signing_algorithm`.

How one secret is laid out in that store is Brig's own. See
[Where a value lives](secrets.md#where-a-value-lives).

## Not stable

These can change without a deprecation cycle:

- The layout of `~/.brig`, Brig's state directory, its session index, its
  record of the sessions of Brigfile targets (`projects.json`), and the
  approvals of their runs (`approvals.json`).
  This includes the paths a profile keeps across boots, under
  `~/.brig/persist`, which Brig creates and deletes for you.
- Profile file fields other than those the current `brig agent export`
  header documents.
- The wording of any human-readable output. Parse `--json` output and do not
  parse prose.
- Anything marked "example profile" in `brig agent ls`.
- The [Brigfile](brigfile.md) format, `brig.sh/v1alpha1`, and its JSON
  Schema. It is alpha, and a field can be added, renamed or removed in any
  release.
- The Go package `github.com/brig-sh/brig/api/policy/v1alpha1`, which holds
  the policy document types and their validation. It is alpha, and it carries
  no compatibility promise. A field can be added, renamed or removed in any
  release. It is public so that another program, such as a Kubernetes
  operator, can link the types without linking Brig.

## Retired spellings

A retired spelling keeps working. Each time you use it, Brig prints one line
on stderr that names its replacement and the release that removes it.
[migration.md](migration.md) shows the notice, and lists every retired
spelling with its replacement.

A spelling is removed only in a minor release, and at least one release after
its first notice. `brig run` is never removed.

A removed spelling is refused rather than ignored. A removed command or
subcommand is a usage error, with exit code 2, that names its replacement. A
removed run-line flag is refused the same way before the ref, and after the
ref it is the agent's own. A removed profile key fails the profile, and a
removed setting stops the run, each naming its replacement.
[migration.md](migration.md) lists each one with the release that removed
it.

v0.3.0 removed `brig shell` and the `hostCredential:` profile key, and v0.4.0
removed none. v0.5.0 removed the rest of the retired spellings. Among them
are the profile keys `forward:`, `statePaths:`, `shell:` and `gui:`, and the
`BRIG_TEMPLATE_DIR` setting, which printed no notice at run time.

Four exceptions:

- `brig exec` names no release. It stays until `brig sh` can pipe a command's
  output ([#335](https://github.com/brig-sh/brig/issues/335)). Its notice says
  so. When that lands, its notice will name a release at least one release
  ahead.
- v0.7.0 removed the flat form of a policy document. v0.5.0 is the first
  release that printed its notice, from `brig policy check`, and v0.6.0 moved
  the removal one release on. See
  [Policy documents](migration.md#policy-documents).
- v0.8.0 removed the nerdctl runtime: `BRIG_RUNTIME=nerdctl`, the docker
  that it took in place of nerdctl, and `BRIG_CONTAINERD_RUNTIME`. No
  release before it printed a notice. See
  [The nerdctl runtime](migration.md#the-nerdctl-runtime).
- v0.8.0 removed the guest home on the host: `--home`, `BRIG_WORKSPACE`, and
  the directory under `~/.brig/homes` that Brig mounted when a run named
  neither. No release before it printed a notice. `--home` is refused
  wherever it is on the line, and a run with `BRIG_WORKSPACE` set is
  refused. See [The guest home](migration.md#the-guest-home).

## Breaking changes

The notes of each release list its breaking changes first, under "Breaking
changes". They come from the commits that are marked as breaking under
[Conventional Commits](../CONTRIBUTING.md#commits). Read that section of the
notes before you upgrade across a minor release.

For the computers Brig runs on, see
[Platform support](install.md#platform-support).

## Report a break

If a version bump breaks a script that used only the stable surfaces, that is
a bug. Open an issue with the command, the version from `brig version`, and
the output. For a security problem, follow [SECURITY.md](../SECURITY.md) and
do not open a public issue.
