# Contributing to Brig

## Build and test locally

| Command | What it does |
| --- | --- |
| `make build` | Builds `./brig`, `./brigd` and `./brig-broker`. |
| `make test` | Runs `go test -race ./...`. |
| `make vet` | Runs `go vet ./...`. |
| `make all` | Runs vet, test and build, in that order. |

`script/smoke.sh` runs the real binary against a stub runtime, so it needs
no VM. It cannot catch a change to how Brig invokes the real runtime, `hull`.
If your pull request touches the run, exec or credential path, boot a real
sandbox before you open it.

On macOS, the tests of `internal/secret` use the real login keychain. They
create and delete items under service names prefixed `sh.brig.secret.test.`
(`internal/secret/internal/keyring/keychain_darwin_test.go:21`).

## What CI checks

CI does not call `make`. It runs these steps
([.github/workflows/ci.yml](.github/workflows/ci.yml)):

- `gofmt -l .`. The build fails if a file is not formatted.
- `go vet ./...`.
- `go test -race -covermode=atomic -coverprofile=coverage.out ./...`. On a
  push to `main`, CI uploads the coverage to Codecov.
- `script/smoke.sh`.
- `script/check-claims.sh`, with its `--self-test` and the `--self-test` of
  `script/claims-vm.sh`. It checks the claims table in `docs/claims.md`.
- `script/check-retired-spellings.sh`. It fails a doc that teaches a command
  spelling that is retired or removed.
- `script/check-binaries.sh`, with its `--self-test`. It fails when a tracked
  file is a compiled executable or object file.
- `sh -n` and `shellcheck` over `install.sh`, and `script/test-install.sh`,
  which runs its Linux path against a stub curl and fixture releases.
- `bash -n`, `shellcheck` and `--self-test` for
  `script/network-isolation-vm.sh`. The self-test checks the guards of the
  script. The comparison on a real VM is a manual run.
- `sh -n` and `shellcheck` over `script/hull-linux-boot.sh`.
- `shellcheck` over `script/e2e/`, and `script/e2e/test-render-report.sh`,
  which builds and renders an e2e report from fixtures.
- A cross-compile for `darwin/arm64` and one for `linux/amd64`.
- `script/check-tests-kept.sh`. It fails when a test disappears. If your
  pull request renames a test, or removes one on purpose, label it
  `removes-tests`. Give the reason in the description. `removes-tests` is
  the only label that CI reads.
- `goreleaser check` and a full snapshot build. They run the release config
  before a tag depends on it.
- In `enterprise/`, a separate job: `gofmt -l .`, `go vet ./...`,
  `go test -race ./...` and `script/smoke.sh`.

A separate workflow, [.github/workflows/e2e.yml](.github/workflows/e2e.yml),
drives brig against a real runtime on three hosts:

- a hosted `ubuntu-24.04` runner with nested KVM, `script/e2e/canary-linux.sh`;
- a self-hosted SIP-enabled Mac, `script/e2e/canary-macos.sh`;
- a hosted `macos-15` runner that reads the Homebrew tap,
  `script/e2e/tap-check.sh`.

It runs nightly, on demand, and on a pull request that touches `script/e2e/`,
the workflow or `install.sh`. A report job merges the hosts into one HTML
report, the `e2e-report` artifact.

To try a runtime bundle before `install.sh` pins it, pass its tag. A second
Linux leg then installs it in place of the pin:

```bash
gh workflow run e2e.yml -f runtime_version=v0.1.0-rc15
```

A tag equal to the pin adds no leg, since the pinned leg already installs it.
The pin is meant to be the newest release, and the Linux canary fails a check
when it is not, so no leg installs the newest release on its own.

The macOS leg installs the newest hull@main channel build. To run it on
another one, pass its tag:

```bash
gh workflow run e2e.yml -f hull_channel=channel-main-0.1.0-rc31-main.20261025114854.94e458e
```

`gofmt` and `go vet` are the only static checks. The repository has no
`golangci-lint` configuration and no lint target in the Makefile.

### hull on Linux

[.github/workflows/hull-linux.yml](.github/workflows/hull-linux.yml) boots
real sandboxes. It runs on a self-hosted Ubuntu host with KVM and systemd.
It runs on a push to `main`, on a pull request from a branch of this
repository, and by hand. A pull request from a fork does not run it.

It runs only when a change touches `internal/runtime`, `internal/wrap`,
`cmd/brig`, `internal/cli`, `install.sh`, the workflow or its script. It
installs the runtime bundle that `install.sh` pins, rootless, for the
runner's user. It boots the `ubuntu` profile under `BRIG_RUNTIME=hull`, with
the `brig` built from the change. `script/hull-linux-boot.sh` holds the checks:

- `brig doctor` marks nothing `!!`.
- A sandbox with `--network offline` boots on a kernel of its own and
  reaches nothing.
- An isolated sandbox gets a network gateway of its own and reaches the
  network.
- Under a deny-by-default policy, a sandbox reaches the one allowed host. A
  denied name and a denied address both fail.
- `brig rm` leaves no sandbox, hull instance or gateway behind.

This job does not cover hull on macOS.

## Brig Community and Brig Enterprise

Everything outside [enterprise/](enterprise/) is Brig Community, under the
Apache License 2.0 in [LICENSE](LICENSE). `enterprise/` is Brig Enterprise, a
separate Go module under [enterprise/LICENSE](enterprise/LICENSE). A
contribution to a file under `enterprise/` is made under that license.

Imports go one way: Brig Enterprise imports the core, and the core never
imports Brig Enterprise. `go vet ./...` and `go test ./...` at the root do not
enter `enterprise/`. CI runs its gates in a job of their own.

## Dependencies

Brig has four direct dependencies:

| Module | Use |
| --- | --- |
| `sigs.k8s.io/yaml` | Profiles |
| `golang.org/x/sys` | Terminal and process calls |
| `github.com/godbus/dbus/v5` | The Linux secret store |
| `github.com/brig-sh/hull/pkg/telemetry` | Usage and crash telemetry, under the answer hull keeps. Its only dependency is `golang.org/x/sys` |

The project keeps this list short. Brig runs `cosign`, `oras` and `security`
as subprocesses and does not link them. That keeps the attack surface small
for a tool that handles credentials. Do not add a dependency unless the pull
request says why a subprocess or the standard library is not sufficient.

The Brig Enterprise module requires six modules directly. `golang.org/x/sys` is
one of the core's four, at the same version, and Brig Enterprise requires it
directly for the session
recorder's pseudo-terminal, terminal-mode and `select` calls. It adds no module
to the build. The other is `github.com/klauspost/compress`, for the zstd
compression of the session recorder's upload format. Brig links it and does not
run a `zstd` subprocess,
because the recorder compresses a live stream against a fixed dictionary, and
a subprocess would be a second process that holds the terminal output of a
run and would need a `zstd` binary on every host. Only `enterprise/go.mod`
lists `compress`. The core's `go.mod` does not, and an architecture test fails if the
Brig Community binary links it.
The third is `github.com/cloudflare/circl`, for the ML-DSA-87 half of the
signature that the deployment puts on a host lease. The standard library has
no ML-DSA before Go 1.27, and the check has to run inside Brig on every lease,
so a subprocess is not an option. Brig uses only its FIPS 204 package
`sign/mldsa/mldsa87`. Outside test code, one file of
`enterprise/internal/compsig` uses it, so the move to `crypto/mldsa` changes
that file only. It adds no other module to the
build.
The fourth is `github.com/google/go-tpm`, for the TPM 2.0 commands that keep
the ECDSA half of a host's own signing key in the machine's TPM on Linux
(`enterprise/internal/tpmkey`). The standard library has no TPM client, and
the key signs every report batch, so a subprocess such as `tpm2-tools` would be
a second program in the signing path and a package on every host. Brig uses
only its `tpm2` package and opens `/dev/tpmrm0` itself. It links go-tpm's own
packages and `golang.org/x/sys/unix`, which Brig Enterprise already requires,
and adds no other module to the build. Its module graph also names
`go-tpm-tools` and `go-cmp`, which no Brig binary links. Only the Linux build
links go-tpm, and an architecture test fails if the macOS binary does.
The fifth is `golang.org/x/text`, for the East Asian Width of a character, which
says how many cells it takes on a terminal
(`enterprise/internal/termscreen`). The standard library has no such table, a
subprocess for each character of a stream is not an option, and a copy of the
table would have to follow Unicode by hand. Brig uses only its `width` package,
which links its `transform` package and adds no other module to the build.
The sixth is `github.com/gorilla/websocket`, for the outbound terminal
connection of a managed host (`enterprise/internal/hostagent`). The standard
library has no WebSocket client, and the connection carries every key that a
person types, so a subprocess would be one more process that holds it. Brig uses
only the client: an architecture test fails if the agent uses the server's half
or opens a listener. It has a BSD 2-clause license and adds no other module to
the build. `enterprise/go.mod` alone lists it.

## The two promises

Brig exists for two properties. A change that weakens either one is a bug,
even when every test passes.

1. **The guest reaches only the host directories Brig names for it.** Brig
   mounts the guest home as the home of the sandbox. If you name a project
   on the run line, Brig also mounts that project read-write at
   `/work/<name>`, as a second host directory. The agent can change those
   real project files. [docs/security.md](docs/security.md) names further
   limits, including what the hostmount of a profile can add. Brig writes
   everything into either directory from the host, as you. It handles those
   attacker-controlled paths through an `os.Root` and does not join strings
   to build them.
2. **The guest gets only the credentials you name for it.** Brig reads
   values from your environment per invocation and forwards them by name, so
   they never appear in `ps`. It never writes them into the guest home.

[docs/security.md](docs/security.md) lists the limits of both promises. If
a change moves either promise, say so in the pull request and update that
page in the same change. People read that page before they trust Brig with a
credential.

For these two promises, a **negative** test is worth more than a positive
test. These tests catch a regression:

- "The denied variable was not forwarded."
- "The planted symlink was refused, and the file outside the guest home is
  untouched."

"The sandbox booted" does not catch one.

## Commits

Brig uses [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>[optional scope]: <description>

[optional body]

[optional footer(s)/trailers]
```

- Limit the header to 72 characters.
- Write the description in the imperative mood ("add", not "added"). Do not
  end it with a full stop.
- `type` is one of `feat`, `fix`, `docs`, `style`, `refactor`, `perf`,
  `test`, `build`, `ci`, `chore` or `revert`. The release notes
  ([cliff.toml](cliff.toml)) group `feat`, `fix`, `refactor` and `docs`
  commits. They leave out `test`, `chore`, `ci`, `build` and `style`
  commits.
- Use a scope when it adds clarity, for example `fix(secret): ...`.
- In the body, say why the change exists, not what it does. Cover the
  problem, the approach you chose, and any consequence that is not obvious.
- Reference an issue with a trailer. Use `Fixes: #<number>` when the commit
  resolves the issue, and `Refs: #<number>` when it does not.
- Sign off every commit: `git commit -s`. This adds the `Signed-off-by`
  trailer, which a CI check requires.

## Pull requests and review

- Put one logical change in each pull request. Put an unrelated fix in a
  separate pull request.
- Fill in the pull request template.
- Open the pull request as a draft. Mark it ready for review only when CI is
  green.
- A merge needs at least one approval.
- At merge, add the `Reviewed-by` trailer to the commits. A rebase-and-merge
  does not add it.
- Rebase-and-merge is the preferred merge method. It keeps the commits as
  distinct units in the history of `main`.

## Docs

Before you open a documentation pull request, run
`script/check-retired-spellings.sh`. [docs/README.md](docs/README.md) is the
map of the documentation.

Brand assets (logos, marks, the architecture diagram) are in `assets/`. See
[assets/README.md](assets/README.md) for the rules.

## Releasing

Only maintainers cut a release. See [Releasing](docs/releasing.md).

## Issues

Use issues to track bugs and feature requests.

**A vulnerability is not a public issue.** Brig handles credentials, so a
flaw in that handling must reach the maintainers privately. Do not open an
issue or a pull request for a vulnerability. Follow
[SECURITY.md](SECURITY.md), which uses the private vulnerability reporting
of GitHub.

For a bug report, fill in the issue template. Include the problem, the steps
to reproduce, the `brig version` and runtime version, your environment, and
the full `brig doctor` output.

For a feature request, first read [What Brig will not do](docs/non-goals.md).
It lists what Brig will not do for now, and why.

## AI policy

AI-assisted development is welcome in Brig. See [AI_POLICY.md](AI_POLICY.md).
