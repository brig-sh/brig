# Manual test: a compose stack on hull on Linux

*Measured on 2026-12-27 on an amd64 host (Ubuntu 24.04, kernel 6.18.58,
2 vCPUs, 8 GB of memory, KVM), with a rootless install of
brig-standalone-linux v0.1.0-rc25 (hvi `0.1.0-rc.5`, urunc `ce4d453`). Three
parts were not the ones in that bundle:*

- *Brig, built from the branch that adds the stack*
- *hull, built from `440e073` with one more commit, which adds
  `capabilities.gateway.forwardUnix`*
- *the guest initrd, with an urunit that links `/dev/fd` and the standard
  streams. Without it the entrypoint of the Postgres image fails*

*`BRIG_VERIFY` was `off`, because no signature covers that initrd.*

CI boots no VM, so this run is the only check of these cases on a guest.

## The stack

A target with a profile on `postgres:17-alpine`, whose agent is `psql`, and
two services:

| Service | Image | What it has |
| --- | --- | --- |
| `db` | `postgres:17-alpine`, 512 MB | port 5432, a `pg_isready` check, a volume for its data, and a directory of the project with SQL to load |
| `hello` | `alpine:3.21`, 256 MB | `nc` that answers `hi` on port 7000. It waits until `db` is healthy |

## Results

| Case | Result |
| --- | --- |
| First run, images already pulled | The agent's query of the table in the project's SQL returned `42`. 12 s from the command to the answer, with three microVMs booted |
| Second run | The same answer in less than 1 s. It started nothing |
| Agent to `hello:7000` | Answered `hi` |
| Agent to `db:5433`, which the file does not declare | Refused |
| Agent under a policy with `default: deny` and no `allow` | Its query of `db:5432` returned `42`, and `hello:7000` answered. `db:5433`, `http://example.com` and `1.1.1.1:443` were refused |
| `db` to `hello:7000`, by name | Connected |
| `db` to a port that the agent listens on | Refused. The agent reached the same port on its own address before and after |
| `db` to `1.1.1.1:443` and `https://github.com`, with a stack policy that allows `example.com` alone | Refused |
| `db` to `http://example.com`, with that policy | Answered |
| `db` to `brig.internal:443`, and to port 443 of its own gateway | Refused |
| `db` writes to the directory of the project | `Read-only file system` |
| `brig stop --target` | The services and the network of the stack stopped after the agent |
| `brig rm --target` | No sandbox, relay, gateway or record of the stack left |
| Ctrl-C while `db` starts | The run ended with exit `1`. No sandbox, relay, gateway or record left |
| `kill -9` of `brig run` while a service starts | The services stayed. `brig rm --target` removed them, the gateway and the record |
| `kill -9` of the gateway of the stack | The next run started the services again, and the agent reached both |
| `kill -9` of the relay | The next run started a new one, and no service again |
| A service stopped behind Brig | `brig info` showed it as stopped. The next run started that one alone |
| A value in the compose file changed | The run was refused until it was approved. The services ran on until then, and started afresh after it |
| A service added to the file | The run was refused, and named `--recreate`. With it, all three services started |
| A check that never passes, a service that exits, an image that is not there | The run ended with exit `1` and said why. No sandbox, relay, gateway or record left |
| hull without `forwardUnix` | The plan and the run refuse the stack, and name the key |

The rows from `kill -9` of `brig run` to the image that is not there used two
smaller services, both on `alpine:3.21` with `nc`.

`ping` from a service says nothing about what it reaches. The gateway answers
an echo request for any address, also one that does not exist
(`203.0.113.77`).

## Not covered

- macOS
- an agent with a kernel in its own image
- an image that does not run as root. hull puts no such image on a gateway on
  a rootless install, and Brig refuses it
- a stack of more than three services
- the [network conformance suite](../policies.md#limits) on the gateway of a
  stack
