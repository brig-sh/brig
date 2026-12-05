// Package controlroom reports a node's sandboxes, and the records of what ran
// in them, to the NOFire AI Control Room. The Control Room puts every event of
// a sandbox on the timeline of a Brig Enterprise recording of it, so a
// reviewer sees the warden's findings and the model's tool calls beside the
// terminal session.
//
// A node reports through the Control Room's host-agent routes: R20 for its
// sandbox registry and R21 for events. The Reporter tails the files the
// node's introspection writes (the warden's findings and actions, and the
// sidecar's tool-call records), picks the records the ledger takes, redacts
// them and sends them, so the warden and the sidecar never talk to the
// Control Room themselves.
//
// The Client also carries the containment command routes Brig Enterprise's
// agent uses: a long poll for commands, and the post of each command's result
// as a batch on the same chain as the reports. It only moves bytes: the agent
// verifies each command's signature and decides whether to act on it.
//
// On a laptop or a standalone host, the Reporter also reads the host's own
// logs, which name the sandbox in the line or in the file name: the
// credential broker's audit log, of which it sends only the refusals, with
// the path and cause of each redacted; the run journal; and the egress
// refusals in the logs of the gateways and, on Linux, the resolvers. Other
// files sit beside and below these logs, some of them written for a sandbox,
// and a line read from the wrong file goes out filed under this host. So
// each directory is opened one element at a time and each log as a regular
// file under its own name: a link in place of either is refused unread, and
// nothing below a log's directory is listed. The Reporter follows the audit
// log across a rotation by its inode. On a first start, with no State file,
// it starts each log at its end and says so with a lines_skipped event, so a
// host's history does not go out at once.
//
// The same Reporter runs wherever a sandbox does. On a laptop or a
// standalone host, Brig Enterprise's agent runs it with the host's key. On a
// Kubernetes node, the warden runs it with the node's credential. Only the
// Registry, which names the sandboxes, and the credential differ.
//
// It is part of Brig Enterprise, under enterprise/LICENSE. It is outside
// enterprise/internal so that the warden can link it, and it links only the
// standard library, so the warden does not link brig. It is alpha and carries
// no compatibility promise.
//
// A module outside this repository requires github.com/brig-sh/brig/enterprise
// at a commit, and builds with that alone. The enterprise module requires the
// core as v0.0.0 and replaces it with the checkout beside it, which an
// importer does not see. A command that loads the whole module graph, such as
// go list -m all, then fails on v0.0.0 until the importer points it at the
// same commit:
//
//	replace github.com/brig-sh/brig v0.0.0 => github.com/brig-sh/brig <pseudo-version>
package controlroom
