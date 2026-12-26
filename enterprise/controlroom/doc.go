// Package controlroom reports a node's sandboxes, and the records of what ran
// in them, to the NOFire AI Control Room. The Control Room puts every event of
// a sandbox on the timeline of a Brig Enterprise recording of it, so a
// reviewer sees the warden's findings, the model's calls and tool calls, and
// what brig-broker's routes and MCP proxy decided, beside the terminal
// session.
//
// A node reports through the Control Room's host-agent routes: R20 for its
// sandbox registry and R21 for events. The Reporter tails the files the
// node's introspection writes (the warden's findings and actions, and the
// sidecar's model-call and tool-call records), and brig-broker's audit log,
// picks the records the ledger takes, redacts them and sends them, so the
// warden, the sidecar and the broker never talk to the Control Room
// themselves.
//
// Each kind is a Source, and the warden chooses which it sends:
//
//	warden_finding   WardenSource      <container-id>.warden.ndjson
//	model_tool_call  ToolCallSource    <container-id>.ndjson
//	model_call       ModelCallSource   <container-id>.ndjson
//	broker_route     BrokerRouteSource brig-broker's audit.log
//	mcp_call         MCPCallSource     brig-broker's audit.log
//
// The first three read the capture directory and name a record's sandbox by
// its container. The audit log is one file per broker, outside the capture
// directory: its two sources are given its path and read it as a host log
// (see below), each at its own offset, and a line names its own sandbox,
// which has to be one the Registry named. A model call sends its
// provider, model, token counts, status and duration, and never the prompt,
// the reply or the body. A route sends its decision, method, path, check and
// rule, never a query, a header, a token or a body, and keeps a path the
// broker withheld off the event. An MCP call sends the server, the tool and
// the verdict, never the arguments or the result.
//
// The Client also carries the containment command routes Brig Enterprise's
// agent uses: a long poll for commands, the output of a running exec as it
// comes, and the post of each command's result as a batch on the same chain as
// the reports. It only moves bytes: the agent verifies each command's signature
// and decides whether to act on it.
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
// host's history does not go out at once. The route and MCP call sources
// read the audit log the same way, and also start at its end a log their
// State does not hold yet, since the warden's State can predate them.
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
