# Brig Enterprise

This directory holds Brig Enterprise, the Go module
`github.com/brig-sh/brig/enterprise`. It builds `enterprise/cmd/brig` from the
same core as Brig Community and adds `brig login`, `brig logout`,
`brig recordings`, the recording of a signed-in run, and the `nofire` MCP
server with your `brig login` in place of an API key. The Apache License 2.0
of the rest of this repository does not cover it.
[LICENSE](LICENSE) covers every file here, and it does not yet grant any
right to use, build or distribute them.

`controlroom` is the reporter that sends a node's sandboxes, the warden's
findings, the model's calls and tool calls, and the decisions of
`brig-broker`'s routes and MCP proxy to the NOFire AI Control Room, and on a
host the broker's refusals, the run journal and the egress refusals. It
sends no prompt, reply, request body, query, header, token, or MCP arguments
or results. Brig
Enterprise's agent runs it on a host, and the warden runs it on a Kubernetes
node. It links only the standard library, so the warden imports it without
linking brig. Its package documentation says how a module outside this
repository requires it.
