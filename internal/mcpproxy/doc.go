// Package mcpproxy forwards a guest's MCP requests to a remote MCP server for
// the broker. It decides what the server may be asked and what it may answer,
// resolves the credential the policy names and injects it on the host, calls
// the upstream, and filters and redacts the response before the guest sees
// it. The broker has already checked where a request came from and the
// guest's token; it hands Serve the request and the server it is for.
//
// It must not import internal/broker or internal/memory. The broker depends on
// this package, and the memory server is a separate MCP surface with its own
// token; a dependency either way would let one surface's rules leak into the
// other. arch_test.go enforces it.
package mcpproxy
