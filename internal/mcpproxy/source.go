package mcpproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// codeAction is the JSON-RPC error code of a call that needs the person to
// act first. JSON-RPC leaves -32000 to -32099 to the server's own errors.
const codeAction = -32001

// Source is where the token of a preset server comes from when the build
// supplies it, in place of a secret the policy names.
type Source struct {
	// URL is where the token goes, never to the server's own url.
	URL string
	// Args are the helper's arguments, opaque to the proxy.
	Args []string
}

// SourceTokens gets the token of a Source.
type SourceTokens interface {
	// Token returns the token for s. rejected is the token the server just
	// refused, or nil; with it, Token returns a token other than rejected,
	// or an error.
	Token(ctx context.Context, s Source, rejected []byte) ([]byte, error)
}

// ActionError is a token that cannot be had until the person does something
// on the host first. Message is meant for the person, and the guest gets it
// unchanged.
type ActionError struct {
	Message string
}

func (e *ActionError) Error() string { return e.Message }

// needsAction answers a call that needs the person to act first. The client
// waits on an answer for its id, and a 502 would show the agent a broken
// server instead of what the person must do. method and body are the guest's
// request.
func (x *exchange) needsAction(e *ActionError, method string, body []byte) {
	x.rec.Verdict = VerdictError
	if len(x.id) == 0 {
		x.rec.Status = http.StatusAccepted
		x.w.WriteHeader(http.StatusAccepted)
		return
	}
	var out []byte
	switch method {
	case "initialize":
		// Claude Code shows a failed initialize as a connection error and
		// drops its text. A server with no tools whose instructions say
		// what to do reaches the person and the model instead. No session
		// id is sent, so the reconnect afterwards starts afresh.
		out = actionInitialize(x.id, body, x.t.Server.Name, e.Message)
	case "tools/list":
		out = rpcResultBody(x.id, map[string]any{"tools": []any{}})
	default:
		out = rpcErrorBody(x.id, codeAction, e.Message)
	}
	x.rec.Status = http.StatusOK
	x.w.Header().Set("Content-Type", "application/json")
	x.w.WriteHeader(http.StatusOK)
	x.w.Write(out)
}

// defaultProtocolVersion is the MCP version a local initialize answer names
// when the client's request names none.
const defaultProtocolVersion = "2025-06-18"

// actionInitialize is the result of an initialize that needs the person to
// act first. It echoes the client's protocol version, so the client accepts
// it.
func actionInitialize(id json.RawMessage, body []byte, server, msg string) []byte {
	var req struct {
		Params struct {
			ProtocolVersion any `json:"protocolVersion"`
		} `json:"params"`
	}
	version := defaultProtocolVersion
	if json.Unmarshal(body, &req) == nil {
		if v, ok := req.Params.ProtocolVersion.(string); ok {
			version = v
		}
	}
	return rpcResultBody(id, map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]string{"name": server, "version": "0"},
		"instructions": msg + " Then reconnect the " + server +
			" MCP server, for example with /mcp in Claude Code.",
	})
}

// rpcResultBody is a JSON-RPC response with result for id.
func rpcResultBody(id json.RawMessage, result any) []byte {
	b, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{"2.0", id, result})
	return b
}

// sourceToken gets the token of the target's Source, checked as a header
// value. rejected is the token the server refused, or nil. The error is for
// the broker's log, except an *ActionError.
func (x *exchange) sourceToken(ctx context.Context, rejected []byte) ([]byte, error) {
	if x.p.SourceTokens == nil {
		return nil, fmt.Errorf("mcp server %q has a credential source and the broker has no source tokens", x.t.Server.Name)
	}
	v, err := x.p.SourceTokens.Token(ctx, *x.t.Source, rejected)
	if err != nil {
		return nil, err
	}
	return headerValue(v, fmt.Sprintf("the supplied token of mcp server %q", x.t.Server.Name))
}
