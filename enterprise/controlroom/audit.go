package controlroom

import (
	"strconv"
	"strings"
	"time"
)

// BrokerRouteSource sends the requests brig-broker's routes served and
// refused, from its audit log at path: audit.log in the broker directory,
// ~/.brig/host/broker of the user who runs brig, or BRIG_STATE_DIR/host/broker.
//
// One broker serves every sandbox of its user, so a line names its sandbox,
// and goes only when the Registry has named that sandbox. A line whose
// session token did not verify names none the broker vouches for, and is
// not sent.
//
// The line sent is a few fields of the audit line written again: the route,
// the method, the path, the check that refused it and the rule, the status
// and the duration. The audit line has no query, no header value, no token
// and no body to begin with. The path is redacted, and a path the broker
// withheld stays withheld, with the refusal's reason, which can quote it.
func BrokerRouteSource(path string) Source {
	return Source{Kind: KindBrokerRoute, Path: path, FromEnd: true, MaxScan: 8 << 20, Parse: parseBrokerRoute}
}

// MCPCallSource sends the tools/call requests brig-broker's MCP proxy
// forwarded or refused, from the same audit log as BrokerRouteSource: the
// server, the tool, the verdict, the status and the duration. The audit
// line never holds the arguments or the result of a call, and neither does
// the event. A line with no tool, such as initialize or tools/list, or a
// request refused before the proxy read it, is not sent.
func MCPCallSource(path string) Source {
	return Source{Kind: KindMCPCall, Path: path, FromEnd: true, MaxScan: 8 << 20, Parse: parseMCPCall}
}

// The path an audit line records when the broker keeps it off the line: a
// path a toolResultDeny pattern matches, and the request of a session token
// found outside its carrier.
const (
	auditWithheld = "(withheld:"
	auditRedacted = "[redacted]"
)

// The decisions of a broker_route and an mcp_call event.
const (
	decisionAllowed = "allowed"
	decisionRefused = "refused"
)

func parseBrokerRoute(line, _, _ string) (Event, bool) {
	if !strings.Contains(line, " msg=broker ") {
		return Event{}, false
	}
	f, ok := textLine(line)
	// An MCP line is the other source's, and a line with no workload is a
	// request whose token did not verify: its sandbox and route are what
	// the sender wrote.
	if !ok || f["msg"] != "broker" || f["kind"] != "" || f["workload"] == "" || !ValidName(f["sandbox"]) {
		return Event{}, false
	}
	route, ok := ident(f["route"], maxIDBytes)
	if !ok {
		return Event{}, false
	}
	parsed := map[string]any{"route": route}
	decide(parsed, f["check"] == "")
	if v, ok := ident(f["method"], maxWordBytes); ok && v != auditRedacted {
		parsed["method"] = v
	}
	withheld := false
	switch p := f["path"]; {
	case strings.HasPrefix(p, auditWithheld), p == auditRedacted:
		withheld = true
		parsed["path_withheld"] = true
	case p != "":
		// The broker writes the path without its query. A path is cut at
		// a ? all the same, as nothing past one is a path.
		p, _, _ = strings.Cut(p, "?")
		if v, ok := fit(Redact(p), maxPathBytes); ok {
			parsed["path"] = v
		}
	}
	if v, ok := ident(f["check"], maxWordBytes); ok {
		parsed["check"] = v
	}
	for _, k := range []string{"policy", "rule"} {
		if v, ok := ident(f[k], maxIDBytes); ok {
			parsed[k] = v
		}
	}
	// A request.allow.paths refusal quotes the path in its reason, the
	// path the broker withheld included.
	if !withheld {
		if v, ok := fit(Redact(f["reason"]), maxReasonBytes); ok {
			parsed["reason"] = v
		}
	}
	auditCommon(parsed, f)
	return recordEvent(KindBrokerRoute, f["sandbox"], parsed)
}

func parseMCPCall(line, _, _ string) (Event, bool) {
	if !strings.Contains(line, " kind=mcp ") {
		return Event{}, false
	}
	f, ok := textLine(line)
	if !ok || f["msg"] != "broker" || f["kind"] != "mcp" || !ValidName(f["sandbox"]) {
		return Event{}, false
	}
	server, ok := ident(f["server"], maxIDBytes)
	if !ok {
		return Event{}, false
	}
	tool, ok := ident(f["tool"], maxIDBytes)
	if !ok {
		return Event{}, false
	}
	verdict, ok := ident(f["verdict"], maxWordBytes)
	if !ok {
		return Event{}, false
	}
	parsed := map[string]any{"server": server, "tool": tool, "verdict": verdict}
	// Only a forwarded call reached the server and came back judged. An
	// error is a call that did not: no credential, an upstream that could
	// not be reached, or an answer the proxy could not judge.
	decide(parsed, verdict == "forwarded")
	if verdict != "forwarded" {
		parsed["reason"] = strings.TrimPrefix(verdict, "refused:")
	}
	if v, ok := ident(f["method"], maxWordBytes); ok {
		parsed["method"] = v
	}
	auditCommon(parsed, f)
	return recordEvent(KindMCPCall, f["sandbox"], parsed)
}

// decide sets the decision of an event and its severity: a refusal warns.
func decide(parsed map[string]any, allowed bool) {
	if allowed {
		parsed["decision"], parsed["severity"] = decisionAllowed, "INFO"
	} else {
		parsed["decision"], parsed["severity"] = decisionRefused, "WARNING"
	}
}

// auditCommon sets what every audit line carries: the status, the duration
// and the time.
func auditCommon(parsed map[string]any, f map[string]string) {
	if n, err := strconv.Atoi(f["status"]); err == nil && n >= 0 {
		parsed["status"] = n
	}
	if d, err := time.ParseDuration(f["dur"]); err == nil && d >= 0 {
		parsed["duration_ms"] = d.Milliseconds()
	}
	if t, err := time.Parse(time.RFC3339Nano, f["time"]); err == nil && t.UnixNano() > 0 {
		parsed["time_unix_nano"] = strconv.FormatInt(t.UnixNano(), 10)
	}
}

// fit is ident of s cut to n bytes: a free-text field is cut, not dropped.
func fit(s string, n int) (string, bool) {
	s, _ = capBytes(s, n)
	return ident(s, n)
}

// textLine reads one line of slog's text handler, which the broker writes
// its audit log with: key=value pairs split by a space, with a value quoted
// as Go quotes a string when it holds a space, a quote, an equals sign or a
// control character. A line that is not one, or that names a key twice,
// is refused whole, so no value is read as another field.
func textLine(line string) (map[string]string, bool) {
	out := map[string]string{}
	for {
		line = strings.TrimLeft(line, " ")
		if line == "" {
			break
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 || strings.ContainsAny(line[:eq], ` "`) {
			return nil, false
		}
		key := line[:eq]
		line = line[eq+1:]
		var val string
		if strings.HasPrefix(line, `"`) {
			end := 1
			for end < len(line) && line[end] != '"' {
				if line[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(line) {
				return nil, false
			}
			v, err := strconv.Unquote(line[:end+1])
			if err != nil {
				return nil, false
			}
			val, line = v, line[end+1:]
			if line != "" && line[0] != ' ' {
				return nil, false
			}
		} else {
			sp := strings.IndexByte(line, ' ')
			if sp < 0 {
				sp = len(line)
			}
			val, line = line[:sp], line[sp:]
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		out[key] = val
	}
	return out, len(out) > 0
}
