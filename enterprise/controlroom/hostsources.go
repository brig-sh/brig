package controlroom

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The R21 kinds of the host sources.
const (
	// KindBrokerDecision is a request the credential broker refused.
	KindBrokerDecision = "broker_decision"
	// KindRunStarted is a run that started on the host.
	KindRunStarted = "run_started"
	// KindEgressDNS is a DNS query the egress policy refused, or a count of
	// those not logged.
	KindEgressDNS = "egress_refused_dns"
	// KindEgressConn is a connection the egress policy rejected.
	KindEgressConn = "egress_rejected_conn"
	// KindUnparsed is a gateway line that looks like a refusal and is in
	// neither form the Reporter knows, so a new form is seen, not dropped.
	KindUnparsed = "unparsed"
)

// BrokerAuditSource sends the refusals in the credential broker's audit log,
// <stateDir>/host/broker/audit.log, which the broker rotates to audit.log.1.
// A line goes as the broker wrote it, with secret shapes in path, cause,
// method, tool and server redacted.
func BrokerAuditSource(stateDir string) Source {
	return Source{
		Kind: KindBrokerDecision, Root: stateDir, Dir: "host/broker", Rotated: ".1",
		Match: exactly("audit.log"), Parse: parseBroker,
	}
}

// RunJournalSource sends the run journal, <stateDir>/host/runs.jsonl: one line
// per run started on the host, sent as written.
func RunJournalSource(stateDir string) Source {
	return Source{
		Kind: KindRunStarted, Root: stateDir, Dir: "host",
		Match: exactly("runs.jsonl"), Parse: parseRun,
	}
}

// GatewaySource sends the egress refusals in the logs of the gateways that
// serve one sandbox each, sandbox-<name>.log in gatewayDir.
//
// A log named for a sandbox the Control Room cannot take, such as one with a
// capital letter, is not read: its lines and its notices would go out under no
// sandbox, which every deployment the host reports to would take for a line
// of its own. A runtime that hashes a long name into the log's name leaves a
// name the Control Room takes but that no sandbox has; a caller that knows
// the sandboxes maps it back.
func GatewaySource(gatewayDir string) Source {
	return Source{
		Kind: KindEgressDNS, Root: gatewayDir,
		Match: func(name string) (string, bool) {
			s, ok := strings.CutPrefix(name, "sandbox-")
			if !ok {
				return "", false
			}
			s, ok = strings.CutSuffix(s, ".log")
			return s, ok && ValidName(s)
		},
		Parse: parseEgress,
	}
}

// ResolverSource sends the refused queries in the logs of the resolvers that
// enforce egress on Linux, <name>.log in gatewayDir/egress. As GatewaySource,
// a log named for a sandbox the Control Room cannot take is not read.
func ResolverSource(gatewayDir string) Source {
	return Source{
		Kind: KindEgressDNS, Root: gatewayDir, Dir: "egress", Prefix: "egress/",
		Match: func(name string) (string, bool) {
			s, ok := strings.CutSuffix(name, ".log")
			return s, ok && ValidName(s)
		},
		Parse: parseEgress,
	}
}

// HostSources are the sources of a laptop or a standalone host: stateDir is
// Brig's state directory and gatewayDir the gateway directory.
func HostSources(stateDir, gatewayDir string) []Source {
	return []Source{BrokerAuditSource(stateDir), RunJournalSource(stateDir),
		GatewaySource(gatewayDir), ResolverSource(gatewayDir)}
}

func exactly(want string) func(string) (string, bool) {
	return func(name string) (string, bool) { return "", name == want }
}

func validOrNone(name string) string {
	if ValidName(name) {
		return name
	}
	return ""
}

// field is one key=value of a logfmt line, and where its value is in it.
type field struct {
	key, value string
	start, end int
}

// logfmtFields reads a line as the broker's slog text handler writes it:
// key=value pairs split by spaces, a value quoted as Go quotes a string when
// it needs to be. It reads no more than that; the Control Room parses the
// line again. It reports false for a line it cannot read whole, which
// includes a quoted value followed by anything but a space: slog never
// writes one, and reading on would take the rest of it as another field.
func logfmtFields(line string) ([]field, bool) {
	var out []field
	for i := 0; i < len(line); {
		if line[i] == ' ' {
			i++
			continue
		}
		eq := strings.IndexByte(line[i:], '=')
		if eq <= 0 || strings.ContainsAny(line[i:i+eq], ` "`) {
			return nil, false
		}
		f := field{key: line[i : i+eq], start: i + eq + 1}
		if rest := line[f.start:]; strings.HasPrefix(rest, `"`) {
			q, err := strconv.QuotedPrefix(rest)
			if err != nil {
				return nil, false
			}
			f.value, _ = strconv.Unquote(q)
			f.end = f.start + len(q)
			if f.end < len(line) && line[f.end] != ' ' {
				return nil, false
			}
		} else {
			n := strings.IndexByte(rest, ' ')
			if n < 0 {
				n = len(rest)
			}
			f.value, f.end = rest[:n], f.start+n
		}
		out = append(out, f)
		i = f.end
	}
	return out, true
}

// logfmtValue writes s as slog's text handler would: bare, or quoted when it
// is empty or holds a space, a quote, an equals sign or a rune that does not
// print.
func logfmtValue(s string) string {
	if s == "" {
		return `""`
	}
	for _, c := range s {
		if c == ' ' || c == '"' || c == '=' || c == utf8.RuneError || unicode.IsSpace(c) || !unicode.IsPrint(c) {
			return strconv.Quote(s)
		}
	}
	return s
}

// redactedFields are the fields of a broker line that can hold what a
// request carried: the path a guest asked for and an upstream's error. On an
// MCP line, the method and the tool come from the guest's message, and on
// one refused before the proxy, the server comes from the guest's path.
var redactedFields = map[string]bool{"path": true, "cause": true, "method": true, "tool": true, "server": true}

// clipBytes is the most the broker writes of an MCP line's server, method or
// tool. The proxy cuts a method or a tool there with no mark, and the broker
// cuts a longer server there and adds "...".
const clipBytes = 64

// clipFiller completes a secret the broker cut. Most patterns end in an
// open run of characters that takes it. Three do not: an AWS key id, which
// has a fixed length, a JWT cut before its last part, and a private key cut
// before its end line. Those stay as the cut left them.
var clipFiller = strings.Repeat("0", 64)

// redactField redacts the secret shapes in v, a field of a broker line. A v
// of clipBytes or more may have been cut, which can leave a secret too short
// for its pattern, so v is redacted again as if the secret went on.
func redactField(v string) string {
	r := Redact(v)
	body, mark := strings.CutSuffix(r, "...")
	if len(strings.TrimSuffix(v, "...")) < clipBytes {
		return r
	}
	if p := Redact(body + clipFiller); !strings.HasSuffix(p, clipFiller) {
		// A pattern took the filler, so a secret ran to the cut.
		r = p
		if mark {
			r += "..."
		}
	}
	return r
}

// mcpRequestRefused are the verdicts of an MCP message from the guest that
// the proxy refused and answered itself, with a JSON-RPC error under status
// 200 or 202. The proxy's other refusals are about what the server sent: a
// response too large after the call ran, or a request the server made, which
// the server can make as often as it likes. Those go only at a status of 400
// or more, like any other line.
var mcpRequestRefused = map[string]bool{
	"refused:tool": true, "refused:method": true, "refused:params": true,
	"refused:batch": true, "refused:parse": true, "refused:invalid": true,
}

// parseBroker keeps a refusal: a line with a status of 400 or more, one with
// a check and no status, which the broker writes for a tool call it rewrote
// and a diverted connection it did not serve, or an MCP line whose verdict
// refuses the guest's message. The MCP proxy answers those with a JSON-RPC
// error under status 200, so the status alone would pass a refused tool for
// a call served. A request served is most of the log and none of the
// ledger's business, so it does not leave the host.
//
// A deployment that reads a broker line by its status alone rejects such an
// MCP line. The event says so, so the Reporter does not take the rejection
// for one of the kind.
func parseBroker(line, _, _ string) (Event, bool) {
	fields, ok := logfmtFields(line)
	if !ok {
		// Not read, so not redacted either: it does not leave.
		return Event{}, false
	}
	status, check, sandbox, arrived, kind, verdict := "", "", "", "", "", ""
	for _, f := range fields {
		switch f.key {
		case "status":
			status = f.value
		case "check":
			check = f.value
		case "sandbox":
			sandbox = f.value
		case "arrived":
			arrived = f.value
		case "kind":
			kind = f.value
		case "verdict":
			verdict = f.value
		}
	}
	parsed := map[string]any{}
	newForm := false
	if status != "" {
		n, err := strconv.Atoi(status)
		if err != nil {
			return Event{}, false
		}
		if n < 400 {
			if kind != "mcp" || !mcpRequestRefused[verdict] {
				return Event{}, false
			}
			newForm = true
		}
		parsed["status"] = n
	} else if check == "" {
		return Event{}, false
	}
	switch {
	case sandbox != "" && !ValidName(sandbox):
		// A sandbox the Control Room cannot take. Sent under the one it
		// arrived from, or under none, it would reach a deployment it is
		// not for.
		return Event{}, false
	case sandbox == "":
		// A request whose token did not verify names no sandbox of its own,
		// only the one it arrived from, and goes under none when that is
		// not one the Control Room takes either.
		sandbox = validOrNone(arrived)
	}
	redacted := false
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		if !redactedFields[f.key] {
			continue
		}
		if v := redactField(f.value); v != f.value {
			line = line[:f.start] + logfmtValue(v) + line[f.end:]
			redacted = true
		}
	}
	if redacted {
		line += " redacted=true"
		parsed["redacted"] = true
	}
	return Event{Kind: KindBrokerDecision, Sandbox: sandbox, Line: line, Parsed: parsed, NewForm: newForm}, true
}

// parseRun sends a journal line as written. The journal holds names and
// digests only.
func parseRun(line, _, _ string) (Event, bool) {
	if strings.TrimSpace(line) == "" {
		return Event{}, false
	}
	var run struct {
		Sandbox string `json:"sandbox"`
	}
	_ = json.Unmarshal([]byte(line), &run)
	return Event{Kind: KindRunStarted, Sandbox: validOrNone(run.Sandbox), Line: line}, true
}

// parseEgress keeps a gateway or resolver line that refused something. The
// sandbox is the one the file is named for.
func parseEgress(line, _, sandbox string) (Event, bool) {
	kind := egressKind(line)
	if kind == "" {
		return Event{}, false
	}
	return Event{Kind: kind, Sandbox: sandbox, Line: line}, true
}

func egressKind(line string) string {
	i := strings.Index(line, "egress:")
	if i < 0 {
		return ""
	}
	rest := line[i:]
	switch {
	case strings.Contains(rest, "egress: refused the"),
		strings.Contains(rest, " more refused or failed queries were not logged"),
		strings.Contains(rest, "egress: the log of refused and failed queries is full"):
		return KindEgressDNS
	case strings.Contains(rest, "egress: rejected"):
		return KindEgressConn
	case strings.Contains(rest, "refused"), strings.Contains(rest, "rejected"):
		return KindUnparsed
	}
	return ""
}
