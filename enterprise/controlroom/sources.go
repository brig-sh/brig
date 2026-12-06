package controlroom

import (
	"encoding/json"
	"strings"
)

// The R21 kinds the Reporter sends. A deployment that does not know a kind
// stores its events as ingest.unparsed, so the Reporter probes each kind with
// one event before it sends more (see Reporter).
const (
	// KindWarden is a warden finding or action.
	KindWarden = "warden_finding"
	// KindToolCall is a model's tool call, or the result of one.
	KindToolCall = "model_tool_call"
	// KindModelCall is one call to a model API: the provider, the model,
	// the token counts, the status and the duration.
	KindModelCall = "model_call"
	// KindBrokerRoute is one request a brig-broker route served or
	// refused.
	KindBrokerRoute = "broker_route"
	// KindMCPCall is one tools/call brig-broker's MCP proxy judged.
	KindMCPCall = "mcp_call"
)

// maxFieldBytes caps a tool call's arguments and a result's text, after
// redaction.
const maxFieldBytes = 4 << 10

// The bounds the Control Room puts on the fields of the record kinds. A
// field past its bound fails the whole event, so a value that does not fit
// is left out, or the line is not sent when the field is one the kind needs.
const (
	maxIDBytes     = 256
	maxWordBytes   = 64
	maxReasonBytes = 512
	maxPathBytes   = 2048
)

// A Source is one kind of file the Reporter tails, and how a line of it
// becomes an event. A capture source reads <container-id><Suffix> in the
// capture directory. A host source, one with Match, reads a log of the host's
// own in the directory it names.
type Source struct {
	// Kind is the R21 kind of the events, unless Parse names another for a
	// line. The probe and a refusal go by Kind: one file's offset cannot
	// move past one kind and stop at another.
	Kind string
	// Suffix names the files: the container id followed by it.
	Suffix string
	// Skip lists longer suffixes that also end in Suffix and belong to
	// another source, such as .warden.ndjson for .ndjson.
	Skip []string
	// FromEnd starts a file found on the first scan at its end. A capture
	// directory keeps every old session, and those would all go out at once.
	// A host source with FromEnd also starts at the end of a log that State
	// does not hold yet when State exists: State written before the source
	// was added does not mean the log is new since then.
	FromEnd bool
	// MaxScan bounds what one scan reads of one file, so a large capture
	// catches up over several scans without holding the others back.
	MaxScan int64
	// Parse turns one line into the event's line and summary, or reports
	// that the line is not one to send. sandbox is the name the Registry
	// gave the container, or "" when it has none.
	Parse func(line, containerID, sandbox string) (Event, bool)

	// Root is the directory a host source starts from, such as Brig's state
	// directory, as the caller names it. Dir is the slash-separated path
	// under Root of the directory the files are in. Only that directory's
	// own entries are read, and each element of Dir must be a directory,
	// not a link to one.
	Root, Dir string
	// Match picks a file of Dir by name, and returns the sandbox its name
	// gives it, or "" when its lines name their own.
	Match func(name string) (sandbox string, ok bool)
	// Prefix goes before a file's name in the name sent, such as "egress/".
	Prefix string
	// Rotated is the suffix the writer renames a full file to, such as
	// ".1". The Reporter finishes the old file there, by its inode, before
	// it starts the new one.
	Rotated string
	// Scope, when set, keeps the State of a host source apart from another
	// source of the same kind that reads a file of the same name in another
	// directory, such as the audit logs of two users on one node. It goes
	// into the State keys, not into the name sent.
	Scope string
	// Registered sends a line of a host source only for a sandbox the
	// Registry names now or has named before. A broker's audit log holds
	// the lines of every sandbox of the user who runs the broker, and only
	// the sandboxes the Registry knows are this node's to report.
	Registered bool
}

// legacy reports whether the source keeps a file's offset under the bare
// file name, as State did when one source read each file. The two kinds
// that came first keep doing so, so a State written before this keeps
// its offsets.
func (s Source) legacy() bool {
	return s.Kind == KindWarden || s.Kind == KindToolCall
}

// stateKey is the name State keeps the offset of a capture file the source
// reads under. A source that is not legacy keys it by its kind too, so two
// sources that read one capture, such as the tool calls and the model
// calls, each read it at its own pace.
func (s Source) stateKey(name string) string {
	if s.legacy() {
		return name
	}
	return s.Kind + ":" + name
}

// fileOf returns the file of a State key, when the key is one of this
// source's.
func (s Source) fileOf(key string) (string, bool) {
	name := key
	if s.legacy() {
		// A container id and a capture name hold no colon.
		if strings.Contains(key, ":") {
			return "", false
		}
	} else {
		var ok bool
		if name, ok = strings.CutPrefix(key, s.Kind+":"); !ok {
			return "", false
		}
	}
	_, ok := s.match(name)
	return name, ok
}

// fileName is the file a State key names, without the kind a source that
// is not legacy adds.
func fileName(key string) string {
	if _, file, ok := strings.Cut(key, ":"); ok {
		return file
	}
	return key
}

// host reports whether s reads a host log.
func (s Source) host() bool { return s.Match != nil }

// tag is what the State keys of a host source's files start with.
func (s Source) tag() string {
	if s.Scope != "" {
		return s.Kind + ":" + s.Scope + "/" + s.Prefix
	}
	return s.Kind + ":" + s.Prefix
}

// match returns the container id of a file name this source reads.
func (s Source) match(name string) (string, bool) {
	if !strings.HasSuffix(name, s.Suffix) {
		return "", false
	}
	for _, skip := range s.Skip {
		if strings.HasSuffix(name, skip) {
			return "", false
		}
	}
	id := strings.TrimSuffix(name, s.Suffix)
	return id, id != ""
}

// record is the part of a capture or warden line the sources read.
type record struct {
	Name     string         `json:"event.name"`
	Severity string         `json:"severity_text"`
	Attrs    map[string]any `json:"attributes"`
}

// WardenSource sends the warden's findings and actions, the
// nofire.vmi.finding and nofire.vmi.action records it writes to
// <container-id>.warden.ndjson. A line goes as the warden wrote it.
func WardenSource() Source {
	return Source{Kind: KindWarden, Suffix: ".warden.ndjson", MaxScan: 8 << 20, Parse: parseWarden}
}

func parseWarden(line, id, sandbox string) (Event, bool) {
	var rec record
	if json.Unmarshal([]byte(line), &rec) != nil {
		return Event{}, false
	}
	if rec.Name != "nofire.vmi.finding" && rec.Name != "nofire.vmi.action" {
		return Event{}, false
	}
	if sandbox == "" {
		// The warden names the sandbox in its own record, which covers a
		// container the Registry no longer knows.
		if n, _ := rec.Attrs["k8s.pod.name"].(string); ValidName(n) {
			sandbox = n
		}
	}
	parsed := map[string]any{"record": rec.Name, "container_id": id}
	if rec.Severity != "" {
		parsed["severity"] = rec.Severity
	}
	for k, v := range rec.Attrs {
		switch {
		case k == "rule.id", k == "rule.name", k == "event.action", k == "event.outcome",
			strings.HasPrefix(k, "nofire.finding."), strings.HasPrefix(k, "nofire.action."):
			parsed[k] = v
		}
	}
	return Event{Kind: KindWarden, Sandbox: sandbox, Line: line, Parsed: parsed}, true
}

// ToolCallSource sends the sidecar's nofire.vmi.tool_call and
// nofire.vmi.tool_result records from <container-id>.ndjson. The arguments of
// a call and the text of a result are redacted and capped, so the line sent is
// the record written again, not the line as read. The sidecar emits a result
// once per call, so the Reporter does no dedupe of its own.
func ToolCallSource() Source {
	return Source{
		Kind: KindToolCall, Suffix: ".ndjson", Skip: []string{".warden.ndjson"},
		FromEnd: true, MaxScan: 8 << 20, Parse: parseToolCall,
	}
}

// toolFields are the free-text attributes of a tool-call record, which carry
// what the model sent a tool and what the tool answered.
var toolFields = []struct{ text, truncated string }{
	{"gen_ai.tool.call.arguments", "nofire.gen_ai.tool.call.arguments_truncated"},
	{"gen_ai.tool.call.result", "nofire.gen_ai.tool.result.truncated"},
}

func parseToolCall(line, id, sandbox string) (Event, bool) {
	// A capture is mostly other records: decode only the lines that can be
	// a tool-call record.
	if !strings.Contains(line, `"nofire.vmi.tool_`) {
		return Event{}, false
	}
	var full map[string]any
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if dec.Decode(&full) != nil {
		return Event{}, false
	}
	name, _ := full["event.name"].(string)
	if name != "nofire.vmi.tool_call" && name != "nofire.vmi.tool_result" {
		return Event{}, false
	}
	attrs, _ := full["attributes"].(map[string]any)
	if attrs == nil {
		return Event{}, false
	}
	for _, f := range toolFields {
		s, ok := attrs[f.text].(string)
		if !ok {
			continue
		}
		s, cut := capBytes(Redact(s), maxFieldBytes)
		attrs[f.text] = s
		if cut {
			attrs[f.truncated] = true
		}
	}
	b, err := json.Marshal(full)
	if err != nil {
		return Event{}, false
	}
	parsed := map[string]any{"record": name, "container_id": id}
	for _, k := range []string{"gen_ai.tool.call.id", "gen_ai.tool.name", "gen_ai.provider.name",
		"gen_ai.request.model", "nofire.gen_ai.tool.result.outcome"} {
		if v, ok := attrs[k]; ok {
			parsed[k] = v
		}
	}
	return Event{Kind: KindToolCall, Sandbox: sandbox, Line: string(b), Parsed: parsed}, true
}
