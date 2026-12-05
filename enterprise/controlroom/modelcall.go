package controlroom

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ModelCallSource sends a model API call from the sidecar's
// <container-id>.ndjson: the nofire.vmi.http.response record of a call the
// sidecar decoded as a model API's, which carries gen_ai.provider.name.
//
// That record also carries the prompt, the reply, the system prompt and up
// to 64 KiB of the body. None of it is sent: the event is built from a list
// of fields, and the line sent is those fields written again, not the line
// as read. It reads the same files as ToolCallSource, each at its own
// offset.
func ModelCallSource() Source {
	return Source{
		Kind: KindModelCall, Suffix: ".ndjson", Skip: []string{".warden.ndjson"},
		FromEnd: true, MaxScan: 8 << 20, Parse: parseModelCall,
	}
}

// recordModelCall is the record a model call's response is.
const recordModelCall = "nofire.vmi.http.response"

// The fields of a model call that are sent, by type. Every other field of
// the record stays on the node.
var (
	modelCallText = []string{
		"gen_ai.response.model", "gen_ai.response.id", "gen_ai.operation.name",
		"nofire.gen_ai.conversation.id", "nofire.brig.route", "server.address",
	}
	modelCallCounts = []string{
		"gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens",
		"gen_ai.usage.cache_read.input_tokens", "gen_ai.usage.cache_creation.input_tokens",
		"http.response.status_code", "nofire.gen_ai.turn",
	}
)

func parseModelCall(line, id, sandbox string) (Event, bool) {
	// A capture is mostly other records, and most responses are not a
	// model's: decode only the lines that can be a model call.
	if !strings.Contains(line, `"`+recordModelCall+`"`) || !strings.Contains(line, `"gen_ai.provider.name"`) {
		return Event{}, false
	}
	var rec struct {
		Name  string                     `json:"event.name"`
		Time  json.RawMessage            `json:"time_unix_nano"`
		Attrs map[string]json.RawMessage `json:"attributes"`
	}
	if json.Unmarshal([]byte(line), &rec) != nil || rec.Name != recordModelCall {
		return Event{}, false
	}
	attr := func(k string) (string, bool) {
		var s string
		if json.Unmarshal(rec.Attrs[k], &s) != nil {
			return "", false
		}
		return ident(Redact(s), maxIDBytes)
	}
	provider, ok := attr("gen_ai.provider.name")
	if !ok {
		return Event{}, false
	}
	// A response the sidecar could not pair with its request has the
	// model the provider answered with, and not the one asked for.
	model, ok := attr("gen_ai.request.model")
	if !ok {
		if model, ok = attr("gen_ai.response.model"); !ok {
			return Event{}, false
		}
	}
	parsed := map[string]any{
		"record": rec.Name, "container_id": id,
		"gen_ai.provider.name": provider, "gen_ai.request.model": model,
	}
	for _, k := range modelCallText {
		if v, ok := attr(k); ok {
			parsed[k] = v
		}
	}
	for _, k := range modelCallCounts {
		if n, ok := count(rec.Attrs[k]); ok {
			parsed[k] = n
		}
	}
	var reasons []string
	if json.Unmarshal(rec.Attrs["gen_ai.response.finish_reasons"], &reasons) == nil {
		if v, ok := ident(strings.Join(reasons, ","), maxWordBytes); ok {
			parsed["gen_ai.response.finish_reasons"] = v
		}
	}
	for _, k := range []string{"nofire.gen_ai.duration_ns", "nofire.http.duration_ns"} {
		if ns, ok := count(rec.Attrs[k]); ok {
			parsed["duration_ms"] = ns / 1e6
			break
		}
	}
	// The call goes on the timeline when it was made, which is the time of
	// its request, and the response record is written when it ended.
	for _, raw := range []json.RawMessage{rec.Attrs["nofire.gen_ai.request.time_unix_nano"], rec.Time} {
		if ns, ok := count(raw); ok && ns > 0 {
			parsed["time_unix_nano"] = strconv.FormatInt(ns, 10)
			break
		}
	}
	parsed["severity"] = "INFO"
	if status, _ := parsed["http.response.status_code"].(int64); status >= 400 {
		parsed["severity"] = "WARNING"
	}
	return recordEvent(KindModelCall, sandbox, parsed)
}

// recordEvent is an event whose line is its parsed fields, so the line
// carries nothing the fields do not.
func recordEvent(kind, sandbox string, parsed map[string]any) (Event, bool) {
	b, err := json.Marshal(parsed)
	if err != nil {
		return Event{}, false
	}
	return Event{Kind: kind, Sandbox: sandbox, Line: string(b), Parsed: parsed}, true
}

// count reads a non-negative integer, a JSON number or a decimal string as
// OTLP JSON writes a 64-bit one.
func count(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var n json.Number
	if json.Unmarshal(raw, &n) != nil {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0, false
		}
		n = json.Number(s)
	}
	v, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// ident returns s when the Control Room takes it as a short field: not
// empty, at most n bytes, and printable throughout.
func ident(s string, n int) (string, bool) {
	if s == "" || len(s) > n || !utf8.ValidString(s) {
		return "", false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return "", false
		}
	}
	return s, true
}
