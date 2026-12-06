package controlroom

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// What a model call's response record carries beside its fields: the
// prompt, the reply and the body, each holding text that must stay here.
const (
	promptMarker = "PROMPT-TEXT-MUST-STAY"
	replyMarker  = "REPLY-TEXT-MUST-STAY"
	modelSecret  = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789"
)

func modelCall(attrs map[string]any) string {
	full := map[string]any{
		"gen_ai.provider.name": "anthropic", "gen_ai.request.model": "claude-sonnet-5-5",
		"gen_ai.response.model": "claude-sonnet-5-5-20261101", "gen_ai.operation.name": "chat",
		"gen_ai.usage.input_tokens": 1200, "gen_ai.usage.output_tokens": 340,
		"gen_ai.usage.cache_read.input_tokens": 1000, "gen_ai.response.finish_reasons": []string{"tool_use"},
		"http.response.status_code": 200, "nofire.gen_ai.duration_ns": 1834000000,
		"nofire.gen_ai.request.time_unix_nano": "1795797690000000000",
		"nofire.gen_ai.conversation.id":        "be1ea055", "nofire.gen_ai.turn": 3, "nofire.brig.route": "anthropic",
		"server.address": "api.anthropic.com", "url.path": "/v1/messages",
		"gen_ai.input.messages":            []any{map[string]any{"role": "user", "parts": []any{map[string]any{"type": "text", "content": promptMarker + " " + modelSecret}}}},
		"gen_ai.output.messages":           []any{map[string]any{"role": "assistant", "parts": []any{map[string]any{"type": "text", "content": replyMarker}}}},
		"gen_ai.system_instructions":       promptMarker,
		"nofire.gen_ai.prompt.new":         promptMarker,
		"nofire.gen_ai.system.text":        promptMarker,
		"nofire.gen_ai.reply.text":         replyMarker,
		"nofire.gen_ai.conversation.title": promptMarker,
		"nofire.http.body":                 `{"content":"` + replyMarker + `"}`,
		"http.request.header.x-api-key":    modelSecret,
	}
	for k, v := range attrs {
		if v == nil {
			delete(full, k)
		} else {
			full[k] = v
		}
	}
	b, _ := json.Marshal(map[string]any{"event.name": "nofire.vmi.http.response",
		"time_unix_nano": 1795797691834000000, "severity_text": "INFO", "attributes": full})
	return string(b)
}

func TestModelCallsSendTheCallAndNoContent(t *testing.T) {
	f, r, dir := setup(t, KindModelCall)
	r.Sources = []Source{ModelCallSource()}
	tick(r, 1)
	notModel, _ := json.Marshal(map[string]any{"event.name": "nofire.vmi.http.response", "time_unix_nano": 5,
		"attributes": map[string]any{"http.response.status_code": 200, "url.path": "/" + promptMarker}})
	appendLines(t, filepath.Join(dir, cid+".ndjson"),
		string(notModel)+"\n", toolCall("t1", "{}")+"\n", modelCall(nil)+"\n")
	tick(r, 1)
	all := f.all()
	if len(all) != 1 {
		t.Fatalf("sent %d events, want the model call alone: %+v", len(all), all)
	}
	e := all[0]
	for _, leak := range []string{promptMarker, replyMarker, "abcdefghijklmnop", "/v1/messages"} {
		if strings.Contains(e.Line, leak) || strings.Contains(mustJSON(t, e.Parsed), leak) {
			t.Errorf("the event carries %q: %s", leak, e.Line)
		}
	}
	want := map[string]any{
		"gen_ai.provider.name": "anthropic", "gen_ai.request.model": "claude-sonnet-5-5",
		"gen_ai.response.model": "claude-sonnet-5-5-20261101", "gen_ai.usage.input_tokens": float64(1200),
		"gen_ai.usage.output_tokens": float64(340), "gen_ai.usage.cache_read.input_tokens": float64(1000),
		"http.response.status_code": float64(200), "duration_ms": float64(1834),
		"time_unix_nano": "1795797690000000000", "nofire.gen_ai.conversation.id": "be1ea055",
		"nofire.gen_ai.turn": float64(3), "nofire.brig.route": "anthropic", "server.address": "api.anthropic.com",
		"gen_ai.response.finish_reasons": "tool_use", "container_id": cid,
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(e.Line), &line); err != nil {
		t.Fatal(err)
	}
	// The Control Room sets a model call's severity itself.
	if _, ok := line["severity"]; ok {
		t.Errorf("the event carries a severity: %s", e.Line)
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v (%T), want %v", k, line[k], line[k], v)
		}
	}
	if e.Kind != KindModelCall || e.Sandbox != "brig-ubuntu" || e.File != cid+".ndjson" {
		t.Fatalf("event = %+v", e)
	}
}

func TestAModelCallNeedsAProviderAndAModel(t *testing.T) {
	for _, c := range []struct {
		name   string
		attrs  map[string]any
		model  string // "" when the line is not sent
		status int64
	}{
		{"unpaired response", map[string]any{"gen_ai.request.model": nil}, "claude-sonnet-5-5-20261101", 200},
		{"no model at all", map[string]any{"gen_ai.request.model": nil, "gen_ai.response.model": nil}, "", 0},
		{"no provider", map[string]any{"gen_ai.provider.name": ""}, "", 0},
		{"a model with a control character", map[string]any{"gen_ai.request.model": "a\x1bb",
			"gen_ai.response.model": nil}, "", 0},
		{"an error status", map[string]any{"http.response.status_code": 529}, "claude-sonnet-5-5", 529},
	} {
		ev, ok := parseModelCall(modelCall(c.attrs), cid, "brig-ubuntu")
		if ok != (c.model != "") {
			t.Errorf("%s: sent = %v", c.name, ok)
			continue
		}
		if ok && (ev.Parsed["gen_ai.request.model"] != c.model || ev.Parsed["http.response.status_code"] != c.status ||
			ev.Parsed["severity"] != nil) {
			t.Errorf("%s: parsed = %v", c.name, ev.Parsed)
		}
	}
}

// Tool calls and model calls read one capture, each at its own offset, and
// neither resends after a restart.
func TestToolAndModelCallsShareACaptureAcrossARestart(t *testing.T) {
	f, r, dir := setup(t, KindToolCall, KindModelCall)
	r.Sources = []Source{ToolCallSource(), ModelCallSource()}
	tick(r, 1)
	capture := filepath.Join(dir, cid+".ndjson")
	appendLines(t, capture, modelCall(nil)+"\n", toolCall("t1", "{}")+"\n")
	tick(r, 1)
	r2 := &Reporter{Client: r.Client, Dir: dir, Registry: r.Registry, Runtime: "hull",
		Sources: r.Sources, State: r.State, Log: r.Log}
	r2.Load()
	appendLines(t, capture, toolCall("t2", "{}")+"\n", modelCall(map[string]any{"nofire.gen_ai.turn": 4})+"\n")
	tick(r2, 1)
	var got []string
	for _, e := range f.all() {
		switch e.Kind {
		case KindToolCall:
			got = append(got, e.Parsed["gen_ai.tool.call.id"].(string))
		case KindModelCall:
			got = append(got, "turn"+mustJSON(t, e.Parsed["nofire.gen_ai.turn"]))
		}
	}
	if strings.Join(got, " ") != "turn3 t1 turn4 t2" && strings.Join(got, " ") != "t1 turn3 t2 turn4" {
		t.Fatalf("sent %v, want each record once", got)
	}
	if _, ok := r2.offsets[cid+".ndjson"]; !ok {
		t.Fatalf("the tool calls' offset moved off its old key: %v", r2.offsets)
	}
	if _, ok := r2.offsets[KindModelCall+":"+cid+".ndjson"]; !ok {
		t.Fatalf("the model calls have no offset of their own: %v", r2.offsets)
	}
}

// The model calls read a capture past lines that are not theirs. That moves
// their own offset, never the tool calls': a tool call they read past before
// the tool calls' source ran is still sent.
func TestModelCallsMoveOnlyTheirOwnOffset(t *testing.T) {
	f, r, dir := setup(t, KindToolCall, KindModelCall)
	r.Sources = []Source{ModelCallSource(), ToolCallSource()}
	tick(r, 1)
	appendLines(t, filepath.Join(dir, cid+".ndjson"), toolCall("t1", "{}")+"\n")
	tick(r, 1)
	got := ofKind(f.all(), KindToolCall)
	if len(got) != 1 || got[0].Parsed["gen_ai.tool.call.id"] != "t1" {
		t.Fatalf("sent %+v, want the tool call t1", f.all())
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
