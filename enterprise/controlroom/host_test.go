package controlroom

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// hostKinds are every kind the host sources send.
var hostKinds = []string{KindBrokerDecision, KindRunStarted, KindEgressDNS, KindEgressConn, KindUnparsed, KindLinesSkipped}

// host is a laptop's state and gateway directories, and a Reporter of them.
type host struct {
	state, gw string
	logs      *bytes.Buffer
}

func (h host) audit() string    { return filepath.Join(h.state, "host", "broker", "audit.log") }
func (h host) runs() string     { return filepath.Join(h.state, "host", "runs.jsonl") }
func (h host) gateway() string  { return filepath.Join(h.gw, "sandbox-brig-7f3a.log") }
func (h host) resolver() string { return filepath.Join(h.gw, "egress", "brig-7f3a.log") }

// setupHost returns a Reporter of the host sources. With reported, a State
// file is there before it starts, as on a node that reported before.
func setupHost(t *testing.T, reported bool) (*fakeRoom, *Reporter, host) {
	t.Helper()
	f, r, _ := setup(t, hostKinds...)
	h := host{state: t.TempDir(), gw: t.TempDir(), logs: &bytes.Buffer{}}
	for _, d := range []string{filepath.Join(h.state, "host", "broker"), filepath.Join(h.gw, "egress")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r2 := &Reporter{Client: r.Client, Dir: r.Dir, Registry: registry{}, Runtime: "hull",
		Sources: HostSources(h.state, h.gw), State: r.State, Log: log.New(h.logs, "", 0)}
	if reported {
		if err := os.WriteFile(r.State, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r2.Load()
	return f, r2, h
}

// fixture is one case of a file under testdata.
type fixture struct {
	kind, sandbox, line string
}

func (c fixture) sent() bool { return c.kind != "-" }

// readFixtures reads the cases of a file under testdata: a line "# <kind>
// <sandbox>", or "# - -" for a line not sent, and the line it is about.
func readFixtures(t *testing.T, name string) []fixture {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []fixture
	var want []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if want == nil {
			f := strings.Fields(strings.TrimPrefix(line, "#"))
			if strings.HasPrefix(line, "#") && len(f) == 2 {
				want = f
			}
			continue
		}
		out = append(out, fixture{kind: want[0], sandbox: want[1], line: line})
		want = nil
	}
	if len(out) == 0 {
		t.Fatalf("%s has no cases", name)
	}
	return out
}

func fixtureLines(cases []fixture) string {
	var b strings.Builder
	for _, c := range cases {
		b.WriteString(c.line + "\n")
	}
	return b.String()
}

func TestHostSourcesParseTheirFixtures(t *testing.T) {
	for _, tc := range []struct {
		file    string
		src     Source
		sandbox string // the one the file name gives
	}{
		{"broker-audit.txt", BrokerAuditSource("s"), ""},
		{"runs.txt", RunJournalSource("s"), ""},
		{"gateway.txt", GatewaySource("g"), "brig-7f3a"},
		{"gateway.txt", ResolverSource("g"), "brig-7f3a"},
	} {
		for i, c := range readFixtures(t, tc.file) {
			t.Run(fmt.Sprintf("%s/%s/%d", tc.src.Kind, tc.file, i), func(t *testing.T) {
				ev, ok := tc.src.Parse(c.line, "", tc.sandbox)
				// The Reporter sends no event that names no sandbox.
				if sent := ok && ev.Sandbox != ""; sent != c.sent() {
					t.Fatalf("sent = %v, want %v: %q", sent, c.sent(), c.line)
				}
				if !c.sent() {
					return
				}
				if ev.Kind != c.kind || ev.Sandbox != c.sandbox || ev.Line != c.line {
					t.Fatalf("event = %+v, want kind %s sandbox %s and the line as written", ev, c.kind, c.sandbox)
				}
			})
		}
	}
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// byFile groups the events sent by the file name sent.
func byFile(evs []Event) map[string][]Event {
	out := map[string][]Event{}
	for _, e := range evs {
		out[e.File] = append(out[e.File], e)
	}
	return out
}

func TestHostLogsReachTheRoomUnderTheirNames(t *testing.T) {
	f, r, h := setupHost(t, true)
	for path, fx := range map[string]string{
		h.audit(): "broker-audit.txt", h.runs(): "runs.txt",
		h.gateway(): "gateway.txt", h.resolver(): "gateway.txt",
	} {
		writeFile(t, path, fixtureLines(readFixtures(t, fx)))
	}
	tick(r, 2)
	got := byFile(f.all())
	for file, fx := range map[string]string{
		"audit.log": "broker-audit.txt", "runs.jsonl": "runs.txt",
		"sandbox-brig-7f3a.log": "gateway.txt", "egress/brig-7f3a.log": "gateway.txt",
	} {
		var want []fixture
		var offsets []int64
		var off int64
		for _, c := range readFixtures(t, fx) {
			if c.sent() {
				want = append(want, c)
				offsets = append(offsets, off)
			}
			off += int64(len(c.line)) + 1
		}
		evs := got[file]
		if len(evs) != len(want) {
			t.Fatalf("%s: sent %d events, want %d: %+v", file, len(evs), len(want), evs)
		}
		for i, e := range evs {
			if e.Kind != want[i].kind || e.Sandbox != want[i].sandbox || e.Line != want[i].line || e.Offset != offsets[i] {
				t.Errorf("%s: event %d = %+v, want %+v at %d", file, i, e, want[i], offsets[i])
			}
		}
	}
	if len(got) != 4 {
		t.Fatalf("sent files %v, want the four host logs only", got)
	}
}

// statusOf reads the status of a broker line the test wrote.
func statusOf(line string) (int, bool) {
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "status="); ok {
			n, err := strconv.Atoi(v)
			return n, err == nil
		}
	}
	return 0, false
}

func TestNoServedRequestReachesTheRoom(t *testing.T) {
	f, r, h := setupHost(t, true)
	var b strings.Builder
	refusals := 0
	for status := 100; status < 600; status += 7 {
		fmt.Fprintf(&b, "time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a route=github method=GET path=/x status=%d dur=1ms\n", status)
		if status >= 400 {
			refusals++
		}
	}
	writeFile(t, h.audit(), b.String())
	tick(r, 2)
	all := f.all()
	if len(all) != refusals {
		t.Fatalf("sent %d events, want the %d refusals", len(all), refusals)
	}
	for _, e := range all {
		if n, ok := statusOf(e.Line); !ok || n < 400 {
			t.Errorf("a line with status %d reached the Control Room: %s", n, e.Line)
		}
	}
	fi, _ := os.Stat(h.audit())
	if r.offsets[KindBrokerDecision+":audit.log"] != fi.Size() {
		t.Fatalf("offset = %d, want past the served lines too", r.offsets[KindBrokerDecision+":audit.log"])
	}
}

// The host agent picks a broker line by its status, its check and a refused
// MCP verdict, so an error status the upstream sent goes out beside the
// broker's refusals. Only
// the check and the MCP verdict on the line tell them apart, so each line
// must arrive as the broker wrote it.
func TestBrokerLinesTheRoomReceives(t *testing.T) {
	f, r, h := setupHost(t, true)
	const at = "time=2026-12-04T10:00:00.000Z level=INFO msg=broker "
	// Fields in the order writeAudit, auditToolUse, writeMCPRecord and
	// writeMCPAudit write them.
	route := at + "workload=w sandbox=brig-7f3a route=anthropic method=POST path=/v1/messages "
	mcp := at + "sandbox=brig-7f3a path=brig-7f3a kind=mcp server=linear "
	lines := []string{
		route + "status=429 dur=1ms",                                               // upstream 429, no check
		route + "status=500 dur=1ms",                                               // upstream 500, no check
		route + "status=401 dur=1ms renew=failed",                                  // upstream 401 after a failed renewal
		route + "status=403 dur=1ms check=body policy=p rule=r reason=x",           // request.body refusal
		route + "status=401 dur=1ms check=expired",                                 // session token refusal
		route + "status=502 dur=1ms check=upstream",                                // the broker could not reach the upstream
		route + "check=tool_use reason=tool=Bash",                                  // a tool call rewritten in the answer, no status
		mcp + "method=tools/call tool=t verdict=forwarded status=502 dur=1ms",      // MCP upstream 502
		mcp + "method=tools/call tool=t verdict=refused:method status=405 dur=1ms", // MCP proxy refusal
		mcp + "method=tools/call tool=t verdict=refused:tool status=200 dur=1ms",   // MCP proxy refusal as a JSON-RPC error
		mcp + "status=401 check=token",                                             // MCP token refusal before the proxy
	}
	writeFile(t, h.audit(), strings.Join(lines, "\n")+"\n")
	tick(r, 2)
	all := f.all()
	if len(all) != len(lines) {
		t.Fatalf("sent %d events, want %d", len(all), len(lines))
	}
	for i, e := range all {
		if e.Kind != KindBrokerDecision || e.Line != lines[i] {
			t.Errorf("event %d = %s %q, want %s %q", i, e.Kind, e.Line, KindBrokerDecision, lines[i])
		}
	}
}

// A deployment may drop a line it does not keep and answer it counted as
// nothing. When that line is the broker kind's probe, the kind must stay on:
// a probe answered all rejected stops the kind, and the lines after it would
// never be sent.
func TestABrokerProbeCountedAsNothingKeepsTheKind(t *testing.T) {
	f, r, h := setupHost(t, true)
	const route = "time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a " +
		"route=anthropic method=POST path=/v1/messages "
	forwarded, refusal := route+"status=429 dur=1ms", route+"status=403 dur=1ms check=body policy=p rule=r reason=x"
	f.mu.Lock()
	f.ignores = map[string]bool{forwarded: true}
	f.mu.Unlock()
	writeFile(t, h.audit(), forwarded+"\n"+refusal+"\n")
	tick(r, 3)
	f.mu.Lock()
	batches := slices.Clone(f.events)
	f.mu.Unlock()
	if len(batches) < 2 || len(batches[0]) != 1 || batches[0][0].Line != forwarded {
		t.Fatalf("batches = %v, want the forwarded line alone as the probe, then the refusal", batches)
	}
	if got := f.all(); len(got) != 2 || got[1].Line != refusal {
		t.Fatalf("sent %v, want the forwarded line, then the refusal", got)
	}
	if s := r.Stats(); len(s.Refused) != 0 || s.Accepted != 1 || s.Rejected != 0 {
		t.Fatalf("refused = %v, accepted = %d, rejected = %d; want none, 1, 0", s.Refused, s.Accepted, s.Rejected)
	}
	fi, _ := os.Stat(h.audit())
	if off := r.offsets[KindBrokerDecision+":audit.log"]; off != fi.Size() {
		t.Fatalf("offset = %d, want %d, past both lines", off, fi.Size())
	}
	// A refusal written later is sent too.
	later := route + "status=401 dur=1ms check=expired"
	appendLines(t, h.audit(), later+"\n")
	tick(r, 2)
	if got := f.all(); len(got) != 3 || got[2].Line != later {
		t.Fatalf("sent %v, want the later refusal last", got)
	}
}

// A deployment that reads a broker line by its status alone rejects an MCP
// refusal answered with 200. That says nothing of whether it takes the kind:
// were the kind stopped, the line would be sent again at each reprobe and
// every refusal behind it would wait until the deployment learned the form.
// The line is let go, and the next line is the probe.
func TestAnMCPRefusalAnOlderRoomRejectsHoldsNothingBack(t *testing.T) {
	f, r, h := setupHost(t, true)
	const mcp = "time=2026-12-04T10:00:00.000Z level=INFO msg=broker sandbox=brig-7f3a path=brig-7f3a kind=mcp server=linear "
	const route = "time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a " +
		"route=github method=DELETE path=/x "
	newForm := mcp + "method=tools/call tool=t verdict=refused:tool status=200 dur=1ms"
	refusal := route + "status=403 dur=1ms check=allow"
	f.mu.Lock()
	f.rejects = map[string]bool{newForm: true}
	f.mu.Unlock()
	writeFile(t, h.audit(), newForm+"\n"+refusal+"\n")
	tick(r, 3)
	f.mu.Lock()
	batches := slices.Clone(f.events)
	f.mu.Unlock()
	if len(batches) != 2 || len(batches[0]) != 1 || batches[0][0].Line != newForm ||
		len(batches[1]) != 1 || batches[1][0].Line != refusal {
		t.Fatalf("batches = %v, want the MCP refusal alone, then the 403 alone as the next probe", batches)
	}
	if s := r.Stats(); len(s.Refused) != 0 || s.Accepted != 1 || s.Rejected != 1 {
		t.Fatalf("refused = %v, accepted = %d, rejected = %d; want none, 1, 1", s.Refused, s.Accepted, s.Rejected)
	}
	// Once the kind is taken, a rejected MCP refusal is counted and passed.
	later := route + "status=401 dur=1ms check=expired"
	appendLines(t, h.audit(), newForm+"\n"+later+"\n")
	tick(r, 2)
	if got := f.all(); len(got) != 4 || got[3].Line != later {
		t.Fatalf("sent %v, want the later lines too", got)
	}
	fi, _ := os.Stat(h.audit())
	if off := r.offsets[KindBrokerDecision+":audit.log"]; off != fi.Size() {
		t.Fatalf("offset = %d, want %d, past every line", off, fi.Size())
	}
}

// A line of the form the kind always had keeps the probe's rule: when the
// deployment rejects it, the kind stops and the line is kept for later.
func TestARouteRefusalProbeRejectedStillStopsTheKind(t *testing.T) {
	f, r, h := setupHost(t, true)
	refusal := "time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a " +
		"route=github method=DELETE path=/x status=403 dur=1ms check=allow"
	f.mu.Lock()
	f.rejects = map[string]bool{refusal: true}
	f.mu.Unlock()
	writeFile(t, h.audit(), refusal+"\n")
	tick(r, 2)
	if s := r.Stats(); len(s.Refused) != 1 || s.Refused[0] != KindBrokerDecision {
		t.Fatalf("refused = %v, want %s", s.Refused, KindBrokerDecision)
	}
	if off := r.offsets[KindBrokerDecision+":audit.log"]; off != 0 {
		t.Fatalf("offset = %d, want 0: the line is kept", off)
	}
}

func TestABrokerPathHoldingATokenIsRedacted(t *testing.T) {
	f, r, h := setupHost(t, true)
	token := "ghp_" + strings.Repeat("A1b2", 9)
	bearer := "abcdefghijklmnopqrstuvwxyz0123"
	lines := []string{
		`time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a route=github method=GET path=/repos/acme/app/` + token + ` status=404 dur=1ms`,
		`time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a route=github method=POST path=/graphql status=502 dur=1ms check=resolve cause="upstream said: Authorization: Bearer ` + bearer + `"`,
		`time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a route=github method=GET path=/repos/acme/app status=403 dur=1ms`,
	}
	writeFile(t, h.audit(), strings.Join(lines, "\n")+"\n")
	tick(r, 2)
	all := f.all()
	if len(all) != 3 {
		t.Fatalf("sent %d events, want 3", len(all))
	}
	for i, e := range all[:2] {
		if strings.Contains(e.Line, token) || strings.Contains(e.Line, bearer) {
			t.Fatalf("event %d holds the token: %s", i, e.Line)
		}
		if !strings.HasSuffix(e.Line, " redacted=true") || e.Parsed["redacted"] != true {
			t.Fatalf("event %d does not say it was redacted: %s", i, e.Line)
		}
		// Still logfmt, with the value redacted and the rest as written.
		fields, ok := logfmtFields(e.Line)
		orig, _ := logfmtFields(lines[i])
		if !ok || len(fields) != len(orig)+1 {
			t.Fatalf("event %d is not logfmt any more: %s", i, e.Line)
		}
		for j, o := range orig {
			want := o.value
			if redactedFields[o.key] {
				want = Redact(o.value)
			}
			if fields[j].key != o.key || fields[j].value != want {
				t.Fatalf("event %d field %s = %q, want %q", i, o.key, fields[j].value, want)
			}
		}
	}
	if !strings.Contains(all[0].Line, "path=/repos/acme/app/[REDACTED:github-token] ") {
		t.Fatalf("path = %s", all[0].Line)
	}
	if !strings.Contains(all[1].Line, `cause="upstream said: Authorization: Bearer [REDACTED]"`) {
		t.Fatalf("cause = %s", all[1].Line)
	}
	if all[2].Line != lines[2] {
		t.Fatalf("a line with nothing to redact changed: %s", all[2].Line)
	}
}

// The guest writes the method and the tool of an MCP message, and the server
// of one refused before the proxy, so each can hold a secret as a path can.
// The broker cuts each to 64 bytes, which can leave a secret too short for
// its pattern.
func TestAnMCPRefusalHoldingATokenIsRedacted(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	const at = "time=2026-12-04T10:00:00.000Z level=INFO msg=broker sandbox=brig-7f3a path=brig-7f3a kind=mcp "
	const mcp = at + "server=linear "
	pad := strings.Repeat("x", 39) + "/" // the pattern wants a token to start a word
	cut := (pad + token)[:64]            // as the proxy cuts a tool, with no mark
	for _, tc := range []struct{ line, want string }{
		{mcp + "method=tools/call tool=" + token + " verdict=refused:tool status=200 dur=1ms",
			mcp + "method=tools/call tool=[REDACTED:github-token] verdict=refused:tool status=200 dur=1ms redacted=true"},
		{mcp + "method=" + token + " verdict=refused:method status=200 dur=1ms",
			mcp + "method=[REDACTED:github-token] verdict=refused:method status=200 dur=1ms redacted=true"},
		{mcp + "method=tools/call tool=" + cut + " verdict=refused:tool status=200 dur=1ms",
			mcp + "method=tools/call tool=" + pad + "[REDACTED:github-token] verdict=refused:tool status=200 dur=1ms redacted=true"},
		{at + "server=" + cut + "... status=404 check=server",
			at + "server=" + pad + "[REDACTED:github-token]... status=404 check=server redacted=true"},
		{at + "server=" + token + " status=404 check=server",
			at + "server=[REDACTED:github-token] status=404 check=server redacted=true"},
	} {
		ev, ok := parseBroker(tc.line, "", "")
		if !ok || ev.Line != tc.want || ev.Parsed["redacted"] != true {
			t.Errorf("parseBroker = %+v, %v, want the line %q", ev, ok, tc.want)
		}
	}
}

const refusal = "time=2026-12-04T10:00:00.000Z level=INFO msg=broker workload=w sandbox=brig-7f3a route=github method=DELETE path=/%s status=403 dur=1ms\n"

func kinds(evs []Event) map[string]int {
	out := map[string]int{}
	for _, e := range evs {
		out[e.Kind]++
	}
	return out
}

func TestAFirstStartSkipsWhatIsThereAndSaysSo(t *testing.T) {
	f, r, h := setupHost(t, false)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "old1")+fmt.Sprintf(refusal, "old2"))
	writeFile(t, h.runs(), `{"v":1,"sandbox":"brig-7f3a"}`+"\n")
	tick(r, 1)
	all := f.all()
	if k := kinds(all); len(k) != 1 || k[KindLinesSkipped] != 2 {
		t.Fatalf("sent %v, want one lines_skipped for each log and nothing else", k)
	}
	for _, e := range all {
		size := int64(len(fmt.Sprintf(refusal, "old1")) * 2)
		if e.File == "runs.jsonl" {
			size = int64(len(`{"v":1,"sandbox":"brig-7f3a"}`) + 1)
		}
		if e.Offset != 0 || e.Parsed["skipped_to"] != float64(size) || e.Parsed["reason"] != skipFirstStart {
			t.Fatalf("notice = %+v, want 0 to %d", e, size)
		}
		// The ingest stores a notice with a line as unparsed, at high
		// severity: the notice is its offset and parsed fields alone.
		if e.Line != "" {
			t.Fatalf("notice has a line: %q", e.Line)
		}
	}
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "new"))
	// A log that appears after the first scan is new, and read whole.
	writeFile(t, h.gateway(), "egress: refused the A query github.com. from 198.18.9.2\n")
	tick(r, 1)
	got := byFile(f.all())
	if a := got["audit.log"]; len(a) != 2 || !strings.Contains(a[1].Line, "path=/new ") {
		t.Fatalf("audit.log events = %+v, want the notice and the new line", a)
	}
	if g := got["sandbox-brig-7f3a.log"]; len(g) != 1 || g[0].Kind != KindEgressDNS {
		t.Fatalf("gateway events = %+v", g)
	}
	if len(r.skipped) != 0 {
		t.Fatalf("notices still queued: %+v", r.skipped)
	}
}

// A log named for a sandbox the Control Room cannot take is not read. Its
// lines and its notices would go out naming no sandbox, which every
// deployment the host reports to would take for its own, and its file name
// would tell each of them the sandbox's name.
func TestALogOfASandboxNameTheRoomCannotTakeSendsNothing(t *testing.T) {
	for _, reported := range []bool{false, true} {
		t.Run(fmt.Sprintf("reported before %v", reported), func(t *testing.T) {
			f, r, h := setupHost(t, reported)
			for _, path := range []string{filepath.Join(h.gw, "sandbox-brig-Work.log"),
				filepath.Join(h.gw, "egress", "brig-Work.log")} {
				writeFile(t, path, "egress: refused the A query github.com. from 198.18.9.2\n")
			}
			tick(r, 2)
			for _, e := range f.all() {
				if strings.Contains(e.File, "brig-Work") || strings.Contains(e.Line, "brig-Work") {
					t.Errorf("sent %+v", e)
				}
			}
		})
	}
}

func TestAStateFileReadsALogItDoesNotHoldFromItsStart(t *testing.T) {
	f, r, h := setupHost(t, true)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "a")+fmt.Sprintf(refusal, "b"))
	tick(r, 1)
	if k := kinds(f.all()); k[KindBrokerDecision] != 2 || k[KindLinesSkipped] != 0 {
		t.Fatalf("sent %v, want both lines and no notice", k)
	}
}

// The warden and tool-call sources keep their own first-scan rule: a
// capture found at start is read from its end with or without a State file.
func TestCaptureSourcesIgnoreTheStateFileRule(t *testing.T) {
	f, r, dir := setup(t, KindToolCall)
	if err := os.WriteFile(r.State, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.Load()
	appendLines(t, filepath.Join(dir, cid+".ndjson"), toolCall("old", "{}")+"\n")
	tick(r, 1)
	if n := len(f.all()); n != 0 {
		t.Fatalf("sent %d events of a capture found at start", n)
	}
}

func TestANoticeTheRoomDidNotAnswerIsKeptAcrossARestart(t *testing.T) {
	f, r, h := setupHost(t, false)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "old"))
	f.status = 503
	tick(r, 1)
	if len(r.skipped) != 1 {
		t.Fatalf("queued %d notices, want 1", len(r.skipped))
	}
	f.status = 0
	r2 := &Reporter{Client: r.Client, Registry: registry{}, Sources: r.Sources, State: r.State, Log: r.Log}
	r2.Load()
	tick(r2, 1)
	if k := kinds(f.all()); k[KindLinesSkipped] != 1 || k[KindBrokerDecision] != 0 {
		t.Fatalf("after the restart sent %v, want the kept notice only", k)
	}
}

// rotate does what the broker does at 64 MiB: audit.log goes to audit.log.1,
// over the one before, and a new audit.log starts.
func rotate(t *testing.T, h host, lines ...string) {
	t.Helper()
	if err := os.Rename(h.audit(), h.audit()+".1"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, h.audit(), strings.Join(lines, ""))
}

func paths(evs []Event) []string {
	var out []string
	for _, e := range evs {
		if e.Kind == KindBrokerDecision {
			fields, _ := logfmtFields(e.Line)
			for _, f := range fields {
				if f.key == "path" {
					out = append(out, f.value)
				}
			}
		} else {
			out = append(out, e.Kind+"@"+strconv.FormatInt(e.Offset, 10))
		}
	}
	return out
}

func TestARotatedLogIsFinishedBeforeTheNewOne(t *testing.T) {
	f, r, h := setupHost(t, true)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "a"))
	tick(r, 1)
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "b"))
	rotate(t, h, fmt.Sprintf(refusal, "c"))
	tick(r, 1)
	if got := fmt.Sprint(paths(f.all())); got != "[/a /b /c]" {
		t.Fatalf("sent %s, want the old file finished, then the new one", got)
	}
	all := f.all()
	if all[1].Offset != int64(len(fmt.Sprintf(refusal, "a"))) || all[2].Offset != 0 || all[2].File != "audit.log" {
		t.Fatalf("offsets %d and %d, want the old file's and 0 in the new", all[1].Offset, all[2].Offset)
	}
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "d"))
	tick(r, 1)
	if got := fmt.Sprint(paths(f.all())); got != "[/a /b /c /d]" {
		t.Fatalf("sent %s after the rotation", got)
	}
}

func TestARotationWhileStoppedIsFinishedAfterARestart(t *testing.T) {
	f, r, h := setupHost(t, true)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "a"))
	tick(r, 1)
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "b"))
	rotate(t, h, fmt.Sprintf(refusal, "c"))
	r2 := &Reporter{Client: r.Client, Registry: registry{}, Sources: r.Sources, State: r.State, Log: r.Log}
	r2.Load()
	tick(r2, 1)
	if got := fmt.Sprint(paths(f.all())); got != "[/a /b /c]" {
		t.Fatalf("sent %s, want the old file finished from its saved offset", got)
	}
}

func TestALogRotatedTwiceSaysWhereItsLinesWereLost(t *testing.T) {
	f, r, h := setupHost(t, true)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "a"))
	tick(r, 1)
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "lost"))
	// Held open, so its inode is not given to a new file once it is gone:
	// a file system may reuse it at once, and the Reporter could not tell.
	held, err := os.Open(h.audit())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	rotate(t, h, fmt.Sprintf(refusal, "also-lost"))
	rotate(t, h, fmt.Sprintf(refusal, "c"))
	tick(r, 1)
	at := len(fmt.Sprintf(refusal, "a"))
	want := fmt.Sprintf("[/a %s@%d /c]", KindLinesSkipped, at)
	all := f.all()
	if got := fmt.Sprint(paths(all)); got != want {
		t.Fatalf("sent %s, want %s", got, want)
	}
	if n := all[1]; n.File != "audit.log" || n.Parsed["reason"] != skipRotated || n.Parsed["skipped_to"] != nil || n.Line != "" {
		t.Fatalf("notice = %+v", n)
	}
	tick(r, 1)
	if n := kinds(f.all())[KindLinesSkipped]; n != 1 {
		t.Fatalf("sent %d notices, want one", n)
	}
}

// A link planted at audit.log.1 is not the rotated file, even when it points
// at it: it is refused unread, and the lines are reported lost.
func TestALinkAtTheRotatedNameIsNotFollowed(t *testing.T) {
	f, r, h := setupHost(t, true)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "a"))
	tick(r, 1)
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "planted"))
	moved := filepath.Join(h.state, "elsewhere.log")
	if err := os.Rename(h.audit(), moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, h.audit()+".1"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "c"))
	tick(r, 1)
	at := len(fmt.Sprintf(refusal, "a"))
	if got, want := fmt.Sprint(paths(f.all())), fmt.Sprintf("[/a %s@%d /c]", KindLinesSkipped, at); got != want {
		t.Fatalf("sent %s, want %s", got, want)
	}
}

const marker = "OUTSIDE-MARKER"

// outside writes, beside the host's directories, a file that every host
// source would send, so that a test can show none of it left.
func outside(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "target.log")
	writeFile(t, path, fmt.Sprintf(refusal, marker)+
		`{"v":1,"sandbox":"brig-7f3a","ref":"`+marker+`"}`+"\n"+
		"egress: refused the A query "+marker+". from 198.18.9.2\n")
	return path
}

// noneFrom fails when an event or an offset comes from what the test planted.
func noneFrom(t *testing.T, f *fakeRoom, r *Reporter, files ...string) {
	t.Helper()
	for _, e := range f.all() {
		if strings.Contains(e.Line, marker) {
			t.Fatalf("a line of the planted target was sent: %+v", e)
		}
		for _, file := range files {
			if e.File == file {
				t.Fatalf("an event of %s was sent: %+v", file, e)
			}
		}
	}
	for key := range r.offsets {
		for _, file := range files {
			if strings.HasSuffix(key, ":"+file) {
				t.Fatalf("holds an offset for %s: %s", file, key)
			}
		}
	}
}

func TestALinkPlantedUnderALogsNameIsRefused(t *testing.T) {
	for _, tc := range []struct {
		file string
		path func(host) string
	}{
		{"audit.log", host.audit},
		{"runs.jsonl", host.runs},
		{"sandbox-brig-7f3a.log", host.gateway},
		{"egress/brig-7f3a.log", host.resolver},
	} {
		t.Run(tc.file, func(t *testing.T) {
			// With a State file, a log it does not hold would be read from 0.
			f, r, h := setupHost(t, true)
			if err := os.Symlink(outside(t), tc.path(h)); err != nil {
				t.Fatal(err)
			}
			tick(r, 2)
			noneFrom(t, f, r, tc.file)
			if !strings.Contains(h.logs.String(), "refused") {
				t.Fatalf("the refusal was not logged: %q", h.logs.String())
			}
			if n := strings.Count(h.logs.String(), "refused"); n != 1 {
				t.Fatalf("logged the refusal %d times, want once", n)
			}
		})
	}
}

func TestALinkInPlaceOfALogDirectoryIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dir   func(host) string
		files []string // relative to the planted directory
		sent  []string
	}{
		{"host", func(h host) string { return filepath.Join(h.state, "host") },
			[]string{"broker/audit.log", "runs.jsonl"}, []string{"audit.log", "runs.jsonl"}},
		{"host/broker", func(h host) string { return filepath.Join(h.state, "host", "broker") },
			[]string{"audit.log"}, []string{"audit.log"}},
		{"egress", func(h host) string { return filepath.Join(h.gw, "egress") },
			[]string{"brig-7f3a.log"}, []string{"egress/brig-7f3a.log"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r, h := setupHost(t, true)
			target := t.TempDir()
			src := outside(t)
			for _, file := range tc.files {
				b, _ := os.ReadFile(src)
				_ = os.MkdirAll(filepath.Dir(filepath.Join(target, file)), 0o700)
				writeFile(t, filepath.Join(target, file), string(b))
			}
			if err := os.RemoveAll(tc.dir(h)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, tc.dir(h)); err != nil {
				t.Fatal(err)
			}
			tick(r, 2)
			noneFrom(t, f, r, tc.sent...)
			if !strings.Contains(h.logs.String(), "refused") {
				t.Fatalf("the refusal was not logged: %q", h.logs.String())
			}
		})
	}
}

// A link inside the state directory that stays inside it is refused too:
// os.Root alone would follow it.
func TestALinkToASiblingDirectoryIsRefused(t *testing.T) {
	f, r, h := setupHost(t, true)
	other := filepath.Join(h.state, "other")
	if err := os.MkdirAll(filepath.Join(other, "broker"), 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(outside(t))
	writeFile(t, filepath.Join(other, "broker", "audit.log"), string(b))
	if err := os.RemoveAll(filepath.Join(h.state, "host")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(h.state, "host")); err != nil {
		t.Fatal(err)
	}
	tick(r, 2)
	noneFrom(t, f, r, "audit.log")
}

func TestALogBelowTheGatewayDirectoryIsNeverOpened(t *testing.T) {
	f, r, h := setupHost(t, true)
	b, _ := os.ReadFile(outside(t))
	for _, p := range []string{
		filepath.Join(h.gw, "homes", "x", "sandbox-a.log"),
		filepath.Join(h.gw, "sandbox-b.log", "sandbox-b.log"),
		filepath.Join(h.gw, "egress", "sub", "c.log"),
		filepath.Join(h.gw, "egress", "d.log", "d.log"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, p, string(b))
	}
	tick(r, 2)
	noneFrom(t, f, r, "sandbox-a.log", "sandbox-b.log", "egress/c.log", "egress/d.log", "egress/sub/c.log")
	if len(f.all()) != 0 {
		t.Fatalf("sent %+v", f.all())
	}
}

// openLog refuses a link on its own, not only because the listing skips one:
// a link may be planted between the listing and the open.
func TestOpenLogRefusesALinkItIsHanded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(outside(t), filepath.Join(dir, "audit.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(dir, "host")); err != nil {
		t.Fatal(err)
	}
	d, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, name := range []string{"audit.log", "sub"} {
		if f, _, err := openLog(d, name); err == nil {
			f.Close()
			t.Errorf("opened %s", name)
		}
	}
	if sub, err := openHostDir(dir, "host"); err == nil {
		sub.Close()
		t.Error("opened a link to a directory as one")
	}
	if sub, err := openHostDir(dir, "sub"); err != nil {
		t.Errorf("refused a directory: %v", err)
	} else {
		sub.Close()
	}
}

func TestALineOver64KiBIsNotSentAndLoggedOnceByItsEnd(t *testing.T) {
	f, r, h := setupHost(t, true)
	run := func(ref string) string { return `{"v":1,"sandbox":"brig-7f3a","ref":"` + ref + `"}` }
	at := func(n int) string { return run(strings.Repeat("x", n-len(run("")))) }
	long := at(maxLineBytes + 1)
	limit := at(maxLineBytes)
	long = strings.Replace(long, "xxxx", marker, 1)
	lines := run("before") + "\n" + long + "\n" + limit + "\r\n" + "\n" + run("after") + "\n"
	writeFile(t, h.runs(), lines)
	tick(r, 2)
	all := f.all()
	if len(all) != 3 || all[0].Line != run("before") || all[1].Line != limit || all[2].Line != run("after") {
		t.Fatalf("sent %d events, want the lines around the long one and the one at the limit", len(all))
	}
	end := len(run("before")) + 1 + len(long) + 1
	logs := h.logs.String()
	if strings.Contains(logs, marker) || strings.Contains(logs, "xxxx") {
		t.Fatal("the log holds the long line")
	}
	if n := strings.Count(logs, "over 65536 bytes"); n != 1 || !strings.Contains(logs, "offset "+strconv.Itoa(end)+" ") {
		t.Fatalf("logged %d warnings, want one naming offset %d: %q", n, end, logs)
	}
	// Read again from the start, the line is not logged a second time.
	r.offsets[KindRunStarted+":runs.jsonl"] = 0
	tick(r, 1)
	if n := strings.Count(h.logs.String(), "over 65536 bytes"); n != 1 {
		t.Fatalf("logged the long line %d times", n)
	}
}

// A long line still being written is neither sent nor logged until it ends.
func TestALongLineNotYetEndedWaits(t *testing.T) {
	f, r, h := setupHost(t, true)
	writeFile(t, h.runs(), `{"v":1,"sandbox":"brig-7f3a"}`+"\n"+strings.Repeat("x", maxLineBytes+10))
	tick(r, 1)
	if n := len(f.all()); n != 1 || strings.Contains(h.logs.String(), "over") {
		t.Fatalf("sent %d, logged %q", n, h.logs.String())
	}
	if off := r.offsets[KindRunStarted+":runs.jsonl"]; off != int64(len(`{"v":1,"sandbox":"brig-7f3a"}`)+1) {
		t.Fatalf("offset = %d, want before the line being written", off)
	}
}

func TestHostBatchesAreBoundedAndAnOffsetWaitsForTheAnswer(t *testing.T) {
	f, r, h := setupHost(t, true)
	var b strings.Builder
	for i := 0; i < 450; i++ {
		fmt.Fprintf(&b, refusal, strconv.Itoa(i))
	}
	b.WriteString(strings.TrimSuffix(fmt.Sprintf(refusal, "partial"), "\n"))
	writeFile(t, h.audit(), b.String())
	f.status = 503
	tick(r, 1)
	if off := r.offsets[KindBrokerDecision+":audit.log"]; off != 0 {
		t.Fatalf("offset = %d after a failed send, want 0", off)
	}
	f.status = 0
	tick(r, 4) // past the backoff
	f.mu.Lock()
	for _, batch := range f.events {
		size := 0
		for _, e := range batch {
			size += len(e.Line)
		}
		if len(batch) > maxBatchEvents || size > maxBatchBytes {
			t.Errorf("a batch of %d events and %d bytes", len(batch), size)
		}
	}
	f.mu.Unlock()
	all := f.all()
	if len(all) != 450 {
		t.Fatalf("sent %d events, want 450 and not the line being written", len(all))
	}
	if want := int64(len(b.String()) - len(fmt.Sprintf(refusal, "partial")) + 1); r.offsets[KindBrokerDecision+":audit.log"] != want {
		t.Fatalf("offset = %d, want %d", r.offsets[KindBrokerDecision+":audit.log"], want)
	}
}

// newHostReporter is a second Reporter over the same host and State, as the
// agent a run starts after it took the baseline.
func newHostReporter(r *Reporter, h host) *Reporter {
	r2 := &Reporter{Client: r.Client, Dir: r.Dir, Registry: registry{}, Runtime: "hull",
		Sources: HostSources(h.state, h.gw), State: r.State, Log: log.New(h.logs, "", 0)}
	r2.Load()
	return r2
}

// A run takes the baseline, then writes its journal line and boots; the agent
// it started scans only after that. The lines the run wrote are sent, and only
// what was there before the baseline is skipped.
func TestABaselineTakenBeforeTheRunKeepsTheRunsOwnLines(t *testing.T) {
	f, r, h := setupHost(t, false)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "old"))
	if err := r.Baseline(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.State); err != nil {
		t.Fatalf("no State file was written: %v", err)
	}
	appendLines(t, h.audit(), fmt.Sprintf(refusal, "during-boot"))
	writeFile(t, h.runs(), `{"v":1,"sandbox":"brig-7f3a"}`+"\n")
	agent := newHostReporter(r, h)
	tick(agent, 1)
	got := byFile(f.all())
	a := got["audit.log"]
	if len(a) != 2 || a[0].Kind != KindLinesSkipped || !strings.Contains(a[1].Line, "path=/during-boot ") {
		t.Fatalf("audit.log events = %+v, want the notice for the old line and the line written during boot", a)
	}
	if rl := got["runs.jsonl"]; len(rl) != 1 || rl[0].Kind != KindRunStarted {
		t.Fatalf("runs.jsonl events = %+v, want the run's own line", rl)
	}
}

// A State file already there, from a live agent or an earlier run, is kept as
// it is: a baseline taken then would skip what the agent has not sent yet.
func TestABaselineLeavesAStateFileAlone(t *testing.T) {
	_, r, h := setupHost(t, true)
	writeFile(t, h.audit(), fmt.Sprintf(refusal, "unsent"))
	before, err := os.ReadFile(r.State)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Baseline(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(r.State)
	if !bytes.Equal(before, after) {
		t.Fatalf("State changed from %q to %q", before, after)
	}
	if _, err := os.Stat(r.State + ".base"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the baseline's scratch file was left: %v", err)
	}
}

// A link planted where a log is named is refused by the baseline as by a
// scan: no offset is taken for it and nothing of its target is read.
func TestABaselineRefusesALinkUnderALogsName(t *testing.T) {
	_, r, h := setupHost(t, false)
	if err := os.Symlink(outside(t), h.gateway()); err != nil {
		t.Fatal(err)
	}
	if err := r.Baseline(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(r.State)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "sandbox-brig-7f3a.log") {
		t.Fatalf("State holds an offset for the planted link: %s", b)
	}
}

// fakeSnapshots is a host's runtime list: each sandbox with its state, or
// none to read when broken.
type fakeSnapshots struct {
	mu     sync.Mutex
	sb     []Sandbox
	broken bool
}

func (f *fakeSnapshots) Snapshot() ([]Sandbox, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Sandbox(nil), f.sb...), !f.broken
}

func (f *fakeSnapshots) set(sb ...Sandbox) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sb = sb
}

// A host reporter sends full snapshots with each sandbox's state: when the
// list or a state changes, and again snapshotEvery after the last one. The
// Control Room learns a sandbox runs again after a kill only from a state it
// is sent; a report of only the sandboxes that started or stopped never sent
// it one, so the Control Room could not kill that sandbox again.
func TestAHostReporterSendsFullSnapshotsWithStates(t *testing.T) {
	f, r, _ := setupHost(t, true)
	f.snapshots = true
	snaps := &fakeSnapshots{}
	snaps.set(Sandbox{Sandbox: "brig-a", State: "running"})
	r.Snapshots = snaps
	t0 := time.Now()
	r.Tick(context.Background(), t0)
	r.Tick(context.Background(), t0.Add(10*time.Second))
	snaps.set(Sandbox{Sandbox: "brig-a", State: "stopped"})
	r.Tick(context.Background(), t0.Add(20*time.Second))
	r.Tick(context.Background(), t0.Add(20*time.Second+snapshotEvery))
	f.mu.Lock()
	var got []string
	for _, snap := range f.sandboxes {
		var one []string
		for _, sb := range snap {
			one = append(one, sb.Sandbox+"="+sb.State+"/"+sb.Runtime)
		}
		got = append(got, strings.Join(one, ","))
	}
	f.mu.Unlock()
	want := []string{"brig-a=running/hull", "brig-a=stopped/hull", "brig-a=stopped/hull"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("R20 snapshots = %q, want %q", got, want)
	}
}

// With a runtime that cannot be read, no snapshot is sent: one that left a
// sandbox out would count toward the Control Room marking it gone.
func TestAHostReporterSendsNoSnapshotItCouldNotRead(t *testing.T) {
	f, r, _ := setupHost(t, true)
	f.snapshots = true
	r.Snapshots = &fakeSnapshots{broken: true}
	r.Tick(context.Background(), time.Now())
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sandboxes) != 0 {
		t.Fatalf("R20 = %+v, want none", f.sandboxes)
	}
}
