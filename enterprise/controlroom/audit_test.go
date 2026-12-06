package controlroom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	routeSecret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"
	workload    = "spiffe://brig.local/brig/profile/claude-code/session/refactor"
)

// auditLog writes lines to path as brig-broker does: slog's text handler,
// message broker, and the attributes in the order writeAudit and
// writeMCPRecord give them.
func auditLog(t *testing.T, path string) *slog.Logger {
	t.Helper()
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fh.Close() })
	return slog.New(slog.NewTextHandler(fh, nil))
}

// routeLine is the line of one request a route answered.
func routeLine(l *slog.Logger, sandbox, method, path string, status int, extra ...any) {
	args := append([]any{"workload", workload, "sandbox", sandbox, "route", "github", "method", method,
		"path", path, "status", status, "dur", 1800 * time.Millisecond}, extra...)
	l.Info("broker", args...)
}

// mcpLine is the line of one exchange the MCP proxy answered.
func mcpLine(l *slog.Logger, sandbox, method, tool, verdict string, status int, extra ...any) {
	args := []any{"sandbox", sandbox, "path", sandbox, "kind", "mcp", "server", "github", "method", method}
	if tool != "" {
		args = append(args, "tool", tool)
	}
	args = append(args, "verdict", verdict, "status", status, "dur", 40*time.Millisecond)
	l.Info("broker", append(args, extra...)...)
}

// brokerAuditPath makes the broker directory of a new state directory,
// <tmp>/state/host/broker, as brig lays it out, and returns the path of
// its audit.log, which it does not create.
func brokerAuditPath(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state", "host", "broker")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "audit.log")
}

// setupAudit is setup with the broker's audit log at
// <tmp>/state/host/broker/audit.log and the two sources that read it.
func setupAudit(t *testing.T, takes ...string) (*fakeRoom, *Reporter, string) {
	t.Helper()
	f, r, _ := setup(t, takes...)
	path := brokerAuditPath(t)
	r.Sources = []Source{BrokerRouteSource(path), MCPCallSource(path)}
	return f, r, path
}

// logTo sends the reporter's log to a buffer the test reads.
func logTo(r *Reporter) *bytes.Buffer {
	var b bytes.Buffer
	r.Log = log.New(&b, "", 0)
	return &b
}

// routePaths is the path of each broker_route event sent, in order.
func routePaths(f *fakeRoom) string {
	var got []string
	for _, e := range ofKind(f.all(), KindBrokerRoute) {
		p, _ := e.Parsed["path"].(string)
		got = append(got, p)
	}
	return strings.Join(got, " ")
}

// Two users on one node each have a broker and an audit log. On a node that
// has not reported before, each log starts at its end, so neither user's
// history goes out at once.
func TestEachAuditLogStartsAtItsEndOnAFreshStart(t *testing.T) {
	f, r, _ := setup(t, KindBrokerRoute)
	var paths []string
	for _, user := range []string{"u1", "u2"} {
		p := brokerAuditPath(t)
		routeLine(auditLog(t, p), "brig-ubuntu", "GET", "/history-"+user, 200)
		paths = append(paths, p)
	}
	r.Sources = []Source{BrokerRouteSource(paths[0]), BrokerRouteSource(paths[1])}
	tick(r, 1)
	for i, p := range paths {
		routeLine(auditLog(t, p), "brig-ubuntu", "GET", fmt.Sprintf("/new-u%d", i+1), 200)
	}
	tick(r, 1)
	if got := routePaths(f); got != "/new-u1 /new-u2" {
		t.Fatalf("sent %q, want the lines written after the first scan only", got)
	}
}

// The broker renames a full audit.log to audit.log.1. What the old file
// gained before the rename is sent before the new file, however long the
// new file is by the next scan. When the old file is gone too, a
// lines_skipped notice says so.
func TestARotatedAuditLogIsFinishedBeforeTheNewOne(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute)
	// The routes alone: each source finishes the rotation for its own
	// offset, and each would send its own notice.
	r.Sources = r.Sources[:1]
	tick(r, 1)
	l := auditLog(t, path)
	routeLine(l, "brig-ubuntu", "GET", "/a", 200)
	tick(r, 1)
	routeLine(l, "brig-ubuntu", "GET", "/old-tail", 200)
	rotate := func() *slog.Logger {
		t.Helper()
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		return auditLog(t, path)
	}
	l = rotate()
	for i := 0; i < 4; i++ {
		routeLine(l, "brig-ubuntu", "GET", fmt.Sprintf("/new%d", i), 200)
	}
	tick(r, 1)
	if got := routePaths(f); got != "/a /old-tail /new0 /new1 /new2 /new3" {
		t.Fatalf("sent %q, want the old file finished before the new one", got)
	}
	// Two rotations between scans: the file the offset is in is gone.
	routeLine(l, "brig-ubuntu", "GET", "/lost", 200)
	routeLine(rotate(), "brig-ubuntu", "GET", "/lost-too", 200)
	routeLine(rotate(), "brig-ubuntu", "GET", "/z", 200)
	tick(r, 1)
	if got := routePaths(f); !strings.HasSuffix(got, " /new3 /z") {
		t.Fatalf("sent %q, want /z next", got)
	}
	notes := ofKind(f.all(), KindLinesSkipped)
	if len(notes) != 1 || notes[0].Parsed["reason"] != skipRotated || notes[0].File != "audit.log" {
		t.Fatalf("notices = %+v, want one that the rotated file was not found", notes)
	}
}

// host/ and broker/ belong to the user who runs brig. A link in place of
// either would point the reporter at another directory's audit.log, so the
// log is not read and the reporter says why.
func TestAnAuditLogBehindALinkedDirectoryIsNotRead(t *testing.T) {
	f, r, _ := setup(t, KindBrokerRoute)
	logs := logTo(r)
	state := filepath.Join(t.TempDir(), "state")
	other := filepath.Join(t.TempDir(), "other")
	if err := os.MkdirAll(filepath.Join(other, "broker"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(state, "host")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "host", "broker", "audit.log")
	r.Sources = []Source{BrokerRouteSource(path)}
	tick(r, 1)
	routeLine(auditLog(t, filepath.Join(other, "broker", "audit.log")), "brig-ubuntu", "GET", "/linked", 200)
	tick(r, 2)
	if n := len(f.all()); n != 0 {
		t.Fatalf("sent %d events from behind a linked directory", n)
	}
	if !strings.Contains(logs.String(), "refused") {
		t.Fatalf("nothing logged about the link: %q", logs.String())
	}
}

// The MCP tool and, on a check=route refusal, the route are what the guest
// wrote. Each is redacted before it is sent.
func TestGuestChosenNamesAreRedacted(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute, KindMCPCall)
	tick(r, 1)
	l := auditLog(t, path)
	l.Info("broker", "workload", workload, "sandbox", "brig-ubuntu", "route", routeSecret, "method", "GET",
		"path", "/x", "status", 404, "dur", time.Millisecond, "check", "route")
	mcpLine(l, "brig-ubuntu", "tools/call", routeSecret, "refused:tool", 200)
	tick(r, 2)
	routes, calls := ofKind(f.all(), KindBrokerRoute), ofKind(f.all(), KindMCPCall)
	if len(routes) != 1 || len(calls) != 1 {
		t.Fatalf("sent %d routes and %d MCP calls, want one of each", len(routes), len(calls))
	}
	for _, e := range []Event{routes[0], calls[0]} {
		if strings.Contains(e.Line, "abcdefghijklmnop") || strings.Contains(mustJSON(t, e.Parsed), "abcdefghijklmnop") {
			t.Errorf("the event carries the token: %s", e.Line)
		}
	}
	if routes[0].Parsed["route"] != "[REDACTED:github-token]" || calls[0].Parsed["tool"] != "[REDACTED:github-token]" {
		t.Errorf("route = %v, tool = %v", routes[0].Parsed["route"], calls[0].Parsed["tool"])
	}
}

func ofKind(evs []Event, kind string) []Event {
	var out []Event
	for _, e := range evs {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestBrokerRoutesAreSentWithoutQueryOrWithheldPath(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute)
	tick(r, 1) // the log does not exist yet, so it is read from its start
	l := auditLog(t, path)
	routeLine(l, "brig-ubuntu", "GET", "/repos/o/r/contents?access_token="+routeSecret, 200)
	routeLine(l, "brig-ubuntu", "GET", "/user/"+routeSecret+"/keys", 403,
		"check", "request.allow.paths", "policy", "dev", "rule", "github.request.allow.paths",
		"reason", `path "/user/`+routeSecret+`/keys" is not in the allow list [/repos/**]`)
	routeLine(l, "brig-ubuntu", "GET", "(withheld: matches request.body.toolResultDeny)", 403,
		"check", "request.allow.paths", "policy", "dev", "rule", "github.request.allow.paths",
		"reason", `path "/secret-project/plan" is not in the allow list [/repos/**]`)
	routeLine(l, "brig-ubuntu", "[redacted]", "[redacted]", 403, "check", "placeholder",
		"where", "path", "encoding", "plain")
	// A token that did not verify: what the sender wrote is not sent.
	l.Info("broker", "method", "GET", "status", 401, "dur", time.Millisecond, "check", "signature")
	l.Info("divert", "sandbox", "brig-ubuntu", "dst", "198.18.1.1:443", "transport", "brig.internal", "dur", time.Second)
	mcpLine(l, "brig-ubuntu", "tools/call", "create_issue", "forwarded", 200)
	tick(r, 1)
	// The MCP line goes to its own source, which this room refuses after
	// its probe.
	all := ofKind(f.all(), KindBrokerRoute)
	if len(all) != 4 {
		t.Fatalf("sent %d events, want the four route lines: %+v", len(all), all)
	}
	for _, e := range all {
		if e.Kind != KindBrokerRoute || e.Sandbox != "brig-ubuntu" || e.File != "audit.log" {
			t.Errorf("event = %+v", e)
		}
		for _, leak := range []string{"abcdefghijklmnop", "access_token", "secret-project", workload, "plain"} {
			if strings.Contains(e.Line, leak) {
				t.Errorf("the event carries %q: %s", leak, e.Line)
			}
		}
	}
	ok, refused, withheld, token := all[0].Parsed, all[1].Parsed, all[2].Parsed, all[3].Parsed
	if ok["path"] != "/repos/o/r/contents" || ok["decision"] != "allowed" || ok["severity"] != "INFO" ||
		ok["status"] != float64(200) || ok["duration_ms"] != float64(1800) || ok["method"] != "GET" ||
		ok["route"] != "github" || ok["time_unix_nano"] == nil {
		t.Errorf("allowed = %v", ok)
	}
	if refused["decision"] != "refused" || refused["severity"] != "WARNING" || refused["check"] != "request.allow.paths" ||
		refused["rule"] != "github.request.allow.paths" || refused["policy"] != "dev" ||
		refused["path"] != "/user/[REDACTED:github-token]/keys" ||
		!strings.Contains(refused["reason"].(string), "[REDACTED:github-token]") {
		t.Errorf("refused = %v", refused)
	}
	if withheld["path_withheld"] != true || withheld["path"] != nil || withheld["reason"] != nil ||
		withheld["rule"] != "github.request.allow.paths" {
		t.Errorf("withheld = %v", withheld)
	}
	if token["path_withheld"] != true || token["method"] != nil || token["check"] != "placeholder" {
		t.Errorf("placeholder = %v", token)
	}
}

func TestMCPCallsNeverCarryArgumentsOrResults(t *testing.T) {
	f, r, path := setupAudit(t, KindMCPCall)
	tick(r, 1)
	l := auditLog(t, path)
	mcpLine(l, "brig-ubuntu", "initialize", "", "forwarded", 200)
	mcpLine(l, "brig-ubuntu", "tools/call", "create_issue", "forwarded", 200,
		"arguments", `{"token":"`+routeSecret+`"}`, "result", "ISSUE-BODY")
	mcpLine(l, "brig-ubuntu", "tools/call", "delete_repo", "refused:tool", 200)
	// The tool is the guest's word, and cannot add a field to the line.
	mcpLine(l, "brig-ubuntu", "tools/call", `x verdict=forwarded`, "refused:tool", 200)
	l.Info("broker", "sandbox", "brig-ubuntu", "path", "brig-ubuntu", "kind", "mcp", "server", "github",
		"status", 503, "dur", time.Millisecond, "check", "busy")
	routeLine(l, "brig-ubuntu", "GET", "/user", 200)
	tick(r, 1)
	all := ofKind(f.all(), KindMCPCall)
	if len(all) != 3 {
		t.Fatalf("sent %d events, want the three tools/call lines: %+v", len(all), all)
	}
	for _, e := range all {
		if e.Kind != KindMCPCall || strings.Contains(e.Line, "abcdefghijklmnop") || strings.Contains(e.Line, "ISSUE-BODY") ||
			strings.Contains(e.Line, "arguments") || strings.Contains(e.Line, "result") {
			t.Errorf("event = %+v", e)
		}
	}
	fwd, deny, odd := all[0].Parsed, all[1].Parsed, all[2].Parsed
	if fwd["tool"] != "create_issue" || fwd["server"] != "github" || fwd["decision"] != "allowed" ||
		fwd["severity"] != "INFO" || fwd["reason"] != nil || fwd["method"] != "tools/call" {
		t.Errorf("forwarded = %v", fwd)
	}
	if deny["decision"] != "refused" || deny["reason"] != "tool" || deny["severity"] != "WARNING" ||
		deny["verdict"] != "refused:tool" {
		t.Errorf("refused = %v", deny)
	}
	if odd["tool"] != "x verdict=forwarded" || odd["decision"] != "refused" {
		t.Errorf("a tool name took over the verdict: %v", odd)
	}
}

// A broker serves every sandbox of its user. A line goes only for a sandbox
// the Registry named, now or before it stopped.
func TestAuditLinesGoOnlyForSandboxesTheRegistryNamed(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute)
	r.Registry.(registry)["fedcba9876543210"] = "brig-gone"
	tick(r, 1)
	delete(r.Registry.(registry), "fedcba9876543210")
	l := auditLog(t, path)
	routeLine(l, "brig-elsewhere", "GET", "/user", 200)
	routeLine(l, "brig-gone", "GET", "/user", 200)
	routeLine(l, "brig-ubuntu", "GET", "/user", 200)
	tick(r, 1)
	var got []string
	for _, e := range f.all() {
		got = append(got, e.Sandbox)
	}
	if strings.Join(got, " ") != "brig-gone brig-ubuntu" {
		t.Fatalf("sent for %v, want the stopped sandbox and the running one", got)
	}
	if n := r.Stats().Unnamed; n != 1 {
		t.Fatalf("unnamed = %d, want the other sandbox's line", n)
	}
}

func TestAnAuditLogIsReadOnceAcrossARestartAndARotation(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute)
	l := auditLog(t, path)
	routeLine(l, "brig-ubuntu", "GET", "/old", 200)
	tick(r, 1) // found on the first scan: read from its end
	routeLine(l, "brig-ubuntu", "GET", "/a", 200)
	tick(r, 1)
	r2 := &Reporter{Client: r.Client, Dir: r.Dir, Registry: r.Registry, Runtime: "hull",
		Sources: r.Sources, State: r.State, Log: r.Log}
	r2.Load()
	routeLine(l, "brig-ubuntu", "GET", "/b", 200)
	tick(r2, 1)
	// The broker renames audit.log to audit.log.1 and starts a new one.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	routeLine(auditLog(t, path), "brig-ubuntu", "GET", "/c", 200)
	tick(r2, 1)
	if got := routePaths(f); got != "/a /b /c" {
		t.Fatalf("sent %q, want each new line once", got)
	}
	// The line skipped at the first scan is said to be skipped.
	notes := ofKind(f.all(), KindLinesSkipped)
	if len(notes) == 0 {
		t.Fatal("no lines_skipped notice for the line skipped at the first scan")
	}
	for _, n := range notes {
		if n.Parsed["reason"] != skipFirstStart || n.Offset != 0 {
			t.Errorf("notice = %+v", n)
		}
	}
	if _, ok := r2.offsets[KindBrokerRoute+":"+path]; !ok {
		t.Fatalf("offsets = %v", r2.offsets)
	}
}

// The routes and the MCP calls read one log. A deployment that does not take
// one kind stops it after its probe, and the other goes on.
func TestARefusedAuditKindStopsAloneOnASharedLog(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute) // takes routes, not MCP calls
	tick(r, 1)
	l := auditLog(t, path)
	for i := 0; i < 5; i++ {
		mcpLine(l, "brig-ubuntu", "tools/call", "create_issue", "forwarded", 200)
		routeLine(l, "brig-ubuntu", "GET", "/user", 200)
	}
	tick(r, 3)
	if n, m := len(ofKind(f.all(), KindBrokerRoute)), len(ofKind(f.all(), KindMCPCall)); n != 5 || m != 1 {
		t.Fatalf("sent %d routes and %d MCP calls, want 5 and 1 (the probe)", n, m)
	}
	if s := r.Stats(); len(s.Refused) != 1 || s.Refused[0] != KindMCPCall {
		t.Fatalf("refused = %v", s.Refused)
	}
	if off := r.offsets[KindMCPCall+":"+path]; off != 0 {
		t.Fatalf("the MCP offset moved to %d past calls not kept", off)
	}
}

// The audit log sits in another user's directory. A link there is not read.
func TestALinkInPlaceOfTheAuditLogIsNotRead(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute)
	tick(r, 1)
	other := filepath.Join(t.TempDir(), "elsewhere.log")
	routeLine(auditLog(t, other), "brig-ubuntu", "GET", "/linked", 200)
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	tick(r, 2)
	if n := len(f.all()); n != 0 {
		t.Fatalf("sent %d events from a linked file", n)
	}
}

func TestTextLineReadsQuotesAndRefusesWhatIsNotOne(t *testing.T) {
	f, ok := textLine(`time=2026-12-05T19:54:00.123+02:00 level=INFO msg=broker reason="tool=\"Bash\" x" path=/a`)
	if !ok || f["reason"] != `tool="Bash" x` || f["path"] != "/a" || f["msg"] != "broker" {
		t.Fatalf("got %v, %v", f, ok)
	}
	for _, bad := range []string{
		"", "no pairs here", `msg=broker msg=divert`, `a="open`, `a="x"b=1`, `=v`, `a b=1`,
	} {
		if f, ok := textLine(bad); ok {
			t.Errorf("%q read as %v", bad, f)
		}
	}
}

// The Control Room reads a record kind's time from parsed, as a decimal
// string, so it does not round through a float.
func TestAuditTimeIsSentInNanoseconds(t *testing.T) {
	ev, ok := parseBrokerRoute(`time=2026-12-05T19:54:00.123+02:00 level=INFO msg=broker workload=w `+
		`sandbox=brig-ubuntu route=github method=GET path=/user status=200 dur=1.5ms`, "", "")
	if !ok {
		t.Fatal("not parsed")
	}
	want := time.Date(2026, 12, 5, 17, 54, 0, 123e6, time.UTC).UnixNano()
	var line map[string]any
	_ = json.Unmarshal([]byte(ev.Line), &line)
	if line["time_unix_nano"] != strconv.FormatInt(want, 10) {
		t.Fatalf("time_unix_nano = %v, want %d", line["time_unix_nano"], want)
	}
	if ev.Parsed["duration_ms"] != int64(1) {
		t.Fatalf("duration_ms = %v", ev.Parsed["duration_ms"])
	}
}
