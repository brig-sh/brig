// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// fakeRoom is a deployment that takes the two agent routes. It opens every
// request as a signed envelope and verifies the signature against the host's
// reporting key, so a request that is not a signed batch, or is signed wrong,
// fails the test.
type fakeRoom struct {
	t      *testing.T
	pub    *compsig.PublicKey
	expect batchExpect

	mu        sync.Mutex
	paths     []string
	events    []controlroom.Event
	sandboxes int
	// hostFacts announces CapabilityHostFacts in the answer to a sandbox
	// report; reports are the payloads of the reports taken.
	hostFacts bool
	// sandboxTerminal announces CapabilitySandboxTerminal there.
	sandboxTerminal bool
	reports         [][]byte
	status          int    // if set, the status to answer events with
	body            string // the body to answer events with
	conflict        bool   // answer the first events post with a head mismatch
	did409          bool

	// The command routes. Each poll is answered with the next of commands, or
	// with pollStatus and pollBody when set; polls counts them.
	commands   [][]controlroom.Command
	pollStatus int
	pollBody   string
	polls      int
	// pollWant is the poll body the agent must send, the laptop's when
	// empty; pollBodies is each poll body as it came.
	pollWant   string
	pollBodies []string
	// rawAnswers, when any is left, answers the next poll with the body as
	// written, ahead of commands: a command env cannot be encoded through
	// controlroom.Command, by design.
	rawAnswers []string
	// results are the result payloads by command id, in arrival order, and
	// chain is every verified statement in arrival order, to check that a
	// result continues the batch chain.
	results []roomResult
	// resultStatus, when set, is the status every result is answered with.
	resultStatus int
	chain        [][]byte
	// taken is the digest of each batch answered with a 2xx. A batch sent again
	// whose answer was lost, as one is when a test ends the agent mid-request,
	// is answered as the deployment does: with success, storing nothing twice.
	taken map[string]bool
	// output is the streams of the execs' output.
	output fakeOutput
	// bundle answers the bundle route. It is set before the agent starts, and
	// runs without mu, since an answer can take its time.
	bundle http.HandlerFunc
}

// roomResult is one result the fake deployment took.
type roomResult struct {
	id      string
	payload commandResult
	// raw is the payload as it came.
	raw string
}

func (f *fakeRoom) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.bundle != nil && strings.HasSuffix(r.URL.Path, "/bundle") {
			f.bundle(w, r)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.URL.Path)
		if r.URL.Path == controlroom.Base+"/agent/commands/poll" {
			f.poll(w, r)
			return
		}
		if id, ok := commandOutputID(r.URL.Path); ok {
			f.output.serve(f.t, w, r, id)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != hoststmt.ContentType {
			f.t.Errorf("%s content type = %q, want a signed batch", r.URL.Path, ct)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			// The agent gave up on the request part way through its body, as
			// it does when a test ends it mid-send: what arrived is no batch,
			// and the agent took the request as failed.
			return
		}
		stmt, route, payload, err := openBatch(body, f.pub, f.expect)
		if err != nil {
			f.t.Errorf("%s is not a signed batch that verifies: %v", r.URL.Path, err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.chain = append(f.chain, stmt)
		digest := hoststmt.Digest(stmt)
		if f.taken[digest] {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if f.taken == nil {
			f.taken = map[string]bool{}
		}
		if id, ok := commandResultID(r.URL.Path); ok {
			if route != string(hoststmt.RouteResult) {
				f.t.Errorf("a result went on route %q", route)
			}
			var res commandResult
			if err := json.Unmarshal(payload, &res); err != nil {
				f.t.Errorf("a result payload does not parse: %v", err)
			}
			f.results = append(f.results, roomResult{id: id, payload: res, raw: string(payload)})
			if f.resultStatus != 0 {
				w.WriteHeader(f.resultStatus)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_request","message":"rejected"}}`))
				return
			}
			f.taken[digest] = true
			_, _ = w.Write([]byte(`{}`))
			return
		}
		switch r.URL.Path {
		case controlroom.Base + "/agent/sandboxes":
			f.sandboxes++
			f.reports = append(f.reports, payload)
			f.taken[digest] = true
			if f.sandboxTerminal {
				_, _ = w.Write([]byte(`{"capabilities":["sandbox_terminal"]}`))
				return
			}
			if f.hostFacts {
				_, _ = w.Write([]byte(`{"capabilities":["host_facts"]}`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case controlroom.Base + "/agent/events":
			if f.conflict && !f.did409 {
				f.did409 = true
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"batch_head_mismatch","head":{"seq":0,"digest":""}}`))
				return
			}
			if f.status != 0 {
				w.WriteHeader(f.status)
				_, _ = w.Write([]byte(f.body))
				return
			}
			var in struct {
				Events []controlroom.Event `json:"events"`
			}
			_ = json.Unmarshal(payload, &in)
			f.events = append(f.events, in.Events...)
			f.taken[digest] = true
			_, _ = w.Write([]byte(`{"accepted":` + itoa(len(in.Events)) + `}`))
		default:
			f.t.Errorf("a request reached %s, not an agent route", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// poll answers a command poll, which is plain JSON: the host key alone
// authenticates it and nothing in it is a report.
func (f *fakeRoom) poll(w http.ResponseWriter, r *http.Request) {
	f.polls++
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		f.t.Errorf("the poll content type = %q, want plain JSON", ct)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		// A poll the agent gave up on part way through, as a batch can be.
		return
	}
	want := f.pollWant
	if want == "" {
		want = `{"wait_s":25}`
	}
	f.pollBodies = append(f.pollBodies, string(body))
	if string(body) != want {
		f.t.Errorf("the poll body = %s, want %s", body, want)
	}
	if f.pollStatus != 0 {
		w.WriteHeader(f.pollStatus)
		_, _ = w.Write([]byte(f.pollBody))
		return
	}
	// A poll whose agent was stopped takes nothing: a command handed to it
	// would reach no one, and the test would wait for its answer for good.
	if pollerGone(r) {
		return
	}
	if len(f.rawAnswers) > 0 {
		var next string
		next, f.rawAnswers = f.rawAnswers[0], f.rawAnswers[1:]
		_, _ = w.Write([]byte(next))
		return
	}
	var next []controlroom.Command
	if queued := f.commands; len(queued) > 0 {
		next, f.commands = queued[0], queued[1:]
		if pollerGone(r) {
			f.commands = queued
			return
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"commands": append([]controlroom.Command{}, next...)})
}

// clientContexts holds the context each request in flight was sent under, by
// the number clientRequestHeader carries, for the test server to read. A
// request no longer in it has returned to the agent.
var (
	clientContexts sync.Map
	clientRequests atomic.Int64
)

const clientRequestHeader = "X-Test-Request"

// contextTransport records the context of each request it sends, so that the
// test server, in the same process, can tell a request whose agent was
// stopped. The server's own context cannot tell it in time: it ends only once
// the server has read the closed connection, which can be after the handler
// has answered.
type contextTransport struct{ next http.RoundTripper }

func (c contextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	id := strconv.FormatInt(clientRequests.Add(1), 10)
	clientContexts.Store(id, r.Context())
	defer clientContexts.Delete(id)
	r = r.Clone(r.Context())
	r.Header.Set(clientRequestHeader, id)
	return c.next.RoundTrip(r)
}

// pollerGone reports whether the agent that sent r no longer waits for its
// answer. An agent's run returns only after its requests have, so once a test
// has waited for the run, no poll of that agent takes a command.
func pollerGone(r *http.Request) bool {
	if id := r.Header.Get(clientRequestHeader); id != "" {
		ctx, waiting := clientContexts.Load(id)
		if !waiting || ctx.(context.Context).Err() != nil {
			return true
		}
	}
	return r.Context().Err() != nil
}

// endsAfter is a context that is done from the call to Err after the first
// alive of them.
type endsAfter struct {
	context.Context
	alive int
}

func (e *endsAfter) Err() error {
	if e.alive--; e.alive < 0 {
		return context.Canceled
	}
	return nil
}

// A poll whose agent is gone takes no command, whether the agent went before
// the command was popped or just after: the command stays first in the queue,
// and the next poll gets it.
func TestFakeRoomKeepsACommandForAPollThatIsGone(t *testing.T) {
	poll := func(f *fakeRoom, ctx context.Context, header string) string {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, controlroom.Base+"/agent/commands/poll", strings.NewReader(`{"wait_s":25}`))
		r.Header.Set("Content-Type", "application/json")
		if header != "" {
			r.Header.Set(clientRequestHeader, header)
		}
		w := httptest.NewRecorder()
		f.handler().ServeHTTP(w, r)
		return w.Body.String()
	}
	for _, c := range []struct {
		name   string
		ctx    context.Context
		header string
	}{
		{"gone before the pop", &endsAfter{context.Background(), 0}, ""},
		{"gone after the pop", &endsAfter{context.Background(), 1}, ""},
		{"returned to the agent", context.Background(), "returned"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRoom{t: t, commands: [][]controlroom.Command{{{ID: "first"}}, {{ID: "second"}}}}
			if got := poll(f, c.ctx, c.header); got != "" {
				t.Errorf("a poll that is gone was answered %s", got)
			}
			for _, want := range []string{"first", "second"} {
				if got := poll(f, context.Background(), ""); !strings.Contains(got, `"id":"`+want+`"`) {
					t.Errorf("the next poll was answered %s, want %s", got, want)
				}
			}
		})
	}
}

// commandResultID returns the command id of a result route.
func commandResultID(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, controlroom.Base+"/agent/commands/")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rest, "/result")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func (f *fakeRoom) snapshot() ([]string, []controlroom.Event, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...), append([]controlroom.Event(nil), f.events...), f.sandboxes
}

// startAgentRoom starts a fake deployment and enrolls the host with it, so the
// agent's client, keyed by the record's deployment, posts to the test server.
func startAgentRoom(t *testing.T) (*env, *fakeRoom, *httptest.Server) {
	t.Helper()
	var delegate http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delegate.ServeHTTP(w, r)
	}))
	e := newEnvAt(t, srv.URL)
	room := e.room(t)
	delegate = room.handler()
	return e, room, srv
}

// config builds a Config for e that posts to srv, with a live sandbox and the
// cadence shortened.
func (e *env) config(srv *httptest.Server, brig func() map[string]bool) Config {
	client := *srv.Client()
	client.Transport = contextTransport{client.Transport}
	return Config{
		Deployment: e.deployment,
		StateDir:   func() (string, error) { return e.stateDir, nil },
		GatewayDir: func() (string, error) { return e.stateDir, nil },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return e.store, nil },
		MachineID:  func() (string, error) { return testMachine, nil },
		Getenv:     func(string) string { return "" },
		Now:        func() time.Time { return testNow },
		HTTPClient: &client,
		runtime:    func() (sandboxRuntime, error) { return brigRuntime(brig), nil },
		// Every sandbox brig lists booted at testBoot, the boot journal writes.
		boots: func() map[string]bootInfo {
			out := map[string]bootInfo{}
			for name := range brig() {
				out[name] = bootInfo{BootedAt: testBoot}
			}
			return out
		},
		// No test reads the real keychain: a renewal finds no sign-in unless the
		// test gives one.
		Token:          func(string) hostlease.TokenResult { return hostlease.TokenResult{} },
		ReportInterval: 5 * time.Millisecond,
	}
}

func (e *env) room(t *testing.T) *fakeRoom {
	pub, err := compsig.ParsePublicKey(e.reportPub)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeRoom{t: t, pub: pub, expect: batchExpect{Connector: testConnector, MachineID: testMachine, KeyID: e.rec.ReportingKeyID}}
}

// waitFor polls until cond holds or the deadline passes.
func waitFor(t *testing.T, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// The agent posts only to the two agent routes, and every request is a signed
// batch that verifies against the host's reporting key.
func TestAgentSendsSignedBatchesToOnlyTheAgentRoutes(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()

	touchJournal(t, e.stateDir)
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	// As a run does: the baseline, then the agent, then the run's journal line.
	// The agent's first scan may come before or after the line; either way the
	// line is past the baseline and is sent.
	if err := cfg.baseline(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	journal(t, e.stateDir, "brig-a", e.deployment)

	ok := waitFor(t, func() bool {
		_, evs, sb := room.snapshot()
		return sb > 0 && len(evs) > 0
	})
	cancel()
	<-done
	if !ok {
		t.Fatal("the agent sent no sandbox and no event")
	}
	paths, evs, _ := room.snapshot()
	for _, p := range paths {
		if p != controlroom.Base+"/agent/sandboxes" && p != controlroom.Base+"/agent/events" {
			t.Errorf("a request reached %s", p)
		}
	}
	var found bool
	for _, ev := range evs {
		if ev.Kind == controlroom.KindRunStarted && ev.Sandbox == "brig-a" {
			found = true
		}
	}
	if !found {
		t.Errorf("no run_started event for brig-a arrived: %+v", evs)
	}
}

// A 409 head mismatch resumes the chain and the payload arrives once.
func TestAgentResumesOnAHeadMismatch(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	room.conflict = true
	defer srv.Close()

	touchJournal(t, e.stateDir)
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	if err := cfg.baseline(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	journal(t, e.stateDir, "brig-a", e.deployment)
	ok := waitFor(t, func() bool {
		_, evs, _ := room.snapshot()
		return len(evs) > 0
	})
	cancel()
	<-done
	if !ok || !room.did409 {
		t.Fatalf("the resend after a head mismatch did not arrive (did409=%v)", room.did409)
	}
	_, evs, _ := room.snapshot()
	var brigA int
	for _, ev := range evs {
		if ev.Sandbox == "brig-a" && ev.Kind == controlroom.KindRunStarted {
			brigA++
		}
	}
	if brigA != 1 {
		t.Fatalf("run_started for brig-a arrived %d times, want once", brigA)
	}
}

// A run journal line written after the tick took its set and read the boot
// records still reaches the room: the reporter judges the line on the boot
// record rather than dropping it, and the sandbox is reported once.
func TestAgentSendsAJournalLineWrittenAfterTheTickSetIsTaken(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()

	touchJournal(t, e.stateDir)
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{} })
	if err := cfg.baseline(); err != nil {
		t.Fatal(err)
	}
	// The run writes its line inside the gap: after the tick's view reads the
	// boot records, before the reporter reads the journal.
	var once sync.Once
	cfg.boots = func() map[string]bootInfo {
		once.Do(func() { journal(t, e.stateDir, "brig-a", e.deployment) })
		return map[string]bootInfo{"brig-a": {BootedAt: testBoot}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	ok := waitFor(t, func() bool {
		_, evs, _ := room.snapshot()
		for _, ev := range evs {
			if ev.Sandbox == "brig-a" && ev.Kind == controlroom.KindRunStarted {
				return true
			}
		}
		return false
	})
	cancel()
	<-done
	if !ok {
		_, evs, _ := room.snapshot()
		t.Fatalf("no run_started event for brig-a arrived: %+v", evs)
	}
}

// A 403 reporting_not_granted writes the stop marker and ends the agent.
func TestAgentStopsAndMarksOnARefusal(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	room.status = http.StatusForbidden
	room.body = `{"code":"reporting_not_granted"}`
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)

	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	// A clock that moves in real time from the lease's own day, so the heartbeat
	// fires and the kept lease, issued for an hour at testNow, is not expired:
	// the gate stops an agent whose lease has.
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	cfg.Heartbeat = time.Millisecond // beat at once while the sandbox is live
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not stop after a refusal")
	}
	if _, stopped := hostlease.ReadStopMarker(e.stateDir, e.deployment); !stopped {
		t.Fatal("no stop marker was written after the refusal")
	}
}

// A redirect is not followed: the key never reaches the host a redirect points
// at.
func TestAgentDoesNotFollowARedirect(t *testing.T) {
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a request followed the redirect to %s", r.URL.Path)
	}))
	defer away.Close()
	var mu sync.Mutex
	asked := 0
	redirect := http.RedirectHandler(away.URL, http.StatusTemporaryRedirect)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked++
		mu.Unlock()
		redirect.ServeHTTP(w, r)
	}))
	defer srv.Close()

	// The host is enrolled with the redirecting server, so the agent's
	// requests reach it and its answer is the redirect.
	e := newEnvAt(t, srv.URL)
	journal(t, e.stateDir, "brig-a", e.deployment)
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	// Wait for the agent to have asked, so the test cannot pass on an agent
	// that never sent anything.
	ok := waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return asked > 0 })
	cancel()
	<-done
	if !ok {
		t.Fatal("the agent sent no request to the deployment")
	}
}

// With no sandbox live and nothing sent, the agent exits after the idle wait.
func TestAgentExitsWhenIdle(t *testing.T) {
	e, _, srv := startAgentRoom(t)
	defer srv.Close()

	cfg := e.config(srv, func() map[string]bool { return map[string]bool{} }) // nothing live
	// Real time from the lease's own day: with time.Now the kept lease is
	// expired and the gate stops the agent before the idle wait is reached.
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	cfg.IdleStop = 50 * time.Millisecond
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not exit while idle")
	}
	log, _ := os.ReadFile(hostlease.ReportFilesFor(e.stateDir, e.deployment).Log)
	if !strings.Contains(string(log), "no sandbox live and nothing unsent") {
		t.Fatalf("the agent exited, but not from the idle wait:\n%s", log)
	}
}

// brigRuntime is a runtime that lists brig's sandboxes as running, for tests
// that replace the kill.
type brigRuntime func() map[string]bool

func (b brigRuntime) List() ([]brigruntime.Instance, error) {
	var out []brigruntime.Instance
	for name := range b() {
		out = append(out, brigruntime.Instance{Name: name, State: "running"})
	}
	return out, nil
}

func (brigRuntime) Stop(string) error            { return nil }
func (brigRuntime) Running(string) (bool, error) { return false, nil }

// The agent log is opened by the rules every agent file follows: a link
// planted at its name is refused, and nothing is written to where it points.
// The log holds server text, so it must not land in another file.
func TestTheAgentLogRefusesALinkPlantedAtItsName(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "report.log")
	if err := os.Symlink(target, logPath); err != nil {
		t.Fatal(err)
	}
	logf, closeLog := openLog(logPath)
	logf("a line from the agent")
	closeLog()
	if b, _ := os.ReadFile(target); string(b) != "before\n" {
		t.Fatalf("the link's target was written: %q", b)
	}
}

// runAgent runs the agent of cfg until cond holds, then stops it.
func runAgent(t *testing.T, cfg Config, cond func() bool) bool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	ok := waitFor(t, cond)
	cancel()
	<-done
	return ok
}

// A lines_skipped notice names a sandbox, its log and how much of the log was
// skipped, so it goes through the same rule as the log's lines: an agent sends
// the notices of its own deployment's sandboxes alone. It finds the logs of
// another deployment's sandbox at its first start, and a run's baseline
// queues notices for every log it finds, with no deployment to ask.
func TestAnAgentSendsNoSkipNoticeOfAnotherDeploymentsSandbox(t *testing.T) {
	for _, baseline := range []bool{false, true} {
		t.Run(fmt.Sprintf("baseline %v", baseline), func(t *testing.T) {
			e, room, srv := startAgentRoom(t)
			defer srv.Close()
			// brig-c's log is read after brig-b's, so its notice arriving
			// means the agent has decided on brig-b's.
			journal(t, e.stateDir, "brig-c", e.deployment)
			journal(t, e.stateDir, "brig-b", "https://other.example.com")
			for _, name := range []string{"brig-b", "brig-c"} {
				line := "egress: refused the A query github.com. from 198.18.9.2\n"
				if err := os.WriteFile(filepath.Join(e.stateDir, "sandbox-"+name+".log"), []byte(line), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-b": true, "brig-c": true} })
			if baseline {
				if err := cfg.baseline(); err != nil {
					t.Fatal(err)
				}
			}
			ok := runAgent(t, cfg, func() bool {
				_, evs, _ := room.snapshot()
				for _, ev := range evs {
					if ev.Kind == controlroom.KindLinesSkipped && ev.File == "sandbox-brig-c.log" {
						return true
					}
				}
				return false
			})
			_, evs, _ := room.snapshot()
			if !ok {
				t.Fatalf("no notice for this deployment's sandbox arrived: %+v", evs)
			}

			for _, ev := range evs {
				if ev.Sandbox == "brig-b" || strings.Contains(ev.File, "brig-b") {
					t.Errorf("sent %+v, of another deployment's sandbox", ev)
				}
			}
		})
	}
}

// A runtime that hashes a sandbox name too long for a socket path names the
// gateway log by the hash. The agent reads that log as the sandbox's, so its
// refusals reach the deployment that owns the sandbox and no other.
func TestAHashedGatewayLogIsReportedForItsSandbox(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	defer srv.Close()
	// Short enough for the socket path of a hashed name: t.TempDir carries
	// the test's name, which overflows it on macOS.
	gw, err := os.MkdirTemp("", "gw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(gw) })
	t.Setenv("BRIG_GATEWAY_DIR", gw)
	long := "brig-" + strings.Repeat("a", 100)
	path, err := brigruntime.IsolatedGatewayLogPath(long)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) == "sandbox-"+long+".log" {
		t.Fatalf("the runtime did not hash %s into its log name: %s", long, path)
	}
	other := "brig-" + strings.Repeat("b", 100)
	otherPath, err := brigruntime.IsolatedGatewayLogPath(other)
	if err != nil {
		t.Fatal(err)
	}
	journal(t, e.stateDir, long, e.deployment)
	journal(t, e.stateDir, other, "https://other.example.com")
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{long: true, other: true} })
	cfg.GatewayDir = func() (string, error) { return gw, nil }
	// As a run does, so the logs written after it are read whole.
	if err := cfg.baseline(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, otherPath} {
		if err := os.WriteFile(p, []byte("egress: refused the A query github.com. from 198.18.9.2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ok := runAgent(t, cfg, func() bool {
		_, evs, _ := room.snapshot()
		for _, ev := range evs {
			if ev.Kind == controlroom.KindEgressDNS {
				return true
			}
		}
		return false
	})
	_, evs, _ := room.snapshot()
	if !ok {
		t.Fatalf("the refusal in the hashed log of this deployment's sandbox did not arrive: %+v", evs)
	}
	for _, ev := range evs {
		if ev.Kind == controlroom.KindEgressDNS && (ev.Sandbox != long || ev.File != filepath.Base(path)) {
			t.Errorf("sent %+v, want only the refusal of %s from %s", ev, long, filepath.Base(path))
		}
	}
}

// An agent refused after brig login enrolled the host again was refused for the
// key it started with. It exits without the stop marker, so the next run starts
// an agent with the new key; with the marker the host stayed silent until the
// next login.
func TestAnAgentRefusedAfterAReEnrollmentWritesNoStopMarker(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	room.status = http.StatusUnauthorized
	room.body = `{"errors":"Invalid API key"}`
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)

	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	cfg.Heartbeat = 300 * time.Millisecond
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	waitUntilReporting(t, e, done)
	e.rec.HostKey = "a-key-from-a-later-login"
	e.save(t)
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not stop after the refusal")
	}
	if _, stopped := hostlease.ReadStopMarker(e.stateDir, e.deployment); stopped {
		t.Fatal("a stop marker was written for a refusal of the replaced key")
	}
}

// An agent sees the stop marker within about a second, not only at its next
// tick. brig login waits a few seconds for a running agent before it clears
// the marker; an agent that looked only each tick outlived the login and kept
// reporting with the key the login replaced.
func TestTheAgentSeesTheStopMarkerBetweenTicks(t *testing.T) {
	e, _, srv := startAgentRoom(t)
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)

	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	cfg.ReportInterval = time.Hour
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	waitUntilReporting(t, e, done)
	if err := hostlease.WriteStopMarker(e.stateDir, e.deployment, "enrolled again", testNow); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent did not see the stop marker before its next tick")
	}
}

// waitUntilReporting waits for the agent's log to say it is reporting, which
// it writes after it holds the lock and has read the host record.
//
// It reads the log rather than probing with hostlease.LockHeld. The probe takes
// the agent's lock for a moment, and an agent whose TryLock lands in that
// moment exits at once without a log line (#807).
func waitUntilReporting(t *testing.T, e *env, done <-chan struct{}) {
	t.Helper()
	path := hostlease.ReportFilesFor(e.stateDir, e.deployment).Log
	deadline := time.After(10 * time.Second)
	for {
		log, _ := os.ReadFile(path)
		if strings.Contains(string(log), "reporting this host's sandboxes") {
			return
		}
		select {
		case <-done:
			log, _ = os.ReadFile(path)
			t.Fatalf("the agent exited before it started reporting:\n%s", log)
		case <-deadline:
			t.Fatalf("the agent did not start reporting in 10s:\n%s", log)
		case <-time.After(time.Millisecond):
		}
	}
}

// failAfter returns an OpenStore over e's store that fails as a remote store
// that is down does once *down is set.
func failAfter(e *env, down *atomic.Bool) func(context.Context) (hostlease.Store, error) {
	return func(context.Context) (hostlease.Store, error) {
		if down.Load() {
			return nil, errors.New("BRIG_SECRET_STORE=gcp-secret-manager: Secret Manager answered 503 UNAVAILABLE")
		}
		return e.store, nil
	}
}

// A store that fails while the agent runs says nothing about the record. The
// gate's recheck goes on with the record the agent holds, and says what
// failed: before, one 503 stopped the agent and reverted its relaxations.
func TestTheAgentGoesOnWhenTheStoreFailsAtARecheck(t *testing.T) {
	e, _, srv := startAgentRoom(t)
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)

	var down atomic.Bool
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	cfg.OpenStore = failAfter(e, &down)
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	cfg.GateEvery = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	waitUntilReporting(t, e, done)
	down.Store(true)
	path := hostlease.ReportFilesFor(e.stateDir, e.deployment).Log
	deadline := time.After(10 * time.Second)
	for {
		log, _ := os.ReadFile(path)
		if strings.Contains(string(log), "could not be read from brig's secret store") &&
			strings.Contains(string(log), "503") {
			break
		}
		select {
		case <-done:
			t.Fatalf("the agent stopped on a store that failed:\n%s", log)
		case <-deadline:
			t.Fatalf("the agent did not say the store failed:\n%s", log)
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case <-done:
		log, _ := os.ReadFile(path)
		t.Fatalf("the agent stopped on a store that failed:\n%s", log)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	<-done
	if _, stopped := hostlease.ReadStopMarker(e.stateDir, e.deployment); stopped {
		t.Error("a stop marker was written on a store that failed")
	}
}

// A refusal while the store fails cannot be told from a refusal of a key a
// login replaced, so the agent exits without the stop marker, as it does for
// a re-enrollment: with it, the host stayed silent until the next login.
func TestAnAgentRefusedWhileTheStoreFailsWritesNoStopMarker(t *testing.T) {
	e, room, srv := startAgentRoom(t)
	room.status = http.StatusUnauthorized
	room.body = `{"errors":"Invalid API key"}`
	defer srv.Close()
	journal(t, e.stateDir, "brig-a", e.deployment)

	var down atomic.Bool
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
	cfg.OpenStore = failAfter(e, &down)
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	cfg.Heartbeat = 300 * time.Millisecond
	done := make(chan struct{})
	go func() { cfg.run(context.Background()); close(done) }()
	waitUntilReporting(t, e, done)
	down.Store(true)
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not stop after the refusal")
	}
	if reason, stopped := hostlease.ReadStopMarker(e.stateDir, e.deployment); stopped {
		t.Fatalf("the stop marker %q was written while the store failed", reason)
	}
	log, _ := os.ReadFile(hostlease.ReportFilesFor(e.stateDir, e.deployment).Log)
	if !strings.Contains(string(log), "without the stop marker") || !strings.Contains(string(log), "503") {
		t.Errorf("the log does not say why no marker was written:\n%s", log)
	}
}
