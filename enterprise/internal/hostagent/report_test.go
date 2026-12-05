// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	status    int    // if set, the status to answer events with
	body      string // the body to answer events with
	conflict  bool   // answer the first events post with a head mismatch
	did409    bool

	// The command routes. Each poll is answered with the next of commands, or
	// with pollStatus and pollBody when set; polls counts them.
	commands   [][]controlroom.Command
	pollStatus int
	pollBody   string
	polls      int
	// results are the result payloads by command id, in arrival order, and
	// chain is every verified statement in arrival order, to check that a
	// result continues the batch chain.
	results []roomResult
	// resultStatus, when set, is the status every result is answered with.
	resultStatus int
	chain        [][]byte
}

// roomResult is one result the fake deployment took.
type roomResult struct {
	id      string
	payload commandResult
}

func (f *fakeRoom) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.URL.Path)
		if r.URL.Path == controlroom.Base+"/agent/commands/poll" {
			f.poll(w, r)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != hoststmt.ContentType {
			f.t.Errorf("%s content type = %q, want a signed batch", r.URL.Path, ct)
		}
		body, _ := io.ReadAll(r.Body)
		stmt, route, payload, err := openBatch(body, f.pub, f.expect)
		if err != nil {
			f.t.Errorf("%s is not a signed batch that verifies: %v", r.URL.Path, err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.chain = append(f.chain, stmt)
		if id, ok := commandResultID(r.URL.Path); ok {
			if route != string(hoststmt.RouteResult) {
				f.t.Errorf("a result went on route %q", route)
			}
			var res commandResult
			if err := json.Unmarshal(payload, &res); err != nil {
				f.t.Errorf("a result payload does not parse: %v", err)
			}
			f.results = append(f.results, roomResult{id: id, payload: res})
			if f.resultStatus != 0 {
				w.WriteHeader(f.resultStatus)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_request","message":"rejected"}}`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
			return
		}
		switch r.URL.Path {
		case controlroom.Base + "/agent/sandboxes":
			f.sandboxes++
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
	if body, _ := io.ReadAll(r.Body); string(body) != `{"wait_s":25}` {
		f.t.Errorf("the poll body = %s", body)
	}
	if f.pollStatus != 0 {
		w.WriteHeader(f.pollStatus)
		_, _ = w.Write([]byte(f.pollBody))
		return
	}
	var next []controlroom.Command
	if len(f.commands) > 0 {
		next, f.commands = f.commands[0], f.commands[1:]
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"commands": append([]controlroom.Command{}, next...)})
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
	return Config{
		Deployment: e.deployment,
		StateDir:   func() (string, error) { return e.stateDir, nil },
		GatewayDir: func() (string, error) { return e.stateDir, nil },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return e.store, nil },
		MachineID:  func() (string, error) { return testMachine, nil },
		Getenv:     func(string) string { return "" },
		Now:        func() time.Time { return testNow },
		HTTPClient: srv.Client(),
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
