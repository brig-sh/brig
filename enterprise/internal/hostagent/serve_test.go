// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// managedRoom is a deployment that leases a managed host at the agent lease
// route and takes the reporting routes through a fakeRoom. The lease it
// signs runs for lifetime from the clock's now and grants caps, or report,
// contain and manage with none set; with status set it answers status and
// body instead, and with hang set it answers nothing until the agent gives up
// on the request. behind is how far its clock is behind the host's.
type managedRoom struct {
	t        *testing.T
	e        *env
	room     *fakeRoom
	clock    *clock
	lifetime time.Duration
	behind   time.Duration

	mu     sync.Mutex
	status int
	body   string
	hang   bool
	caps   []string
	asked  []time.Time
}

func (m *managedRoom) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != hostlease.ManagedLeasePath {
		m.room.handler().ServeHTTP(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock.now()
	m.asked = append(m.asked, now)
	if len(body) != 0 {
		m.t.Errorf("the lease request carried a body: %q", body)
	}
	if got := r.Header.Get("X-API-Key"); got != testHostKey {
		m.t.Errorf("the lease request carried %q, not the host key", got)
	}
	if m.hang {
		m.mu.Unlock()
		<-r.Context().Done()
		m.mu.Lock()
		return
	}
	if m.status != 0 {
		w.WriteHeader(m.status)
		_, _ = io.WriteString(w, m.body)
		return
	}
	issued := now.Add(-m.behind)
	stmt := managedStatement(m.t, m.e, issued, issued.Add(m.lifetime), m.caps...)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"statement": base64.StdEncoding.EncodeToString(stmt),
		"signature": base64.StdEncoding.EncodeToString(m.e.signer.Sign(stmt)),
		"key_id":    m.e.rec.SigningKeyID,
	})
}

func (m *managedRoom) answer(status int, body string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status, m.body = status, body
}

func (m *managedRoom) grant(caps ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.caps = caps
}

func (m *managedRoom) requests() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.asked)
}

// managedStatement is a managed lease for e's host that grants report,
// contain and manage, or caps when given, from issued to expires.
func managedStatement(t *testing.T, e *env, issued, expires time.Time, caps ...string) []byte {
	t.Helper()
	if len(caps) == 0 {
		caps = []string{"report", "contain", "manage"}
	}
	b, err := json.Marshal(map[string]any{
		"type": hostlease.ManagedLeaseType, "account": "a", "connector": e.rec.ConnectorID,
		"host": e.rec.Host, "machine_id": e.rec.MachineID,
		"issued_at": issued.Format(time.RFC3339), "expires_at": expires.Format(time.RFC3339),
		"capabilities": caps, "policy": nil, "policies": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// clock is a fake clock the test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// syncBuffer is a buffer the agent writes and the test reads at once.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// serveEnv is a managed host enrolled with a managedRoom, and a Config for
// brig host serve over both, on a fake clock at testNow, with no sandbox
// live. The laptop lease newEnv keeps is forgotten: a managed host has none.
type serveEnv struct {
	*env
	srv   *httptest.Server
	mr    *managedRoom
	clock *clock
	cfg   Config
	out   *syncBuffer
}

func newServeEnv(t *testing.T) *serveEnv {
	t.Helper()
	s := &serveEnv{clock: &clock{t: testNow}, out: &syncBuffer{}}
	s.mr = &managedRoom{t: t, clock: s.clock, lifetime: time.Hour}
	s.srv = httptest.NewServer(s.mr)
	t.Cleanup(s.srv.Close)
	s.env = newEnvAt(t, s.srv.URL)
	if err := s.leases.Forget(s.deployment); err != nil {
		t.Fatal(err)
	}
	// A managed record does not replace a laptop's.
	_ = s.store.Delete(s.deployment)
	s.rec.Managed, s.rec.Contain = true, hostlease.ContainAccepted
	s.save(t)
	s.mr.e, s.mr.room = s.env, s.env.room(t)
	s.cfg = s.config(s.srv, func() map[string]bool { return map[string]bool{} })
	s.cfg.Now = s.clock.now
	s.cfg.LeaseDeps = hostlease.Deps{HTTP: s.srv.Client()}
	s.cfg.serve, s.cfg.out = true, s.out
	return s
}

// agentRun is one agent running: done is closed when it ended, and err is
// then what it returned.
type agentRun struct {
	done chan struct{}
	err  error
}

// start runs the agent until it ends, and returns it and the cancel that
// stands for SIGTERM.
func (s *serveEnv) start(t *testing.T) (*agentRun, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	a := &agentRun{done: make(chan struct{})}
	cfg := s.cfg
	go func() { a.err = cfg.run(ctx); close(a.done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-a.done:
		case <-time.After(15 * time.Second):
			t.Error("the agent did not stop")
		}
	})
	return a, cancel
}

// ended waits for the agent to end and returns its error.
func ended(t *testing.T, a *agentRun) error {
	t.Helper()
	select {
	case <-a.done:
		return a.err
	case <-time.After(15 * time.Second):
		t.Fatal("the agent did not end")
		return nil
	}
}

// running reports whether the agent has not ended.
func (a *agentRun) running() bool {
	select {
	case <-a.done:
		return false
	default:
		return true
	}
}

func (s *serveEnv) logged(line string) bool { return strings.Contains(s.out.String(), line) }

func (s *serveEnv) count(line string) int { return strings.Count(s.out.String(), line) }

func (s *serveEnv) heartbeats() int {
	paths, _, _ := s.mr.room.snapshot()
	n := 0
	for _, p := range paths {
		if p == controlroom.Base+"/agent/events" {
			n++
		}
	}
	return n
}

// With no sandbox live, the managed agent outlives the idle wait many times
// over and goes on sending a heartbeat.
func TestServeNeverExitsIdleAndBeatsWhileIdle(t *testing.T) {
	s := newServeEnv(t)
	s.cfg.IdleStop, s.cfg.Heartbeat = time.Millisecond, 30*time.Second
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	for i := 0; i < 4; i++ {
		before := s.heartbeats()
		s.clock.add(31 * time.Second)
		if !waitFor(t, func() bool { return s.heartbeats() > before }) {
			t.Fatalf("no heartbeat while idle, beat %d:\n%s", i, s.out)
		}
	}
	if !done.running() {
		t.Fatalf("the agent ended while idle: %v\n%s", done.err, s.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatalf("the agent ended on cancel with %v", err)
	}
	if s.logged("no sandbox live and nothing unsent") {
		t.Errorf("the idle exit was taken:\n%s", s.out)
	}
}

// The lease is renewed at half its lifetime with the host key, and not
// before, with no sandbox live and no sign-in; a restart uses the kept one.
func TestServeRenewsAtHalfLife(t *testing.T) {
	s := newServeEnv(t)
	s.cfg.Token = func(string) hostlease.TokenResult {
		t.Error("the managed agent read a sign-in")
		return hostlease.TokenResult{}
	}
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.mr.requests() == 1 && s.logged("the gate is open") }) {
		t.Fatalf("no lease was taken at start:\n%s", s.out)
	}
	s.clock.add(29 * time.Minute)
	time.Sleep(50 * time.Millisecond)
	if n := s.mr.requests(); n != 1 {
		t.Fatalf("%d lease requests before half life, want 1", n)
	}
	s.clock.add(time.Minute)
	if !waitFor(t, func() bool { return s.count("renewed the managed lease") == 2 }) {
		t.Fatalf("no renewal at half life:\n%s", s.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}

	// The agent that starts again finds the lease the last one kept, and asks
	// nothing while the server is down.
	s.mr.answer(http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`)
	s.out = &syncBuffer{}
	s.cfg.out = s.out
	done, cancel = s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the kept lease did not open the gate:\n%s", s.out)
	}
	time.Sleep(50 * time.Millisecond)
	if n := s.mr.requests(); n != 2 {
		t.Errorf("%d lease requests, want 2: the kept lease was not used", n)
	}
	cancel()
	_ = ended(t, done)
}

// Half the lifetime counts from when the host received the lease, so a host
// whose clock is ahead of the server's does not find each fresh lease past its
// half life and ask again on every tick. With an hour's lease and the clock 40
// minutes ahead, the lease expires on the host's clock after 20 minutes, before
// that half life, and the agent asks then: an expired lease opens no gate.
func TestServeRenewsFromTheReceiptWhenTheHostClockIsAhead(t *testing.T) {
	for _, c := range []struct {
		ahead, renew time.Duration
	}{
		{20 * time.Minute, 30 * time.Minute},
		{40 * time.Minute, 20 * time.Minute},
	} {
		t.Run(c.ahead.String(), func(t *testing.T) {
			s := newServeEnv(t)
			s.mr.behind = c.ahead
			s.start(t)
			// Two rounds: a renewed lease is counted from its own receipt.
			for want := 1; want <= 2; want++ {
				if !waitFor(t, func() bool { return s.count("renewed the managed lease") == want }) {
					t.Fatalf("lease %d was not taken:\n%s", want, s.out)
				}
				s.clock.add(c.renew - time.Minute)
				// Many ticks pass in this time, and none of them asks.
				time.Sleep(50 * time.Millisecond)
				if n := s.mr.requests(); n != want {
					t.Fatalf("%d lease requests a minute before the renewal is due, want %d", n, want)
				}
				s.clock.add(time.Minute)
			}
			if !waitFor(t, func() bool { return s.mr.requests() == 3 }) {
				t.Fatalf("%d lease requests, want 3:\n%s", s.mr.requests(), s.out)
			}
			if s.logged("the gate is closed") {
				t.Errorf("the gate closed between two leases:\n%s", s.out)
			}
		})
	}
}

// A lease an earlier agent kept has no time of receipt, so the agent that
// starts with it renews it at half its lifetime from when it was issued.
func TestServeRenewsAKeptLeaseFromItsIssue(t *testing.T) {
	s := newServeEnv(t)
	a, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.logged("renewed the managed lease") }) {
		t.Fatalf("no lease was taken at start:\n%s", s.out)
	}
	cancel()
	if err := ended(t, a); err != nil {
		t.Fatal(err)
	}
	s.clock.add(20 * time.Minute)
	_, reqs := s.startNext(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the kept lease did not open the gate:\n%s", s.out)
	}
	s.clock.add(9 * time.Minute)
	time.Sleep(50 * time.Millisecond)
	if n := reqs.leases.Load(); n != 0 {
		t.Errorf("%d lease requests 29 minutes after the issue, want 0", n)
	}
	s.clock.add(time.Minute)
	if !waitFor(t, func() bool { return reqs.leases.Load() == 1 }) {
		t.Errorf("%d lease requests 30 minutes after the issue, want 1:\n%s", reqs.leases.Load(), s.out)
	}
}

// A 401 that refuses the key or a host_revoked marks the record revoked and
// ends the agent for good; a 403 forbidden ends it for good and marks nothing.
func TestServeStopsForGoodOnARefusal(t *testing.T) {
	for _, c := range []struct {
		name    string
		status  int
		body    string
		revoked bool
	}{
		{"key revoked", http.StatusUnauthorized, `{"success":false,"errors":"Invalid API key"}`, true},
		{"host revoked", http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"admin"}}`, true},
		{"not managed", http.StatusForbidden, `{"error":{"code":"forbidden"}}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newServeEnv(t)
			s.mr.answer(c.status, c.body)
			done, _ := s.start(t)
			err := ended(t, done)
			if !errors.Is(err, ErrNoRestart) {
				t.Fatalf("err = %v, want one no restart fixes\n%s", err, s.out)
			}
			rec, lerr := s.store.Load(s.deployment)
			if lerr != nil || rec.Revoked != c.revoked {
				t.Errorf("revoked = %v (%v), want %v", rec.Revoked, lerr, c.revoked)
			}
			if c.revoked && rec.HostKey != "" {
				t.Error("the revoked record kept its host key")
			}
			if n := s.heartbeats(); n != 0 {
				t.Errorf("%d heartbeats were sent with no lease", n)
			}
		})
	}
}

// A host_revoked whose reason is contained or key_off ends the agent with an
// error no restart fixes, which brig host serve exits 78 for, but leaves the
// record unmarked: neither says that the host is revoked, an administrator can
// release a contained one, and the agent started then must find its record.
func TestServeStopsButKeepsTheRecordWhenContainedOrKeyOff(t *testing.T) {
	for _, c := range []struct {
		reason string
		want   error
	}{
		{"contained", hostlease.ErrContained},
		{"key_off", hostlease.ErrKeyOff},
	} {
		t.Run(c.reason, func(t *testing.T) {
			s := newServeEnv(t)
			s.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"`+c.reason+`"}}`)
			done, _ := s.start(t)
			err := ended(t, done)
			if !errors.Is(err, ErrNoRestart) || !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v that no restart fixes\n%s", err, c.want, s.out)
			}
			if errors.Is(err, hostlease.ErrRevoked) {
				t.Errorf("err = %v reads as a revocation", err)
			}
			rec, lerr := s.store.Load(s.deployment)
			if lerr != nil {
				t.Fatalf("the record is gone: %v", lerr)
			}
			if rec.Revoked || !rec.RevokedAt.IsZero() {
				t.Errorf("the record was marked revoked: %+v", rec)
			}
			if rec.HostKey != testHostKey {
				t.Error("the record lost its host key")
			}
			if s.logged("revoked this host's enrollment") {
				t.Errorf("the log says the host was revoked:\n%s", s.out)
			}
			if n := s.heartbeats(); n != 0 {
				t.Errorf("%d heartbeats were sent with no lease", n)
			}
		})
	}
}

// A refused heartbeat makes the next step ask the lease route at once, though
// the held lease is far from half its lifetime: the route says whether the
// refusal is for good.
func TestServeAsksForALeaseAtOnceOnARefusedHeartbeat(t *testing.T) {
	s := newServeEnv(t)
	s.cfg.Heartbeat = 30 * time.Second
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.mr.requests() == 1 && s.logged("the gate is open") }) {
		t.Fatalf("no lease was taken at start:\n%s", s.out)
	}
	s.mr.room.mu.Lock()
	s.mr.room.status, s.mr.room.body = http.StatusForbidden, `{"error":{"code":"forbidden"}}`
	s.mr.room.mu.Unlock()
	// A minute into an hour's lease: no renewal is due for half an hour.
	s.clock.add(31 * time.Second)
	if !waitFor(t, func() bool { return s.logged("the deployment refused a heartbeat") }) {
		t.Fatalf("the heartbeat was not refused:\n%s", s.out)
	}
	if !waitFor(t, func() bool { return s.mr.requests() == 2 }) {
		t.Fatalf("lease requests = %d after a refused heartbeat, want 2\n%s", s.mr.requests(), s.out)
	}
	if !done.running() {
		t.Fatalf("the agent ended: %v\n%s", done.err, s.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
}

// refuseBeats makes the reporting routes answer status, or accept again with 0.
func (s *serveEnv) refuseBeats(status int) {
	s.mr.room.mu.Lock()
	defer s.mr.room.mu.Unlock()
	s.mr.room.status, s.mr.room.body = status, `{"error":{"code":"forbidden"}}`
}

// nextBeat moves the clock past one heartbeat and waits until it was sent and
// the agent has gone on to later ticks, which take any lease request it led to.
func (s *serveEnv) nextBeat(t *testing.T) {
	t.Helper()
	before := s.heartbeats()
	s.clock.add(31 * time.Second)
	if !waitFor(t, func() bool { return s.heartbeats() > before }) {
		t.Fatalf("no heartbeat was sent:\n%s", s.out)
	}
	time.Sleep(100 * time.Millisecond)
}

// Heartbeats that go on being refused lead to one immediate lease request and
// one log line, not one of each per beat, and an outage between them does not
// start the row again. A refusal after an accepted heartbeat does.
func TestServeAsksOnceForARowOfRefusedHeartbeats(t *testing.T) {
	s := newServeEnv(t)
	s.cfg.Heartbeat = 30 * time.Second
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.mr.requests() == 1 && s.logged("the gate is open") }) {
		t.Fatalf("no lease was taken at start:\n%s", s.out)
	}
	check := func(when string, requests, lines int) {
		t.Helper()
		if n := s.mr.requests(); n != requests {
			t.Errorf("%s: %d lease requests, want %d\n%s", when, n, requests, s.out)
		}
		if n := s.count("the deployment refused a heartbeat"); n != lines {
			t.Errorf("%s: the refusal was logged %d times, want %d\n%s", when, n, lines, s.out)
		}
	}
	s.refuseBeats(http.StatusUnauthorized)
	for range 3 {
		s.nextBeat(t)
	}
	check("after three refusals", 2, 1)
	s.refuseBeats(http.StatusBadGateway)
	s.nextBeat(t)
	s.refuseBeats(http.StatusUnauthorized)
	s.nextBeat(t)
	check("after an outage between refusals", 2, 1)
	s.refuseBeats(0)
	s.nextBeat(t)
	s.refuseBeats(http.StatusUnauthorized)
	s.nextBeat(t)
	check("after an accepted heartbeat", 3, 2)
	if !a.running() {
		t.Errorf("the agent ended: %v", a.err)
	}
}

// While heartbeats go on being refused and the lease route fails, the request
// the first refusal led to is asked again on the back-off: neither at each
// heartbeat nor only at the held lease's half life.
func TestServeBacksOffWhenTheLeaseAfterARefusedHeartbeatFails(t *testing.T) {
	s := newServeEnv(t)
	s.cfg.Heartbeat = 30 * time.Second
	a, _ := s.start(t)
	if !waitFor(t, func() bool { return s.mr.requests() == 1 && s.logged("the gate is open") }) {
		t.Fatalf("no lease was taken at start:\n%s", s.out)
	}
	s.refuseBeats(http.StatusUnauthorized)
	s.mr.answer(http.StatusServiceUnavailable, `{"error":{"code":"signing_unavailable"}}`)
	// One beat every 31 s. The back-off is 30 s, then 1, 2 and 4 min, so the
	// requests follow beats 1, 2, 4 and 8.
	for beat, want := range []int{2, 3, 3, 4, 4, 4, 4, 5} {
		s.nextBeat(t)
		if n := s.mr.requests(); n != want {
			t.Fatalf("%d lease requests after refused beat %d, want %d\n%s", n, beat+1, want, s.out)
		}
	}
	if !a.running() {
		t.Errorf("the agent ended: %v", a.err)
	}
}

// A managed host takes no commands in this change: even with a laptop lease
// left on disk that grants contain, and contain accepted on the record, the
// agent never polls the command route.
func TestServeTakesNoCommands(t *testing.T) {
	s := newServeEnv(t)
	s.grantLease(t, []string{hostlease.CapabilityReport, hostlease.CapabilityContain})
	s.cfg.Heartbeat = 30 * time.Second
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	// A commander polls once the first report is sent; let a heartbeat and
	// many ticks go by.
	before := s.heartbeats()
	s.clock.add(31 * time.Second)
	if !waitFor(t, func() bool { return s.heartbeats() > before }) {
		t.Fatalf("no heartbeat:\n%s", s.out)
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	s.mr.room.mu.Lock()
	polls := s.mr.room.polls
	s.mr.room.mu.Unlock()
	if polls != 0 {
		t.Errorf("the managed agent polled for commands %d times", polls)
	}
	if s.logged("taking containment commands") {
		t.Errorf("the managed agent started the command loop:\n%s", s.out)
	}
}

// A signal that ends a lease request in flight ends the agent cleanly, and
// logs no gate state for the request it cut off.
func TestServeLogsNoGateStateForARequestItsStopEnded(t *testing.T) {
	s := newServeEnv(t)
	s.mr.mu.Lock()
	s.mr.hang = true
	s.mr.mu.Unlock()
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.mr.requests() == 1 }) {
		t.Fatal("no lease was asked for")
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatalf("err = %v, want nil on a signal", err)
	}
	if s.logged("the gate is closed") || s.logged("context canceled") {
		t.Errorf("the stop was logged as a gate state:\n%s", s.out)
	}
	if !s.logged("leaving the sandboxes running") {
		t.Errorf("the log does not say why it stopped:\n%s", s.out)
	}
}

// A 409 host_not_leasable is no exit: the agent keeps running with the gate
// closed, asks again on the back-off, and logs the state once.
func TestServeKeepsAskingWhileNotLeasable(t *testing.T) {
	s := newServeEnv(t)
	s.mr.answer(http.StatusConflict, `{"error":{"code":"host_not_leasable"}}`)
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.mr.requests() == 1 }) {
		t.Fatal("no lease was asked for")
	}
	for want := 2; want <= 4; want++ {
		s.clock.add(renewRetryMax)
		if !waitFor(t, func() bool { return s.mr.requests() == want }) {
			t.Fatalf("lease requests = %d, want %d\n%s", s.mr.requests(), want, s.out)
		}
	}
	if !done.running() {
		t.Fatalf("the agent ended on a 409: %v", done.err)
	}
	if n := s.count("the gate is closed"); n != 1 {
		t.Errorf("the closed gate was logged %d times, want once:\n%s", n, s.out)
	}
	if n := s.heartbeats(); n != 0 {
		t.Errorf("%d heartbeats were sent with the gate closed", n)
	}
	// An administrator fixes it: the next ask opens the gate.
	s.mr.answer(0, "")
	s.clock.add(renewRetryMax)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
}

// A lease that expires while renewal fails closes the gate, with nothing
// reported; a renewal that then succeeds opens it again.
func TestServeClosesTheGateOnAnExpiredLeaseAndReopens(t *testing.T) {
	s := newServeEnv(t)
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the gate did not open:\n%s", s.out)
	}
	s.mr.answer(http.StatusBadGateway, "")
	s.clock.add(31 * time.Minute)
	if !waitFor(t, func() bool { return s.logged("the managed lease could not be renewed") }) {
		t.Fatalf("the failed renewal was not logged:\n%s", s.out)
	}
	s.clock.add(30 * time.Minute)
	if !waitFor(t, func() bool { return s.logged("the gate is closed") }) {
		t.Fatalf("the gate did not close at expiry:\n%s", s.out)
	}
	time.Sleep(20 * time.Millisecond)
	paths, _, _ := s.mr.room.snapshot()
	sent := len(paths)
	s.clock.add(time.Minute)
	time.Sleep(50 * time.Millisecond)
	if paths, _, _ := s.mr.room.snapshot(); len(paths) != sent {
		t.Errorf("the agent reported with the gate closed: %v", paths[sent:])
	}
	s.mr.answer(0, "")
	s.clock.add(renewRetryMax)
	if !waitFor(t, func() bool { return s.count("the gate is open") == 2 }) {
		t.Fatalf("the gate did not open again:\n%s", s.out)
	}
	if !done.running() {
		t.Fatalf("the agent ended: %v", done.err)
	}
	cancel()
	_ = ended(t, done)
}

// A laptop's record, or none, is no managed host: the agent ends for good,
// says brig host report is the laptop agent, and sends nothing.
func TestServeRefusesARecordItDoesNotServe(t *testing.T) {
	t.Run("laptop", func(t *testing.T) {
		e, room, srv := startAgentRoom(t)
		defer srv.Close()
		out := &syncBuffer{}
		cfg := e.config(srv, func() map[string]bool { return map[string]bool{} })
		cfg.serve, cfg.out = true, out
		err := cfg.run(context.Background())
		if !errors.Is(err, ErrNoRestart) || !strings.Contains(err.Error(), "brig host report") {
			t.Fatalf("err = %v", err)
		}
		if paths, _, _ := room.snapshot(); len(paths) != 0 {
			t.Errorf("the agent sent %v", paths)
		}
	})
	t.Run("missing", func(t *testing.T) {
		s := newServeEnv(t)
		_ = s.store.Delete(s.deployment)
		err := s.cfg.run(context.Background())
		if !errors.Is(err, ErrNoRestart) || s.mr.requests() != 0 {
			t.Fatalf("err = %v, %d lease requests", err, s.mr.requests())
		}
	})
	t.Run("revoked", func(t *testing.T) {
		s := newServeEnv(t)
		s.rec.Revoked = true
		s.save(t)
		if err := s.cfg.run(context.Background()); !errors.Is(err, ErrNoRestart) {
			t.Fatalf("err = %v", err)
		}
	})
}

// brig host report and brig host serve take one lock: a second agent ends
// with an error a restart may fix, as the first may have stopped by then.
func TestServeDoesNotRunBesideAnotherAgent(t *testing.T) {
	s := newServeEnv(t)
	unlock, ok, err := hostlease.TryLock(s.stateDir, s.deployment)
	if err != nil || !ok {
		t.Fatalf("lock: %v %v", ok, err)
	}
	defer unlock()
	err = s.cfg.run(context.Background())
	if err == nil || errors.Is(err, ErrNoRestart) || !strings.Contains(err.Error(), "already runs") {
		t.Fatalf("err = %v", err)
	}
	if s.mr.requests() != 0 {
		t.Error("the second agent asked for a lease")
	}
}

// SIGTERM ends the agent with no error and stops no sandbox.
func TestServeExitsCleanlyOnSIGTERM(t *testing.T) {
	s := newServeEnv(t)
	live := func() map[string]bool { return map[string]bool{"brig-a": true} }
	cfg := s.config(s.srv, live)
	cfg.Now, cfg.LeaseDeps = s.cfg.Now, s.cfg.LeaseDeps
	var killed bool
	var mu sync.Mutex
	cfg.contain.kill = func(string) readBack { mu.Lock(); killed = true; mu.Unlock(); return readBack{} }
	done := &agentRun{done: make(chan struct{})}
	go func() { done.err = cfg.serveUntilSignal(s.out); close(done.done) }()
	if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
		t.Fatalf("the agent did not start:\n%s", s.out)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := ended(t, done); err != nil {
		t.Fatalf("err = %v, want nil on SIGTERM", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if killed {
		t.Error("a sandbox was stopped on SIGTERM")
	}
	if !s.logged("leaving the sandboxes running") {
		t.Errorf("the log does not say why it stopped:\n%s", s.out)
	}
}
