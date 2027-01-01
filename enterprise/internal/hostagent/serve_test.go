// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
// on the request.
type managedRoom struct {
	t        *testing.T
	e        *env
	room     *fakeRoom
	clock    *clock
	lifetime time.Duration

	mu     sync.Mutex
	behind time.Duration // how far the deployment's clock is behind the host's
	status int
	body   string
	hang   bool
	caps   []string
	asked  []time.Time
	// policies, when set, is the policies of the lease answering the nth
	// request, counted from 1; otherwise a lease carries none.
	policies func(n int) []any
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
	policies := []any{}
	if m.policies != nil {
		policies = m.policies(len(m.asked))
	}
	issued := now.UTC().Add(-m.behind)
	stmt := managedStatementWith(m.t, m.e, issued, issued.Add(m.lifetime), policies, m.caps...)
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
	return managedStatementWith(t, e, issued, expires, []any{}, caps...)
}

// managedStatementWith is managedStatement carrying policies.
func managedStatementWith(t *testing.T, e *env, issued, expires time.Time, policies []any, caps ...string) []byte {
	t.Helper()
	if len(caps) == 0 {
		caps = []string{"report", "contain", "manage"}
	}
	b, err := json.Marshal(map[string]any{
		"type": hostlease.ManagedLeaseType, "account": "a", "connector": e.rec.ConnectorID,
		"host": e.rec.Host, "machine_id": e.rec.MachineID,
		"issued_at": issued.Format(time.RFC3339), "expires_at": expires.Format(time.RFC3339),
		"capabilities": caps, "policy": nil, "policies": policies,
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
	// A managed host announces what it can load on every poll.
	s.mr.room.pollWant = managedPollBody
	s.cfg = s.config(s.srv, func() map[string]bool { return map[string]bool{} })
	s.cfg.Now = s.clock.now
	s.cfg.LeaseDeps = hostlease.Deps{HTTP: s.srv.Client()}
	s.cfg.serve, s.cfg.out = true, s.out
	// A runtime the managed agent serves.
	s.cfg.runtime = ofKind(s.cfg.runtime, "hull")
	// What is announced goes by the system: see hostFacts.servesTerminal.
	s.cfg.facts = func() factReaders { return fakeFactReaders("linux", "amd64", "", "") }
	// The profiles that are loaded are those of the test before.
	s.cfg.contain.nativeReady = func() bool { return false }
	return s
}

// managedPollBody is the body of every poll a managed host sends.
const managedPollBody = `{"wait_s":25,"capabilities":["sandbox_policy","terminal_v1"]}`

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

// The half life is midway between when the host received the lease and when the
// lease expires on the host's clock, so a host whose clock is ahead of the
// server's does not find each fresh lease past its half life and ask again on
// every tick. With an hour's lease and the clock 40 minutes ahead, the lease
// expires on the host's clock after 20 minutes, and the agent asks after 10.
func TestServeRenewsFromTheReceiptWhenTheHostClockIsAhead(t *testing.T) {
	for _, c := range []struct {
		ahead, renew time.Duration
	}{
		{20 * time.Minute, 20 * time.Minute},
		{40 * time.Minute, 10 * time.Minute},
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

// With the host's clock ahead by more than half the lifetime, the renewal is
// still asked for while the lease is held, so the gate is open before the
// request, while it is out and after it.
func TestManagedLeaserKeepsTheGateOpenThroughARenewalWhenTheHostClockIsAhead(t *testing.T) {
	s := newServeEnv(t)
	s.mr.behind = 40 * time.Minute
	var logs syncBuffer
	ml := s.cfg.resolved().managedLeaser(s.leases, func(f string, a ...any) { fmt.Fprintf(&logs, f+"\n", a...) })
	note := func() {
		ml.mu.Lock()
		defer ml.mu.Unlock()
		ml.note(s.clock.now())
	}
	var during []bool
	ml.deps.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		during = append(during, ml.usable(s.clock.now()))
		if len(during) > 1 {
			// The log would say here that the gate closed.
			note()
		}
		return s.srv.Client().Transport.RoundTrip(r)
	})}
	step := func(after time.Duration, want int) {
		t.Helper()
		s.clock.add(after)
		if err := ml.step(t.Context(), s.clock.now(), s.rec); err != nil {
			t.Fatal(err)
		}
		if n := s.mr.requests(); n != want {
			t.Fatalf("%d lease requests, want %d", n, want)
		}
		if !ml.usable(s.clock.now()) {
			t.Fatal("the gate is closed after the step")
		}
	}
	step(0, 1)
	received := s.clock.now()
	if due, expiry := ml.halfLife(), ml.kept.ExpiresAt; !due.Equal(received.Add(10*time.Minute)) || !due.Before(expiry) {
		t.Errorf("the renewal is due %s after the receipt and the lease expires %s after it, want 10m and 20m",
			due.Sub(received), expiry.Sub(received))
	}
	step(10*time.Minute-time.Second, 1)
	step(time.Second, 2)
	if len(during) != 2 || during[0] || !during[1] {
		t.Errorf("the gate was open during each request: %v, want false for the first lease and true for its renewal", during)
	}
	if strings.Contains(logs.String(), "the gate is closed") {
		t.Errorf("the gate closed in the renewal:\n%s", logs.String())
	}
}

// The monotonic clock stands still while the host sleeps, so the renewal is due
// by the wall clock alone. No test can suspend the host: this one checks that a
// receipt read from a clock with a monotonic reading leaves none in the time
// the renewal is due, as Before compares by the wall clock then.
func TestManagedLeaserRenewsByTheWallClock(t *testing.T) {
	s := newServeEnv(t)
	s.clock.t = time.Now()
	if !strings.Contains(s.clock.now().String(), " m=") {
		t.Fatal("the clock carries no monotonic reading, so this test shows nothing")
	}
	ml := s.cfg.resolved().managedLeaser(s.leases, t.Logf)
	if err := ml.step(t.Context(), s.clock.now(), s.rec); err != nil || !ml.usable(s.clock.now()) {
		t.Fatalf("no lease opened the gate: %v", err)
	}
	if due := ml.halfLife().String(); strings.Contains(due, " m=") {
		t.Errorf("the renewal is due at %s, which has a monotonic reading", due)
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

// A managed host polls for commands only while its gate is open. With no
// managed lease the gate is closed, and a laptop lease left on disk that
// grants contain, with contain accepted on the record, does not open it: no
// poll is sent. Once a lease opens the gate the agent polls, and once the
// lease expires with no renewal the polling stops again.
func TestServeTakesNoCommands(t *testing.T) {
	s := newServeEnv(t)
	s.grantLease(t, []string{hostlease.CapabilityReport, hostlease.CapabilityContain})
	s.cfg.contain.sleep = func(ctx context.Context, _ time.Duration) bool { return sleepCtx(ctx, time.Millisecond) }
	polls := func() int {
		s.mr.room.mu.Lock()
		defer s.mr.room.mu.Unlock()
		return s.mr.room.polls
	}
	s.mr.answer(http.StatusConflict, `{"error":{"code":"host_not_leasable"}}`)
	done, cancel := s.start(t)
	if !waitFor(t, func() bool { return s.logged("the gate is closed") }) {
		t.Fatalf("the gate did not stay closed:\n%s", s.out)
	}
	time.Sleep(100 * time.Millisecond)
	if n := polls(); n != 0 {
		t.Fatalf("the managed agent polled for commands %d times with the gate closed", n)
	}

	s.mr.answer(0, "")
	s.clock.add(renewRetryMax)
	if !waitFor(t, func() bool { return polls() > 0 }) {
		t.Fatalf("no poll once the gate opened:\n%s", s.out)
	}

	s.mr.answer(http.StatusBadGateway, "")
	s.clock.add(61 * time.Minute)
	if !waitFor(t, func() bool { return s.logged("not polling for commands while the managed lease") }) {
		t.Fatalf("the command loop did not see the gate close:\n%s", s.out)
	}
	before := polls()
	time.Sleep(100 * time.Millisecond)
	if n := polls(); n != before {
		t.Errorf("the managed agent polled %d times after its gate closed", n-before)
	}
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if s.logged("taking containment commands") {
		t.Errorf("the managed agent started the laptop's command loop:\n%s", s.out)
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
	cfg.runtime = ofKind(cfg.runtime, "hull")
	// A poll can be out before the signal, so what it announces is fixed too.
	cfg.facts, cfg.contain.nativeReady = s.cfg.facts, s.cfg.contain.nativeReady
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

// A lease issued before the one held, as when a create's request is answered
// before a renewal's but arrives after it, does not replace it: the narrower
// lease issued later stays, on disk too, and the gate stays closed.
func TestManagedLeaserKeepsTheLaterIssuedLease(t *testing.T) {
	s := newServeEnv(t)
	ml := s.cfg.resolved().managedLeaser(s.leases, func(string, ...any) {})
	deps := hostlease.Deps{HTTP: s.srv.Client(), Now: s.clock.now}
	wide, err := hostlease.FetchManagedLease(context.Background(), deps, s.rec)
	if err != nil || !grantsAll(wide) {
		t.Fatalf("the first lease: %v, grants all %v", err, grantsAll(wide))
	}
	s.clock.add(time.Minute)
	s.mr.grant(hostlease.CapabilityReport, hostlease.CapabilityContain)
	if _, err := ml.fetchNow(context.Background(), s.clock.now(), s.rec); err == nil {
		t.Fatal("a lease without manage was taken as one that opens the gate")
	}
	ml.mu.Lock()
	held := ml.keep(s.clock.now(), s.deployment, wide)
	ml.mu.Unlock()
	if grantsAll(held) || ml.usable(s.clock.now()) {
		t.Error("the earlier, wider lease replaced the later, narrower one")
	}
	if l, err := s.leases.VerifiedManaged(s.rec, s.clock.now()); err != nil || l.Grants(hostlease.CapabilityManage) {
		t.Errorf("the lease on disk grants %v (%v), want the narrower one", l.Capabilities, err)
	}
}

// A renewal issued before the lease held, as after the deployment's clock
// stepped back, is not kept, and the next one waits for the back-off rather
// than for the next tick. The back-off grows while that goes on, and a lease
// that is kept clears it.
func TestManagedLeaserBacksOffAfterAnOlderRenewal(t *testing.T) {
	s := newServeEnv(t)
	ml := s.cfg.resolved().managedLeaser(s.leases, t.Logf)
	step := func(after time.Duration, want int, when string) {
		t.Helper()
		s.clock.add(after)
		if err := ml.step(t.Context(), s.clock.now(), s.rec); err != nil {
			t.Fatal(err)
		}
		if n := s.mr.requests(); n != want {
			t.Fatalf("%d requests %s, want %d", n, when, want)
		}
	}
	step(0, 1, "for the first lease")
	first := ml.kept.IssuedAt
	s.mr.mu.Lock()
	s.mr.behind = 40 * time.Minute
	s.mr.mu.Unlock()
	step(31*time.Minute, 2, "at half life")
	if !ml.kept.IssuedAt.Equal(first) || !ml.usable(s.clock.now()) {
		t.Fatalf("the lease held was issued at %s, want the first one, at %s", ml.kept.IssuedAt, first)
	}
	step(time.Second, 2, "on the next tick")
	step(renewRetryMin, 3, "once the back-off passed")
	step(renewRetryMin, 3, "within the longer back-off")
	step(renewRetryMin, 4, "once the longer back-off passed")

	// What keep does alone: a lease it drops leaves the back-off as it was.
	next, backoff := ml.nextTry, ml.backoff
	older := ml.kept
	older.IssuedAt = older.IssuedAt.Add(-time.Minute)
	ml.mu.Lock()
	ml.keep(s.clock.now(), s.deployment, older)
	ml.mu.Unlock()
	if !ml.nextTry.Equal(next) || ml.backoff != backoff || next.IsZero() {
		t.Errorf("next try %s after %s, want %s after %s as before", ml.nextTry, ml.backoff, next, backoff)
	}

	s.mr.mu.Lock()
	s.mr.behind = 0
	s.mr.mu.Unlock()
	step(4*renewRetryMin, 5, "once the deployment's clock is right")
	if !ml.nextTry.IsZero() || ml.backoff != 0 || !ml.kept.IssuedAt.After(first) {
		t.Errorf("next try %s after %s, want the new lease held with no back-off", ml.nextTry, ml.backoff)
	}
}

// Each refusal that ends the agent closes the gate in memory at once, and a
// lease the deployment signed before it that arrives after it is not taken,
// in memory or on disk.
func TestManagedLeaserHoldsNoLeaseAfterARefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want error
	}{
		"revoked":     {`{"error":{"code":"host_revoked"}}`, hostlease.ErrRevoked},
		"contained":   {`{"error":{"code":"host_revoked","reason":"contained"}}`, hostlease.ErrContained},
		"key off":     {`{"error":{"code":"host_revoked","reason":"key_off"}}`, hostlease.ErrKeyOff},
		"not managed": {`{"error":{"code":"forbidden"}}`, hostlease.ErrNotManagedHost},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServeEnv(t)
			ml := s.cfg.resolved().managedLeaser(s.leases, func(string, ...any) {})
			ctx := context.Background()
			if err := ml.step(ctx, s.clock.now(), s.rec); err != nil || !ml.usable(s.clock.now()) {
				t.Fatalf("the first step: %v, want an open gate", err)
			}
			s.clock.add(time.Minute)
			late, err := hostlease.FetchManagedLease(ctx, ml.deps, s.rec)
			if err != nil {
				t.Fatal(err)
			}
			s.mr.answer(http.StatusForbidden, tc.body)
			ml.askNow()
			if err := ml.step(ctx, s.clock.now(), s.rec); !errors.Is(err, tc.want) {
				t.Fatalf("step = %v, want %v", err, tc.want)
			}
			if _, have := ml.current(); have || ml.usable(s.clock.now()) {
				t.Error("the lease from before the refusal is still held")
			}
			ml.mu.Lock()
			held := ml.keep(s.clock.now(), s.deployment, late)
			ml.mu.Unlock()
			if _, have := ml.current(); have || grantsAll(held) || ml.usable(s.clock.now()) {
				t.Error("a lease that arrived after the refusal opened the gate")
			}
			// A request the deployment answers with a lease is refused the
			// same way.
			s.mr.answer(0, "")
			if _, err := ml.fetchNow(ctx, s.clock.now(), s.rec); err == nil {
				t.Error("fetchNow returned a lease after the refusal")
			}
			if _, err := s.leases.VerifiedManaged(s.rec, s.clock.now()); !errors.Is(err, hostlease.ErrNoLease) {
				t.Errorf("a managed lease is on disk after the refusal: %v", err)
			}
		})
	}
}

// A refusal that ends the agent, met by a create's own lease request, closes
// the gate at once, in memory and on disk, so a create queued behind it does
// not boot before the main loop meets the refusal too.
func TestManagedLeaserFetchRefusalClosesTheGate(t *testing.T) {
	s := newServeEnv(t)
	ml := s.cfg.resolved().managedLeaser(s.leases, func(string, ...any) {})
	if _, err := ml.fetchNow(context.Background(), s.clock.now(), s.rec); err != nil || !ml.usable(s.clock.now()) {
		t.Fatalf("no lease opened the gate: %v", err)
	}
	s.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	if _, err := ml.fetchNow(context.Background(), s.clock.now(), s.rec); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want the containment", err)
	}
	if ml.usable(s.clock.now()) {
		t.Error("the gate is still open after the refusal")
	}
	if _, have := ml.current(); have {
		t.Error("the lease from before the refusal is still held")
	}
	if _, err := s.leases.VerifiedManaged(s.rec, s.clock.now()); !errors.Is(err, hostlease.ErrNoLease) {
		t.Errorf("the lease is still on disk: %v", err)
	}
}

// A refusal met by a create's request, then a lease granted to the main loop,
// as when an administrator released the host in between, ends the agent with
// a status systemd restarts, rather than leave it running with its gate closed
// for good.
func TestManagedLeaserGrantedAfterARefusalRestarts(t *testing.T) {
	s := newServeEnv(t)
	ml := s.cfg.resolved().managedLeaser(s.leases, func(string, ...any) {})
	s.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
	if _, err := ml.fetchNow(context.Background(), s.clock.now(), s.rec); !errors.Is(err, hostlease.ErrContained) {
		t.Fatalf("err = %v, want the containment", err)
	}
	s.mr.answer(0, "")
	err := ml.step(context.Background(), s.clock.now(), s.rec)
	if !errors.Is(err, errGrantedAfterRefusal) || errors.Is(err, ErrNoRestart) {
		t.Errorf("step = %v, want an end that a restart fixes", err)
	}
	if ml.usable(s.clock.now()) {
		t.Error("the gate opened after the refusal")
	}
}

// hangingRenewal is a leaser that holds an open lease and whose renewal is
// out, unanswered. It returns the channel the renewal's step answers on.
func (s *serveEnv) hangingRenewal(t *testing.T) (ml *managedLeaser, stepped chan error, cancel context.CancelFunc) {
	t.Helper()
	s.cfg.LeaseDeps.LeaseTimeout = time.Minute
	ml = s.cfg.resolved().managedLeaser(s.leases, t.Logf)
	if err := ml.step(t.Context(), s.clock.now(), s.rec); err != nil || !ml.usable(s.clock.now()) {
		t.Fatalf("no lease opened the gate: %v", err)
	}
	s.mr.mu.Lock()
	s.mr.hang = true
	s.mr.mu.Unlock()
	s.clock.add(31 * time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	stepped = make(chan error, 1)
	go func() { stepped <- ml.step(ctx, s.clock.now(), s.rec) }()
	if !waitFor(t, func() bool { return s.mr.requests() == 2 }) {
		t.Fatal("the renewal was not asked for")
	}
	return ml, stepped, cancel
}

// The gate and the lease held can be read while a renewal request hangs: a
// kill, the poll loop and a create's lease read do not wait behind it.
func TestManagedLeaserAnswersWhileARenewalHangs(t *testing.T) {
	s := newServeEnv(t)
	ml, stepped, cancel := s.hangingRenewal(t)
	read := make(chan bool, 1)
	go func() {
		_, have := ml.current()
		read <- have && ml.usable(s.clock.now())
	}()
	select {
	case open := <-read:
		if !open {
			t.Error("the gate reads closed while the lease held is unexpired")
		}
	case <-time.After(5 * time.Second):
		t.Error("the gate could not be read while the renewal was out")
	}
	cancel()
	if err := <-stepped; err != nil {
		t.Errorf("step = %v", err)
	}
}

// A renewal that fails after a create's request brought a lease meanwhile
// leaves no back-off and no failure behind: the lease held is the new one.
func TestManagedLeaserRenewalFailedBesideANewLease(t *testing.T) {
	s := newServeEnv(t)
	fetched := make(chan struct{})
	// The renewal is answered 502, and only once the create has its lease.
	s.cfg.LeaseDeps.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		<-fetched
		return &http.Response{StatusCode: http.StatusBadGateway, Body: http.NoBody, Request: r}, nil
	})}
	ml := s.cfg.resolved().managedLeaser(s.leases, t.Logf)
	stepped := make(chan error, 1)
	go func() { stepped <- ml.step(t.Context(), s.clock.now(), s.rec) }()
	if !waitFor(t, func() bool { ml.mu.Lock(); defer ml.mu.Unlock(); return ml.loaded }) {
		t.Fatal("the step did not begin")
	}
	l, err := hostlease.FetchManagedLease(t.Context(), hostlease.Deps{HTTP: s.srv.Client(), Now: s.clock.now}, s.rec)
	if err != nil {
		t.Fatal(err)
	}
	ml.mu.Lock()
	ml.keep(s.clock.now(), s.deployment, l)
	ml.mu.Unlock()
	close(fetched)
	if err := <-stepped; err != nil {
		t.Fatal(err)
	}
	if ml.failing != "" || !ml.nextTry.IsZero() || !ml.usable(s.clock.now()) {
		t.Errorf("failing %q, next try %v, want the new lease held with neither", ml.failing, ml.nextTry)
	}
}

// roundTrip is a transport that is a function.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
