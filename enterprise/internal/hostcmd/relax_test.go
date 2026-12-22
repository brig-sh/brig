// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/cli"
)

const testRelaxID = "7e1a0000-0000-4000-8000-000000000041"

// Every way the arguments can be wrong is a usage error, before anything is
// read or sent; the right ones build the body the deployment takes.
func TestRelaxArguments(t *testing.T) {
	long := strings.Repeat("x", 501)
	for _, tc := range []struct {
		args []string
		ok   bool
		body string
	}{
		{[]string{"--lift", "all", "--reason", "deploy"}, true, `{"lift":"all","ttl_s":3600,"reason":"deploy"}`},
		{[]string{"--allow-host", "pypi.org", "--allow-cidr", "10.0.0.0/8", "--allow-host", "x.org", "--ttl", "30m", "--reason", "r"}, true,
			`{"egress_allow":[{"host":"pypi.org"},{"host":"x.org"},{"cidr":"10.0.0.0/8"}],"ttl_s":1800,"reason":"r"}`},
		{[]string{"https://my.nofire.ai", "--lift", "all", "--reason", "r"}, true, `{"lift":"all","ttl_s":3600,"reason":"r"}`},
		{[]string{"--allow-tool", "nofire_b", "--allow-tool", "nofire.a-1", "--allow-tool", "nofire_b", "--reason", "r"}, true,
			`{"ttl_s":3600,"reason":"r","allow_tools":["nofire_b","nofire.a-1"],"brig_version":"v1.2.3"}`},
		{[]string{"--allow-tool", "*", "--reason", "r"}, false, ""},
		{[]string{"--allow-tool", "nofire_*", "--reason", "r"}, false, ""},
		{[]string{"--allow-tool", "", "--reason", "r"}, false, ""},
		{[]string{"--allow-tool", strings.Repeat("a", 129), "--reason", "r"}, false, ""},
		{append(manyTools(17), "--reason", "r"), false, ""},
		{[]string{"--lift", "all", "--target", "dev", "--reason", "r"}, false, ""},
		{[]string{"--routes", "--target", "", "--reason", "r"}, false, ""},
		{[]string{"--routes"}, false, ""},
		{[]string{"--reason", "r"}, false, ""},
		{[]string{"--lift", "all", "--allow-host", "pypi.org", "--reason", "r"}, false, ""},
		{[]string{"--lift", "some", "--reason", "r"}, false, ""},
		{[]string{"--lift", "all"}, false, ""},
		{[]string{"--lift", "all", "--reason", "  "}, false, ""},
		{[]string{"--lift", "all", "--reason", long}, false, ""},
		{[]string{"--lift", "all", "--reason", "a\x1bb"}, false, ""},
		{[]string{"--lift", "all", "--reason", "r", "--ttl", "30s"}, false, ""},
		{[]string{"--lift", "all", "--reason", "r", "--ttl", "9h"}, false, ""},
		{[]string{"--lift", "all", "--reason", "r", "--ttl", "90500ms"}, false, ""},
		{[]string{"--allow-host", "a b", "--reason", "r"}, false, ""},
		{[]string{"--allow-host", "", "--reason", "r"}, false, ""},
		{[]string{"--allow-cidr", "10.0.0.0", "--reason", "r"}, false, ""},
		{[]string{"--lift", "all", "--reason", "r", "one", "two"}, false, ""},
		{[]string{"--bogus"}, false, ""},
	} {
		a, err := parseRelax(tc.args)
		if !tc.ok {
			if cli.ExitCode(err) != 2 {
				t.Errorf("%q: err = %v, want a usage error", tc.args, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.args, err)
			continue
		}
		b, _ := json.Marshal(a.request(nil, "v1.2.3"))
		if string(b) != tc.body {
			t.Errorf("%q: body = %s, want %s", tc.args, b, tc.body)
		}
	}
}

// relaxServer is a deployment's relaxation routes. The request is pending
// until decideAfter reads, then active.
type relaxServer struct {
	t           *testing.T
	mu          sync.Mutex
	decideAfter int
	gets        int
	filed       []string
	ended       int
	endStatus   int
	// fileState, when set, is the state the filing answer carries; the
	// default is pending.
	fileState string
	// getStatus, when set, is the HTTP status of each read in turn, with its
	// error body; a 0, or a read past its end, answers as usual.
	getStatus []int
	// extra is a JSON object whose keys go into every record, or "".
	extra string
}

func (s *relaxServer) record(state string) map[string]any {
	rec := map[string]any{"id": testRelaxID, "connector_id": "c-42", "invocation_id": "inv-9", "state": state,
		"lift": "all", "ttl_s": 3600, "reason": "deploy", "decided_as": "policy", "not_after": "2026-11-29T13:00:00Z",
		"can_end": true}
	if s.extra != "" {
		if err := json.Unmarshal([]byte(s.extra), &rec); err != nil {
			s.t.Error(err)
		}
	}
	return rec
}

func (s *relaxServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v2/control-room/hosts/c-42/relaxations":
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		s.filed = append(s.filed, b.String())
		w.WriteHeader(http.StatusCreated)
		state := "pending"
		if s.fileState != "" {
			state = s.fileState
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"relaxation": s.record(state),
			"invocation": map[string]any{"id": "inv-9", "state": "waiting"}})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v2/control-room/hosts/c-42/relaxations/"+testRelaxID:
		s.gets++
		if i := s.gets - 1; i < len(s.getStatus) && s.getStatus[i] != 0 {
			w.WriteHeader(s.getStatus[i])
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"no such relaxation"}}`))
			return
		}
		state := "pending"
		if s.gets > s.decideAfter {
			state = "active"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"relaxation": s.record(state)})
	case r.Method == http.MethodPost && r.URL.Path == "/api/v2/control-room/relaxations/"+testRelaxID+"/end":
		s.ended++
		if s.endStatus != 0 {
			w.WriteHeader(s.endStatus)
			_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"not for this token"}}`))
			return
		}
		rec := s.record("ended")
		rec["end_reason"] = "ended by the requester"
		_ = json.NewEncoder(w).Encode(map[string]any{"relaxation": rec})
	default:
		s.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

// relaxSetup enrolls the host with a fake deployment and signs it in.
func relaxSetup(t *testing.T) (*relaxServer, string, string) {
	t.Helper()
	s := &relaxServer{t: t, decideAfter: 2}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	r := rec(srv.URL, true, "")
	setup(t, false, r)
	ol, op, ot := leaseToken, relaxPoll, relaxDeps
	t.Cleanup(func() { leaseToken, relaxPoll, relaxDeps = ol, op, ot })
	leaseToken = func(nofireauth.Deployment) hostlease.TokenResult { return hostlease.TokenResult{Token: "tok"} }
	relaxPoll = 5 * time.Millisecond
	relaxDeps = func() hostlease.Deps { return hostlease.Deps{HTTP: srv.Client()} }
	ls, _ := openLeases()
	return s, srv.URL, filepath.Dir(ls.Dir())
}

// A login store that fails is not a sign-in that cannot be used: brig login
// reads and writes the same store, so brig policy relax names the store's
// failure, does not send the person to brig login, and files nothing.
func TestRelaxReportsAFailingLoginStore(t *testing.T) {
	s, url, _ := relaxSetup(t)
	leaseToken = func(nofireauth.Deployment) hostlease.TokenResult {
		return hostlease.TokenResult{Err: errors.New("Secret Manager answered 403 PERMISSION_DENIED")}
	}
	var out bytes.Buffer
	err := policyCmd(&out, []string{"relax", "--lift", "all", "--reason", "deploy", url})
	if err == nil || !strings.Contains(err.Error(), "secret store") || !strings.Contains(err.Error(), "403") ||
		strings.Contains(err.Error(), "brig login") {
		t.Fatalf("relax = %v, want the store's failure and no brig login", err)
	}
	if len(s.filed) != 0 {
		t.Errorf("filed %q", s.filed)
	}
}

// A request a policy approves at filing comes back active. It keeps the
// pending id as one still pending does, so the agent renews every minute
// until a lease carries the relaxation instead of keeping its half-life
// cadence. No decision is waited for.
func TestRelaxActiveAtFilingKeepsPending(t *testing.T) {
	s, url, stateDir := relaxSetup(t)
	s.fileState = "active"
	var out bytes.Buffer
	if err := policyCmd(&out, []string{"relax", "--lift", "all", "--reason", "deploy", url}); err != nil {
		t.Fatalf("relax: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "State:       active") || strings.Contains(out.String(), "Waiting") || s.gets != 0 {
		t.Errorf("%d reads:\n%s", s.gets, out.String())
	}
	if id, ok := hostlease.PendingRelaxation(stateDir, url); !ok || id != testRelaxID {
		t.Errorf("an active answer at filing kept no pending id: %q, %t", id, ok)
	}
}

// brig policy relax files the request, prints both ids, keeps the id as
// pending while it waits, polls until the decision and prints it. An
// approval keeps the pending id, so the agent renews every minute until a
// lease carries the relaxation; status of the active relaxation keeps it
// too, and only end, a terminal state, forgets it. status and end read and
// end it by that id.
func TestRelaxRoundTrip(t *testing.T) {
	s, url, stateDir := relaxSetup(t)
	var out bytes.Buffer
	if err := policyCmd(&out, []string{"relax", "--lift", "all", "--reason", "deploy", url}); err != nil {
		t.Fatalf("relax: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{"Relaxation:  " + testRelaxID, "Invocation:  inv-9", "Waiting for a decision", "State:       active", "Not after:   2026-11-29T13:00:00Z"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	if len(s.filed) != 1 || s.filed[0] != `{"lift":"all","ttl_s":3600,"reason":"deploy"}` || s.gets != 3 {
		t.Errorf("filed %q, %d reads", s.filed, s.gets)
	}
	if id, ok := hostlease.PendingRelaxation(stateDir, url); !ok || id != testRelaxID {
		t.Errorf("the approval forgot the pending id before a lease carried it: %q, %t", id, ok)
	}

	out.Reset()
	if err := policyCmd(&out, []string{"relax", "status", testRelaxID, url}); err != nil || !strings.Contains(out.String(), "State:       active") {
		t.Errorf("status: %v\n%s", err, out.String())
	}
	if _, ok := hostlease.PendingRelaxation(stateDir, url); !ok {
		t.Error("status of an active relaxation forgot the pending id")
	}
	out.Reset()
	if err := policyCmd(&out, []string{"relax", "end", url, testRelaxID}); err != nil || !strings.Contains(out.String(), "State:       ended") {
		t.Errorf("end: %v\n%s", err, out.String())
	}
	if _, ok := hostlease.PendingRelaxation(stateDir, url); ok {
		t.Error("an ended relaxation is still pending")
	}
	// A refusal of the end route is the deployment's words, not a crash.
	s.endStatus = http.StatusForbidden
	if err := policyCmd(&out, []string{"relax", "end", testRelaxID, url}); err == nil || !strings.Contains(err.Error(), "not for this token") {
		t.Errorf("a refused end: %v", err)
	}
}

// Ctrl-C stops the waiting and leaves the request filed and pending, so the
// agent keeps renewing every minute and status finds it with no id.
func TestRelaxInterruptedLeavesTheRequestPending(t *testing.T) {
	s, url, stateDir := relaxSetup(t)
	s.decideAfter = 1 << 30
	oi := interrupted
	t.Cleanup(func() { interrupted = oi })
	interrupted = func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 50*time.Millisecond)
	}
	var out bytes.Buffer
	if err := policyCmd(&out, []string{"relax", "--allow-host", "pypi.org", "--reason", "r", url}); err != nil {
		t.Fatalf("relax: %v", err)
	}
	if !strings.Contains(out.String(), "The request stays filed") {
		t.Errorf("output:\n%s", out.String())
	}
	if id, ok := hostlease.PendingRelaxation(stateDir, url); !ok || id != testRelaxID {
		t.Fatalf("pending = %q, %t", id, ok)
	}
	out.Reset()
	if err := policyCmd(&out, []string{"relax", "status", url}); err != nil || !strings.Contains(out.String(), testRelaxID) {
		t.Errorf("status with no id: %v\n%s", err, out.String())
	}
}

// Anything but relax goes to the core brig policy.
func TestPolicyHandsOtherSubcommandsToTheCore(t *testing.T) {
	err := policyCmd(&bytes.Buffer{}, []string{"no-such-subcommand"})
	if err == nil || strings.Contains(err.Error(), "relax") {
		t.Errorf("err = %v, want the core's refusal", err)
	}
}

// The usage and the --ttl refusal spell the bounds the command checks, so a
// change to hostlease.RelaxMaxTTL cannot leave the help naming the old one.
func TestTheTTLTextFollowsItsBounds(t *testing.T) {
	for d, s := range map[time.Duration]string{time.Minute: "1m", 8 * time.Hour: "8h", 90 * time.Minute: "1h30m", 90 * time.Second: "1m30s"} {
		if got := shortDuration(d); got != s {
			t.Errorf("shortDuration(%s) = %q, want %q", d, got, s)
		}
	}
	want := ttlRange()
	if !strings.Contains(strings.Join(strings.Fields(relaxUsage), " "), want+", "+shortDuration(relaxDefaultTTL)+" when omitted") {
		t.Errorf("the usage does not say --ttl is %s, %s when omitted:\n%s", want, shortDuration(relaxDefaultTTL), relaxUsage)
	}
	_, err := parseRelax([]string{"--lift", "all", "--reason", "r", "--ttl", (relaxMaxTTL + time.Hour).String()})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("--ttl past the bound: err = %v, want it to say %s", err, want)
	}
}

// brig policy is registered here, so completion asks this command, not the
// core's table: it offers the core's subcommands and relax beside them, and
// relax's own words after it.
func TestPolicyCompletionOffersTheCoreSubcommandsAndRelax(t *testing.T) {
	c := PolicyCommands()[0]
	if c.Complete == nil {
		t.Fatal("brig policy has no completion")
	}
	got := c.Complete(nil, "")
	for _, want := range []string{"attach", "check", "create", "edit", "ls", "render-cilium", "rm", "show", "relax"} {
		if !slices.Contains(got, want) {
			t.Errorf("brig policy <TAB> = %v, want %s", got, want)
		}
	}
	if got := c.Complete([]string{"show"}, "--"); !slices.Contains(got, "--json") {
		t.Errorf("brig policy show --<TAB> = %v, want the core's --json", got)
	}
	if got := c.Complete([]string{"relax"}, ""); !slices.Equal(got, []string{"end", "status"}) {
		t.Errorf("brig policy relax <TAB> = %v", got)
	}
	if got := c.Complete([]string{"relax"}, "--"); !slices.Contains(got, "--lift") || !slices.Contains(got, "--reason") {
		t.Errorf("brig policy relax --<TAB> = %v", got)
	}
	// The flags go on after a word that is not a subcommand, such as the
	// value of --lift or a deployment URL.
	if got := c.Complete([]string{"relax", "--lift", "all"}, "--"); !slices.Contains(got, "--reason") {
		t.Errorf("brig policy relax --lift all --<TAB> = %v", got)
	}
	// status and end take no flag.
	for _, sub := range []string{"status", "end"} {
		if got := c.Complete([]string{"relax", sub}, "--"); len(got) != 0 {
			t.Errorf("brig policy relax %s --<TAB> = %v, want nothing", sub, got)
		}
		if got := c.Complete([]string{"relax", sub, testRelaxID}, "-"); len(got) != 0 {
			t.Errorf("brig policy relax %s ID -<TAB> = %v, want nothing", sub, got)
		}
	}
}

// brig policy --help, -h and brig help policy answer from the usage before the
// command runs, so the usage is the core's with relax added.
func TestPolicyUsageIsTheCoresWithRelax(t *testing.T) {
	u := PolicyCommands()[0].Usage
	if !strings.HasPrefix(u, cli.PolicyUsage()) || !strings.Contains(u, "brig policy relax") {
		t.Errorf("usage = %q, want the core's and relax", u)
	}
	var out bytes.Buffer
	_ = policyCmd(&out, []string{"help"})
	if !strings.Contains(out.String(), "brig policy relax") {
		t.Errorf("brig policy help = %q, want relax named", out.String())
	}
}

// failOnce is a transport whose first read fails as a network error would.
type failOnce struct {
	mu   sync.Mutex
	done bool
	next http.RoundTripper
}

func (f *failOnce) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	first := !f.done && r.Method == http.MethodGet
	f.done = f.done || first
	f.mu.Unlock()
	if first {
		return nil, errors.New("connection reset")
	}
	return f.next.RoundTrip(r)
}

// While it waits, brig policy relax asks again after a network error or a
// 5xx, and stops with the reason on an answer that asking again cannot
// change: a refused sign-in, a relaxation the deployment does not know, or
// another refusal. It does not poll on as if the request were pending.
func TestRelaxWaitStopsOnAnAnswerThatCannotChange(t *testing.T) {
	for name, tc := range map[string]struct {
		status  []int
		network bool
		want    string
	}{
		"a refused sign-in": {status: []int{http.StatusUnauthorized}, want: "Run `brig login"},
		"not found":         {status: []int{http.StatusNotFound}, want: "no such relaxation"},
		"forbidden":         {status: []int{http.StatusForbidden}, want: "no such relaxation"},
		"a 5xx":             {status: []int{http.StatusBadGateway}},
		"a network error":   {network: true},
	} {
		t.Run(name, func(t *testing.T) {
			s, url, _ := relaxSetup(t)
			s.decideAfter = 1
			if tc.network {
				s.decideAfter = 0
			}
			s.getStatus = tc.status
			if tc.network {
				srvClient := relaxDeps().HTTP
				c := *srvClient
				c.Transport = &failOnce{next: srvClient.Transport}
				relaxDeps = func() hostlease.Deps { return hostlease.Deps{HTTP: &c} }
			}
			oi := interrupted
			t.Cleanup(func() { interrupted = oi })
			interrupted = func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 2*time.Second)
			}
			var out bytes.Buffer
			err := policyCmd(&out, []string{"relax", "--lift", "all", "--reason", "r", url})
			if tc.want == "" {
				if err != nil || !strings.Contains(out.String(), "State:       active") {
					t.Errorf("a failure that may pass was not asked again: %v\n%s", err, out.String())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q\n%s", err, tc.want, out.String())
			}
			if strings.Contains(out.String(), "Stopped waiting") {
				t.Errorf("it polled on until interrupted:\n%s", out.String())
			}
		})
	}
}
