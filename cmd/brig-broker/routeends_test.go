package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/secret"
)

const relaxationEnded = "the route's relaxation ended at "

// endsRig is a broker on a clock the test moves.
type endsRig struct {
	*running
	u     *upstream
	clock *atomic.Pointer[time.Time]
}

var endsStart = time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)

func newEndsRig(t *testing.T) *endsRig {
	t.Helper()
	r := &endsRig{u: newUpstream(t), clock: &atomic.Pointer[time.Time]{}}
	r.at(endsStart)
	r.serve(t, shortDir(t))
	return r
}

func (r *endsRig) at(now time.Time) { r.clock.Store(&now) }

func (r *endsRig) serve(t *testing.T, dir string) {
	t.Helper()
	r.running = startBrokerWith(t, serverConfig{dir: dir, logTo: io.Discard,
		now: func() time.Time { return *r.clock.Load() }}, r.u)
}

// restart stops the broker and serves a new one on the same directory.
func (r *endsRig) restart(t *testing.T) {
	t.Helper()
	r.cancel()
	<-r.done
	r.done <- nil
	r.serve(t, r.dir)
}

// add registers brig-a with the claude route, ending at notAfter unless it
// is nil, and the github route, which stands for the person's own.
func (r *endsRig) add(t *testing.T, notAfter *time.Time) {
	t.Helper()
	if err := r.client.AddSandbox(relaxed(notAfter)); err != nil {
		t.Fatal(err)
	}
}

func relaxed(notAfter *time.Time) injector.Sandbox {
	rt := claudeRoute()
	rt.NotAfter = notAfter
	return injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{rt, githubRoute()}}
}

// wantEnded fails the test unless the anthropic route of brig-a mints
// nothing, says why, and refuses token when there is one.
func (r *endsRig) wantEnded(t *testing.T, token string) {
	t.Helper()
	_, err := r.client.Mint(injector.MintRequest{Sandbox: "brig-a", Route: "anthropic"})
	var refused *injector.RefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || refused.Kind != injector.RefusalRouteEnded ||
		!strings.Contains(refused.Message, relaxationEnded) {
		t.Errorf("a mint for an ended route = %v, want a 403 route-ended refusal", err)
	}
	if token == "" {
		return
	}
	n := len(r.u.requests())
	if code := r.send(t, "brig-a", "anthropic", token, "/v1/messages"); code != http.StatusForbidden {
		t.Errorf("a request to an ended route got %d, want 403", code)
	}
	if len(r.u.requests()) != n {
		t.Error("a request to an ended route reached the upstream")
	}
}

func (r *endsRig) wantServed(t *testing.T, route, token string) {
	t.Helper()
	if code := r.send(t, "brig-a", route, token, "/v1/messages"); code != http.StatusOK {
		t.Errorf("a request to route %s got %d, want 200", route, code)
	}
}

// wantRefusal fails the test unless err is a refusal with status that says
// want.
func wantRefusal(t *testing.T, err error, status int, want string) {
	t.Helper()
	var refused *injector.RefusedError
	if !errors.As(err, &refused) || refused.Status != status || !strings.Contains(refused.Message, want) {
		t.Errorf("answer %v, want %d and %q", err, status, want)
	}
}

// A route registered with a deadline takes requests and mints until one
// second before it, and neither at it. The person's own route goes on.
func TestARegisteredDeadlineEndsTheRoute(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	token, own := r.mint(t, "brig-a", "anthropic"), r.mint(t, "brig-a", "github")
	r.at(deadline.Add(-time.Second))
	r.wantServed(t, "anthropic", token)
	r.mint(t, "brig-a", "anthropic")
	r.at(deadline)
	r.wantEnded(t, token)
	r.wantServed(t, "github", own)
	r.mint(t, "brig-a", "github")
}

// The deadline is on disk, so the next broker holds the route to it even when
// the registration that brings the route back does not carry it.
func TestADeadlineOutlivesTheBroker(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	info, err := os.Lstat(filepath.Join(r.dir, injector.RouteEndsName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v, %v, want mode 0600", injector.RouteEndsName, info, err)
	}
	r.restart(t)
	r.add(t, nil)
	r.at(deadline.Add(-time.Second))
	token := r.mint(t, "brig-a", "anthropic")
	r.wantServed(t, "anthropic", token)
	r.at(deadline)
	r.wantEnded(t, token)
	// A broker that starts after the deadline refuses it from the start.
	r.restart(t)
	r.add(t, nil)
	r.wantEnded(t, "")
	r.wantServed(t, "github", r.mint(t, "brig-a", "github"))
}

// Ending one route leaves the tokens of the others valid. A registration
// that still carries the ended deadline, from a run that read it earlier,
// does not bring the route back, on this broker or the next.
func TestEndingOneRouteLeavesTheOthers(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	token, own := r.mint(t, "brig-a", "anthropic"), r.mint(t, "brig-a", "github")
	r.wantServed(t, "anthropic", token)
	got, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic"},
		By: "ops@example.com", Reason: "done early"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Ended) != 1 || len(got.Already) != 0 || got.Ended[0].Route != "anthropic" ||
		got.Ended[0].EndedAt == nil || !got.Ended[0].EndedAt.Equal(endsStart) || got.Ended[0].By != "ops@example.com" {
		t.Errorf("end = %+v", got)
	}
	r.wantEnded(t, token)
	r.wantServed(t, "github", own)
	audit, err := os.ReadFile(filepath.Join(r.dir, injector.AuditName))
	if err != nil {
		t.Fatal(err)
	}
	if want := "msg=end-route sandbox=brig-a route=anthropic by=ops@example.com"; !strings.Contains(string(audit), want) {
		t.Errorf("the audit log has no %q:\n%s", want, audit)
	}

	r.add(t, &deadline)
	r.wantEnded(t, token)
	r.wantServed(t, "github", own)
	again, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic", "anthropic"}, By: "x"})
	if err != nil || !slices.Equal(again.Already, []string{"anthropic"}) || len(again.Ended) != 1 ||
		again.Ended[0].By != "ops@example.com" {
		t.Errorf("a second end = %+v, %v, want the first record", again, err)
	}
	r.restart(t)
	r.add(t, &deadline)
	r.wantEnded(t, "")
	r.wantServed(t, "github", r.mint(t, "brig-a", "github"))

	// Another deadline is another relaxation.
	later := deadline.Add(time.Hour)
	r.add(t, &later)
	r.wantServed(t, "anthropic", r.mint(t, "brig-a", "anthropic"))
}

// A call that cannot end every route it names ends none.
func TestEndRoutesIsStrict(t *testing.T) {
	r := newEndsRig(t)
	r.add(t, nil)
	token := r.mint(t, "brig-a", "anthropic")
	for _, c := range []struct {
		id     string
		req    injector.EndRoutesRequest
		status int
		want   string
		kind   string
	}{
		{"brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic", "nope"}}, http.StatusNotFound, `no route "nope"`, injector.RefusalNoRoute},
		{"brig-b", injector.EndRoutesRequest{Routes: []string{"anthropic"}}, http.StatusNotFound, "not registered", ""},
		{"brig-a", injector.EndRoutesRequest{}, http.StatusBadRequest, "names no route", ""},
		{"brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic"}, By: "a\nb"}, http.StatusBadRequest, "one line", ""},
	} {
		_, err := r.client.EndRoutes(c.id, c.req)
		wantRefusal(t, err, c.status, c.want)
		// Only the missing route is a refusal that asking again cannot change.
		var ref *injector.RefusedError
		if !errors.As(err, &ref) || ref.Kind != c.kind {
			t.Errorf("EndRoutes = %v, want a refusal of kind %q", err, c.kind)
		}
	}
	r.wantServed(t, "anthropic", token)
	if _, err := os.Lstat(filepath.Join(r.dir, injector.RouteEndsName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a broker with no route to end wrote %s: %v", injector.RouteEndsName, err)
	}
}

// A changed deadline is not a new registration: a running agent keeps its
// token, and the new deadline holds.
func TestAChangedDeadlineKeepsTheTokens(t *testing.T) {
	r := newEndsRig(t)
	r.add(t, nil)
	token, own := r.mint(t, "brig-a", "anthropic"), r.mint(t, "brig-a", "github")
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	r.wantServed(t, "anthropic", token)
	r.at(deadline)
	r.wantEnded(t, token)
	r.wantServed(t, "github", own)
}

// The person's own route of the same name, from another policy, is not held
// to the deadline of the relaxed one.
func TestADeadlineIsNotTheOneOfAnotherPolicysRoute(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	r.at(deadline)
	sb := relaxed(nil)
	sb.Routes[0].Policy = "my-own"
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatal(err)
	}
	r.wantServed(t, "anthropic", r.mint(t, "brig-a", "anthropic"))
}

// A revocation keeps the records, and so does lifting it. Removing the
// sandbox keeps them as well: brig removes it before every boot, so the
// records go with the time and not with the sandbox.
func TestRouteEndsOutliveARevocationAndARemoval(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	r.at(deadline)
	if _, err := r.client.Revoke("brig-a", injector.RevokeRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.client.Reinstate("brig-a"); err != nil {
		t.Fatal(err)
	}
	r.add(t, nil)
	r.wantEnded(t, "")
	// Nor does the next broker drop them, which has no registration of it.
	r.restart(t)
	if _, err := r.client.RemoveSandbox("brig-a"); err != nil {
		t.Fatal(err)
	}
	r.restart(t)
	r.add(t, nil)
	r.wantEnded(t, "")
	r.wantServed(t, "github", r.mint(t, "brig-a", "github"))
}

func (r *endsRig) end(t *testing.T) {
	t.Helper()
	if _, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic"}}); err != nil {
		t.Fatal(err)
	}
}

func (r *endsRig) remove(t *testing.T) {
	t.Helper()
	if _, err := r.client.RemoveSandbox("brig-a"); err != nil {
		t.Fatal(err)
	}
}

// A route ended early does not come back with a boot, which removes the
// sandbox and registers it again: not with the same deadline, not with none,
// not on the next broker, and not when the clock is set back.
func TestARouteEndedEarlyStaysEndedAcrossARemoval(t *testing.T) {
	deadline := endsStart.Add(time.Hour)
	for name, notAfter := range map[string]*time.Time{"the same deadline": &deadline, "no deadline": nil} {
		t.Run(name, func(t *testing.T) {
			r := newEndsRig(t)
			r.add(t, &deadline)
			r.end(t)
			r.remove(t)
			r.add(t, notAfter)
			r.wantEnded(t, "")
			r.wantServed(t, "github", r.mint(t, "brig-a", "github"))

			r.remove(t)
			r.restart(t)
			r.at(endsStart.Add(-time.Hour))
			r.add(t, notAfter)
			r.wantEnded(t, "")

			// Also once the deadline has passed, for as long as the record is kept.
			r.remove(t)
			r.at(deadline.Add(routeEndKept - time.Second))
			r.restart(t)
			r.add(t, notAfter)
			r.wantEnded(t, "")
		})
	}
}

// A record goes once it is past its deadline by routeEndKept, when a broker
// loads it, and a leftover one then holds no registration.
func TestAnExpiredRouteEndIsPrunedOnLoad(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	r.end(t)
	path := filepath.Join(r.dir, injector.RouteEndsName)
	for _, c := range []struct {
		now  time.Time
		want int
	}{{deadline.Add(routeEndKept - time.Second), 1}, {deadline.Add(routeEndKept), 0}} {
		if got, err := loadRouteEnds(r.dir, c.now); err != nil || len(got) != c.want {
			t.Errorf("at %s, %s holds %v, %v, want %d sandboxes", c.now, path, got, err, c.want)
		}
	}
	r.at(deadline.Add(routeEndKept))
	r.restart(t)
	r.add(t, nil)
	r.wantServed(t, "anthropic", r.mint(t, "brig-a", "anthropic"))
}

// A write drops the expired records of every sandbox and keeps the others. A
// route registered with the expired deadline is still refused, and a call to
// end it says that it had ended.
func TestAnExpiredRouteEndIsPrunedOnWrite(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	token := r.mint(t, "brig-a", "anthropic")
	r.at(deadline.Add(routeEndKept))
	later := deadline.Add(routeEndKept + time.Hour)
	other := relaxed(&later)
	other.ID = "brig-b"
	if err := r.client.AddSandbox(other); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		blob, err := os.ReadFile(filepath.Join(r.dir, injector.RouteEndsName))
		if err != nil {
			t.Fatal(err)
		}
		var list []injector.RouteEnd
		if err := json.Unmarshal(blob, &list); err != nil || len(list) != 1 || list[0].ID != "brig-b" {
			t.Errorf("the records are %+v, %v, want the one of brig-b", list, err)
		}
	}
	check()
	r.wantEnded(t, token)
	got, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic"}})
	if err != nil || !slices.Equal(got.Already, []string{"anthropic"}) || !got.Ended[0].NotAfter.Equal(deadline) {
		t.Errorf("end = %+v, %v, want it already ended at its deadline", got, err)
	}
	r.remove(t)
	r.add(t, &deadline)
	r.wantEnded(t, "")
	check()
}

// A deadline may be 8 hours ahead and no more, so that no record is kept for
// longer than the documentation says.
func TestADeadlineTooFarAheadIsRefused(t *testing.T) {
	r := newEndsRig(t)
	far := endsStart.Add(8*time.Hour + time.Second)
	wantRefusal(t, r.client.AddSandbox(relaxed(&far)), http.StatusBadRequest, "more than 8h0m0s ahead")
	if st, err := r.client.Status(); err != nil || len(st.Sandboxes) != 0 {
		t.Errorf("status = %+v, %v, want nothing registered", st, err)
	}
	last := endsStart.Add(8 * time.Hour)
	r.add(t, &last)
	r.wantServed(t, "anthropic", r.mint(t, "brig-a", "anthropic"))
}

// A route with no deadline is not ended, nor is one named beside it: its
// record would have no time to go at.
func TestARouteWithNoDeadlineIsNotEnded(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	_, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic", "github"}})
	wantRefusal(t, err, http.StatusBadRequest, "route github has no notAfter")
	r.wantServed(t, "anthropic", r.mint(t, "brig-a", "anthropic"))
	r.wantServed(t, "github", r.mint(t, "brig-a", "github"))
}

// block puts a directory where routeends.json goes, so that writing it
// fails, as on a full disk.
func (r *endsRig) block(t *testing.T) {
	t.Helper()
	path := filepath.Join(r.dir, injector.RouteEndsName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

// A registration whose deadline cannot be recorded is refused: the next
// broker would serve the route for good.
func TestADeadlineThatCannotBeRecordedRefusesTheRegistration(t *testing.T) {
	r := newEndsRig(t)
	r.block(t)
	deadline := endsStart.Add(time.Hour)
	wantRefusal(t, r.client.AddSandbox(relaxed(&deadline)), http.StatusInternalServerError, "could not be recorded")
	st, err := r.client.Status()
	if err != nil || len(st.Sandboxes) != 0 {
		t.Errorf("status = %+v, %v, want nothing registered", st, err)
	}
	// Registered already, the sandbox keeps the end it had: none.
	r.add(t, nil)
	wantRefusal(t, r.client.AddSandbox(relaxed(&deadline)), http.StatusInternalServerError, "could not be recorded")
	r.wantServed(t, "anthropic", r.mint(t, "brig-a", "anthropic"))
}

// An end that cannot be recorded is not answered as done, and the route is
// refused all the same.
func TestAnEndThatCannotBeRecordedStillRefusesTheRoute(t *testing.T) {
	r := newEndsRig(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	token := r.mint(t, "brig-a", "anthropic")
	r.block(t)
	_, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic"}})
	wantRefusal(t, err, http.StatusInternalServerError, "only until it registers again")
	r.wantEnded(t, token)
}

// A file the broker cannot read is not read as no ends.
func TestABrokerWithAnUnreadableRouteEndsFileDoesNotStart(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   "not json",
		"invalid id": `[{"id":"a b","policy":"p","route":"r","notAfter":"2026-01-02T03:04:05Z"}]`,
		"no time":    `[{"id":"brig-a","policy":"p","route":"r"}]`,
		"no expiry":  `[{"id":"brig-a","policy":"p","route":"r","endedAt":"2026-01-02T03:04:05Z"}]`,
		"no route":   `[{"id":"brig-a","policy":"p","notAfter":"2026-01-02T03:04:05Z"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := shortDir(t)
			if err := os.WriteFile(filepath.Join(dir, injector.RouteEndsName), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			srv, err := newServer(serverConfig{dir: dir, renewerFor: noRenewer(t), logTo: io.Discard,
				openStore: func() (secret.Store, error) { return newMemStore(), nil }})
			if err == nil {
				srv.close()
				t.Fatal("a broker started on a route ends file it could not read")
			}
		})
	}
}

// A deadline the broker could not keep is refused, not dropped: the zero
// time, which reads as none, and one on a route that a divert handler serves
// past the route handler.
func TestADeadlineTheBrokerCannotKeepIsRefused(t *testing.T) {
	r := newEndsRig(t)
	wantRefusal(t, r.client.AddSandbox(relaxed(&time.Time{})), http.StatusBadRequest, "zero time")

	relayMode(t)
	deadline := endsStart.Add(time.Hour)
	sb := relaxed(&deadline)
	sb.Routes[0].Route.Mode = "relay"
	sb.Modes = map[v1alpha1.RouteMode]json.RawMessage{"relay": json.RawMessage(`{}`)}
	wantRefusal(t, r.client.AddSandbox(sb), http.StatusBadRequest, "ends only a route it serves")
	sb.Routes[0].NotAfter = nil
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatal(err)
	}
	_, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"github", "anthropic"}})
	wantRefusal(t, err, http.StatusBadRequest, "ends only a route it serves")
	r.wantServed(t, "github", r.mint(t, "brig-a", "github"))
}

// A route with an end on record that moves to a mode a divert handler serves
// is refused, with or without a deadline: the divert handler would serve it
// past its end.
func TestARouteWithAnEndCannotMoveToADivertMode(t *testing.T) {
	r := newEndsRig(t)
	relayMode(t)
	deadline := endsStart.Add(time.Hour)
	r.add(t, &deadline)
	if _, err := r.client.EndRoutes("brig-a", injector.EndRoutesRequest{Routes: []string{"anthropic"}}); err != nil {
		t.Fatal(err)
	}
	sb := relaxed(nil)
	sb.Routes[0].Route.Mode = "relay"
	sb.Modes = map[v1alpha1.RouteMode]json.RawMessage{"relay": json.RawMessage(`{}`)}
	wantRefusal(t, r.client.AddSandbox(sb), http.StatusBadRequest,
		"has an end on record until 2026-03-04T21:00:00Z")
	r.wantEnded(t, "")
}

// hookStore is a memStore that runs onRead, once, before it reads name.
type hookStore struct {
	*memStore
	name   string
	once   sync.Once
	onRead func()
}

func (h *hookStore) Read(name string) ([]byte, error) {
	if name == h.name {
		h.once.Do(h.onRead)
	}
	return h.memStore.Read(name)
}

// An end that another registration of the sandbox records while the checks of
// this one run still refuses the move to a divert mode. The other
// registration runs from the read of the gcp secret, which is after the first
// look at the records and before the lock is taken.
func TestAnEndRecordedDuringTheChecksRefusesADivertMode(t *testing.T) {
	deadline := endsStart.Add(time.Hour)
	const want = "has an end on record until 2026-03-04T21:00:00Z"
	setup := func(t *testing.T, during func(r *endsRig)) (*endsRig, *fakeGCloud, error) {
		relayMode(t)
		r := &endsRig{u: newUpstream(t), clock: &atomic.Pointer[time.Time]{}}
		r.at(endsStart)
		store := &hookStore{memStore: newMemStore(), name: "gcp", onRead: func() { during(r) }}
		if err := store.Create("gcp", []byte(gcpPointer)); err != nil {
			t.Fatal(err)
		}
		var f *fakeGCloud
		r.running, f = startGCPBroker(t, serverConfig{now: func() time.Time { return *r.clock.Load() },
			openStore: func() (secret.Store, error) { return store, nil }}, r.u)
		sb := relaxed(nil)
		sb.Routes[0].Route.Mode = "relay"
		sb.Routes = append(sb.Routes, gcpBrokerRoute())
		sb.Modes = map[v1alpha1.RouteMode]json.RawMessage{"relay": json.RawMessage(`{}`)}
		err := r.client.AddSandbox(sb)
		if n := len(f.calls(t)); n != 1 {
			t.Fatalf("the registration minted %d times, want 1", n)
		}
		return r, f, err
	}

	t.Run("the other registration stays", func(t *testing.T) {
		r, _, err := setup(t, func(r *endsRig) {
			if err := r.client.AddSandbox(relaxed(&deadline)); err != nil {
				t.Error(err)
			}
		})
		wantRefusal(t, err, http.StatusBadRequest, want)
		token := r.mint(t, "brig-a", "anthropic")
		r.wantServed(t, "anthropic", token)
		r.at(deadline)
		r.wantEnded(t, token)
	})

	// With no registration left, the token minted for the refused one goes.
	t.Run("the other registration is removed", func(t *testing.T) {
		r, f, err := setup(t, func(r *endsRig) {
			if err := r.client.AddSandbox(relaxed(&deadline)); err != nil {
				t.Error(err)
			}
			if _, err := r.client.RemoveSandbox("brig-a"); err != nil {
				t.Error(err)
			}
		})
		wantRefusal(t, err, http.StatusBadRequest, want)
		if _, err := r.client.Add(gcpSandbox("brig-a")); err != nil {
			t.Fatal(err)
		}
		if n := len(f.calls(t)); n != 2 {
			t.Errorf("minted %d times in all, want 2: the token of the refused registration was kept", n)
		}
	})
}

// A route that has ended is not checked at registration, so a login that
// lapsed since does not refuse the routes beside it.
func TestAnEndedRouteIsNotCheckedAtRegistration(t *testing.T) {
	r, f := startGCPBroker(t, serverConfig{}, nil)
	if err := r.store.Create("gcp", []byte(gcpPointer)); err != nil {
		t.Fatal(err)
	}
	f.lapse(t)
	sb := gcpSandbox("brig-a")
	sb.Routes = append(sb.Routes, githubRoute())
	if _, err := r.client.Add(sb); err == nil {
		t.Fatal("a lapsed login did not refuse a live gcp route")
	}
	past := time.Now().Add(-time.Hour)
	sb.Routes[0].NotAfter = &past
	if _, err := r.client.Add(sb); err != nil {
		t.Fatalf("a lapsed login of an ended route refused the registration: %v", err)
	}
	r.mint(t, "brig-a", "github")
	if _, err := r.client.Mint(injector.MintRequest{Sandbox: "brig-a", Route: "gcp"}); err == nil ||
		!strings.Contains(fmt.Sprint(err), relaxationEnded) {
		t.Errorf("a mint for the ended route = %v", err)
	}
}
