package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/secret"
)

// restart stops r and serves a new broker on the same directory.
func (r *running) restart(t *testing.T, u *upstream) *running {
	t.Helper()
	r.cancel()
	<-r.done
	r.done <- nil
	return startBroker(t, r.dir, u, nil)
}

// A revoked sandbox loses its tokens at once, and the registration that the
// next exec of it sends is refused, so the agent gets no new token and the
// upstream never sees another request for it.
func TestARevokedSandboxCannotRegisterAgain(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatal(err)
	}
	token := r.mint(t, "brig-a", "anthropic")
	got, err := r.client.Revoke("brig-a", injector.RevokeRequest{By: "ops@example.com", Reason: "unexpected egress"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Removed || got.Remaining != 0 || got.Revocation.ID != "brig-a" || got.Revocation.By != "ops@example.com" ||
		got.Revocation.At.IsZero() {
		t.Fatalf("revoke = %+v", got)
	}
	if code := r.send(t, "brig-a", "anthropic", token, "/v1/messages"); code != http.StatusNotFound {
		t.Errorf("the token of a revoked sandbox got %d, want 404", code)
	}
	err = r.client.AddSandbox(sb)
	var refused *injector.RefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || refused.Kind != injector.RefusalRevoked {
		t.Fatalf("registering a revoked sandbox = %v, want a 403 revoked refusal", err)
	}
	for _, want := range []string{"brig-a", "ops@example.com", "unexpected egress", "brig broker reinstate brig-a"} {
		if !strings.Contains(refused.Message, want) {
			t.Errorf("the refusal %q does not name %q", refused.Message, want)
		}
	}
	if _, err := r.client.Mint(injector.MintRequest{Sandbox: "brig-a", Route: "anthropic"}); err == nil {
		t.Error("a revoked sandbox was minted a token")
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("upstream saw %d requests, want none", n)
	}
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Sandboxes) != 0 || len(st.Revoked) != 1 || st.Revoked[0].ID != "brig-a" {
		t.Errorf("status = %+v, want brig-a revoked and nothing registered", st)
	}
	audit, err := os.ReadFile(filepath.Join(r.dir, injector.AuditName))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"msg=revoke sandbox=brig-a", "msg=register sandbox=brig-a status=403 check=revoked"} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("the audit log has no %q:\n%s", want, audit)
		}
	}
}

// The revocation is kept on disk, so a broker that stops when it is idle,
// and the one the next run starts, still refuse the sandbox. Only a
// reinstatement lets it register again.
func TestARevocationOutlivesTheBrokerUntilReinstated(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	if _, err := r.client.Revoke("brig-a", injector.RevokeRequest{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(r.dir, injector.RevokedName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("%s has mode %v, want 0600", injector.RevokedName, info.Mode().Perm())
	}
	r = r.restart(t, u)
	var refused *injector.RefusedError
	if err := r.client.AddSandbox(sb); !errors.As(err, &refused) || refused.Kind != injector.RefusalRevoked {
		t.Fatalf("registering after a restart = %v, want a revoked refusal", err)
	}
	// A second revoke keeps the first record.
	first, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	again, err := r.client.Revoke("brig-a", injector.RevokeRequest{By: "someone else"})
	if err != nil || again.Revocation.By != "" || !again.Revocation.At.Equal(first.Revoked[0].At) {
		t.Errorf("a second revoke = %+v, %v, want the first record kept", again, err)
	}
	re, err := r.client.Reinstate("brig-a")
	if err != nil || !re.Reinstated {
		t.Fatalf("reinstate = %+v, %v", re, err)
	}
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatalf("registering after the reinstatement: %v", err)
	}
	if code := r.send(t, "brig-a", "anthropic", r.mint(t, "brig-a", "anthropic"), "/v1/messages"); code != http.StatusOK {
		t.Errorf("a token after the reinstatement got %d", code)
	}
	r = r.restart(t, u)
	if err := r.client.AddSandbox(sb); err != nil {
		t.Errorf("the reinstatement did not outlive a restart: %v", err)
	}
	if re, err := r.client.Reinstate("brig-b"); err != nil || re.Reinstated {
		t.Errorf("reinstating a sandbox never revoked = %+v, %v", re, err)
	}
}

// A revocation file the broker cannot read is not read as none: the broker
// refuses to start rather than serve the sandboxes it names.
func TestABrokerWithAnUnreadableRevocationFileDoesNotStart(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   "not json",
		"invalid id": `[{"id":"a b","at":"2026-01-02T03:04:05Z"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := shortDir(t)
			if err := os.WriteFile(filepath.Join(dir, injector.RevokedName), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := serverConfig{dir: dir, renewerFor: noRenewer(t), logTo: io.Discard,
				openStore: func() (secret.Store, error) { return newMemStore(), nil }}
			if srv, err := newServer(cfg); err == nil {
				srv.close()
				t.Fatal("a broker started on a revocation file it could not read")
			}
		})
	}
	dir := shortDir(t)
	if err := os.WriteFile(filepath.Join(dir, injector.RevokedName), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := serverConfig{dir: dir, renewerFor: noRenewer(t), logTo: io.Discard,
		openStore: func() (secret.Store, error) { return newMemStore(), nil }}
	if srv, err := newServer(cfg); err == nil {
		srv.close()
		t.Fatal("a broker started on a revocation file others can read")
	}
}

// A revoke names a valid sandbox and carries one bounded line of text.
func TestARevokeIsStrict(t *testing.T) {
	r := startBroker(t, shortDir(t), nil, nil)
	for _, c := range []struct {
		id  string
		req injector.RevokeRequest
	}{
		{"a b", injector.RevokeRequest{}},
		{"brig-a", injector.RevokeRequest{By: "a\nb"}},
		{"brig-a", injector.RevokeRequest{Reason: strings.Repeat("x", maxRevokeText+1)}},
		{"brig-a", injector.RevokeRequest{Scope: "forever"}},
	} {
		var refused *injector.RefusedError
		if _, err := r.client.Revoke(c.id, c.req); !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
			t.Errorf("revoke %q %+v = %v, want 400", c.id, c.req, err)
		}
	}
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 0 {
		t.Errorf("refused revokes recorded %+v", st.Revoked)
	}
}

// A revoke the broker cannot write down is answered 500 and is not held: the
// file is what the next broker reads, so a broker that kept the entry would
// refuse a sandbox that its successor serves.
func TestARevokeThatCannotBeRecordedIsNotHeld(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	// A directory where revoked.json goes makes the rename of the new file
	// fail, as a full disk would make the write fail.
	if err := os.Mkdir(filepath.Join(r.dir, injector.RevokedName), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := r.client.Revoke("brig-a", injector.RevokeRequest{})
	if err == nil {
		t.Fatal("a revoke that could not be recorded was answered as done")
	}
	if !strings.Contains(err.Error(), "nothing was revoked") {
		t.Errorf("error %q does not say nothing was revoked", err)
	}
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 0 {
		t.Errorf("the broker holds %+v after a revoke it could not record", st.Revoked)
	}
	if err := r.client.AddSandbox(sb); err != nil {
		t.Errorf("registering after an unrecorded revoke: %v", err)
	}
}

// A second revoke that cannot be recorded leaves the first in place, and the
// answer says so rather than claiming the sandbox is not revoked.
func TestAFailedSecondRevokeSaysTheFirstStands(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	if _, err := r.client.Revoke("brig-a", injector.RevokeRequest{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.dir, injector.RevokedName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := r.client.Revoke("brig-a", injector.RevokeRequest{})
	if err == nil {
		t.Fatal("a revoke that could not be recorded was answered as done")
	}
	if !strings.Contains(err.Error(), "that revocation still stands") || strings.Contains(err.Error(), "nothing was revoked") {
		t.Errorf("error %q does not say the earlier revocation stands", err)
	}
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 1 {
		t.Errorf("the broker holds %+v, want the first revocation", st.Revoked)
	}
}

// A second revoke of a sandbox is answered as already revoked, with the first
// record, and its own reason is not recorded.
func TestASecondRevokeIsAnsweredAsAlreadyRevoked(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	first, err := r.client.Revoke("brig-a", injector.RevokeRequest{Reason: "first"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Already {
		t.Error("the first revoke was answered as already revoked")
	}
	second, err := r.client.Revoke("brig-a", injector.RevokeRequest{Reason: "second"})
	if err != nil {
		t.Fatal(err)
	}
	if !second.Already || second.Revocation.Reason != "first" {
		t.Errorf("second revoke = %+v, want Already with the first record", second)
	}
}

// brig stop and brig rm remove the sandbox from the broker; neither lifts a
// revocation.
func TestARevocationSurvivesTheSandboxBeingRemoved(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if _, err := r.client.Revoke("brig-a", injector.RevokeRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.client.RemoveSandbox("brig-a"); err != nil {
		t.Fatal(err)
	}
	var refused *injector.RefusedError
	if err := r.client.AddSandbox(sb); !errors.As(err, &refused) || refused.Kind != injector.RefusalRevoked {
		t.Fatalf("registering after the removal = %v, want a revoked refusal", err)
	}
}

// bootRevoke revokes id for its current boot alone.
func (r *running) bootRevoke(t *testing.T, id, reason string) injector.RevokeResponse {
	t.Helper()
	got, err := r.client.Revoke(id, injector.RevokeRequest{By: "deployment", Reason: reason, Scope: injector.ScopeBoot})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// refusedAsRevoked fails the test unless err is the broker's 403 revoked
// refusal, and returns its message.
func refusedAsRevoked(t *testing.T, what string, err error) string {
	t.Helper()
	var refused *injector.RefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || refused.Kind != injector.RefusalRevoked {
		t.Fatalf("%s = %v, want a 403 revoked refusal", what, err)
	}
	return refused.Message
}

// A revocation scoped to a boot refuses the sandbox as a lasting one does,
// through a removal and a broker restart, since the boot it was for may
// still be running. Only the boot lift, which a fresh boot of the name
// sends, lets it register again, and then with a new key, so the tokens of
// the contained boot stay refused.
func TestABootRevocationHoldsUntilTheBootLift(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatal(err)
	}
	token := r.mint(t, "brig-a", "anthropic")
	got := r.bootRevoke(t, "brig-a", "contained")
	if !got.Removed || got.Already || got.Revocation.Scope != injector.ScopeBoot {
		t.Fatalf("a boot revoke = %+v, want the sandbox removed and a boot-scoped record", got)
	}
	if code := r.send(t, "brig-a", "anthropic", token, "/v1/messages"); code != http.StatusNotFound {
		t.Errorf("the token of a boot-revoked sandbox got %d, want 404", code)
	}
	msg := refusedAsRevoked(t, "registering a boot-revoked sandbox", r.client.AddSandbox(sb))
	for _, want := range []string{"brig-a", "deployment", "contained", "`brig stop` ends that boot",
		"brig broker reinstate brig-a"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal %q does not name %q", msg, want)
		}
	}
	if _, err := r.client.Mint(injector.MintRequest{Sandbox: "brig-a", Route: "anthropic"}); err == nil {
		t.Error("a boot-revoked sandbox was minted a token")
	}
	if _, err := r.client.RemoveSandbox("brig-a"); err != nil {
		t.Fatal(err)
	}
	refusedAsRevoked(t, "registering after the removal", r.client.AddSandbox(sb))
	r = r.restart(t, u)
	refusedAsRevoked(t, "registering after a restart", r.client.AddSandbox(sb))
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 1 || st.Revoked[0].Scope != injector.ScopeBoot {
		t.Fatalf("status revoked = %+v, want brig-a scoped to its boot", st.Revoked)
	}
	re, err := r.client.ReinstateBoot("brig-a", time.Now())
	if err != nil || !re.Reinstated {
		t.Fatalf("the boot lift = %+v, %v, want it reinstated", re, err)
	}
	if err := r.client.AddSandbox(sb); err != nil {
		t.Fatalf("registering after the boot lift: %v", err)
	}
	if code := r.send(t, "brig-a", "anthropic", token, "/v1/messages"); code != http.StatusUnauthorized {
		t.Errorf("a token of the revoked boot got %d after the lift, want 401", code)
	}
	if code := r.send(t, "brig-a", "anthropic", r.mint(t, "brig-a", "anthropic"), "/v1/messages"); code != http.StatusOK {
		t.Errorf("a token after the boot lift got %d, want 200", code)
	}
	r = r.restart(t, u)
	if err := r.client.AddSandbox(sb); err != nil {
		t.Errorf("the boot lift did not outlive a restart: %v", err)
	}
	if lines := auditWith(t, r.dir, "msg=reinstate", "sandbox=brig-a", "scope=boot"); len(lines) == 0 {
		t.Error("no audit line names the boot lift")
	}
}

// The boot lift carries when the run saw the old guest gone, and lifts only
// a revocation recorded at or before then. One recorded later is for a boot
// another run made of the same name since: the run that saw the old guest
// gone at T must not lift the revocation of a newer boot made at T+1. A lift
// that does not say when lifts nothing.
func TestABootLiftLeavesARevocationRecordedAfterItsTime(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 8, time.UTC)
	r := startBrokerWith(t, serverConfig{dir: shortDir(t), logTo: io.Discard, now: func() time.Time { return at }},
		newUpstream(t))
	r.bootRevoke(t, "brig-a", "contained")
	for _, path := range []string{"/revocations/brig-a/boot", "/revocations/brig-a/boot?before=yesterday"} {
		w := httptest.NewRecorder()
		r.srv.controlMux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, path, nil))
		if w.Code != http.StatusBadRequest {
			t.Errorf("DELETE %s = %d, want 400", path, w.Code)
		}
	}
	if re, err := r.client.ReinstateBoot("brig-a", at.Add(-time.Nanosecond)); err != nil || re.Reinstated {
		t.Fatalf("a lift bounded before the revocation = %+v, %v, want nothing lifted", re, err)
	}
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 1 || st.Revoked[0].ID != "brig-a" {
		t.Fatalf("status revoked = %+v, want brig-a still revoked", st.Revoked)
	}
	if re, err := r.client.ReinstateBoot("brig-a", at); err != nil || !re.Reinstated {
		t.Errorf("a lift bounded at the revocation's time = %+v, %v, want it lifted", re, err)
	}
}

// The boot lift leaves a lasting revocation in place: what an operator ran
// `brig broker revoke` for is not lifted by a reboot of the sandbox, before
// or after a broker restart.
func TestABootLiftLeavesALastingRevocation(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	if _, err := r.client.Revoke("brig-a", injector.RevokeRequest{By: "ops", Reason: "unexpected egress"}); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"before a restart", "after a restart"} {
		re, err := r.client.ReinstateBoot("brig-a", time.Now())
		if err != nil || re.Reinstated {
			t.Fatalf("the boot lift of a lasting revocation %s = %+v, %v, want nothing lifted", when, re, err)
		}
		msg := refusedAsRevoked(t, "registering after the boot lift "+when, r.client.AddSandbox(sb))
		if !strings.HasSuffix(msg, "and stays revoked until `brig broker reinstate brig-a`") {
			t.Errorf("the refusal of a lasting revocation %s changed: %q", when, msg)
		}
		r = r.restart(t, u)
	}
	if re, err := r.client.ReinstateBoot("brig-b", time.Now()); err != nil || re.Reinstated {
		t.Errorf("the boot lift of a sandbox never revoked = %+v, %v", re, err)
	}
}

// An unscoped revoke of a sandbox revoked for its boot widens the record to
// a lasting one, with its own by and reason, and is not answered as already
// revoked: the boot lift would otherwise end what the operator asked to
// hold.
func TestAnUnscopedRevokeWidensABootRevocation(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	r.bootRevoke(t, "brig-a", "contained")
	got, err := r.client.Revoke("brig-a", injector.RevokeRequest{By: "ops", Reason: "keep it out"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Already || got.Revocation.Scope != "" || got.Revocation.By != "ops" || got.Revocation.Reason != "keep it out" {
		t.Fatalf("an unscoped revoke over a boot revocation = %+v, want a new lasting record", got)
	}
	r = r.restart(t, u)
	if re, err := r.client.ReinstateBoot("brig-a", time.Now()); err != nil || re.Reinstated {
		t.Fatalf("the boot lift of a widened revocation = %+v, %v, want nothing lifted", re, err)
	}
	refusedAsRevoked(t, "registering after the boot lift of a widened revocation", r.client.AddSandbox(sb))
	if lines := auditWith(t, r.dir, "msg=revoke", "sandbox=brig-a", "by=ops", "widened=true"); len(lines) == 0 {
		t.Error("no audit line names the widened revocation")
	}
}

// A boot-scoped revoke of a sandbox revoked for good changes nothing: it is
// answered as already revoked with the lasting record, so the caller can see
// that a later boot lift will not end it.
func TestABootRevokeDoesNotNarrowALastingOne(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	sb := injector.Sandbox{ID: "brig-a", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	if _, err := r.client.Revoke("brig-a", injector.RevokeRequest{Reason: "lasting"}); err != nil {
		t.Fatal(err)
	}
	got := r.bootRevoke(t, "brig-a", "contained")
	if !got.Already || got.Revocation.Scope != "" || got.Revocation.Reason != "lasting" {
		t.Fatalf("a boot revoke over a lasting one = %+v, want Already with the lasting record", got)
	}
	if re, err := r.client.ReinstateBoot("brig-a", time.Now()); err != nil || re.Reinstated {
		t.Fatalf("the boot lift after a narrowing revoke = %+v, %v, want nothing lifted", re, err)
	}
	refusedAsRevoked(t, "registering after the boot lift", r.client.AddSandbox(sb))
}

// A second boot revoke of a sandbox revoked for its boot is answered as
// already revoked, and the record takes its time, by and reason. The boot
// lift compares that time with the end of a boot: a record that kept the
// first time would be lifted by the end of a boot that ended before the
// second revoke was sent, which may not be the boot the second revoke was
// for.
func TestASecondBootRevokeRenewsTheRecord(t *testing.T) {
	first := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	now := first.Add(time.Hour)
	// The broker reads its clock on its own goroutine.
	var clock atomic.Pointer[time.Time]
	clock.Store(&first)
	u := newUpstream(t)
	r := startBrokerWith(t, serverConfig{dir: shortDir(t), logTo: io.Discard, now: func() time.Time { return *clock.Load() }},
		u)
	sb := injector.Sandbox{ID: "brig-b", Profile: "claude-code", Routes: []injector.Route{claudeRoute()}}
	r.bootRevoke(t, "brig-b", "first")
	clock.Store(&now)
	got, err := r.client.Revoke("brig-b", injector.RevokeRequest{By: "deployment 2", Reason: "second",
		Scope: injector.ScopeBoot})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Already || got.Revocation.Scope != injector.ScopeBoot || !got.Revocation.At.Equal(now) ||
		got.Revocation.By != "deployment 2" || got.Revocation.Reason != "second" {
		t.Fatalf("a second boot revoke = %+v, want Already with a record of its own time, by and reason", got)
	}
	// A boot that ended between the two revokes lifts nothing.
	if re, err := r.client.ReinstateBoot("brig-b", first.Add(time.Minute)); err != nil || re.Reinstated {
		t.Fatalf("a lift bounded between the two revokes = %+v, %v, want nothing lifted", re, err)
	}
	r = r.restart(t, u)
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 1 || !st.Revoked[0].At.Equal(now) || st.Revoked[0].Reason != "second" {
		t.Errorf("after a restart the broker holds %+v, want the renewed record", st.Revoked)
	}
	refusedAsRevoked(t, "registering after the second boot revoke", r.client.AddSandbox(sb))
	if lines := auditWith(t, r.dir, "msg=revoke", "sandbox=brig-b", "reason=second", "renewed=true"); len(lines) == 0 {
		t.Error("no audit line names the renewed revocation")
	}
}

// A widening the broker cannot write down is answered 500, and the boot
// revocation it would have replaced still stands, in the broker and in the
// file: neither is left lasting while the next broker would read it as
// scoped, nor lifted.
func TestAFailedWidenKeepsTheBootRevocation(t *testing.T) {
	u := newUpstream(t)
	r := startBroker(t, shortDir(t), u, nil)
	r.bootRevoke(t, "brig-a", "contained")
	path := filepath.Join(r.dir, injector.RevokedName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := r.client.Revoke("brig-a", injector.RevokeRequest{Reason: "keep it out"})
	if err == nil {
		t.Fatal("a widening that could not be recorded was answered as done")
	}
	if !strings.Contains(err.Error(), "its revocation for this boot still stands") {
		t.Errorf("error %q does not say the boot revocation stands", err)
	}
	st, err := r.client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Revoked) != 1 || st.Revoked[0].Scope != injector.ScopeBoot || st.Revoked[0].Reason != "contained" {
		t.Errorf("the broker holds %+v, want the boot revocation", st.Revoked)
	}
}

// writeReplace flushes the file and the directory that holds it before it
// returns, so a record the broker answered for survives a host crash.
func TestWriteReplaceReachesTheDisk(t *testing.T) {
	dir := t.TempDir()
	var synced []string
	prev := syncFile
	syncFile = func(f *os.File) error {
		synced = append(synced, f.Name())
		return prev(f)
	}
	t.Cleanup(func() { syncFile = prev })
	path := filepath.Join(dir, "revoked.json")
	if err := writeReplace(path, []byte("[]\n")); err != nil {
		t.Fatal(err)
	}
	want := []string{path + ".tmp", dir}
	if len(synced) != 2 || synced[0] != want[0] || synced[1] != want[1] {
		t.Errorf("flushed %q, want the temporary file and then %q", synced, want)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "[]\n" {
		t.Errorf("file = %q, %v", got, err)
	}
	// A flush that fails is an error, and leaves no file behind to be read
	// as the record.
	syncFile = func(*os.File) error { return errors.New("disk gone") }
	other := filepath.Join(dir, "other.json")
	if err := writeReplace(other, []byte("x")); err == nil {
		t.Error("a failed flush was answered as written")
	}
	if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed flush left %s: %v", other, err)
	}
}
