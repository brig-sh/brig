package broker

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const endedText = "the route's relaxation ended at "

// endingRoutes is a route to up that ends at end, beside one with no end.
func endingRoutes(t *testing.T, up *upstream, end RouteEnd) []Route {
	t.Helper()
	ending := customRoute(t, "ending", up.URL, nil)
	ending.End = end
	return []Route{ending, customRoute(t, "own", up.URL, nil)}
}

func apiKey(tok string) http.Header { return http.Header{"X-Api-Key": {tok}} }

// A route is served and minted for until its deadline, and neither at the
// deadline. The refusal says why, reads no credential and reaches no
// upstream, and the route beside it is served on.
func TestARouteEndsAtItsDeadline(t *testing.T) {
	up := newUpstream(t, nil)
	deadline := rigStart.Add(time.Hour)
	r := newRig(t, up, endingRoutes(t, up, RouteEnd{NotAfter: deadline}))
	tok, own := r.mint("brig-a", "ending"), r.mint("brig-a", "own")

	r.clock.Advance(time.Hour - time.Second)
	resp, _ := r.do("GET", "/brig-a/r/ending/v1", apiKey(tok), "")
	wantStatus(t, resp, http.StatusOK)
	r.mint("brig-a", "ending")
	before, _ := r.creds.counts()

	r.clock.Advance(time.Second)
	resp, body := r.do("GET", "/brig-a/r/ending/v1", apiKey(tok), "")
	wantStatus(t, resp, http.StatusForbidden)
	if !strings.Contains(body, endedText+"2026-10-15T13:00:00Z") || strings.Contains(body, "session token was refused") {
		t.Errorf("the refusal %q does not say that the relaxation ended", body)
	}
	if !strings.Contains(r.audit.String(), "check=route.ended") {
		t.Errorf("no audit line with check=route.ended:\n%s", r.audit)
	}
	_, err := r.h.Mint("brig-a", "", "ending", time.Hour)
	var ended *RouteEndedError
	if !errors.As(err, &ended) || !ended.At.Equal(deadline) {
		t.Errorf("a mint at the deadline = %v, want a RouteEndedError", err)
	}
	if after, _ := r.creds.counts(); after != before {
		t.Error("a refused request read the credential")
	}
	if n := up.count(); n != 1 {
		t.Errorf("the upstream saw %d requests, want the one before the deadline", n)
	}
	resp, _ = r.do("GET", "/brig-a/r/own/v1", apiKey(own), "")
	wantStatus(t, resp, http.StatusOK)
	r.mint("brig-a", "own")
}

// Only a holder of a token the broker minted for the route learns that it
// ended, an expired one included. Any other sender is refused as before.
func TestTheEndOfARouteIsToldToItsTokenAlone(t *testing.T) {
	up := newUpstream(t, nil)
	r := newRig(t, up, endingRoutes(t, up, RouteEnd{NotAfter: rigStart.Add(time.Hour)}))
	tok, own := r.mint("brig-a", "ending"), r.mint("brig-a", "own")
	other := r.mint("brig-b", "ending")
	r.clock.Advance(time.Hour)
	for name, bad := range map[string]string{"none": "", "forged": tok[:len(tok)-4] + "AAAA",
		"another route's": own, "another sandbox's": other} {
		resp, body := r.do("GET", "/brig-a/r/ending/v1", apiKey(bad), "")
		wantStatus(t, resp, http.StatusUnauthorized)
		if strings.Contains(body, "relaxation") {
			t.Errorf("%s token: the refusal %q tells of the relaxation", name, body)
		}
	}
	r.clock.Advance(DefaultTokenTTL)
	resp, body := r.do("GET", "/brig-a/r/ending/v1", apiKey(tok), "")
	wantStatus(t, resp, http.StatusForbidden)
	if !strings.Contains(body, endedText) {
		t.Errorf("an expired token of an ended route got %q", body)
	}
}

// A route ended ahead of its deadline is refused from that request on, and a
// clock set back does not serve it again.
func TestARouteEndedEarlyStaysEnded(t *testing.T) {
	up := newUpstream(t, nil)
	r := newRig(t, up, endingRoutes(t, up, RouteEnd{}))
	tok, own := r.mint("brig-a", "ending"), r.mint("brig-a", "own")
	resp, _ := r.do("GET", "/brig-a/r/ending/v1", apiKey(tok), "")
	wantStatus(t, resp, http.StatusOK)
	r.h.SetRouteEnd("brig-a", "ending", RouteEnd{EndedAt: rigStart})
	r.clock.Advance(-time.Minute)
	resp, _ = r.do("GET", "/brig-a/r/ending/v1", apiKey(tok), "")
	wantStatus(t, resp, http.StatusForbidden)
	resp, _ = r.do("GET", "/brig-a/r/own/v1", apiKey(own), "")
	wantStatus(t, resp, http.StatusOK)
	// The same route of another sandbox is another route.
	resp, _ = r.do("GET", "/brig-b/r/ending/v1", apiKey(r.mint("brig-b", "ending")), "")
	wantStatus(t, resp, http.StatusOK)
}

// A passthrough route has no session token to expire, so its deadline alone
// ends it.
func TestAPassthroughRouteEndsAtItsDeadline(t *testing.T) {
	up := newUpstream(t, nil)
	rt := passthroughRoute(t, up.URL, nil)
	rt.End.NotAfter = rigStart.Add(time.Hour)
	r := newRig(t, up, []Route{rt}, arrivedAs("brig-a"))
	r.clock.Advance(time.Hour - time.Second)
	resp, _ := r.do("GET", "/brig-a/r/anthropic/v1/models", guestHeader(), "")
	wantStatus(t, resp, http.StatusOK)
	r.clock.Advance(time.Second)
	resp, body := r.do("GET", "/brig-a/r/anthropic/v1/models", guestHeader(), "")
	wantStatus(t, resp, http.StatusForbidden)
	if !strings.Contains(body, endedText) || up.count() != 1 {
		t.Errorf("refusal %q, %d upstream requests, want 1", body, up.count())
	}
}

// expiringBody moves the clock as the broker reads the body to its end, so
// the deadline passes while the request is held.
type expiringBody struct {
	io.Reader
	atEOF func()
}

func (b *expiringBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		b.atEOF()
	}
	return n, err
}

func (*expiringBody) Close() error { return nil }

// A request that arrives before the deadline, and whose body is still being
// held at it, never reaches the upstream.
func TestARouteThatEndsWhileTheBodyIsHeldIsRefused(t *testing.T) {
	up := newUpstream(t, nil)
	r := newRig(t, up, endingRoutes(t, up, RouteEnd{NotAfter: rigStart.Add(time.Hour)}))
	tok := r.mint("brig-a", "ending")
	r.clock.Advance(time.Hour - time.Second)
	// Served in process, so the test holds the body the handler reads.
	req := httptest.NewRequest("POST", "/brig-a/r/ending/v1", &expiringBody{Reader: strings.NewReader("hello"),
		atEOF: func() { r.clock.Advance(time.Second) }})
	req.Header = apiKey(tok)
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), endedText) {
		t.Errorf("answer %d %q, want 403 and the end of the relaxation", rec.Code, rec.Body)
	}
	if up.count() != 0 {
		t.Error("a request held past the deadline reached the upstream")
	}
}
