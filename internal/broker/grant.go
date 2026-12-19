package broker

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// Grants is where the Handler finds the credential of a route with
// credential.grant: required. Such a route names no secret: its credential
// is placed with the process that hosts the Handler while it runs, and that
// process implements this, so the package holds no grant of its own.
type Grants interface {
	// Use returns the grant that is live now for route of sandbox, counted
	// as in use until its Done is called, or false when there is none. A
	// grant that has expired is not live, whether or not anything has
	// removed it yet.
	Use(sandbox, route string) (*GrantUse, bool)
}

// GrantUse is one request's hold on a grant.
type GrantUse struct {
	// ID names the grant on the audit line. It is never the value.
	ID string
	// Value is the credential, sent as one header value. It is the grant's
	// own bytes, which the owner clears once the last use is done, so it is
	// read only before Done.
	Value []byte
	// Transport carries the upstream requests of this grant, so that its
	// owner can close every connection the credential was sent on. Nil is
	// the Handler's own transport.
	Transport http.RoundTripper
	// Context is done when the grant ends: revoked, expired, replaced, or
	// dropped with its sandbox.
	Context context.Context
	// Done ends the use. The owner of the grant waits for it before it
	// reports the grant gone.
	Done func()
}

// grantEndGrace is how long a request whose grant ended may still write to
// the guest. Ending the context stops the upstream, but not a write that
// blocks on a guest that stopped reading, and the owner of the grant waits
// for the request. The time is enough to send the refusal, and short enough
// that a revoke is not held by a guest.
const grantEndGrace = 500 * time.Millisecond

type grantKey struct{}

// grantOf returns the grant the request of ctx uses, or nil.
func grantOf(ctx context.Context) *GrantUse {
	g, _ := ctx.Value(grantKey{}).(*GrantUse)
	return g
}

// useGrant returns the live grant of route of sandbox. Without Grants there
// is never one: a route with credential.grant is refused, and its credential
// is not looked for anywhere else.
func (h *Handler) useGrant(sandbox, route string) (*GrantUse, bool) {
	if h.grants == nil {
		return nil, false
	}
	g, ok := h.grants.Use(sandbox, route)
	if !ok || g == nil {
		return nil, false
	}
	return g, true
}

// bindGrant ties a request to the grant it uses. The request it returns
// carries the grant, so every upstream request made for it goes out on the
// grant's transport, and its context ends when the grant does, so a request
// in flight does not outlive a revoke or an expiry. The caller runs the
// returned func when the request is over.
func bindGrant(w http.ResponseWriter, r *http.Request, g *GrantUse) (*http.Request, func()) {
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), grantKey{}, g))
	over := EndWithGrant(g.Context, w, cancel)
	return r.WithContext(ctx), func() {
		over()
		cancel()
		g.Done()
	}
}

// EndWithGrant makes the end of a grant end a request that is being
// answered on w. When ended is done it calls cancel, which the caller has
// tied to the upstream request, and bounds what is still written to the
// guest by grantEndGrace. The caller runs the returned func when the request
// is over, before it gives up its hold on the grant.
func EndWithGrant(ended context.Context, w http.ResponseWriter, cancel context.CancelFunc) (over func()) {
	rc := http.NewResponseController(w)
	var (
		mu        sync.Mutex
		done, cut bool
	)
	stop := context.AfterFunc(ended, func() {
		cancel()
		mu.Lock()
		defer mu.Unlock()
		// A request that is over has given its connection back, and the
		// deadline would cut the next request on it.
		if !done {
			cut = true
			_ = rc.SetWriteDeadline(time.Now().Add(grantEndGrace))
		}
	})
	return func() {
		stop()
		mu.Lock()
		done = true
		wasCut := cut
		mu.Unlock()
		// The connection may serve another request, which must not inherit
		// a deadline that has passed.
		if wasCut {
			_ = rc.SetWriteDeadline(time.Time{})
		}
	}
}

// roundTrip sends req upstream: on the transport of the grant the request
// uses, when it uses one, and on the Handler's own otherwise.
func (h *Handler) roundTrip(req *http.Request) (*http.Response, error) {
	if g := grantOf(req.Context()); g != nil && g.Transport != nil {
		return g.Transport.RoundTrip(req)
	}
	return h.transport.RoundTrip(req)
}

// grantEnded reports whether ctx is of a request whose grant has ended.
func grantEnded(ctx context.Context) bool {
	g := grantOf(ctx)
	return g != nil && g.Context.Err() != nil
}
