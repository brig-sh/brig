package broker

import (
	"context"
	"errors"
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
	// as in use until its Done is called, or ErrNoGrant when there is none. A
	// grant that has expired is not live, whether or not anything has
	// removed it yet.
	//
	// registration is the Handler's number of the registration the request
	// was authorized under, as Registration returns it. A grant is for the
	// registration it was placed for, and Use returns ErrGrantRegistration,
	// and no grant, for any other. Without that check a request the guest
	// held on its body while the sandbox was registered again would take a
	// grant placed for the new registration and send its value to the
	// upstream of the old one.
	Use(sandbox, route string, registration uint64) (*GrantUse, error)
}

// ErrNoGrant is Use with no live grant for the route.
var ErrNoGrant = errors.New("no grant is live for the route")

// ErrGrantRegistration is Use with a live grant for the route that was placed
// for another registration of the sandbox than the request's.
var ErrGrantRegistration = errors.New("the grant was placed for another registration of the sandbox")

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

// useGrant returns the live grant of route of sandbox, for a request that
// was authorized under registration. Without Grants there is never one: a
// route with credential.grant is refused, and its credential is not looked
// for anywhere else. Its error is ErrGrantRegistration for a grant of another
// registration, and ErrNoGrant for everything else that is not a grant.
func (h *Handler) useGrant(sandbox, route string, registration uint64) (*GrantUse, error) {
	if h.grants == nil {
		return nil, ErrNoGrant
	}
	g, err := h.grants.Use(sandbox, route, registration)
	switch {
	case errors.Is(err, ErrGrantRegistration):
		return nil, ErrGrantRegistration
	case err != nil || g == nil:
		return nil, ErrNoGrant
	}
	return g, nil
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
