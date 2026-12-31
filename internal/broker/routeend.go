package broker

import (
	"net/http"
	"time"
)

// RouteEnd is when a route ends. The zero value is a route with no end.
type RouteEnd struct {
	// NotAfter is the deadline of the route, or the zero time. The route is
	// refused at that instant and after it.
	NotAfter time.Time
	// EndedAt is when the route was ended ahead of its deadline, or the zero
	// time. It is a fact and not a deadline, so a clock set back does not
	// serve the route again.
	EndedAt time.Time
}

// Ended reports whether the route has ended at now, and since when.
func (e RouteEnd) Ended(now time.Time) (time.Time, bool) {
	if !e.EndedAt.IsZero() {
		return e.EndedAt, true
	}
	if !e.NotAfter.IsZero() && !now.Before(e.NotAfter) {
		return e.NotAfter, true
	}
	return time.Time{}, false
}

// RouteEndedError refuses a route that has ended. Its text names no
// credential and no host path, so the guest and brig are both shown it.
type RouteEndedError struct {
	Route string
	At    time.Time
}

func (e *RouteEndedError) Error() string {
	return "route " + e.Route + ": the route's relaxation ended at " + e.At.UTC().Format(time.RFC3339)
}

// ended returns the refusal of the route at now, or nil while it is served.
func (rt *route) ended(now time.Time) *RouteEndedError {
	if end := rt.end.Load(); end != nil {
		if at, ok := end.Ended(now); ok {
			return &RouteEndedError{Route: rt.spec.Name, At: at}
		}
	}
	return nil
}

// refuseEnded answers 403 for a request to a route that has ended. It is not
// a 401: a client answers that by asking for another credential, and none
// opens the route.
func refuseEnded(w http.ResponseWriter, a *auditLine, err *RouteEndedError) {
	a.check = "route.ended"
	http.Error(w, "brig broker: "+err.Error(), http.StatusForbidden)
}

// RegisteredRoute returns the route name of sandbox id as it is registered,
// and whether there is one.
func (h *Handler) RegisteredRoute(id, name string) (Route, bool) {
	sb := h.sandbox(id)
	if sb == nil {
		return Route{}, false
	}
	rt := sb.routes[name]
	if rt == nil {
		return Route{}, false
	}
	r := Route{Policy: rt.policy, Route: *rt.spec.DeepCopy()}
	if end := rt.end.Load(); end != nil {
		r.End = *end
	}
	return r, true
}

// SetRouteEnd replaces when the route name of sandbox id ends. The sandbox
// keeps its key, so the tokens of its other routes stay valid. A route that
// is not registered is left alone.
func (h *Handler) SetRouteEnd(id, name string, end RouteEnd) {
	if sb := h.sandbox(id); sb != nil {
		if rt := sb.routes[name]; rt != nil {
			rt.end.Store(&end)
		}
	}
}
