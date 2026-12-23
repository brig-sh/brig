package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/broker"
	"github.com/brig-sh/brig/internal/injector"
)

// This file keeps when routes end. A registration can give a route a
// deadline, and end-routes ends one now. Both are recorded in routeends.json,
// because the registrations are not: after a restart the sandbox registers
// again, and a route that ended must not come back with it.
//
// Removing a sandbox drops no record: brig removes it before every boot, and
// the broker cannot tell that from the end of its use. A record goes by the
// clock instead, so each one needs a deadline.

const (
	// maxRouteSpan bounds how far ahead a deadline may be, and with it how
	// long a record can last.
	maxRouteSpan = 8 * time.Hour
	// routeEndKept is how long a record outlives its deadline. Dropped at the
	// deadline, it would let a registration that carries no notAfter serve
	// the route again, and so would a clock set back to before the deadline
	// for one that carries the same. It is as long again as the longest
	// deadline.
	routeEndKept = maxRouteSpan
)

// routeKey names a route of a sandbox in the records. The policy is part of
// it, so a record of one policy's route never ends the route of the same
// name that another policy declares.
type routeKey struct{ policy, route string }

func keyOf(rt broker.Route) routeKey { return routeKey{rt.Policy, rt.Route.Name} }

// brokerEnd is the record as the route handler takes it. The zero record is
// a route with no end.
func brokerEnd(r injector.RouteEnd) broker.RouteEnd {
	var end broker.RouteEnd
	if r.NotAfter != nil {
		end.NotAfter = *r.NotAfter
	}
	if r.EndedAt != nil {
		end.EndedAt = *r.EndedAt
	}
	return end
}

// expiry is when the record r has served its use.
func expiry(r injector.RouteEnd) time.Time { return r.NotAfter.Add(routeEndKept) }

// expired reports whether the record r has served its use at now.
func expired(r injector.RouteEnd, now time.Time) bool { return !now.Before(expiry(r)) }

// pruneRouteEnds returns all without the records that expired at now. The
// maps are new ones: a registration goes on to read the map it recorded, and
// a route whose deadline is long past must still end by it.
func pruneRouteEnds(all map[string]map[routeKey]injector.RouteEnd, now time.Time) map[string]map[routeKey]injector.RouteEnd {
	out := map[string]map[routeKey]injector.RouteEnd{}
	for id, ends := range all {
		kept := maps.Clone(ends)
		maps.DeleteFunc(kept, func(_ routeKey, r injector.RouteEnd) bool { return expired(r, now) })
		if len(kept) > 0 {
			out[id] = kept
		}
	}
	return out
}

// checkNotAfter refuses a deadline the broker could not keep, or would have
// to keep a record of for longer than maxRouteSpan.
func checkNotAfter(rt injector.Route, expanded v1alpha1.Route, now time.Time) error {
	if rt.NotAfter == nil {
		return nil
	}
	// The zero time reads as no deadline further on, so it would serve the
	// route for good.
	if rt.NotAfter.IsZero() {
		return fmt.Errorf("route %s: notAfter is the zero time; leave it out for a route with no deadline", expanded.Name)
	}
	if !expanded.Mode.AtBrigInternal() {
		return errCannotEnd(expanded)
	}
	if rt.NotAfter.After(now.Add(maxRouteSpan)) {
		return fmt.Errorf("route %s: notAfter %s is more than %s ahead", expanded.Name,
			rt.NotAfter.UTC().Format(time.RFC3339), maxRouteSpan)
	}
	return nil
}

// routeEnd returns the end on record of the route k of sandbox id, and
// whether there is one that has not expired.
func (s *server) routeEnd(id string, k routeKey) (injector.RouteEnd, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.routeEnds[id][k]
	return r, ok && !expired(r, s.clock())
}

// errCannotEnd refuses to end a route in a mode that a divert handler
// serves. Its connections never reach the route handler, which is what
// refuses a route that ended.
func errCannotEnd(rt v1alpha1.Route) error {
	return fmt.Errorf("route %s is mode %q, and the broker ends only a route it serves at brig.internal", rt.Name, rt.Mode)
}

// errEndOnRecord refuses a route whose end r is on record and that has moved
// to a mode a divert handler serves, which would serve it past that end. It
// says when the record expires, because no registration of the route in that
// mode is taken before then.
func errEndOnRecord(rt v1alpha1.Route, r injector.RouteEnd) error {
	return fmt.Errorf("%w, and it has an end on record until %s", errCannotEnd(rt), expiry(r).UTC().Format(time.RFC3339))
}

// loadRouteEnds reads the records in dir that have not expired at now. A
// missing file is none. A file that does not parse stops the broker, as
// revoked.json does: reading it as empty would serve every route it ends.
func loadRouteEnds(dir string, now time.Time) (map[string]map[routeKey]injector.RouteEnd, error) {
	path := filepath.Join(dir, injector.RouteEndsName)
	out := map[string]map[routeKey]injector.RouteEnd{}
	f, err := openExisting(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var list []injector.RouteEnd
	if err := json.NewDecoder(f).Decode(&list); err != nil {
		return nil, fmt.Errorf("the route ends in %s do not parse, so the broker does not start: %w. "+
			"Fix the file, or remove it to serve again every route it ends", path, err)
	}
	for _, r := range list {
		if err := broker.ValidID(r.ID); err != nil {
			return nil, fmt.Errorf("the route ends in %s name a sandbox that is not valid: %w", path, err)
		}
		// A record with no deadline would never expire, and the broker writes
		// none.
		if r.Route == "" || brokerEnd(r).NotAfter.IsZero() {
			return nil, fmt.Errorf("the route ends in %s hold a record of sandbox %s with no route or no notAfter", path, r.ID)
		}
		if out[r.ID] == nil {
			out[r.ID] = map[routeKey]injector.RouteEnd{}
		}
		out[r.ID][routeKey{r.Policy, r.Route}] = r
	}
	return pruneRouteEnds(out, now), nil
}

// saveRouteEnds drops the records that expired and writes the others whole.
// s.mu is held.
func (s *server) saveRouteEnds() error {
	s.routeEnds = pruneRouteEnds(s.routeEnds, s.clock())
	list := []injector.RouteEnd{}
	for _, ends := range s.routeEnds {
		list = slices.AppendSeq(list, maps.Values(ends))
	}
	slices.SortFunc(list, func(a, b injector.RouteEnd) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Route, b.Route))
	})
	blob, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeReplace(filepath.Join(s.cfg.dir, injector.RouteEndsName), append(blob, '\n'))
}

// nextRouteEnds returns the records of sandbox id once routes is registered.
// A route that carries the deadline on record keeps its record, one ended
// ahead of that deadline included: a run that read the relaxation before it
// was ended would otherwise bring the route back. So does a route that
// carries none. Another deadline is another relaxation, and starts a record.
// A record that expired holds nothing, also when no write has dropped it yet.
// s.mu is held.
func (s *server) nextRouteEnds(id string, routes []injector.Route) map[routeKey]injector.RouteEnd {
	next := maps.Clone(s.routeEnds[id])
	now := s.clock()
	maps.DeleteFunc(next, func(_ routeKey, r injector.RouteEnd) bool { return expired(r, now) })
	for _, rt := range routes {
		if rt.NotAfter == nil {
			continue
		}
		k := routeKey{rt.Policy, rt.Route.Name}
		if old := next[k].NotAfter; old != nil && old.Equal(*rt.NotAfter) {
			continue
		}
		at := rt.NotAfter.UTC()
		if next == nil {
			next = map[routeKey]injector.RouteEnd{}
		}
		next[k] = injector.RouteEnd{ID: id, Policy: rt.Policy, Route: rt.Route.Name, NotAfter: &at}
	}
	return next
}

// setRouteEnds replaces the records of sandbox id in memory and on disk, and
// returns what puts the old ones back. When they cannot be written the old
// ones stay, in step with the file. s.mu is held, for the undo as well.
func (s *server) setRouteEnds(id string, next map[routeKey]injector.RouteEnd) (undo func(), err error) {
	old := s.routeEnds[id]
	// nextRouteEnds and endRoutes make a new record for each change, so equal
	// pointers are an unchanged record.
	if maps.Equal(old, next) {
		return func() {}, nil
	}
	put := func(ends map[routeKey]injector.RouteEnd) {
		if len(ends) == 0 {
			delete(s.routeEnds, id)
			return
		}
		s.routeEnds[id] = ends
	}
	put(next)
	if err := s.saveRouteEnds(); err != nil {
		put(old)
		return nil, fmt.Errorf("when its routes end could not be recorded: %w", err)
	}
	return func() {
		put(old)
		if err := s.saveRouteEnds(); err != nil {
			s.logger.Printf("could not restore when the routes of %s end: %v", id, err)
		}
	}, nil
}

// liveRoutes returns sb with the routes that a registration of routes leaves
// serving.
func (s *server) liveRoutes(sb broker.Sandbox, routes []injector.Route) broker.Sandbox {
	s.mu.Lock()
	ends := s.nextRouteEnds(sb.ID, routes)
	s.mu.Unlock()
	now := s.clock()
	all := sb.Routes
	sb.Routes = nil
	for _, rt := range all {
		if _, ended := brokerEnd(ends[keyOf(rt)]).Ended(now); !ended {
			sb.Routes = append(sb.Routes, rt)
		}
	}
	return sb
}

// endRoutes ends the named routes of a registered sandbox now. The sandbox
// keeps its key and its other routes, so their tokens stay valid. Every name
// is checked first, and a request with one that cannot be ended ends none.
//
// A route with no deadline cannot be ended. Its record would have no time to
// expire at, and dropping it with the sandbox would bring the route back at
// the next boot.
func (s *server) endRoutes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := broker.ValidID(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req injector.EndRoutesRequest
	if !decode(w, r, &req) {
		return
	}
	by, err := cleanText(req.By)
	if err == nil {
		req.Reason, err = cleanText(req.Reason)
	}
	if err == nil && len(req.Routes) == 0 {
		err = errors.New("the request names no route to end")
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sandboxes[id]; !ok {
		http.Error(w, fmt.Sprintf("sandbox %s is not registered with the broker, so no route was ended", id),
			http.StatusNotFound)
		return
	}
	now := s.clock().UTC()
	next := maps.Clone(s.routeEnds[id])
	if next == nil {
		next = map[routeKey]injector.RouteEnd{}
	}
	var resp injector.EndRoutesResponse
	// endless is the first route named that has no deadline.
	var endless string
	for i, name := range req.Routes {
		if slices.Contains(req.Routes[:i], name) {
			continue
		}
		rt, ok := s.handler.RegisteredRoute(id, name)
		if !ok {
			w.Header().Set(injector.RefusalHeader, injector.RefusalNoRoute)
			http.Error(w, fmt.Sprintf("sandbox %s has no route %q, so no route was ended", id, name), http.StatusNotFound)
			return
		}
		if !rt.Route.Mode.AtBrigInternal() {
			http.Error(w, fmt.Sprintf("sandbox %s: %v, so no route was ended", id, errCannotEnd(rt.Route)),
				http.StatusBadRequest)
			return
		}
		k := keyOf(rt)
		rec, ok := next[k]
		if !ok {
			if rt.End.NotAfter.IsZero() {
				endless = cmp.Or(endless, name)
				continue
			}
			// The record expired, and the registration still ends by it.
			at := rt.End.NotAfter
			rec = injector.RouteEnd{ID: id, Policy: rt.Policy, Route: name, NotAfter: &at}
			if ended := rt.End.EndedAt; !ended.IsZero() {
				rec.EndedAt = &ended
			}
		}
		if _, ended := brokerEnd(rec).Ended(now); ended {
			resp.Already = append(resp.Already, name)
		} else {
			rec = injector.RouteEnd{ID: id, Policy: rt.Policy, Route: name, NotAfter: rec.NotAfter,
				EndedAt: &now, By: by, Reason: req.Reason}
			next[k] = rec
		}
		resp.Ended = append(resp.Ended, rec)
	}
	if endless != "" {
		http.Error(w, fmt.Sprintf("sandbox %s: route %s has no notAfter, and the broker ends only a route "+
			"with one, so no route was ended. Revoke the sandbox to end all its routes", id, endless),
			http.StatusBadRequest)
		return
	}
	_, err = s.setRouteEnds(id, next)
	// Also when the record failed: whoever asked wants the routes refused,
	// and the answer says how long that holds.
	for _, rec := range resp.Ended {
		s.handler.SetRouteEnd(id, rec.Route, brokerEnd(rec))
	}
	if err != nil {
		s.logger.Printf("sandbox %s: %v", id, err)
		http.Error(w, fmt.Sprintf("sandbox %s: the routes are refused only until it registers again: %v", id, err),
			http.StatusInternalServerError)
		return
	}
	for _, rec := range resp.Ended {
		s.auditLog.Info("end-route", "sandbox", id, "route", rec.Route, "by", rec.By, "reason", rec.Reason,
			"already", slices.Contains(resp.Already, rec.Route))
	}
	reply(w, resp)
}
