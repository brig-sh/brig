package wrap

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
)

// A supplied set's egress takes out the routes of a Brigfile (see lay). A
// relaxation beside the set lets named ones apply for a while, and adds tools
// to the set's nofire server. It names a route by the digest of its plan row
// and holds nothing of it: the route, its upstream and its secret are what
// the Brigfile declares, under every rule a repository's route is held to.
//
// What applies is decided once, for the boot. The broker holds the deadline
// of each route, and a call into a running sandbox adds nothing to it: such
// a call goes by what the boot record says the sandbox was started with.

// Relaxation is what a PolicySource lets apply beside its set until NotAfter.
type Relaxation struct {
	// ID names the relaxation, for the person and the boot record.
	ID       string
	NotAfter time.Time
	// Routes are the digests of the routes that may apply. See
	// RouteRow.Digest.
	Routes []string
	// Tools are added to the tools of the set's nofire server. A set with no
	// such server gains none.
	Tools []string
}

// BootRelaxation is the relaxation a sandbox was booted under, in its boot
// record: the routes and tools it was started with because of it.
type BootRelaxation struct {
	ID       string      `json:"id"`
	NotAfter time.Time   `json:"notAfter"`
	Routes   []BootRoute `json:"routes,omitempty"`
	Tools    []string    `json:"tools,omitempty"`
}

// BootRoute is a route a relaxation let apply: its name, which the broker
// ends it by, and the digest that was approved.
type BootRoute struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Holds reports whether r still lets the route of digest apply under the
// relaxation of id and notAfter. A relaxation of another id or deadline is
// another one, whatever it lists.
func (r *Relaxation) Holds(id string, notAfter time.Time, digest string) bool {
	return r != nil && r.ID == id && r.NotAfter.Equal(notAfter) && slices.Contains(r.Routes, digest)
}

// checkRelaxation refuses a relaxation that says more than a relaxation may.
// The source checks it before it answers; as in checkSupplied, the rule does
// not rest on that.
func checkRelaxation(r *Relaxation) error {
	switch {
	case r == nil:
	case r.ID == "" || r.NotAfter.IsZero():
		return fmt.Errorf("the supplied relaxation has no id or no end, so the run did not start")
	case slices.Contains(r.Tools, v1alpha1.MCPAllTools):
		return fmt.Errorf("the supplied relaxation %s allows every tool, so the run did not start", printable(r.ID))
	}
	return nil
}

// runRelaxation is the relaxation of one run, decided before its policies
// are laid out.
type runRelaxation struct {
	id       string
	notAfter time.Time
	// routes are the digests that may apply. One that is false was let
	// apply at the boot and is no longer: the route stays registered, as the
	// broker holds its end and another set of routes would revoke the tokens
	// of the agent already running, and this run gets no token for it.
	routes map[string]bool
	tools  []string
	// joins says the sandbox was running, so this is what it was started
	// with and nothing newer.
	joins bool
	// late is the id of a relaxation that came after the sandbox started, or
	// "".
	late string
	// applied are the routes that apply because of it, by name, with the
	// digest of each.
	applied map[string]string
}

// decideRelaxation is what of rel, the supplied relaxation or nil, applies
// to a run of sandbox name, or nil for nothing.
//
// A sandbox that runs keeps what it was booted under. One the runtime cannot
// say of is taken for running, so it gains nothing.
func decideRelaxation(rt runtime.Runtime, name string, rel *Relaxation) *runRelaxation {
	booted := BootRecords()[name].Relaxation
	if rel == nil && booted == nil {
		return nil
	}
	running := false
	if rt != nil {
		r, err := rt.Running(name)
		running = r || err != nil
	}
	d := &runRelaxation{routes: map[string]bool{}, applied: map[string]string{}, joins: running}
	if !running {
		if rel == nil {
			return nil
		}
		d.id, d.notAfter, d.tools = rel.ID, rel.NotAfter, slices.Clone(rel.Tools)
		for _, digest := range rel.Routes {
			d.routes[digest] = true
		}
		return d
	}
	if rel != nil && (booted == nil || booted.ID != rel.ID) {
		d.late = rel.ID
	}
	if booted == nil {
		return d
	}
	d.id, d.notAfter = booted.ID, booted.NotAfter
	for _, r := range booted.Routes {
		d.routes[r.Digest] = rel.Holds(booted.ID, booted.NotAfter, r.Digest)
	}
	if rel != nil && rel.ID == booted.ID && rel.NotAfter.Equal(booted.NotAfter) {
		for _, tool := range booted.Tools {
			if slices.Contains(rel.Tools, tool) {
				d.tools = append(d.tools, tool)
			}
		}
	}
	return d
}

// takes reports whether r, a route of a Brigfile's policy from origin as its
// preset filled it in, applies, and records it. The digest is only the first
// condition: a route no relaxation can hold is not taken whatever is listed.
func (d *runRelaxation) takes(r v1alpha1.Route, origin string) bool {
	if d == nil || RowRefusal(r) != "" {
		return false
	}
	digest := rowOf(r, origin).Digest()
	if _, ok := d.routes[digest]; !ok {
		return false
	}
	d.applied[r.Name] = digest
	return true
}

// rowOf is the row of r, expanded, as the plan of a run has it, with the
// digest of r. The request for an approval and the run that applies it both
// build the row here, so they agree on it.
func rowOf(r v1alpha1.Route, origin string) RouteRow {
	return planRoutesOf([]v1alpha1.Route{r}, func(string) string { return origin })[0].Row(routeDigest(r))
}

// ended reports whether the route name was let apply at the boot and is no
// longer.
func (d *runRelaxation) ended(name string) bool {
	if d == nil {
		return false
	}
	digest, ok := d.applied[name]
	return ok && !d.routes[digest]
}

// deadline is when the route name ends, or nil for a route the relaxation has
// no part in.
func (d *runRelaxation) deadline(name string) *time.Time {
	if d == nil {
		return nil
	}
	if _, ok := d.applied[name]; !ok {
		return nil
	}
	at := d.notAfter
	return &at
}

// withTools is set with the tools of the relaxation added to its nofire
// server. The set is the source's, so it is copied and not changed. The tools
// are dropped from the relaxation when the set has no such server, so nothing
// records or prints tools the run does not have. withoutUnservedTools does the
// same for a server that turns out not to be served.
func (d *runRelaxation) withTools(set *PolicySet) *PolicySet {
	if d == nil || len(d.tools) == 0 {
		return set
	}
	out := *set
	out.Docs = slices.Clone(set.Docs)
	added := false
	for i, doc := range out.Docs {
		servers := slices.Clone(doc.Spec.MCP)
		for j, s := range servers {
			if s.Preset != v1alpha1.MCPPresetNofire || s.Tools == nil {
				continue
			}
			tools := *s.Tools
			tools.Allow = slices.Clone(tools.Allow)
			for _, tool := range d.tools {
				if !slices.Contains(tools.Allow, tool) {
					tools.Allow = append(tools.Allow, tool)
				}
			}
			servers[j].Tools = &tools
			added = true
		}
		out.Docs[i].Spec.MCP = servers
	}
	if !added {
		d.tools = nil
		return set
	}
	return &out
}

// withoutUnservedTools drops the tools of the relaxation when the nofire
// server they were added to is among unserved. The set's document keeps them:
// it says what the run declares, which an approval of the target covers, and
// that must not change with what a deployment answers.
func (d *runRelaxation) withoutUnservedTools(unserved []policy.MCPEntry) {
	if d != nil && slices.ContainsFunc(unserved, func(e policy.MCPEntry) bool {
		return e.Server.Preset == v1alpha1.MCPPresetNofire
	}) {
		d.tools = nil
	}
}

// notes are the lines a run prints of its relaxation: what applies because of
// it and until when, what has ended, and one that came too late for the
// sandbox.
func (d *runRelaxation) notes(sandbox string) []string {
	if d == nil {
		return nil
	}
	var held, over []string
	for name := range d.applied {
		if d.ended(name) {
			over = append(over, printable(name))
		} else {
			held = append(held, printable(name))
		}
	}
	slices.Sort(held)
	slices.Sort(over)
	var what, out []string
	if len(held) > 0 {
		what = append(what, countedNames("the Brigfile route", held))
	}
	if len(d.tools) > 0 {
		tools := make([]string, len(d.tools))
		for i, t := range d.tools {
			tools[i] = printable(t)
		}
		what = append(what, countedNames("the nofire tool", tools))
	}
	if len(what) > 0 {
		out = append(out, "the relaxation "+printable(d.id)+" lets this run have "+strings.Join(what, " and ")+
			", until "+d.notAfter.UTC().Format(time.RFC3339))
	}
	if len(over) > 0 {
		out = append(out, "the relaxation "+printable(d.id)+" has ended, so this run goes on without "+
			countedNames("the Brigfile route", over))
	}
	if d.late != "" {
		out = append(out, "the relaxation "+printable(d.late)+" came after "+sandbox+" started, so its routes and "+
			"tools do not apply there. Stop the sandbox with `brig stop` and run again to start with them")
	}
	return out
}

// countedNames is "the x a" for one name and "the xs a, b" for several.
func countedNames(what string, names []string) string {
	if len(names) > 1 {
		what += "s"
	}
	return what + " " + strings.Join(names, ", ")
}

// bootRelaxation is the relaxation as the boot record holds it, or nil when
// this run has nothing because of one.
func (c *Config) bootRelaxation() *BootRelaxation {
	d := c.relaxation
	if d == nil || (len(d.applied) == 0 && len(d.tools) == 0) {
		return nil
	}
	b := &BootRelaxation{ID: d.id, NotAfter: d.notAfter.UTC(), Tools: slices.Clone(d.tools)}
	for name, digest := range d.applied {
		b.Routes = append(b.Routes, BootRoute{Name: name, Digest: digest})
	}
	slices.SortFunc(b.Routes, func(x, y BootRoute) int { return strings.Compare(x.Name, y.Name) })
	return b
}

// lateRelaxationRefusal refuses to hand a running sandbox the relaxation of a
// run that expected to boot it. Load found no sandbox, and another run has
// booted one since, under another relaxation or none. Going on would add
// routes to it live, so the person runs again, and that run goes by the boot
// record.
func (c *Config) lateRelaxationRefusal() error {
	want := c.bootRelaxation()
	if want == nil || c.relaxation.joins {
		return nil
	}
	got := BootRecords()[c.VMName].Relaxation
	if got != nil && got.ID == want.ID && got.NotAfter.Equal(want.NotAfter) &&
		slices.Equal(got.Routes, want.Routes) && slices.Equal(got.Tools, want.Tools) {
		return nil
	}
	return fmt.Errorf("another run started the sandbox %s after this one read the relaxation %s, and a relaxation "+
		"is not applied to a running sandbox; run the command again", c.VMName, printable(want.ID))
}

// endUnrecorded ends the routes of the relaxation when the boot record that
// names them could not be written: nothing else could end them early.
func (c *Config) endUnrecorded() {
	b := c.bootRelaxation()
	if b == nil || len(b.Routes) == 0 {
		return
	}
	req := injector.EndRoutesRequest{By: "brig run", Reason: "the boot record could not be written"}
	for _, r := range b.Routes {
		req.Routes = append(req.Routes, r.Name)
	}
	if err := c.routeBroker().EndRoutes(c.VMName, req); err != nil {
		c.warnf("could not end the routes of the relaxation %s, so they end at %s: %v", printable(b.ID),
			b.NotAfter.Format(time.RFC3339), err)
		return
	}
	c.warnf("ended the routes of the relaxation %s, because nothing could end them early without the record",
		printable(b.ID))
}

// BoundedRoutes are the rows of the routes docs declare that the egress of a
// supplied set takes out, sorted by name, for asking a deployment to let them
// apply. origins says where each document came from, as PolicySet.Origins
// does; a document of the person's own is not bounded and gives none. A
// route no relaxation can hold is an error that says why.
func BoundedRoutes(set PolicySet) ([]RouteRow, error) {
	var out []RouteRow
	// All of them at once, so two routes that cannot apply together are told
	// here and not at the run after the approval.
	if _, err := policy.Routes(set.Docs); err != nil {
		return nil, err
	}
	for i, doc := range set.Docs {
		origin := ""
		if i < len(set.Origins) {
			origin = set.Origins[i]
		}
		if hostOrigin(origin) {
			continue
		}
		for _, r := range doc.Spec.Routes {
			e, err := policy.ExpandRoute(r)
			if err != nil {
				return nil, err
			}
			if why := RowRefusal(e); why != "" {
				return nil, fmt.Errorf("route %s cannot be asked for: %s", printable(e.Name), why)
			}
			out = append(out, rowOf(e, origin))
		}
	}
	slices.SortFunc(out, func(a, b RouteRow) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
