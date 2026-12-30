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
// a call goes by what the boot record says the sandbox was started with. A
// call that finds it has to boot the sandbox again decides again (see
// relaxForBoot).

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
// record: the routes and tools it was started with because of it. One with
// neither says that nothing of the relaxation applied, which is not the same
// as a sandbox that was started before it.
//
// Tools are those the set declared at the boot, also when its nofire server
// could not be served then. An approval of a target covers what is declared,
// so a later run has to declare the same.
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
	// withheld says a joining run left out a route of the Brigfile that the
	// supplied relaxation lists, since the sandbox was not started with it.
	withheld bool
	// none says the sandbox was started under this relaxation, and nothing of
	// it applied.
	none bool
	// unserved says the nofire server the tools were added to cannot be
	// served in this run, so the run does not have them.
	unserved bool
	// supplied is the relaxation as the source gave it, or nil, for a run
	// that has to boot the sandbox after all.
	supplied *Relaxation
	// applied are the routes that apply because of it, by name, with the
	// digest of each.
	applied map[string]string
}

// decideRelaxation is what of rel, the supplied relaxation or nil, applies
// to a run of sandbox name, or nil for nothing. booted is the relaxation in
// the sandbox's boot record, or nil.
//
// A sandbox that runs keeps what it was booted under. One the runtime cannot
// say of is taken for running, so it gains nothing. restarts says that this
// run restarts a sandbox that is up, whatever state it is in. It is then
// decided as for a boot, and here rather than at the restart, so the approval
// of a target covers what the new boot gets.
func decideRelaxation(rt runtime.Runtime, name string, rel *Relaxation, booted *BootRelaxation, restarts bool) *runRelaxation {
	if rel == nil && booted == nil {
		return nil
	}
	running := false
	if rt != nil && !restarts {
		r, err := rt.Running(name)
		running = r || err != nil
	}
	if !running {
		return relaxationForBoot(rel)
	}
	d := &runRelaxation{routes: map[string]bool{}, applied: map[string]string{}, joins: true, supplied: rel}
	if rel != nil && (booted == nil || booted.ID != rel.ID) {
		d.late = rel.ID
	}
	d.none = rel != nil && d.late == "" && !booted.relaxes()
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

// relaxationForBoot is what rel lets a run that boots its sandbox have, or nil
// when rel is.
func relaxationForBoot(rel *Relaxation) *runRelaxation {
	if rel == nil {
		return nil
	}
	d := &runRelaxation{id: rel.ID, notAfter: rel.NotAfter, tools: slices.Clone(rel.Tools),
		routes: map[string]bool{}, applied: map[string]string{}, supplied: rel}
	for _, digest := range rel.Routes {
		d.routes[digest] = true
	}
	return d
}

// relaxForBoot decides the relaxation again for a run that Load took to join
// a running sandbox and that boots one after all: the sandbox was stopped
// meanwhile, or it did not answer, or its network or a share went stale. What
// Load decided is the old boot's, and the old boot is gone.
//
// A route the active relaxation no longer lists is dropped before anything
// registers it. A route or a tool that Load did not lay out is added only
// where nobody was asked to approve the run, which leaves the tools of a
// profile's run: the approval of a target covers what Load laid out, and
// nothing here may add to it. That run says so, and the next one asks.
func (c *Config) relaxForBoot() {
	old := c.relaxation
	if old == nil || !old.joins {
		return
	}
	next := relaxationForBoot(old.supplied)
	over := map[string]bool{}
	for name, digest := range old.applied {
		if next != nil && next.routes[digest] {
			next.applied[name] = digest
		} else {
			over[name] = true
		}
	}
	c.dropRoutes(over)
	c.relaxation = next
	if next == nil {
		return
	}
	next.unserved = old.unserved
	switch {
	case c.target != nil:
		next.tools = slices.DeleteFunc(next.tools, func(t string) bool { return !slices.Contains(old.tools, t) })
	case c.suppliesNofire():
		c.setTools(next.withTools(&PolicySet{Docs: c.policyDocs}).Docs)
	default:
		next.tools = nil
	}
	if c.Verbosity < Normal {
		return
	}
	if old.late != "" || old.none {
		for _, note := range next.notes(c.VMName) {
			Stderr.Say(note)
		}
	}
	// A route left out is said also when the old boot was under the same
	// relaxation: the person should hear it from the run that starts the
	// sandbox again, not only from the next one that joins it.
	switch {
	case c.target != nil && (old.late != "" || old.none || old.withheld):
		Stderr.Say("brig starts " + c.VMName + " again with only what this run was approved with, so what else the " +
			"relaxation " + printable(next.id) + " allows does not apply. Stop the sandbox with `brig stop` and " +
			"run again to be asked for it")
	case c.target == nil && old.withheld:
		Stderr.Say("brig starts " + c.VMName + " again without the Brigfile routes that the relaxation " +
			printable(next.id) + " allows and this run left out when it began. Stop the sandbox with `brig stop` " +
			"and run again to start with them")
	}
}

// dropRoutes takes the routes named in over out of the run. Their secrets stay
// on the host: Load withheld them, and that is not undone.
func (c *Config) dropRoutes(over map[string]bool) {
	if len(over) == 0 {
		return
	}
	gone := func(r v1alpha1.Route) bool { return over[r.Name] }
	c.routes = slices.DeleteFunc(slices.Clone(c.routes), gone)
	c.policyDocs = slices.Clone(c.policyDocs)
	for i := range c.policyDocs {
		spec := &c.policyDocs[i].Spec
		spec.Routes = slices.DeleteFunc(slices.Clone(spec.Routes), gone)
	}
}

// suppliesNofire reports whether the supplied set declares the run's nofire
// server. The set owns the preset then, so the run has no other.
func (c *Config) suppliesNofire() bool {
	return slices.ContainsFunc(c.mcpDeclared(), func(e policy.MCPEntry) bool {
		return e.Server.Preset == v1alpha1.MCPPresetNofire && slices.Contains(c.mcpSupplied, e.Server.Name)
	})
}

// setTools makes docs the documents of the run, which differ from the ones it
// has in the tools of their MCP servers alone.
func (c *Config) setTools(docs []policy.Policy) {
	c.policyDocs = docs
	tools := map[string]*v1alpha1.MCPTools{}
	for _, doc := range docs {
		for _, s := range doc.Spec.MCP {
			tools[s.Name] = s.Tools
		}
	}
	for _, entries := range []*[]policy.MCPEntry{&c.mcp, &c.mcpUnserved} {
		*entries = slices.Clone(*entries)
		for i := range *entries {
			s := &(*entries)[i].Server
			s.Tools = tools[s.Name]
		}
	}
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
		d.withheld = d.withheld || (d.supplied != nil && slices.Contains(d.supplied.Routes, digest))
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

// reading is routes without the ones that have ended, whose secrets nothing of
// this run reads. An ended route stays among the routes of the run and is
// registered as before (see runRelaxation.routes), and its secret stays
// withheld from the guest. The store need not hold it.
//
// A route that the supplied relaxation lists again is not left out: a restart
// can bring it back (see relaxForBoot), after the store was checked.
//
// An ended route never vends. The broker resolves the secret of a route that
// vends until the end is recorded there, which would need the store to hold
// it. But only a route that takes let apply can end, and takes refuses one
// that vends (see RowRefusal).
func (d *runRelaxation) reading(routes []v1alpha1.Route) []v1alpha1.Route {
	return slices.DeleteFunc(slices.Clone(routes), func(r v1alpha1.Route) bool {
		return d.ended(r.Name) && (d.supplied == nil || !slices.Contains(d.supplied.Routes, d.applied[r.Name]))
	})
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
// records or prints tools the run does not have. A server that turns out not
// to be served is another case: see withoutUnservedTools.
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

// withoutUnservedTools notes that the run does not have the tools of the
// relaxation when the nofire server they were added to is among unserved. The
// set's document keeps them, and so does the boot record: they say what the
// run declares, which an approval of the target covers, and that must not
// change with what a deployment answers, in this run or in the next one into
// the same sandbox.
func (d *runRelaxation) withoutUnservedTools(unserved []policy.MCPEntry) {
	if d != nil && slices.ContainsFunc(unserved, func(e policy.MCPEntry) bool {
		return e.Server.Preset == v1alpha1.MCPPresetNofire
	}) {
		d.unserved = true
	}
}

// notes are the lines a run prints of its relaxation: what applies because of
// it and until when, what has ended, one that came too late for the sandbox,
// and that the sandbox was started without a route it allows.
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
	if len(d.tools) > 0 && !d.unserved {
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
	if d.none {
		out = append(out, sandbox+" was started under the relaxation "+printable(d.id)+" and got none of its routes "+
			"or tools, and it gains none while it runs. Stop the sandbox with `brig stop` and run again to start "+
			"with those that apply to it")
	}
	// The two lines above say it already for a sandbox that got nothing of
	// the relaxation. One that got a part of it would otherwise lack the rest
	// with no word of why, or of how to get it.
	if d.withheld && d.late == "" && !d.none {
		out = append(out, sandbox+" runs without the Brigfile routes that the relaxation "+printable(d.id)+
			" allows and this run left out. Stop the sandbox with `brig stop` and run again to start with them")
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

// relaxes reports whether b holds a route or a tool.
func (b *BootRelaxation) relaxes() bool { return b != nil && len(b.Routes)+len(b.Tools) > 0 }

// sameRelaxed reports whether a and b let a sandbox have the same routes and
// tools until the same time. Two that let it have nothing are the same.
func sameRelaxed(a, b *BootRelaxation) bool {
	if !a.relaxes() || !b.relaxes() {
		return a.relaxes() == b.relaxes()
	}
	return a.ID == b.ID && a.NotAfter.Equal(b.NotAfter) && slices.Equal(a.Routes, b.Routes) &&
		slices.Equal(a.Tools, b.Tools)
}

// bootRelaxation is the relaxation as the boot record holds it, or nil when
// this run is under none. One of which nothing applied is recorded too, so a
// later run does not take it for one that came after the boot.
func (c *Config) bootRelaxation() *BootRelaxation {
	d := c.relaxation
	if d == nil || d.id == "" {
		return nil
	}
	b := &BootRelaxation{ID: d.id, NotAfter: d.notAfter.UTC(), Tools: slices.Clone(d.tools)}
	for name, digest := range d.applied {
		b.Routes = append(b.Routes, BootRoute{Name: name, Digest: digest})
	}
	slices.SortFunc(b.Routes, func(x, y BootRoute) int { return strings.Compare(x.Name, y.Name) })
	return b
}

// lateRelaxationRefusal refuses a run into a sandbox that another run booted
// since Load, under another relaxation than this run goes by, or under one
// where this run goes by none, or the other way round. This run may have waited
// at a prompt for as long as the person took.
//
// Going on would register this run's routes in place of the sandbox's. That
// adds routes to it live, or takes away the ones it was started with and
// revokes the tokens of the agent running there. So the person runs again, and
// that run goes by the boot record.
func (c *Config) lateRelaxationRefusal() error {
	d, was, now := c.relaxation, c.bootAtLoad, BootRecords()[c.VMName]
	want := c.bootRelaxation()
	if d == nil || d.joins {
		// With no relaxation Load did not ask whether the sandbox runs. The
		// boot it read of is the one it went by.
		if now.BootedAt.Equal(was.BootedAt) && sameRelaxed(now.Relaxation, was.Relaxation) {
			return nil
		}
		if d != nil {
			want = was.Relaxation
		}
	}
	if sameRelaxed(now.Relaxation, want) {
		return nil
	}
	under := want
	if !want.relaxes() {
		under = now.Relaxation
	}
	return fmt.Errorf("another run started the sandbox %s after this one read its policies, and the two do not have "+
		"the same routes and tools of the relaxation %s; run the command again", c.VMName, printable(under.ID))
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
