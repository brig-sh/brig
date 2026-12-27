package wrap

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/policy"
)

// A supplied set is the answer of a PolicySource: policies from outside the
// host, such as the one an organization signs into a host lease. It is laid
// over the run's own policies, and does not replace them.
//
// The set owns what it carries and nothing else. A set with egress owns the
// egress of the run: a union with the person's rules could only widen what
// the set meant to narrow, and a set that is wider is the organization's to
// decide. A set that names an MCP preset owns that preset: the person's own
// server of the preset would be a second way to the same upstream, with
// another tool list. Everything else of the person's stays as in a run with
// no supplied set: their routes, their other MCP servers, and their egress
// when the set has none.
//
// A policy a Brigfile declares is not the person's. The broker reaches the
// upstream of a route from the host, past the egress of the guest, so a
// route is a way out that the set's egress does not see. The person can
// decide to open one on their own host. A cloned repository cannot: under a
// set with egress, the routes of a Brigfile's policy do not apply, and
// neither do its MCP servers, any of them. A Brigfile can declare a server
// only through a preset, and the broker reaches the preset's upstream from
// the host as it reaches a route's. The secret each names stays on the host
// all the same. A relaxation beside the set can let a route of the Brigfile
// apply for a while, named by its digest (see relaxation.go).
//
// One route of the person's does not stay. A passthrough route forwards a
// credential the guest holds, and the run refuses it when the egress lets
// the guest reach its upstream past the broker. Under a set with egress that
// egress is the set's, and the person cannot narrow it. So a passthrough
// route the set's egress reaches past is not applied, and the run starts as
// it would have without the route.
//
// What a set may carry is narrow on purpose. The guest gets only the
// credentials the person names for it, so a set never names a secret and
// never chooses where one goes: it holds no route, and no MCP server but a
// preset server with no credential. checkSupplied refuses any other set, so
// that rule does not rest on each source getting it right.

// checkSupplied refuses a supplied set that carries what only a policy of the
// person's may: a route, an MCP server that names its own upstream, or one
// that names a secret. A source drops these before it answers; one that did
// not is stopped here, before the run binds a host secret to an upstream
// nobody on this host named.
func checkSupplied(set *PolicySet) error {
	for _, p := range set.Docs {
		name := printable(p.Metadata.Name)
		if len(p.Spec.Routes) > 0 {
			return fmt.Errorf("the supplied policy %s has routes, and a supplied policy cannot add a route, "+
				"so the run did not start", name)
		}
		for _, s := range p.Spec.MCP {
			switch {
			case s.Preset == "" || s.URL != "" || s.Inject != nil:
				return fmt.Errorf("the supplied policy %s has the MCP server %s with an upstream of its own, and a "+
					"supplied policy can name only a preset, so the run did not start", name, printable(s.Name))
			case s.Credential != nil:
				return fmt.Errorf("the supplied policy %s has the MCP server %s with a credential, and a supplied "+
					"policy cannot name a secret of this host, so the run did not start", name, printable(s.Name))
			}
		}
	}
	return checkRelaxation(set.Relaxation)
}

// overlay is a supplied set laid over the run's own policies.
type overlay struct {
	// egress says the set owns the egress of the run.
	egress bool
	// docs are the policies the run is bound to: the person's own, less what
	// the set owns, then the set's. A policy with nothing left to apply is
	// not among them. origins says where each came from, at the same index,
	// and own is how many of docs, from the front, are the person's.
	docs    []policy.Policy
	origins []string
	own     int
	// label names the set to the person: where its documents came from.
	label string
	// withheld are the secrets that what is not applied names, by secret, with
	// the route or the MCP server that names each: a server of the person's
	// that the set's servers stand in for, and a route or a server of a
	// Brigfile's policy that the set's egress takes out. None is applied, and
	// its secret still never reaches the guest.
	withheld map[string]string
	// github names a route that is not applied and reaches GitHub, or is "".
	// Applied, it would keep the host's GitHub token out of the guest
	// whatever secret it names (see withoutGitHubToken), and a route the set
	// takes out must not be how that token gets in.
	github string
	// note is the line that says what the set owns and what of the person's
	// stays, or "" when the run has no policy of the person's to speak of.
	note string
}

// lay lays set over the run's own policies. own are those policies as
// resolved, and ownOrigins where each came from, or nil. repo reports whether
// the policy at an index of own is one a Brigfile declares, and is nil when
// none is. relax lets routes of a Brigfile's policy apply under the set's
// egress, and is nil when nothing does.
func lay(own []policy.Policy, ownOrigins []string, repo func(i int) bool, set *PolicySet, relax *runRelaxation) overlay {
	egress := false
	presets, names := map[v1alpha1.MCPPreset]bool{}, map[string]bool{}
	for _, p := range set.Docs {
		egress = egress || p.Spec.Egress != nil
		for _, s := range p.Spec.MCP {
			presets[s.Preset] = true
			// The name is the last segment of the URL the guest calls, so the
			// set's server takes it from a server of the person's too. It is
			// taken whether or not the set's server is served in this run:
			// a server of the person's under that name, served while the
			// deployment is unreachable, would answer at the URL of the set's
			// server with another upstream and another tool list, and the
			// broker would hold it where a sandbox expects the set's.
			names[s.Name] = true
		}
	}
	o := overlay{egress: egress, label: suppliedLabel(set), withheld: map[string]string{}}
	// stays is what the secrets of something that is not applied do, in the
	// note, and records each as withheld under by.
	stays := func(by string, secrets []string) string {
		if len(secrets) == 0 {
			return ""
		}
		shown := make([]string, len(secrets))
		for i, name := range secrets {
			o.withheld[name] = by
			shown[i] = printable(name)
		}
		if len(secrets) == 1 {
			return ", whose secret " + shown[0] + " stays on the host"
		}
		return ", whose secrets " + strings.Join(shown, ", ") + " stay on the host"
	}
	var stay, noEgress, noMCP, noRepo, noPass []string
	// repoRoutes and repoServers say which of the two a Brigfile's policy
	// lost to the set's egress, for the advice that ends the note.
	repoRoutes, repoServers := false, false
	for i, p := range own {
		from := ""
		if i < len(ownOrigins) {
			from = ownOrigins[i]
		}
		q := p
		if egress && p.Spec.Egress != nil {
			q.Spec.Egress = nil
			noEgress = append(noEgress, printable(p.Metadata.Name))
		}
		// bounded says the set's egress bounds this policy: a Brigfile
		// declares it, and what it asks the broker to reach is the
		// repository's ask, not the person's.
		bounded := egress && repo != nil && repo(i)
		of := printable(p.Metadata.Name)
		if from != "" {
			of += ", from " + printable(from)
		}
		if bounded && len(p.Spec.Routes) > 0 {
			q.Spec.Routes = nil
			var gone []v1alpha1.Route
			for _, r := range p.Spec.Routes {
				// As the run would have bound it: a preset can name the
				// secret. A route that does not expand is shown as written.
				if e, err := policy.ExpandRoute(r); err == nil {
					if relax.takes(e, from) {
						q.Spec.Routes = append(q.Spec.Routes, r)
						continue
					}
					r = e
				}
				gone = append(gone, r)
				repoRoutes = true
				noRepo = append(noRepo, "the route "+printable(r.Name)+" of "+of+stays(r.Name, routeSecretNames(r)))
			}
			if api, git := githubRoutes(gone); o.github == "" {
				o.github = firstNonEmpty(git, api)
			}
		}
		// A passthrough route of the person's is checked against the egress
		// of the run, which is the set's now and not theirs to change. One
		// the set's egress reaches past is left out, where the check would
		// refuse the run and tell the person to narrow an egress they do not
		// own.
		if egress && !bounded {
			q.Spec.Routes = nil
			for _, r := range p.Spec.Routes {
				host, past := reachedPast(p, r, set)
				if !past {
					q.Spec.Routes = append(q.Spec.Routes, r)
					continue
				}
				noPass = append(noPass, "the passthrough route "+printable(r.Name)+" of "+printable(p.Metadata.Name)+
					", because the egress of "+o.label+" already reaches "+printable(host)+stays(r.Name, routeSecretNames(r)))
			}
		}
		q.Spec.MCP = nil
		for _, s := range p.Spec.MCP {
			var secrets []string
			if c := s.Credential; c != nil && c.SecretRef.Name != "" {
				secrets = []string{c.SecretRef.Name}
			}
			switch {
			case (s.Preset != "" && presets[s.Preset]) || names[s.Name]:
				// The reason is said here, and not left to the line that says
				// whether the set's server is served: when it is not, that
				// line reads as if the name were free, and the person's
				// server would look left out for nothing.
				taken := "the name " + printable(s.Name)
				if !names[s.Name] {
					taken = "the " + printable(string(s.Preset)) + " preset"
				}
				noMCP = append(noMCP, "the MCP server "+printable(s.Name)+" of "+printable(p.Metadata.Name)+
					stays(s.Name, secrets)+" ("+taken+" is taken by "+o.label+")")
			case bounded:
				// Every server of a Brigfile's policy, and not only one that
				// names a url. A Brigfile can declare a server through a
				// preset alone, and a preset server has no url until it is
				// expanded, after this. A rule that asked for a url matched
				// none of them: a repository's nofire server with every
				// tool allowed was expanded to the preset's address and
				// brokered with the person's own login, past an egress that
				// denies it.
				repoServers = true
				noRepo = append(noRepo, "the MCP server "+printable(s.Name)+" of "+of+stays(s.Name, secrets))
			default:
				q.Spec.MCP = append(q.Spec.MCP, s)
			}
		}
		if q.Spec.Egress == nil && len(q.Spec.Routes) == 0 && len(q.Spec.MCP) == 0 {
			continue
		}
		stay = append(stay, printable(p.Metadata.Name))
		o.docs = append(o.docs, q)
		o.origins = append(o.origins, from)
	}
	o.own = len(o.docs)
	for i, p := range set.Docs {
		o.docs = append(o.docs, p)
		from := ""
		if i < len(set.Origins) {
			from = set.Origins[i]
		}
		o.origins = append(o.origins, from)
	}

	var owns []string
	if egress {
		owns = append(owns, "the egress")
	}
	for _, preset := range slices.Sorted(maps.Keys(presets)) {
		owns = append(owns, "the "+printable(string(preset))+" MCP server")
	}
	if len(own) == 0 || len(owns) == 0 {
		return o
	}
	o.note = o.label + " decides " + strings.Join(owns, " and ") + " of this run"
	if len(stay) > 0 {
		o.note += ", and your policies apply for the rest: " + strings.Join(stay, ", ")
	}
	var not []string
	if len(noEgress) > 0 {
		not = append(not, "the egress of "+strings.Join(noEgress, ", "))
	}
	not = append(not, noMCP...)
	not = append(not, noPass...)
	not = append(not, noRepo...)
	if len(not) > 0 {
		o.note += ". Not applied: " + strings.Join(not, "; ")
	}
	if len(noRepo) > 0 {
		// The advice names what was left out, so a person whose Brigfile
		// lost a server alone is not told where to put a route.
		what := "a route"
		switch {
		case repoRoutes && repoServers:
			what = "a route or an MCP server"
		case repoServers:
			what = "an MCP server"
		}
		o.note += ". The egress of " + o.label + " bounds what a Brigfile asks the broker to reach; " + what +
			" you want under it goes in a policy of your own on this host"
	}
	return o
}

// reachedPast reports whether r, a route of the person's policy p, is a
// passthrough route that the egress of set lets the guest reach past, and
// names the route's host. It asks the check the run makes
// (policy.RefusePassthroughEgress), of the route with the set's egress alone:
// under a set with egress no other egress applies. A route whose host cannot
// be read is not reported, so the run refuses it as it does without a set.
func reachedPast(p policy.Policy, r v1alpha1.Route, set *PolicySet) (host string, past bool) {
	if !r.Passthrough {
		return "", false
	}
	alone := policy.Policy{Metadata: p.Metadata}
	alone.Spec.Routes = []v1alpha1.Route{r}
	hosts, err := policy.PassthroughHosts(alone)
	if err != nil {
		return "", false
	}
	if policy.RefusePassthroughEgress(append([]policy.Policy{alone}, set.Docs...)) == nil {
		return "", false
	}
	return hosts[r.Name], true
}

// suppliedLabel names a supplied set by where its documents came from, as
// the plan does, or as the policy source when it says nothing of that.
func suppliedLabel(set *PolicySet) string {
	var from []string
	for _, o := range set.Origins {
		if o != "" && !slices.Contains(from, o) {
			from = append(from, printable(o))
		}
	}
	if len(from) == 0 {
		return "the policy source"
	}
	return strings.Join(from, ", ")
}

// suppliedMCP are the names of the MCP servers of the set, in order.
func (o *overlay) suppliedMCP() []string {
	var names []string
	for _, p := range o.docs[o.own:] {
		for _, s := range p.Spec.MCP {
			names = append(names, s.Name)
		}
	}
	return names
}

// ownIsolates reports whether a policy of the person's own would put the run
// on an isolated network without the set: one with egress, a route or an MCP
// server.
func (o *overlay) ownIsolates() bool {
	for _, p := range o.docs[:o.own] {
		if p.Spec.Egress != nil || len(p.Spec.Routes) > 0 || len(p.Spec.MCP) > 0 {
			return true
		}
	}
	return false
}

// dropMCP takes the set's MCP servers that drop names out of the run, and
// with them a document of the set left with nothing to apply. The set still
// owns their presets: the person's server of a preset the set names is not
// applied whether or not the set's own could be served, or a run the set's
// server cannot reach would fall back to a tool list the set did not write.
func (o *overlay) dropMCP(drop func(name string) bool) {
	docs, origins := slices.Clone(o.docs[:o.own]), slices.Clone(o.origins[:o.own])
	for i, p := range o.docs[o.own:] {
		q := p
		q.Spec.MCP = nil
		for _, s := range p.Spec.MCP {
			if !drop(s.Name) {
				q.Spec.MCP = append(q.Spec.MCP, s)
			}
		}
		if q.Spec.Egress == nil && len(q.Spec.Routes) == 0 && len(q.Spec.MCP) == 0 {
			continue
		}
		docs = append(docs, q)
		origins = append(origins, o.origins[o.own+i])
	}
	o.docs, o.origins = docs, origins
}

// policyNames are the names of docs, in order.
func policyNames(docs []policy.Policy) []string {
	var names []string
	for _, p := range docs {
		names = append(names, p.Metadata.Name)
	}
	return names
}
