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
	return nil
}

// overlay is a supplied set laid over the run's own policies.
type overlay struct {
	// docs are the policies the run is bound to: the person's own, less what
	// the set owns, then the set's. A policy with nothing left to apply is
	// not among them. origins says where each came from, at the same index,
	// and own is how many of docs, from the front, are the person's.
	docs    []policy.Policy
	origins []string
	own     int
	// label names the set to the person: where its documents came from.
	label string
	// withheld are the secrets of the person's MCP servers that the set's
	// servers stand in for, by secret, with the server that names each. The
	// server is not applied, and its secret still never reaches the guest.
	withheld map[string]string
	// note is the line that says what the set owns and what of the person's
	// stays, or "" when the run has no policy of the person's to speak of.
	note string
}

// lay lays set over the person's own policies. own are those policies as
// resolved, and ownOrigins where each came from, or nil.
func lay(own []policy.Policy, ownOrigins []string, set *PolicySet) overlay {
	egress := false
	presets, names := map[v1alpha1.MCPPreset]bool{}, map[string]bool{}
	for _, p := range set.Docs {
		egress = egress || p.Spec.Egress != nil
		for _, s := range p.Spec.MCP {
			presets[s.Preset] = true
			// The name is the last segment of the URL the guest calls, so the
			// set's server takes it from a server of the person's too.
			names[s.Name] = true
		}
	}
	o := overlay{label: suppliedLabel(set), withheld: map[string]string{}}
	var stay, noEgress, noMCP []string
	for i, p := range own {
		q := p
		if egress && p.Spec.Egress != nil {
			q.Spec.Egress = nil
			noEgress = append(noEgress, printable(p.Metadata.Name))
		}
		q.Spec.MCP = nil
		for _, s := range p.Spec.MCP {
			if (s.Preset == "" || !presets[s.Preset]) && !names[s.Name] {
				q.Spec.MCP = append(q.Spec.MCP, s)
				continue
			}
			what := fmt.Sprintf("the MCP server %s of %s", printable(s.Name), printable(p.Metadata.Name))
			if c := s.Credential; c != nil && c.SecretRef.Name != "" {
				o.withheld[c.SecretRef.Name] = s.Name
				what += ", whose secret " + printable(c.SecretRef.Name) + " stays on the host"
			}
			noMCP = append(noMCP, what)
		}
		if q.Spec.Egress == nil && len(q.Spec.Routes) == 0 && len(q.Spec.MCP) == 0 {
			continue
		}
		stay = append(stay, printable(p.Metadata.Name))
		o.docs = append(o.docs, q)
		from := ""
		if i < len(ownOrigins) {
			from = ownOrigins[i]
		}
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
	if len(not) > 0 {
		o.note += ". Not applied: " + strings.Join(not, "; ")
	}
	return o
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
