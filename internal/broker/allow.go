package broker

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// refusal is a request.allow miss. Its text is the body of the 403 and goes to
// the audit line.
type refusal struct {
	// field is the request.allow list that missed, such as "methods".
	field  string
	reason string
}

// allow checks a request against the route's request.allow, before any
// credential is fetched. rest is the path after the route prefix.
//
// It enforces the lists v1alpha1.RequestAllow defines: methods, paths, rules
// and repos. Every list that is set must match, and of rules, at least one
// rule must. The checks that read the request body are request.body, and
// body.go enforces them.
func allow(a *v1alpha1.RequestAllow, method, rest string) *refusal {
	if a == nil {
		return nil
	}
	if len(a.Methods) > 0 && !slices.Contains(a.Methods, method) {
		return &refusal{"methods", fmt.Sprintf("method %q is not in the allow list %s", method, list(a.Methods))}
	}
	if len(a.Paths) > 0 && !slices.ContainsFunc(a.Paths, func(g string) bool { return match(g, rest) }) {
		return &refusal{"paths", fmt.Sprintf("path %q is not in the allow list %s", rest, list(a.Paths))}
	}
	if len(a.Rules) > 0 && !slices.ContainsFunc(a.Rules, func(r v1alpha1.AllowRule) bool { return ruleMatches(r, method, rest) }) {
		return &refusal{"rules", fmt.Sprintf("%s %q matches no rule of the allow list %s", method, rest, rules(a.Rules))}
	}
	if len(a.Repos) > 0 {
		repo, ok := repoOf(rest)
		if !ok {
			return &refusal{"repos", fmt.Sprintf("path %q names no owner/name repository", rest)}
		}
		if !slices.ContainsFunc(a.Repos, func(g string) bool { return matchRepo(g, repo) }) {
			return &refusal{"repos", fmt.Sprintf("repo %q is not in the allow list %s", repo, list(a.Repos))}
		}
	}
	return nil
}

// ruleMatches reports whether method and rest match every list r sets.
func ruleMatches(r v1alpha1.AllowRule, method, rest string) bool {
	return (len(r.Methods) == 0 || slices.Contains(r.Methods, method)) &&
		(len(r.Paths) == 0 || slices.ContainsFunc(r.Paths, func(g string) bool { return match(g, rest) }))
}

// match applies a path.Match glob, where * stops at a slash. A malformed glob
// matches nothing.
func match(glob, s string) bool {
	ok, err := path.Match(glob, s)
	return err == nil && ok
}

// matchRepo applies a repos glob to an owner/name without ASCII case.
// GitHub resolves Example/lib and example/lib to one repository, and go
// lowers module paths, so a case-sensitive match refused go's fetch of a
// repository the policy allows. It folds A-Z alone: Unicode folding would
// let the Kelvin sign stand for k, and on a route with repos the path is
// ASCII anyway, since canonical refuses the rest before allow runs. The
// glob is folded too, so [A-Z] reads as [a-z]. graphql.repos matches the
// same way, so the github-token and github-api presets read a glob alike.
// Paths do not use this: an upstream may tell /v2/Items from /v2/items.
func matchRepo(glob, repo string) bool {
	return match(asciiLower(glob), asciiLower(repo))
}

// repoOf returns the owner/name a git smart-HTTP path is for, such as
// brig-sh/brig for /brig-sh/brig.git/info/refs.
func repoOf(rest string) (string, bool) {
	parts := strings.SplitN(strings.TrimPrefix(rest, "/"), "/", 3)
	if len(parts) < 2 {
		return "", false
	}
	owner, name := parts[0], strings.TrimSuffix(parts[1], ".git")
	if owner == "" || name == "" {
		return "", false
	}
	return owner + "/" + name, true
}

func list(items []string) string {
	return "[" + strings.Join(items, ", ") + "]"
}

// rules renders rs as one list per rule, such as [GET /a, /b] [PUT /c].
func rules(rs []v1alpha1.AllowRule) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = "[" + strings.TrimSpace(strings.Join(r.Methods, ",")+" "+strings.Join(r.Paths, ", ")) + "]"
	}
	return strings.Join(out, " ")
}

// refusalBody renders a refusal of rule as the 403 body.
func refusalBody(policy, route, rule, reason, sandbox string) string {
	return fmt.Sprintf("brig broker refused this request\n"+
		"policy:  %s\n"+
		"route:   %s\n"+
		"rule:    %s\n"+
		"reason:  %s\n"+
		"sandbox: %s\n", policy, route, rule, reason, sandbox)
}

// rule names the list that missed under owner, the spec path of the
// request.allow it belongs to: spec.routes[<route>], or
// spec.routes[<route>].services[<service>] for a service of a gcp route.
func (r *refusal) rule(owner string) string {
	return owner + ".request.allow." + r.field
}

// routeRule is the spec path of route.
func routeRule(route string) string {
	return "spec.routes[" + route + "]"
}
