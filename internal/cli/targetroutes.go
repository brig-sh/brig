package cli

import (
	"strings"

	"github.com/brig-sh/brig/internal/wrap"
)

// TargetRoutes are the routes of a target that the egress of a policy a
// build supplies takes out of a run, as the run plan describes them, for a
// build to ask its deployment to let them apply. It reads the Brigfile where
// `brig run` finds it from the current directory. target "" is the default
// target of that Brigfile. A route that no relaxation can hold is an error.
//
// It reads files alone. It resolves no secret and asks for no approval of
// the target, since nothing here runs.
func TargetRoutes(target string) ([]wrap.RouteRow, error) {
	l, err := loadBrigfile("")
	if err != nil {
		return nil, err
	}
	if target == "" {
		if target = l.Project.DefaultTarget; target == "" {
			return nil, usagef("%s names no defaultTarget, so name one with --target. Its targets are %s",
				l.Path, strings.Join(targetNamesOf(l), ", "))
		}
	}
	rt, err := resolveTarget(l, target)
	if err != nil {
		return nil, err
	}
	set, err := targetPolicies(rt)
	if err != nil {
		return nil, err
	}
	return wrap.BoundedRoutes(set)
}
