package profile

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Plugin is one agent plugin that brig installs in the guest with the agent's
// own installer.
type Plugin struct {
	// Name is required. It is the name of the plugin in its repository, and
	// it is unique within the profile.
	Name string `json:"name"`
	// Repo is required. It is the GitHub repository that holds the plugin,
	// as owner/name.
	Repo string `json:"repo"`
	// Ref is optional. It is the branch, the tag or the full commit SHA to
	// install from. Empty means the repository's default branch.
	Ref string `json:"ref,omitempty"`
}

// The values become arguments of a command in the guest, and the name a file
// under the guest home. So none may start with a dash, which an installer
// would read as a flag, or with a dot, which would let a path climb.
var (
	pluginName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	pluginRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	pluginRef  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}$`)
)

// Validate checks that a plugin has a name and a GitHub repository.
func (p Plugin) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("plugin: name is required")
	}
	if !pluginName.MatchString(p.Name) {
		return fmt.Errorf("plugin name %q must start with a letter or digit, and use only letters, "+
			"digits, dots, dashes and underscores", p.Name)
	}
	if p.Repo == "" {
		return fmt.Errorf("plugin %q: repo is required", p.Name)
	}
	if !pluginRepo.MatchString(p.Repo) {
		return fmt.Errorf("plugin %q: repo %q must be a GitHub owner/name", p.Name, p.Repo)
	}
	if p.Ref != "" && (!pluginRef.MatchString(p.Ref) || strings.Contains(p.Ref, "..")) {
		return fmt.Errorf("plugin %q: ref %q must be a branch, tag or full commit SHA", p.Name, p.Ref)
	}
	return nil
}

// Source names where the plugin comes from for a reader: owner/name, or
// owner/name@ref.
func (p Plugin) Source() string {
	if p.Ref == "" {
		return p.Repo
	}
	return p.Repo + "@" + p.Ref
}

// ValidatePlugins checks each plugin of list, and that no name is there
// twice: an agent keeps its plugins by name.
func ValidatePlugins(list []Plugin) error {
	seen := map[string]bool{}
	for _, pl := range list {
		if err := pl.Validate(); err != nil {
			return err
		}
		if seen[pl.Name] {
			return fmt.Errorf("plugin %q is listed twice", pl.Name)
		}
		seen[pl.Name] = true
	}
	return nil
}

// MergePlugins returns base with the plugins of over added. One of over
// replaces the plugin of its name in base. Neither list is changed.
func MergePlugins(base, over []Plugin) []Plugin {
	out := slices.Clone(base)
	for _, pl := range over {
		if i := slices.IndexFunc(out, func(have Plugin) bool { return have.Name == pl.Name }); i >= 0 {
			out[i] = pl
			continue
		}
		out = append(out, pl)
	}
	return out
}
