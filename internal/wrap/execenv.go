package wrap

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// execEnvNameRE is the name of a variable --pass-env can carry: what a shell
// accepts as one. A value is never on the line, so there is no = to allow.
var execEnvNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ExecEnvNamesError refuses a word --pass-env cannot mean, before anything is
// loaded: a NAME=value, which would put the value on brig's own command line,
// or a word no shell would take as a name. names are the words of one line.
//
// The refusal says which --pass-env it is about and does not repeat the word. A line that says --pass-env "$TOKEN"
// for --pass-env TOKEN hands brig the credential, and the message goes to a
// terminal or a build log. The part before an = is no safer: a base64 value
// ends in one.
func ExecEnvNamesError(names []string) error {
	for i, name := range names {
		if strings.Contains(name, "=") {
			return fmt.Errorf("%s takes the name of a variable and reads its value from brig's own "+
				"environment, so that the value is on no command line: set the variable and pass its name, "+
				"as in API_URL=... brig sh --pass-env API_URL", whichPassEnv(i, len(names)))
		}
		if !execEnvNameRE.MatchString(name) {
			return fmt.Errorf("%s needs the name of an environment variable, such as API_URL, "+
				"and got a word that cannot be one", whichPassEnv(i, len(names)))
		}
	}
	return nil
}

// whichPassEnv names the --pass-env at index i of the n on a line, for a
// refusal that must not repeat its word.
func whichPassEnv(i, n int) string {
	if n == 1 {
		return "--pass-env"
	}
	return fmt.Sprintf("--pass-env number %d of this line", i+1)
}

// ExecEnvRefusal reads the variables --pass-env names out of brig's environment
// and refuses the ones the command must not get. It runs before anything
// boots, on what Load already knows.
//
// --pass-env is a second way into the guest, beside the profile's bindings, and it
// must not be a way around what decides those:
//
//   - a target: its approval lists the host variables the run reads, and a
//     line that added one would run what nobody approved
//   - the profile's denylist and the unresolved-reference guard, as for a
//     forwarded value
//   - a name the session sets, so the command never runs with a value other
//     than the one the session reports
//   - a name the profile binds and a route or a brokered secret took out,
//     which brig keeps on the host for this run, under the name the guest
//     would have had and the names brig reads it from on the host
//   - the GitHub token under a route that keeps it on the host, bound or not
//   - the variables that select another AWS or Google identity under a route
//     that vends one
//   - HOME, PATH, TMPDIR and XDG_*, whose values brig passes on the runtime's
//     command line and which name host paths
//   - BRIG_*, which is brig's own, and HULL_TELEMETRY_*, which brig sets on the
//     hull call that would carry the value
//   - a variable a route of this run sets in the guest
func (c *Config) ExecEnvRefusal() error {
	return c.execEnvRefusal(os.LookupEnv)
}

func (c *Config) execEnvRefusal(lookup func(string) (string, bool)) (err error) {
	c.execVars = nil
	if len(c.ExecEnv) == 0 {
		return nil
	}
	// A refused line carries nothing, not the names that came before the
	// one refused.
	defer func() {
		if err != nil {
			c.execVars = nil
		}
	}()
	if c.target != nil {
		return fmt.Errorf("--pass-env does not go with %s: the approval of a target lists the host "+
			"variables its run reads, and a line that adds one is not what was approved. "+
			"Bind the variable in the target's profile", c.subject())
	}
	if c.bootsUnread != nil {
		return c.bootsUnread
	}
	if c.NoHostCredentials {
		return fmt.Errorf("--pass-env does not go with %s: the sandbox was created to hold no credential of "+
			"this host, so brig passes it no variable of yours", c.VMName)
	}
	if err := ExecEnvNamesError(c.ExecEnv); err != nil {
		return err
	}
	seen := map[string]bool{}
	for i, name := range c.ExecEnv {
		if seen[name] {
			continue
		}
		seen[name] = true
		value, ok := lookup(name)
		if !ok {
			// The word may be a credential and not a name, as in
			// ExecEnvNamesError: many tokens are spelled like a name. So this
			// comes before every refusal that repeats the name.
			return fmt.Errorf("%s names a variable that is not set in brig's environment. "+
				"Pass the name and not the value, and set the variable for this line: "+
				"API_URL=... brig sh --pass-env API_URL ...", whichPassEnv(i, len(c.ExecEnv)))
		}
		if err := c.execEnvNameRefusal(name); err != nil {
			return err
		}
		if value == "" {
			return fmt.Errorf("--pass-env %s: %s is empty in brig's environment", name, name)
		}
		if why, ok := creds.Admit(c.Profile, name, value, true, creds.Options{
			AllowRefs:   c.AllowRefs,
			AllowDenied: c.AllowDenied,
		}); !ok {
			return fmt.Errorf("--pass-env %s: %s", name, why)
		}
		c.execVars = append(c.execVars, runtime.Var{Name: name, Value: value})
	}
	return nil
}

// execEnvNameRefusal is the part of ExecEnvRefusal that the name alone
// decides.
func (c *Config) execEnvNameRefusal(name string) error {
	switch {
	case strings.HasPrefix(name, "BRIG_"):
		return fmt.Errorf("--pass-env %s: the BRIG_ names are brig's own, and the guest gets the ones brig sets", name)
	case strings.HasPrefix(name, "HULL_TELEMETRY_"):
		// The value travels in the environment of the hull process, after
		// what telemetryEnv put there, so it would replace brig's own.
		return fmt.Errorf("--pass-env %s: brig sets the HULL_TELEMETRY_ names on the hull call itself, and yours "+
			"would replace them. Set it in the command: brig sh <ref> -c '%s=... <command>'", name, name)
	case runtime.ReadsForItself(name):
		return fmt.Errorf("--pass-env %s: brig passes %s on the runtime's command line, and yours names a path "+
			"on this host. Set it in the command: brig sh <ref> -c '%s=... <command>'", name, name, name)
	case slices.Contains(bindingNames(c.Env), name):
		return fmt.Errorf("--pass-env %s: %s binds %s already, and the command gets that value", name, c.profileNoun(), name)
	case slices.Contains(c.boundEnv, name):
		return fmt.Errorf("--pass-env %s: %s binds %s, and a policy of this run keeps it on the host", name, c.profileNoun(), name)
	case c.hostKept[name] != "":
		return fmt.Errorf("--pass-env %s: %s reads %s from %s, and a policy of this run keeps it on the host",
			name, c.profileNoun(), c.hostKept[name], name)
	case c.githubKept != "" && slices.Contains(githubTokenVars, name):
		return fmt.Errorf("--pass-env %s: this sandbox reaches GitHub through route %s, which keeps the token on the host",
			name, c.githubKept)
	case c.vends() && slices.Contains(awsShadowVars, name):
		return fmt.Errorf("--pass-env %s: policy %s declares a route that vends AWS keys, and the AWS SDKs read %s "+
			"before the route", name, c.vendList(), name)
	case c.gcpRoute() && gcpShadow(name):
		return fmt.Errorf("--pass-env %s: gcp route %s is the Google identity of this run, and %s can select another",
			name, c.gcpList(), name)
	}
	if route := c.routeSetting(name); route != "" {
		return fmt.Errorf("--pass-env %s: route %s sets %s for every command, and the command gets that value",
			name, route, name)
	}
	return nil
}

// hostNamesKept maps each host variable that brig reads a withheld credential
// from to what it reads from it. brokered are the secrets the broker holds,
// and decls the profile's secret declarations with those still in it. A
// from: env source of a brokered secret is such a variable.
func hostNamesKept(decls []profile.SecretDecl, brokered []string) map[string]string {
	kept := map[string]string{}
	for _, name := range brokered {
		for _, host := range secretHostNames(decls, name) {
			kept[host] = "secret " + name
		}
	}
	return kept
}

// addHostNamesKept adds to kept the host variables of the bindings that the
// policies of a run took out: the ones in before and not in after. An env. ref
// of such a binding is a second name for what it would have delivered, and so
// is a from: env source of a secret it names, brokered or not.
//
// The variables of a ref in delivered go to shared instead: a binding the run
// keeps may hand the guest that credential under another name, and then no
// policy keeps it on the host. See deliveredRefs.
func addHostNamesKept(kept map[string]string, shared map[string]hostShare, before, after []profile.EnvBinding,
	decls []profile.SecretDecl, delivered map[profile.Ref][]string) {
	left := bindingNames(after)
	for _, b := range before {
		if slices.Contains(left, b.Name) {
			continue
		}
		for _, raw := range b.RefList() {
			r, err := profile.ParseRef(raw)
			if err != nil {
				continue
			}
			var hosts []string
			switch r.Namespace {
			case profile.NamespaceEnv:
				hosts = []string{r.Name}
			case profile.NamespaceSecrets:
				hosts = secretHostNames(decls, r.Name)
			}
			for _, host := range hosts {
				if by := delivered[r]; len(by) > 0 {
					shared[host] = hostShare{of: b.Name, by: by}
				} else {
					kept[host] = b.Name
				}
			}
		}
	}
}

// hostShare is a variable of brig's own environment that the profile reads a
// withheld binding from, and that kept bindings name too.
type hostShare struct {
	// of is the binding a policy took out.
	of string
	// by are the kept bindings that may deliver the same credential.
	by []string
}

// deliveredRefs are the refs whose value the guest can get from bindings, the
// ones a run keeps after its policies, each with the names of those bindings.
// Whether it does get it is known once the bindings are resolved: an optional
// secret can be missing from the store, or hold another value than the host
// variable, and a value can be refused. ExecEnvSetRefusal asks then.
//
// Only the first ref of a chain counts: a
// later one is read only when those before it have no value, so the guest may
// not get it. A binding of BRIG_PROJECT counts for nothing: withoutProjectVar
// drops it after this.
func deliveredRefs(bindings []profile.EnvBinding) map[profile.Ref][]string {
	refs := map[profile.Ref][]string{}
	for _, b := range bindings {
		list := b.RefList()
		if len(list) == 0 || b.Name == projectVar {
			continue
		}
		if r, err := profile.ParseRef(list[0]); err == nil {
			refs[r] = append(refs[r], b.Name)
		}
	}
	return refs
}

// secretHostNames are the variables of brig's own environment that the secret
// name can be imported from.
func secretHostNames(decls []profile.SecretDecl, name string) []string {
	var names []string
	for _, d := range decls {
		if d.Name != name {
			continue
		}
		for _, s := range d.SourceList() {
			if s.From == profile.SourceEnv {
				names = append(names, s.Var)
			}
		}
	}
	return names
}

// routeSetting is the route of this run whose guest.env sets name, or "". It
// follows what HostEndpoint.GuestEnv does with the block: a route that has
// ended sets nothing, and {route.url} is set only for a route reached at a
// route URL.
func (c *Config) routeSetting(name string) string {
	for _, r := range c.routes {
		if r.Guest == nil || c.relaxation.ended(r.Name) {
			continue
		}
		v, ok := r.Guest.Env[name]
		if !ok || (v == v1alpha1.PlaceholderRouteURL && !r.Mode.AtBrigInternal()) {
			continue
		}
		return r.Name
	}
	return ""
}

// ExecEnvSetRefusal refuses a --pass-env name that the resolved set already
// hands every command: a forwarded variable, or one brig adds itself, such as
// GIT_TERMINAL_PROMPT. BuildEnv knows these before anything boots, so the
// caller asks here, between BuildEnv and EnsureRunning, and a stopped sandbox
// is not started for a line brig then refuses.
//
// It also refuses a variable that holds a withheld credential, unless a kept
// binding put that same value in the set.
func (c *Config) ExecEnvSetRefusal(set creds.Set) error {
	for _, v := range c.execVars {
		share, ok := c.hostShared[v.Name]
		if ok && !slices.ContainsFunc(set.Vars, func(got runtime.Var) bool {
			return got.Value == v.Value && slices.Contains(share.by, got.Name)
		}) {
			return fmt.Errorf("--pass-env %s: %s reads %s from %s, a policy of this run keeps it on the host, "+
				"and the guest does not get this value from %s", v.Name, c.profileNoun(), share.of, v.Name,
				strings.Join(share.by, " or "))
		}
	}
	return c.execEnvHeld(set.Vars)
}

// execEnvCollision refuses a --pass-env name that something else hands the
// same exec. ExecEnvRefusal and ExecEnvSetRefusal have refused what was known
// before the boot, a route's guest.env included. What brig adds to wire a
// route or an MCP server, such as GIT_CONFIG_COUNT, the CA variables and the
// MCP token, is settled only once the sandbox is up, so this runs then, over
// everything the exec carries.
func (c *Config) execEnvCollision(set creds.Set) error {
	if len(c.execVars) == 0 {
		return nil
	}
	return c.execEnvHeld(c.guestEnv(set))
}

// execEnvHeld refuses the first --pass-env name that is also in vars.
func (c *Config) execEnvHeld(vars []runtime.Var) error {
	if len(c.execVars) == 0 {
		return nil
	}
	held := map[string]bool{}
	for _, v := range vars {
		held[v.Name] = true
	}
	for _, v := range c.execVars {
		if held[v.Name] {
			return fmt.Errorf("--pass-env %s: the session sets %s for every command, and the command gets that value",
				v.Name, v.Name)
		}
	}
	return nil
}
