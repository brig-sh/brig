package wrap

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/egress"
	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
)

// Agent plugins: the plugins of the profile, with those a Brigfile target
// adds. The profile also holds a script that drives the agent's own
// installer, and brig runs it in the guest before the agent starts.
//
// In the guest and not on the host, because a plugin's repository is
// untrusted. Fetched on the host, brig would download and unpack it outside
// the sandbox, and write the result into a home the guest controls.

// pluginInstallTimeout bounds the install of one plugin, so a host that does
// not answer cannot hold the agent back for ever.
const pluginInstallTimeout = 3 * time.Minute

// pluginExecGrace is how much longer brig waits for the exec than the guest
// lets the install run, so it reads why the guest stopped it.
const pluginExecGrace = 15 * time.Second

// pluginInstallsTimeout bounds all the installs of one run, since a Brigfile
// can list any number of plugins. A variable so a test can shorten it.
var pluginInstallsTimeout = 5 * time.Minute

// pluginScript installs one plugin, once for each guest home. $1 is the
// profile's script, $2 the plugin, $3 its repository, $4 the ref, or empty,
// and $5 how many seconds the install may take.
//
// The plugin, the repository and the ref reach the profile's script as
// arguments and are never part of its text, so no shell parses them.
//
// The marker holds the repository and the ref, so another one of either
// installs again. It goes before the install, which may fail with the old
// plugin half replaced. It is the guest's to delete or forge. Either one
// changes only whether the guest has its own plugin, so nothing on the host
// trusts it.
//
// The guest bounds the install itself, with timeout, which stops the
// installer's children too. A runtime that stops waiting does not stop the
// command in the guest, and the installer would go on beside the next run's.
// The lock keeps that next run from starting a second one. It is a symlink
// whose target is its owner, so it is whole when it appears: a run never reads
// a lock whose owner is not written yet. The owner is the boot, the pid
// namespace and the pid, so a lock left by a sandbox that stopped is taken
// over. After a restart the pid may be another process's, and a runtime may
// give the guest the host's boot id, so the namespace is what tells them apart. A lock
// is taken over by renaming it to a name of this run's first, so of two runs
// that find it, one wins. A run removes the lock at exit only while it is
// still its own.
//
// It exits 0 when the install fails, and says so in its last line: Output
// returns nothing of a command that failed, and the installer's own words are
// what tells a reader why.
const pluginScript = `mark="$HOME/.brig-plugins/$2"
[ -e "$mark" ] && [ "$(cat "$mark")" = "$3@$4" ] && { echo present; exit 0; }
lock="$HOME/.brig-plugins/.locks/$2"
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || boot=none
ns=$(readlink /proc/self/ns/pid 2>/dev/null) || ns=none
me="$boot $ns $$"
mkdir -p "${lock%/*}"
if ! ln -s "$me" "$lock" 2>/dev/null; then
	was=$(readlink "$lock" 2>/dev/null)
	pid=${was##* }
	[ "${was% *}" = "$boot $ns" ] && kill -0 "$pid" 2>/dev/null && { echo busy; exit 0; }
	gone="$lock.gone.$$"
	mv "$lock" "$gone" 2>/dev/null || { echo busy; exit 0; }
	if [ "$(readlink "$gone" 2>/dev/null)" != "$was" ]; then
		ln -s "$(readlink "$gone")" "$lock" 2>/dev/null
		rm -rf "$gone"
		echo busy
		exit 0
	fi
	rm -rf "$gone"
	ln -s "$me" "$lock" 2>/dev/null || { echo busy; exit 0; }
fi
trap '[ "$(readlink "$lock" 2>/dev/null)" = "$me" ] && rm -f "$lock"' EXIT
rm -f "$mark"
limit=
command -v timeout >/dev/null && limit="timeout $5"
if out=$($limit sh -ec "$1" sh "$2" "$3" "$4" 2>&1 </dev/null); then
	printf '%s' "$3@$4" >"$mark"
	echo installed
else
	code=$?
	printf '%s\n' "$out" | tail -n 20
	[ "$code" = 124 ] && [ -n "$limit" ] && echo "the install took longer than $5 seconds"
	echo "failed $code"
fi`

// pluginLogLines is how much of a failed installer's output a warning quotes.
const pluginLogLines = 5

// PluginsServed returns why a run of p cannot have its plugins under bound, the
// policies bound to it, or nil. It is pluginRefusal, with the same words, for
// brig policy check.
func PluginsServed(p profile.Profile, bound []policy.Policy) error {
	c := &Config{Profile: p, policyDocs: bound, Egress: policy.Merge(bound)}
	if NewEnv(p.Name, nil).String("NETWORK", p.Network) == string(NetOffline) {
		c.Network = NetOffline
	}
	c.routes, c.routesErr = policy.Routes(bound)
	return c.pluginRefusal()
}

// pluginHost is the host every plugin comes from, and pluginURL what git in
// the guest asks it for.
const (
	pluginHost = "github.com"
	pluginURL  = "https://github.com/"
)

// pluginRefusal is why this run cannot have the plugins of its profile, or
// nil. Read-only, because Plan calls it through agentRefusal.
//
// A profile cannot name a plugin without an installer, but a Brigfile target
// can add one to a profile that has none.
func (c *Config) pluginRefusal() error {
	if len(c.Profile.Plugins) == 0 {
		return nil
	}
	pl := c.Profile.Plugins[0]
	if c.Profile.PluginInstall == "" {
		return fmt.Errorf("cannot install plugin %q: profile %q has no pluginInstall", pl.Name, c.Profile.Name)
	}
	return c.pluginEgressRefusal(pl)
}

// pluginEgressRefusal is why the guest cannot fetch plugin pl, or nil.
//
// An install would fail, and its warning would name a resolver error rather
// than the policy that caused it. So the run is refused, also for a plugin the
// guest has: only the guest says it has it.
//
// A route that takes over git for GitHub carries the fetch to the broker,
// which no egress rule covers, so such a run needs no rule of its own. A route
// in another mode gives the guest no git configuration. See GuestEnv.
func (c *Config) pluginEgressRefusal(pl profile.Plugin) error {
	if c.Network == NetOffline {
		return fmt.Errorf("plugin %q needs %s, but the run is offline", pl.Name, pluginHost)
	}
	for _, r := range c.routes {
		if r.Mode.AtBrigInternal() && r.Guest != nil && r.Guest.Git != nil && slices.Contains(r.Guest.Git.InsteadOf, pluginURL) {
			return nil
		}
	}
	covers := func(r policy.Rule) bool { return r.Host != "" && egress.MatchHost(r.Host, pluginHost) }
	allowed := slices.ContainsFunc(c.Egress.Allow, covers)
	// A deny rule beats every allow, so it is the one to name when both match.
	blocks := func(eg *policy.Egress) bool { return !allowed && eg.Default == v1alpha1.EgressDeny }
	if slices.ContainsFunc(c.Egress.Deny, covers) {
		blocks = func(eg *policy.Egress) bool { return slices.ContainsFunc(eg.Deny, covers) }
	}
	for _, doc := range c.policyDocs {
		if doc.Spec.Egress != nil && blocks(doc.Spec.Egress) {
			return fmt.Errorf("plugin %q needs %s. Allow it in policy %q", pl.Name, pluginHost, doc.Metadata.Name)
		}
	}
	return nil
}

// agentRefusal is sessionRefusal for a run of the agent, which needs its
// plugins as well.
func (c *Config) agentRefusal() error {
	if err := c.sessionRefusal(); err != nil {
		return err
	}
	return c.pluginRefusal()
}

// EnsureAgent is EnsureRunning for a run of the agent: it also installs the
// agent's plugins, and refuses a run that cannot have them. A shell, an exec
// and brigd call EnsureRunning, so a plugin that does not install holds up
// none of them.
func (c *Config) EnsureAgent(set creds.Set) error {
	// EnsureRunning's order: what you have not approved is not read further.
	if err := c.admission(); err != nil {
		return err
	}
	if err := c.agentRefusal(); err != nil {
		return err
	}
	if err := c.EnsureRunning(set); err != nil {
		return err
	}
	c.installPlugins(set)
	return c.ended()
}

// installPlugins installs the run's plugins in the guest, each once for each
// guest home. Called after the credentials are delivered: the volumes they
// need are where an agent keeps its plugins.
//
// It runs as the agent does, with the agent's user and environment, so the
// plugin lands where the agent looks and git takes the route the agent's git
// takes. It starts in the guest home and not the project, whose files can
// configure the agent's command line.
//
// A failed install is said and does not stop the run. GitHub may be down, and
// the agent works without the plugin. Nothing records it, so the next run
// tries again.
func (c *Config) installPlugins(set creds.Set) {
	deadline := time.Now().Add(pluginInstallsTimeout)
	for _, pl := range c.Profile.Plugins {
		if c.ended() != nil {
			return
		}
		name, from := pl.Name, pl.Source()
		left := time.Until(deadline)
		if left <= 0 {
			c.warnf("%s", pluginFailed(name, from, "the installs of this run took too long"))
			continue
		}
		end := c.phase("installing plugin " + name)
		limit := max(min(pluginInstallTimeout, left), time.Second)
		spec := c.execSpec(set, []string{"sh", "-c", pluginScript, "sh", c.Profile.PluginInstall, name,
			pl.Repo, pl.Ref, strconv.Itoa(int(limit.Seconds()))}, false)
		spec.Cwd, spec.Counted, spec.Relay = c.Profile.GuestHome, false, nil
		// An install runs as the image's user, whatever user a line asked
		// for its own command.
		spec.User = ""
		spec.Timeout = limit + pluginExecGrace
		spec.Ctx = c.ctx
		out, err := c.Runtime.Output(spec)
		end()
		if err != nil {
			c.warnf("%s", pluginFailed(name, from, err.Error()))
			continue
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		switch last := strings.TrimSpace(lines[len(lines)-1]); last {
		case "present":
		case "busy":
			c.warnf("%s", pluginFailed(name, from, "another install of it is still running in the guest"))
		case "installed":
			c.progressf("installed plugin %q from %s", name, from)
		default:
			// The text is the guest's, so what a terminal would act on goes.
			c.warnf("%s", pluginFailed(name, from,
				guestLogTail(strings.Join(lines[:len(lines)-1], "\n"), pluginLogLines)...))
		}
	}
}

// pluginFailed is the warning of a plugin that was not installed, with why.
func pluginFailed(name, from string, why ...string) *notice.Block {
	b := notice.New(fmt.Sprintf("could not install plugin %q from %s", name, from))
	for _, line := range why {
		b.Note("%s", line)
	}
	return b.Note("brig retries on the next run")
}

// pluginRows are the plan's rows for plugins. A script that is not the one
// brig ships for the agent can install something other than the repository it
// is given, so its rows say whose script it is.
func (c *Config) pluginRows(plugins []profile.Plugin) []envelopeRow {
	if len(plugins) == 0 {
		return nil
	}
	by := ""
	if shipped, _, ok := profile.BuiltIn(c.Profile.Name); !ok || shipped.PluginInstall != c.Profile.PluginInstall {
		by = ", installed by the profile's own script"
	}
	var rows []envelopeRow
	for i, p := range plugins {
		rows = append(rows, envelopeRow{labelOnce(i, "PLUGINS"),
			fmt.Sprintf("%s from github.com/%s%s", p.Name, p.Source(), by)})
	}
	return append(rows, envelopeRow{"", "a plugin's repository can fetch code from others"})
}

// planPlugins is every plugin of this run, sorted by name, or nil for a run
// with none.
func (c *Config) planPlugins() []profile.Plugin {
	out := slices.Clone(c.Profile.Plugins)
	slices.SortFunc(out, func(a, b profile.Plugin) int { return strings.Compare(a.Name, b.Name) })
	return out
}
