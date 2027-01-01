package wrap

import (
	"errors"
	"fmt"
	"slices"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// A sandbox with no credential of the host. The host agent of a deployment
// asks for one with Options.NoHostCredentials, and the boot record keeps that
// it did, so every later command of brig on that sandbox holds to it too: a
// person's `brig sh` on the host would otherwise hand the guest what the boot
// left out.
//
// Everything here names what may enter, never what may not. A credential
// source that a later release adds is then left out until somebody adds it
// here on purpose.

// ErrHostCredentials matches the refusal of a run that has to keep every
// credential of the host out of its sandbox and cannot.
var ErrHostCredentials = errors.New("a credential of this host cannot be kept out of the sandbox")

// gitPromptOff is the GIT_TERMINAL_PROMPT of such a sandbox. The variable of
// the host is not read: its value is the host's, whatever it holds.
const gitPromptOff = "0"

// withoutHostCredentials is the part of t that a sandbox with no credential of
// the host is run from. It is built from nothing, field by field, so a field
// that Profile gains later stays out.
//
// What stays out today: the secrets and the files, each env entry with a ref,
// and the host's own agent configuration. An env entry with a value stays, as
// the text of a profile is configuration: see profile.EnvBinding.Value.
func withoutHostCredentials(t profile.Profile) profile.Profile {
	out := profile.Profile{
		Name:                 t.Name,
		Desc:                 t.Desc,
		Binary:               t.Binary,
		Image:                t.Image,
		GuestHome:            t.GuestHome,
		Deny:                 t.Deny,
		Headless:             t.Headless,
		Kind:                 t.Kind,
		GUITitle:             t.GUITitle,
		Mem:                  t.Mem,
		CPUs:                 t.CPUs,
		Hypervisor:           t.Hypervisor,
		Network:              t.Network,
		RuntimeBin:           t.RuntimeBin,
		RootfsType:           t.RootfsType,
		GenericBoot:          t.GenericBoot,
		Ulimits:              t.Ulimits,
		StaleCredentialFiles: t.StaleCredentialFiles,
		Onboarding:           t.Onboarding,
		Plugins:              t.Plugins,
		PluginInstall:        t.PluginInstall,
		Unpublished:          t.Unpublished,
		Reserved:             t.Reserved,
		Policy:               t.Policy,
	}
	for _, b := range t.Env {
		if b.Value != "" && len(b.RefList()) == 0 {
			out.Env = append(out.Env, profile.EnvBinding{Name: b.Name, Value: b.Value})
		}
	}
	for _, v := range t.Volumes {
		// Memory, and a directory of the guest's own home.
		if v.Kind == profile.VolumeTmpfs || v.Kind == profile.VolumeHostMount {
			out.Volumes = append(out.Volumes, v)
		}
	}
	if t.Name == signInProfile {
		out.Volumes = signInVolumes(out.Volumes)
	}
	return out
}

// signInProfile is the profile whose program a person may sign in to inside
// such a sandbox. See signInVolumes.
const signInProfile = "claude-code"

// anthropicConfigDir is where the CLI keeps a sign-in that goes through a
// profile of the Anthropic API rather than through its own config directory.
const anthropicConfigDir = ".config/anthropic"

// pluginMarks is where pluginScript notes, in the home, which plugins the guest
// has.
const pluginMarks = ".brig-plugins"

// signInVolumes are the volumes of claude-code in a sandbox with no credential
// of the host. A person signs in to the program in the guest there, and that
// sign-in may not reach host disk. So no path of the program's directory is
// bound back to the host: not the history, the sessions, the projects, the
// plugins or the settings, and not .claude.json, which holds the account's
// e-mail address after a sign-in. They start empty in memory and go at a stop.
//
// The second place the CLI can keep a sign-in in is in the home, which is a
// share of the host, so it is covered with memory too. So are the marks of the
// plugins: they would outlive the plugins at a stop, and the next run would
// start without them.
func signInVolumes(volumes []profile.Volume) []profile.Volume {
	out := slices.DeleteFunc(slices.Clone(volumes), func(v profile.Volume) bool {
		return v.Kind == profile.VolumeHostMount
	})
	return append(out,
		profile.Volume{Kind: profile.VolumeTmpfs, Path: anthropicConfigDir},
		profile.Volume{Kind: profile.VolumeTmpfs, Path: pluginMarks})
}

// seedStateScript copies the state file $1 to $2 for the user $3, unless the
// program has one there already or the guest took the first one away.
const seedStateScript = `set -e
[ -e "$1" ] || exit 0
[ -e "$2" ] && exit 0
cp -- "$1" "$2"
chown -- "$3" "$2"
chmod -- 600 "$2"`

// seedGuestState puts the onboarding file brig seeded in the home where the
// program reads it, for a profile whose hostmount did that before
// signInVolumes took it out. Without it the program would stop at the
// first-run screens. The seed holds no credential, and nothing goes back.
func (c *Config) seedGuestState() error {
	ob := c.Profile.Onboarding
	if ob == nil || ob.File == "" || c.fileHostMount(ob.File) {
		return nil
	}
	from, to := c.guestPath(ob.File), c.mountTarget(ob.File)
	if from == to {
		return nil
	}
	if err := c.guestRoot("sh", "-c", seedStateScript, "sh", from, to, c.Profile.GuestUser()); err != nil {
		return fmt.Errorf("could not seed %s in the sandbox: %w", to, err)
	}
	return nil
}

// bootedWithoutHostCredentials reports whether a run of vmName has to keep the
// credentials of the host out, because the sandbox was made to hold none. It
// holds while the sandbox is there, running or stopped, and a runtime that
// cannot say is taken to hold it.
//
// It holds as well while a session names the sandbox. A restart removes the
// sandbox before it boots the next one, and a boot that fails in between leaves
// the session on the same guest home with no sandbox. The run after it boots on
// that home. The record says so by itself too, as brig ls drops such a session:
// see holdNoHostCredentials. brig rm ends it, as it drops both.
//
// A file of boot records that is there and cannot be read says nothing either
// way, so it is an error, for the run to refuse: see Config.bootsUnread. Only a
// name with neither a sandbox nor a session is known to be a new one.
func bootedWithoutHostCredentials(rt runtime.Runtime, vmName string) (bool, error) {
	all, err := loadBoots()
	if err == nil && !all[vmName].NoHostCredentials {
		return false, nil
	}
	if !all[vmName].Replacing && len(HomesOfSandbox(vmName)) == 0 {
		if exists, existsErr := sandboxExists(rt, vmName); existsErr == nil && !exists {
			return false, nil
		}
	}
	if err != nil {
		return true, fmt.Errorf("brig cannot tell whether the sandbox %s was created to hold no credential of this "+
			"host, so it passes it none and does not run: %w. Put back a good copy of the file. Without one, "+
			"delete the file. Only `brig host serve` creates such sandboxes: on a host that runs it, "+
			"`brig rm` them first", vmName, err)
	}
	return true, nil
}

// holdNoHostCredentials keeps the mark of a sandbox that this run is about to
// remove and boot again. The image check and the boot come after the removal and
// can take minutes. A brig ls meanwhile sees no sandbox, and would drop the mark
// and the session. After a failed boot the next run could then hand the
// credentials of the profile to a guest on the same home. An error when it cannot
// be written, and the sandbox is then left as it is.
//
// It ends when the new boot is recorded, or when brig rm drops the record.
func (c *Config) holdNoHostCredentials() error {
	if !c.NoHostCredentials {
		return nil
	}
	err := updateBoots(func(all map[string]BootRecord) bool {
		rec := all[c.VMName]
		if !rec.NoHostCredentials || rec.Replacing {
			return false
		}
		rec.Replacing = true
		all[c.VMName] = rec
		return true
	})
	if err != nil {
		return fmt.Errorf("%w: brig could not record that %s is started again without any: %w",
			ErrHostCredentials, c.VMName, err)
	}
	return nil
}

// markNoHostCredentials records that the sandbox about to boot holds no
// credential of the host. Before the boot, and an error when it fails: a
// sandbox that is up without the mark is one the next command hands the
// credentials of its profile. recordBoot, which comes after the boot, only
// warns.
//
// Only the mark is written, because nothing has booted yet.
func (c *Config) markNoHostCredentials() error {
	if !c.NoHostCredentials {
		return nil
	}
	err := updateBoots(func(all map[string]BootRecord) bool {
		rec := all[c.VMName]
		rec.NoHostCredentials = true
		all[c.VMName] = rec
		return true
	})
	if err != nil {
		return fmt.Errorf("%w: brig could not record that %s holds none, and a later command would pass it some: %w",
			ErrHostCredentials, c.VMName, err)
	}
	return nil
}

// hostCredentialRefusal is why this run cannot keep the credentials of the
// host out of its sandbox, or nil. EnsureRunning returns it before anything is
// prepared or booted. Load has taken every source out of the profile by then,
// so what is left is what Load does not decide: the routes and the servers of
// a policy, and a set or a value that another path put there.
func (c *Config) hostCredentialRefusal(set creds.Set) error {
	if !c.NoHostCredentials {
		// The sandbox was made after Load looked, by the host agent or another
		// brig. What this run resolved holds the credentials.
		marked, err := bootedWithoutHostCredentials(c.Runtime, c.VMName)
		if err != nil {
			return err
		}
		if marked {
			return fmt.Errorf("sandbox %s was created to hold no credential of this host while this run began; "+
				"run the command again", c.VMName)
		}
		return nil
	}
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrHostCredentials, fmt.Sprintf(format, a...))
	}
	switch {
	case c.routesErr != nil:
		return refuse("the routes of its policies could not be read: %v", c.routesErr)
	case c.mcpErr != nil:
		return refuse("the MCP servers of its policies could not be read: %v", c.mcpErr)
	case len(c.routes) > 0:
		return refuse("a policy gives it the route %s", c.routes[0].Name)
	case len(c.mcp) > 0:
		return refuse("a policy gives it the MCP server %s", c.mcp[0].Server.Name)
	case len(c.services) > 0:
		return refuse("the credential broker would serve it %s", c.services[0])
	case len(c.Profile.Files) > 0:
		return refuse("its profile writes a secret to %s", c.Profile.Files[0].Path)
	case len(c.Profile.Secrets) > 0 || len(c.secrets.Values) > 0:
		return refuse("its profile reads the secret store")
	case len(c.HostConfig) > 0:
		return refuse("the agent configuration of this host would be copied into it")
	case c.GitConfig || c.GitIdentity:
		return refuse("the git configuration of this host would be passed to it")
	}
	for _, v := range set.Vars {
		if !c.mayEnter(v) {
			return refuse("the variable %s would be passed to it", v.Name)
		}
	}
	return nil
}

// mayEnter reports whether v may be in the environment of a sandbox with no
// credential of the host: HOME, the project's path, the git setting above, and
// an entry the profile writes out. It goes by the value as well as the name, so
// a value from elsewhere under one of these names stays out.
func (c *Config) mayEnter(v runtime.Var) bool {
	switch {
	case v.Name == projectVar:
		return v.Value == c.GuestProject
	case v.Name == "HOME" && v.Value == c.Profile.GuestHome,
		v.Name == "GIT_TERMINAL_PROMPT" && v.Value == gitPromptOff:
		return true
	}
	// A profile may write out either of those two with a value of its own.
	return slices.ContainsFunc(c.Profile.Env, func(b profile.EnvBinding) bool {
		return b.Name == v.Name && b.Value == v.Value && len(b.RefList()) == 0
	})
}
