// Package profile holds the per-profile specs as data.
//
// A profile is not code. It is the handful of facts that differ between one
// sandboxed workload and the next -- which binary to exec, which environment
// variables carry its credentials, which of those must never be forwarded,
// where its state lives in the home directory, and which guest image to boot.
// Everything else -- workspace-as-home, credential resolution, git config,
// the VM lifecycle -- is the same for every profile and lives in internal/wrap.
//
// An LLM agent is expected to become a special handling of a profile rather
// than the general case, which is why this package is named for the general
// thing.
//
// Profile names are load-bearing strings: a name here is also the image name
// in brig-sh/community-images and the taxonomer signature.AgentRuntime value.
// Renaming one means renaming all three.
package profile

import (
	"fmt"
	"maps"
	"slices"
)

// Kind is what sort of workload a profile is, and decides what brig does with
// the guest once it is up. It is also where an LLM agent's own special
// handling can eventually hang.
type Kind string

const (
	// KindAgent is a CLI agent: brig execs Binary and passes your arguments
	// through to it. The default, so a profile need not say so.
	KindAgent Kind = "agent"
	// KindShell is a profile whose "agent" is the guest shell itself. `brig
	// run` opens a login shell, and any trailing words run as one command.
	// There is no CLI to pass arguments to.
	KindShell Kind = "shell"
	// KindGUI is a windowed workload: the VM boots with a graphical console
	// and there is no CLI pass-through.
	KindGUI Kind = "gui"
)

// Onboarding describes an agent's first-run state file.
//
// Some agents stop on a first-run screen that is not authentication and that
// the guest cannot complete -- picking a login method there opens a browser
// the microVM does not have. Seeding a couple of non-secret flags into the
// agent's own state file settles it. Never a credential: a credential
// reaches the guest as environment or through a files: binding, not here.
type Onboarding struct {
	// File is relative to the guest home, e.g. ".claude.json".
	File string `json:"file"`
	// Seed is written as JSON when File does not exist. An existing file
	// belongs to the agent and is never overwritten.
	Seed map[string]any `json:"seed,omitempty"`
	// TrustKey, when set, is the per-directory boolean the agent reads to
	// decide whether it trusts the files in the directory it starts in. brig
	// sets it for the directory each run starts in, resolved to the git root
	// as the guest sees it.
	//
	// Expressed as the two JSON levels around the directory name:
	// projects[<dir>].hasTrustDialogAccepted -> {"projects", "hasTrustDialogAccepted"}.
	TrustKey [2]string `json:"trustKey,omitempty"`
}

// Profile is one sandboxed workload, as data.
type Profile struct {
	// Name is the profile name, the community-images image name, and the
	// taxonomer AgentRuntime value: one string, three uses.
	Name string `json:"name"`
	// Desc is one line for `brig agent ls`.
	Desc string `json:"desc,omitempty"`
	// Binary is the agent CLI inside the guest.
	Binary string `json:"binary,omitempty"`
	// Image is the default guest image.
	Image string `json:"image"`
	// GuestHome is where the workspace is mounted. The agent's state lands
	// here, which is what makes the workspace the unit of persistence.
	GuestHome string `json:"guestHome"`
	// Secrets is the requirement list: the names this profile needs out of the
	// store brig owns, and for each one whether a run without it should stop
	// and where `brig secret import` may find it. A bare string in YAML is
	// {name: <it>, required: true}, so every profile written before this
	// schema parses unchanged.
	//
	// Kept separate from the bindings below so a missing secret names every
	// one of them at once rather than dying on the first ref -- the difference
	// between one error you can act on and one failed run per secret.
	Secrets []SecretDecl `json:"secrets,omitempty"`
	// Env is what the guest actually sees. Each entry has exactly one of
	// value: (a literal, for non-secret configuration) or ref: (resolved --
	// secrets.<name> from the store, env.<name> from brig's own environment).
	Env []EnvBinding `json:"env,omitempty"`
	// Deny names variables that are never forwarded, even if a caller puts
	// them in the BRIG_FORWARD_ENV override. These are the ones that flip billing: an
	// API key that outranks a subscription token would move the sandbox onto
	// metered usage without saying so. Overriding a deny is deliberate and
	// needs BRIG_ALLOW_DENIED=1.
	Deny []string `json:"deny,omitempty"`
	// Files is what the guest sees as files: each entry names a stored secret
	// and where inside the guest it is written. See FileBinding.
	//
	// The bytes land in a tmpfs the profile declares under Volumes, which is
	// what keeps them off host disk -- a files: target that is not covered by
	// one is a validation error rather than a warning, because an
	// uncovered target writes a credential into the workspace.
	Files []FileBinding `json:"files,omitempty"`
	// Volumes is what is mounted inside GuestHome, or at a tmpfs's at:, and
	// it is the list that
	// decides what reaches host disk: a tmpfs covers a directory so nothing
	// written there can, and a hostmount names an exception worth keeping
	// across boots. See Volume.
	//
	// It replaced statePaths:, a list that documented what persists and
	// enforced nothing. v0.5.0 removed that key.
	Volumes []Volume `json:"volumes,omitempty"`
	// Headless is whether the agent supports a non-interactive run.
	Headless bool `json:"headless,omitempty"`
	// Kind is what sort of workload this is: agent (the default), shell or
	// gui. See Kind.
	Kind Kind `json:"kind,omitempty"`
	// GUITitle is the window title for a GUI profile.
	GUITitle string `json:"guiTitle,omitempty"`
	// Mem is the guest memory in MB, CPUs the vCPU count.
	Mem  int `json:"mem"`
	CPUs int `json:"cpus"`
	// Hypervisor is the macOS backend this workload wants: vz, hvi or qemu.
	// Empty means vz, the one with a graphical console and the notarised
	// runner. A profile states it when it needs a particular backend rather
	// than whichever the host defaults to -- hvi for its introspection, say.
	// Ignored on Linux, where the shim decides.
	Hypervisor string `json:"hypervisor,omitempty"`
	// Network is the posture this workload wants: shared, isolated or offline.
	// Empty defaults to isolated, a network of this sandbox's own. The vz and
	// qemu backends cannot honour that and fall back to shared only when no
	// posture was set. An explicit isolated choice on either is refused.
	// Shared is one network for sandboxes on the host; whether peers can reach
	// each other depends on the backend. Offline has no route out.
	// See docs/security.md.
	//
	// A profile states it when the workload's posture is a property of the
	// work rather than of the run: a formatter that only ever touches the
	// workspace has no business holding a route to the internet.
	Network string `json:"network,omitempty"`
	// RuntimeBin is the runtime binary to drive instead of the one on PATH.
	//
	// Unlike every other field this one is about your machine rather than the
	// workload, so it does not travel usefully to anyone else. It is here so a
	// profile can be pinned to a build you are working on without exporting a
	// variable for every shell.
	RuntimeBin string `json:"runtimeBin,omitempty"`
	// RootfsType is how the guest root reaches the VM: block, virtiofs or
	// 9pfs. Empty leaves the runtime's default, which suits a profile that
	// only runs an agent. A profile that installs packages wants block: an
	// ext4 disk with room to write, rather than a share sized to the image.
	RootfsType string `json:"rootfsType,omitempty"`
	// GenericBoot marks a profile whose image was never built to be a guest
	// -- a plain OCI image with no kernel and no urunc metadata. The runtime
	// supplies the kernel and initrd and boots the image unmodified. Both
	// operating systems support this: the artifacts travel as OCI annotations
	// either way, on hull's command line or through nerdctl to urunc.
	GenericBoot bool `json:"genericBoot,omitempty"`
	// StaleCredentialFiles are paths under GuestHome where a credential file
	// means a token on disk. brig never writes one there. An older wrapper
	// did, and so does an agent that bypasses the profile's tmpfs.
	StaleCredentialFiles []string `json:"staleCredentialFiles,omitempty"`
	// Onboarding is the first-run state file, if the agent has one.
	Onboarding *Onboarding `json:"onboarding,omitempty"`
	// HostConfigDir is where the user's own agent configuration lives on the
	// host, and ProjectPaths are the subdirectories of it worth handing to
	// the guest. They are copied under GuestHome at the same relative
	// location, so the agent finds them exactly where it looks for its own,
	// and only when the user opts in.
	//
	// The host copy is never written, so the sandbox cannot edit the user's
	// real skills.
	HostConfigDir string   `json:"hostConfigDir,omitempty"`
	ProjectPaths  []string `json:"projectPaths,omitempty"`
	// Plugins are the agent plugins brig installs in the guest with
	// PluginInstall, before the agent starts. See Plugin.
	Plugins []Plugin `json:"plugins,omitempty"`
	// PluginInstall is a sh script that installs one agent plugin in the
	// guest with the agent's own installer. $1 is the plugin's name, $2 its
	// GitHub repository, as owner/name, and $3 the branch, tag or commit to
	// install from, or empty. With no script brig cannot install a
	// plugin for this agent, and a run with one is refused.
	//
	// It may run again for a plugin that is already there, and must then
	// succeed: brig's record that it ran is in the guest home, which the
	// guest can delete.
	PluginInstall string `json:"pluginInstall,omitempty"`
	// Unpublished marks a profile whose image we do not publish, so brig
	// can say why up front instead of letting the pull fail with a registry
	// 404. Build it yourself and pass --image, or import your own profile.
	Unpublished bool `json:"unpublished,omitempty"`
	// Reserved marks a profile that owns the workspace a session name could
	// otherwise slug onto. See the Reserved function. Exported so a file can
	// set it, and so it survives export and import.
	Reserved bool `json:"reserved,omitempty"`
	// Isolation is the boundary this workload asks hull for: empty for a
	// microVM, or "process" for a host process that shares the host kernel,
	// under Seatbelt on macOS and runc on Linux. A profile can choose the
	// weaker boundary by name; it cannot set the microvm requirement, which
	// is the command line's alone (--isolation microvm), so nothing a run
	// inherits can lift it.
	Isolation string `json:"isolation,omitempty"`
	// Process is what a process sandbox takes besides the image. Only with
	// isolation: process.
	Process *ProcessSpec `json:"process,omitempty"`
	// Policy names the policies attached to this profile: every run of it
	// carries all of them, unioned with whatever is attached separately by
	// name rather than declared here. A name, not a document -- this
	// package does not read what a policy says, only that one is claimed.
	Policy []string `json:"policy,omitempty"`
}

// IsolationProcess is the one value isolation: takes.
const IsolationProcess = "process"

// ProcessSpec is the process: block of a profile with isolation: process.
type ProcessSpec struct {
	// ExecHost is an absolute host path to the agent binary, which brig
	// execs in the process sandbox in place of the image's agent, pinning
	// its sha256 when the sandbox boots and checking it before every exec.
	// On macOS no image runs: hull binds the binary and idles, or, on a
	// hull whose --idle does not take --exec-host, starts the instance from
	// /bin/sleep. On Linux the image still runs, and hull binds the binary
	// into it read-only, or the binary's directory is shared into it.
	ExecHost string `json:"execHost,omitempty"`
	// ExecHostDir is an absolute host directory that holds ExecHost, which
	// a process sandbox on Linux reads, read-only, in place of the binary
	// alone. hull refuses --exec-host-dir outside Linux, and so does the run
	// there. Only with ExecHost.
	ExecHostDir string `json:"execHostDir,omitempty"`
}

// clone returns a copy that shares nothing mutable with the original.
//
// The registry hands profiles out by value, which copies the struct but not
// what its slices and pointers point at. Without this, a caller that appended
// to Env, sorted Volumes or cleared Deny would be editing the
// registry's own profile for every later caller in the process -- and brigd
// loads the registry once and serves many requests from it. Deny is the
// billing guard: an entry dropped there moves a sandbox onto metered API
// billing, which is the kind of change nobody notices until the invoice.
//
// Onboarding.Seed is cloned one level deep, which is as deep as a seed goes:
// it holds the handful of non-secret first-run flags an agent's state file
// needs, never a nested document.
func (p Profile) clone() Profile {
	// A SecretDecl holds a []Source and a *bool, so a shallow element copy is
	// not a full one: a caller flipping Required through a clone would be
	// editing the registry's own answer for every later caller.
	p.Secrets = slices.Clone(p.Secrets)
	for i, d := range p.Secrets {
		p.Secrets[i].Sources = slices.Clone(d.Sources)
		if d.Required != nil {
			required := *d.Required
			p.Secrets[i].Required = &required
		}
	}
	// An EnvBinding carries a Refs chain, so the elements need cloning too:
	// the shallow copy that sufficed while a binding held only strings would
	// hand two profiles the same chain.
	p.Env = slices.Clone(p.Env)
	for i, b := range p.Env {
		p.Env[i].Refs = slices.Clone(b.Refs)
	}
	p.Deny = slices.Clone(p.Deny)
	// A FileBinding and a Volume hold only strings and a bool, so cloning the
	// element slices is the whole job -- but the slices themselves are shared
	// without it, and a caller appending a files: binding would be handing
	// every later caller in the process a credential target the profile never
	// declared.
	p.Files = slices.Clone(p.Files)
	p.Volumes = slices.Clone(p.Volumes)
	p.ProjectPaths = slices.Clone(p.ProjectPaths)
	p.StaleCredentialFiles = slices.Clone(p.StaleCredentialFiles)
	p.Policy = slices.Clone(p.Policy)
	p.Plugins = slices.Clone(p.Plugins)
	if p.Onboarding != nil {
		o := *p.Onboarding
		o.Seed = maps.Clone(o.Seed)
		p.Onboarding = &o
	}
	if p.Process != nil {
		proc := *p.Process
		p.Process = &proc
	}
	return p
}

// Denied reports whether a variable is on the profile's denylist.
func (p Profile) Denied(name string) bool {
	for _, d := range p.Deny {
		if d == name {
			return true
		}
	}
	return false
}

// GuestUser is the guest account the home directory belongs to, derived from
// GuestHome so a profile states it once.
//
// Only meaningful for a profile whose workspace IS the home directory. The
// ubuntu profile mounts at /root/work, so this reads "work" for it; nothing
// consumes it there, and anything that starts to should take the account from
// the image instead.
func (p Profile) GuestUser() string {
	h := p.GuestHome
	for i := len(h) - 1; i >= 0; i-- {
		if h[i] == '/' {
			return h[i+1:]
		}
	}
	return h
}

// IsShell and IsGUI are how the rest of brig asks what a profile is, so that
// no caller has to know that an absent kind means agent.
func (p Profile) IsShell() bool { return p.kind() == KindShell }
func (p Profile) IsGUI() bool   { return p.kind() == KindGUI }

// kind is Kind with the default applied. Parse normalises, so a profile read
// from a file always carries a concrete kind; this covers the one that was
// built in Go without going through it.
func (p Profile) kind() Kind {
	if p.Kind == "" {
		return KindAgent
	}
	return p.Kind
}

// normaliseKind applies the default, so that an in-memory profile read from a
// file always carries a concrete kind, and refuses a kind brig does not know.
func (p *Profile) normaliseKind() error {
	if p.Kind == "" {
		p.Kind = KindAgent
	}
	switch p.Kind {
	case KindAgent, KindShell, KindGUI:
		return nil
	default:
		return fmt.Errorf("unknown kind %q (agent, shell or gui)", p.Kind)
	}
}
