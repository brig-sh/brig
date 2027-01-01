package wrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// Identity names a session apart from its profile. Load derives the sandbox
// name, the guest home, the session index key and the settings prefix from
// the profile's name when Options.Identity is nil. A Brigfile target cannot
// use those: its profile's name is the repository's to choose, and a
// repository profile called claude-code would otherwise read your
// BRIG_CLAUDE_CODE_* settings and land in your claude-code sandbox and home.
type Identity struct {
	// Sandbox is the whole sandbox name. The guest home is named after it.
	Sandbox string
	// Key is what the session index files this session under.
	Key string
	// EnvAgent is the agent whose BRIG_<AGENT>_<KEY> settings apply, or ""
	// for the global BRIG_<KEY> settings alone.
	EnvAgent string
}

// projectPrefix starts every sandbox name of a Brigfile target. A profile
// name starts with a letter or a digit, so no sandbox of a profile run starts
// with it, and Load refuses a BRIG_NAME that does.
const projectPrefix = NamePrefix + "-"

// projectKeyPrefix starts the session index key of a Brigfile target. No ref
// starts with it: a ref starts with its agent's name.
const projectKeyPrefix = "@p/"

// projectLabelMax bounds the readable part of a project sandbox name, so the
// whole name stays at 47 bytes: the prefix, the label, a dash and the id.
//
// The limit that binds is a socket path, not a name rule. hull keeps a
// sandbox's agent socket at <store>/instances/<name>/agent.sock, and macOS
// takes a socket path of at most 103 bytes. With the store in a home
// directory that leaves a name a little over 50 bytes, and a longer one
// would plan and then fail at boot. The id carries the identity; the label
// is only there for a person to read, so it is what gives way.
const projectLabelMax = 20

// ProjectIdentity is the identity of one target of the Brigfile at root,
// with slug the session's path-safe name or "". envAgent is passed through
// to Identity.EnvAgent.
//
// The id hashes the root, the target and the slug together, so two
// repositories with a target of the same name, and two targets of one
// repository, never share a sandbox or a home. The label in front of it is
// for a person reading `brig ls` and carries no identity of its own.
func ProjectIdentity(root, target, slug, envAgent string) Identity {
	sum := sha256.Sum256([]byte("brig-project-v1\x00" + root + "\x00" + target + "\x00" + slug))
	id := hex.EncodeToString(sum[:])[:20]
	label := target
	if slug != "" {
		label += "." + slug
	}
	if len(label) > projectLabelMax {
		label = label[:projectLabelMax]
	}
	return Identity{Sandbox: projectPrefix + label + "-" + id, Key: projectKeyPrefix + id, EnvAgent: envAgent}
}

// PolicySet is every policy bound to a run, resolved by the caller. When
// Options.Policies is set, Load reads no policy directory and applies no
// attachment: the caller has already chosen what applies, and resolving the
// profile's names again would bind a policy of yours that happens to share a
// name with one the repository declared.
type PolicySet struct {
	Docs []policy.Policy
	// Origins says where each document came from, at the same index, for the
	// plan: "brigfile <alias> (<source>)", OriginBuiltinProfile and a name,
	// or OriginAttachment and a name.
	//
	// Under a supplied set the origin also says whose the document is. One
	// that opens with OriginBuiltinProfile or OriginAttachment was read from
	// your policy directory. Any other, and a document with no origin, is
	// taken for the repository's. See hostOrigin.
	Origins []string
	// Deployment names the deployment the MCP servers of a supplied set sign
	// in at, as the source knows it without asking anyone: for a host lease,
	// the deployment of the host record the lease was verified against. A
	// source whose set brings no such server, and a set a caller resolved,
	// leave it empty.
	//
	// The documents of a set do not say it. Two deployments can hand out the
	// same scope, revision and document, and the person's sign-in is spent
	// at the one the host is enrolled with. So the approval of a target
	// covers it with each MCP server of the set (see approvalMCP): a target
	// approved under one deployment is asked again under another. It is
	// known offline, so it does not change with an outage.
	Deployment string
	// Relaxation is what may apply beside a supplied set for a while, or nil.
	// A set a caller resolved leaves it nil. See relaxation.go.
	Relaxation *Relaxation
}

// The origins of a policy a caller read from your policy directory for a
// target: one the profile brig ships names, and one you attached to it. Each
// is followed by the profile's name.
const (
	OriginBuiltinProfile = "builtin profile "
	OriginAttachment     = "attachment to "
)

// hostOrigin reports whether origin is of a policy the caller read from the
// person's policy directory, and not of one a Brigfile declares. It lists the
// origins that are the person's, so an origin it does not know, or none at
// all, reads as the repository's: under a supplied set that is the narrower
// run. A Brigfile cannot write either prefix, since the caller opens the
// origin of each of its policies with "brigfile ".
func hostOrigin(origin string) bool {
	return strings.HasPrefix(origin, OriginBuiltinProfile) || strings.HasPrefix(origin, OriginAttachment)
}

// PolicyRun describes the run a PolicySource is asked about. It carries
// names and paths only, nothing a source could use to change the run.
type PolicyRun struct {
	// Profile is the name of the profile the run boots.
	Profile string
	// Session is the session's slug, or "" for the profile's default
	// session.
	Session string
	// Sandbox is the name of the sandbox the run boots or joins.
	Sandbox string
	// Project is the host directory mounted as the project, or "" when the
	// run mounts none.
	Project string
	// Target is the name of the Brigfile target, or "" for a run of a
	// profile.
	Target string
	// Verbosity is how much the run says about itself, so a source prints
	// at the level the person asked for.
	Verbosity Verbosity
}

// PolicySource lets a program that embeds brig supply policies for a run from
// outside the host. Load calls it once, before it resolves any policy of its
// own.
//
// A set it returns is laid over the policies the profile, the attachments
// and a Brigfile bind. It owns what it carries: with egress, the egress of
// the run is the set's and the local egress rules do not apply, because a
// union could only widen what the source meant to narrow. For each MCP preset
// it names, the local servers of that preset do not apply. The local routes,
// the other local MCP servers, and the local egress when the set has none,
// stay as in a run with no source, with one exception: under a set with
// egress, the routes of a policy a Brigfile declares do not apply, and
// neither do its MCP servers, preset or not. The broker would reach those
// upstreams from the host, past the set's egress, on the word of a
// repository. A set may hold egress and preset MCP servers with no
// credential, and nothing else: one with a route, or with a server that
// names an upstream or a secret, stops the run. See supplied.go. A set's
// Relaxation lets routes the Brigfile declares apply all the same, by digest
// and until a deadline. See relaxation.go.
//
// Returning nil with no error leaves the local policies as they are, and so
// does an empty, non-nil set, which owns nothing. Returning an error stops
// the run before it boots; a *PolicyRefusal carries a message written for the
// person running it.
type PolicySource func(ctx context.Context, run PolicyRun) (*PolicySet, error)

// PolicyRefusal is the error a PolicySource returns to refuse a run with a
// message for the person who asked for it. Load returns it unchanged, so the
// message is what the person reads.
type PolicyRefusal struct {
	Message string
}

func (r *PolicyRefusal) Error() string { return r.Message }

// Origins says where a run's image, memory, vCPUs and network came from.
type Origins struct {
	Image   string `json:"image"`
	Mem     string `json:"mem"`
	CPUs    string `json:"cpus"`
	Network string `json:"network"`
	// NetworkAsked is the posture before a policy narrowed it, and empty
	// when no policy did.
	NetworkAsked string `json:"networkAsked,omitempty"`
}

// Target is the Brigfile target a run was resolved from, as the plan shows
// it. Load reads nothing from it but Base, and whether it has a Stack.
type Target struct {
	Name string
	// Session is the session's name, or "" for the target's default session.
	Session  string
	Brigfile string
	Root     string
	// ProjectDir is the target's projectDir below Root, "" for Root itself,
	// or none. The session index records it for the verbs that read no
	// Brigfile.
	ProjectDir    string
	ProfileAlias  string
	ProfileSource string
	// BuiltIn says the profile is one brig ships, by the Brigfile's builtin:
	// source. A profile's name cannot say so: a repository can call its own
	// profile claude-code.
	BuiltIn bool
	// Base names where each of the image, the memory, the vCPUs and the
	// network came from before any flag or setting: the target's overrides,
	// or its profile. NetworkAsked is not read.
	Base Origins
	// Notes are what the plan should say about the target beside its rows.
	Notes []string
	// Args are the target's default guest arguments. The configuration
	// digest and the plan read them.
	Args []string
	// Stack is the target's compose stack, or nil.
	Stack *TargetStack
	// RmCommand is the line that removes this session, for a notice to name.
	RmCommand string
}

// ProjectConfig is the Config of a recorded session of a Brigfile target, for
// the verbs that reach its sandbox without booting it: stop, rm, sh, exec,
// info and logs. It names the sandbox, the runtime, the guest home and the
// project, and nothing a boot needs: those verbs must reach a session whose
// Brigfile is gone or has lost the target.
//
// A command run in the sandbox through it starts in the project, where a run
// of a target mounts it, or in /work for a target with projectDir: none, and
// gets BRIG_PROJECT and the HOME the entry recorded. It is handed no credential: the profile that names them is in
// the Brigfile, which nothing here reads. What the sandbox's own environment
// holds from its boot is the run's, and the runtime decides whether a command
// sees it. An entry an older build wrote has no guest home, and HOME is then
// the runtime's to set.
func ProjectConfig(ps ProjectSession, rt runtime.Runtime, v Verbosity) *Config {
	id := ProjectIdentity(ps.Root, ps.Target, ps.Session, "")
	id.Sandbox = ps.Sandbox
	// The home is the sandbox's own, whether or not an entry names it.
	home, err := defaultWorkspace(ps.Sandbox)
	if err != nil {
		home = ps.Home
	}
	project := ps.Root
	if ps.ProjectDir != "" && ps.ProjectDir != projectDirNone {
		project = filepath.Join(ps.Root, ps.ProjectDir)
	}
	c := &Config{
		Runtime:       rt,
		Slug:          ps.Session,
		VMName:        ps.Sandbox,
		Workspace:     home,
		EphemeralHome: true,
		Project:       project,
		ProjectReal:   project,
		GuestProject:  GuestProject(project),
		GuestCwd:      GuestProject(project),
		Profile:       profile.Profile{Name: ps.Profile, GuestHome: ps.GuestHome},
		identity:      &id,
		target: &Target{Name: ps.Target, Session: ps.Session, Root: ps.Root, Brigfile: ps.Brigfile,
			ProjectDir: ps.ProjectDir},
		Out:       os.Stdout,
		Err:       os.Stderr,
		Progress:  os.Stderr,
		Verbosity: v,
	}
	// A target with projectDir: none mounted no host directory, so none is
	// named, and a command starts in /work, where its run started the agent.
	if ps.ProjectDir == projectDirNone {
		c.Project, c.ProjectReal = "", ""
		c.ProjectOnGuest = true
		c.GuestProject, c.GuestCwd = guestProjectRoot, guestProjectRoot
	}
	return c
}

// sessionRef is the key this session's entry in the session index is filed
// under: its identity's, or its profile and slug.
func (c *Config) sessionRef() string {
	if c.identity != nil {
		return c.identity.Key
	}
	return sessionKey(c.Profile.Name, c.Slug)
}

// subject names what this run is of in a refusal: the profile, or the
// Brigfile target. A target's profile name is the repository's word, and a
// refusal that said "claude-code" would point you at your own profile.
func (c *Config) subject() string {
	if c.target != nil {
		return "target " + c.target.Name
	}
	return c.Profile.Name
}

// profileNoun is the profile this run reads, as a refusal names it.
func (c *Config) profileNoun() string {
	if c.target != nil {
		return "the profile of target " + c.target.Name
	}
	return "the " + c.Profile.Name + " profile"
}

// brokerProfile is the profile name the broker registers a sandbox under,
// which names its workload on the broker's audit line. A target's profile
// name is the repository's to choose, so a target registers under its
// sandbox's name, which no profile of yours can have.
func (c *Config) brokerProfile() string {
	if c.target != nil {
		return c.VMName
	}
	return c.Profile.Name
}
