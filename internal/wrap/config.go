package wrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/session"
	"github.com/brig-sh/brig/internal/verify"
)

// Verbosity is how much a run says about itself.
//
// The rule it encodes: by default, print what the user has to act on. A
// warning is an action and stays; brig's own narration and the
// runtime's own output are not, and wait to be asked for. Below the default is
// the form a script reads, where the output is identifiers and the errors that
// stopped them, and nothing in between.
//
// Ordered rather than a set of modes, so every print site asks the same
// question -- is this worth saying at the level we are at -- with one
// comparison instead of a switch that has to be kept exhaustive.
type Verbosity int

const (
	// Quiet is identifiers and errors only, for a script. An error is never
	// printed at this level; it is returned, and the caller prints it.
	Quiet Verbosity = iota - 1
	// Normal is the default: warnings, the execution envelope, and one line
	// each end of a long operation. It is the zero value, so a Config built by
	// hand is at the level a person reads rather than silent.
	Normal
	// Verbose adds brig's own progress and the runtime's own output.
	Verbose
)

// NamePrefix is what every brig sandbox name begins with. It is how brig picks
// its own sandboxes out of a runtime that may be running other things, so it is
// the one part of the name that is not the caller's to drop -- see the BRIG_NAME
// check in Load. cmd/brig reads the same prefix back when it lists and resets.
const NamePrefix = "brig-"

// Config is everything a run needs, resolved once.
type Config struct {
	Profile profile.Profile
	Runtime runtime.Runtime

	// Relay, when set, runs the attached exec (ExecAttached, ShellAttached)
	// itself, in place of a child on brig's own terminal. wrap only passes it
	// on to the runtime and knows nothing about what it does.
	Relay func(argv, env []string) (int, error)

	// RawName is the session name as typed; Slug is its path-safe form. The
	// raw name reaches the agent as its display name, so what you typed is
	// what you see; only the paths use the slug.
	RawName string
	Slug    string

	Workspace string
	// EphemeralHome is set when brig chose Workspace because the run named
	// none. `brig rm` deletes such a home with the sandbox.
	EphemeralHome bool
	// RemovedHome is the home Remove deleted, or "" when it kept one.
	RemovedHome string
	// HomeErr is why Remove could not delete an ephemeral home, or nil.
	HomeErr error
	// legacyHome is the ~/brig directory an older release would have used for
	// this session, or "" when there is none. See ephemeralNotice.
	legacyHome string
	// homeRemembered is set when Workspace came from the session index. An
	// ephemeral home that was not remembered belongs to no session yet. See
	// reapOrphanHome.
	homeRemembered bool
	// homeGiven is set when the run named Workspace with --home or
	// BRIG_WORKSPACE. See reapOrphanHome.
	homeGiven bool
	VMName    string
	// HostConfig are host directories seeded into the workspace, empty unless
	// the run opted in. See hostProjections.
	HostConfig []hostSeed
	Image      string
	Pull       string
	Mem        int
	CPUs       int

	// ReadyTimeout is how long to wait for the guest agent after the runtime
	// reports the sandbox running. The two are not the same moment: the VMM
	// process is up several seconds before the in-guest agent binds its
	// listener.
	ReadyTimeout time.Duration

	// Env is what the guest sees, with BRIG_FORWARD_ENV already applied. See
	// envOverride for what that override does and does not reach. The
	// requirement list it may read from stays on Profile: one list, one place.
	Env []profile.EnvBinding
	// OpenStore returns the secret store, and is called only when the profile
	// declares secrets -- opening it unconditionally would raise a keychain
	// prompt for runs that read nothing. Replaced in tests.
	OpenStore func() (creds.SecretReader, error)
	// MacOSVersion reports the host's macOS version like "14.5", or "" off
	// macOS. A field so a test can pin the version the hypervisor preflight
	// sees without running on the OS in question; Load sets it to the real
	// host reader. See preflightHypervisor.
	MacOSVersion func() string
	// envWarnings are what building Env decided to drop, held until BuildEnv
	// has somewhere to print them: Load has no writer yet.
	envWarnings []string
	// slugMigration is the notice for a session whose home has moved since it
	// was created, held until BuildEnv for the same reason. See
	// slugMigrationNotice.
	slugMigration []string
	// own prints the warnings when Err is not the process's stderr. See
	// notices.
	own Notices
	// secrets is what the store gave this run, kept so file delivery does not
	// read it twice -- and cleared the moment delivery is done, because a
	// plaintext refresh token has no business outliving its use.
	secrets creds.Resolution

	GitConfig       bool
	GitHosts        []string
	GitIdentity     bool
	GitUser         string
	GitUserFromHost bool
	GitName         string
	GitEmail        string

	TrustWorkspace bool

	// Verify is how strictly the guest image is checked before boot, and
	// VerifyPolicy is what counts as ours.
	Verify       verify.Mode
	VerifyPolicy verify.Policy
	// RuntimePolicy is who signs the Linux runtime bundle's releases, whose
	// record vouches for the kernel and initrd the bundle carries, and of any
	// other release whose complete signed record a named boot directory
	// keeps. A zero value is the bundle's own release workflow.
	RuntimePolicy verify.Policy
	// Network is the posture this run was resolved to, which is the one the
	// next boot gets. Held here so the envelope, the report and the spec
	// handed to the runtime cannot disagree about what a reader was told. A
	// sandbox already up can run with another; see networkLine.
	Network Network
	// askedNetwork is the posture before a policy narrowed it, which is what a
	// boot records: a sandbox isolated only by its policy goes back to shared
	// when the policy is detached, so the narrowing is never remembered as
	// though it had been asked for. networkSource is where askedNetwork came
	// from, and recordedNet is the posture recorded at the sandbox's last
	// boot, or recovered from a legacy sandbox's runtime. EnsureRunning and
	// the restart warning read all three. See rememberedNetwork,
	// postureChanged, networkChange and runningNet.
	askedNetwork  Network
	networkSource string
	recordedNet   Network
	// A legacy session has no posture record. Inspection recovers its actual
	// network without writing a record; if unavailable, only an explicit
	// choice authorizes recreating it. A confirmed absence is kept apart so a
	// sandbox that appears during Load cannot be silently joined as isolated.
	netRecovery   networkRecoveryState
	netInspectErr error
	// Explicitness controls permission to recreate an unknown sandbox, and
	// netFromProfile marks a posture the profile's network: chose. Keep both
	// independent of networkSource, whose wording is only diagnostic.
	netExplicit    bool
	netFromProfile bool
	netFallback    string
	// needMicroVM is set when the run requires a microVM, and checkBackend
	// refuses a run that would stand on less. See Options.Isolation.
	needMicroVM bool
	// isolationMode is IsolationProcess when this run asks hull for a process
	// sandbox, and empty for a microVM. isolationSetting is what chose
	// process, as a refusal and the ISOLATION row quote it, and
	// recordedIsolation is what the sandbox's boot record says it was
	// booted as: IsolationProcess, IsolationMicroVM, or empty when there is
	// no record. See resolveIsolation and isolationMismatch.
	isolationMode     string
	isolationSetting  string
	recordedIsolation string
	// isolationFromRecord is set when the process isolation came from the
	// boot record of a sandbox that was running when Load looked, which only
	// a join may take. A boot refuses it. See EnsureRunning.
	isolationFromRecord bool
	// bootRecordedAt is the BootedAt of the boot record this run wrote, and
	// zero until it wrote one; postureRecorded is set once it recorded the
	// network posture. A process boot torn down after a failure drops what
	// this run wrote, and nothing another run wrote. See teardownFailedBoot.
	bootRecordedAt  time.Time
	postureRecorded bool
	// workspaceOwned is set once this run gave the sudo user what was
	// root's in the workspace of a Linux process sandbox. See openWorkspace.
	workspaceOwned bool
	// routePorts are the host loopback ports a process sandbox on macOS is
	// allowed to reach: the broker's, once serveRoutes has registered the
	// run. hull fixes them into the sandbox's Seatbelt profile at boot.
	routePorts []int
	// recordedPorts are the loopback ports the sandbox's boot record says
	// its Seatbelt profile allows. See loopbackStale.
	recordedPorts []int
	// instanceTmp is hull's tmp of a process sandbox on macOS, on the host:
	// TMPDIR of every process in the sandbox, and the private directory
	// brig delivers into (see processfiles.go). Empty until the sandbox
	// exists.
	instanceTmp string
	// agentPin is the agent binary a process sandbox is booted to exec,
	// with its sha256, read just before the boot and kept in its boot
	// record. See checkAgentBinary.
	agentPin *BootAgentBinary
	// Publish is every guest port this sandbox offers on the host: what
	// --publish asked for on this line, and what the sandbox was already
	// publishing. PublishAsked is the first half alone.
	//
	// A publication belongs to the sandbox rather than to one run of it, so a
	// later `brig run` with no --publish keeps what is already published. The
	// envelope names all of them on every run, which is what keeps that from
	// being a hole nobody was told about.
	Publish      []runtime.Publication
	PublishAsked []runtime.Publication
	// Egress is the merged rule set of every policy bound to this run, and
	// Policies the names it came from. Empty Egress.Default means no policy
	// applies, which is every run before one is attached.
	//
	// Resolved with the posture above rather than at boot, because a policy
	// decides the posture: see the note there.
	Egress   policy.Egress
	Policies []string
	// BootDigest is the registry digest verifyDigest resolved and checked, set
	// only on a runtime that boots by digest. EnsureRunning hands it to the
	// runtime so the object that boots is the object that verified; empty means
	// boot the tag as given, which is every hull run and any path that could not
	// resolve a digest.
	BootDigest string
	// envelopeShown records that the execution envelope has been printed for
	// this run, so the VERIFY row's fact is not then repeated as a standalone
	// line. Set by PrintPreRunEnvelope, read by verifyImage.
	envelopeShown bool
	// verified is what actually checked out during this run's verification
	// step, in the order it was checked: "image", "boot assets". Empty when
	// nothing was positively verified -- BRIG_VERIFY=off, an image nobody
	// claimed to publish, a machine with no cosign -- each of which says so on
	// its own, at warning level, where it belongs.
	//
	// Collected rather than reported as it happens because the run says it in
	// one line for the whole step. See sayVerified.
	verified []string
	// bundleDigest is the registry digest whose signature verifyBootAssets
	// checked, and bundleRef the reference it resolved from. Empty unless the
	// signature verified. checkBootDigests compares the kernel and initrd on
	// disk with that bundle's files, so the bundle it names is the one that
	// verified (#234).
	bundleRef    string
	bundleDigest string
	// imageCheck is what the guest image check of this run found, nil when
	// none ran. The boot record reads it; see recordBoot.
	imageCheck *verify.Result
	// bundleRecord is the BRIG_BOOT_ASSETS directory when it holds a release's
	// record of its guest: the Linux runtime bundle's, or a complete signed
	// record on any runtime, as the macOS introspection package carries. The
	// record, not the boot bundle's signature, vouches for the files there, so
	// verifyBootAssets leaves the signature alone and checkBootDigests checks
	// the record instead.
	bundleRecord string
	AllowRefs    bool
	AllowDenied  bool
	// Cwd is the host directory the command was invoked from, and GuestCwd is
	// where that lands inside the guest.
	Cwd      string
	GuestCwd string

	// Project is the host directory this run was told to mount beside the
	// guest home, and GuestProject is where it lands in the guest. Both are
	// empty on a run that named none, which is what every path below reads to
	// tell the two shapes apart.
	//
	// A second mount rather than a redirection of the first, because the guest
	// home IS the agent's home: its dotfiles, its onboarding state, its
	// caches. Pointing that mount at a repository would put all of it in the
	// repository. So the home stays brig's own and the project arrives
	// alongside it, outside the home -- see GuestProject.
	//
	// Per run, not per session: the session's identity is its ref, which is
	// the agent and the label, which is the home. Two runs of one session on
	// two projects are the same session, so nothing here reaches the sandbox
	// name or the slug. See mountProject and sessionEntry.
	Project      string
	GuestProject string

	// ProjectReal is the project with every link resolved. It is what the
	// PROJECT row prints. Project is what the runtime is handed, and
	// mountProject says why the two reach the same directory.
	ProjectReal string
	// projectRefused is why the project this session remembers was not
	// mounted: a link on the way to it. Load records it and EnsureRunning
	// returns it, so a verb that never boots or joins the sandbox can still
	// reach the session.
	projectRefused error
	// processRefused is why this run cannot be a process sandbox: what a
	// host process cannot be given, or a project hull on Linux cannot
	// mount. Load records it and sessionRefusal returns it, so stop, rm,
	// info and logs still reach a sandbox that BRIG_ISOLATION=process or a
	// profile's isolation: process would otherwise lock out.
	// execHostChecked and execHostRefused are the check of process.execHost
	// on Linux, which sessionRefusal alone asks, once. See
	// linuxExecHostRefusal.
	// processFilesRefused is the same for a files: binding a process sandbox
	// could only write to the workspace. See processFileRefusal.
	processRefused      error
	execHostChecked     bool
	execHostRefused     error
	processFilesRefused error
	// routes are the routes of the policies bound to this run, expanded and
	// merged, and routePolicy names the policy that declares each. routesErr
	// is why they could not be merged. See routes.go.
	routes      []v1alpha1.Route
	routePolicy map[string]string
	routesErr   error
	// routeSkipped are the secrets the routes inject and the MCP servers'
	// credentials name, which stay on the host whether or not the profile
	// would have delivered them.
	routeSkipped []string
	// unreadSecrets are the secrets in routeSkipped that a credential source
	// replaces. They are withheld from the guest and never read, so the
	// store need not hold them. See sourceReplacedSecrets.
	unreadSecrets []string
	// routeDecls are the profile's secret declarations before the routed
	// ones were dropped, for the command a refusal of a missing one names.
	routeDecls []profile.SecretDecl
	// broker serves this run's routes. nil is brig-broker; a test sets its
	// own.
	broker routeServer
	// routeVars are what serveRoutes got for this exec: the variables that
	// point the guest at its routes.
	routeVars []runtime.Var
	// brigCA is the brig CA certificate the broker handed serveRoutes for a
	// guest that reaches brig.internal, in PEM, or "". It is checked to be
	// one certificate and no key. See briginternal.go.
	brigCA string
	// routeSetup is the sandbox setup the route modes besides endpoint asked
	// serveRoutes for, which the boot hands the runtime. See routemode.go.
	routeSetup []runtime.Setup
	// services are the guest service kinds this run serves at brig.internal,
	// from Options.services. A run with one reaches the broker there whatever
	// its routes. See brigInternal.
	services []string
	// mcpEntries are the MCP servers the services add to the guest's MCP
	// configuration. See mcpconfig.go.
	mcpEntries []MCPEntry
	// mcp are the MCP servers of the policies bound to this run, expanded,
	// with the policy that declares each, and mcpErr is why they could not
	// be merged. mcpVars are what serveMCP got for this exec: the MCP token
	// and what goes with it. See mcp.go.
	mcp     []policy.MCPEntry
	mcpErr  error
	mcpVars []runtime.Var
	// mcpSources are the credential sources of preset servers in mcp, by
	// name. A server with none reads its credential.secretRef. mcpPrepare
	// is the build's step before the boot. See MCPCredential.
	mcpSources map[string]MCPCredentialSource
	mcpPrepare func(context.Context) error
	// refusedProject is the remembered project projectRefused is about. See
	// KeptProject.
	refusedProject string

	// identity is the session's own name when it is not its profile's. See
	// Identity and sessionRef.
	identity *Identity
	// target is the Brigfile target this run was resolved from, or nil. Only
	// the plan reads it.
	target *Target
	// origins says where Image, Mem, CPUs and Network came from.
	origins Origins
	// policyOrigins says where each policy in Policies came from, at the same
	// index, when the caller resolved them. routeOrigin is the same for each
	// route, by route name. Both are nil when Load read the policy directory.
	policyOrigins []string
	routeOrigin   map[string]string
	// policyDocs are the policy documents bound to this run, for the
	// configuration digest.
	policyDocs []policy.Policy
	// policySourced is set when the build has a PolicySource. The policies of
	// such a run are bound when it starts, not part of the configuration the
	// sandbox was booted from, so ConfigDigest leaves them out.
	policySourced bool
	// bootedHook is the build's Booted, nil when it set none.
	bootedHook func(BootedRun)
	// admitted is the digest of the approval the gate admitted this run of a
	// target under, or "". See Admit.
	admitted string

	// NoTerminal declares that this run has no terminal to put a question to,
	// whatever this process's own stdin happens to be. brigd sets it: started
	// from a shell its stdin is a terminal, but it is the daemon's terminal and
	// not the client's, so a question asked there is asked of nobody while the
	// caller waits for an answer that cannot arrive. See confirm.
	NoTerminal bool

	// NoSpinner keeps the progress line off the terminal. The CLI sets it for
	// --json, whose caller is a program. See spinner.
	NoSpinner bool
	// spin is the run's spinner, made the first time a phase asks for it.
	spin *spinner

	Out io.Writer
	Err io.Writer

	// Progress is where the run narrates what it is doing -- the line that says
	// a boot has started, and nothing that anybody has to act on.
	//
	// Separate from Err because a caller that collects what a run said and
	// hands it to somebody else has to be able to tell the two apart. brigd is
	// that caller: it returns Err to the client as the request's warnings, and
	// with the narration in there a boot that went perfectly came back carrying
	// "starting sandbox ..." as a warning about itself. On a terminal the
	// distinction does not arise, both being lines on the same stderr, which is
	// why it went unnoticed for as long as the CLI was the only caller.
	Progress io.Writer

	// Verbosity decides how much of the above is written. See the type: Err
	// carries warnings and goes quiet only under -q, and Progress carries
	// narration and stays empty until --verbose asks for it. Out is not
	// levelled -- it is the report `brig info` was asked for by name.
	Verbosity Verbosity

	env Env
}

// IsolationMicroVM is the one boundary a run can require: a kernel of its own,
// which is what the ISOLATION row calls a microVM. It is the only requirement
// because it is the only one with something to enforce. A shim brig knows
// shares the host kernel is already refused without being asked, so a
// requirement that allowed one would accept the flag and then refuse the thing
// it meant (#30).
const IsolationMicroVM = runtime.IsolationModeMicroVM

// IsolationProcess asks hull for a process sandbox: a host process under
// Seatbelt on macOS, or runc on Linux, which shares the host kernel. It is
// not a requirement but a choice of the weaker boundary, made by name.
const IsolationProcess = runtime.IsolationModeProcess

// Options are the per-invocation overrides a command line can supply. Each
// one outranks the corresponding setting, which outranks the profile.
type Options struct {
	Name      string // session name, as typed
	Image     string
	Workspace string
	// Project is the directory named as run's positional argument, to be
	// mounted beside the guest home. Relative is fine: it is resolved against
	// the directory the command was invoked from, because `brig run claude .`
	// is the line the positional exists for.
	Project string
	// NoProject asks for this run to have no project at all, and is the only
	// way to say so once a project is remembered: a positional names a
	// directory, and no directory names absence. Without it a session handed a
	// project keeps it for the rest of its life, since every later flagless
	// verb inherits it.
	NoProject bool
	Mem       int
	CPUs      int
	// Skills opts in to projecting the host's own agent config (skills,
	// plugins) read-only into the guest. Off unless asked for: it is the
	// user's real config, and handing it to a sandbox should be a decision.
	Skills bool
	// Network is the posture asked for on the command line, and beats both the
	// setting and the profile. Empty means nothing was asked for.
	Network string
	// Isolation is --isolation on the command line: IsolationMicroVM,
	// IsolationProcess, or empty.
	//
	// IsolationMicroVM is a requirement, and the command line is its only
	// source on purpose. A variable could be set in a shell profile and lift
	// the requirement for a run that wrote it down, and the requirement exists
	// so that nothing a run inherits can weaken it.
	//
	// IsolationProcess is a weaker boundary chosen by name: the sandbox is a
	// host process sharing the host kernel. It may also come from
	// BRIG_ISOLATION=process, the profile's isolation: process, or the boot
	// record of the sandbox the run joins, and the flag wins over all three.
	// See resolveIsolation. Load refuses a value it does not know, since a
	// typo read as no requirement would boot the sandbox the requirement was
	// written to stop.
	Isolation string
	// Publish are the --publish values on the command line, unparsed. Each opens
	// a guest port on the host; see runtime.ParsePublication for the grammar.
	Publish []string
	// Verbosity is how much this invocation was asked to say: --verbose and
	// -q, which are read left of the verb. The zero value is the default
	// level, so a caller with no opinion -- brigd, and every test that builds
	// Options by hand -- gets what a person reads.
	Verbosity Verbosity
	// Policies, when set, are the policies of this run, and Load reads no
	// policy directory. See PolicySet.
	Policies *PolicySet
	// PolicySource, when set, is asked for the policies of this run before
	// Load resolves any. See PolicySource.
	PolicySource PolicySource
	// MCPCredential, when set, is asked for the credential sources of the
	// run's preset MCP servers. A build without it refuses a preset server
	// that names no credential. See MCPCredential.
	MCPCredential MCPCredential
	// Booted, when set, is called once for each boot this run makes, as soon
	// as the runtime has started the sandbox and before brig waits for the
	// guest to answer: a guest that never answers is still a sandbox that
	// runs. It is not called for a sandbox the run found up, nor for a run
	// refused or failed before the boot. It must not fail the run, and is
	// given the record even when brig could not write it. See BootedRun.
	Booted func(BootedRun)
	// Identity, when set, names the sandbox, the home, the index entry and
	// the settings prefix in place of the profile's name. BRIG_NAME and
	// BRIG_WORKSPACE do not apply to it, and Workspace must be empty. See
	// Identity.
	Identity *Identity
	// Target is the Brigfile target the run was resolved from, for the plan.
	Target *Target
	// services are the guest service kinds this run serves at brig.internal.
	// A feature adds its kind from its own option, before Load narrows the
	// network; MCP servers add theirs from the bound policies, and a test
	// sets them here.
	services []string
}

// resolveIsolation decides the isolation of a run: the mode asked of hull,
// what chose it, and whether the run requires a microVM.
//
// The flag wins: --isolation microvm sets the requirement and asks for no
// process, over a profile or a variable that says process, and --isolation
// process chooses it. Then BRIG_ISOLATION, which takes process alone: the
// requirement is the command line's, so a variable that says microvm is an
// error rather than a requirement nothing set. Then the profile's
// isolation:, then recorded, the isolation a running sandbox was booted
// with, so a line that names none joins it as what it is. Load passes it only
// for a sandbox the runtime reports running: a boot never takes its isolation
// from a record. A caller that has no sandbox in hand, such as brig policy
// check, passes "".
//
// mode is IsolationProcess or empty, and setting is empty unless mode is. A
// process the record chose has settingFromRecord as its setting, which Load
// names the sandbox in.
func resolveIsolation(flag string, env Env, t profile.Profile, recorded string) (
	mode, setting string, needMicroVM bool, err error) {
	switch flag {
	case IsolationMicroVM:
		return "", "", true, nil
	case IsolationProcess:
		return IsolationProcess, "--isolation process", false, nil
	case "":
	default:
		return "", "", false, fmt.Errorf("unknown isolation %q: the only requirement brig can enforce is %s, "+
			"and the only boundary a run can choose instead is %s", flag, IsolationMicroVM, IsolationProcess)
	}
	if v, ok := env.Get("ISOLATION"); ok && v != "" {
		if v != IsolationProcess {
			return "", "", false, fmt.Errorf("unknown isolation %q in %s: the only value is %s. The microvm "+
				"requirement is set on the command line alone (--isolation microvm)", v,
				env.SettingName("ISOLATION"), IsolationProcess)
		}
		return IsolationProcess, env.SettingName("ISOLATION") + "=" + IsolationProcess, false, nil
	}
	if t.Isolation == profile.IsolationProcess {
		return IsolationProcess, "isolation: process in profile " + t.Name, false, nil
	}
	if recorded == IsolationProcess {
		return IsolationProcess, settingFromRecord, false, nil
	}
	return "", "", false, nil
}

// settingFromRecord is the setting of a process isolation the sandbox's boot
// record chose.
const settingFromRecord = "the isolation the sandbox was booted with"

// orIsolation is the isolation a boot record names, with the microVM a
// record without one stands for.
func orIsolation(recorded string) string {
	if recorded == "" {
		return IsolationMicroVM
	}
	return recorded
}

// processIsolation reports whether this run asks hull for a process sandbox.
func (c *Config) processIsolation() bool { return c.isolationMode == IsolationProcess }

// macProcess reports whether this run is a process sandbox on macOS, under
// Seatbelt. Any runtime that is not hull on Linux counts, so a test's fake
// runtime stands for the macOS hull.
func (c *Config) macProcess() bool {
	return c.processIsolation() && !processOnLinux(c.Runtime)
}

// macExecHost reports whether this run is a process sandbox on macOS that
// names process.execHost. hull is handed that binary and no image, so the
// run boots, checks and pulls no image.
func (c *Config) macExecHost() bool { return c.macProcess() && c.execHost() != "" }

// processCaps is what this run's runtime says its process sandbox does, and
// nothing for a runtime that says nothing.
func (c *Config) processCaps() runtime.ProcessCaps { return runtime.ProcessCapabilities(c.Runtime) }

// macProxy reports whether this run is a process sandbox on macOS whose hull
// joins it to a gateway of its own as a proxy member (run.processProxy).
// Every site that treats a macOS process sandbox as having no network asks
// this first, so a hull without the proxy keeps that behaviour.
func (c *Config) macProxy() bool { return c.macProcess() && c.processCaps().Proxy }

// processOnLinux reports whether rt is hull on Linux, which is where a
// process sandbox runs under runc rather than Seatbelt. A var so a test on
// macOS can stand a fake runtime in for the Linux hull, which brig marks as
// one only on a Linux host.
var processOnLinux = runtime.IsLinuxHull

// linuxProcess reports whether this run is a process sandbox on hull on
// Linux, under runc.
func (c *Config) linuxProcess() bool {
	return c.processIsolation() && processOnLinux(c.Runtime)
}

// guestHome is where the guest sees the workspace, which is the agent's
// HOME: the profile's guestHome, where the workspace is mounted, and on a
// process sandbox on macOS the workspace's own path, since hull mounts a
// volume at its own path there. brig hands HOME to every process it starts.
func (c *Config) guestHome() string {
	if c.macProcess() {
		return c.Workspace
	}
	return c.Profile.GuestHome
}

// AgentBinary is the binary brig execs as the agent: the profile's
// process.execHost on a process sandbox that names one, and the profile's
// binary otherwise. On macOS that is the host path as written, which the
// sandbox runs with no image. On Linux it is where the sandbox sees the
// binary: the image runs, with the binary bound by hull, or the directory
// that holds it shared, read-only at its real path (see linuxExecHostPath).
func (c *Config) AgentBinary() string {
	bin := c.execHost()
	switch {
	case bin == "":
		return c.Profile.Binary
	case c.linuxProcess():
		return c.linuxExecHostPath()
	}
	return bin
}

// linuxExecHostPath is process.execHost as a process sandbox on Linux sees
// it: the binary's real path. A hull whose --idle takes --exec-host binds the
// binary there, or process.execHostDir at its real path. An older hull
// shares D read-only at D's real path, where D is process.execHostDir or the
// directory of the binary's real path (the runtime's execHostShare). Either
// directory holds the binary's real path, which the check before the boot
// makes sure of. So a process.execHost that is a link runs as hull's
// --exec-host runs one, by its target. resolvedPath resolves as the runtime
// does, the links of the longest existing prefix.
func (c *Config) linuxExecHostPath() string {
	return resolvedPath(filepath.Clean(c.execHost()))
}

// agentPinPath is the host file the boot pins for process.execHost and
// every exec checks, or "" for a run without one. On Linux it is the binary's
// real path, the file the sandbox execs, so a link moved to another file
// since the boot reads as another binary rather than as the pinned one. On
// macOS it is the path as the profile names it, which the sandbox execs.
func (c *Config) agentPinPath() string {
	if c.execHost() != "" && c.linuxProcess() {
		return c.linuxExecHostPath()
	}
	return c.execHost()
}

// IsolationMismatchError refuses a run that would join a running sandbox
// booted with another isolation than the one the run resolved. brig does not
// restart a running sandbox to change its isolation: the restart would cut
// every other session using it. The exit code is 7, the class for a run path
// that cannot give what the run asks for.
type IsolationMismatchError struct {
	// Sandbox is the running sandbox, and Running and Asked are the
	// isolation it was booted with and the one this run resolved, each
	// IsolationProcess or IsolationMicroVM.
	Sandbox, Running, Asked string
	// Setting is what chose Asked, or "" for the default microVM.
	Setting string
	// Stop is the brig stop line of the sandbox.
	Stop string
}

func (e *IsolationMismatchError) Error() string {
	asked := "a " + isolationWord(e.Asked)
	if e.Setting != "" {
		asked += " (" + e.Setting + ")"
	}
	return fmt.Sprintf("sandbox %s is running as a %s, and this run asks for %s; brig does not restart a "+
		"running sandbox to change its isolation, since that would cut every session using it. Stop it "+
		"first with `%s`, and this run then boots it as a %s", e.Sandbox, isolationWord(e.Running), asked,
		e.Stop, isolationWord(e.Asked))
}

// isolationMismatch refuses a run that would join a running sandbox booted
// with another isolation, or returns nil. The sandbox's isolation is its
// boot record's; one with no record is asked of hull, the one runtime that
// runs both, and a runtime that cannot say leaves the run to the other
// checks. A sandbox that is not running is booted fresh with the isolation
// this run resolved, so nothing is refused for it.
func (c *Config) isolationMismatch() error {
	if c.Runtime == nil {
		return nil
	}
	asked := orIsolation(c.isolationMode)
	running := c.recordedIsolation
	if running != "" && sameIsolation(running, asked) {
		return nil
	}
	var reader runtime.SandboxIsolator
	if running == "" {
		r, ok := c.Runtime.(runtime.SandboxIsolator)
		if !ok || c.Runtime.Kind() != "hull" {
			return nil
		}
		reader = r
	}
	if up, err := c.Runtime.Running(c.VMName); err != nil || !up {
		return nil
	}
	if reader != nil {
		got, err := reader.SandboxIsolation(c.VMName)
		if err != nil {
			return nil
		}
		switch got.Boundary {
		case runtime.BoundaryProcess:
			running = IsolationProcess
		case runtime.BoundaryVM:
			running = IsolationMicroVM
		default:
			return nil
		}
		if sameIsolation(running, asked) {
			return nil
		}
	}
	return c.mismatchError(running)
}

// mismatchError is the refusal of a join to a sandbox running as running.
func (c *Config) mismatchError(running string) error {
	asked := orIsolation(c.isolationMode)
	setting := c.isolationSetting
	if asked == IsolationMicroVM && c.needMicroVM {
		setting = "--isolation microvm"
	}
	return &IsolationMismatchError{Sandbox: c.VMName, Running: running, Asked: asked, Setting: setting,
		Stop: c.stopCommand()}
}

// sameIsolation reports whether two isolation modes name the same boundary,
// reading anything that is not a process as a microVM.
func sameIsolation(a, b string) bool {
	return (a == IsolationProcess) == (b == IsolationProcess)
}

// loopbackStale says why a running process sandbox on macOS must be booted
// again for the loopback ports this run hands its agent, or "" when it need
// not. hull fixes the ports into the Seatbelt profile at boot, so a route on
// a port the boot did not allow answers connection refused for ever. Read
// after serveRoutes, which is what settles routePorts. A sandbox with no
// boot record is not restarted for it: brig does not know what it was booted
// with, and a join must not cost a boot.
func (c *Config) loopbackStale() string {
	if !c.macProcess() || c.recordedIsolation != IsolationProcess {
		return ""
	}
	for _, p := range c.routePorts {
		if !slices.Contains(c.recordedPorts, p) {
			return fmt.Sprintf("the sandbox %s was booted without loopback port %d, which this run's routes use",
				c.VMName, p)
		}
	}
	return ""
}

// isolationWord is an isolation mode as a sentence names it.
func isolationWord(mode string) string {
	if mode == IsolationProcess {
		return "process sandbox"
	}
	return "microVM"
}

// localPolicies reports whether the run would bind a policy of its own: one
// the caller resolved, or one named by the profile or an attachment. It reads
// names only, so a source that replaces them is not held up by a document that
// would not have parsed.
func localPolicies(t profile.Profile, slug string, given *PolicySet) bool {
	if given != nil {
		return len(given.Docs) > 0
	}
	names, _ := policy.EffectivePolicies(t, slug, policy.Dir())
	return len(names) > 0
}

// hostKept is what the run's own policies keep off the guest: the secrets
// their routes inject and their MCP servers' credentials name, and whether a
// route of theirs reaches GitHub, which keeps GH_TOKEN and GITHUB_TOKEN on
// the host whatever secret they name (see withoutGitHubToken).
type hostKept struct {
	secrets map[string]string
	github  string
}

// localBrokered is what the run's own policies keep off the guest, read
// from the policies as written. given is the set a caller resolved itself,
// or nil to read the profile's and the attachments' from the policy
// directory. A bound policy that does not load refuses the run, as it does
// without a supplied set: its secrets are not known, so none could be kept
// back.
func localBrokered(t profile.Profile, slug string, given *PolicySet) (hostKept, error) {
	var docs []policy.Policy
	if given != nil {
		docs = given.Docs
	} else {
		var err error
		if docs, _, err = policy.ResolvePolicies(t, slug, policy.Dir()); err != nil {
			return hostKept{}, fmt.Errorf("a policy bound to this run does not load, so brig cannot tell which "+
				"secrets it keeps on the host, and the run did not start: %w", err)
		}
	}
	kept := hostKept{secrets: map[string]string{}}
	for _, p := range docs {
		for _, r := range p.Spec.Routes {
			for _, name := range routeSecretNames(r) {
				kept.secrets[name] = r.Name
			}
		}
		for _, m := range p.Spec.MCP {
			if m.Credential != nil && m.Credential.SecretRef.Name != "" {
				kept.secrets[m.Credential.SecretRef.Name] = m.Name
			}
		}
	}
	routes, _, err := routesOf(docs)
	if err != nil {
		return hostKept{}, fmt.Errorf("the routes of the policies bound to this run do not resolve, so brig cannot "+
			"tell which secrets they keep on the host, and the run did not start: %w", err)
	}
	api, git := githubRoutes(routes)
	kept.github = firstNonEmpty(git, api)
	return kept, nil
}

// Load resolves the configuration for one invocation.
func Load(t profile.Profile, o Options, rt runtime.Runtime) (*Config, error) {
	envAgent := t.Name
	if o.Identity != nil {
		envAgent = o.Identity.EnvAgent
	}
	env := NewEnv(envAgent, os.LookupEnv)

	if o.Isolation != "" && o.Isolation != IsolationMicroVM && o.Isolation != IsolationProcess {
		return nil, fmt.Errorf("unknown isolation %q: the only requirement brig can enforce is %s, and the "+
			"only boundary a run can choose instead is %s", o.Isolation, IsolationMicroVM, IsolationProcess)
	}

	// BRIG_CREDENTIALS_CMD is gone, and a run that still sets it fails here
	// rather than proceeding. The variable named a command brig ran on every
	// boot to read the host credential, so a run that ignored it would boot a
	// sandbox with no login and no explanation -- the failure would surface
	// inside the guest, as a prompt to authenticate, which is the last place
	// anyone would connect back to a setting on the host.
	//
	// The replacement is two steps, and naming only the second sends the reader
	// into an error: --from-command fills one secret so it needs a name, and a
	// profile that leaned on this variable has no secrets: list for that name
	// to be in. Say both, in order.
	if cmd, ok := env.Get("CREDENTIALS_CMD"); ok && cmd != "" {
		// A target's profile name is the repository's word, so the advice
		// would name a profile of yours that is not the one this run reads.
		if o.Identity != nil {
			return nil, fmt.Errorf("BRIG_CREDENTIALS_CMD has been removed. Name the credential " +
				"under secrets: in the profile, then store it once with brig secret create")
		}
		return nil, fmt.Errorf("BRIG_CREDENTIALS_CMD has been removed. Declare the "+
			"credential under secrets: in %s, then store it once: brig secret import "+
			"%s <name> --from-command '<command>'", t.Name, t.Name)
	}

	rawName := o.Name

	slug := ""
	if rawName != "" {
		var err error
		if slug, err = session.Resolve(t.Name, rawName); err != nil {
			return nil, err
		}
	}

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("cannot determine the current directory: %w", err)
	}

	if o.Identity != nil && o.Workspace != "" {
		return nil, errors.New("a Brigfile target's guest home is brig's own; it takes no --home")
	}
	// Before anything reads the state directory for this session: a project
	// that holds it, or lies inside it, could have written what is read.
	if o.Identity != nil && o.Target != nil && o.Target.Root != "" {
		if err := CheckProjectState(o.Target.Root); err != nil {
			return nil, err
		}
	}
	// The key every lookup in the session index uses below. A target's is
	// its own, never one built from the profile name the repository chose.
	key := sessionKey(t.Name, slug)
	if o.Identity != nil {
		key = o.Identity.Key
	}

	// The sandbox name is settled first because the entry read back below is
	// only good for the sandbox it was recorded against. See index.go.
	vmName := env.String("NAME", NamePrefix+t.Name)
	// A target's sandbox name is part of its identity, so BRIG_NAME does not
	// replace it. The slug is already in it.
	if o.Identity != nil {
		vmName = o.Identity.Sandbox
	}
	// BRIG_NAME replaces the whole sandbox name, and brig finds its own
	// sandboxes by the brig- prefix: ls lists what carries it and reset removes
	// what carries it. A name set through BRIG_NAME without the prefix boots and
	// runs fine and is then invisible to both -- a sandbox brig started that it
	// can no longer see or clean up. Refuse it at creation and say what it must
	// carry, rather than track brig's own sandboxes through some second channel:
	// the runtime hands back only the name `ps` prints, so the prefix is the one
	// mark that survives a stop, a reboot and a brig that has forgotten it ever
	// ran. See sandboxPrefix in cmd/brig, which reads the same mark back.
	if !strings.HasPrefix(vmName, NamePrefix) {
		return nil, fmt.Errorf("BRIG_NAME is %q, but a brig sandbox name must begin with %q so that "+
			"`brig ls` and `brig rm --all` can find it; use %q instead", vmName, NamePrefix, NamePrefix+vmName)
	}
	// The sandboxes of Brigfile targets start with brig--, and no profile
	// name starts with a dash. A BRIG_NAME that took that prefix could name
	// the sandbox and the home of a repository's target.
	if o.Identity == nil && strings.HasPrefix(vmName, projectPrefix) {
		return nil, fmt.Errorf("%s is %q, but a name that begins with %q belongs to a Brigfile target",
			env.SettingName("NAME"), vmName, projectPrefix)
	}
	// Kept before the suffix goes on, for the migration notice below: it has
	// to name the sandbox an older release derived from this same profile.
	vmBase := vmName
	if slug != "" && o.Identity == nil {
		vmName += "-" + slug
	}

	// Whether this invocation named a directory at all, tracked apart from the
	// value: the default is a directory too, and telling a chosen one from a
	// derived one is what lets the remembered path beat the second and not the
	// first.
	base, given := "", false
	if v, ok := env.Get("WORKSPACE"); ok && v != "" && o.Identity == nil {
		base, given = v, true
	}
	if o.Workspace != "" {
		base, given = o.Workspace, true
	}
	var workspace string
	if given {
		// Made absolute whichever of the two supplied it. A relative
		// --workspace was already resolved here and a relative BRIG_WORKSPACE
		// was not, which meant one exported variable named a different host
		// directory from every directory you ran brig in: same sandbox name,
		// same profile, and a workspace that moved with your shell. The
		// sandbox's home is a host path, so it is resolved once, here, against
		// the directory the command was actually invoked from.
		abs, err := filepath.Abs(base)
		if err != nil {
			return nil, err
		}
		base = abs
		// A named session suffixes the slug onto whatever the base already
		// is, so an exported BRIG_WORKSPACE keeps working alongside --name
		// instead of fighting it. An unnamed run adds nothing.
		workspace = base
		if slug != "" {
			workspace += "-" + slug
		}
	} else {
		// Named after the sandbox, which already carries the slug, so two
		// sandboxes never share a home brig will delete with one of them.
		if workspace, err = defaultWorkspace(vmName); err != nil {
			return nil, err
		}
	}
	// Nothing on this invocation named a directory, so the one the sandbox was
	// started with beats the default just computed. Without this, a session
	// created with --workspace matches its own default on no later command, and
	// every flagless verb takes that for a stale share and restarts it -- see
	// index.go. The suffix is not reapplied: what was recorded is the workspace
	// as it was finally resolved, slug and all.
	//
	// Looked up by ref, which is the profile as it resolved and the slug, so
	// the entry a run under one spelling of the profile wrote is the entry a
	// run under its alias reads. Both halves of the key are in hand here.
	//
	// A home brig chose goes with the sandbox on `brig rm`. A home the run
	// named never does, wherever it is. A remembered home keeps what was
	// recorded with it, so a session an older release started under ~/brig
	// keeps its home.
	ephemeral := !given
	remembered := false
	if !given {
		if home, eph := rememberedWorkspace(key, vmName); home != "" {
			workspace, ephemeral, remembered = home, eph, true
		}
	}
	// The directory an older release would have given this session, when it is
	// still there. A sandbox that release booted on it keeps it: resolving the
	// new default would read as a stale share and restart the sandbox onto an
	// empty home. Otherwise the first run on a new ephemeral home names it, so
	// work kept there is not taken for lost. See ephemeralNotice.
	//
	// A target has no such directory: no older release ran one, and the path
	// is built from the profile name, which is the repository's to choose.
	legacyHome := ""
	if !given && !remembered && o.Identity == nil {
		dir := legacyDefaultWorkspace(t, slug)
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			if exists, err := sandboxExists(rt, vmName); err == nil && exists {
				workspace, ephemeral = dir, false
			} else {
				legacyHome = dir
			}
		}
	}

	bindings, envWarnings := envOverride(t.Env, env.Fields("FORWARD_ENV", nil))

	// The security switches are read strictly: an unrecognised value on any of
	// them refuses the run rather than being guessed either way. strict marks
	// them at the call site so it is clear which knobs fail open (env.Bool) and
	// which fail closed (env.StrictBool). The first refusal wins; nothing built
	// below is used until strictErr is checked, so reading the rest is harmless.
	var strictErr error
	strict := func(key string, fallback bool) bool {
		b, err := env.StrictBool(key, fallback)
		if err != nil && strictErr == nil {
			strictErr = err
		}
		return b
	}

	verifyMode, err := verify.ParseModeStrict(env.String("VERIFY", ""))
	if err != nil && strictErr == nil {
		strictErr = err
	}

	// The isolation, before the posture, which reads it: a process sandbox
	// has no hypervisor, so the shared default of vz and qemu is not its own.
	// What this line asks for, else, for a line that joins a running
	// sandbox, what that sandbox was booted with, so a line that names none
	// joins a process sandbox as one rather than restarting it. The record
	// chooses nothing for a boot: a sandbox that is stopped or gone boots
	// fresh, as a microVM unless this line names a process.
	recordedIsolation := ""
	var recordedPorts []int
	if rec, ok := BootRecords()[vmName]; ok {
		recordedIsolation = orIsolation(rec.Isolation)
		recordedPorts = rec.LoopbackPorts
	}
	joinsRecorded := ""
	if recordedIsolation == IsolationProcess && rt != nil {
		if up, err := rt.Running(vmName); err == nil && up {
			joinsRecorded = recordedIsolation
		}
	}
	isolationMode, isolationSetting, needMicroVM, err := resolveIsolation(o.Isolation, env, t, joinsRecorded)
	if err != nil && strictErr == nil {
		strictErr = err
	}
	fromRecord := isolationSetting == settingFromRecord
	if fromRecord {
		isolationSetting = "the isolation sandbox " + vmName + " was booted with"
	}

	// Flag beats setting beats profile, the order every other setting follows.
	// Resolved once here so the envelope row and the spec cannot disagree. The
	// source travels with the value so a refusal names what was actually typed.
	//
	// The posture the sandbox was started with sits between the setting and
	// the profile, the same two-step the home and the project follow. A verb
	// that names no posture is not asking for a different one: `brig sh` on a
	// sandbox started with --network isolated resolved shared, read the running
	// sandbox as stale and restarted it onto the shared network (#340). The
	// profile's network: is a default for a new sandbox, not a request to move
	// one, so it only applies when nothing was recorded or recovered from the
	// runtime of a session an older release started.
	// Where each value came from when no flag or setting chose it: the
	// profile, or for a target, its overrides or its profile by name.
	baseFrom := Origins{Image: "profile", Mem: "profile", CPUs: "profile", Network: "profile"}
	if o.Target != nil {
		baseFrom = o.Target.Base
	}
	netValue, netSource := o.Network, "--network"
	netOrigin := "flag"
	if netValue == "" {
		netValue, netSource = env.String("NETWORK", ""), env.SettingName("NETWORK")
		netOrigin = "env " + netSource
	}
	netExplicit := netValue != ""
	recordedNet, knownSandbox, err := rememberedNetwork(key, vmName)
	if err != nil && strictErr == nil {
		strictErr = err
	}
	// A posture recorded under the other isolation belongs to that boundary,
	// not to this run's: a microVM's shared default would refuse a process
	// run, and a process sandbox's isolated on macOS means a gateway reached
	// through its proxy alone, or on a hull without the proxy no network at
	// all. Such a run resolves its posture as a fresh one does. A sandbox
	// with no boot record counts as a microVM, which every sandbox before
	// process isolation was. A running sandbox of the other isolation is
	// refused before the posture matters; see isolationMismatch.
	ownPosture := sameIsolation(isolationMode, orIsolation(recordedIsolation))
	if !ownPosture && recordedNet != NetOffline {
		// Offline means no network under either boundary, so it carries
		// across; dropping it would widen what the sandbox was started with.
		recordedNet = ""
	}
	netRecovery := networkNoRecovery
	var netInspectErr error
	if ownPosture && strictErr == nil && recordedNet == "" && !knownSandbox {
		// The session index is bookkeeping, not an inventory. A runtime can
		// still own this name after the entry is lost or changes profile.
		if exister, ok := rt.(runtime.Exister); ok {
			knownSandbox, netInspectErr = exister.Exists(vmName)
			if netInspectErr != nil {
				netRecovery = networkUnknown
			} else if !knownSandbox {
				netRecovery = networkAbsent
			}
		}
	}
	if ownPosture && strictErr == nil && recordedNet == "" && knownSandbox && netInspectErr == nil {
		// The old default was shared, but an old run could deliberately ask
		// for isolated or offline. Only the runtime can distinguish them.
		netRecovery = networkUnknown
		if inspector, ok := rt.(runtime.NetworkInspector); ok {
			word, inspectErr := inspector.SandboxNetwork(vmName)
			switch {
			case inspectErr != nil:
				netInspectErr = inspectErr
			case word == "":
				netRecovery = networkAbsent
			default:
				recordedNet, netInspectErr = networkFromRuntime(word)
				if netInspectErr == nil {
					netRecovery = networkRecovered
				}
			}
		}
	}
	if netValue == "" && recordedNet != "" {
		netValue, netSource = string(recordedNet), "the posture this sandbox was started with"
		netOrigin = netSource
	}
	netFromProfile := false
	if netValue == "" && t.Network != "" {
		netValue, netSource, netFromProfile = t.Network, "the profile's network:", true
		netOrigin = baseFrom.Network
	}
	netFallback := ""
	if netValue == "" {
		netSource = "the default network posture"
		netOrigin = "default"
		if isolationMode != IsolationProcess {
			netFallback = sharedNetworkBackend(rt, resolveHypervisor(rt, env.String("HYPERVISOR", t.Hypervisor), t.IsGUI()))
		}
		if netFallback != "" {
			netValue, netSource = string(NetShared), "the "+netFallback+" backend's shared default"
		}
	}
	network, err := ParseNetworkStrict(netValue, netSource)
	if err != nil && strictErr == nil {
		strictErr = err
	}

	// Read, never written. Load answers for `brig info` and `brig env` too,
	// and asking what a sandbox publishes must not change it; EnsureRunning is
	// where a --publish on this line is recorded.
	asked, err := runtime.ParsePublications(o.Publish)
	if err != nil && strictErr == nil {
		strictErr = err
	}
	recorded, err := runtime.Publications(vmName)
	if err != nil && strictErr == nil {
		strictErr = err
	}
	published := mergePublications(recorded, asked)

	// The rules bound to this run, resolved here with everything else so the
	// envelope row and the spec cannot disagree about them either.
	//
	// A policy takes the posture with it. Rules live on the network gateway
	// and cover every member of its network, so a sandbox answering to rules
	// of its own cannot be sharing one with sandboxes that do not -- and a
	// reader told "shared" while brig had quietly given the sandbox a network
	// of its own would be reading a row that is not true. Isolated is stricter
	// than shared, never looser, so this only ever narrows what was asked for.
	//
	// Keyed by the slug, the one identity a session has: vmName and the
	// workspace above are built from it, the index keys on it, and `attach -n`
	// writes no other spelling, so the rules follow the same key as the rest.
	//
	// A caller that resolved the policies itself hands them over, and the
	// directory is not read: see PolicySet.
	// The set a PolicySource supplies stands in for the caller's own, the
	// profile's and the attachments' alike, and is the one set this run
	// reads. A source that has no opinion leaves o.Policies as it was.
	set := o.Policies
	// keepLocal are the secrets the run's own policies keep on the host,
	// read only when a supplied set replaces those policies. See
	// localBrokered.
	var keepLocal hostKept
	if o.PolicySource != nil {
		run := PolicyRun{Profile: t.Name, Session: slug, Sandbox: vmName, Project: o.Project, Verbosity: o.Verbosity}
		if o.Target != nil {
			run.Target = o.Target.Name
		}
		supplied, err := o.PolicySource(context.Background(), run)
		if err != nil {
			var refusal *PolicyRefusal
			if errors.As(err, &refusal) {
				return nil, err
			}
			return nil, fmt.Errorf("the policy source failed, so the run did not start: %w", err)
		}
		if supplied != nil {
			if o.Verbosity >= Normal && localPolicies(t, slug, o.Policies) {
				Stderr.Say("the policies you named are not applied: this build supplies the policy of the run")
			}
			if keepLocal, err = localBrokered(t, slug, o.Policies); err != nil {
				return nil, err
			}
			set = supplied
		}
	}
	var bound []policy.Policy
	var policies []string
	if set != nil {
		bound = set.Docs
		for _, p := range bound {
			policies = append(policies, p.Metadata.Name)
		}
	} else {
		bound, policies, err = policy.ResolvePolicies(t, slug, policy.Dir())
		if err != nil && strictErr == nil {
			strictErr = err
		}
	}
	egress := policy.Merge(bound)
	askedNet := network
	if egress.Default != "" && network != NetOffline {
		network = NetIsolated
	}
	// Routes take the posture too: a route is served on the broker's own
	// address, which an isolated sandbox is allowed and nothing else. And a
	// secret a route injects stays on the host, so the profile delivering it
	// is changed here, before anything resolves or reports it.
	routes, routePolicy, routesErr := routesOf(bound)
	// By index, not by metadata.name: two documents from two places can
	// carry one name, and the plan has to say which one a route came from.
	var routeOrigin map[string]string
	if set != nil {
		routeOrigin = map[string]string{}
		for i, p := range bound {
			for _, r := range p.Spec.Routes {
				if i < len(set.Origins) {
					routeOrigin[r.Name] = set.Origins[i]
				}
			}
		}
	}
	// MCP servers are a guest service, served at brig.internal, and take
	// the posture below as every service does. A secret an MCP server's
	// credential names stays on the host as a route's does, withheld in the
	// same step.
	mcp, mcpErr := policy.MCPServers(bound)
	if mcpErr == nil && len(mcp) > 0 {
		o.services = append(slices.Clone(o.services), mcpKind)
	}
	// Asked before the secrets are withheld, since a server a source serves
	// needs no secret in the store. Options has no NoTerminal: brigd, which
	// sets one on the Config, passes no hook.
	var mcpCreds MCPCredentials
	if mcpErr == nil {
		mcpCreds, err = askMCPCredential(o.MCPCredential, mcp, MCPCredentialRun{Profile: t.Name,
			Sandbox: vmName, NoTerminal: !IsTerminal(os.Stdin), Verbosity: o.Verbosity})
		if err != nil {
			return nil, err
		}
	}
	var routeSkipped, unreadSecrets []string
	var routeDecls []profile.SecretDecl
	if (routesErr == nil && len(routes) > 0) || (mcpErr == nil && len(mcp) > 0) {
		routeDecls = t.Secrets
		brokered := brokeredSecrets(routes)
		unreadSecrets = sourceReplacedSecrets(brokered, mcp, mcpCreds.Sources)
		maps.Copy(brokered, brokeredMCPSecrets(mcp))
		t, bindings, routeSkipped = withBrokered(t, bindings, brokered)
		if network != NetOffline {
			network = NetIsolated
		}
	}
	// A supplied set drops the routes and MCP servers of the run's own
	// policies, and with them the step above that keeps their secrets out of
	// the guest. The person chose to keep those secrets on the host, and a
	// set from elsewhere does not change that: they are withheld all the
	// same, so the guest loses the upstream and never gains the secret. They
	// are not added to routeSkipped, since no route of this run reads them.
	if len(keepLocal.secrets) > 0 || keepLocal.github != "" {
		var kept []string
		t, bindings, kept = withBrokered(t, bindings, keepLocal.secrets)
		// A route that reaches GitHub keeps the host's GitHub token out of
		// the guest whatever secret it names (withoutGitHubToken), and that
		// holds when the route is not applied too.
		forwardGH := strict("FORWARD_GITHUB_TOKEN", false)
		if keepLocal.github != "" && forwardGH {
			for _, b := range bindings {
				if slices.Contains(githubTokenVars, b.Name) {
					envWarnings = append(envWarnings, fmt.Sprintf("forwarding %s because %s is set: the real token is in "+
						"the guest, and route %s of your policies is not applied", b.Name,
						env.setting("FORWARD_GITHUB_TOKEN"), keepLocal.github))
				}
			}
		}
		if keepLocal.github != "" && !forwardGH {
			drop := func(in []profile.EnvBinding) []profile.EnvBinding {
				return slices.DeleteFunc(slices.Clone(in), func(b profile.EnvBinding) bool {
					if slices.Contains(githubTokenVars, b.Name) {
						kept = append(kept, b.Name)
						return true
					}
					return false
				})
			}
			t.Env = drop(t.Env)
			bindings = drop(bindings)
		}
		slices.Sort(kept)
		kept = slices.Compact(kept)
		if o.Verbosity >= Normal && len(kept) > 0 {
			Stderr.Say("kept on the host, and not given to the agent, because the policies that route them are not applied: " +
				strings.Join(kept, ", "))
		}
	}
	// A service takes the posture for the reason a route does: the guest
	// reaches it on the broker's own address. An offline run stays offline,
	// and the feature refuses it (see brigInternalRefusal).
	if len(o.services) > 0 && network != NetOffline {
		network = NetIsolated
	}
	if routesErr == nil {
		var tokenWarnings []string
		t, bindings, tokenWarnings = withoutGitHubToken(t, bindings, routes,
			strict("FORWARD_GITHUB_TOKEN", false), env.setting("FORWARD_GITHUB_TOKEN"))
		envWarnings = append(envWarnings, tokenWarnings...)
	}
	// Dropped here rather than only where the guest env is built, so the run's
	// own reports -- the CREDENTIALS row, plan, info -- never name a variable
	// the guest does not get. See projectVar.
	bindings, routes, projectWarnings := withoutProjectVar(bindings, routes)
	envWarnings = append(envWarnings, projectWarnings...)

	origins := Origins{Image: baseFrom.Image, Mem: baseFrom.Mem, CPUs: baseFrom.CPUs, Network: netOrigin}
	switch {
	case o.Image != "":
		origins.Image = "flag"
	case env.String("IMAGE", "") != "":
		origins.Image = "env " + env.SettingName("IMAGE")
	}
	switch {
	case o.Mem > 0:
		origins.Mem = "flag"
	case env.Int("MEM", 0) > 0:
		origins.Mem = "env " + env.SettingName("MEM")
	}
	switch {
	case o.CPUs > 0:
		origins.CPUs = "flag"
	case env.Int("CPUS", 0) > 0:
		origins.CPUs = "env " + env.SettingName("CPUS")
	}
	if network != askedNet {
		origins.NetworkAsked = string(askedNet)
	}
	var policyOrigins []string
	if set != nil {
		policyOrigins = set.Origins
	}

	c := &Config{
		Profile:        t,
		Runtime:        rt,
		RawName:        rawName,
		Slug:           slug,
		Workspace:      workspace,
		EphemeralHome:  ephemeral,
		legacyHome:     legacyHome,
		homeRemembered: remembered,
		homeGiven:      given,
		VMName:         vmName,
		Image:          firstNonEmpty(o.Image, env.String("IMAGE", t.Image)),
		Pull:           env.String("PULL", "missing"),
		Mem:            firstPositive(o.Mem, env.Int("MEM", t.Mem)),
		CPUs:           firstPositive(o.CPUs, env.Int("CPUS", t.CPUs)),
		ReadyTimeout:   time.Duration(env.Int("READY_TIMEOUT", 30)) * time.Second,
		Env:            bindings,
		envWarnings:    envWarnings,
		OpenStore:      openStore,
		MacOSVersion:   macOSVersion,
		GitConfig:      strict("GIT_CONFIG", false),
		HostConfig:     hostProjections(t, o.Skills || strict("SKILLS", false)),
		GitHosts:       env.Fields("GIT_HOSTS", []string{"github.com"}),
		GitIdentity:    env.Bool("GIT_IDENTITY", true),
		TrustWorkspace: strict("TRUST_WORKSPACE", true),
		Network:        network,
		services:       slices.Clone(o.services),
		needMicroVM:    needMicroVM,
		askedNetwork:   askedNet,
		networkSource:  netSource,
		recordedNet:    recordedNet,
		netRecovery:    netRecovery,
		netInspectErr:  netInspectErr,
		netExplicit:    netExplicit,
		netFromProfile: netFromProfile,
		netFallback:    netFallback,
		Publish:        published,
		PublishAsked:   asked,
		Egress:         egress,
		Policies:       policies,
		routes:         routes,
		routePolicy:    routePolicy,
		routesErr:      routesErr,
		routeSkipped:   routeSkipped,
		unreadSecrets:  unreadSecrets,
		routeDecls:     routeDecls,
		mcp:            mcp,
		mcpErr:         mcpErr,
		mcpSources:     mcpCreds.Sources,
		mcpPrepare:     mcpCreds.Prepare,
		Verify:         verifyMode,
		VerifyPolicy:   verifyPolicy(env),
		RuntimePolicy:  runtimePolicy(env),
		AllowRefs:      strict("ALLOW_REFS", false),
		AllowDenied:    strict("ALLOW_DENIED", false),
		Cwd:            cwd,
		Out:            os.Stdout,
		Err:            os.Stderr,
		Progress:       os.Stderr,
		Verbosity:      o.Verbosity,
		env:            env,
		identity:       o.Identity,
		target:         o.Target,
		origins:        origins,
		policyOrigins:  policyOrigins,
		routeOrigin:    routeOrigin,
		policyDocs:     bound,
		policySourced:  o.PolicySource != nil,
		bootedHook:     o.Booted,
	}
	c.isolationMode, c.isolationSetting = isolationMode, isolationSetting
	c.isolationFromRecord = fromRecord
	c.recordedIsolation = recordedIsolation
	c.recordedPorts = recordedPorts
	if strictErr != nil {
		return nil, strictErr
	}
	if c.processIsolation() {
		c.processFilesRefused = c.processFileRefusal()
	}
	// Under the guest home, which on a process sandbox on macOS is the
	// workspace at its own path: the agent starts in the workspace, never in
	// hull's instance home, which goes with the instance.
	c.GuestCwd = GuestCwd(cwd, c.Workspace, c.guestHome())
	// And then the project, which replaces that derivation: it is a directory
	// of its own, mounted beside the home, so the cwd-under-home rule has
	// nothing to say about it. Resolved after the Config exists because it
	// reads the workspace and the cwd this run resolved and writes three of its
	// fields.
	//
	// A positional on this invocation wins, and when there is none the project
	// the sandbox was started with stands -- the same two-step the workspace
	// above follows, for the same reason and by the same read. An invocation
	// that names no directory is not asking for a different one: `brig sh
	// claude@x` said nothing about a project, and taking that for "no project"
	// destroyed the mount, the guest's memory-only state and the index entry
	// recording it. Looked up by ref and sandbox, so it has to happen here,
	// after both are resolved. See rememberedProject and projectShareStale.
	//
	// --no-project is the third answer, and the reason it exists: inheriting
	// left no way to say "not this time". It is read here rather than as an
	// empty Project, because empty is what an invocation that said nothing
	// looks like and those two have to stay apart.
	switch {
	case o.NoProject:
		// Nothing to mount, and nothing remembered is consulted. The sandbox
		// recreates without the share, which is projectShareStale's
		// c.Project == "" branch reached deliberately for once.
	case o.Project != "":
		if err := c.mountProject(o.Project); err != nil {
			return nil, err
		}
	default:
		remembered := rememberedProject(key, vmName)
		if remembered == "" {
			break
		}
		// Most errors are dropped here, which is the one place the two steps
		// differ. A directory this line never named is not the user's to fix,
		// so a remembered project that has since been renamed or deleted leaves
		// the run with no project instead of refusing it -- and EnsureRunning
		// then names it, in the warning about the restart that takes the dead
		// mount away.
		//
		// A link on the way is the exception. Dropping it would restart the
		// running sandbox without its project and never say why, so the run is
		// refused with the reason and the two ways on.
		//
		// Refused at the boot, not here. Every verb loads the session, and stop,
		// rm, info and logs must still reach it. Only `brig run` mounts a
		// directory or drops one with --no-project, so the advice names that
		// verb. `brig plan` takes both too, to preview that run.
		if err := c.mountProject(remembered); errors.Is(err, errPlantedSymlink) {
			c.projectRefused = fmt.Errorf("%w\nThis session's project was remembered from an "+
				"earlier run. Run `brig run` with the real directory after the ref, or with "+
				"--no-project", err)
			c.refusedProject = remembered
		}
	}
	// After the project, which a process sandbox on Linux mounts read-write.
	// process.execHost may not lie in it either, which a run checks later:
	// see linuxExecHostRefusal.
	c.processRefused = c.processRefusal()
	// After the Config is built, because the notice reads the pair this run
	// resolved to and reports it against the pair the old one had.
	// A session old enough to have a legacy slug was started under ~/brig, so
	// that is where its home is when nothing named a directory.
	//
	// A target has no older slug: its name is new with the Brigfile.
	if o.Identity == nil {
		noticeBase := base
		if !given {
			noticeBase = legacyDefaultWorkspace(t, "")
		}
		c.slugMigration = c.slugMigrationNotice(noticeBase, vmBase)
	}
	if err := c.resolveGitIdentity(); err != nil {
		return nil, err
	}
	// The MCP configuration names its servers from the start, so the
	// arguments a target's approval covers, taken before the boot, are the
	// ones the agent is started with.
	c.addMCPServers()
	return c, nil
}

// KeptProject returns the host directory this session names as its project:
// the one this run mounts, or the remembered one refused for a link on the way
// to it. It is empty when the session has no project.
func (c *Config) KeptProject() string {
	if c.Project != "" {
		return c.Project
	}
	return c.refusedProject
}

// slugMigrationNotice is what this run has to be told about a session created
// before a slug stopped being cut to ten characters, or nothing when this run
// is not one.
//
// A longer --name now keeps its name in full, so it derives a different slug
// than it used to -- and both the sandbox name and the guest home come off the
// slug on every run. The same command that worked yesterday therefore boots a
// new sandbox on a new home directory, and the old pair is orphaned: the work
// in the old workspace is on the host and is still there, but state inside the
// guest is not, and a login made in the sandbox is the half of that people
// notice.
//
// Both conditions have to hold before this says anything, because a notice
// that reaches people it does not apply to is one they learn to skip. The slug
// has to have actually moved -- a name of ten characters or fewer slugs today
// exactly as it always did -- and the directory it moved from has to be on
// disk, since a long name that never ran has nothing orphaned to name.
//
// The old home is read back from the session index first and derived only as a
// fallback, so a session started under --workspace or BRIG_WORKSPACE is named
// where it actually is rather than where this invocation's base would have put
// it.
func (c *Config) slugMigrationNotice(base, vmBase string) []string {
	if c.RawName == "" {
		return nil
	}
	old := session.LegacySlug(c.RawName)
	if old == "" || old == c.Slug {
		return nil
	}
	oldVM := vmBase + "-" + old
	oldWorkspace, _ := rememberedWorkspace(sessionKey(c.Profile.Name, old), oldVM)
	if oldWorkspace == "" {
		oldWorkspace = base + "-" + old
	}
	// Only a stat that says the directory is there. One that fails any other
	// way has not established that there is anything to move, and guessing
	// from it would put the notice in front of the run that cannot act on it.
	if _, err := os.Stat(oldWorkspace); err != nil {
		return nil
	}
	return []string{notice.Newf("session %q used to be shortened to %q and now keeps its name in full",
		c.RawName, old).
		Note("its new home and sandbox: %s (%s)", c.Workspace, c.VMName).
		Note("nothing reads the old ones now: %s (%s)", oldWorkspace, oldVM).
		Note("the work in %s is on the host, so you can move or delete it", oldWorkspace).
		Note("state inside the old sandbox does not come across, so this session can ask you to log in again").String()}
}

// envOverride applies BRIG_FORWARD_ENV, which replaces the env-sourced set,
// and returns what it decided to drop.
//
// Only that set. Before bindings existed the variable replaced the whole of
// forward:, which was the whole of the mechanism -- so replacing the
// env-namespace bindings is what preserves its meaning rather than quietly
// widening it. A `ref: secrets.<name>` binding is the profile's own declaration
// of what the workload needs, and a list of bare variable names in the ambient
// environment was never able to speak about it.
//
// A name the profile already binds from somewhere else is dropped from the
// override rather than appended after it: the runtime merges last-wins, so
// appending would let whatever the shell happens to carry replace the keychain
// secret of the same name -- silently, for exactly the credential the profile
// exists to supply. The profile wins because the user wrote it; the ambient
// environment is what the terminal happened to be holding. Dropping something
// the user asked for is worth saying, so each one comes back as a warning.
//
// An empty list is not an override: env.Fields already falls back when the
// variable is unset or blank.
func envOverride(bindings []profile.EnvBinding, names []string) ([]profile.EnvBinding, []string) {
	if len(names) == 0 {
		return bindings, nil
	}
	kept := make([]profile.EnvBinding, 0, len(bindings)+len(names))
	bound := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if r, ok, err := b.Resolved(); err == nil && ok && r.Namespace == profile.NamespaceEnv {
			continue
		}
		kept = append(kept, b)
		bound[b.Name] = true
	}
	var warnings []string
	added := make(map[string]bool, len(names))
	for _, name := range names {
		if bound[name] {
			warnings = append(warnings, fmt.Sprintf(
				"ignoring %s from BRIG_FORWARD_ENV: the profile binds it to a source of "+
					"its own, and the profile's binding wins", name))
			continue
		}
		// A name listed twice is the same variable read from the same place,
		// so the repeat is dropped without a warning: there is nothing to
		// choose between and nothing the user would do about it.
		if added[name] {
			continue
		}
		added[name] = true
		// The name is taken as written, where a profile's own binding is held
		// to profile.Validate's rules (no =, space, tab or newline). The
		// asymmetry is deliberate: this is not a file someone else authored and
		// shipped, it is one word of one user's own variable, so a malformed
		// one is a typo rather than something to defend against. It costs
		// nothing to let through -- BRIG_FORWARD_ENV="A=B" binds the variable
		// named "A=B", whose lookup misses, and it is dropped like any unset
		// name.
		kept = append(kept, profile.EnvBinding{
			Name: name,
			Ref:  profile.NamespaceEnv + "." + name,
		})
	}
	return kept, warnings
}

// withoutProjectVar drops every profile binding and route guest.env entry
// named BRIG_PROJECT, with a warning for each. brig sets that variable itself
// (see guestEnv), so a value from either would be replaced in the guest while
// the run reported it as delivered. Dropping something the user asked for is
// worth saying. A route that names it is copied rather than edited, because
// the route came from a bound policy that other code still reads.
func withoutProjectVar(bindings []profile.EnvBinding, routes []v1alpha1.Route) (
	[]profile.EnvBinding, []v1alpha1.Route, []string) {
	var warnings []string
	const why = "brig sets it to where the project is mounted in the guest"
	kept := make([]profile.EnvBinding, 0, len(bindings))
	for _, b := range bindings {
		if b.Name == projectVar {
			warnings = append(warnings, fmt.Sprintf("ignoring %s from the profile: %s", projectVar, why))
			continue
		}
		kept = append(kept, b)
	}
	out := make([]v1alpha1.Route, 0, len(routes))
	for _, r := range routes {
		if r.Guest != nil {
			if _, ok := r.Guest.Env[projectVar]; ok {
				r = *r.DeepCopy()
				delete(r.Guest.Env, projectVar)
				warnings = append(warnings, fmt.Sprintf("ignoring %s from route %s: %s", projectVar, r.Name, why))
			}
		}
		out = append(out, r)
	}
	return kept, out, warnings
}

// bindingNames is what a run could hand the guest, for reporting. Names only,
// never a value and never a ref's target.
func bindingNames(bindings []profile.EnvBinding) []string {
	names := make([]string, 0, len(bindings))
	for _, b := range bindings {
		names = append(names, b.Name)
	}
	return names
}

// openStore is the default OpenStore: the system keyring, opened on demand.
func openStore() (creds.SecretReader, error) { return secret.Open() }

// defaultWorkspace returns the guest home brig creates for a sandbox when the
// run names none, ~/.brig/homes/<sandbox>. It sits with the rest of brig's
// state, so deleting it on `brig rm` never touches a directory the user made.
// See homesDir.
func defaultWorkspace(vmName string) (string, error) {
	dir, err := homesDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, vmName), nil
}

// legacyDefaultWorkspace is ~/brig/<profile>[-<slug>], the default guest home
// of releases before homes moved under the state directory.
func legacyDefaultWorkspace(t profile.Profile, slug string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	dir := filepath.Join(home, "brig", t.Name)
	if slug != "" {
		dir += "-" + slug
	}
	return dir
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func firstPositive(a, b int) int {
	if a > 0 {
		return a
	}
	return b
}

// verifyPolicy lets a user who publishes their own signed images point the
// check at their registry and their workflow, rather than having to turn it
// off because it only knows about ours.
func verifyPolicy(env Env) verify.Policy {
	p := verify.DefaultPolicy()
	p.Registry = env.String("VERIFY_REGISTRY", p.Registry)
	p.Identity = env.String("VERIFY_IDENTITY", p.Identity)
	p.Issuer = env.String("VERIFY_ISSUER", p.Issuer)
	p.Cosign = env.String("COSIGN_BIN", p.Cosign)
	return p
}

// runtimePolicy lets a host that installed a runtime bundle released from a
// fork point the record check at that fork's workflow, as the bundle's own
// installer takes INSTALL_BRIG_SIG_IDENTITY. Left alone, a fork's record fails
// the signature check before every boot.
func runtimePolicy(env Env) verify.Policy {
	p := verify.RuntimeBundlePolicy()
	p.Identity = env.String("VERIFY_RUNTIME_IDENTITY", p.Identity)
	p.Issuer = env.String("VERIFY_RUNTIME_ISSUER", p.Issuer)
	return p
}

// GuestCwd maps the host directory a command was invoked from into the guest,
// so running brig from a project inside the workspace starts the agent in the
// matching guest directory.
//
// Outside the workspace there is nothing mounted to land in, so it falls back
// to the guest home. That includes a cwd inside the *unnamed* workspace while
// running a named session: this run mounts only its own workspace, so there is
// no guest directory matching the other path to start in.
func GuestCwd(cwd, workspace, guestHome string) string {
	rel, err := filepath.Rel(workspace, cwd)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return guestHome
	}
	if rel == "." {
		return guestHome
	}
	return path(guestHome, rel)
}

// path joins guest-side paths, which are always slash-separated whatever the
// host uses.
func path(base, rel string) string {
	return strings.TrimSuffix(base, "/") + "/" + filepath.ToSlash(rel)
}

// guestProjectRoot is where a named project is mounted in the guest, and the
// one thing about it that matters is that it is not under any profile's
// GuestHome.
//
// That is the mechanical guarantee behind mounting a project at all: a
// directory under /work cannot be mistaken for home state and cannot collide
// with the agent's dotfiles, by layout rather than by a convention someone has
// to remember. A constant rather than a profile field because it is a fact
// about brig's mount layout, not about any one agent.
const guestProjectRoot = "/work"

// GuestProject is where the host directory dir is mounted in the guest:
// /work/<basename>.
//
// The basename rather than the whole path, so the agent's prompt and every
// path it prints name the project the way its owner does. Two projects with
// one basename cannot be mounted at once, and nothing tries to: one run mounts
// one project.
func GuestProject(dir string) string {
	return guestProjectRoot + "/" + filepath.Base(dir)
}

// mountProject resolves the project this run named: the host directory, the
// guest path it is mounted at, and the working directory the agent starts in.
//
// The directory has to be there. Under the old grammar this word reached the
// agent, so a line that passed one through is a line this release changes the
// meaning of -- and failing here, naming both the directory and the way past
// it, is what makes that legible. The alternative considered on #6 was to read
// the word as a project only when it names an existing directory, which was
// dropped for good reason: the meaning of an argument would then depend on the
// filesystem, which is hard to explain and harder to script. The meaning is
// fixed; a directory that is not there is simply an error.
func (c *Config) mountProject(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	info, err := os.Stat(abs)
	if err == nil && !info.IsDir() {
		err = fmt.Errorf("it is not a directory")
	}
	if err != nil {
		// brig plan reads the word too, and has no agent to hand it to, so
		// the way past names the run line rather than this one.
		return fmt.Errorf("cannot mount %s as this run's project: %w. brig run and brig plan "+
			"read the word after the ref as a directory to mount; if it is an argument for "+
			"the agent, put it after -- on the brig run line instead", abs, err)
	}
	// A filesystem root has no basename to mount it under -- filepath.Base
	// gives back the separator -- and /work// is not a guest path. Nobody means
	// to hand an agent the whole machine, so say what to name instead.
	//
	// Read off the path as typed. The descent below refuses a link before it
	// can resolve to the root, so the only line reaching this branch is one
	// that spells the root out.
	if filepath.Base(abs) == string(filepath.Separator) {
		return fmt.Errorf("cannot mount %s as this run's project: it has no name to "+
			"mount it under; name a project directory rather than a filesystem root", abs)
	}
	// Reached one component at a time against a directory already open,
	// refusing every symlink below the first directory this user can write.
	// This is the descent the workspace uses; see openPathHandle.
	//
	// The project is mounted read-write, so every component at or below it is
	// the sandbox's to replace between one run and the next. A link planted
	// there is followed by the VMM, which exports its target read-write.
	//
	// A project reached through a link of the user's own is refused too. brig
	// cannot tell it from a planted one, so both are refused and the message
	// names the target to type instead.
	held, err := openHeldDir(abs, projectSubject)
	if err != nil {
		return err
	}
	// The early refusal is what this call is for. The handle is not kept: the
	// boot opens its own and holds it across the handover. See EnsureRunning.
	_ = held.Close()
	// The descent refused every link below the trusted split, so the path as
	// typed names the directory it resolves to. `/tmp/x` stays `/tmp/x` on
	// macOS: that prefix sits above the split and is not the sandbox's to
	// touch.
	c.Project = abs
	c.GuestProject = GuestProject(abs)
	// The two still differ above the split, so the row gets its own resolved
	// copy to print. A failure here falls back to the typed path: the descent
	// has already opened every component, and a display is not worth refusing
	// a run over.
	c.ProjectReal = abs
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		c.ProjectReal = real
	}
	// A process sandbox on macOS mounts a volume at its own path only, so the
	// project is where it is on the host. The resolved path, which is what
	// the row prints and what hull's Seatbelt profile names.
	if c.macProcess() {
		c.GuestProject = c.ProjectReal
	}
	// The point of naming a directory: the agent starts in it. The cwd-under-
	// home derivation above still decides this for a run that names none.
	c.GuestCwd = c.GuestProject
	return nil
}

// checkLinuxExecHost is the check a process sandbox on Linux runs on its
// process.execHost before anything boots: hull's refusals of --exec-host,
// and of --exec-host-dir on the directory the sandbox reads. A test replaces
// it, so that a binary under t.TempDir(), which is under /tmp or /var, can be
// run.
var checkLinuxExecHost = runtime.CheckLinuxExecHost

// processRefusal is what a process run refuses at Load, by name and before
// anything is pulled: what a host process cannot be given, and a process:
// block on a run that is not one. It reads the project the run mounts, so
// Load asks it after the project is resolved.
func (c *Config) processRefusal() error {
	if c.Profile.Process != nil && !c.processIsolation() {
		return fmt.Errorf("%s sets process.execHost, and process.execHost applies to process isolation only, "+
			"as does process.execHostDir; this run requires a microVM", c.profileNoun())
	}
	if !c.processIsolation() {
		return nil
	}
	if c.Profile.IsGUI() {
		return fmt.Errorf("%s asks for a process sandbox, and %s opens a graphical window, which a process "+
			"sandbox cannot show; run it as a microVM", c.isolationSetting, c.profileNoun())
	}
	// A proxy member joins a gateway of its own and never the shared one.
	// On a hull without the proxy the sandbox has no IP network at all.
	if c.macProxy() && c.Network == NetShared {
		return fmt.Errorf("%s asks for the shared network, and %s asks for a process sandbox: a process "+
			"sandbox on macOS joins a gateway of its own, never the shared network; use isolated or offline",
			c.networkSource, c.isolationSetting)
	}
	if c.macProcess() && c.Network == NetShared {
		return fmt.Errorf("%s asks for the shared network, and %s asks for a process sandbox: a process "+
			"sandbox on macOS has no IP network; use isolated or offline", c.networkSource, c.isolationSetting)
	}
	// hull on macOS refuses --exec-host-dir: the Seatbelt profile reads the
	// binary's directory already, and there is nothing to share.
	if c.macProcess() && c.execHostDir() != "" {
		return fmt.Errorf("%s sets process.execHostDir %s, and process.execHostDir is Linux only: a process "+
			"sandbox on macOS runs process.execHost from the host and shares no directory for it; remove "+
			"process.execHostDir", c.profileNoun(), c.execHostDir())
	}
	// On Linux the image runs, with the binary bound by hull or the
	// directory that holds it shared read-only at its own path, and either
	// is refused by the rule hull would refuse it with, before anything is
	// pulled: see linuxExecHostRefusal, which a run asks and Load does not.
	return nil
}

// linuxExecHostRefusal is why process.execHost cannot run in a process
// sandbox on Linux, by the rules hull refuses --exec-host and
// --exec-host-dir with, or nil. A hull that binds the binary alone
// (runtime.ProcessCaps.IdleExecHost) has the file checked, when the profile
// names no process.execHostDir. Otherwise the directory the sandbox reads is
// checked.
//
// sessionRefusal asks it, on the verbs that boot the sandbox or exec in it
// and on the plan that previews one, and never Load: the check can read the
// users' homes through getent, which a name service that does not answer
// holds for up to its timeout, and stop, rm, info and logs must reach the
// session without it. Asked once per Config.
func (c *Config) linuxExecHostRefusal() error {
	if !c.linuxProcess() || c.execHost() == "" {
		return nil
	}
	if !c.execHostChecked {
		c.execHostChecked = true
		spec := runtime.RunSpec{ExecHost: c.execHost(), ExecHostDir: c.execHostDir(),
			Shares: c.shares(c.Workspace, c.Project, nil)}
		if err := checkLinuxExecHost(spec, c.processCaps()); err != nil {
			c.execHostRefused = fmt.Errorf("%s: %w", c.profileNoun(), err)
		}
	}
	return c.execHostRefused
}

// hostProjections resolves the host directories a profile wants to hand the
// guest read-only, or nothing at all when the run did not ask for them.
//
// How read-only looks from inside the guest is worth knowing before debugging
// it: Virtualization.framework enforces it on the virtiofs device, not through
// mount flags, so `mount` reports these as rw and a write fails with EPERM
// rather than EROFS. Trying to write is the only way to tell. Verified in a
// booted guest, with the shares nested inside the guest home mount.
//
// A path the user does not have is skipped rather than refused: somebody with
// skills but no plugins should not have to care about the difference. The
// guest path mirrors the host layout under GuestHome, so the agent finds them
// where it already looks.
//
// These are copied into the workspace rather than mounted read-only from the
// host. Read-only was the safer-looking choice and the wrong one: agents write
// inside these directories -- installing a plugin, populating a cache -- and a
// read-only mount turns that into an I/O error rather than a refusal it can
// handle. Copying gives the guest its own writable copy, and the host's stays
// untouched, which was the actual point of read-only.
func hostProjections(t profile.Profile, enabled bool) []hostSeed {
	if !enabled || t.HostConfigDir == "" || len(t.ProjectPaths) == 0 {
		return nil
	}
	root := t.HostConfigDir
	if strings.HasPrefix(root, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		root = filepath.Join(home, root[2:])
	}
	var out []hostSeed
	for _, rel := range t.ProjectPaths {
		hostPath := filepath.Join(root, rel)
		info, err := os.Stat(hostPath)
		if err != nil || !info.IsDir() {
			continue
		}
		out = append(out, hostSeed{
			Host: hostPath,
			// Mirror the host layout: ~/.claude/skills becomes
			// <workspace>/.claude/skills, which the guest sees at
			// <guest home>/.claude/skills because the workspace is the home.
			Rel: filepath.Join(filepath.Base(root), rel),
		})
	}
	return out
}

// hostSeed is one host directory copied into the workspace.
//
// Rel is relative to the workspace, which is the guest's home, so the agent
// finds the result at the path it already looks in.
type hostSeed struct {
	Host string
	Rel  string
}
