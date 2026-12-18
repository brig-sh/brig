// Package runtime is the seam between brig's product logic and whatever
// actually runs the container.
//
// brig is not a container runtime and does not want to be one. It adds
// workspace-as-home, host-resolved credentials with per-exec forwarding, the
// billing denylist and the git plumbing, and delegates every mechanical
// operation -- boot this image, exec in it, stop it -- to hull on macOS, and on
// Linux to hull when a hull is on PATH and to nerdctl otherwise. Both sit
// behind this one interface, so the logic above it is written once and neither
// OS gets a forked copy.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/telemetry"
)

// ErrNoRuntime is the one DetectFor failure that means "nothing is installed"
// rather than "you asked for the wrong thing": no runtime binary was on PATH
// and none was pinned. env and ls degrade to it -- report what they can and
// exit 0 -- and they must key off this with errors.Is, never off "err != nil".
// An unknown BRIG_RUNTIME or a runtimeBin that is not there is a mistake to
// fix, and env is the verb people run to find it, so those still surface with a
// non-zero exit even there. Matching the sentinel rather than any error is what
// stops the day the message or type changes from silently widening the swallow.
var ErrNoRuntime = errors.New("no runtime found on PATH")

// ErrBadRuntime is the other DetectFor failure: a runtime was asked for and is
// wrong, rather than absent. An unknown BRIG_RUNTIME, or a runtimeBin that is
// not on disk or is not executable, wrap this. It is kept apart from
// ErrNoRuntime because the two want different handling -- env and ls degrade
// over ErrNoRuntime and still fail over this -- and because a caller mapping a
// failure to an exit code treats "you have no runtime" and "the runtime you
// named is broken" as the same class to fix, so both reach it with errors.Is.
var ErrBadRuntime = errors.New("runtime unavailable")

// Share is a host directory made visible in the guest.
//
// A process sandbox on macOS takes it as hull's -v, which mounts a volume at
// its own path only: Guest must equal Host there, and a read-write Host must
// sit under the user's home or /Volumes, the only places hull gives writes
// back. See processSupports.
type Share struct {
	Host  string
	Guest string
	// ReadOnly asks the runtime to export the directory the guest cannot
	// write to. Only meaningful for directories that belong to the host: the
	// workspace is the agent's own and stays writable.
	ReadOnly bool
}

// Var is one environment variable destined for the guest.
//
// The value travels through the child process's own environment, never
// through argv: an implementation puts Name=Value in the environment of the
// runtime process it spawns and names only the bare Name on the command line.
// Values in argv would be readable in `ps` by any process on the host.
//
// The exception is a name the runtime reads for itself, such as HOME. That
// value goes on the command line as Name=Value. See runtimeReads.
type Var struct {
	Name  string
	Value string
	// Secret marks a value brig resolved on the user's behalf from the store
	// it owns, so that BRIG_ENV_ARGV never puts it in argv whatever it says:
	// the guest agent logs every exec's argv, and on some backends that log is
	// a host file that outlives the sandbox. An ambient shell value put there
	// deliberately is one thing, but a stored credential in a file the user
	// never sees is a different severity of leak.
	Secret bool
}

// RunSpec is a request to boot a sandbox.
type RunSpec struct {
	Name string
	// Hostname is the guest's host name. Empty leaves the runtime's default.
	Hostname string
	Image    string
	// Digest is the registry digest verify resolved and checked for Image, or
	// "" when none was resolved. A runtime whose store is addressable by digest
	// boots Image@Digest instead of the tag, so the bytes that boot are the ones
	// that verified; one that is not ignores it and boots the tag. See
	// PinsDigest, and the note on the nerdctl and hull adapters.
	Digest   string
	Pull     string // missing (default) | always | never
	Net      string // none | shared | isolated
	Mem      int    // MB
	CPUs     int
	Shares   []Share
	Env      []Var
	GUI      bool
	GUITitle string
	// Hypervisor is the macOS backend to boot on: vz, hvi or qemu. Empty
	// means the runtime's own default. Already resolved by the caller, which
	// is where a setting beats a profile; see wrap.
	Hypervisor string
	// RootfsType is how the guest root reaches the VM: block (an ext4 image
	// the guest writes to), virtiofs or 9pfs. Empty leaves the runtime's own
	// default, which is what almost every profile wants; a profile sets it
	// when the sandbox installs packages and needs a real writable disk.
	// Meaningless to a container runtime, which ignores it.
	RootfsType string
	// RootfsMode is BRIG_ROOTFS_MODE, the layout of a generic boot's guest
	// root as asked. Empty takes RootfsModeOverlayBlock where the host can
	// build it and the runtime's own root elsewhere. RootfsModeOverlayBlock
	// insists on the overlay, and RootfsModeVirtiofs keeps the runtime's own.
	// The runtime decides the mode it is handed; see rootfsModeFor.
	RootfsMode string
	// Tmpfs are tmpfs mounts to create with the sandbox, as
	// "<path>:<options>". Only the container runtimes take these: hull has no
	// create-time tmpfs, so brig mounts one there with a privileged exec
	// instead. A runtime that cannot honour it ignores it, and the caller
	// verifies the result in the guest either way -- which is what makes the
	// asymmetry safe rather than merely tolerated.
	Tmpfs []string
	// GenericBoot asks the runtime to boot this image as an ordinary OCI
	// image rather than one built to be a guest -- no kernel inside it, no
	// urunc metadata. The runtime supplies the kernel and initrd. See
	// bootArtifacts and BootAssets below.
	GenericBoot bool
	// BootAssets are the kernel and initrd a GenericBoot run boots, when the
	// caller resolved them before Run. An adapter given both boots them as
	// they are. It does not ask where the assets live and does not fetch
	// them. wrap resolves them before the verify summary through
	// BootResolver, so the summary follows the resolve (#234). Left empty,
	// the adapter resolves them itself inside Run.
	BootAssets BootAssets
	// Egress is what this sandbox may open a connection to: the rules of
	// every policy bound to it, merged. The zero value is unfiltered, which
	// is what every sandbox got before anything read a policy at boot.
	//
	// Unlike the fields above it never reaches the run command line. The
	// rules belong to the network gateway serving this sandbox and are read
	// once, when that gateway starts, which is also why a sandbox carrying
	// one needs a network of its own. See gateway.go.
	Egress Egress
	// Setup is the sandbox setup the run's route modes ask for besides the
	// divert, or nil. Only a route mode registered in this build adds one.
	Setup []Setup
	// Publish are the guest ports this run offers on the host.
	//
	// Every one of them is a hole in the sandbox boundary, so they are named
	// in the execution envelope and default to loopback. What reaches a
	// runtime here is the whole set the sandbox publishes, which is the
	// record on disk and not only what this command line asked for: a
	// publication is part of a sandbox's configuration and outlives one run.
	// See publish.go.
	Publish []Publication
	// Counted marks a user action, whose boot and lifetime hull's telemetry
	// reports, rather than brig's own plumbing. See telemetryEnv.
	Counted bool
	// Progress is where the runtime's own output goes: the image pull, the
	// boot messages, whatever the binary underneath writes on its way up.
	//
	// nil holds it instead. It is captured and quoted back on the error if the
	// boot fails, where it is the evidence, and dropped if it does not -- see
	// narration. That is the default because the output is worth reading in
	// exactly two situations, and a boot that worked is neither of them.
	Progress io.Writer
	// Isolation is the boundary this run asks hull for. "" or
	// IsolationModeMicroVM boots a microVM, as every run did before hull had
	// a process mode; IsolationModeProcess asks for `--isolation process`, a
	// host process under Seatbelt on macOS or runc on Linux that shares the
	// host kernel. Only hull takes it: nerdctl refuses a process run by name
	// rather than boot a microVM the reader did not ask for. This field and
	// the three below are omitted when empty, so the spec of a microVM run
	// encodes as it did before they existed.
	Isolation string `json:",omitempty"`
	// IsolationSetting is what chose process isolation, as the ISOLATION
	// row's Setting prints it and a refusal quotes it: --isolation process,
	// BRIG_ISOLATION=process or its agent-scoped name, isolation: process in
	// profile <name>, or the isolation sandbox <vm> was booted with. Empty
	// when Isolation is not process.
	IsolationSetting string `json:",omitempty"`
	// LoopbackPorts are the host loopback ports a process sandbox on macOS
	// may reach: the broker's, when the run has routes. Each becomes hull's
	// --allow-loopback-port, which Seatbelt fixes into the profile at boot.
	// Every other run ignores it, since a microVM or a Linux process reaches
	// the broker through its gateway.
	LoopbackPorts []int `json:",omitempty"`
	// ExecHost is a host binary a process sandbox runs as its agent, from the
	// profile's process.execHost. On macOS it runs instead of an image: on a
	// hull whose --idle takes --exec-host (ProcessCaps.IdleExecHost) hull
	// binds and pins it and its init idles, and on an older one hull runs
	// /bin/sleep as the instance's command; brig execs this path either way,
	// so the image plays no part. On Linux the image runs, and hull binds the
	// binary, or brig shares its directory (see CheckLinuxExecHost). Ignored
	// by a microVM.
	ExecHost string `json:",omitempty"`
	// ExecHostDir is the absolute host directory that holds ExecHost, from
	// the profile's process.execHostDir. On Linux the sandbox reads it in
	// place of the binary alone, or of the binary's own directory: hull's
	// --exec-host-dir on a hull whose --idle takes --exec-host, and otherwise
	// shared read-only at its own path, since hull's --shared-dir takes no
	// single file. hull refuses --exec-host-dir outside Linux, and so does
	// brig, before the boot. Empty means unset.
	ExecHostDir string `json:",omitempty"`
	// Notice is where a long operation says, in one line, that it has started
	// and that it is done.
	//
	// Separate from Progress because the two answer different questions. The
	// stream is detail and waits to be asked for; a download that takes a
	// minute has to say so whether or not anyone asked, or the terminal looks
	// hung. nil is silence.
	//
	// A Notice that implements Spinner shows the operation while it runs
	// instead of printing the two lines. A writer wrapped around one prints
	// the lines. See announce.
	Notice io.Writer
}

// ExecSpec is a request to run something inside a sandbox.
type ExecSpec struct {
	Name    string
	Cmd     []string
	Cwd     string
	TTY     bool
	Env     []Var
	Counted bool
	// Stdin, when set, is fed to the command inside the guest. It is how a
	// credential reaches the guest without appearing in argv: the guest agent
	// logs every exec's argv, and on some backends that log is a host file
	// that outlives the sandbox. Only Feed reads it.
	Stdin io.Reader
	// User runs the command as a guest user other than the image's own --
	// "root", for the one privileged exec that mounts the tmpfs. Empty leaves
	// the image's configured user, which is what every other exec wants.
	User string
	// Ctx bounds Output when set. A caller that questions a guest it suspects
	// is wedged sets it, and its deadline wins over any longer one the runtime
	// keeps of its own. Nil leaves the runtime's own bound, or none. hull
	// applies it to Probe and Feed as well, since they share one agent call;
	// nerdctl reads it in Output only.
	Ctx context.Context
	// Timeout, when set, is how long Output waits for the command, in place of
	// the bound the runtime keeps of its own. That bound is sized for a
	// question the guest answers at once, and a command that does work, such
	// as an install, outlasts it. Ctx still ends the call sooner. hull applies
	// it to Probe and Feed as well, since they share one agent call; nerdctl
	// reads it in Output only.
	Timeout time.Duration `json:",omitempty"`
	// Relay, when set, runs the exec that Attach hands down, in place of
	// giving the child brig's own terminal. It receives the argv and
	// environment Replace would have exec'd, and is called only once they are
	// built. It may return ErrRelayDeclined before it has run anything, and
	// Attach then hands the process over as Replace does. hull's Attach honours
	// it; the nerdctl adapter does not, so a caller sets it only for hull.
	Relay func(argv, env []string) (int, error) `json:"-"`
}

// ErrRelayDeclined is what a Relay returns, before it has run anything, to say
// the run goes the way it would with no relay.
var ErrRelayDeclined = errors.New("runtime: the relay declined the run")

// Egress is a sandbox's outbound rule set as the runtime takes it: a default
// verdict and the rules that beat it. Deny beats Allow beats Default.
//
// The same shape as policy.Egress rather than the type itself, so the runtime
// adapters do not depend on the policy package or on how a policy document is
// spelled. What each field means lives on policy.Egress, which is where
// anyone writing one will be reading.
type Egress struct {
	Default string
	Allow   []Rule
	Deny    []Rule
	// Divert is the connections handed to brig's injector instead of being
	// routed. The zero value diverts nothing. A guest that reaches the
	// broker at brig.internal needs one. It needs a network of the
	// sandbox's own, like the rules. hull diverts at its gateway, and
	// nerdctl at the sandbox's table.
	Divert Divert
}

// Divert asks the runtime to hand a sandbox's TCP connections to some
// destinations, unmodified, to the injector's unix socket. A destination it
// cannot divert refuses the run. See internal/divert for the contract.
type Divert struct {
	// Routes are the diverted destinations.
	Routes []DivertRoute
	// Socket is the injector's unix socket for this sandbox, on the host.
	Socket string
	// BrigInternal asks the runtime to route brig.internal to the broker: to
	// answer the name with the address of the sandbox's own gateway, which
	// BrigInternalAddr reports, and to divert that address on
	// BrigInternalPort to Socket. Every other port of it is refused.
	BrigInternal bool
	// Hosts are the names of the host routes, sorted, which the runtime
	// answers with the same address as brig.internal. Set only with
	// BrigInternal.
	Hosts []string
}

// The name a guest reaches the broker by, and the one port of it that is
// served.
const (
	BrigInternalName = "brig.internal"
	BrigInternalPort = 443
)

// LinkLocalDivert is where a guest reaches the routes that vend: the ECS
// container credentials address, in plain HTTP. The AWS SDKs' container
// provider takes plain HTTP from loopback and a few link-local addresses
// alone. A run with a route that vends diverts it beside brig.internal.
var LinkLocalDivert = DivertRoute{Host: "169.254.170.2", Port: 80}

// linkLocal reports whether d diverts an address in 169.254.0.0/16.
func (d Divert) linkLocal() bool {
	return slices.ContainsFunc(d.Routes, func(r DivertRoute) bool {
		a, err := netip.ParseAddr(r.Host)
		return err == nil && a.IsLinkLocalUnicast()
	})
}

// BrigInternalRouter is a runtime that can route brig.internal from its
// guest to the broker.
type BrigInternalRouter interface {
	// BrigInternalAddr returns the address the guest of sandbox name
	// resolves brig.internal to: its own gateway's. The broker serves
	// brig.internal on connections to it, and never dials it. It may create
	// the sandbox's network, and never boots the sandbox.
	BrigInternalAddr(name string) (netip.Addr, error)
}

// on returns the diverted destinations, with port BrigInternalPort of gw when
// brig.internal is routed.
func (d Divert) on(gw netip.Addr) []DivertRoute {
	routes := slices.Clone(d.Routes)
	if d.BrigInternal {
		routes = append(routes, DivertRoute{Host: gw.String(), Port: BrigInternalPort})
	}
	return routes
}

// DivertRoute is one diverted destination: a host name or an IPv4 address,
// and a TCP port.
type DivertRoute struct {
	Host string
	Port int
	// Mode is the route mode that asked for the divert, or "". A refusal of
	// the divert names it.
	Mode v1alpha1.RouteMode
}

// refusal is the property a refusal of d names, and how to do without it: the
// route mode of its first destination that names one, or else the endpoint
// mode, which diverts brig.internal.
func (d Divert) refusal() (Property, string) {
	for _, r := range d.Routes {
		if r.Mode != "" {
			return RouteModeProperty(r.Mode), "use mode: endpoint"
		}
	}
	return RouteModeProperty(v1alpha1.ModeEndpoint), "detach the policy"
}

// requireDiverts refuses the destinations of d that path does not serve, by
// the route mode of each, and any of them on a run with no network.
func requireDiverts(spec RunSpec, path RunPath) error {
	for _, r := range spec.Egress.Divert.Routes {
		if r.Mode == "" {
			continue
		}
		if err := RequireRouteMode(r.Mode, path); err != nil {
			return err
		}
		if spec.Net == "none" {
			return &CapabilityError{Property: RouteModeProperty(r.Mode), Path: path, State: CannotEnforce,
				Why: "the runtime diverts the route's connections on the guest's network, and this run has none " +
					"(BRIG_NETWORK=offline)", Remedy: otherModeRemedy}
		}
	}
	return nil
}

// Setup is sandbox setup that a route mode registered in this build adds to a
// run. The runtime asks it to check the run before anything boots, and adds
// its arguments to the run command line.
type Setup interface {
	// Check refuses spec on path, or returns nil.
	Check(path RunPath, spec RunSpec) error
	// Args returns what the setup adds to the run command line of the
	// runtime on path, in that runtime's spelling.
	Args(path RunPath) ([]string, error)
}

// checkSetup refuses spec on path when any of its setup does.
func checkSetup(spec RunSpec, path RunPath) error {
	for _, s := range spec.Setup {
		if err := s.Check(path, spec); err != nil {
			return err
		}
	}
	return nil
}

// setupArgs returns the arguments spec's setup adds on path, in order.
func setupArgs(spec RunSpec, path RunPath) ([]string, error) {
	var args []string
	for _, s := range spec.Setup {
		a, err := s.Args(path)
		if err != nil {
			return nil, err
		}
		args = append(args, a...)
	}
	return args, nil
}

// Requested returns whether anything is diverted.
func (d Divert) Requested() bool { return len(d.Routes) > 0 || d.BrigInternal }

// Rule is one destination, by exactly one of the two spellings it can take: a
// glob on the name the guest resolves, or a range the address is matched
// against.
type Rule struct {
	Host string
	CIDR string
}

// Filtered reports whether any filtering was asked for. Default is the field
// that turns it on: rules with no default are rules nothing consults.
func (e Egress) Filtered() bool { return e.Default != "" }

// LogsSpec is a request to stream a sandbox's log.
//
// An options value rather than a parameter list, in the style of RunSpec and
// ExecSpec: the flags brig hands the runtime -- follow, tail -- are a set that
// grows, and threading them positionally is what makes an adapter and its
// caller drift.
type LogsSpec struct {
	Name string
	// Follow streams the log until the reader interrupts it. brig reads a log
	// here and does not own the sandbox, so an interrupt that reaches the
	// runtime must leave the sandbox running -- see the note on Logs.
	Follow bool
	// Tail is how many trailing lines to show, or -1 for all. -1 is both
	// runtimes' own default; a container runtime with no notion of a negative
	// count reads it as "all" rather than passing it through.
	Tail int
	// Out is where the log is written, as it arrives. The caller wraps it to
	// filter the terminal control sequences a runtime may have captured, unless
	// asked for the raw bytes.
	Out io.Writer
	// Err is where the runtime's own standard error goes, kept apart from Out
	// rather than merged into it. On hull that stream carries the runtime's
	// diagnostics and nothing else, so merging would write "instance not
	// found" into a redirect that was meant to hold a log; on a container
	// runtime it carries the guest's stderr, which a reader redirecting stdout
	// expects to still see on the terminal. The caller wraps this one too, so
	// the control-sequence filter covers both halves of the stream.
	Err io.Writer
	// Ctx bounds the read when set, for a caller on its way to a failure that
	// must not wait on a runtime that may be the reason for it. Nil is no bound,
	// which is what a reader following a log wants.
	Ctx context.Context
}

// VM is what a runtime reports about the virtual machine behind a sandbox.
// A field the runtime does not report is left zero.
type VM struct {
	// PID is the host process of the VMM, or of whatever the runtime puts in
	// front of it.
	PID int
	// MemMiB and CPUs are what the VM booted with. They are read from the
	// running VM, since a profile or a run line names what the next boot gets.
	MemMiB  int
	CPUs    int
	Backend string
	Status  string
	Started time.Time
	// LogFile is the host file that holds the guest console, when there is one.
	LogFile string
}

// VMInspector is implemented by a runtime that can describe the VM behind a
// sandbox. It is optional: a caller that finds no inspector says so.
type VMInspector interface {
	VM(ctx context.Context, name string) (VM, error)
}

// Instance is one sandbox as the runtime sees it.
type Instance struct {
	Name  string
	State string
}

// Runtime is the container mechanics brig delegates.
// FeedLimiter is a runtime whose Feed cannot carry more than MaxFeed bytes
// of stdin in one call. Optional: a runtime without the limit does not
// implement it or answers 0, and a caller hands the whole value to one Feed.
type FeedLimiter interface {
	MaxFeed() int
}

// Exister is a runtime that can say whether one sandbox exists, running or
// stopped. Exists returns false with a nil error only when the runtime says
// the sandbox is not there. Any other failure is an error.
//
// List is not enough for this: when `hull ps -a` fails, hull's List falls
// back to plain `hull ps`, and brig cannot tell whether that listing includes
// stopped sandboxes. A caller that deletes something because a sandbox is
// gone asks Exists.
// Optional: a runtime without it cannot vouch that a sandbox is gone.
type Exister interface {
	Exists(name string) (bool, error)
}

// NetworkInspector reads the network an existing sandbox was booted with,
// including a stopped sandbox. It lets sessions from before posture records
// keep an explicitly isolated or offline network without guessing from the
// old default. No record is written and no gateway is started by this read.
type NetworkInspector interface {
	// SandboxNetwork returns shared, isolated or none. Empty with no error
	// means the runtime confirmed the sandbox is absent; missing or unknown
	// network metadata is an error, never evidence of a shared network.
	SandboxNetwork(name string) (string, error)
}

// ProcessCaps is what a hull says its process sandbox does, as `hull version
// --json` prints it under capabilities.run (hull's docs/process-isolation.md,
// The init). A runtime that is not hull, and a hull older than a key, reads
// false for it, and brig passes none of the flags the key would allow.
type ProcessCaps struct {
	// Init is run.processInit and run.processIdle, which hull reports
	// together: hull starts a process sandbox under an init of its own, which
	// reaps what the agent leaves behind and forwards signals, so a stop is
	// prompt, and --idle has the init idle in place of the image's ENTRYPOINT
	// and CMD, so brig hands no keepalive. A hull that reports one key
	// without the other, which no released hull does, reads false here and
	// gets the keepalive, as a hull older than both does.
	Init bool
	// Userns is run.processUserns, read on Linux only: hull runs a process
	// sandbox in a user namespace when the host maps one for the invoking
	// user, and says per run, in inspect, whether it did.
	Userns bool
	// Proxy is run.processProxy, read on macOS only and only when Init
	// holds: a process sandbox there joins a hull network gateway of its own
	// with --gateway-sock, and reaches the network through that gateway's
	// HTTP proxy, which enforces its egress rules. hull's --init none has no
	// init to hold the gateway, so the proxy needs it.
	Proxy bool
	// IdleExecHost is run.processIdleExecHost, read only when Init holds:
	// hull's --idle takes --exec-host, so an execHost run hands hull the
	// binary to bind and pin, and hull checks its sha256 at every exec. On
	// Linux hull binds the file alone, or --exec-host-dir, in place of the
	// directory brig shares without it; on macOS the run is the --exec-host
	// run itself, in place of the /bin/sleep keepalive. Without it an execHost
	// run takes the command line from before.
	IdleExecHost bool
}

// ProcessCapsReporter is a runtime that can say what its process sandbox
// does. hull is one.
//
// Optional: a runtime without it reports no capability, and every process
// run on it takes today's command line.
type ProcessCapsReporter interface {
	ProcessCaps() ProcessCaps
}

// ProcessCapabilities is what rt says its process sandbox does, and the zero
// value for a runtime that says nothing.
func ProcessCapabilities(rt Runtime) ProcessCaps {
	if r, ok := rt.(ProcessCapsReporter); ok {
		return r.ProcessCaps()
	}
	return ProcessCaps{}
}

// ProcessRecord is what `hull inspect <name>` prints of a process instance
// that the capabilities do not say: what this run got. Each field is as hull
// printed it, and empty when it printed none, which is every hull older than
// the field.
type ProcessRecord struct {
	// Init names the init the instance runs under, "hull" for hull's own,
	// or "none" for --init none.
	Init string
	// Userns is whether the instance runs in a user namespace, "on" or
	// "off", on Linux.
	Userns string
	// UsernsFallback is why an instance that could have one runs without a
	// user namespace, as hull said it.
	UsernsFallback string
	// ProxyAddr is the address of the gateway's HTTP proxy a macOS process
	// instance reaches the network through. It is read to tell a proxy
	// member from a sandbox with no network, and is never shown.
	ProxyAddr string
	// LoopbackAddr is the loopback address hull keeps out of the proxy
	// (NO_PROXY), where the broker's routes are reached.
	LoopbackAddr string
}

// ProcessInspector is a runtime that can read a process sandbox's record.
// hull is one, on top of `hull inspect`, and refuses another instance's
// record rather than read it as this one's.
type ProcessInspector interface {
	ProcessRecord(name string) (ProcessRecord, error)
}

type Runtime interface {
	// Kind is the backend name, e.g. "hull" or "nerdctl".
	Kind() string
	// Bin is the executable actually being driven.
	Bin() string
	// Isolation reports what a sandbox this runtime boots actually stands on:
	// a kernel of its own, the host's, or something brig cannot establish.
	//
	// spec is the part of the run the answer turns on: the backend, the
	// rootfs type and whether the image boots on a kernel brig supplies. The
	// caller passes the same values it later boots with, so the row names the
	// hypervisor and the rootfs the runtime is handed. The spec is partial,
	// because the envelope prints before the rest of the run is resolved. A
	// field the runtime has no flag for, like RootfsType on nerdctl, is left
	// out of the answer.
	//
	// On the interface rather than an optional one asserted for, unlike
	// NetworkPruner: every runtime knows what it gives a guest, and a backend
	// that silently reported nothing would be read as a sandbox with no
	// boundary worth naming.
	Isolation(spec RunSpec) Isolation
	// Running reports whether a sandbox of this name is up, and returns an
	// error when it could not find out at all.
	//
	// Three answers, not two, because a runtime that cannot be asked -- a binary
	// that is not there, a permission error, a daemon that is down -- is not a
	// runtime saying no. Both adapters used to fold the failure into false, so a
	// broken runtime read as an empty machine and EnsureRunning booted a second
	// sandbox onto a workspace the first was still holding (#49). A caller that
	// cannot tell must not boot: false with a non-nil error means "unknown", and
	// the boolean says nothing.
	Running(name string) (bool, error)
	// List returns every sandbox the runtime knows about, running or not.
	List() ([]Instance, error)
	// Run boots a sandbox, detached.
	Run(spec RunSpec) error
	// PinsDigest reports whether Run honours RunSpec.Digest -- that is, whether
	// this runtime's store is addressable by digest, so that booting
	// Image@Digest boots that exact object and resolves it against the local
	// store the way containerd does. brig only claims digest-level verification
	// on a runtime that returns true; on one that returns false it verifies and
	// boots the tag, and says so, rather than promise bytes it cannot pin.
	PinsDigest() bool
	// LocalDigest reports the digest the local store already holds for ref, or
	// "" when it holds nothing under that reference or cannot say. It is how the
	// verify path learns that the copy on disk is a different object from the
	// one the registry serves. Only meaningful on a PinsDigest runtime; the
	// caller does not ask the others.
	LocalDigest(ref string) (string, error)
	// Probe runs a command and reports only whether it succeeded, with all
	// output discarded. Used for reachability checks.
	Probe(spec ExecSpec) bool
	// Output runs a command and returns its stdout.
	Output(spec ExecSpec) (string, error)
	// Feed runs a command with spec.Stdin on its standard input and discards
	// its output, returning only whether it succeeded. The one method that
	// carries a value into the guest off the command line.
	Feed(spec ExecSpec) error
	// Replace hands this process over to the runtime: the exec'd binary takes
	// the terminal, the signals and the exit status. It does not return on
	// success. This is how the agent's own TUI gets a real tty without brig
	// sitting in the middle of it.
	Replace(spec ExecSpec) error
	// Attach runs the exec as a child of brig instead of replacing brig with
	// it: brig's own stdin, stdout and stderr are inherited, brig waits, and the
	// child's exit status is returned. A child killed by a signal is reported as
	// 128 plus the signal number, the shell's convention.
	//
	// It is the counterpart to Replace for a caller that has to survive the exec
	// to report on it -- which is what --json needs and Replace, having left
	// nothing of brig behind, cannot do. Both build their command from the same
	// function, so the terminal handover and the child cannot drift. See
	// RunAttached and the note on Replace.
	Attach(spec ExecSpec) (int, error)
	// Stop stops a sandbox, and Remove clears the instance holding the name.
	Stop(name string) error
	Remove(name string) error
	// Logs streams a sandbox's log to spec.Out, following until interrupted
	// when spec.Follow is set. This reads a log; it does not own the sandbox, so
	// an interrupt reaching the runtime leaves the sandbox running.
	Logs(spec LogsSpec) error
	// LogsHint is the command to suggest when a sandbox will not come up. It is
	// kept beside Logs rather than replaced by it: a boot that never became a
	// sandbox brig can drive still has a runtime command worth naming, and it is
	// the second half of the advice `brig logs` leads.
	LogsHint(name string) string
}

// Preference is what a profile asked for. A setting in the environment beats
// it, which is brig's usual order: a flag, then BRIG_*, then the profile.
type Preference struct {
	// Bin is the runtime binary a profile named, if any.
	Bin string
}

// Detect picks a runtime for this host, with nothing asked of it.
//
// The commands that work across every sandbox rather than one profile's --
// listing them, removing them all -- use this: there is no profile in hand to
// take a preference from.
func Detect() (Runtime, error) { return DetectFor(Preference{}) }

// DetectFor picks a runtime, honouring what a profile asked for.
//
// BRIG_RUNTIME forces the backend (hull | nerdctl) and BRIG_RUNTIME_BIN forces
// the executable, which is how you point brig at a build that is not on PATH.
// A profile's runtimeBin does the same thing without a variable per shell, and
// loses to the variable when both are set. Whichever named the binary, it is
// resolved and checked here, before any of it is run: a runtime that is not
// there is refused with the setting that named it, rather than reaching the
// first exec as a sandbox brig cannot tell the state of.
func DetectFor(pref Preference) (Runtime, error) {
	kind := os.Getenv("BRIG_RUNTIME")
	if kind == "" {
		kind = defaultKind()
	}
	bin := os.Getenv("BRIG_RUNTIME_BIN")
	setting := ""
	switch {
	case bin != "":
		resolved, err := runtimeBinFromEnv(bin)
		if err != nil {
			return nil, err
		}
		bin, setting = resolved, "BRIG_RUNTIME_BIN"
	case pref.Bin != "":
		resolved, err := runtimeBinFromProfile(pref.Bin)
		if err != nil {
			return nil, err
		}
		bin, setting = resolved, "this profile's runtimeBin"
	}
	var rt Runtime
	var err error
	switch kind {
	case "hull":
		rt, err = newHull(bin)
	case "nerdctl":
		rt, err = newNerdctl(bin)
	default:
		return nil, fmt.Errorf("%w: unknown BRIG_RUNTIME %q (want hull or nerdctl)", ErrBadRuntime, kind)
	}
	if err != nil {
		return nil, err
	}
	if setting != "" {
		if other := otherRuntimeBin(kind, rt); other != "" {
			return nil, fmt.Errorf("%w: brig drives %s here, and %s is %s, which is %s. "+
				"Point %s at %s, or unset it", ErrBadRuntime, kind, setting, bin, other, setting, kind)
		}
	}
	telemetry.SetRuntime(rt.Kind())
	return rt, nil
}

// OnPath reports whether the binary brig looks the runtime of kind up under
// is on PATH. It is not whether the runtime is installed: BRIG_RUNTIME_BIN and
// a profile's runtimeBin reach a binary PATH does not hold. brig words a
// refusal by it and acts on nothing it says. A kind brig does not know reads
// as on PATH.
func OnPath(kind string) bool {
	switch kind {
	case "hull", "nerdctl", "docker":
		_, err := exec.LookPath(kind)
		return err == nil
	}
	return true
}

// otherRuntimeBin names the runtime that a binary named by a setting is,
// when that is not the runtime brig drives it as, and is "" otherwise.
//
// The runtime and its binary are two settings, and nothing tied them: a shell
// that sourced the bundle's environment for nerdctl and then exported
// BRIG_RUNTIME=hull drove nerdctl as hull. brig doctor printed nerdctl's
// version as hull's, and a run failed on nerdctl's answer to a hull command.
//
// A binary is known by its name, and a hull of another name by the first
// word of its --version too: a wrapper of another name is still caught when it
// runs nerdctl or docker. A binary named hull is taken by its name. Reading
// its --version is a process that brig on macOS otherwise does not start on a
// verb such as info or env, and a binary of that name is the build the
// setting means. A binary that names neither runtime passes, since a build or
// wrapper may print anything. The nerdctl adapter drives docker as well, so
// docker is the other runtime only to hull.
func otherRuntimeBin(kind string, rt Runtime) string {
	base := filepath.Base(rt.Bin())
	switch kind {
	case "hull":
		if base == "nerdctl" || base == "docker" {
			return base
		}
		h, ok := rt.(*hull)
		if !ok || base == "hull" {
			return ""
		}
		if f := strings.Fields(h.version()); len(f) > 0 {
			switch word := strings.ToLower(f[0]); word {
			case "nerdctl", "docker":
				return word
			}
		}
	case "nerdctl":
		if base == "hull" {
			return "hull"
		}
	}
	return ""
}

// runtimeBinFromProfile resolves the path a profile named.
//
// A leading ~ is expanded, because this field is written by hand in a config
// file and that is where people write one. The path is checked here so a
// mistyped one is reported against the profile that carries it, rather than
// surfacing later as a failed exec with no hint about where the path came
// from.
func runtimeBinFromProfile(bin string) (string, error) {
	if strings.HasPrefix(bin, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot expand %q: no home directory: %w", bin, err)
		}
		bin = filepath.Join(home, bin[2:])
	}
	if err := runnable(bin); err != nil {
		return "", fmt.Errorf("%w: this profile's runtimeBin is %s, %w", ErrBadRuntime, bin, err)
	}
	return bin, nil
}

// runtimeBinFromEnv resolves what BRIG_RUNTIME_BIN names.
//
// The variable used to be taken as given, which meant a value that was not
// there reached the first exec instead of being refused: the failure surfaced
// as a sandbox brig could not tell the state of, and reported the variable
// nowhere (#139). It is the same mistake a profile's runtimeBin makes and it
// is checked the same way, in the one place below, with the setting the reader
// has to fix named rather than the profile.
//
// A bare name is a PATH lookup, because that is what BRIG_RUNTIME_BIN=hull has
// always meant to the exec underneath and to anyone writing it. exec.LookPath
// does that lookup and its own executable test, so a name it resolves is
// already known to be runnable; the check below then covers the path it
// returned and every value that named a path to begin with. Unlike the
// profile's field a leading ~ is not expanded: this one is read by a shell
// first, and a shell that did not expand it meant the literal directory.
func runtimeBinFromEnv(bin string) (string, error) {
	path := bin
	if !strings.ContainsRune(bin, filepath.Separator) {
		found, err := exec.LookPath(bin)
		if err != nil {
			return "", fmt.Errorf("%w: BRIG_RUNTIME_BIN is %s, which is not on PATH: %w", ErrBadRuntime, bin, err)
		}
		path = found
	}
	if err := runnable(path); err != nil {
		return "", fmt.Errorf("%w: BRIG_RUNTIME_BIN is %s, %w", ErrBadRuntime, bin, err)
	}
	return path, nil
}

// runnable reports why a path cannot be driven as a runtime, or nil when it
// can: it is on disk, it is not a directory, and it carries an execute bit.
//
// One function for both callers, phrased as the clause that follows the name
// of whatever carried the path, so each says which setting is wrong while the
// test itself is written once. Two copies is how the variable came to be
// trusted where the profile's field was not.
func runnable(bin string) error {
	info, err := os.Stat(bin)
	if err != nil {
		return fmt.Errorf("which is not there: %w", err)
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return errors.New("which is not an executable")
	}
	return nil
}

// envInArgv is the escape hatch for a runtime build that does not yet take a
// bare KEY. It puts values back on the command line, where `ps` can read
// them, so it is opt-in and says so.
func envInArgv() bool { return os.Getenv("BRIG_ENV_ARGV") == "1" }

// runtimeReads reports whether the runtime process reads a variable of this
// name for itself.
//
// A guest value for such a name cannot travel in the runtime's own
// environment, because there it changes what the runtime does. hull keeps its
// store under HOME and finds hvi on PATH, and a rootless nerdctl reads its
// registry config under HOME and its sockets under XDG_RUNTIME_DIR. So the
// value goes in argv as NAME=value, whatever BRIG_ENV_ARGV says.
//
// None of these names carries a credential. A runtime's own namespace can, so
// it is left out: hull reads a registry token from HULL_REGISTRY_TOKEN.
func runtimeReads(name string) bool {
	switch name {
	case "HOME", "PATH", "TMPDIR":
		return true
	}
	return strings.HasPrefix(name, "XDG_")
}

// inArgv is the single rule for whether a value travels on the command line:
// the runtime reads the name for itself, or the hatch puts it there. A Var
// marked Secret is never on the command line.
//
// Written once because two callers need it. splitEnv builds the command line
// from it, and ArgvExposed reports the hatch's part of it before anything is
// spawned. A report derived from a second copy of the rule is a report that
// can be wrong in exactly the case it exists for.
func inArgv(v Var) bool { return (runtimeReads(v.Name) && !v.Secret) || hatchExposes(v) }

// hatchExposes reports whether BRIG_ENV_ARGV is what puts this value on the
// command line: the hatch is on, brig did not resolve the value on the user's
// behalf, and the runtime does not read the name for itself.
func hatchExposes(v Var) bool { return envInArgv() && !v.Secret && !runtimeReads(v.Name) }

// ArgvExposed names the variables whose values BRIG_ENV_ARGV puts on the
// runtime's command line, in the order they were given. It returns nothing
// when the hatch is off, and never names a Var marked Secret: splitEnv keeps
// those off the command line whatever the setting says.
//
// It does not name HOME, PATH, TMPDIR or an XDG_ variable. Those are on the
// command line on every run, hatch or not, and none of them is a credential.
// Naming HOME on every run would bury the names this report is for.
//
// Exported so the exposure can be said out loud before the runtime is invoked.
// BRIG_ENV_ARGV is opted into once, in a shell profile, and then remembered by
// nobody: months later such a run looks like every other one, and the only
// places the difference shows are `ps` and the host's own argv log, neither of
// which anyone reads until after something has gone wrong. The names are what
// a caller can act on; the values stay here.
func ArgvExposed(vars []Var) []string {
	var names []string
	for _, v := range vars {
		if hatchExposes(v) {
			names = append(names, v.Name)
		}
	}
	return names
}

// splitEnv turns guest variables into the argv flags and the child-process
// environment that carry them. See inArgv for which values go in argv.
//
// A Var marked Secret with a name the runtime reads for itself is refused. It
// cannot go in argv, which the guest agent logs, and it cannot go in the
// runtime's environment, where it would redirect the runtime.
func splitEnv(flag string, vars []Var) (args []string, env []string, err error) {
	for _, v := range vars {
		if v.Secret && runtimeReads(v.Name) {
			return nil, nil, fmt.Errorf("%s cannot come from a stored secret: the runtime "+
				"reads %s for itself, so brig passes its value on the command line, where a "+
				"stored secret never goes. Bind %s with value: or ref: env.<name> instead",
				v.Name, v.Name, v.Name)
		}
		if inArgv(v) {
			args = append(args, flag, v.Name+"="+v.Value)
			continue
		}
		args = append(args, flag, v.Name)
		env = append(env, v.Name+"="+v.Value)
	}
	return args, env, nil
}

// withDigest rewrites image to name digest in place of its tag, so the runtime
// boots the exact object verify checked. An empty digest leaves image as it is:
// a runtime that cannot pin, or a path that resolved no digest, still boots the
// tag it was given.
//
// A digest and a tag do not coexist on a reference, so the tag goes first: an
// existing @digest is replaced, and a trailing :tag is cut -- but not a ":port"
// on the registry host, which the slash after the colon distinguishes from a
// tag. verify.refWithDigest does the same for the reference cosign checks; the
// two are kept apart because this one speaks the runtime's ref grammar and that
// one cosign's, and neither package should reach into the other for six lines.
func withDigest(image, digest string) string {
	if digest == "" {
		return image
	}
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	} else if i := strings.LastIndexByte(image, ':'); i >= 0 && !strings.Contains(image[i+1:], "/") {
		image = image[:i]
	}
	return image + "@" + digest
}

// telemetryEnv is the telemetry environment of one hull call.
//
// brig sends its own command event, so hull never sends one for a call brig
// makes. An operation the user asked for -- the boot, the handover, a stop --
// still reports what only hull sees: the start, the VM's lifetime and its
// resource use. Those events carry brig's product and version, and hull's own
// version as runtime_version. Everything else brig runs is plumbing, and hull
// sends nothing for it.
//
// hull follows the answer brig read at startup. When brig is not counting,
// because nobody has answered or the answer is no, every call is suppressed.
// hull never asks the question under brig: a non-empty suppress list tells it
// the caller owns it. DO_NOT_TRACK and the runtime's own opt-out pass through
// untouched and always win.
func telemetryEnv(counted bool) []string {
	env := []string{"HULL_TELEMETRY_PRODUCT=" + telemetry.Product}
	if counted && telemetry.Counting() {
		return append(env,
			"HULL_TELEMETRY_SUPPRESS=command",
			"HULL_TELEMETRY_VERSION="+telemetry.Version())
	}
	return append(env, "HULL_TELEMETRY_SUPPRESS=1")
}

// mergeEnv layers additions onto the current environment, last one winning.
func mergeEnv(additions ...[]string) []string {
	seen := map[string]int{}
	out := append([]string(nil), os.Environ()...)
	for i, kv := range out {
		if k, _, ok := strings.Cut(kv, "="); ok {
			seen[k] = i
		}
	}
	for _, add := range additions {
		for _, kv := range add {
			k, _, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			if i, dup := seen[k]; dup {
				out[i] = kv
				continue
			}
			seen[k] = len(out)
			out = append(out, kv)
		}
	}
	return out
}

// withoutEnv is env with every entry for key removed. mergeEnv starts from
// brig's own environment, so a variable brig means to withhold from a child
// has to be taken out after the merge.
func withoutEnv(env []string, key string) []string {
	out := env[:0:0]
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); k != key {
			out = append(out, kv)
		}
	}
	return out
}

// sandboxPrefix is the mark every sandbox brig starts carries, and so the mark
// on anything else brig creates for one. cmd/brig enforces it on the name; the
// adapters read it back to recognise their own leftovers.
const sandboxPrefix = "brig-"

// RunChecker is a runtime that can refuse a run it cannot honour, before
// anything is started.
//
// Separate from Run because the refusal has to reach the path where Run is
// never called. A sandbox that is already up is joined rather than booted, and
// a check that lived only inside Run would let exactly the runs it exists to
// stop through: a policy on a backend that cannot enforce it is refused on the
// first `brig run` and waved past on the second.
//
// Optional on the same terms as NetworkPruner. A runtime that can honour
// anything asked of it needs no stub to say so.
type RunChecker interface {
	// CanRun reports what this backend cannot honour about the run, or nil.
	CanRun(spec RunSpec) error
}

// BackendNamer is a runtime that can name the backend a run boots on, when
// that is not always the one asked for. The Linux runtime is one: vz exists on
// macOS only, and a generic boot asking for it boots on the bundle's hvi there.
// A run that names no backend to the runtime reports "".
//
// Optional: a runtime without it boots what was asked for, and brig plan
// reports that.
type BackendNamer interface {
	Backend(spec RunSpec) string
}

// NetworkChecker is a runtime that can say whether a sandbox already running
// is on the network, and under the rules, that a run is asking for.
//
// It exists because both are fixed at boot. A gateway reads its subnet and its
// egress rules once, when it starts, so a sandbox that is already up cannot be
// moved or told a new rule -- and a run that found it running and carried on
// would report a policy in the execution envelope that the live sandbox is not
// under. That is the exact failure the rest of this is built to prevent, so it
// is not one to leave on the one path that skips the boot.
//
// Optional for the same reason NetworkPruner is: a backend brig does not own
// the network of cannot answer, and should not grow a stub to say so. wrap
// asserts for it and treats a runtime that does not implement it as current.
type NetworkChecker interface {
	// NetworkStale reports whether the running sandbox differs from what this
	// run asks for. False when they agree, and when the backend has no way to
	// tell -- a restart nobody needs costs a boot, but a restart that is
	// skipped costs the promise.
	NetworkStale(name, hypervisor, net string, e Egress) bool
}

// NetworkPruner is a runtime that makes a network per sandbox and can tidy the
// ones nothing is on any more.
//
// Optional because it is not part of running a sandbox: a backend that makes
// no networks should not have to grow a stub method to say so. reset asserts
// for it and skips a runtime that does not implement it.
type NetworkPruner interface {
	// PruneNetworks removes the networks brig made that none of inUse is on,
	// and reports how many went.
	PruneNetworks(inUse []string) int
}

// SharedNetworkPruner is a runtime with one network for the whole host, which
// it can stop once no sandbox is on it.
//
// Apart from NetworkPruner because the question is different. inUse names
// sandboxes, and an isolated network has a record to match a name against.
// The shared network has no record of what is on it, and the list does not
// say which network a sandbox is on. The runtime decides from what it can see
// of the host, so this takes no list.
//
// Optional for the same reason NetworkPruner is.
type SharedNetworkPruner interface {
	// PruneSharedNetwork stops the shared network when nothing is on it, and
	// reports whether it did.
	PruneSharedNetwork() bool
}
