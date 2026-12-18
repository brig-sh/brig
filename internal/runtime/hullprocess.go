package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// hull's process isolation: `hull run --isolation process` runs the sandbox
// as a host process, under Seatbelt (sandbox-exec) on macOS and under runc
// through containerd on Linux. The process shares the host kernel on both,
// which is the one fact the ISOLATION row and every refusal here lead with.
// See hull's docs/process-isolation.md.

// HullNoProcessError refuses a process run on a hull whose version report
// does not say its run takes --isolation. Such a hull refuses the flag at
// boot, or reads it as nothing and boots a microVM the reader did not ask
// for; neither is a process sandbox. The exit code is ErrBadRuntime's, the
// class for a runtime that cannot do what the run needs.
type HullNoProcessError struct {
	// Bin is the hull binary asked, and Have its version as --version
	// printed it, or "of unknown version".
	Bin, Have string
}

func (e *HullNoProcessError) Error() string {
	return fmt.Sprintf("hull at %s is %s, and its version report does not say its run takes --isolation; "+
		"process isolation needs a hull that does. Upgrade hull, or drop --isolation process", e.Bin, e.Have)
}

func (e *HullNoProcessError) Unwrap() error { return ErrBadRuntime }

// HullNoProcessSharesError refuses a process run on hull on Linux whose
// version report does not say run.processShares. brig mounts the workspace
// into a process sandbox there with --shared-dir, as the guest home, and
// such a hull refuses the share for a process: it runs the container as root
// with no user namespace. ErrBadRuntime's class, as HullNoProcessError.
type HullNoProcessSharesError struct {
	// Bin is the hull binary asked, and Have its version as --version
	// printed it, or "of unknown version".
	Bin, Have string
}

func (e *HullNoProcessSharesError) Error() string {
	return fmt.Sprintf("hull at %s is %s, and its version report does not say run.processShares, so it "+
		"shares no directory with a process sandbox on Linux; brig mounts the workspace into one and needs a "+
		"hull that does. Upgrade hull, or drop --isolation process", e.Bin, e.Have)
}

func (e *HullNoProcessSharesError) Unwrap() error { return ErrBadRuntime }

// The run paths of a process sandbox. On macOS the boundary is Seatbelt.
// Without a gateway the sandbox reaches nothing on the network but the
// loopback ports hull is told to allow; on a hull that reports
// run.processProxy it joins a gateway of its own as a proxy member, which is
// macProcessProxyPath below. On Linux the process runs under runc in a
// network namespace joined to hull's gateway through a tap, so the gateway's
// rules and diverts hold as they do for a microVM there.
var (
	macProcessPath   = RunPath{"hull", "seatbelt"}
	linuxProcessPath = RunPath{"hull", "runc"}
)

// macProcessProxyPath is the run path of a process sandbox on macOS that
// joins a hull network gateway of its own as a proxy member, on a hull that
// reports run.processProxy. Seatbelt denies every connection but the one to
// the gateway's HTTP proxy, which enforces the sandbox's egress rules, so
// this path answers for them where macProcessPath cannot.
var macProcessProxyPath = RunPath{"hull", "seatbelt-proxy"}

// processKeepaliveMac is the argument of the command that keeps a process
// sandbox on macOS up: the instance lives as long as its command, and every
// exec happens beside it. BSD sleep takes whole seconds and no "infinity",
// so this is the largest value it takes, 2^31-1 seconds, some 68 years.
const processKeepaliveMac = "2147483647"

// processEgressWhy is why a process sandbox on macOS cannot enforce an allow
// rule that names a host or a range: Seatbelt's network filter matches
// loopback ports alone.
const processEgressWhy = "Seatbelt matches loopback ports only: a process sandbox on macOS reaches no IP " +
	"address but the broker's loopback port, so a host or cidr allow rule has nothing to apply to"

// processEgressRemedy is what to do about that refusal.
const processEgressRemedy = "Run it as a microVM (drop --isolation process), or keep the policy to " +
	"default: deny with routes"

// egressLinuxProcessWhy is why hull on Linux enforces the egress rules of a
// process sandbox: its network namespace reaches the host only through the
// gateway brig puts the rules on.
const egressLinuxProcessWhy = "brig puts the rules on the hull network gateway the process's network " +
	"namespace is joined to through a tap"

// endpointLinuxProcessWhy and endpointMacProcessWhy are why each process run
// path serves a route in mode endpoint.
const (
	endpointLinuxProcessWhy = "hull's gateway answers brig.internal with its own address and diverts port " +
		"443 of it to the broker, for a process sandbox joined to it through a tap"
	endpointMacProcessWhy = "the broker serves the route over loopback, on the one host port the process " +
		"sandbox may reach"
)

// checkPrintablePath refuses a path hull cannot be handed: one that is not
// absolute, that is not valid UTF-8, or that holds a rune that does not
// print, a control character below 0x20 or in the C1 range among them. hull
// writes these paths into a Seatbelt profile and onto its own command line,
// where such a rune would change what either says. what names the path in
// the refusal.
func checkPrintablePath(what, p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s %q is not an absolute path", what, p)
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("%s %q is not valid UTF-8, and hull takes no path that is not", what, p)
	}
	for _, r := range p {
		if r < 0x20 || (r >= 0x80 && r <= 0x9f) || !unicode.IsPrint(r) {
			return fmt.Errorf("%s %q holds U+%04X, a character that does not print, and hull takes no "+
				"path that holds one; rename it, or run the sandbox as a microVM", what, p, r)
		}
	}
	return nil
}

// hullInspect is what brig reads of `hull inspect <name>`.
type hullInspect struct {
	ID string `json:"id"`
	// Isolation is microvm or process. An instance hull recorded before it
	// had the field prints microvm, and a hull older than the field prints
	// none; both are microVMs.
	Isolation string `json:"isolation"`
	// LogFile is the instance's log, which a process instance keeps beside
	// its home and tmp: <store>/instances/<id>/{home,tmp,log}.
	LogFile string `json:"logFile"`
	// Init names the init a process instance runs under: hull, or none.
	// Empty on a hull older than its init.
	Init string `json:"init"`
	// Userns is on or off for a process instance on Linux, and
	// UsernsFallback why it is off when hull could have given one.
	Userns         string `json:"userns"`
	UsernsFallback string `json:"usernsFallback"`
	// ProxyAddr is the gateway's HTTP proxy a macOS proxy member reaches
	// the network through, and LoopbackAddr the loopback address hull keeps
	// out of that proxy. brig reads them and never prints either.
	ProxyAddr    string `json:"proxyAddr"`
	LoopbackAddr string `json:"loopbackAddr"`
	Boundary     struct {
		Type         string `json:"type"`
		SharedKernel bool   `json:"sharedKernel"`
		Mechanism    string `json:"mechanism"`
	} `json:"boundary"`
}

// readHullInspect decodes `hull inspect` output, and refuses one that is not
// the record of name: brig acts on what it reads here, and another
// sandbox's record would be the wrong answer, not a missing one.
func readHullInspect(out []byte, name string) (hullInspect, error) {
	var rec hullInspect
	if err := json.Unmarshal(out, &rec); err != nil {
		return hullInspect{}, fmt.Errorf("hull inspect %s printed something that is not its JSON record: %w", name, err)
	}
	if rec.ID != name {
		return hullInspect{}, fmt.Errorf("hull inspect %s printed the record of %q, not of %s", name, rec.ID, name)
	}
	return rec, nil
}

// ProcessRecord reads what `hull inspect` says of the process sandbox called
// name: its init, its user namespace and its proxy. It makes hull a
// ProcessInspector, and refuses another instance's record as readHullInspect
// does.
func (h *hull) ProcessRecord(name string) (ProcessRecord, error) {
	out, err := h.inspect(name)
	if err != nil {
		return ProcessRecord{}, err
	}
	rec, err := readHullInspect(out, name)
	if err != nil {
		return ProcessRecord{}, err
	}
	return ProcessRecord{Init: rec.Init, Userns: rec.Userns, UsernsFallback: rec.UsernsFallback,
		ProxyAddr: rec.ProxyAddr, LoopbackAddr: rec.LoopbackAddr}, nil
}

// parseHullInspect is the isolation of the sandbox called name, from what
// `hull inspect` printed for it. A process record names the mechanism hull
// recorded and the running sandbox as the setting to change, since nothing
// in the environment changes a guest that is up. An isolation brig does not
// know is unknown, never a microVM.
func parseHullInspect(out []byte, name string) (Isolation, error) {
	rec, err := readHullInspect(out, name)
	if err != nil {
		return Isolation{}, err
	}
	setting := fmt.Sprintf("the running sandbox %s (brig rm removes it, and the next run boots a new one)", name)
	switch rec.Isolation {
	case "", IsolationModeMicroVM:
		return Isolation{Boundary: BoundaryVM, Detail: "hull, in a sandbox that is already up"}, nil
	case IsolationModeProcess:
		mechanism := printable(rec.Boundary.Mechanism)
		if mechanism == "" {
			mechanism = "a host process"
		}
		detail := fmt.Sprintf("hull, %s, in a sandbox that is already up: the process shares the host kernel",
			mechanism)
		for _, phrase := range processRecordPhrases(rec) {
			detail += "; " + phrase
		}
		return Isolation{Boundary: BoundaryProcess, Setting: setting, Detail: detail}, nil
	default:
		return Isolation{Boundary: BoundaryUnknown, Setting: setting, Detail: fmt.Sprintf(
			"hull, in a sandbox that is already up: hull recorded its isolation as %q, which brig does not know",
			rec.Isolation)}, nil
	}
}

// processRecordPhrases is what a process record says the run got, as the
// ISOLATION row of a sandbox that is up names it: hull's init, the gateway's
// proxy, and the user namespace or why there is none. The proxy is named and
// its address never is, and what hull printed is quoted without a rune that
// does not print. A record from a hull older than the fields adds nothing.
func processRecordPhrases(rec hullInspect) []string {
	var out []string
	if rec.Init == "hull" {
		out = append(out, "under hull's init")
	}
	if rec.ProxyAddr != "" {
		out = append(out, "egress through its gateway's proxy")
	}
	switch rec.Userns {
	case "on":
		out = append(out, "in a user namespace")
	case "off":
		phrase := "without a user namespace"
		if why := strings.TrimSpace(printable(rec.UsernsFallback)); why != "" {
			phrase += ": " + why
		}
		out = append(out, phrase)
	}
	return out
}

// printable is s without the runes that do not print, a tab aside: what
// hull or a sandbox printed, quoted on brig's own output, where a control
// sequence would reach the terminal as brig's.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// platformHint adds what to do to a boot hull refused for the image's
// platform: a process sandbox on macOS runs a darwin/arm64 image, and the
// community images carry no such entry yet. stderr is what hull said.
func platformHint(err error, stderr string) error {
	if err == nil || !strings.Contains(stderr, "platform") || !strings.Contains(stderr, "darwin/") {
		return err
	}
	return fmt.Errorf("%w; the community images carry no darwin entry yet: use an image with one, "+
		"or name a host binary with process.execHost in the profile", err)
}

// processEgress refuses a process run on macOS whose policy its run path
// cannot enforce. caps is what the hull says its process sandbox does.
//
// On a hull that reports run.processProxy the sandbox joins a gateway of its
// own as a proxy member, and the gateway holds the rules, so the answer is
// macProcessProxyPath's for every posture: an isolated run is enforced there,
// and an offline one reaches no network and passes any rule.
//
// Without it, Seatbelt alone cannot enforce an allow rule that names a host
// or a range. A deny-only policy passes, since the sandbox reaches no address
// at all. The rules are read whatever spec.Net says, because such a hull is
// handed --net none for every process run there and requireEgress passes any
// rule on an offline run.
func processEgress(spec RunSpec, caps ProcessCaps) error {
	if caps.Proxy {
		return requireEgress(spec, macProcessProxyPath)
	}
	if !spec.Egress.Filtered() {
		return nil
	}
	for _, r := range spec.Egress.Allow {
		if r.Host != "" || r.CIDR != "" {
			return &CapabilityError{Property: EgressPolicy, Path: macProcessPath, State: CannotEnforce,
				Why: processEgressWhy, Remedy: processEgressRemedy}
		}
	}
	return nil
}

// processNoGateway is why a process sandbox on macOS publishes no port on a
// hull without run.processProxy, and processProxyNoAddress why a proxy member
// publishes none on one that has it: the gateway forwards a port to an
// address, and hull gives a proxy member none on its gateway.
const (
	processNoGateway      = "a process sandbox on macOS has no gateway to publish a port on"
	processProxyNoAddress = "a process sandbox on macOS joins its gateway as a proxy member, with no address " +
		"on it to publish a port to"
)

// errProcessNoWindow refuses a profile that opens a window, on either host.
var errProcessNoWindow = errors.New("this profile opens a graphical window, which a process sandbox cannot " +
	"show; run it as a microVM")

// processSupports is supports for a process run on macOS. It refuses, by
// name and before anything is started, what a Seatbelt process cannot carry:
// a window, the shared network, a published port, an egress rule it cannot
// enforce, a route at brig.internal, and a share hull would refuse. caps is
// what the hull says its process sandbox does: with caps.Proxy an isolated
// run joins a gateway of its own as a proxy member, and the refusals say so.
func processSupports(spec RunSpec, caps ProcessCaps) error {
	if spec.GUI {
		return errProcessNoWindow
	}
	if spec.ExecHostDir != "" {
		return errExecHostDirMacOS
	}
	if caps.Proxy {
		// hull's default network is the shared one, so an empty posture is
		// that one too.
		if spec.Net != "isolated" && spec.Net != "none" {
			return fmt.Errorf("a process sandbox on macOS joins a gateway of its own as a proxy member, and "+
				"never the %s network; run it with --network isolated or offline", orDefault(spec.Net, "shared"))
		}
	} else if spec.Net == "shared" {
		return errors.New("a process sandbox on macOS has no IP network; run it with --network isolated or offline")
	}
	if len(spec.Publish) > 0 {
		// A publication outlives the run that made it, so the record can
		// name one this command line did not ask for.
		why := processNoGateway
		if caps.Proxy {
			why = processProxyNoAddress
		}
		return fmt.Errorf("this sandbox publishes %s, and %s; withdraw it with `brig network unpublish`, "+
			"or run it as a microVM", spec.Publish[0], why)
	}
	if err := processEgress(spec, caps); err != nil {
		return err
	}
	// wrap never sets either on a process run there: the routes reach the
	// broker over its loopback port, on a proxy member too, whose gateway
	// diverts nothing. A caller that did is refused rather than handed a
	// sandbox nothing diverts for.
	if len(spec.Egress.Divert.Routes) > 0 || spec.Egress.Divert.BrigInternal {
		if caps.Proxy {
			return errors.New("brig does not route brig.internal to a process sandbox on macOS, nor divert " +
				"its connections: its routes reach the broker on its loopback port")
		}
		return errors.New("brig does not route brig.internal to a process sandbox on macOS, nor divert its " +
			"connections: it has no gateway, and reaches the broker on its loopback port alone")
	}
	home := userHome()
	for _, s := range spec.Shares {
		if err := checkPrintablePath("the shared directory", s.Host); err != nil {
			return err
		}
		if filepath.Clean(s.Guest) != filepath.Clean(s.Host) {
			return fmt.Errorf("hull mounts a volume at its own path only; %s is not %s", s.Guest, s.Host)
		}
		host := filepath.Clean(s.Host)
		for _, closed := range []string{home, "/Volumes"} {
			if closed != "" && (host == closed || within(closed, host)) {
				return fmt.Errorf("hull refuses a volume that is or holds %s; -v %s would be refused at boot",
					closed, s.Host)
			}
		}
		if !s.ReadOnly && !within(host, home) && !within(host, "/Volumes") {
			return fmt.Errorf("hull gives writes back only under your home and /Volumes; -v %s would be "+
				"refused at boot. Move it there, or run the sandbox as a microVM", s.Host)
		}
	}
	if err := checkBrigDirShares(spec.Shares); err != nil {
		return err
	}
	if spec.ExecHost != "" {
		if err := checkExecHost(spec, home); err != nil {
			return err
		}
	}
	return nil
}

// brigDirs are brig's own directories, which no process sandbox may see:
// the state directory (~/.brig, or BRIG_STATE_DIR), which holds the broker's
// keys under host/broker and every sandbox's home, and the gateway directory
// (~/.brig, or BRIG_GATEWAY_DIR), which holds the gateways' control
// sockets. Each as named and as it resolves, since Seatbelt and a bind mount
// both act on the resolved path.
func brigDirs() []string {
	var out []string
	add := func(d string) {
		d = filepath.Clean(d)
		for _, p := range []string{d, evalOr(d)} {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	if host, err := hostDir(); err == nil {
		add(filepath.Dir(host))
	}
	if gw, err := gatewayDir(); err == nil {
		add(gw)
	}
	return out
}

// evalOr is p with its links resolved, or p when it cannot be.
func evalOr(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

// brigDirOf is the directory of brigDirs that p is, holds, or lies under, as
// named or as it resolves, or "".
func brigDirOf(p string, under bool) string {
	for _, q := range []string{filepath.Clean(p), evalOr(p)} {
		for _, d := range brigDirs() {
			if q == d || within(d, q) || under && within(q, d) {
				return d
			}
		}
	}
	return ""
}

// checkBrigDirShares refuses a share that would show a process sandbox
// brig's own directories (brigDirs): a read-only one that is, holds or lies
// under one, and a read-write one that is or holds one. A read-write share
// under the state directory is the workspace, which is the sandbox's home
// there; a read-only one is nothing brig shares, and would open another
// sandbox's home or the broker's keys.
func checkBrigDirShares(shares []Share) error {
	for _, s := range shares {
		if d := brigDirOf(s.Host, s.ReadOnly); d != "" {
			return fmt.Errorf("the volume %s is, holds or lies under %s, brig's own state (the credential "+
				"broker's keys, the gateways' sockets, every sandbox's home), which a process sandbox must not "+
				"see; share another directory", s.Host, d)
		}
	}
	return nil
}

// hullStore is where hull keeps its store, the default of its --store-dir,
// which brig never passes: .hull/store under the home.
func hullStore(home string) string {
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".hull", "store")
}

// checkExecHost refuses, before the boot, a process.execHost that hull's own
// --exec-host checks refuse (hull's process_darwin.go, processPolicy), in
// brig's words. On a hull whose --idle takes --exec-host, hull is handed the
// binary and makes these checks itself, and this refuses the same binaries
// before anything starts. On an older hull brig hands hull /bin/sleep as the
// keepalive and execs the agent beside it, so hull is never asked about this
// binary: the checks are brig's to make, and they are hull's checks so a
// binary brig runs is one hull would run. The binary is checked at the path
// the profile names and at its real path, which is the one Seatbelt matches:
//
//   - inside hull's store, which holds the images and the other instances,
//     and the instance's own home and tmp, which it writes;
//   - inside a read-write share, the workspace or the project, which the
//     agent could change between the boot and an exec;
//   - under your home or /Volumes, in a directory that is or holds your
//     home, /Volumes or the store: hull opens the binary's directory for
//     read, and would open the whole of it. A directory that is your home
//     itself is the commonest case of it.
func checkExecHost(spec RunSpec, home string) error {
	bin := filepath.Clean(spec.ExecHost)
	paths := []string{bin}
	if real, err := filepath.EvalSymlinks(bin); err == nil && real != bin {
		paths = append(paths, real)
	}
	store := hullStore(home)
	var closed []string
	for _, root := range []string{home, "/Volumes", store} {
		if root != "" {
			closed = append(closed, root)
		}
	}
	under := func(p string) bool {
		for _, root := range closed {
			if within(p, root) {
				return true
			}
		}
		return false
	}
	for _, p := range paths {
		if err := checkPrintablePath("process.execHost", p); err != nil {
			return err
		}
		if store != "" && within(p, store) {
			return fmt.Errorf("process.execHost %s: the binary is inside hull's store %s, which holds the images "+
				"and the other instances and which a process sandbox must not see; put the binary outside it",
				spec.ExecHost, store)
		}
		for _, s := range spec.Shares {
			if host := filepath.Clean(s.Host); !s.ReadOnly && (p == host || within(p, host)) {
				return fmt.Errorf("process.execHost %s: the binary is inside %s, which the sandbox mounts "+
					"read-write as its workspace or its project, so the agent could change it; give it a "+
					"binary it cannot write, or run the sandbox as a microVM", spec.ExecHost, host)
			}
		}
		if dir := filepath.Dir(p); under(p) {
			for _, root := range closed {
				if dir == root || within(root, dir) {
					return fmt.Errorf("process.execHost %s: hull opens the binary's directory %s for read, and "+
						"that would open %s, which a process sandbox must not see; put the binary in a "+
						"directory of its own", spec.ExecHost, dir, root)
				}
			}
		}
		// After the checks above, whose words fit the home itself better.
		if d := brigDirOf(filepath.Dir(p), true); d != "" {
			return fmt.Errorf("process.execHost %s: hull opens the binary's directory %s for read, and it is, "+
				"holds or lies under %s, brig's own state (the credential broker's keys, the gateways' "+
				"sockets, every sandbox's home), which a process sandbox must not see; put the binary "+
				"elsewhere", spec.ExecHost, filepath.Dir(p), d)
		}
	}
	return nil
}

// linuxProcessSupports is linuxSupports for a process run on Linux, where
// the process joins hull's gateway as a microVM does, and mounts the
// workspace and the project with --shared-dir. hull takes a share for a
// process only from a uid that is not root, which CanRun has checked it
// reports (run.processShares) before this is asked. caps is what the hull
// says its process sandbox does.
func linuxProcessSupports(spec RunSpec, caps ProcessCaps) error {
	if spec.GUI {
		return errProcessNoWindow
	}
	// The binary runs inside the image, bound by hull or from its directory
	// shared read-only; see CheckLinuxExecHost.
	if err := CheckLinuxExecHost(spec, caps); err != nil {
		return err
	}
	if err := checkBrigDirShares(spec.Shares); err != nil {
		return err
	}
	if err := requireEgress(spec, linuxProcessPath); err != nil {
		return err
	}
	if err := requireDiverts(spec, linuxProcessPath); err != nil {
		return err
	}
	if spec.Egress.Divert.BrigInternal {
		if err := RequireRouteMode(v1alpha1.ModeEndpoint, linuxProcessPath); err != nil {
			return err
		}
		if spec.Net == "none" {
			return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: linuxProcessPath,
				State: CannotEnforce, Why: endpointOfflineWhy, Remedy: "Run it with a network, or detach the policy"}
		}
	}
	if err := checkSetup(spec, linuxProcessPath); err != nil {
		return err
	}
	if len(spec.Publish) > 0 && spec.Net == "none" {
		return offlinePublishError(spec.Publish)
	}
	return nil
}

// processRunArgs is the command line of a process run on macOS: what hull
// takes for one, and nothing it refuses (no --mem, --cpus, --hostname,
// --hypervisor, --shared-dir, gateway or boot asset flags). Pure, as runArgs
// is, so a test reads exactly what boots.
//
// The network is none whatever spec.Net says: Seatbelt gives the process no
// IP network, and the broker's loopback port, when the run has routes, is
// the one thing it reaches. gatewaySock is the control socket of the gateway
// the sandbox joins as a proxy member, or "": hull then has Seatbelt admit
// that gateway's HTTP proxy beside the loopback ports, and gives the process
// no address on the gateway, so --gateway-cidr is never passed. Each share
// is a volume at its own path.
//
// An ExecHost run names no image, so nothing is pulled. On a hull whose
// --idle takes --exec-host (execHostBound) the run is --idle --exec-host
// with the binary's real path and nothing after it: hull opens the binary's
// directory for read, pins its sha256 and checks it at every exec, and its
// init idles. On an older hull the instance's command is /bin/sleep from the
// host, and brig execs the agent binary beside it; hull opens the directory
// of the binary it runs, /bin, and no other. Either way brig execs the binary
// by the path the profile names, so a directory hull does not open, the
// agent's own on an older hull and the one a link sits in, is handed as a
// read-only volume when it is under the home, where Seatbelt closes reads.
// Elsewhere it is readable as the rest of the system is.
//
// caps is what the hull says its process sandbox does. On a hull whose init
// idles (caps.Init) an image run passes --idle and no command, and neither
// the image's ENTRYPOINT nor its CMD runs. Otherwise it ends in the sleep
// keepalive, as it did before hull had an init: the sleep replaces the CMD,
// and an ENTRYPOINT runs with it as its arguments (see checkProcessBoot).
func processRunArgs(spec RunSpec, caps ProcessCaps, gatewaySock string) (args, env []string, err error) {
	idle := processIdles(false, spec, caps)
	bound := execHostBound(spec, caps)
	args = []string{"run", "--detach", "--name", spec.Name,
		"--isolation", IsolationModeProcess,
	}
	if idle {
		args = append(args, "--idle")
	}
	args = append(args, "--net", "none")
	if gatewaySock != "" {
		args = append(args, "--gateway-sock", gatewaySock)
	}
	// A run that names no image pulls nothing. The keepalive run keeps the
	// flag it has always had, which hull ignores there.
	if !bound {
		args = append(args, "--pull", orDefault(spec.Pull, "missing"))
	}
	ports := append([]int(nil), spec.LoopbackPorts...)
	sort.Ints(ports)
	for i, p := range ports {
		if p < 1 || p > 65535 {
			return nil, nil, fmt.Errorf("loopback port %d is not a TCP port", p)
		}
		if i > 0 && ports[i-1] == p {
			continue
		}
		args = append(args, "--allow-loopback-port", strconv.Itoa(p))
	}
	for _, s := range spec.Shares {
		v := s.Host
		if s.ReadOnly {
			v += ":ro"
		}
		args = append(args, "-v", v)
	}
	realBin := ""
	if spec.ExecHost != "" {
		realBin = evalOr(filepath.Clean(spec.ExecHost))
		// Seatbelt checks the resolved path, so a binary that is a link into
		// another directory needs that directory open as well. A hull that
		// binds the binary opens that one itself.
		var dirs []string
		if d := filepath.Dir(filepath.Clean(spec.ExecHost)); !bound || d != filepath.Dir(realBin) {
			dirs = append(dirs, d)
		}
		if d := filepath.Dir(realBin); !bound && !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
		for _, dir := range dirs {
			readable := false
			for _, s := range spec.Shares {
				if host := filepath.Clean(s.Host); dir == host || within(dir, host) {
					readable = true
				}
			}
			for _, a := range args {
				if a == dir+":ro" {
					readable = true
				}
			}
			if !readable && within(dir, userHome()) {
				args = append(args, "-v", dir+":ro")
			}
		}
	}
	envArgs, envVals, err := splitEnv("--env", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	if bound {
		// hull binds and pins the binary, its init idles, and the binary
		// runs only through hull exec, so nothing follows it.
		args = append(args, "--exec-host", realBin)
		return args, envVals, nil
	}
	if spec.ExecHost != "" {
		// An older hull on macOS starts an instance only from an image or
		// from an --exec-host binary, which it runs as the instance's
		// command, and refuses --exec-host beside --idle. So an execHost run
		// there hands it /bin/sleep, and never --idle: the init, where hull
		// has one, runs the sleep.
		args = append(args, "--exec-host", "/bin/sleep", "--", processKeepaliveMac)
		return args, envVals, nil
	}
	if idle {
		// hull's init idles and runs neither the image's ENTRYPOINT nor its
		// CMD, so the run ends at the image with no command.
		args = append(args, withDigest(spec.Image, spec.Digest))
		return args, envVals, nil
	}
	// Without --idle, hull runs the image's ENTRYPOINT and CMD when brig
	// gives no command, so the sleep stands in for the CMD. An ENTRYPOINT
	// still runs with these as its arguments, so a darwin entry that keeps
	// one does not sleep. See checkProcessBoot.
	args = append(args, withDigest(spec.Image, spec.Digest), "sleep", processKeepaliveMac)
	return args, envVals, nil
}

// processIdles reports whether a process run is handed hull's --idle: on a
// hull whose init idles (caps.Init), for a run from an image, and for an
// execHost run on Linux, where the image runs too. A macOS execHost run
// idles only on a hull whose --idle takes --exec-host (execHostBound): an
// older one runs the --exec-host binary as the instance's command, so the
// keepalive is that binary, not the init.
func processIdles(linux bool, spec RunSpec, caps ProcessCaps) bool {
	return caps.Init && (linux || spec.ExecHost == "" || execHostBound(spec, caps))
}

// execHostBound reports whether hull is handed spec's process.execHost to
// bind and pin, with --idle --exec-host: on a hull whose --idle takes
// --exec-host (caps.IdleExecHost, under the init). Otherwise brig shares the
// binary's directory on Linux, or runs the /bin/sleep keepalive on macOS,
// and execs the binary beside it.
func execHostBound(spec RunSpec, caps ProcessCaps) bool {
	return spec.ExecHost != "" && caps.Init && caps.IdleExecHost
}

// linuxProcessRunArgs is the command line of a process run on Linux: the
// gateway pair, the limits, the snapshotter and the shares as linuxRunArgs
// passes them, and no boot asset or monitor. hull refuses --hypervisor and
// --no-boot-assets for a process there, and a --mem or --cpus of 0 or less,
// so a limit that is not set is left to hull's default.
//
// caps is what the hull says its process sandbox does, and execHostShare the
// host directory that holds process.execHost, shared read-only, or "". As on
// macOS, a hull whose init idles is passed --idle and no command, and any
// other gets the sleep keepalive. On a hull whose --idle takes --exec-host
// (execHostBound) the binary is handed to hull instead, by its real path,
// with --exec-host-dir for process.execHostDir, and execHostShare is not
// used: hull binds the file alone, or the directory, read-only, nosuid and
// nodev, and without the mounts below it.
func linuxProcessRunArgs(spec RunSpec, caps ProcessCaps, gatewaySock, gatewayCidr, execHostShare string) (args, env []string, err error) {
	// As in linuxRunArgs: hull's --net shared without a gateway is its CNI
	// bridge, which every sandbox shares.
	net := hullNet(spec.Net)
	if net != "none" && (gatewaySock == "" || gatewayCidr == "") {
		return nil, nil, fmt.Errorf("hull on Linux joins a %s sandbox to a network gateway, and none was given",
			orDefault(spec.Net, "shared"))
	}
	idle := processIdles(true, spec, caps)
	args = []string{"run", "--detach", "--name", spec.Name,
		"--isolation", IsolationModeProcess,
	}
	if idle {
		args = append(args, "--idle")
	}
	args = append(args, "--net", net,
		"--pull", orDefault(spec.Pull, "missing"),
	)
	if spec.Mem > 0 {
		args = append(args, "--mem", strconv.Itoa(spec.Mem))
	}
	if spec.CPUs > 0 {
		args = append(args, "--cpus", strconv.Itoa(spec.CPUs))
	}
	if spec.Hostname != "" {
		args = append(args, "--hostname", spec.Hostname)
	}
	if net != "none" {
		args = append(args, "--gateway-sock", gatewaySock, "--gateway-cidr", gatewayCidr)
	}
	snapshotter, _ := containerdSnapshotter()
	args = append(args, "--snapshotter", snapshotter)
	// The workspace at the guest home and the project, as a microVM there
	// mounts them. hull runs the container as the invoking user, so a share
	// writes the host's files as that user and never as root.
	for _, s := range spec.Shares {
		share := s.Host + ":" + s.Guest
		if s.ReadOnly {
			share += ":ro"
		}
		args = append(args, "--shared-dir", share)
	}
	switch {
	case execHostBound(spec, caps):
		// hull binds the binary at its real path, which brig execs, and pins
		// it. process.execHostDir is handed as the profile names it, so hull
		// checks it as named and as resolved, as CheckLinuxExecHost did.
		args = append(args, "--exec-host", evalLoose(filepath.Clean(spec.ExecHost)))
		if spec.ExecHostDir != "" {
			args = append(args, "--exec-host-dir", filepath.Clean(spec.ExecHostDir))
		}
	case execHostShare != "":
		// The directory that holds process.execHost, read-only at its own
		// path, so brig can exec the binary in the container by the path the
		// profile names. hull's --shared-dir takes no single file, and this
		// hull's --exec-host would make the binary the instance's command.
		// The share binds the mounts below the directory too, without nosuid
		// or nodev, which hull's --exec-host-dir would set: see the header
		// of hullexechost.go.
		args = append(args, "--shared-dir", execHostShare+":"+execHostShare+":ro")
	}
	setup, err := setupArgs(spec, linuxProcessPath)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, setup...)
	envArgs, envVals, err := splitEnv("--env", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	if idle {
		// hull's init idles in place of the image's ENTRYPOINT and CMD, and
		// the container lives as long as the init.
		args = append(args, withDigest(spec.Image, spec.Digest))
		return args, envVals, nil
	}
	// The container lives as long as its command, as on nerdctl, and GNU
	// sleep takes infinity. Without --idle hull runs the image's ENTRYPOINT
	// and CMD when brig gives no command, so the sleep stands in for the
	// CMD, and an ENTRYPOINT runs with it as its arguments.
	args = append(args, withDigest(spec.Image, spec.Digest), "sleep", "infinity")
	return args, envVals, nil
}

// userHome is the user's home directory, cleaned, or "" when it cannot be
// told.
func userHome() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Clean(home)
}

// within reports whether p lies strictly below dir. Both are clean absolute
// paths, and an empty dir holds nothing.
func within(p, dir string) bool {
	if dir == "" || p == dir {
		return false
	}
	if dir == "/" {
		return strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, dir+string(filepath.Separator))
}
