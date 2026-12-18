package runtime

import "fmt"

// Capability is a run path's answer to whether it enforces a property a run
// asks for. Brig boots a run that needs a property only on an answer of
// Enforced. The other two refuse, because a sandbox that reports a policy and
// filters nothing is worse than no policy: someone relies on it.
type Capability string

const (
	// Enforced means the run path enforces the property.
	Enforced Capability = "enforced"
	// CannotEnforce means the run path is known not to enforce it.
	CannotEnforce Capability = "cannot enforce"
	// Unknown means nothing confirms either answer: a run path with no
	// record, or a runtime whose probe failed.
	Unknown Capability = "unknown"
)

// Property is something a run asks a runtime to enforce.
type Property string

// EgressPolicy is the egress rule set a policy puts on a sandbox.
const EgressPolicy Property = "egress policy"

// RunPath is one runtime with one backend: hull with vz, hvi or qemu, or
// nerdctl or docker with its containerd shim. A property is enforced or not
// by the pair, and hull alone says nothing: the same binary enforces a
// policy on hvi and cannot on vz.
type RunPath struct {
	Runtime string
	Backend string
}

// String names the runtime alone for a record that holds on every backend,
// which has no backend to name.
func (p RunPath) String() string {
	if p.Backend == anyBackend {
		return p.Runtime
	}
	return p.Runtime + " on " + p.Backend
}

// Record is one run path's answer for one property, with the reason it holds.
type Record struct {
	Property Property
	Path     RunPath
	State    Capability
	// Why says what makes this the answer. A refusal quotes it.
	Why string
	// Remedy says what to do about a refusal on this path.
	Remedy string
}

// anyBackend is a record's backend when the answer holds for every backend of
// its runtime. On the nerdctl path the rules sit on the bridge the shim's
// guest is attached to, so the shim makes no difference to the answer there.
const anyBackend = ""

// records is the one table of answers. supports and the nerdctl adapter read
// it, so the two refusals cannot come to different answers about the same
// question. hvi and nerdctl read Enforced here, and a probe confirms it at
// boot: the gateway probe against the binary that starts the gateway on hvi,
// and an nft probe in the bridges' network namespace on nerdctl. See
// gatewayEnforces and egressEnforces.
var records = []Record{
	{EgressPolicy, RunPath{"hull", "hvi"}, Enforced,
		"brig puts the rules on the user-mode network gateway that is this sandbox's only way out",
		""},
	{EgressPolicy, RunPath{"hull", "vz"}, CannotEnforce,
		"vz takes its network from vmnet, which brig does not filter. brig enforces a policy " +
			"at the user-mode network gateway that only the hvi backend uses",
		"Run it on hvi (BRIG_HYPERVISOR=hvi), or detach the policy"},
	{EgressPolicy, RunPath{"hull", "qemu"}, CannotEnforce,
		"qemu takes its network from vmnet, which brig does not filter. brig enforces a policy " +
			"at the user-mode network gateway that only the hvi backend uses",
		"Run it on hvi (BRIG_HYPERVISOR=hvi), or detach the policy"},
	// hull on Linux boots its guest through urunc on a network gateway of
	// its own, the same binary as the macOS gateway, on hvi only: on another
	// monitor linuxHullEgress refuses the policy. A run on 2026-11-18
	// (hull 4bf76a6, urunc 5c6bc70, hvi 0.1.0-rc.3) refused github.com and
	// one.one.one.one and served example.com. Named by the shim rather than
	// the monitor, so BRIG_HYPERVISOR=hvi on Linux never reads the hvi row
	// above. gatewayEnforces confirms the gateway at boot.
	{EgressPolicy, linuxHullPath, Enforced,
		"brig puts the rules on the hull network gateway that is this sandbox's only way out",
		""},
	// A process sandbox on Linux runs under runc in a network namespace
	// joined to a hull gateway through a tap, the same gateway a microVM
	// joins there, so the rules hold as they do on linuxHullPath.
	{EgressPolicy, linuxProcessPath, Enforced, egressLinuxProcessWhy, ""},
	// A process sandbox on macOS has no gateway: Seatbelt admits loopback
	// ports alone, so a rule that names a host or a range has nothing to
	// apply to. processEgress lets a deny-only policy through.
	{EgressPolicy, macProcessPath, CannotEnforce, processEgressWhy, processEgressRemedy},
	// On a hull that reports run.processProxy, a process sandbox on macOS
	// joins a gateway of its own as a proxy member: hull gives it no address
	// there, and Seatbelt admits the gateway's HTTP proxy alone beside the
	// loopback ports, so the rules on that gateway hold for every connection.
	{EgressPolicy, macProcessProxyPath, Enforced,
		"brig puts the rules on the hull network gateway of this sandbox's own, whose HTTP proxy is its only " +
			"way out; Seatbelt denies every connection that skips the proxy",
		""},
	{EgressPolicy, RunPath{"nerdctl", anyBackend}, Enforced,
		"brig puts the rules in nftables on the bridge of the sandbox's own network, and answers its DNS",
		""},
	// The nerdctl adapter drives docker too, and names it. docker manages its
	// own bridges and firewall, and brig does not put rules on them.
	{EgressPolicy, RunPath{"docker", anyBackend}, CannotEnforce, dockerWhy,
		"Use nerdctl (BRIG_RUNTIME_BIN=nerdctl), or detach the policy"},
}

const dockerWhy = "brig enforces a policy on nerdctl's container network, and does not filter docker's"

// Records returns every answer brig holds for a property.
func Records(p Property) []Record {
	var out []Record
	for _, r := range records {
		if r.Property == p {
			out = append(out, r)
		}
	}
	return out
}

// Answer is the record for one property on one run path. A path with no
// record answers Unknown, so a backend brig has not been taught about is
// refused.
func Answer(p Property, path RunPath) Record {
	for _, exact := range []bool{true, false} {
		for _, r := range records {
			if r.Property != p || r.Path.Runtime != path.Runtime {
				continue
			}
			if (exact && r.Path.Backend == path.Backend) ||
				(!exact && r.Path.Backend == anyBackend) {
				r.Path = path
				return r
			}
		}
	}
	return Record{Property: p, Path: path, State: Unknown,
		Why:    "brig holds no answer for this run path",
		Remedy: "Run it on hull's hvi backend (BRIG_HYPERVISOR=hvi), or detach the policy"}
}

// CapabilityError refuses a run because its run path does not enforce a
// property the run asks for. It names the property, the runtime and the
// backend, so a caller can tell this refusal from any other failure, and the
// person reading it knows which of the three to change.
type CapabilityError struct {
	Property Property
	Path     RunPath
	State    Capability
	// Why and Remedy come from the record. For a failed probe, Why names
	// the probe command.
	Why    string
	Remedy string
	// Err is what went wrong while asking, such as a probe that did not
	// run. Nil when the answer came from the table.
	Err error
}

func (e *CapabilityError) Error() string {
	var head string
	if e.State == CannotEnforce {
		head = fmt.Sprintf("a policy applies to this sandbox, and %s cannot enforce the %s",
			e.Path, e.Property)
	} else {
		head = fmt.Sprintf("a policy applies to this sandbox, and whether %s enforces the %s is %s",
			e.Path, e.Property, Unknown)
	}
	msg := head + ": " + e.Why
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	msg += ". " + e.Remedy + ". brig will not boot a sandbox under a policy nothing enforces"
	return msg
}

func (e *CapabilityError) Unwrap() error { return e.Err }

// EgressServed returns why a run of spec on rt, on the hypervisor named, would
// be refused for its egress rules, or nil. The path is the one the run takes,
// and the answer is the one its CanRun reads, so brig policy check refuses
// what the run refuses. The boot's probes are not run: a path the table holds
// as enforced can still fail at boot on a host whose gateway or nft cannot.
//
// A process run is answered for the process path of its host: on macOS,
// Seatbelt's, which reads the rules whatever the network, or the proxy
// member's on a hull that reports run.processProxy (see processEgress); on
// Linux, runc's.
// A runtime other than hull runs no process sandbox, and says so by name.
func EgressServed(rt Runtime, hypervisor string, spec RunSpec) error {
	if spec.Isolation == IsolationModeProcess {
		h, ok := rt.(*hull)
		switch {
		case !ok:
			return processOnlyOnHull(rt)
		case h.linux:
			return requireEgress(spec, linuxProcessPath)
		default:
			return processEgress(spec, h.ProcessCaps())
		}
	}
	path := RoutePath(rt, hypervisor)
	if path == linuxHullPath {
		return linuxHullEgress(spec, hypervisor)
	}
	return requireEgress(spec, path)
}

// linuxHullEgress is requireEgress for hull on Linux, where the row holds only
// on hvi: urunc joins no other monitor to a gateway, and the run refuses a
// networked sandbox on one. A policy there is refused as unenforced, exit 7,
// by brig policy check and brig run alike.
func linuxHullEgress(spec RunSpec, hypervisor string) error {
	if err := requireEgress(spec, linuxHullPath); err != nil {
		return err
	}
	if !spec.Egress.Filtered() || spec.Net == "none" {
		return nil
	}
	return linuxHullOnHvi(EgressPolicy, hypervisor)
}

// linuxHullOnHvi refuses property p for a networked run of hull on Linux on a
// monitor other than hvi: urunc joins no other monitor to a gateway, so
// nothing there would apply the rules or route brig.internal. The refusal is
// a CapabilityError, exit 7, as for any path that cannot enforce a policy.
func linuxHullOnHvi(p Property, hypervisor string) error {
	monitor, err := linuxMonitor(hypervisor)
	if err != nil {
		return err
	}
	if monitor == monitorHvi {
		return nil
	}
	return &CapabilityError{Property: p, Path: linuxHullPath, State: CannotEnforce,
		Why: fmt.Sprintf("hull on Linux joins a sandbox to its network gateway only on hvi, "+
			"and this run asks for %s", monitor),
		Remedy: "Unset BRIG_HYPERVISOR to boot on hvi, or detach the policy"}
}

// RequireGatewayMonitor is linuxHullOnHvi for a run on rt: nil unless rt is
// hull on Linux, the run has a network, and hypervisor names a monitor other
// than hvi. brig policy check asks it for a route mode, as the run does.
func RequireGatewayMonitor(p Property, rt Runtime, hypervisor, net string) error {
	if h, ok := rt.(*hull); !ok || !h.linux || net == "none" {
		return nil
	}
	return linuxHullOnHvi(p, hypervisor)
}

// requireEgress refuses a run whose path does not enforce the policy it
// carries. A run with no policy asks nothing. An offline run asks nothing
// either: it reaches no network, so it satisfies every rule set. Refusing it
// refuses the stricter posture for not being the weaker one.
func requireEgress(spec RunSpec, path RunPath) error {
	if !spec.Egress.Filtered() || spec.Net == "none" {
		return nil
	}
	r := Answer(EgressPolicy, path)
	if r.State == Enforced {
		return nil
	}
	return &CapabilityError{Property: EgressPolicy, Path: path, State: r.State,
		Why: r.Why, Remedy: r.Remedy}
}

// processOnlyOnHull refuses a process run on a runtime other than hull,
// which has no process mode: nerdctl and docker would boot what their shim
// gives, which is not the boundary the reader chose by name.
func processOnlyOnHull(rt Runtime) error {
	name := "this runtime"
	switch r := rt.(type) {
	case *nerdctl:
		name = r.driver()
	case nil:
	default:
		name = r.Kind()
	}
	return fmt.Errorf("%s runs no process sandbox: process isolation is hull's; drop --isolation process, "+
		"or run it on hull (BRIG_RUNTIME=hull)", name)
}
