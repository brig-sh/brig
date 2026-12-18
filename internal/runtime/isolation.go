package runtime

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Boundary is what stands between the guest and the host kernel.
//
// Three values rather than two, because "brig cannot tell" is a real answer
// and the only honest one for a shim brig does not recognise. A reader acts on
// this row -- it is the difference between running an agent on an untrusted
// repository and not -- so a guess in the direction of the stronger boundary is
// the one mistake this type must not make.
type Boundary string

const (
	// BoundaryVM is a guest with a kernel of its own, booted by a hypervisor.
	BoundaryVM Boundary = "microVM"
	// BoundaryContainer is a guest sharing the host kernel.
	BoundaryContainer Boundary = "container"
	// BoundaryProcess is a sandbox that is a host process: hull's process
	// isolation, under Seatbelt on macOS and runc on Linux. It shares the host
	// kernel as a container does, and is named apart because what confines it
	// differs per host, and a reader who chose it by name should see that
	// name in the row.
	BoundaryProcess Boundary = "process"
	// BoundaryUnknown is everything brig has not established either way.
	BoundaryUnknown Boundary = "unknown"
)

// Isolation is the boundary a sandbox gets, and what establishes it.
//
// It reports what this invocation resolved -- the runtime binary in hand, the
// hypervisor backend the run settled on, the containerd shim the run will name
// -- and not what a profile or the documentation says a sandbox ought to be.
// brig does not look inside a running guest to confirm it, and the row says
// nothing that depends on doing so.
type Isolation struct {
	Boundary Boundary
	// Detail is what establishes the boundary, in the reader's terms: which
	// runtime, which backend or shim, and for anything short of a microVM what
	// that costs them.
	Detail string
	// Setting is what to change to get a microVM when the boundary is
	// anything less: the variable or the choice of binary that decided it. It
	// is empty on a microVM, where there is nothing to undo, and it is not
	// printed in the row, which already names the cause in its detail. A
	// refusal reads it, so it can say which setting to change and not only
	// that the boundary was too weak (#30).
	Setting string
}

// The isolation modes a run can ask hull for. IsolationModeMicroVM is also
// the one requirement --isolation can set; IsolationModeProcess is a weaker
// boundary a run chooses by name, from the flag, BRIG_ISOLATION or a
// profile's isolation: field.
const (
	IsolationModeMicroVM = "microvm"
	IsolationModeProcess = "process"
)

// Line is the isolation as the envelope prints it: the boundary, then the
// detail in parentheses, which is the shape every other row of the block uses.
func (i Isolation) Line() string { return fmt.Sprintf("%s (%s)", i.Boundary, i.Detail) }

// uruncShim is the containerd shim that boots the container as a microVM, and
// the default containerdRuntime returns. See docs/runtimes.md for the contract
// between brig and urunc.
const uruncShim = "io.containerd.urunc.v2"

// uruncShimBinary is the binary containerd starts for uruncShim.
const uruncShimBinary = "containerd-shim-urunc-v2"

// sharedKernelShims are the shim binaries brig knows boot an ordinary
// container: the two runc shim versions. sharedKernelRuntimes are the runtime
// binaries brig knows do the same when nerdctl runs one as the runc shim's
// binary. A value that is neither and not urunc is not assumed to be either
// thing -- gVisor's runsc is neither a plain container nor a VM, and that is
// the case the unknown boundary is for. See shimBoundary.
var (
	sharedKernelShims = map[string]bool{
		"containerd-shim-runc-v1": true,
		"containerd-shim-runc-v2": true,
	}
	sharedKernelRuntimes = map[string]bool{
		"runc": true,
		"crun": true,
	}
)

// shimBinary is the shim binary containerd starts for a runtime name, by its
// BinaryName (in containerd's pkg/shim): the last two dot-separated parts. So
// io.containerd.runc.v2, x.runc.v2 and io.containerd.urunc.runc.v2 all start
// containerd-shim-runc-v2, and what comes before those two parts changes
// nothing. It returns "" for a name BinaryName rejects, and for a name with a
// slash in it: containerd refuses a relative one before BinaryName is asked,
// and runs an absolute one as the shim binary itself, so neither is a runtime
// name that starts a shim of that name.
func shimBinary(name string) string {
	parts := strings.Split(name, ".")
	if strings.Contains(name, "/") || len(parts) < 2 || parts[0] == "" {
		return ""
	}
	return "containerd-shim-" + parts[len(parts)-2] + "-" + parts[len(parts)-1]
}

// shimBoundary places a BRIG_CONTAINERD_RUNTIME value by what nerdctl and
// containerd start for it, which is not always what its name suggests.
//
// nerdctl hands a value that starts io.containerd. to containerd as a runtime
// name, and containerd starts the shim binary that name resolves to. nerdctl
// looks any other value up with exec.LookPath first, and runs what it finds as
// the runc shim's binary. A path or a bare name is that binary, so it is placed
// by its file name: /usr/bin/crun boots the same plain container that crun
// does. The runc shim's own binary is placed the same way:
// containerd-shim-runc-v2, by name or by path, still boots on
// io.containerd.runc.v2, and matching it against the runtimes alone let it
// through (#468). A dotted name is normally not found, so it reaches
// containerd as a runtime name, and one that resolves to the runc shim is a
// plain container.
// It is not credited with urunc, though: a binary of that name on PATH would
// run instead, and brig cannot see nerdctl's PATH.
func shimBoundary(shim string) Boundary {
	switch {
	case strings.HasPrefix(shim, "io.containerd."):
		switch bin := shimBinary(shim); {
		case bin == uruncShimBinary:
			return BoundaryVM
		case sharedKernelShims[bin]:
			return BoundaryContainer
		}
	case strings.Contains(shim, "/") || !strings.Contains(shim, "."):
		if base := filepath.Base(shim); sharedKernelRuntimes[base] || sharedKernelShims[base] {
			return BoundaryContainer
		}
	default:
		if sharedKernelShims[shimBinary(shim)] {
			return BoundaryContainer
		}
	}
	return BoundaryUnknown
}

// sharesHostKernel reports whether shim is one brig knows gives the guest the
// host's own kernel. See shimBoundary.
func sharesHostKernel(shim string) bool { return shimBoundary(shim) == BoundaryContainer }

// containerdIsolation reports what driver over shim actually gives the guest.
//
// Pure, and separate from the adapter, because naming the boundary is the part
// worth being sure about and it should be testable without a containerd.
//
// Three cases, and the third is why this is not a boolean. urunc boots the
// container as a microVM, so that is a kernel of its own. runc and crun share
// the host kernel; brig will not boot one (see refuseSharedKernel), and this
// row still names it on `brig info`, which resolves the shim without booting.
// Anything else -- a kata shim, a gVisor shim, a fork of urunc under another
// name -- may well be a VM, and brig has no way to establish that from a shim
// name, so it says so instead of picking the answer the reader would prefer.
//
// shim decides the boundary and named is how the row prints it, which is the
// shim with the setting that chose it when one did. monitor is the hypervisor
// brig passed urunc, or "" for urunc's own default. rootfs is the root of a
// generic boot: the rootfs mode brig passed urunc, or "urunc default" when it
// passed none. It is "" on any other boot, which brings its own root. Only
// urunc reads either, so only the urunc row names them.
func containerdIsolation(driver, shim, named, monitor, rootfs string) Isolation {
	over := driver + " over containerd"
	boundary := shimBoundary(shim)
	// docker is told to use the shim, and brig cannot see whether docker has
	// it registered. The name alone made this row say microVM for a docker
	// that might boot a plain container with the default shim named in the
	// row, which is the guess toward the stronger boundary this type must not
	// make. A shim brig knows shares the host kernel stays that.
	if driver == dockerDriver && boundary == BoundaryVM {
		return Isolation{Boundary: BoundaryUnknown, Detail: fmt.Sprintf(
			"%s, %s: brig cannot tell whether docker has that shim, so it cannot tell whether the guest gets a kernel of its own",
			over, named)}
	}
	switch boundary {
	case BoundaryVM:
		detail := fmt.Sprintf("%s, %s, hypervisor %s",
			over, named, orDefault(monitor, "urunc default"))
		if rootfs != "" {
			detail += ", rootfs " + rootfs
		}
		return Isolation{Boundary: BoundaryVM, Detail: detail}
	case BoundaryContainer:
		return Isolation{Boundary: BoundaryContainer, Detail: fmt.Sprintf(
			"%s, %s: the guest shares the host kernel", over, named)}
	default:
		return Isolation{Boundary: BoundaryUnknown, Detail: fmt.Sprintf(
			"%s, %s: brig cannot tell whether that shim boots a kernel of its own", over, named)}
	}
}

// SandboxIsolator is a runtime that can say what a sandbox that already exists
// stands on, which is not what Isolation says. Isolation answers for a boot the
// run would make now, from the environment as it is now. A run that finds its
// sandbox already up boots nothing, and that sandbox stands on whatever it was
// created with, which the environment may no longer name: the variable that put
// it on a shim brig cannot place may be unset since (#30).
//
// Optional and not on Runtime, unlike Isolation: a runtime that cannot say
// leaves the caller with Isolation's answer. nerdctl reads the shim the
// container was created with. hull reads `hull inspect`, which prints the
// isolation an instance was run with: a sandbox booted as a process stays one
// whatever this run asked for. A record with no isolation field reads as a
// microVM, which is what hull prints for one (`"isolation": "microvm"`) and
// what every instance was before hull had process isolation.
type SandboxIsolator interface {
	// SandboxIsolation reads what the sandbox called name was created with. An
	// error means it could not be read, and that is not an answer: a caller
	// that needs the boundary must treat it as one it cannot establish.
	SandboxIsolation(name string) (Isolation, error)
}

// existingIsolation is the boundary of a sandbox that is already up, from the
// shim it was created with. It is containerdIsolation's reading of the shim
// without what only a boot knows, the hypervisor and the rootfs, and with the
// setting that names the sandbox itself, since an environment variable cannot
// change a guest that is running.
func existingIsolation(driver, shim, name string) Isolation {
	base := fmt.Sprintf("%s over containerd, %s, in a sandbox that is already up", driver, shim)
	remedy := fmt.Sprintf("the running sandbox %s (brig rm removes it, and the next run boots a new one)", name)
	boundary := shimBoundary(shim)
	// docker is told to use the shim and brig cannot see whether it has it, as
	// in containerdIsolation, so a docker sandbox on a VM shim is not shown to
	// be a VM either.
	if driver == dockerDriver && boundary == BoundaryVM {
		return Isolation{Boundary: BoundaryUnknown, Setting: remedy, Detail: base +
			": brig cannot tell whether docker has that shim, so it cannot tell whether the guest gets a kernel of its own"}
	}
	switch boundary {
	case BoundaryVM:
		return Isolation{Boundary: BoundaryVM, Detail: base}
	case BoundaryContainer:
		return Isolation{Boundary: BoundaryContainer, Setting: remedy, Detail: base + ": the guest shares the host kernel"}
	}
	return Isolation{Boundary: BoundaryUnknown, Setting: remedy, Detail: base +
		": brig cannot tell whether that shim boots a kernel of its own"}
}

// IsolationError refuses a run that required a microVM and would not get one
// the row can establish. It carries the isolation the run resolved, so the
// message names the same boundary and the same cause the ISOLATION row does,
// and a caller can tell this refusal from any other failure by its type. The
// exit code is 7, the class for a run path that cannot give what the run asks
// for (#300).
type IsolationError struct {
	Got Isolation
}

func (e *IsolationError) Error() string {
	if e.Got.Boundary == BoundaryProcess {
		msg := fmt.Sprintf("--isolation microvm: this run would stand on %s, a process that shares "+
			"the host kernel, and brig will not boot a sandbox it cannot establish as a microVM", e.Got.Line())
		if e.Got.Setting != "" {
			msg += ". Change " + e.Got.Setting + " to get one, or drop --isolation microvm"
		}
		return msg
	}
	msg := fmt.Sprintf("--isolation microvm: this run would stand on %s, and brig will not "+
		"boot a sandbox it cannot establish as a microVM", e.Got.Line())
	if e.Got.Setting != "" {
		msg += ". Change " + e.Got.Setting + " to get one, or drop --isolation microvm"
	}
	return msg
}

// RequireMicroVM is the refusal for a run that asked for a microVM, or nil
// when the isolation says it gets one. Unknown is refused with a container:
// the requirement is for a boundary brig can show, not for one it cannot rule
// out, and a shim brig cannot place is the case the unknown value exists for.
func RequireMicroVM(i Isolation) error {
	if i.Boundary == BoundaryVM {
		return nil
	}
	return &IsolationError{Got: i}
}
