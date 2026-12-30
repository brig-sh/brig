package wrap

import (
	"context"
	"fmt"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/runtime"
)

// sizeReadTimeout bounds the read of a running sandbox's size. The read is one
// inspect of the runtime, and a runtime that hangs on it must not hold up a run
// that may have no use for the answer.
const sizeReadTimeout = 10 * time.Second

// hostCPUs is the number of CPUs of this host. A variable so a test can pin it.
var hostCPUs = goruntime.NumCPU

// sizeAsked reports whether a size came from this command line's flag.
//
// The profile's mem and cpus, and a Brigfile target's, are what a new sandbox
// boots with, not a request to resize one that is up: a sandbox started with
// --cpus 4 and then run with no flag would otherwise be restarted back down to
// the profile's figure.
//
// BRIG_MEM and BRIG_CPUS are defaults of the same kind, unlike BRIG_NETWORK.
// A setting is exported in a shell and reaches every verb from it, so with
// BRIG_CPUS=2 exported, a `brig sh` from a second terminal would restart, under
// the agent, a sandbox started with --cpus 4. A flag is said for one command.
func sizeAsked(origin string) bool {
	return origin == "flag"
}

// asksSize reports whether this run names the memory or the vCPUs.
func (c *Config) asksSize() bool {
	return sizeAsked(c.origins.Mem) || sizeAsked(c.origins.CPUs)
}

// runningSize reads the memory and vCPUs the running sandbox booted with, from
// the runtime. A figure it cannot read is 0.
//
// From the VM, not from a record of what brig asked for: the VM is what the
// guest has, and a sandbox started by another release, or by hand, has no
// record. A runtime that cannot be asked gives all zeros, which is read as
// "unknown" and never as a reason to restart: a restart on a guess disconnects
// every other session of the sandbox.
func (c *Config) runningSize() runtime.VM {
	inspector, ok := c.Runtime.(runtime.VMInspector)
	if !ok {
		return runtime.VM{}
	}
	parent := c.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, sizeReadTimeout)
	defer cancel()
	vm, err := inspector.VM(ctx, c.VMName)
	if err != nil {
		return runtime.VM{}
	}
	return vm
}

// sameCPUs reports whether a sandbox running with running vCPUs already has
// what a run asking for asked gets.
//
// Not plain equality: hull gives a guest no more vCPUs than the host has, so
// --cpus 8 on a 4-CPU host boots a guest with 4. Asked 8 and running 4 would
// differ on every run, and every run would restart the sandbox to get the same
// 4 again. At or past the host's count, every figure is the whole host.
func sameCPUs(asked, running int) bool {
	if asked == running {
		return true
	}
	n := hostCPUs()
	return asked >= n && running >= n
}

// sizeChange is the heading of the warning for a running sandbox restarted
// for its size, or "" when the run asks for none that differs from vm.
//
// Only the figures the run asked for are compared, and only the ones the
// runtime could read: see sizeAsked and runningSize.
func (c *Config) sizeChange(vm runtime.VM) string {
	var have, want []string
	if sizeAsked(c.origins.CPUs) && vm.CPUs > 0 && !sameCPUs(c.CPUs, vm.CPUs) {
		have = append(have, fmt.Sprintf("%d vCPUs", vm.CPUs))
		want = append(want, fmt.Sprintf("%d vCPUs", c.CPUs))
	}
	if sizeAsked(c.origins.Mem) && vm.MemMiB > 0 && c.Mem != vm.MemMiB {
		have = append(have, fmt.Sprintf("%d MB", vm.MemMiB))
		want = append(want, fmt.Sprintf("%d MB", c.Mem))
	}
	if len(have) == 0 {
		return ""
	}
	return fmt.Sprintf("the running sandbox has %s, and this run asks for %s",
		strings.Join(have, " and "), strings.Join(want, " and "))
}

// sizeUnread is the warning for a running sandbox kept although the run asked
// for a size, because the runtime could not say what size it has. "" when the
// run asked for none, or every figure it asked for was read.
//
// Said rather than left silent: the run asked for a size, and returning with
// nothing said reads as a guest that has it.
func (c *Config) sizeUnread(vm runtime.VM) string {
	var flags []string
	if sizeAsked(c.origins.CPUs) && vm.CPUs <= 0 {
		flags = append(flags, fmt.Sprintf("--cpus %d", c.CPUs))
	}
	if sizeAsked(c.origins.Mem) && vm.MemMiB <= 0 {
		flags = append(flags, fmt.Sprintf("--mem %d", c.Mem))
	}
	if len(flags) == 0 {
		return ""
	}
	// By stopCommand, not RawName: RawName is the session's label, which is
	// empty for the agent's default session and is not a ref for a named one.
	return notice.Newf("brig could not read the size of the running sandbox %s, so it keeps the size it has", c.VMName).
		Note("a sandbox's size is fixed when it boots").
		Do("to boot it with "+strings.Join(flags, " ")+", stop it and run it again", c.stopCommand()).
		String()
}

// keepRunningSize gives the boot that replaces a running sandbox the size that
// sandbox had, for each figure the run did not ask for.
//
// brig restarts a running sandbox on its own for a changed network, a stale
// share or a guest that does not answer. None of those is a request to resize
// it, but the boot used to take the profile's figures, so a sandbox started
// with --mem 8192 came back with the profile's memory after any of them.
//
// Into the boot's own figures, not into Mem and CPUs. Those are the size this
// run resolved, and a Brigfile target's configuration digest is taken from
// them after the boot. A target configured for 4 vCPUs on a 2-CPU host runs
// with 2; a digest taken with the 2 kept here would match no later run of the
// unchanged target, and each would be refused as a changed configuration.
func (c *Config) keepRunningSize(vm runtime.VM) {
	if !sizeAsked(c.origins.CPUs) && vm.CPUs > 0 {
		c.bootCPUs = vm.CPUs
	}
	if !sizeAsked(c.origins.Mem) && vm.MemMiB > 0 {
		c.bootMem = vm.MemMiB
	}
}

// bootSize is the memory and vCPUs the boot is handed: Mem and CPUs, except
// for a figure keepRunningSize kept from the sandbox the boot replaces.
func (c *Config) bootSize() (mem, cpus int) {
	mem, cpus = c.Mem, c.CPUs
	if c.bootMem > 0 {
		mem = c.bootMem
	}
	if c.bootCPUs > 0 {
		cpus = c.bootCPUs
	}
	return mem, cpus
}
