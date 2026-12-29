package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/brig-sh/brig/internal/telemetry"
)

// nerdctl drives the Linux path. It is the same product logic over
// containerd: brig still resolves credentials on the host, forwards them per
// exec and mounts the workspace as the guest home, and nerdctl only does the
// container mechanics underneath. No behaviour is re-implemented here -- the
// only difference from hull is the command line.
//
// The sandbox is a microVM there too, not a namespace: containerd hands the
// container to the urunc shim, which boots it. That keeps the isolation story
// the same on both operating systems, which is the whole reason brig has one
// runtime interface rather than two behaviours.
type nerdctl struct {
	bin string
	// fellBack is set when PATH had no nerdctl and newNerdctl took docker in
	// its place. It records why this binary was chosen, not which one it is:
	// a docker named by BRIG_RUNTIME_BIN or a profile's runtimeBin was a
	// choice, and saying "brig fell back" about it is noise.
	fellBack bool
}

// containerdRuntime is the shim that boots the sandbox as a microVM.
// BRIG_CONTAINERD_RUNTIME overrides it, for a host with a different microVM
// shim. A shim brig knows shares the host kernel -- runc, crun, the runc
// shim's own binary -- is refused; see refuseSharedKernel.
func containerdRuntime() string {
	if v := os.Getenv("BRIG_CONTAINERD_RUNTIME"); v != "" {
		return v
	}
	return uruncShim
}

// refuseSharedKernel stops a boot whose containerd shim brig knows gives the
// guest the host's own kernel. brig puts a kernel between an agent and the
// host, and the egress refusals, the isolation row and docs/security.md all
// assume a microVM; a plain container shares the host kernel, so brig will not
// boot one. urunc is the default and needs nothing set. BRIG_CONTAINERD_RUNTIME
// may still name a microVM shim brig cannot classify -- a kata shim, a urunc
// fork -- which brig cannot prove is not a VM, so it allows those. runc, crun
// and the runc shim's own binary it can identify, by name or by path, as it
// can a shim name that containerd resolves to the runc shim. See shimBoundary.
func refuseSharedKernel() error {
	shim := containerdRuntime()
	if sharesHostKernel(shim) {
		// Not "refusing to boot": the join path and `brig network publish`
		// boot nothing. The last sentence is for a sandbox an older brig
		// started on such a shim. A run finds a sandbox by name, so unsetting
		// the variable alone joins that container instead of booting urunc.
		return fmt.Errorf("refusing BRIG_CONTAINERD_RUNTIME=%s: that shim gives the guest the "+
			"host's own kernel, which is not the boundary brig provides. Unset "+
			"BRIG_CONTAINERD_RUNTIME to use the default microVM shim %s. A sandbox already "+
			"started on such a shim keeps it, and the next run would join it by name: stop it "+
			"first with brig stop <ref>", shim, uruncShim)
	}
	return nil
}

func newNerdctl(bin string) (Runtime, error) {
	if bin != "" {
		return &nerdctl{bin: bin}, nil
	}
	for _, candidate := range []string{"nerdctl", "docker"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return &nerdctl{bin: p, fellBack: candidate == "docker"}, nil
		}
	}
	return nil, fmt.Errorf("%w: install nerdctl, "+
		"or point BRIG_RUNTIME_BIN at one", ErrNoRuntime)
}

// Kind names the binary being driven rather than the adapter driving it. This
// one adapter accepts nerdctl and docker both, and it reported "nerdctl" for
// either, so a docker user read a report about a runtime they had not
// installed. The adapter already knows the difference -- isDocker turns on it
// -- so there was never anything to find out, only something to say.
func (n *nerdctl) Kind() string { return n.driver() }
func (n *nerdctl) Bin() string  { return n.bin }

// Fallback names the docker brig took because nerdctl was not on PATH, and
// the setting that makes it a choice. It claims nothing about the boundary:
// docker is still told to use the shim containerdRuntime names, and brig
// cannot see from here whether docker has that shim.
func (n *nerdctl) Fallback() string {
	if !n.fellBack {
		return ""
	}
	return fmt.Sprintf("nerdctl is not on PATH, so brig is driving docker (%s). "+
		"Set BRIG_RUNTIME_BIN=docker to choose it, or install nerdctl", n.bin)
}

// Isolation is decided by the containerd shim, not by the driver: urunc boots
// the container as a microVM, and BRIG_CONTAINERD_RUNTIME can point at one that
// does not. containerdRuntime is the same call runArgs makes, so the row names
// the shim the run will actually name.
//
// The hypervisor named is the monitor brig hands urunc, read from monitor, the
// same call runArgs makes. The rootfs is named on a generic boot: the rootfs
// mode brig hands urunc, read from rootfsMode, or urunc's own root when it
// hands none. RootfsType has no nerdctl flag, so it is not read here.
//
// The variable is named beside the shim only when it is set. That is when it
// decided the boundary, and a reader has to know which setting to undo.
func (n *nerdctl) Isolation(spec RunSpec) Isolation {
	shim := containerdRuntime()
	named := shim
	if os.Getenv("BRIG_CONTAINERD_RUNTIME") != "" {
		named = "BRIG_CONTAINERD_RUNTIME=" + shim
	}
	monitor, err := n.monitor(spec)
	if err != nil {
		// CanRun refuses this run. The row names the monitor asked for, as
		// Backend does.
		monitor = spec.Hypervisor
	}
	rootfs := ""
	if spec.GenericBoot && !n.isDocker() {
		mode, err := n.rootfsMode(spec)
		if err != nil {
			// CanRun refuses this run. The row names the mode asked for.
			mode = spec.RootfsMode
		}
		rootfs = orDefault(mode, "urunc default")
	}
	iso := containerdIsolation(n.driver(), shim, named, monitor, rootfs)
	if iso.Boundary != BoundaryVM {
		iso.Setting = n.boundarySetting()
	}
	return iso
}

// monitor is the hypervisor brig tells urunc to boot with, or "" when brig
// names none and urunc picks. Only a generic boot names one, and never on
// docker, which refuses that boot. It is the monitor BRIG_HYPERVISOR or the
// profile names, and hvi when neither does; see linuxMonitor. runArgs writes
// this value into the annotation, so the boot and the ISOLATION row read it
// from one place.
func (n *nerdctl) monitor(spec RunSpec) (string, error) {
	if !spec.GenericBoot || n.isDocker() {
		return "", nil
	}
	return linuxMonitor(spec.Hypervisor)
}

// Backend names the monitor the run boots on, which is what brig plan
// reports. It reads monitor, so it is "" where brig names no monitor and urunc
// picks. A name urunc does not run reports as asked, and the run refuses it.
func (n *nerdctl) Backend(spec RunSpec) string {
	m, err := n.monitor(spec)
	if err != nil {
		return spec.Hypervisor
	}
	return m
}

// BootsLinuxBundle is true on nerdctl, which boots the runtime bundle's files
// through urunc, and false on docker, which refuses a generic boot. See
// LinuxBundleBooter.
func (n *nerdctl) BootsLinuxBundle() bool { return !n.isDocker() }

// dockerDriver is what driver names docker as, which the isolation row and its
// boundary both read.
const dockerDriver = "docker"

// driver is the binary in hand, by name. newNerdctl takes either.
func (n *nerdctl) driver() string {
	if n.isDocker() {
		return dockerDriver
	}
	return "nerdctl"
}

// boundarySetting is what to change to move a boundary short of a microVM, for
// Isolation.Setting. The shim variable is named only when it is set, as the row
// does: that is when it decided the boundary, and the default needs nothing
// undone. docker is a cause of its own, however the run came to drive it, and
// brig cannot tell from here whether a choice or the fallback put it there.
func (n *nerdctl) boundarySetting() string {
	var causes []string
	if os.Getenv("BRIG_CONTAINERD_RUNTIME") != "" {
		causes = append(causes, "BRIG_CONTAINERD_RUNTIME")
	}
	if n.isDocker() {
		causes = append(causes, "the docker binary in use (BRIG_RUNTIME_BIN, the profile's "+
			"runtimeBin, or the fallback taken because nerdctl is not on PATH: install nerdctl)")
	}
	return strings.Join(causes, " and ")
}

// Budgets is none here: brig hands nerdctl a memory and CPU bound and nothing
// else (see runArgs), so nothing else is enforced.
func (n *nerdctl) Budgets(RunSpec) []Budget { return nil }

// PinsDigest is true here: containerd's store is content-addressed, so a
// reference of the form repo@sha256:... resolves to that exact object and, when
// it is already present, is served from the store without a re-pull. That is
// what lets brig boot the digest it verified rather than the tag, and it is the
// property hull's store does not share -- see the hull adapter.
func (n *nerdctl) PinsDigest() bool { return true }

// LocalDigest reports the digest the local store holds for ref.
//
// image inspect's RepoDigests is the reference the image was pulled by, digest
// and all: for a tag that is repo@sha256:<the digest the registry served then>,
// which is the same object cosign resolves the tag to now, so the two are
// comparable. Both nerdctl and docker answer the dockercompat shape, so one
// format string serves whichever binary newNerdctl settled on.
//
// A miss is not an error: an image that was never pulled, or one built locally
// with no repo digest at all, simply has nothing on disk to compare, so the
// verify path treats "" as "no local copy" and does not raise a mismatch over
// it. Only a genuine failure to ask is worth returning.
func (n *nerdctl) LocalDigest(ref string) (string, error) {
	cmd := exec.Command(n.bin, "image", "inspect", "--format", "{{index .RepoDigests 0}}", ref)
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		// The overwhelmingly common cause is that the tag is simply not in the
		// store yet, which inspect reports as a failure. That is a miss, not a
		// fault, so it must not stop a boot.
		return "", nil
	}
	return repoDigest(out.String()), nil
}

// repoDigest pulls the bare digest out of an image inspect RepoDigests entry.
//
// The entry is repo@sha256:..., and only the digest half is comparable against
// what cosign resolved -- the repo half is just a name. A pulled-by-tag image
// with no recorded digest prints Go's zero value for the missing slice element
// rather than an empty string, so that is a miss too, reported as "".
func repoDigest(out string) string {
	line := strings.TrimSpace(out)
	if line == "" || line == "<no value>" {
		return ""
	}
	if _, digest, found := strings.Cut(line, "@"); found {
		return digest
	}
	return ""
}

// Running asks for the running containers under this exact name. The filter
// already excludes a stopped one. docker lists a paused container there and
// nerdctl does not, so an empty listing is followed by Paused: a paused
// sandbox is up, and read as down it would be removed and booted again.
//
// A `ps` that did not run is an error rather than a no, for the reason on
// Runtime.Running: a containerd that is not up answers nothing, and reading
// that as "no sandbox is running" is what booted a second one over the first.
func (n *nerdctl) Running(name string) (bool, error) {
	cmd := exec.Command(n.bin, "ps", "--filter", "name=^"+name+"$", "--format", "{{.Names}}")
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if said := strings.TrimSpace(errb.String()); said != "" {
			return false, fmt.Errorf("%s ps: %w: %s", n.bin, err, firstLines(said, 3))
		}
		return false, fmt.Errorf("%s ps: %w", n.bin, err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.TrimSpace(line) == name {
			return true, nil
		}
	}
	// Plain ps leaves a paused container out. One status answers both ways, so
	// a container resumed since that ps is read as up.
	status, err := n.status(name)
	return pausedStatus(status) || strings.HasPrefix(strings.ToLower(status), "up"), err
}

// Paused is true when the status of the container says paused.
func (n *nerdctl) Paused(name string) (bool, error) {
	status, err := n.status(name)
	return pausedStatus(status), err
}

// status is the status column of the container under this exact name, stopped
// and paused ones included, or "" when there is none.
func (n *nerdctl) status(name string) (string, error) {
	cmd := exec.Command(n.bin, "ps", "-a", "--filter", "name=^"+name+"$", "--format", "{{.Names}}\t{{.Status}}")
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if said := strings.TrimSpace(errb.String()); said != "" {
			return "", fmt.Errorf("%s ps: %w: %s", n.bin, err, firstLines(said, 3))
		}
		return "", fmt.Errorf("%s ps: %w", n.bin, err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		got, status, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if ok && got == name {
			return strings.TrimSpace(status), nil
		}
	}
	return "", nil
}

// pausedStatus reports whether a status column says paused. nerdctl prints
// "Paused", or "Pausing" on the way there, and docker "Up 3 minutes (Paused)".
func pausedStatus(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return s == statePaused || s == "pausing" || strings.HasSuffix(s, "(paused)")
}

// SandboxIsolation reads the shim a sandbox was created with, off the runtime
// itself: `inspect` reports it as HostConfig.Runtime, the name the sandbox was
// given at create. That is the shim that boots it whatever the environment says
// now, which is what a run that joins the sandbox stands on. See
// SandboxIsolator.
//
// A sandbox the runtime cannot find, an inspect that fails, and an answer with no
// runtime in it are errors, none of them a guess: the caller is asking so that
// it need not guess.
func (n *nerdctl) SandboxIsolation(name string) (Isolation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.bin, "inspect", "--format", "{{.HostConfig.Runtime}}", name)
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if said := strings.TrimSpace(errb.String()); said != "" {
			return Isolation{}, fmt.Errorf("%s inspect %s: %w: %s", n.bin, name, err, firstLines(said, 3))
		}
		return Isolation{}, fmt.Errorf("%s inspect %s: %w", n.bin, name, err)
	}
	shim := strings.TrimSpace(out.String())
	if shim == "" {
		return Isolation{}, fmt.Errorf("%s inspect %s named no runtime", n.bin, name)
	}
	return existingIsolation(n.driver(), shim, name), nil
}

// Exists looks for the sandbox in List, which is `nerdctl ps -a` with no
// fallback to running containers only, so a missing name is a removed one.
func (n *nerdctl) Exists(name string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return n.exists(ctx, name)
}

func (n *nerdctl) exists(ctx context.Context, name string) (bool, error) {
	list, err := n.list(ctx)
	if err != nil {
		return false, err
	}
	for _, inst := range list {
		if inst.Name == name {
			return true, nil
		}
	}
	return false, nil
}

func (n *nerdctl) List() ([]Instance, error) {
	return n.list(context.Background())
}

func (n *nerdctl) list(ctx context.Context) ([]Instance, error) {
	cmd := exec.CommandContext(ctx, n.bin, "ps", "-a", "--format", "{{.Names}}\t{{.Status}}")
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	var list []Instance
	for _, line := range strings.Split(out.String(), "\n") {
		name, state, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || name == "" {
			continue
		}
		// One word for a paused sandbox, as hull lists it: docker's "Up ...
		// (Paused)" reads as a running one.
		if pausedStatus(state) {
			state = statePaused
		}
		list = append(list, Instance{Name: name, State: state})
	}
	return list, nil
}

// isDocker reports whether the binary we ended up with is docker rather than
// nerdctl. newNerdctl accepts either, and they differ where it matters below:
// docker does not carry OCI annotations through to the runtime, which is the
// same reason urunc grew urunc.json.
func (n *nerdctl) isDocker() bool { return filepath.Base(n.bin) == "docker" }

// refuseGenericBootOnDocker refuses a genericBoot run on docker. docker does
// not pass annotations to the runtime, so a sandbox there boots without a
// kernel and fails far from the cause. Both runArgs and ResolveBootAssets ask,
// so a docker user gets this before any download starts.
func (n *nerdctl) refuseGenericBootOnDocker() error {
	if !n.isDocker() {
		return nil
	}
	return fmt.Errorf("this profile boots an unmodified image, which needs the " +
		"kernel passed as an OCI annotation; docker does not carry annotations through to " +
		"the runtime. Use nerdctl, or point BRIG_RUNTIME_BIN at it")
}

// ResolveBootAssets is the resolve runArgs makes for a spec with no
// BootAssets, made ahead of Run, with oras as the fetcher. See BootResolver.
func (n *nerdctl) ResolveBootAssets(fetch BootFetch, notice, progress io.Writer) (BootAssets, error) {
	if err := n.refuseGenericBootOnDocker(); err != nil {
		return BootAssets{}, err
	}
	return resolveBootAssets(nil, func(dir string) error {
		return orasPull(dir, fetch, notice, progress)
	}, fetch.Replace)
}

// RootfsType is ignored here, deliberately: it selects how a VM reaches its
// root filesystem, and that is urunc's decision on Linux rather than something
// nerdctl has a flag for. GenericBoot is not ignored -- urunc reads the same
// two annotations from the container's OCI spec that hull takes on its command
// line, so the Linux path is a pass-through.
// CanRun refuses what this runtime cannot honour, rather than dropping it in
// silence. It guards both paths, which is the whole point of living here rather
// than in Run: a sandbox that is already up is joined rather than booted, so Run
// is never called on the second `brig run`, and a check that only guarded Run
// would refuse a profile the first time and wave it through every time after.
// That is the failure RunChecker describes; hull refuses in supports, and its
// CanRun is supports, so both paths are covered the same way here. Run calls
// CanRun first, so the direct path is unchanged.
//
// A GUI profile wants a graphical window, and there is nowhere on this path to
// put one: the container runtime has no display on either driver, so the refusal
// is about the path rather than a setting to flip. hull refuses the same profile
// when its backend cannot show a window; refuse it here too, before anything is
// built, so the two paths exit alike instead of booting headless with the window
// silently dropped.
//
// The policy refusal is here for the same reason. nerdctl enforces a policy
// (see nerdctlegress.go) and docker does not, and a boot on docker that carried
// on would print a POLICY row over a sandbox with unrestricted egress.
func (n *nerdctl) CanRun(spec RunSpec) error {
	// First, and in CanRun so the join path a second `brig run` takes is
	// covered too: a shim that shares the host kernel is not the boundary brig
	// provides, so brig will not boot it.
	if err := refuseSharedKernel(); err != nil {
		return err
	}
	if len(spec.Ulimits) > 0 {
		return errUlimitsLinux
	}
	if spec.GUI {
		return fmt.Errorf("this profile opens a graphical window, which the container runtime cannot "+
			"display on either driver (%s here); run it on macOS, where hull's vz backend can show it",
			n.driver())
	}
	// Named by the binary in hand and the shim the run uses, so the refusal
	// says which, though the answer is the same on every shim. See
	// capability.go.
	if err := requireEgress(spec, RunPath{n.driver(), containerdRuntime()}); err != nil {
		return err
	}
	if len(spec.Publish) > 0 && spec.Net == "none" {
		return offlinePublishError(spec.Publish)
	}
	// docker puts no rule on the sandbox's bridge, so a connection to a
	// diverted destination would be routed directly.
	if spec.Egress.Divert.Requested() && spec.Net != "none" && n.isDocker() {
		return fmt.Errorf("brig diverts a sandbox's connections with nftables on nerdctl, and this is docker (%s). "+
			"Point BRIG_RUNTIME_BIN at nerdctl", n.bin)
	}
	if err := checkSetup(spec, RunPath{n.driver(), containerdRuntime()}); err != nil {
		return err
	}
	if _, err := n.rootfsMode(spec); err != nil {
		return err
	}
	if spec.GenericBoot {
		if _, err := linuxMonitor(spec.Hypervisor); err != nil {
			return err
		}
	}
	return nil
}

func (n *nerdctl) Run(spec RunSpec) error {
	if err := n.CanRun(spec); err != nil {
		return err
	}
	args, envVals, err := n.runArgs(spec)
	if err != nil {
		return err
	}
	// The network has to exist before the run references it: nerdctl will not
	// create one on demand, and the failure if it is missing names the network
	// rather than the posture that asked for it.
	if spec.Net == "isolated" {
		if err := n.ensureSandboxNetwork(spec.Name); err != nil {
			return err
		}
	}
	// The rules go on the sandbox's own bridge before the guest boots, so its
	// first packet is already filtered. wrap gives a sandbox under a policy a
	// network of its own, and the rules have nothing to match without one.
	filtered := spec.Egress.Filtered() && spec.Net != "none"
	if filtered && spec.Net != "isolated" {
		return &CapabilityError{Property: EgressPolicy, Path: nerdctlPath(), State: CannotEnforce,
			Why:    fmt.Sprintf("its rules need a network of its own, and the run asks for the %s network", spec.Net),
			Remedy: "Run it with --network isolated, or detach the policy"}
	}
	// A divert is set up the way a policy is: the resolver runs it and the
	// sandbox's table holds its rules. An offline sandbox has no connection
	// to divert.
	diverted := spec.Egress.Divert.Requested() && spec.Net != "none"
	if diverted && spec.Net != "isolated" {
		return fmt.Errorf("brig diverts a sandbox's connections on a network of its own, "+
			"and the run asks for the %s network. Run it with --network isolated", spec.Net)
	}
	if diverted {
		if err := checkDivert(spec.Egress.Divert); err != nil {
			return err
		}
	}
	managed := filtered || diverted
	// The lock is held through `nerdctl run`. Another brig's stop, remove or
	// prune then cannot take the rules from under this boot. And this boot
	// cannot take them from a sandbox another brig booted since wrap looked.
	// --detach returns once the container starts, so the lock covers the boot
	// and not the sandbox's life.
	if managed || hasEgressFiles(spec.Name) {
		unlock, err := egressLock(spec.Name)
		if err != nil {
			return err
		}
		defer unlock()
		running, err := n.Running(spec.Name)
		if err != nil {
			return err
		}
		if running {
			return fmt.Errorf("%s is already running, so brig leaves its egress rules alone", spec.Name)
		}
	}
	var boot egressBoot
	if managed {
		if boot, err = egressStart(n, spec.Name, spec.Egress); err != nil {
			return err
		}
		args = withDNS(args, boot.resolver)
	} else if !stopEgress(spec.Name) {
		// A sandbox booted again without its policy must not keep the
		// previous boot's resolver or table.
		return fmt.Errorf("the egress resolver of %s's previous boot is still running", spec.Name)
	}
	cmd := exec.Command(n.bin, args...)
	cmd.Env = mergeEnv(telemetryEnv(spec.Counted), envVals)
	// Held rather than passed through, for the reason the hull adapter gives:
	// the pull progress is noise on a boot that works and the only evidence
	// there is on one that does not.
	said := narrate(spec.Progress)
	cmd.Stderr = said
	if err := cmd.Run(); err != nil {
		if managed {
			n.dropEgressLocked(spec.Name)
		}
		return said.explain(fmt.Errorf("%s run: %w", n.bin, err))
	}
	if managed {
		if err := boot.up(); err != nil {
			_ = exec.Command(n.bin, "rm", "-f", spec.Name).Run()
			n.dropEgressLocked(spec.Name)
			return egressRefusal(spec.Egress, "the sandbox's bridge is not where brig put the rules",
				"Point BRIG_RUNTIME_BIN at the nerdctl of the containerd brig finds", err)
		}
	}
	return nil
}

// runArgs is the one place the run command line is built, for the same reason
// the hull adapter has one: a test and a boot cannot then drift apart.
// sandboxNetwork is the name of the network belonging to one sandbox. It is
// the sandbox's own name: brig's sandboxes already carry the brig- prefix, so
// a network left behind is traceable to what left it, and `brig reset` can
// recognise its own without keeping a second list.
func sandboxNetwork(sandbox string) string { return sandbox }

// prunableNetworks picks the networks brig made and nothing is using.
//
// Pure, so the decision can be tested without a runtime: naming what to delete
// is the part worth being sure about, and the listing and the deleting around
// it are one command each. Two things are never touched -- a network still
// carrying a sandbox, and any network brig did not make, which is every name
// without the sandbox prefix. The runtime's own bridge/host/none are excluded
// by that same rule rather than by being listed here.
func prunableNetworks(all, inUse []string) []string {
	live := make(map[string]bool, len(inUse))
	for _, n := range inUse {
		live[sandboxNetwork(n)] = true
	}
	var out []string
	for _, name := range all {
		if strings.HasPrefix(name, sandboxPrefix) && !live[name] {
			out = append(out, name)
		}
	}
	return out
}

// PruneNetworks removes the networks brig made that no sandbox is on, and
// reports how many went.
//
// Optional on the same terms as NetworkPruner: it is not part of running a
// sandbox, and a backend that makes no networks should not grow a stub to say
// so. reset type-asserts for it.
func (n *nerdctl) PruneNetworks(inUse []string) int {
	out, err := exec.Command(n.bin, "network", "ls", "--format", "{{.Name}}").Output()
	if err != nil {
		return 0
	}
	gone := 0
	for _, name := range prunableNetworks(strings.Fields(string(out)), inUse) {
		if exec.Command(n.bin, "network", "rm", name).Run() == nil {
			gone++
		}
	}
	n.pruneEgress(inUse)
	return gone
}

// ensureSandboxNetwork creates the network a sandbox of its own needs.
//
// Already-exists is success rather than an error: a sandbox that was stopped
// and started again wants the network it had, and two brigs racing to create
// the same one is ordinary rather than a fault.
func (n *nerdctl) ensureSandboxNetwork(name string) error {
	out, err := exec.Command(n.bin, "network", "create", sandboxNetwork(name)).CombinedOutput()
	if err == nil || strings.Contains(string(out), "already exists") {
		return nil
	}
	return fmt.Errorf("could not create the network for %s: %w: %s", name, err, strings.TrimSpace(string(out)))
}

// removeSandboxNetwork drops it again. A failure is not worth failing the
// removal over: the sandbox is the thing being removed, and a leftover network
// is tidied by the next `brig reset` rather than left to block anything.
func (n *nerdctl) removeSandboxNetwork(name string) {
	_ = exec.Command(n.bin, "network", "rm", sandboxNetwork(name)).Run()
}

func (n *nerdctl) runArgs(spec RunSpec) (args, env []string, err error) {
	args = []string{"run", "--detach", "--name", spec.Name,
		"--runtime", containerdRuntime(),
		"--memory", strconv.Itoa(spec.Mem) + "m",
		"--cpus", strconv.Itoa(spec.CPUs),
	}
	if spec.Hostname != "" {
		args = append(args, "--hostname", spec.Hostname)
	}
	switch spec.Pull {
	case "always", "never", "missing":
		args = append(args, "--pull", spec.Pull)
	}
	switch spec.Net {
	case "none":
		args = append(args, "--network", "none")
	case "isolated":
		// A network of this sandbox's own. Unlike the macOS backends, which
		// keep guests apart whatever they are asked for, the default bridge
		// here is an ordinary layer 2 segment: two sandboxes on it reach each
		// other the way two containers do. So this is the runtime where the
		// posture has actual work to do, and the work is a network per
		// sandbox. Created before the run, in Run, because nerdctl will not
		// make one on demand.
		args = append(args, "--network", sandboxNetwork(spec.Name))
	}
	// Published at creation, which is the only time this runtime can do it:
	// a container's port bindings are part of the container, and adding one
	// means replacing the container. That is why Publisher is implemented on
	// the other adapter and not here, and why `brig network publish` says so.
	for _, p := range spec.Publish {
		args = append(args, "--publish", fmt.Sprintf("%s:%d:%d/%s",
			p.Addr(), p.HostPort, p.GuestPort, p.Proto()))
	}
	// "shared" passes no --network at all, so the runtime's own default is
	// used. Said as an absence rather than a flag because that is what every
	// sandbox before this had, and naming the default explicitly would change
	// behaviour for anyone who had configured a different one.
	if spec.GenericBoot {
		// urunc reads these from the container's OCI spec, so nerdctl only has
		// to carry them through.
		if err := n.refuseGenericBootOnDocker(); err != nil {
			return nil, nil, err
		}
		// oras rather than hull: hull does not build on Linux, so there is
		// nothing to ask. See bootfetch.go.
		annotations, err := bootAnnotations(spec.BootAssets, nil, orasFetcher(spec))
		if err != nil {
			return nil, nil, err
		}
		monitor, err := n.monitor(spec)
		if err != nil {
			return nil, nil, err
		}
		annotations = append(annotations, annotationHypervisor+"="+monitor)
		mode, err := n.rootfsMode(spec)
		if err != nil {
			return nil, nil, err
		}
		if mode != "" {
			annotations = append(annotations, annotationRootfsMode+"="+mode)
		}
		for _, kv := range annotations {
			args = append(args, "--annotation", kv)
		}
	}
	setup, err := setupArgs(spec, RunPath{n.driver(), containerdRuntime()})
	if err != nil {
		return nil, nil, err
	}
	args = append(args, setup...)
	for _, s := range spec.Shares {
		mount := s.Host + ":" + s.Guest
		if s.ReadOnly {
			mount += ":ro"
		}
		args = append(args, "-v", mount)
	}
	for _, t := range spec.Tmpfs {
		args = append(args, "--tmpfs", t)
	}
	envArgs, envVals, err := splitEnv("-e", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	// A container exits when its command does, and the sandbox has to outlive
	// the exec that uses it -- the whole point is that the VM keeps running
	// between invocations. Park it on a shell that never returns.
	//
	// The image is booted by the verified digest when verify resolved one, so
	// the object that boots is the object that was checked, whatever the tag has
	// moved to since. containerd resolves the digest against its store, so a
	// copy already present is not re-pulled.
	args = append(args, withDigest(spec.Image, spec.Digest), "sleep", "infinity")
	return args, envVals, nil
}

func (n *nerdctl) execArgs(spec ExecSpec) (args, env []string, err error) {
	args = []string{"exec", "-i"}
	if spec.TTY {
		args = append(args, "-t")
	}
	if spec.Cwd != "" {
		args = append(args, "-w", spec.Cwd)
	}
	if spec.User != "" {
		args = append(args, "-u", spec.User)
	}
	envArgs, envVals, err := splitEnv("-e", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	args = append(args, spec.Name)
	return append(args, spec.Cmd...), envVals, nil
}

func (n *nerdctl) Probe(spec ExecSpec) bool {
	args, envVals, err := n.execArgs(spec)
	if err != nil {
		return false
	}
	// A probe of a guest that still boots waits for its agent, and a run told
	// to end must not wait with it.
	ctx := spec.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, n.bin, args...)
	cmd.Env = mergeEnv(telemetryEnv(false), envVals)
	return cmd.Run() == nil
}

func (n *nerdctl) Output(spec ExecSpec) (string, error) {
	args, envVals, err := n.execArgs(spec)
	if err != nil {
		return "", err
	}
	ctx := spec.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if spec.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, n.bin, args...)
	// The same reason as agentCallWaitDelay on hull: a killed exec can leave
	// a child holding the output pipe, and Run would wait on it.
	cmd.WaitDelay = agentCallWaitDelay
	cmd.Env = mergeEnv(telemetryEnv(spec.Counted), envVals)
	// Cancel runs only when the context ends before the exec does, so it
	// records a kill. Reading ctx.Err() after Run instead would blame the
	// guest for a command that failed on its own while its output was still
	// draining past the deadline.
	var killed atomic.Bool
	cmd.Cancel = func() error {
		killed.Store(true)
		return cmd.Process.Kill()
	}
	out := cappedOutput{max: maxOutput}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		// Run reports a killed exec as "signal: killed". Say why it was
		// killed, so a caller can tell a silent guest from a failed command.
		if killed.Load() {
			if errors.Is(ctx.Err(), context.Canceled) {
				return "", fmt.Errorf("the guest call was cancelled: %w (%v)", ctx.Err(), err)
			}
			return "", fmt.Errorf("the guest did not answer: %w (%v)", ctx.Err(), err)
		}
		return "", err
	}
	return out.result()
}

// Feed runs a command with a value on its standard input. execArgs already
// carries -i, so the exec's stdin is open for spec.Stdin to fill; there is no
// agent-socket accept-before-guest window here, so unlike hull's Feed this
// needs no separate deadline.
func (n *nerdctl) Feed(spec ExecSpec) error {
	args, envVals, err := n.execArgs(spec)
	if err != nil {
		return err
	}
	cmd := exec.Command(n.bin, args...)
	cmd.Env = mergeEnv(telemetryEnv(spec.Counted), envVals)
	cmd.Stdin = spec.Stdin
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// replaceCmd builds the handover argv and environment in one place, so the
// terminal handover and the --json child cannot drift: Replace and Attach both
// read from here, the way the hull adapter's replaceCmd serves both there.
func (n *nerdctl) replaceCmd(spec ExecSpec) (argv, env []string, err error) {
	args, envVals, err := n.execArgs(spec)
	if err != nil {
		return nil, nil, err
	}
	argv = append([]string{n.bin}, args...)
	env = mergeEnv(telemetryEnv(spec.Counted), envVals)
	return argv, env, nil
}

func (n *nerdctl) Replace(spec ExecSpec) error {
	argv, env, err := n.replaceCmd(spec)
	if err != nil {
		return err
	}
	// brig's process ends at the exec: its command event is queued, and
	// a process of its own uploads it.
	telemetry.Handover()
	// The pending EOF is read as late as brig can manage, while the terminal is
	// still canonical. The part of the race left is nerdctl's own.
	if spec.TTY {
		consumePendingEOF(os.Stdin)
	}
	if err := execHandover(n.bin, argv, env); err != nil {
		telemetry.HandoverFailed()
		return err
	}
	return nil
}

// Attach runs the same handover as a child instead of replacing brig, for the
// --json path. It builds from replaceCmd, exactly as Replace does, so the two
// carry the same argv and env.
func (n *nerdctl) Attach(spec ExecSpec) (int, error) {
	argv, env, err := n.replaceCmd(spec)
	if err != nil {
		return 0, err
	}
	// Same reason as in Replace: the mark is read before nerdctl can switch the
	// terminal to raw.
	if spec.TTY {
		consumePendingEOF(os.Stdin)
	}
	return attachHandover(argv, env)
}

// Stop takes the sandbox's egress resolver and rules with it, once the
// sandbox is confirmed stopped. The next boot installs them again from the
// policy as it stands then.
func (n *nerdctl) Stop(name string) error {
	err := n.quiet("stop", name)
	n.dropEgress(name)
	return err
}

// Remove takes the sandbox's own network with it when there is one. Stop does
// not: a stopped sandbox is started again, and it wants the network it had.
//
// The network is removed after the container, because a network with a
// container still attached will not go. Whether this sandbox actually had one
// is not tracked -- removing a network that was never created fails, and that
// failure is ignored, which is cheaper than a second piece of state that can
// disagree with the runtime.
func (n *nerdctl) Remove(name string) error {
	err := n.quiet("rm", name)
	n.dropEgress(name)
	n.removeSandboxNetwork(name)
	return err
}

func (n *nerdctl) quiet(verb, name string) error {
	cmd := exec.Command(n.bin, verb, name)
	cmd.Env = mergeEnv(telemetryEnv(false))
	return cmd.Run()
}

// Logs streams the container's log. nerdctl documents --follow, --tail,
// --since and --timestamps, but brig drives it against --follow and --tail
// only, so the two runtimes offer brig the same thing and brig does not promise
// what only one of them has. nerdctl has no negative tail -- its default is
// already all -- so a -1 is passed as an absent flag rather than the literal.
func (n *nerdctl) Logs(spec LogsSpec) error {
	args := []string{"logs"}
	if spec.Follow {
		args = append(args, "--follow")
	}
	if spec.Tail >= 0 {
		args = append(args, "--tail", strconv.Itoa(spec.Tail))
	}
	args = append(args, spec.Name)
	cmd := logsCommand(spec, n.bin, args)
	cmd.Env = mergeEnv(telemetryEnv(false))
	cmd.Stdout = spec.Out
	cmd.Stderr = spec.Err
	return cmd.Run()
}

func (n *nerdctl) LogsHint(name string) string {
	return fmt.Sprintf("%s logs %s", n.bin, name)
}
