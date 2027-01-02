package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/telemetry"
	"github.com/brig-sh/brig/internal/verify"
)

// hull drives the microVM runtime of that name. On macOS it boots the guest on
// a hypervisor of its own. On Linux it is a containerd client that boots the
// guest through urunc.
type hull struct {
	bin string
	// linux marks a hull built for Linux. Its command line differs from the
	// macOS one, and the network gateway the macOS backends rely on does not
	// exist on Linux, so the adapter has to know which hull it drives.
	//
	// A field rather than build tags, so that one test binary checks both
	// command lines. CI runs on Linux alone, and a macOS half behind a darwin
	// tag would be compiled and tested nowhere. The zero value is the macOS
	// hull, the only one brig drove before this field existed and the one
	// every test that builds a hull by hand means. See newHullFor for why
	// the binary is asked rather than the host.
	linux bool
	// pins caches the one question PinsDigest asks the binary, because the
	// verify path may ask more than once per run and the answer cannot change
	// while brig is running.
	pinsOnce sync.Once
	pins     bool
	// versionOnce caches `hull --version`, which PinsDigest and the
	// telemetry gate both read.
	versionOnce sync.Once
	versionOut  string
	versionErr  error
}

// takesHostname reports whether this hull's run takes --hostname, as its
// `version --json` says under capabilities.run. An older hull refuses the
// flag as unknown, and has no such report.
func (h *hull) takesHostname() bool {
	r, ok := runReportOf(h.bin)
	return ok && r.Hostname
}

// version returns what `hull --version` printed, asked once per process.
func (h *hull) version() string {
	h.versionOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, h.bin, "--version")
		cmd.Env = mergeEnv(telemetryEnv(false))
		// Without WaitDelay a child that a wrapper script left behind holds
		// the output pipe open, and the deadline does not end the question.
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		// hull exited 0, and only such a child held the pipe: the answer is
		// hull's, not a failure.
		if errors.Is(err, exec.ErrWaitDelay) {
			err = nil
		}
		h.versionOut, h.versionErr = string(out), err
	})
	return h.versionOut
}

// countedEnv is telemetryEnv for a call to this hull. An operation the user
// asked for is counted only when the hull can be told to leave the command
// event to brig: a hull before 0.1.0-rc31 reads any suppress value but "1"
// as none, and would count the command a second time. A hull whose version
// does not read as one, a build from source, is not counted, because it may
// be such a hull.
func (h *hull) countedEnv(counted bool) []string {
	return telemetryEnv(counted && telemetry.Counting() && hullVersionAtLeast(h.version(), 31, false))
}

func newHull(bin string) (Runtime, error) { return newHullFor(bin, goruntime.GOOS) }

// newHullFor finds the hull to drive on a host running goos, and marks one
// built for Linux.
//
// The mark comes from the binary, not from goos alone. brig's CI runs on
// Linux and checks the macOS paths there, against a stub hull named by
// BRIG_RUNTIME=hull: a mark taken from the host would send every such test
// down the Linux path instead. `hull --version` ends with the platform the
// binary was built for, as in "(go1.26.4, linux/amd64)", so the hull itself
// says which one it is. Every hull has said so since before the first Linux
// build.
//
// On a Linux host only a hull that says darwin is the macOS hull, and the
// test stubs say so. A hull that does not say, or whose --version fails or
// hangs, is the Linux hull. Guessing macOS would read the macOS hvi rows,
// where a policy is enforced, on a host with no gateway to enforce it. On
// any other host no hull is asked: only the macOS hull runs there.
func newHullFor(bin, goos string) (Runtime, error) {
	if bin == "" {
		p, err := exec.LookPath("hull")
		if err != nil {
			if goos == "linux" {
				return nil, fmt.Errorf("%w: brig drives hull, and none was there. The runtime bundle carries one: "+
					"see https://github.com/brig-sh/brig/blob/main/docs/install.md#linux, "+
					"or point BRIG_RUNTIME_BIN at a build", ErrNoRuntime)
			}
			return nil, fmt.Errorf("%w: brig drives hull on macOS, and none was there. "+
				"See https://github.com/brig-sh/brig/blob/main/docs/install.md, "+
				"or point BRIG_RUNTIME_BIN at a build", ErrNoRuntime)
		}
		bin = p
	}
	h := &hull{bin: bin}
	h.linux = goos == "linux" && (builtFor(h.version()) != "darwin" || h.versionErr != nil)
	return h, nil
}

// builtFor is the operating system `hull --version` says the binary was built
// for, or "" when it does not say. The platform is the last field in the
// parentheses, os/arch.
func builtFor(version string) string {
	open, end := strings.LastIndexByte(version, '('), strings.LastIndexByte(version, ')')
	if open < 0 || end < open {
		return ""
	}
	fields := strings.Split(version[open+1:end], ",")
	goos, _, ok := strings.Cut(strings.TrimSpace(fields[len(fields)-1]), "/")
	if !ok {
		return ""
	}
	return goos
}

// BootsLinuxBundle is true on hull on Linux, which boots the runtime bundle's
// files through urunc. On macOS the bundle plays no part. See
// LinuxBundleBooter.
func (h *hull) BootsLinuxBundle() bool { return h.linux }

func (h *hull) Kind() string { return "hull" }

func (h *hull) Bin() string { return h.bin }

// Isolation is a microVM on every hull backend: vz, hvi and qemu are all
// hypervisors, so the guest has a kernel of its own whichever one boots it.
// The backend is named anyway, because it decides what that VM can do -- the
// graphical console, the shares, the gateway -- and a reader asking what their
// sandbox is wants the whole answer in one row.
//
// The default is applied here rather than reported as blank, so the row names
// the backend that will actually boot rather than the absence of a setting.
//
// The rootfs is overlay-block when runArgs hands hull that mode, read from
// rootfsMode, the same call Run makes. Otherwise it is the value runArgs
// hands --rootfs-type. With none, brig passes no flag and hull picks
// per backend. The row says that and names no type, because hull's default is
// hull's to change.
//
// hull on Linux has no backend of its own: its guest boots on containerd and
// urunc, so its row is the urunc row, built by containerdIsolation. The
// hypervisor is the monitor linuxMonitor picks on a generic boot, which is hvi
// where the run names none or vz, and urunc's own default on any other boot,
// where brig names none. The rootfs is the mode brig hands urunc or urunc's
// default, never a --rootfs-type: hull on Linux passes none, and on Linux how
// the VM reaches its root is urunc's decision. A boot that brings its own root
// names none. Otherwise brig plan would show vz on a host that has none, or a
// hull default root that no Linux boot has.
func (h *hull) Isolation(spec RunSpec) Isolation {
	if h.linux {
		return linuxHullIsolation(spec)
	}
	hv := hypervisor(spec)
	rootfs := orDefault(spec.RootfsType, "hull default")
	mode, err := h.rootfsMode(spec, hv)
	if err != nil {
		// CanRun refuses this run. The row names the mode asked for.
		mode = spec.RootfsMode
	}
	if mode != "" {
		rootfs = mode
	}
	return Isolation{Boundary: BoundaryVM, Detail: fmt.Sprintf("hull, %s backend, rootfs %s", hv, rootfs)}
}

// Budgets asks the hull on this machine which budgets it enforces, from the
// capabilities.budgets section of its `version --json`. A hull with no such
// section, or whose report brig could not read, enforces none. The same
// binary answers on every backend, so spec is not read yet.
func (h *hull) Budgets(RunSpec) []Budget {
	r, ok := budgetReportOf(h.bin)
	if !ok {
		return nil
	}
	var bs []Budget
	for _, b := range []struct {
		on     bool
		budget Budget
	}{
		{r.Tasks, BudgetTasks},
		{r.Disk, BudgetDisk},
		{r.StdoutBytes, BudgetStdout},
		{r.WallTime, BudgetWallTime},
	} {
		if b.on {
			bs = append(bs, b.budget)
		}
	}
	return bs
}

// linuxHullIsolation is the ISOLATION row of hull on Linux. See Isolation.
func linuxHullIsolation(spec RunSpec) Isolation {
	if !spec.GenericBoot {
		return containerdIsolation("hull", uruncShim, uruncShim, "", "")
	}
	monitor, err := linuxMonitor(spec.Hypervisor)
	if err != nil {
		// CanRun refuses this run. The row names the hypervisor asked for.
		monitor = spec.Hypervisor
	}
	mode, err := linuxHullRootfsMode(spec)
	if err != nil {
		// CanRun refuses this run. The row names the mode asked for.
		mode = spec.RootfsMode
	}
	return containerdIsolation("hull", uruncShim, uruncShim, monitor, orDefault(mode, "urunc default"))
}

// Backend names the backend the run boots on, which is what brig plan
// reports. On macOS it is the hypervisor asked for, as brig plan reported
// before hull named one. hull on Linux boots on urunc, so there it is the
// monitor the ISOLATION row names: the one linuxMonitor picks on a generic
// boot, and "" on any other, where urunc picks. Without it the RUNTIME row
// said vz, or nothing, where the ISOLATION row said hvi. A name urunc does not
// run reports as asked, and the run refuses it.
func (h *hull) Backend(spec RunSpec) string {
	if !h.linux {
		return spec.Hypervisor
	}
	if !spec.GenericBoot {
		return ""
	}
	monitor, err := linuxMonitor(spec.Hypervisor)
	if err != nil {
		return spec.Hypervisor
	}
	return monitor
}

// PinsDigest asks the hull on this machine whether it can boot a digest
// reference from its own store, which it can from 0.1.0-rc23. Before that a
// repo@sha256:... boot missed the cache and re-pulled every run, and failed
// outright under --pull=never with the bytes on disk, so brig verified and
// booted the tag there and said so rather than claim a pin it did not make.
//
// The binary is asked, not a build-time constant, because the hull brig drives
// is whatever is on PATH or in BRIG_RUNTIME_BIN, and it may be older than brig.
// See hullVersionPinsDigest for how the answer is read and why an unreadable
// one pins.
//
// One thing to know when upgrading: an image pulled under an older hull has no
// index digest on record, and a multi-arch tag resolves to its index digest,
// so the first pinned boot of such an image misses the cache and pulls once.
// From then on the store answers. Under --pull=never that first boot fails
// until the image is pulled again.
func (h *hull) PinsDigest() bool {
	h.pinsOnce.Do(func() {
		h.pins = hullVersionPinsDigest(h.version())
	})
	return h.pins
}

// LocalDigest answers "" on hull, which the verify path reads as "cannot say"
// and raises no mismatch over. The boot is still pinned; what is missing is
// the report that the copy on disk differs from what the registry serves.
//
// It cannot answer yet because hull exposes nothing brig could compare: `hull
// images` prints a truncated manifest digest and no index digest, and a
// multi-arch tag resolves to its index digest, which is a different object
// from the per-platform manifest the store is keyed by. Handing back the
// manifest digest would make every multi-arch image look like a mismatch and
// stop a first-party boot with a prompt for nothing. Silence is the honest
// answer until hull prints the index digest it recorded.
func (h *hull) LocalDigest(string) (string, error) { return "", nil }

// hullVersionPinsDigest reads `hull --version` and reports whether that hull
// resolves a digest reference against its own store.
//
// Before 0.1.0-rc23 the store lookup compared the reference as a string, so a
// repo@sha256:... boot missed the cache and re-pulled every run, and failed
// outright under --pull=never with the bytes on disk. From rc23 the lookup
// parses the reference and answers a digest, the index digest included, so a
// pinned boot finds its bytes.
//
// A channel build, rc22-main.<date>, compares by the release it was cut
// after. Anything that does not read as a version is a build from source, and
// it pins. A wrong guess in that direction costs a re-pull, never a weaker check:
// a digest the store cannot answer is fetched from the registry, and that is
// the verified bytes either way. A wrong guess the other way would silently
// leave a capable hull on the tag, which is the outcome this function exists
// to avoid.
func hullVersionPinsDigest(out string) bool {
	return hullVersionAtLeast(out, 23, true)
}

// untaggedPseudoVersion is the pseudo-version Go gives a commit with no tag
// behind it, without its leading v: 0.0.0, the commit time as fourteen digits
// and twelve hex digits of the commit, then hull's +dirty when the tree was.
var untaggedPseudoVersion = regexp.MustCompile(`^0\.0\.0-[0-9]{14}-[0-9a-f]{12}(\+\S*)?$`)

// hullVersionAtLeast reads `hull --version` and reports whether that hull is
// 0.1.0-rc<rc> or later. Anything that does not read as a version is a build
// from source, and gets unknown: each caller knows which wrong guess costs
// less.
//
// So does Go's pseudo-version for a commit with no tag behind it,
// 0.0.0-<date>-<commit>. It is what a checkout without hull's tags builds as,
// a one-commit-deep fetch among them, and it says nothing about which release
// the commit follows. Read as 0.0.0 it put a current hull below rc23, and brig
// stopped pinning boot images by digest under it.
func hullVersionAtLeast(out string, rc int, unknown bool) bool {
	word := VersionToken(out)
	if word == "" || untaggedPseudoVersion.MatchString(word) {
		return unknown
	}
	base, pre, _ := strings.Cut(word, "-")
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return unknown
	}
	var v [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return unknown
		}
		v[i] = n
	}
	switch {
	case v[0] > 0 || v[1] > 1 || (v[1] == 1 && v[2] > 0):
		return true // past 0.1.0 altogether
	case v[0] == 0 && v[1] == 1 && v[2] == 0:
		if pre == "" {
			return true // 0.1.0 final
		}
		n, ok := strings.CutPrefix(pre, "rc")
		if !ok {
			return unknown
		}
		// A channel build reads as rc29-main.<date>: that release's code,
		// plus what main had on the date. Compare the release it was cut
		// after. Anything else after the digits -- rc22.0.<date>-<commit>,
		// rc29+dirty -- is a build from source.
		end := 0
		for end < len(n) && n[end] >= '0' && n[end] <= '9' {
			end++
		}
		if end < len(n) && n[end] != '-' {
			return unknown
		}
		got, err := strconv.Atoi(n[:end])
		if err != nil {
			return unknown
		}
		return got >= rc
	default:
		return false // 0.0.x
	}
}

// hypervisor is the backend a run boots on. A profile names one, and
// BRIG_HYPERVISOR beats the profile; both are resolved before they reach here,
// see wrap. A spec that names none boots on hvi, the backend with a network
// gateway of its own, so an isolated network and an egress policy work
// without a setting. A graphical profile boots on vz, the only backend that
// opens a window.
func hypervisor(spec RunSpec) string {
	if spec.Hypervisor == "" && spec.GUI {
		return "vz"
	}
	return hypervisorOrDefault(spec.Hypervisor)
}

// hypervisorOrDefault is where the default lives, so the backend that boots and
// the backend the envelope names are read off one line.
func hypervisorOrDefault(hv string) string { return orDefault(hv, "hvi") }

// DefaultHypervisor is the backend a run on rt boots on when neither the
// profile nor BRIG_HYPERVISOR names one: hvi, or vz for a graphical profile.
// It is empty where the choice is not a macOS backend: hull on Linux picks
// its monitor itself, and with no runtime there is no backend to name.
func DefaultHypervisor(rt Runtime, gui bool) string {
	if rt == nil || rt.Kind() != "hull" || IsLinuxHull(rt) {
		return ""
	}
	if gui {
		return "vz"
	}
	return "hvi"
}

// The kernel and initrd a genericBoot profile needs live in boot.go: both
// backends take the same two annotations, so resolving them is not hull's
// business alone.

// pullAssets downloads the published boot bundle by asking hull to do it.
//
// hull needs the same kernel and initrd for its own `hull run`, so it already
// knows the reference, the asset directory and the registry credentials. brig
// driving that is one implementation instead of two that have to agree, and it
// means a genericBoot profile works on a clean machine with no manual step.
//
// A first run downloads the boot assets here and the image inside `hull run`
// (see pullWatch). Both get a notice at each end rather than a stream: hull's
// own download progress goes to Progress, which is empty unless somebody asked
// for it, and the two notices say that a minute of silence is a download rather
// than a hang. On a terminal the notice spins instead; see announce.
func (h *hull) pullAssets(dir string, notice, progress io.Writer) error {
	return h.fetchAssets(dir, BootFetch{}, notice, progress)
}

// fetchAssets is pullAssets for the bundle fetch names, over the files there
// when fetch.Replace asks.
func (h *hull) fetchAssets(dir string, fetch BootFetch, notice, progress io.Writer) error {
	// A reference brig chose, rather than one BRIG_BOOT_ASSETS_REF names, is
	// in brig's repository at brig's release, and only a hull that boots that
	// release can take it. An override is the user's to pair with their hull.
	if fetch.Ref != "" && bootAssetsRefOverride() == "" {
		if err := h.checkHullBundle(fetch.Ref); err != nil {
			return err
		}
	}
	end := announce(notice, fetchNotice(fetch), "kernel and initrd downloaded")
	args := []string{"assets", "pull"}
	if fetch.Replace {
		args = append(args, "--force")
	}
	cmd := exec.Command(h.bin, args...)
	// Pin hull to the directory brig resolved. That directory came from hull
	// itself via assetDir, so this is not brig overriding a choice -- it is
	// brig making sure the place it checked and the place hull writes are the
	// same one, even if something changed between the two calls.
	//
	// Pin the reference too. brig verified a digest of the bundle
	// BRIG_BOOT_ASSETS_REF names, and hull reads its own HULL_BOOT_ASSETS_REF.
	// Left alone, hull fetches its default and the kernel that boots comes
	// from a bundle brig never checked. fetch.Ref is that bundle at the digest
	// that verified, so a tag that moved since cannot deliver another. With no
	// verified digest and no override brig checked its own default, so a
	// HULL_BOOT_ASSETS_REF inherited from brig's environment is dropped for the
	// same reason (#234).
	pins := []string{"HULL_BOOT_ASSETS=" + dir}
	ref := fetch.Ref
	if ref == "" {
		ref = bootAssetsRefOverride()
	}
	if ref != "" {
		pins = append(pins, "HULL_BOOT_ASSETS_REF="+ref)
	}
	// The published bundle is public, so hull pulls it with an empty Docker
	// config, as oras does on Linux (#855). A mirror keeps the host's.
	fetched := ref
	if fetched == "" {
		fetched = bootAssetsRef()
	}
	anon, cleanup, err := anonymousDockerConfig(publishedBootAssets(fetched))
	if err != nil {
		return fmt.Errorf("%s assets pull: %w", h.bin, err)
	}
	defer cleanup()
	cmd.Env = mergeEnv(telemetryEnv(false), pins, anon)
	if ref == "" {
		cmd.Env = withoutEnv(cmd.Env, "HULL_BOOT_ASSETS_REF")
	}
	said := narrate(progress)
	cmd.Stdout, cmd.Stderr = said, said
	if err := cmd.Run(); err != nil {
		end(false)
		return said.explain(fmt.Errorf("%s assets pull: %w", h.bin, err))
	}
	end(true)
	return nil
}

// anonymousDockerConfig is the environment that points a registry client at
// an empty Docker config when anonymous is true, and a function that removes
// it. See verify.EmptyDockerConfig. With anonymous false it adds nothing.
func anonymousDockerConfig(anonymous bool) ([]string, func(), error) {
	if !anonymous {
		return nil, func() {}, nil
	}
	return verify.EmptyDockerConfig()
}

// assetFetcher binds the boot-asset download to one run's writers, so a fetch
// inside runArgs still narrates where that run's output goes. The alternative
// is another two parameters threaded through runArgs, which has enough of
// them. runArgs fetches only when the spec carries no BootAssets.
func (h *hull) assetFetcher(spec RunSpec) assetFetcher {
	return func(dir string) error { return h.pullAssets(dir, spec.Notice, spec.Progress) }
}

// ResolveBootAssets is the resolve runArgs makes for a spec with no
// BootAssets, made ahead of Run. It asks hull where the assets live with no
// deadline, as a run does. See BootResolver.
//
// hull on Linux resolves to brig's own asset directory, filled by oras, and
// hull's `assets dir` and `assets pull` are not asked. wrap
// resolves before Run, so this is the fetch a Linux run gets. Asking hull here
// while runLinux and doctor go to oras would fetch through one tool and check
// through another.
func (h *hull) ResolveBootAssets(fetch BootFetch, notice, progress io.Writer) (BootAssets, error) {
	if h.linux {
		return resolveBootAssets(nil, func(dir string) error {
			return orasPull(dir, fetch, notice, progress)
		}, fetch.Replace)
	}
	return resolveBootAssets(h.assetDir, func(dir string) error {
		return h.fetchAssets(dir, fetch, notice, progress)
	}, fetch.Replace)
}

// assetDir asks hull where its boot assets live.
//
// They sit under hull's store, so the answer moves with --store-dir and with
// hull's own environment variables. brig cannot see any of that, and a path
// compiled in here would drift the moment hull changed its mind -- silently,
// because brig would find an empty directory, fetch a second copy of the same
// bundle into it, and boot a kernel hull knows nothing about.
//
// Errors are the caller's to shrug off: an older hull has no `assets dir`, and
// that should fall back to the historical path rather than refuse to boot.
//
// A run waits for the answer. Falling back on a slow hull would boot whatever
// sits at the default path, so only doctor puts a deadline on the question,
// through assetDirWithin.
func (h *hull) assetDir() (string, error) {
	return h.askAssetDir(context.Background())
}

// assetDirWithin is assetDir with a deadline, for brig doctor, which is what
// someone runs against a wedged hull and must come back. A hull that does not
// answer in time is treated like one that has no `assets dir`.
func (h *hull) assetDirWithin(d time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return h.askAssetDir(ctx)
}

func (h *hull) askAssetDir(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, h.bin, "assets", "dir")
	cmd.WaitDelay = agentCallWaitDelay
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s assets dir: %w", h.bin, err)
	}
	dir := strings.TrimSpace(out.String())
	if dir == "" {
		return "", fmt.Errorf("%s assets dir printed nothing", h.bin)
	}
	return dir, nil
}

// Running is true for a sandbox that is running, pausing or paused. A paused
// one is up: read as down, it would be removed and booted again.
func (h *hull) Running(name string) (bool, error) {
	state, err := h.psState(name)
	return state == "running" || state == statePaused, err
}

// Paused is true when `ps` lists the sandbox as paused or pausing.
func (h *hull) Paused(name string) (bool, error) {
	state, err := h.psState(name)
	return state == statePaused, err
}

// psState is the state `ps` lists for name, or "" when it lists none. It
// parses `ps` rather than asking for one instance, because a stopped
// instance still holds its name and must not read as running. A paused instance
// is listed by plain `hull ps` with the state "paused", or "pausing" while the
// pause is under way. Both are returned as paused: read as down, a sandbox
// caught mid-pause would be removed and booted again.
//
// hull can list one name more than once, so every row is read. A paused row
// wins over a running one, and a running one over any other, whatever the
// order: a stopped row listed first must not hide a sandbox that is up.
//
// A `ps` that did not run is returned as an error rather than folded into
// false. The two are different events -- no sandbox is up, versus this hull
// could not be asked -- and the caller acts on the difference; see the note on
// Runtime.Running. hull's own explanation is captured and carried along,
// because "exit status 1" on its own tells nobody which of the two it was.
func (h *hull) psState(name string) (string, error) {
	rows, err := h.psRows(context.Background(), name)
	if err != nil {
		return "", err
	}
	state := ""
	for _, row := range rows {
		switch row {
		case statePaused, "pausing":
			return statePaused, nil
		case "running":
			state = row
		default:
			if state == "" {
				state = row
			}
		}
	}
	return state, nil
}

// psRows is the state of every row `hull ps` lists under name, in order and
// as hull wrote it. It is empty when hull lists no such row.
func (h *hull) psRows(ctx context.Context, name string) ([]string, error) {
	cmd := exec.CommandContext(ctx, h.bin, "ps")
	// Only for a ctx that can end. See agentCallWaitDelay.
	if ctx.Done() != nil {
		cmd.WaitDelay = agentCallWaitDelay
	}
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if said := strings.TrimSpace(errb.String()); said != "" {
			return nil, fmt.Errorf("%s ps: %w: %s", h.bin, err, firstLines(said, 3))
		}
		return nil, fmt.Errorf("%s ps: %w", h.bin, err)
	}
	var rows []string
	for _, line := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == name {
			rows = append(rows, f[1])
		}
	}
	return rows, nil
}

// Exists asks `hull inspect`, which answers for one instance, stopped ones
// included. List may come from the plain `hull ps` fallback, which does not
// promise stopped instances.
//
// False means hull said "instance not found". That is hull holding no
// instance it can read under the name, which is not proof that none exists:
// rc29 gives the same answer for unreadable metadata, and ps leaves that
// instance out. brig reads it as absence all the same in Load's ordinary
// discovery of a name the session index has no entry for (its network and
// its legacy home), in reapOrphanHome and dropUnbootedHome, which delete a
// home no session owns, in `brig rm`, which forgets the session of a
// sandbox the reader asked to remove, and in releaseUnbooted, which gives back
// the gateway, address and /30 of a boot that failed. Network recovery for a known legacy
// session does not. It asks SandboxNetwork, so a posture hull cannot read
// stays unknown rather than discarded.
func (h *hull) Exists(name string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return h.exists(ctx, name)
}

func (h *hull) exists(ctx context.Context, name string) (bool, error) {
	cmd := exec.CommandContext(ctx, h.bin, "inspect", name)
	cmd.Env = mergeEnv(telemetryEnv(false))
	var errb bytes.Buffer
	cmd.Stderr = &errb
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	said := strings.TrimSpace(errb.String())
	if strings.Contains(said, "instance not found") {
		return false, nil
	}
	if said != "" {
		return false, fmt.Errorf("%s inspect %s: %w: %s", h.bin, name, err, firstLines(said, 3))
	}
	return false, fmt.Errorf("%s inspect %s: %w", h.bin, name, err)
}

// List reads the same table Running does. A stopped instance still holds its
// name, so it belongs in the listing -- that is exactly the thing a user
// needs to see before wondering why a name is taken.
func (h *hull) List() ([]Instance, error) {
	cmd := exec.Command(h.bin, "ps", "-a")
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		// -a is not universal across runtime versions; fall back to the plain
		// listing rather than reporting no sandboxes at all.
		cmd = exec.Command(h.bin, "ps")
		cmd.Env = mergeEnv(telemetryEnv(false))
		out.Reset()
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return nil, err
		}
	}
	var list []Instance
	for i, line := range strings.Split(out.String(), "\n") {
		// What hull prints for an empty store, in place of the table. Read
		// as a row it was an instance named "No", which hull could not
		// inspect, and that doubt kept the shared gateway up for good.
		if strings.TrimSpace(line) == "No instances found" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		// Skip a header row, whatever it is called.
		if i == 0 && (strings.EqualFold(f[0], "name") || strings.EqualFold(f[0], "id")) {
			continue
		}
		list = append(list, Instance{Name: f[0], State: f[1]})
	}
	return list, nil
}

func (h *hull) Run(spec RunSpec) error {
	if spec.Hostname != "" && !h.takesHostname() {
		spec.Hostname = ""
	}
	if h.linux {
		return h.runLinux(spec)
	}
	hv := hypervisor(spec)
	if err := h.CanRun(spec); err != nil {
		return err
	}
	net := orDefault(spec.Net, "shared")
	cut, releaseCut, err := h.holdBootCut(spec, net, hv == "hvi")
	if err != nil {
		return err
	}
	defer releaseCut()
	// hvi has no egress without the gateway, so brig guarantees one rather
	// than booting a sandbox whose network silently swallows every
	// connection. See gateway.go.
	gatewaySock, gatewayCidr := "", ""
	usedIsolated := false
	if hv == "hvi" && net != "none" {
		var release func()
		var err error
		gatewaySock, gatewayCidr, usedIsolated, release, err = h.joinGateway(spec.Name, net, spec.Egress, cut)
		if err != nil {
			return err
		}
		defer release()
		// A gateway of this sandbox's own is up, and cut if it has to be, so
		// a cut or a restore from here on reaches it. See cut.go.
		if usedIsolated {
			releaseCut()
		}
		// Before the boot, so a port that cannot be published stops the run
		// rather than leaving a sandbox up with an envelope naming a hole
		// nothing is listening on. The gateway forwards to an address, and the
		// guest need not be up yet for the listener to exist. See
		// gatewayapi.go.
		if err := reconcilePublications(gatewaySock, addrOf(gatewayCidr), spec.Publish); err != nil {
			withdrawPublications(spec.Name)
			h.releaseUnbooted(spec.Name)
			return fmt.Errorf("cannot publish %s's ports: %w", spec.Name, err)
		}
	}
	args, envVals, err := runArgsFor(h.rootfsMode, spec, hv, net, gatewaySock, gatewayCidr, h.assetDir, h.assetFetcher(spec))
	if err != nil {
		// No guest will boot behind the forwards installed above, and a
		// sandbox that was never created gives stop and rm nothing to act on.
		// A boot that joined no gateway took nothing to give back, and a
		// refused command line starts no runtime process, not even inspect.
		withdrawPublications(spec.Name)
		if gatewaySock != "" {
			h.releaseUnbooted(spec.Name)
		}
		return err
	}

	if err := h.boot(spec, args, envVals); err != nil {
		// The forwards were installed for a guest that did not boot. On the
		// shared gateway they would hold the host ports until it restarts.
		withdrawPublications(spec.Name)
		h.releaseUnbooted(spec.Name)
		return err
	}
	// A guest that is not behind this sandbox's isolated gateway leaves nothing
	// for that gateway to serve. One still up here outlived an earlier
	// instance whose stop or removal failed, and NetworkStale would read it as
	// the posture of this guest, so brig info named `isolated` for a sandbox
	// with no isolation. After the boot rather than before: a `hull run` that
	// fails can be one refused because the old instance still holds the name,
	// and that guest is still behind the gateway.
	if !usedIsolated {
		shutDownGateway(spec.Name)
	}
	return nil
}

// releaseUnbooted gives back what a boot that failed took for name: the
// isolated gateway it started, and the address and the /30 it was assigned.
// It does so only when hull holds no instance under the name. A boot fails
// here when `hull run` does, and also before it, once the gateway is joined:
// a port that cannot be published, or boot assets that cannot be fetched.
//
// Nothing else would. `brig rm` finds no sandbox, so it never reaches Remove,
// and the gateway stayed up until `brig rm --all` (#470). A `hull run` that
// fails can also be one refused because an instance still holds the name,
// and that guest is still behind the gateway and on the address. So an
// instance that exists, or a `hull inspect` that cannot say, keeps all of it.
// hull also says "instance not found" for an instance whose metadata it
// cannot read (see Exists), so one left half-created by the failed boot reads
// as absent and is released.
//
// The isolated gateway goes whatever posture this boot asked for, as in
// Remove. One left by an earlier instance whose stop or removal failed would
// otherwise keep serving the /30 given back below, and the next sandbox
// assigned that /30 would start a second gateway on it.
func (h *hull) releaseUnbooted(name string) {
	if exists, err := h.Exists(name); err != nil || exists {
		return
	}
	shutDownGateway(name)
	releaseGatewayIP(name)
	releaseSandboxNet(name)
}

// ownGatewayAnswers reports whether a gateway of the sandbox's own is up. A
// socket path that cannot be made counts as one that is.
func ownGatewayAnswers(name string) bool {
	sock, err := isolatedSocket(name)
	return err != nil || gatewayReachable(sock)
}

// joinGateway picks the gateway a networked sandbox joins on net, starting it
// if nothing serves it yet, and returns its control socket and the address the
// guest takes on it. isolated says the gateway is this sandbox's own. release
// is run once `hull run` has returned.
//
// hull takes the socket and the address together and configures the guest
// statically, so both are ours to assign. Both hulls join a gateway the same
// way, so both ask this.
//
// cut is a sandbox whose network is recorded as cut. Its gateway is started
// cut, and has to say it is before the guest joins it, or the boot is refused.
// holdBootCut lets such a boot through only on a gateway of its own.
func (h *hull) joinGateway(name, net string, policy Egress, cut bool) (sock, cidr string, isolated bool, release func(), err error) {
	if isolatedNet(net, policy) {
		// A network of this sandbox's own, which is also the only place a
		// policy can be enforced: the rules go on this gateway, and no
		// other sandbox is behind it. See gateway.go and sandboxnet.go.
		_, held := lookupSandboxNet(name)
		index, err := sandboxNet(name)
		if err != nil {
			return "", "", false, nil, err
		}
		var flags []string
		if cut {
			flags = []string{"--cut"}
		}
		sock, err := ensureIsolatedGateway(h.bin, h.gatewayPath(), name, index, policy, flags...)
		if err != nil {
			// A /30 this boot assigned goes back, since no guest will join a
			// gateway on it. One held before stays: an old gateway that could not
			// be stopped may still serve it. So does one whose gateway still
			// answers: the Remove before a boot gives the /30 back whether or not
			// it could stop the gateway, and this boot may have been assigned the
			// same one.
			if !held && !ownGatewayAnswers(name) {
				releaseSandboxNet(name)
			}
			return "", "", false, nil, err
		}
		if cut {
			if err := confirmBootCut(sock); err != nil {
				h.releaseUnbooted(name)
				return "", "", false, nil, fmt.Errorf("the network of %s is recorded as cut, and its "+
					"gateway did not confirm the cut, so the sandbox is not booted: %w", name, err)
			}
		}
		return sock, sandboxCIDR(index), true, func() {}, nil
	}
	sock, release, err = ensureSharedGateway(h.bin, !h.linux)
	if err != nil {
		return "", "", false, nil, err
	}
	// One address on the network every shared sandbox is on. See
	// gatewayip.go.
	cidr, err = gatewayCIDR(name)
	if err != nil {
		release()
		return "", "", false, nil, err
	}
	// The release is held until `hull run` returns, by which time the VMM
	// names the socket in the process table on macOS, and hull on Linux lists
	// the instance. See leaseSharedGateway and PruneSharedNetwork.
	return sock, cidr, false, release, nil
}

// boot runs `hull run` with args, the command line of either hull, and envVals
// in its environment. Both hulls boot through here, so they report a boot the
// same way.
func (h *hull) boot(spec RunSpec, args, envVals []string) error {
	cmd := exec.Command(h.bin, args...)
	// hull pulls a missing image inside `hull run`, and its registry client
	// reads the Docker config first. A helper that never answers, as Docker
	// Desktop's does when the app is not running, held the boot with no
	// deadline (#855).
	anon, cleanup, err := anonymousDockerConfig(spec.AnonymousPull)
	if err != nil {
		return fmt.Errorf("%s run: %w", h.bin, err)
	}
	defer cleanup()
	cmd.Env = mergeEnv(h.countedEnv(spec.Counted), envVals, anon)
	cmd.Stdout = nil // the instance id is not interesting; failures explain themselves
	// Held rather than passed through. What hull says on its way up is a pull
	// progress bar and a boot message, which is noise on a boot that works and
	// the only evidence there is on one that does not, so it is quoted back on
	// the error and otherwise dropped. See narration.
	said := narrate(spec.Progress)
	cmd.Stderr = said
	// hull pulls a missing image inside `hull run` and reports the pull only on
	// this stream, so pullWatch reads it from here. Under --verbose the stream
	// is on screen and shows the pull itself.
	var pull *pullWatch
	if spec.Progress == nil && spec.Notice != nil {
		pull = &pullWatch{notice: spec.Notice, ref: spec.Image}
		cmd.Stderr = io.MultiWriter(said, pull)
	}
	err = cmd.Run()
	pull.finish(err == nil)
	if err != nil {
		return said.explain(fmt.Errorf("%s run: %w", h.bin, err))
	}
	// A warning is the one thing on a boot that worked worth reading. hull on
	// Linux warns, and exits 0, when the image's user may not write to the
	// gateway socket hvi joins as that user: the guest is up with no network,
	// and with the warning held as the rest is, nothing said why.
	if spec.Progress == nil {
		for _, w := range said.warnings() {
			noticef(spec.Notice, "%s: %s", filepath.Base(h.bin), w)
		}
	}
	return nil
}

// runLinux boots a sandbox on hull on Linux. A networked one joins a hull
// network gateway, as an hvi sandbox does on macOS: the shared one, or one of
// its own when it is isolated. urunc has hvi join it through the socket, and
// the guest has no other network. hull's CNI bridge is never used: every
// sandbox on it shares one L2 segment, so one guest could reach, or answer
// ARP for, any other, whatever posture either asked for.
//
// The published ports, the diverts and brig.internal ride the gateway as on
// hvi: the diverts and the brig.internal record are on the command line brig
// starts the gateway with, and the ports are installed on it before the boot.
func (h *hull) runLinux(spec RunSpec) error {
	if err := linuxSupports(spec); err != nil {
		return err
	}
	net := orDefault(spec.Net, "shared")
	cut, releaseCut, err := h.holdBootCut(spec, net, true)
	if err != nil {
		return err
	}
	defer releaseCut()
	gatewaySock, gatewayCidr := "", ""
	usedIsolated := false
	if net != "none" {
		var release func()
		var err error
		gatewaySock, gatewayCidr, usedIsolated, release, err = h.joinGateway(spec.Name, net, spec.Egress, cut)
		if err != nil {
			return err
		}
		defer release()
		// As on macOS. See Run.
		if usedIsolated {
			releaseCut()
		}
		// Before the boot, so a port that cannot be published stops the run
		// rather than leaving a sandbox up with an envelope naming a hole
		// nothing is listening on. The gateway forwards to an address, and the
		// guest need not be up yet for the listener to exist. See
		// gatewayapi.go. A gateway that cannot publish is refused with the
		// remedy of hull on Linux; see linuxUnpublishable.
		refuse := func(err error) error { return linuxUnpublishable(err, gatewaySock) }
		if err := reconcilePublicationsWith(gatewaySock, addrOf(gatewayCidr), spec.Publish, refuse); err != nil {
			withdrawPublications(spec.Name)
			h.releaseUnbooted(spec.Name)
			return fmt.Errorf("cannot publish %s's ports: %w", spec.Name, err)
		}
	}
	// hull checks the kernel against the record beside it before it boots.
	fillBootRecord(spec)
	// oras rather than `hull assets pull`, as in ResolveBootAssets. A run wrap
	// drives arrives with BootAssets resolved, so this fetches only for a
	// caller that resolved none.
	args, envVals, err := linuxRunArgs(spec, gatewaySock, gatewayCidr, orasFetcher(spec))
	if err != nil {
		// No guest will boot behind the forwards installed above, and a
		// sandbox that was never created gives stop and rm nothing to act on.
		// As on macOS, only a boot that joined a gateway has one to give back.
		withdrawPublications(spec.Name)
		if gatewaySock != "" {
			h.releaseUnbooted(spec.Name)
		}
		return err
	}
	if err := h.boot(spec, args, envVals); err != nil {
		// The forwards were installed for a guest that did not boot. On the
		// shared gateway they would hold the host ports until it restarts.
		withdrawPublications(spec.Name)
		h.releaseUnbooted(spec.Name)
		return err
	}
	// As on macOS: an isolated gateway still up under a sandbox that is not
	// behind it outlived an earlier instance, and NetworkStale would read it
	// as this one's posture. See Run.
	if !usedIsolated {
		shutDownGateway(spec.Name)
	}
	return nil
}

// brigInternalProbes holds the answer of ProbeBrigInternal per hull binary.
// Each probe runs a process, and brig info asks more than once.
var brigInternalProbes sync.Map

// ProbeBrigInternal reports whether this hull's network gateway takes
// --divert, which brig.internal needs beside the --host record every hull
// takes. A hull without it refuses the flag only when the sandbox's gateway
// starts. A refusal names the run path of the hull asked.
func (h *hull) ProbeBrigInternal() error {
	if err, ok := brigInternalProbes.Load(h.bin); ok {
		err, _ := err.(error)
		return err
	}
	err := gatewayDivertsOn(h.bin, h.gatewayPath())
	brigInternalProbes.Store(h.bin, err)
	return err
}

// ProbeLinkLocal reports whether this hull's network gateway takes a
// --divert of LinkLocalDivert. See gatewayDivertsLinkLocalOn. A refusal names
// the run path of the hull asked.
func (h *hull) ProbeLinkLocal() error { return probeLinkLocalOn(h.bin, h.gatewayPath()) }

// BrigInternalAddr is the address of the sandbox's own gateway, which hull
// answers brig.internal with. A sandbox that reaches brig.internal has a
// gateway of its own (see isolatedNet), on the network sandboxNet assigns it.
func (h *hull) BrigInternalAddr(name string) (netip.Addr, error) {
	index, err := sandboxNet(name)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(sandboxGatewayIP(index))
}

// CanRun is supports for a caller that has not started anything yet, so that
// the refusals below also reach the path that joins a running sandbox instead
// of booting one. See RunChecker.
func (h *hull) CanRun(spec RunSpec) error {
	if h.linux {
		return linuxSupports(spec)
	}
	return supports(spec, hypervisor(spec))
}

// linuxHullPath is the run path of hull on Linux. Its guest boots on urunc
// whatever monitor the run names, so the path names the shim, and never reads
// a row of hull's macOS backends.
var linuxHullPath = RunPath{"hull", uruncShim}

// macGatewayPath is the run path of the macOS hull's gateway. hvi is the only
// macOS backend that boots on a gateway brig owns.
var macGatewayPath = RunPath{"hull", "hvi"}

// gatewayPath returns the run path the gateway probes name in a refusal: the
// probe for the rules, the one for the diverts and the link-local one. A hull
// on Linux with a gateway too old for any of them is told its own path, hull
// on io.containerd.urunc.v2, with the probe's own remedy: upgrade the runtime,
// or detach the policy. BRIG_HYPERVISOR=hvi means nothing there.
func (h *hull) gatewayPath() RunPath {
	if h.linux {
		return linuxHullPath
	}
	return macGatewayPath
}

// IsLinuxHull reports whether rt is hull on Linux. wrap asks so that a hull
// on Linux never takes the macOS hull's vz fallback to shared: BRIG_HYPERVISOR
// names a macOS backend there, and the sandbox boots on hvi and its gateway
// whatever it says.
func IsLinuxHull(rt Runtime) bool {
	h, ok := rt.(*hull)
	return ok && h.linux
}

// IsMacHull reports whether rt is the macOS hull: a hull that keeps its
// instances in a store and binds a socket per instance there, which hull on
// Linux does not. Tests that stand in for a runtime do not pass this, so only
// the real adapter is held to the store's socket path limit.
func IsMacHull(rt Runtime) bool {
	h, ok := rt.(*hull)
	return ok && !h.linux
}

// endpointLinuxHullWhy is why hull on Linux serves a route in mode endpoint.
// The sandbox is on a gateway of its own there, as on hvi, and brig starts it
// with the same diverts and the same brig.internal record. A run on
// 2026-11-18 showed it for a urunc guest: getent hosts brig.internal answered
// the gateway's address, curl of brig.internal:443 and of 169.254.170.2 was
// answered by the socket each was diverted to, and a gateway port with no
// divert was refused. See docs/manual-tests/hull-linux-gateway-2026-11-18.md.
const endpointLinuxHullWhy = "hull's gateway answers brig.internal with its own address and diverts port 443 " +
	"of it to the broker, which serves it with TLS under the brig CA; the guest boots on urunc and reaches " +
	"that gateway through hvi"

// linuxSupports is supports for hull on Linux. hull there is a containerd
// client: urunc boots the guest and the monitor is urunc's. A networked
// sandbox joins a hull network gateway, as on hvi, and brig hands it the
// policy's egress rules, the diverts, the brig.internal record and the
// published ports. The path never reads macOS's hvi rows: a policy on hull
// with BRIG_HYPERVISOR=hvi would otherwise read as enforced on a host where
// nothing enforces it.
func linuxSupports(spec RunSpec) error {
	// hull has --ulimit on macOS only: urunc cannot apply limits on Linux
	// yet. Refused rather than dropped, so a build that needs the limit does
	// not fail later in a way that hides the cause.
	if len(spec.Ulimits) > 0 {
		return errUlimitsLinux
	}
	if spec.GUI {
		return errors.New("this profile opens a graphical window, which hull cannot display on Linux; " +
			"run it on macOS, where hull's vz backend can show it")
	}
	// The policy first, from the same answer brig policy check reads, so the
	// two refuse alike: exit 7, on a monitor other than hvi too.
	if err := linuxHullEgress(spec, spec.Hypervisor); err != nil {
		return err
	}
	if err := requireDiverts(spec, linuxHullPath); err != nil {
		return err
	}
	// brig.internal is a record and a divert on the gateway too. wrap
	// refuses the run first, with the route mode table; this is the same
	// answer for a caller that did not ask it.
	if spec.Egress.Divert.BrigInternal {
		if err := RequireRouteMode(v1alpha1.ModeEndpoint, linuxHullPath); err != nil {
			return err
		}
		if spec.Net == "none" {
			return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: linuxHullPath,
				State: CannotEnforce, Why: endpointOfflineWhy, Remedy: "Run it with a network, or detach the policy"}
		}
	}
	// A divert rides the gateway, which urunc joins only on hvi. Refused as
	// brig policy check refuses the route mode it serves, exit 7.
	if spec.Net != "none" {
		for _, r := range spec.Egress.Divert.Routes {
			if err := linuxHullOnHvi(RouteModeProperty(orMode(r.Mode)), spec.Hypervisor); err != nil {
				return err
			}
		}
		if spec.Egress.Divert.BrigInternal {
			if err := linuxHullOnHvi(RouteModeProperty(v1alpha1.ModeEndpoint), spec.Hypervisor); err != nil {
				return err
			}
		}
	}
	if err := checkSetup(spec, linuxHullPath); err != nil {
		return err
	}
	// Published on the gateway, as on hvi. An offline sandbox has none.
	if len(spec.Publish) > 0 && spec.Net == "none" {
		return offlinePublishError(spec.Publish)
	}
	if spec.GenericBoot {
		monitor, err := linuxMonitor(spec.Hypervisor)
		if err != nil {
			return err
		}
		if !linuxHullShareMonitors[monitor] {
			shared := "its workspace"
			if len(spec.Shares) > 0 {
				shared = spec.Shares[0].Host
			}
			return fmt.Errorf("hull on Linux shares a host directory with the guest only on hvi, cloud-hypervisor "+
				"or qemu, and this run shares %s on %s; unset BRIG_HYPERVISOR to boot on hvi, or name one of those",
				shared, monitor)
		}
		// After the share, which names what firecracker lacks first. urunc
		// joins only hvi to a gateway, and hull refuses a gateway run
		// on any other monitor. brig never falls back to hull's CNI bridge
		// for one, which every sandbox shares whatever its posture: so a
		// networked run on another monitor is refused here, before the pull.
		// An image with its own kernel names no monitor of brig's, and hull
		// boots it on hvi or refuses it.
		if spec.Net != "none" && monitor != "hvi" {
			return fmt.Errorf("hull on Linux gives a sandbox a network only on hvi, and this run "+
				"asks for %s; unset BRIG_HYPERVISOR to boot on hvi, or run it offline (--network offline)", monitor)
		}
	}
	if _, err := linuxHullRootfsMode(spec); err != nil {
		return err
	}
	return nil
}

// linuxHullShareMonitors are the urunc monitors hull on Linux takes a
// --shared-dir on, as sharedFSMonitors in brig-sh/hull's
// internal/containerd/urunc.go lists them. firecracker has no shared
// filesystem, and hull refuses the share there only after pulling the image;
// brig refuses it before `hull run`, so nothing is pulled and the reader gets
// the remedy rather than hull's error. The refusal does not wait for the
// shares: every brig run shares at least its workspace, and the spec brig
// plan and the early check read carries none, so a check on the shares alone
// let plan accept a run that Run then refused, after the verify and the
// boot-asset fetch.
var linuxHullShareMonitors = map[string]bool{"hvi": true, "cloud-hypervisor": true, "qemu": true}

// supports rejects a spec the chosen backend cannot honour, before anything
// is started. hull would refuse this too, but only at boot and without
// naming the variable that caused it -- and the user who set BRIG_HYPERVISOR
// is the only one who can undo it.
func supports(spec RunSpec, hv string) error {
	if spec.GUI && hv != "vz" {
		return fmt.Errorf("this profile opens a graphical window, which only the vz backend provides "+
			"(BRIG_HYPERVISOR is %q); unset it to run this profile", hv)
	}
	// Refused rather than ignored. The rules are enforced at the user-mode
	// gateway, which only hvi uses: vz and qemu take their network from vmnet,
	// which brig does not filter. Booting anyway would give a sandbox that
	// reports a policy and enforces nothing -- worse than no policy, because
	// someone would rely on it.
	//
	// The answer comes from the contract, so this and the Linux refusal
	// read one table. A backend the table does not know answers unknown and
	// is refused too. See capability.go.
	if err := requireEgress(spec, RunPath{"hull", hv}); err != nil {
		return err
	}
	// A divert is the gateway's, which is hvi's alone. A run elsewhere would
	// reach the diverted destinations directly. wrap refuses the run first,
	// with the route mode table; this is the same answer for a caller that
	// did not ask it.
	if err := requireDiverts(spec, RunPath{"hull", hv}); err != nil {
		return err
	}
	if len(spec.Egress.Divert.Routes) > 0 && hv != "hvi" {
		return fmt.Errorf("brig diverts a sandbox's connections at hull's network gateway, which only the hvi "+
			"backend uses, and this run asks for %s. Run it on hvi (BRIG_HYPERVISOR=hvi)", hv)
	}
	if err := checkSetup(spec, RunPath{"hull", hv}); err != nil {
		return err
	}
	if _, err := hullRootfsMode(spec, hv); err != nil {
		return err
	}
	// brig.internal is a record and a divert on the gateway too. wrap
	// refuses the run first, with the route mode table; this is the same
	// answer for a caller that did not ask it.
	if spec.Egress.Divert.BrigInternal {
		if err := RequireRouteMode(v1alpha1.ModeEndpoint, RunPath{"hull", hv}); err != nil {
			return err
		}
		if spec.Net == "none" {
			return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: RunPath{"hull", hv},
				State: CannotEnforce, Why: endpointOfflineWhy, Remedy: "Run it with a network, or detach the policy"}
		}
	}
	// Published on the gateway, which is the hvi backend's alone. vz takes its
	// network from vmnet, where brig has nothing to ask. Refused rather than
	// ignored, for the reason a policy is: the envelope would name a port the
	// host cannot reach, and the person in front of it would go looking at
	// their dev server.
	if len(spec.Publish) > 0 && hv != "hvi" {
		return fmt.Errorf("this sandbox publishes %s, and brig opens a guest port at the "+
			"user-mode network gateway that only the hvi backend uses (BRIG_HYPERVISOR is "+
			"%q); run it on hvi, or withdraw the port with `brig network unpublish`. "+
			"A publication outlives the run that made it, so this applies whether or not "+
			"--publish is on this line", spec.Publish[0], hv)
	}
	if len(spec.Publish) > 0 && spec.Net == "none" {
		return offlinePublishError(spec.Publish)
	}
	// The isolated posture is the same promise in a weaker form, and it was
	// silently unkept on these backends: brig owns no network there, so the
	// sandbox joined vmnet with every other one while the envelope reported a
	// network of its own. Refused for the same reason a policy is -- a posture
	// nothing implements is worse than one the user was told they cannot have.
	if spec.Net == "isolated" && hv != "hvi" {
		return fmt.Errorf("--network isolated gives the sandbox a network of its own, which "+
			"brig can only do on the hvi backend, where it owns the gateway (BRIG_HYPERVISOR "+
			"is %q); vmnet decides what a %s sandbox shares. Run it on hvi, or run sandboxes "+
			"that must not reach each other on separate hosts (see docs/security.md)", hv, hv)
	}
	if hv == "hvi" && spec.Net != "none" {
		// Validate before wrap can stop a guest to apply a network change.
		if _, err := gatewaySocket(); err != nil {
			return err
		}
	}
	return nil
}

// hullNet is the posture as hull's --net takes it: none or shared, and
// nothing else.
//
// Isolation is not something hull is told. It is which gateway the guest is
// pointed at, which travels on --gateway-sock, so an isolated sandbox is a
// networked one as far as hull is concerned. Passing "isolated" through was
// what made the posture a no-op here: hull reads any value other than "none"
// as networked, so the flag was accepted and the sandbox joined the shared
// gateway anyway.
func hullNet(net string) string {
	if net == "none" {
		return "none"
	}
	return "shared"
}

// isolatedNet reports whether this sandbox gets a network of its own.
//
// Asking for the isolated posture is one way in. Carrying a policy is the
// other, and it is not a choice: an egress policy belongs to a gateway and
// covers every member of its network, so a sandbox answering to rules of its
// own cannot be sharing a gateway with sandboxes that do not.
//
// A divert is a third. It names the broker socket of one sandbox, and
// belongs to the gateway like a rule does.
func isolatedNet(net string, policy Egress) bool {
	return net == "isolated" || policy.Filtered() || policy.Divert.Requested()
}

// rootfsMode is the rootfs mode this hull hands its guest on hv. hull on
// Linux hands it to urunc, and asks what urunc builds an overlay root with;
// the macOS hull asks for its own mke2fs. CanRun, the ISOLATION row and the
// boot all ask this, and doctor asks the same through OverlayRootFor and
// OverlayMonitorFor, so none of them can tell a Linux host to install
// e2fsprogs with brew.
func (h *hull) rootfsMode(spec RunSpec, hv string) (string, error) {
	if h.linux {
		return linuxHullRootfsMode(spec)
	}
	return hullRootfsMode(spec, hv)
}

// runArgs is runArgsFor with the macOS hull's rootfs mode, the command line
// the tests of the macOS hull build.
func runArgs(spec RunSpec, hv, net, gatewaySock, gatewayCidr string, locate assetLocator, fetch assetFetcher) (args, env []string, err error) {
	return runArgsFor(hullRootfsMode, spec, hv, net, gatewaySock, gatewayCidr, locate, fetch)
}

// runArgsFor is the one place the run command line is built, so that what a test
// asserts and what boots a sandbox cannot drift apart. It returns the argv
// and the environment carrying the guest variables. splitEnv decides which
// values go in which.
//
// fetch populates the boot assets when a genericBoot profile finds them
// missing. It is a parameter rather than a method so that this stays a pure
// argv-building function, drivable by a test with no hull on PATH; pass nil to
// resolve the assets without ever downloading.
//
// rootfsMode decides the layout of the root. Run passes the hull's own, so
// the boot asks what CanRun and the ISOLATION row asked.
func runArgsFor(rootfsMode func(RunSpec, string) (string, error), spec RunSpec, hv, net, gatewaySock, gatewayCidr string,
	locate assetLocator, fetch assetFetcher) (args, env []string, err error) {
	args = []string{"run", "--detach", "--name", spec.Name,
		"--hypervisor", hv,
		"--net", hullNet(net),
		"--pull", orDefault(spec.Pull, "missing"),
		"--mem", strconv.Itoa(spec.Mem),
		"--cpus", strconv.Itoa(spec.CPUs),
	}
	for _, u := range spec.Ulimits {
		args = append(args, "--ulimit", u.arg())
	}
	if spec.Hostname != "" {
		args = append(args, "--hostname", spec.Hostname)
	}
	if spec.RootfsType != "" {
		args = append(args, "--rootfs-type", spec.RootfsType)
	}
	if spec.GenericBoot {
		annotations, err := bootAnnotations(spec.BootAssets, locate, fetch)
		if err != nil {
			return nil, nil, err
		}
		for _, kv := range annotations {
			args = append(args, "--annotation", kv)
		}
	}
	// hull refuses one without the other: the socket says which network to
	// join, the CIDR says which address to take on it.
	if gatewaySock != "" {
		args = append(args, "--gateway-sock", gatewaySock, "--gateway-cidr", gatewayCidr)
	}
	for _, s := range spec.Shares {
		spec := s.Host + ":" + s.Guest
		if s.ReadOnly {
			// hull holds this on vz through VZSharedDirectory and on hvi
			// through the virtio-fs export, and refuses it outright on qemu
			// rather than mounting read-write behind our back.
			spec += ":ro"
		}
		args = append(args, "--shared-dir", spec)
	}
	setup, err := setupArgs(spec, RunPath{"hull", hv})
	if err != nil {
		return nil, nil, err
	}
	args = append(args, setup...)
	if spec.GUI {
		args = append(args, "--gui")
		if spec.GUITitle != "" {
			args = append(args, "--gui-title", spec.GUITitle)
		}
	}
	envArgs, envVals, err := splitEnv("--env", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	// hull takes the layout of the root from its environment, not a flag.
	mode, err := rootfsMode(spec, hv)
	if err != nil {
		return nil, nil, err
	}
	if mode != "" {
		envVals = append(envVals, "HULL_ROOTFS_MODE="+mode)
	}
	// The verified digest when one was resolved, so the bytes that boot are the
	// bytes cosign checked; hull resolves it against its store from rc23.
	args = append(args, withDigest(spec.Image, spec.Digest))
	return args, envVals, nil
}

// linuxRunArgs is runArgs for hull on Linux, which takes a different command
// line: urunc boots the guest there, from a containerd snapshot. Pure, as
// runArgs is, so a test reads exactly what boots. It returns the argv and the
// environment carrying the guest variables, which splitEnv divides as on
// macOS.
//
// A networked sandbox joins the gateway on gatewaySock with the address
// gatewayCidr, which runLinux picked, as on hvi. hull takes that as --net
// shared with the two --gateway flags; isolation is which gateway the socket
// names. See hullNet.
//
// What it leaves out is as deliberate as what it adds: no --rootfs-type,
// which hull on Linux has no flag for, since urunc decides how the root
// reaches the VM; no --gui, which linuxSupports refuses; and no
// HULL_ROOTFS_MODE, which the Linux hull does not read.
func linuxRunArgs(spec RunSpec, gatewaySock, gatewayCidr string, fetch assetFetcher) (args, env []string, err error) {
	// hull's --net shared without a gateway is its CNI bridge, which every
	// sandbox shares, so a networked run with no gateway is refused rather
	// than put there: an isolated run would reach it as a shared one.
	// runLinux always picks one; this refuses again for a caller that did
	// not.
	net := hullNet(spec.Net)
	if net != "none" && (gatewaySock == "" || gatewayCidr == "") {
		return nil, nil, fmt.Errorf("hull on Linux joins a %s sandbox to a network gateway, and none was given",
			orDefault(spec.Net, "shared"))
	}
	args = []string{"run", "--detach", "--name", spec.Name,
		"--net", net,
		"--pull", orDefault(spec.Pull, "missing"),
		"--mem", strconv.Itoa(spec.Mem),
		"--cpus", strconv.Itoa(spec.CPUs),
	}
	if spec.Hostname != "" {
		args = append(args, "--hostname", spec.Hostname)
	}
	if spec.GenericBoot {
		// The monitor is named because the bundle ships the one brig boots
		// on, and urunc's own default may not be there. See linuxMonitor.
		monitor, err := linuxMonitor(spec.Hypervisor)
		if err != nil {
			return nil, nil, err
		}
		args = append(args, "--hypervisor", monitor)
		annotations, err := bootAnnotations(spec.BootAssets, nil, fetch)
		if err != nil {
			return nil, nil, err
		}
		mode, err := linuxHullRootfsMode(spec)
		if err != nil {
			return nil, nil, err
		}
		if mode != "" {
			annotations = append(annotations, annotationRootfsMode+"="+mode)
		}
		for _, kv := range annotations {
			args = append(args, "--annotation", kv)
		}
	} else {
		// An image that carries its own kernel boots that kernel. hull on
		// Linux would otherwise boot the bundle's for an image that names
		// none, a kernel brig neither chose nor verified for this run: brig
		// checks the boot assets of a generic boot alone.
		args = append(args, "--no-boot-assets")
	}
	// hull refuses one without the other: the socket says which network to
	// join, the CIDR says which address to take on it.
	if net != "none" {
		args = append(args, "--gateway-sock", gatewaySock, "--gateway-cidr", gatewayCidr)
	}
	// The snapshotter brig decided the rootfs mode by, so the snapshot urunc
	// builds the overlay from is the one brig checked. hull on Linux would
	// otherwise take its namespace's default, which the snapshotter setting
	// of the runtime bundle does not reach.
	snapshotter, _ := containerdSnapshotter()
	args = append(args, "--snapshotter", snapshotter)
	for _, s := range spec.Shares {
		share := s.Host + ":" + s.Guest
		if s.ReadOnly {
			share += ":ro"
		}
		args = append(args, "--shared-dir", share)
	}
	setup, err := setupArgs(spec, linuxHullPath)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, setup...)
	envArgs, envVals, err := splitEnv("--env", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	// The container's command is what keeps it up: a container exits when
	// its command does, and the sandbox has to outlive
	// every exec in it. The image's own command would end it at once.
	args = append(args, withDigest(spec.Image, spec.Digest), "sleep", "infinity")
	return args, envVals, nil
}

// execArgs is the one place the exec command line is built, so the probe, the
// captured read and the terminal handover cannot drift apart.
func (h *hull) execArgs(spec ExecSpec) (args, env []string, err error) {
	args = []string{"exec"}
	if spec.TTY {
		args = append(args, "-t")
	}
	if spec.Cwd != "" {
		args = append(args, "--cwd", spec.Cwd)
	}
	if spec.User != "" {
		args = append(args, "-u", spec.User)
	}
	envArgs, envVals, err := splitEnv("--env", spec.Env)
	if err != nil {
		return nil, nil, err
	}
	args = append(args, envArgs...)
	args = append(args, spec.Name, "--")
	return append(args, spec.Cmd...), envVals, nil
}

// agentCallTimeout bounds a single question put to the guest agent.
//
// It has to exist because the agent socket answers before the guest does. The
// socket belongs to the VMM, not to the guest, so it accepts as soon as the
// VMM is up -- seconds before the in-guest agent binds its listener. An exec
// aimed at that window sends its open request into nothing and then blocks in
// the frame loop with no deadline, forever.
//
// A caller that retries cannot see that: waitReady's own deadline is only
// consulted between probes, so the first probe never returning means the
// timeout never fires and `brig run` hangs with nothing printed. Bounding the
// call here is what makes the retry loop above a retry loop.
//
// Generous on purpose. This is not how long the guest may take to come up --
// that is ReadyTimeout, across many probes -- only how long one probe waits
// before deciding this attempt landed too early and another one is due.
var agentCallTimeout = 5 * time.Second

// agentCallDeadline gives one agent call its deadline. It is a var so a test
// can make the deadline fall when its stand-in for hull is ready for it, and
// not after a time that a loaded machine may not have given the stand-in to
// start in.
var agentCallDeadline = func(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, agentCallTimeout)
}

// agentCallWaitDelay is how long Run may keep waiting once the deadline has
// already killed the command.
//
// Killing the process is not enough on its own. When output is collected into
// a buffer rather than a file, Run does not return until the copy from the
// pipe ends, and the pipe stays open as long as anything holds its write end
// -- a grandchild the killed process left behind holds it just as well as the
// process did. Without this the timeout kills hull and Run blocks anyway,
// which is the same hang wearing a different hat; the test for it is exactly
// how this was found.
const agentCallWaitDelay = time.Second

// agentCall builds a command to the guest agent that is guaranteed to return.
//
// On Linux a timed-out call ends hull with SIGTERM, not the SIGKILL
// CommandContext sends by default (#575). There the shim's `urunc exec` holds
// the guest connection, not hull. A hull killed outright leaves the command
// running in the guest, its exec process in the shim and its FIFOs on the
// host, until `hull stop` or `hull rm` ends them. hull catches SIGTERM
// (brig-sh/hull#155), and once the exec has started it ends the command and
// deletes what it made. agentCallWaitDelay is the backstop: a hull still
// running when it runs out is killed.
//
// That does not yet cover the call that times out most, a probe during a
// slow boot. There the shim's start of the exec waits for the guest's agent,
// for up to 30 seconds, and hull passes a signal on only once the start
// returns, so the backstop kills it first and the exec still leaks. Closing
// that needs a backstop that outlasts the agent wait, and brig-sh/hull#156
// on hull's side.
//
// On macOS hull holds the connection itself, and the guest ends a session
// whose connection drops, so SIGKILL leaks nothing. SIGTERM would cost time
// there: hull passes it to the guest command, and in the window this timeout
// exists for no agent is listening, so hull would stay up until the backstop
// killed it, a second later on every probe.
func (h *hull) agentCall(spec ExecSpec) (*exec.Cmd, context.CancelFunc, []string, error) {
	args, envVals, err := h.execArgs(spec)
	if err != nil {
		return nil, nil, nil, err
	}
	parent := spec.Ctx
	if parent == nil {
		parent = context.Background()
	}
	deadline := agentCallDeadline
	if spec.Timeout > 0 {
		deadline = func(parent context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(parent, spec.Timeout)
		}
	}
	ctx, cancel := deadline(parent)
	cmd := exec.CommandContext(ctx, h.bin, args...)
	cmd.WaitDelay = agentCallWaitDelay
	if h.linux {
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	}
	return cmd, cancel, envVals, nil
}

func (h *hull) Probe(spec ExecSpec) bool {
	cmd, cancel, envVals, err := h.agentCall(spec)
	if err != nil {
		return false
	}
	defer cancel()
	cmd.Env = mergeEnv(telemetryEnv(false), envVals)
	return cmd.Run() == nil
}

func (h *hull) Output(spec ExecSpec) (string, error) {
	// Bounded for the same reason as Probe: this asks the guest which
	// workspace it mounts, on the same socket, and its caller treats silence
	// as "cannot say" rather than waiting on it.
	cmd, cancel, envVals, err := h.agentCall(spec)
	if err != nil {
		return "", err
	}
	defer cancel()
	// The deadline is the agent call's own context, which this function does
	// not hold. Cancel runs when it fires, so it records that, and a caller
	// can tell a guest that never answered from a command that failed: Run
	// itself reports only that hull died of a signal. It keeps the signal
	// agentCall chose: hull on Linux must get SIGTERM, or the exec leaks in
	// the guest and the shim (#575).
	var expired atomic.Bool
	stop := cmd.Cancel
	cmd.Cancel = func() error {
		expired.Store(true)
		if stop != nil {
			return stop()
		}
		return cmd.Process.Kill()
	}
	cmd.Env = mergeEnv(h.countedEnv(spec.Counted), envVals)
	out := cappedOutput{max: maxOutput}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if expired.Load() {
			// A caller that cancelled stopped asking; the guest may be fine.
			if spec.Ctx != nil && errors.Is(spec.Ctx.Err(), context.Canceled) {
				return "", fmt.Errorf("the guest call was cancelled: %w (%v)", context.Canceled, err)
			}
			return "", fmt.Errorf("the guest did not answer: %w (%v)", context.DeadlineExceeded, err)
		}
		return "", err
	}
	return out.result()
}

// Feed runs a command with a value on its standard input.
//
// Bounded like every other agent call: the socket accepts before the guest
// does, so an unbounded write into that window blocks forever with nothing
// printed.
func (h *hull) Feed(spec ExecSpec) error {
	cmd, cancel, envVals, err := h.agentCall(spec)
	if err != nil {
		return err
	}
	defer cancel()
	cmd.Env = mergeEnv(h.countedEnv(spec.Counted), envVals)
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

// maxFeed is the most one Feed carries on a hull before 0.1.0-rc29. The vsock
// device of the hvi it shipped stalled on a stdin frame over about 3.7 KB
// (brig-sh/hull#82), and the frame is whatever one read of the pipe returns,
// which brig cannot shape from its end. Half of the measured limit leaves room
// for another guest's being lower.
const maxFeed = 2048

// MaxFeed is maxFeed on a hull that stalls, and 0, no limit, from 0.1.0-rc29
// on. An unreadable version is a build from source and gets no limit: if it is
// old enough to stall, the deadline on the agent call ends the Feed.
func (h *hull) MaxFeed() int {
	if hullVersionAtLeast(h.version(), 29, true) {
		return 0
	}
	return maxFeed
}

// Replace hands the process over. On success it does not return: the agent's
// TUI gets the real terminal, ^C reaches it rather than brig, and its exit
// status is brig's exit status without any relaying.
func (h *hull) Replace(spec ExecSpec) error {
	argv, env, err := h.replaceCmd(spec)
	if err != nil {
		return err
	}
	return h.handover(argv, env)
}

// handover replaces brig with the built command. On success it does not return.
func (h *hull) handover(argv, env []string) error {
	// brig's process ends at the exec: its command event is queued, and
	// a process of its own uploads it.
	telemetry.Handover()
	if err := execHandover(h.bin, argv, env); err != nil {
		telemetry.HandoverFailed()
		return err
	}
	return nil
}

// Attach runs the same handover as a child instead of replacing brig, for the
// --json path that has to outlive the exec to report its exit status. It builds
// its command from replaceCmd, the one function Replace uses too, so the child
// and the process replacement carry byte-for-byte the same argv and env.
func (h *hull) Attach(spec ExecSpec) (int, error) {
	argv, env, err := h.replaceCmd(spec)
	if err != nil {
		return 0, err
	}
	if spec.Relay != nil {
		code, err := spec.Relay(argv, env)
		if errors.Is(err, ErrRelayDeclined) {
			return 0, h.handover(argv, env)
		}
		return code, err
	}
	return attachHandover(argv, env)
}

// replaceCmd builds the handover argv and environment in one place, so a test
// can assert both what a shell handover runs (`-t` for the guest pty) and what
// hull's telemetry is told, neither of which survives the syscall.Exec in
// Replace itself.
func (h *hull) replaceCmd(spec ExecSpec) (argv, env []string, err error) {
	args, envVals, err := h.execArgs(spec)
	if err != nil {
		return nil, nil, err
	}
	argv = append([]string{h.bin}, args...)
	env = mergeEnv(h.countedEnv(spec.Counted), envVals)
	return argv, env, nil
}

// Stop also stops the gateway of an isolated sandbox. That gateway serves
// this sandbox alone, so a stopped sandbox holding one is 28.7 MB and a socket
// spent on a VM that is not running -- a leak the shared gateway cannot have,
// because it is still serving everything else.
func (h *hull) Stop(name string) error {
	err := h.quiet("stop", name, true)
	releaseGateway(name, err)
	return err
}

// Remove also gives the sandbox's address and network back. A stopped sandbox
// keeps both so that starting it again is the same machine on the same
// network; a removed one has no such claim.
func (h *hull) Remove(name string) error {
	err := h.quiet("rm", name, false)
	releaseGateway(name, err)
	// Gated on the removal having succeeded, for the reason releaseGateway is:
	// a `hull rm` that failed leaves a sandbox that may still be running, and
	// putting its address and its /30 back in the pool hands them to the next
	// sandbox to boot -- two guests on one address, which is the failure the
	// allocator exists to prevent.
	if err == nil {
		releaseGatewayIP(name)
		releaseSandboxNet(name)
	}
	return err
}

// Publish offers one of this sandbox's ports on the host while it runs, and
// records it so the next boot offers it again.
//
// The gateway is told first. A record written before the forward exists would
// have the envelope name a port nothing is listening on, and there is no way
// back from that except for the user to notice; a forward installed and not
// recorded costs one re-publish after a restart.
func (h *hull) Publish(name string, p Publication) error {
	sock, guestIP, err := sandboxGateway(name)
	if err != nil {
		return err
	}
	// A host port this sandbox already publishes is moved rather than
	// refused, which is what the record means by laying one publication over
	// another and what the boot reconcile already does. Without this, moving
	// a live port reaches the gateway as a second listener on an address it
	// has, and comes back as a conflict with the sandbox's own forward.
	//
	// Only this sandbox's. The gateway keys a forward by protocol and local
	// address alone, so withdrawing without checking the guest would take
	// another sandbox's port off the shared gateway.
	live, err := publishedOn(sock, guestIP)
	if err != nil {
		return h.unpublishableOn(err, sock)
	}
	// An identical forward is already serving this publication. The gateway
	// keys one by protocol and local address, so asking for it again comes
	// back as a conflict with the sandbox's own forward, and re-running the
	// command that published it is how a user reaches a live sandbox.
	served := false
	for _, q := range live {
		if !q.Overlaps(p) {
			continue
		}
		if q.Same(p) && q.GuestPort == p.GuestPort {
			served = true
			continue
		}
		if err := withdrawFrom(sock, guestIP, q); err != nil {
			return err
		}
	}
	if !served {
		if err := publishOn(sock, guestIP, p); err != nil {
			return publishError(err, p)
		}
	}
	_, err = RecordPublications(name, []Publication{p})
	return err
}

// Unpublish withdraws a publication and forgets it.
//
// The record goes even when the gateway could not be told, which is the
// direction that can be corrected: the next boot reconciles against the
// record, so a forward left behind on a gateway that refused goes then. A
// record left behind would republish the port the user just closed.
func (h *hull) Unpublish(name string, p Publication) error {
	_, _, err := ForgetSomePublications(name, []Publication{p})
	if err != nil {
		return err
	}
	sock, guestIP, err := sandboxGateway(name)
	if err != nil {
		// A sandbox that is not running has no gateway to tell, and the record
		// is already correct.
		return nil
	}
	// Only if this guest is the one holding it. The gateway deletes a forward
	// by protocol and local address, so withdrawing straight from the record
	// would take the port from whichever sandbox has it now.
	live, err := publishedOn(sock, guestIP)
	if err != nil {
		// A gateway with no /forwards behind its API, or one started without
		// --api, cannot hold a forward, so there is nothing on it to withdraw.
		// The refusal used to send the user to `brig network unpublish`, the
		// command that got here. A gateway started with --api whose API
		// socket is gone can still hold one, and succeeding there leaves the
		// host port open behind a command that said it closed it.
		if errors.Is(err, ErrNoForwardAPI) {
			return nil
		}
		if noForwardAPI(err) {
			if !mayHoldForwards(sock) {
				return nil
			}
			return fmt.Errorf("brig has forgotten %s, but could not withdraw it from the "+
				"network gateway serving %s: its API socket does not answer (%w), and "+
				"brig cannot rule out that it holds the forward. A forward it holds "+
				"stays until that gateway stops", p, name, err)
		}
		return h.unpublishableOn(err, sock)
	}
	for _, q := range live {
		if q.Same(p) {
			return withdrawFrom(sock, guestIP, q)
		}
	}
	return nil
}

// Published is what the gateway is actually forwarding for this sandbox.
func (h *hull) Published(name string) ([]Publication, error) {
	sock, guestIP, err := sandboxGateway(name)
	if err != nil {
		return nil, err
	}
	return publishedOn(sock, guestIP)
}

// publishError names the sandbox in the way when a host port is already taken.
//
// The gateway can only say that something is published there, because it knows
// its forwards by address and nothing about sandboxes. brig hands out those
// addresses, so it can turn the one in the way back into the name the user
// would recognise.
func publishError(err error, p Publication) error {
	var conflict *forwardConflict
	if !errors.As(err, &conflict) {
		return err
	}
	if owner := sandboxAt(conflictGuest(conflict.detail)); owner != "" {
		return fmt.Errorf("%s is already published by %s; publish on another host port, "+
			"for example `%d:%d`, or withdraw that one with `brig network unpublish`",
			p.Local(), owner, p.HostPort+1, p.GuestPort)
	}
	return fmt.Errorf("%s is already published; publish on another host port, for example "+
		"`%d:%d`", p.Local(), p.HostPort+1, p.GuestPort)
}

// NetworkStale reports whether a running sandbox is on a different network, or
// under different rules, than this run asks for.
//
// The comparison is the gateway spec, the same string ensureIsolatedGateway
// decides on: it covers the subnet and the rules together, which is what has
// to match. A sandbox with no isolated gateway is on the shared network, and
// its spec is the empty string, so it compares unequal to any isolated one and
// equal to another shared run.
//
// Both directions matter. A policy attached since the sandbox booted is not in
// force on it, and a policy detached since is still in force -- the second is
// the safer way to be wrong, but the envelope would be claiming the sandbox is
// unfiltered while it denies traffic, and a report nobody can trust in one
// direction is not trusted in the other either.
func (h *hull) NetworkStale(name, hypervisor, net string, e Egress) bool {
	if net == "none" || (!h.linux && hypervisorOrDefault(hypervisor) != "hvi") {
		// No gateway either way, so nothing here can differ. vz takes its
		// network from vmnet, which brig neither chose nor can inspect. hull
		// on Linux puts every networked sandbox on a gateway, whatever
		// BRIG_HYPERVISOR names.
		return false
	}
	want := ""
	if isolatedNet(net, e) {
		// A read, never an allocation. This runs on every run, exec and shell
		// against a sandbox that is already up, and a run refused afterwards
		// -- for a bad image, a failed verification -- would otherwise have
		// spent one of the 64 networks that only `brig rm` gives back.
		//
		// A sandbox with no network yet cannot be running on the one it would
		// be given, so the comparison is already decided: stale.
		index, ok := lookupSandboxNet(name)
		if !ok {
			return true
		}
		want = gatewaySpec(index, e)
	}
	sock, err := isolatedSocket(name)
	if err != nil {
		return false
	}
	got := ""
	if gatewayReachable(sock) {
		got = recordedSpec(sock)
	}
	return got != want
}

// PruneNetworks stops the isolated gateways whose sandbox is gone, and reports
// how many went.
//
// A sandbox's network here is a process, so tidying one is stopping it. This
// is what catches the gateway of a sandbox that died without a `brig stop` -- Stop and Remove clear their own, and nothing else would.
//
// Optional on the same terms as NetworkPruner, and asserted for by reset.
func (h *hull) PruneNetworks(inUse []string) int {
	dir, err := gatewayDir()
	if err != nil {
		return 0
	}
	live := make(map[string]bool, len(inUse))
	for _, name := range inUse {
		if sock, err := isolatedSocket(name); err == nil {
			live[sock] = true
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	gone := 0
	for _, entry := range entries {
		// The pid file rather than the socket: a gateway that died leaves its
		// socket behind and hull removes that on the next claim, whereas the
		// record is brig's own and names the process to stop.
		if !strings.HasPrefix(entry.Name(), "sandbox-") || !strings.HasSuffix(entry.Name(), ".pid") {
			continue
		}
		sock := strings.TrimSuffix(filepath.Join(dir, entry.Name()), ".pid") + ".sock"
		if live[sock] {
			continue
		}
		if pid, ok := gatewayPID(sock); ok && ownsGateway(pid, sock) {
			gone++
		}
		stopGatewayAt(sock)
	}
	return gone
}

// PruneSharedNetwork stops the shared gateway when no sandbox is on it, and
// reports whether one went.
//
// PruneNetworks cannot do this; SharedNetworkPruner says why. A boot in
// flight is not in the list yet either. So the decision is made from the
// leases of boots in flight and from the process table, the way
// ensureGateway makes it. A table that cannot be read stops nothing.
//
// The gateway listening on the socket goes, with --api or without. A process
// that only names the socket the way a gateway does is left alone; see
// listeningGateway. A sandbox that is stopped keeps its publications
// recorded, and its next boot starts a gateway and reconciles them. The log
// stays, as the shared log always has.
//
// hull on Linux asks two more things, because the process table cannot show
// the guests there: urunc binds the socket into hvi's root, so hvi's argv
// names a path inside it that every gateway guest shares, never the socket on
// the host. The gateway's GET /members must list no guest. And no instance
// hull lists may be on the gateway; see onSharedGateway. A guest is listed by
// the gateway only once its VMM has connected, which can be after `hull run`
// returns and the boot's lease is gone, while hull lists the instance from
// then on. Stopping a gateway nobody appears to use would take the network of
// every shared sandbox still running. Kept, it costs one idle process.
//
// A gateway that will never answer GET /members, because its API socket is
// gone or it is from a hull older than /members, is decided by hull's
// instances alone. Kept, it was there for good: a boot on hull on Linux
// reuses whatever gateway answers (see ensureSharedGateway), so a gateway
// that cannot publish a port was the one every later boot found, and no
// command stopped it. `brig rm --all` is the remedy linuxUnpublishable names
// for it. What that gives up is a guest hull does not list, such as one
// booted from another hull store, which only GET /members would show. A
// gateway whose answer fails in any other way is still kept: that failure
// says nothing about whether it was ever able to answer.
func (h *hull) PruneSharedNetwork() bool {
	sock, err := gatewaySocket()
	if err != nil {
		return false
	}
	// Held until the signals are sent, so a boot cannot take a lease and
	// reuse the gateway between the check and the stop.
	unlock, err := flock(sock)
	if err != nil {
		return false
	}
	defer unlock()
	if bootsInFlight(sock, "") {
		return false
	}
	if h.linux {
		guests, err := gatewayMemberCount(sock)
		if err == nil && guests > 0 || err != nil && !noForwardAPI(err) {
			return false
		}
		if h.onSharedGateway(sock) {
			return false
		}
	}
	procs, err := listProcesses()
	if err != nil {
		return false
	}
	gateways, members := sharedGatewayProcs(sock, procs)
	if len(members) > 0 {
		return false
	}
	g, ok := listeningGateway(sock, gateways)
	if !ok {
		return false
	}
	return signalGateway(g.pid, func() bool {
		argv, ok := procArgv(g.pid)
		return ok && servesSocket(argv, sock) || listensOn(g.pid, sock)
	})
}

// onSharedGateway reports whether an instance hull on Linux lists may be on
// the shared gateway on sock: one that is not stopped and that `hull inspect`
// records on that gateway. An instance hull cannot list or inspect, or whose
// network it does not name, counts as on it, so a doubt keeps the gateway.
//
// Any instance hull lists, not only brig's: a gateway stopped under another
// client's sandbox cuts its network just the same.
//
// The paths are compared absolute. hull records the socket it was given made
// absolute, and BRIG_GATEWAY_SOCK may name a relative one, which would match
// no instance and let the gateway go under a guest still booting.
func (h *hull) onSharedGateway(sock string) bool {
	abs, err := filepath.Abs(sock)
	if err != nil {
		return true
	}
	list, err := h.List()
	if err != nil {
		return true
	}
	for _, in := range list {
		if in.State == "stopped" {
			continue
		}
		out, _, err := inspectNetwork(h.bin, "inspect", in.Name)
		if err != nil {
			return true
		}
		var state struct {
			ID            string `json:"id"`
			Network       string `json:"network"`
			GatewaySocket string `json:"gatewaySocket"`
		}
		if json.Unmarshal(out, &state) != nil || state.ID != in.Name {
			return true
		}
		switch state.Network {
		case "none", "shared":
			// Offline, or on hull's CNI bridge: on no gateway.
		case "gateway":
			if state.GatewaySocket == "" || filepath.Clean(state.GatewaySocket) == abs {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// releaseGateway shuts an isolated gateway down once the sandbox behind it is
// really gone. A sandbox that was never isolated has none, and shutDownGateway
// finds nothing to stop.
//
// Gated on the verb having succeeded rather than on a fresh liveness check. A
// stop or a removal that failed leaves a sandbox that may still be running,
// and taking the network out from under it would turn one failure into two --
// but asking `hull ps` to confirm would put another process on the path of
// every stop to answer a question the exit status already answers. A gateway
// left behind by the failed case is stopped by the next boot of the sandbox
// that is not isolated (see Run), or by PruneNetworks once the sandbox is gone.
func releaseGateway(name string, err error) {
	if err != nil {
		return
	}
	// The published ports first, while the gateway that holds them is still
	// answering. An isolated gateway takes its own forwards with it when it
	// stops, but a sandbox on the shared network leaves them on a gateway that
	// serves everything else -- so a stopped sandbox would go on holding a
	// host port, and nothing else on the machine could take it.
	//
	// The record is left alone, so the next run publishes the same ports
	// again. Best effort, like the rest of this: a forward left behind costs a
	// port, and there is no answer to "the withdrawal failed" worth
	// interrupting a stop with.
	withdrawPublications(name)
	shutDownGateway(name)
}

// withdrawPublications takes this sandbox's forwards off the gateway serving
// it, leaving what the sandbox publishes recorded.
//
// What the gateway says this guest holds, never what the record says it asked
// for. A forward is deleted by protocol and local address alone, so a host
// port this sandbox once published and another has since taken would be
// withdrawn from under that other sandbox -- and the record still names the
// port, because a stopped sandbox keeps its publications.
func withdrawPublications(name string) {
	sock, guestIP, err := sandboxGateway(name)
	if err != nil {
		return
	}
	live, err := publishedOn(sock, guestIP)
	if err != nil {
		return
	}
	for _, p := range live {
		_ = withdrawFrom(sock, guestIP, p)
	}
}

// quiet runs a verb whose success is the whole of its output, keeping hull's
// own explanation for the caller that has to report a failure.
//
// Quiet means nothing is printed when it works, not that hull is silenced: the
// command was built with no Stdout or Stderr at all, so a stop that failed
// took its reason -- the one sentence saying which instance and why -- to
// /dev/null, and the caller was left holding "exit status 1". Both streams are
// captured and folded into the error instead, which is where anyone reading a
// failed `brig stop` will look.
func (h *hull) quiet(verb, name string, counted bool) error {
	cmd := exec.Command(h.bin, verb, name)
	cmd.Env = mergeEnv(h.countedEnv(counted))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		if said := strings.TrimSpace(out.String()); said != "" {
			return fmt.Errorf("%s %s %s: %w: %s", h.bin, verb, name, err, firstLines(said, 3))
		}
		return fmt.Errorf("%s %s %s: %w", h.bin, verb, name, err)
	}
	return nil
}

// firstLines keeps a runtime's explanation to something that fits in an error
// message: hull says what went wrong in its first line or two, and a stack
// trace or a usage dump behind it would bury the sentence that matters.
func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "; ")
}

// Logs streams the instance's log. hull writes it to its own stdout, so the
// stream is handed straight to spec.Out; --follow and --tail are the two flags
// hull offers, and brig offers only what both runtimes share. The instance is
// the positional. Not counted: reading a log is not the user action telemetry
// attributes, the same reason ps and rm read false.
func (h *hull) Logs(spec LogsSpec) error {
	args := []string{"logs"}
	if spec.Follow {
		args = append(args, "--follow")
	}
	// hull's own default is -1 (all), so spec.Tail passes straight through.
	args = append(args, "--tail", strconv.Itoa(spec.Tail), spec.Name)
	cmd := logsCommand(spec, h.bin, args)
	cmd.Env = mergeEnv(telemetryEnv(false))
	cmd.Stdout = spec.Out
	cmd.Stderr = spec.Err
	return cmd.Run()
}

// logsCommand is a runtime's logs command, on spec.Ctx when it has one. The wait
// delay is agentCall's, for the same reason: a child that outlives the runtime
// holds the pipes open, and Run would wait on them past the deadline.
func logsCommand(spec LogsSpec, bin string, args []string) *exec.Cmd {
	if spec.Ctx == nil {
		return exec.Command(bin, args...)
	}
	cmd := exec.CommandContext(spec.Ctx, bin, args...)
	cmd.WaitDelay = agentCallWaitDelay
	return cmd
}

func (h *hull) LogsHint(name string) string {
	return fmt.Sprintf("%s logs %s", h.bin, name)
}

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// orMode is m, or endpoint for a divert that names no mode.
func orMode(m v1alpha1.RouteMode) v1alpha1.RouteMode {
	if m == "" {
		return v1alpha1.ModeEndpoint
	}
	return m
}
