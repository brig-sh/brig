package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A nested sandbox is one that can run brig, and so a hypervisor, inside it.
// The guest needs a virtual CPU that exposes the host's virtualization
// extensions. hull takes the request as --nested-virt and tells the backend.
// A nested run boots on the backend an ordinary run of it would boot on,
// with two exceptions. On macOS hvi nests only when the hvi on the host
// says so, and a run that did not name hvi falls back to vz there. On Linux
// brig nests only on hvi: qemu and firecracker, as urunc starts them, hide
// the extensions, and brig does not ask cloud-hypervisor for them yet.

// NestedMacFallback is the macOS backend a nested run boots on when the hvi
// on the host cannot nest and the run did not name hvi.
const NestedMacFallback = "vz"

// NestedOnMac reports whether a nested run on rt boots through hull on
// macOS. With no runtime it follows goos, so `brig info` without one still
// names the backend the run would ask for.
func NestedOnMac(rt Runtime, goos string) bool {
	if rt == nil {
		return goos == "darwin"
	}
	return rt.Kind() == "hull" && !IsLinuxHull(rt)
}

// NestedLinuxMonitor returns the urunc monitor a nested run on Linux boots
// on for the hypervisor hv the run asks for, and whether brig nests on it.
// Only hvi does: it hands the guest the CPUID KVM supports, the host's SVM
// or VMX included. A name urunc does not run is returned as it is, with
// true: linuxSupports refuses it with the list of the names it takes.
func NestedLinuxMonitor(hv string) (string, bool) {
	monitor, err := linuxMonitor(hv)
	if err != nil {
		return hv, true
	}
	return monitor, monitor == monitorHvi
}

// hviCapsTimeout bounds `hvi caps --json`, which asks Hypervisor.framework
// one question and creates no VM.
const hviCapsTimeout = 10 * time.Second

// hviNestsCache holds one answer per hvi binary, so a run that loads its
// configuration more than once asks hvi once.
var hviNestsCache sync.Map

// HviNests reports whether the hvi that hull on macOS boots can give a
// guest EL2 on this host. It asks `hvi caps --json`, as hull does before a
// nested boot, and reads nestedVirt.supported. An hvi built before
// --nested-virt has no caps command, and cannot nest. OK is false with the
// reason in Detail whenever the answer is not a plain yes. A variable, so a
// test stands in for the host.
var HviNests = func(rt Runtime) NestedHost {
	path := hviFor(rt, exec.LookPath)
	if path == "" {
		return NestedHost{Known: true, Detail: "no hvi next to hull or on PATH"}
	}
	if v, ok := hviNestsCache.Load(path); ok {
		return v.(NestedHost)
	}
	h := askHviCaps(path)
	hviNestsCache.Store(path, h)
	return h
}

// hviFor is the hvi hull on macOS starts for rt: the one next to the hull
// binary, as hull looks for it, then the one on PATH. lookPath is
// exec.LookPath, replaced in tests.
func hviFor(rt Runtime, lookPath func(string) (string, error)) string {
	var dirs []string
	if h, ok := rt.(*hull); ok && h.bin != "" {
		bin := h.bin
		if !filepath.IsAbs(bin) {
			if p, err := lookPath(bin); err == nil {
				bin = p
			}
		}
		dirs = append(dirs, filepath.Dir(bin))
		if resolved, err := filepath.EvalSymlinks(bin); err == nil {
			dirs = append(dirs, filepath.Dir(resolved))
		}
	}
	for _, dir := range dirs {
		candidate := filepath.Join(dir, monitorHvi)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	if p, err := lookPath(monitorHvi); err == nil {
		return p
	}
	return ""
}

// askHviCaps runs `hvi caps --json` at path and reads its nestedVirt object,
// {"supported":bool,"detail":string}. A caps that fails, or prints no
// nestedVirt, is an hvi that cannot nest.
func askHviCaps(path string) NestedHost {
	ctx, cancel := context.WithTimeout(context.Background(), hviCapsTimeout)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, "caps", "--json")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return NestedHost{Known: true, Detail: path + " has no hvi caps, so it predates nested virtualization: " + msg}
	}
	var caps struct {
		NestedVirt *struct {
			Supported bool   `json:"supported"`
			Detail    string `json:"detail"`
		} `json:"nestedVirt"`
	}
	if err := json.Unmarshal(out, &caps); err != nil {
		return NestedHost{Known: true, Detail: fmt.Sprintf("%s caps --json printed no JSON: %v", path, err)}
	}
	if caps.NestedVirt == nil {
		return NestedHost{Known: true, Detail: path + " caps --json says nothing of nested virtualization"}
	}
	return NestedHost{OK: caps.NestedVirt.Supported, Known: true, Detail: caps.NestedVirt.Detail}
}

// nestedGuestDir is the directory of the runtime bundle that holds the
// nested-capable guest kernel and its initrd, beside share/guest, which holds
// the ordinary ones. The ordinary x86_64 kernel has no KVM, so a guest booted
// on it has no /dev/kvm whatever the monitor offers it.
const nestedGuestDir = "guest-nested"

// NestedBootAssetsDir is where a nested run on hull on Linux boots its
// kernel and initrd from: BRIG_NESTED_BOOT_ASSETS when it is set, else the
// runtime bundle's share/guest-nested. The bundle is found where its launcher
// points BRIG_BOOT_ASSETS (at share/guest), around the brig that runs, and
// in the two places its installer unpacks it. A directory without both files
// is no answer, and none found refuses the run.
func NestedBootAssetsDir() (string, error) {
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	return nestedBootAssetsDirFrom(os.Getenv, exe, home)
}

func nestedBootAssetsDirFrom(getenv func(string) string, exe, home string) (string, error) {
	if dir := getenv("BRIG_NESTED_BOOT_ASSETS"); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		if !bootArtifactsPresent(filepath.Join(abs, bootKernelName()), filepath.Join(abs, bootInitrdName)) {
			return "", fmt.Errorf("BRIG_NESTED_BOOT_ASSETS names %s, which holds no %s and %s", abs,
				bootKernelName(), bootInitrdName)
		}
		return abs, nil
	}
	var candidates []string
	if dir := getenv("BRIG_BOOT_ASSETS"); dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(abs), nestedGuestDir))
		}
	}
	if exe != "" && InBundleTree(exe) {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(filepath.Dir(exe)), "share", nestedGuestDir))
	}
	if xdg := getenv("XDG_DATA_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		candidates = append(candidates, filepath.Join(xdg, "brig", "data", "share", nestedGuestDir))
	} else if home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "share", "brig", "data", "share", nestedGuestDir))
	}
	candidates = append(candidates, filepath.Join(nodeWidePrefix, "share", nestedGuestDir))
	for _, dir := range candidates {
		if bootArtifactsPresent(filepath.Join(dir, bootKernelName()), filepath.Join(dir, bootInitrdName)) {
			return dir, nil
		}
	}
	return "", fmt.Errorf("a nested sandbox on Linux boots the nested-capable guest kernel, and no %s and %s "+
		"are in %s; install a runtime bundle that carries share/%s, or point BRIG_NESTED_BOOT_ASSETS at "+
		"a directory that holds them", bootKernelName(), bootInitrdName, strings.Join(candidates, ", "), nestedGuestDir)
}

// NestedHost is whether this host can give a guest virtualization of its
// own. Known is false when brig could not tell, and a run then proceeds: a
// refusal over a reading brig could not take would be as opaque as the boot
// failure it replaces.
type NestedHost struct {
	OK     bool
	Known  bool
	Detail string
}

// nestedMacFloor is the oldest macOS whose Virtualization.framework offers
// nested virtualization, and nestedChipFloor the first Apple silicon
// generation that has it.
const (
	nestedMacFloor  = 15
	nestedChipFloor = 3
)

// nestedOnMac answers NestedHost for a Mac from its product version, like
// "15.4", and its CPU brand string, like "Apple M3 Pro". Pure, so a test
// reads every answer on any host.
func nestedOnMac(version, brand string) NestedHost {
	if version != "" {
		major, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(version, ".", 2)[0]))
		if err == nil && major < nestedMacFloor {
			return NestedHost{Known: true, Detail: fmt.Sprintf("nested virtualization needs macOS %d or newer, "+
				"and this is macOS %s", nestedMacFloor, version)}
		}
	}
	gen, ok := appleChip(brand)
	if !ok {
		return NestedHost{Detail: fmt.Sprintf("cannot tell whether %q offers nested virtualization", brand)}
	}
	if gen < nestedChipFloor {
		return NestedHost{Known: true, Detail: fmt.Sprintf("nested virtualization needs an Apple M%d or later, "+
			"and this is an %s", nestedChipFloor, strings.TrimSpace(brand))}
	}
	if version == "" {
		return NestedHost{Detail: "cannot read the macOS version"}
	}
	return NestedHost{OK: true, Known: true, Detail: fmt.Sprintf("macOS %s on %s",
		version, strings.TrimSpace(brand))}
}

// appleChip reads the generation out of an Apple silicon brand string:
// "Apple M3 Pro" is 3. It reports false for anything else, an Intel Mac
// included, whose Virtualization.framework has no nested virtualization but
// which brig does not refuse on a guess.
func appleChip(brand string) (int, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(brand), "Apple M")
	if !ok {
		return 0, false
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return n, true
}

// nestedKVMParams are the module parameters that say whether KVM passes its
// virtualization extensions on to a guest, one per vendor module.
var nestedKVMParams = []string{
	"/sys/module/kvm_amd/parameters/nested",
	"/sys/module/kvm_intel/parameters/nested",
	"/sys/module/kvm/parameters/nested",
}

// nestedOnLinux answers NestedHost for Linux from KVM's module parameters,
// which read reads. The first one present decides: 1 or Y is on, 0 or N is
// off. None present is a kernel brig cannot ask, or an arm64 host, whose KVM
// has no such switch, and the run proceeds.
func nestedOnLinux(read func(string) ([]byte, error)) NestedHost {
	for _, p := range nestedKVMParams {
		raw, err := read(p)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(raw)) {
		case "1", "Y", "y":
			return NestedHost{OK: true, Known: true, Detail: p + " is on"}
		default:
			module := strings.Split(strings.TrimPrefix(p, "/sys/module/"), "/")[0]
			return NestedHost{Known: true, Detail: fmt.Sprintf("KVM does not pass virtualization on to a guest "+
				"(%s is %s); reload the module with it on: modprobe -r %s && modprobe %s nested=1",
				p, strings.TrimSpace(string(raw)), module, module)}
		}
	}
	return NestedHost{Detail: "no KVM nested parameter to read"}
}

// NestedSupport reports whether this host can give a guest virtualization of
// its own. A variable rather than a function so a test pins the host.
var NestedSupport = func() NestedHost {
	switch goruntime.GOOS {
	case "darwin":
		return nestedOnMac(sysctlString("kern.osproductversion"), sysctlString("machdep.cpu.brand_string"))
	case "linux":
		return nestedOnLinux(readHostFile)
	}
	return NestedHost{Detail: "nested sandboxes run on macOS and Linux"}
}
