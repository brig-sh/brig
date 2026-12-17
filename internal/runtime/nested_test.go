package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A nested run on macOS boots on hvi or vz and hands hull --nested-virt,
// which hull passes on to the monitor. An ordinary run on the same backend
// does not.
func TestRunArgsNestedOnVz(t *testing.T) {
	for _, hv := range []string{"hvi", "vz"} {
		spec := RunSpec{Name: "s", Image: "img", Mem: 6144, CPUs: 4, Nested: true}
		args, _, err := runArgs(spec, hv, "shared", "", "", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(args, " ")
		if !strings.Contains(got, "--hypervisor "+hv) || !slices.Contains(args, "--nested-virt") {
			t.Errorf("a nested run is not on %s with --nested-virt: %s", hv, got)
		}
		spec.Nested = false
		if args, _, _ = runArgs(spec, hv, "shared", "", "", nil, nil); slices.Contains(args, "--nested-virt") {
			t.Errorf("an ordinary run on %s asked for nested virtualization: %s", hv, strings.Join(args, " "))
		}
	}
}

// hvi and vz nest on macOS, so a nested run that reaches hull on qemu is
// refused, naming both, before anything boots.
func TestSupportsRefusesNestedOffVz(t *testing.T) {
	err := supports(RunSpec{Nested: true, Net: "none"}, "qemu")
	if err == nil || !strings.Contains(err.Error(), "hvi or the vz") {
		t.Errorf("a nested run on qemu was not refused for hvi or vz: %v", err)
	}
	for _, hv := range []string{"hvi", "vz"} {
		if err := supports(RunSpec{Nested: true, Net: "none"}, hv); err != nil {
			t.Errorf("a nested run on %s was refused: %v", hv, err)
		}
	}
}

// On Linux the nested run boots on hvi, the run's own monitor by default,
// and its command line carries --nested-virt.
func TestLinuxRunArgsNested(t *testing.T) {
	overlayHost(t)
	for hv, want := range map[string]string{"": "hvi", "hvi": "hvi", "vz": "hvi"} {
		spec := linuxBootSpec()
		spec.Net, spec.Nested, spec.Hypervisor = "none", true, hv
		args, _, err := linuxRunArgs(spec, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(args, " ")
		if !strings.Contains(got, "--hypervisor "+want) || !slices.Contains(args, "--nested-virt") {
			t.Errorf("hypervisor %q: a nested run on Linux is not on %s with --nested-virt: %s", hv, want, got)
		}
		spec.Nested = false
		if args, _, _ = linuxRunArgs(spec, "", "", nil); slices.Contains(args, "--nested-virt") {
			t.Errorf("an ordinary run on Linux asked for nested virtualization: %s", strings.Join(args, " "))
		}
	}
}

// hull on Linux takes a nested run on hvi in every posture, and refuses one
// on any other monitor, cloud-hypervisor included, before the network
// refusal that monitor would get otherwise.
func TestLinuxSupportsNested(t *testing.T) {
	overlayHost(t)
	spec := linuxBootSpec()
	spec.Nested = true

	for _, hv := range []string{"qemu", "cloud-hypervisor"} {
		for _, net := range []string{"none", "shared"} {
			spec.Net, spec.Hypervisor = net, hv
			if err := linuxSupports(spec); err == nil || !strings.Contains(err.Error(), "boots on hvi") {
				t.Errorf("a nested run on %s, network %s, was not refused for hvi: %v", hv, net, err)
			}
		}
	}
	for _, hv := range []string{"", "hvi"} {
		spec.Hypervisor = hv
		for _, net := range []string{"none", "shared", "isolated"} {
			spec.Net = net
			if err := linuxSupports(spec); err != nil {
				t.Errorf("a nested run on %q, network %s, was refused: %v", hv, net, err)
			}
		}
	}
	// Not nested, cloud-hypervisor offline is what it was.
	spec.Nested, spec.Net, spec.Hypervisor = false, "none", "cloud-hypervisor"
	if err := linuxSupports(spec); err != nil {
		t.Errorf("an ordinary offline run on cloud-hypervisor was refused: %v", err)
	}
}

// A nested run on Linux boots the bundle's share/guest-nested: beside the
// share/guest that BRIG_BOOT_ASSETS names, or in the bundle around brig, or
// where the installer unpacks it. BRIG_NESTED_BOOT_ASSETS beats them, and a
// directory without both files is no answer.
func TestNestedBootAssetsDir(t *testing.T) {
	put := func(dir string) string {
		t.Helper()
		for _, name := range []string{bootKernelName(), bootInitrdName} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	saved := nodeWidePrefix
	t.Cleanup(func() { nodeWidePrefix = saved })
	nodeWidePrefix = t.TempDir()
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	data := t.TempDir()
	put(filepath.Join(data, "share", "guest"))
	if _, err := nestedBootAssetsDirFrom(env(map[string]string{"BRIG_BOOT_ASSETS": filepath.Join(data, "share", "guest")}),
		"", t.TempDir()); err == nil || !strings.Contains(err.Error(), "guest-nested") {
		t.Errorf("a bundle with no guest-nested was not refused: %v", err)
	}
	want := put(filepath.Join(data, "share", "guest-nested"))
	got, err := nestedBootAssetsDirFrom(env(map[string]string{"BRIG_BOOT_ASSETS": filepath.Join(data, "share", "guest")}),
		"", t.TempDir())
	if err != nil || got != want {
		t.Errorf("beside BRIG_BOOT_ASSETS: %q %v, want %q", got, err, want)
	}

	home := t.TempDir()
	want = put(filepath.Join(home, ".local", "share", "brig", "data", "share", "guest-nested"))
	if got, err := nestedBootAssetsDirFrom(env(nil), "", home); err != nil || got != want {
		t.Errorf("a rootless install: %q %v, want %q", got, err, want)
	}
	want = put(filepath.Join(nodeWidePrefix, "share", "guest-nested"))
	if got, err := nestedBootAssetsDirFrom(env(nil), "", t.TempDir()); err != nil || got != want {
		t.Errorf("the node-wide install: %q %v, want %q", got, err, want)
	}

	mine := put(filepath.Join(t.TempDir(), "k"))
	if got, err := nestedBootAssetsDirFrom(env(map[string]string{"BRIG_NESTED_BOOT_ASSETS": mine}), "", home); err != nil || got != mine {
		t.Errorf("BRIG_NESTED_BOOT_ASSETS: %q %v, want %q", got, err, mine)
	}
	if _, err := nestedBootAssetsDirFrom(env(map[string]string{"BRIG_NESTED_BOOT_ASSETS": t.TempDir()}), "", home); err == nil {
		t.Error("an empty BRIG_NESTED_BOOT_ASSETS was taken")
	}
}

// The nested run resolves its kernel and initrd from the directory it names,
// as a directory somebody chose, and fetches nothing.
func TestResolveBootAssetsFromTheNestedDir(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS", t.TempDir())
	dir := t.TempDir()
	for _, name := range []string{bootKernelName(), bootInitrdName} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := (&hull{bin: "hull", linux: true}).ResolveBootAssets(BootFetch{Dir: dir}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kernel != filepath.Join(dir, bootKernelName()) || got.Initrd != filepath.Join(dir, bootInitrdName) || !got.Named {
		t.Errorf("resolved %+v from %s", got, dir)
	}
}

// nerdctl has no way to ask for nested virtualization, so it refuses the run
// rather than boot a guest with no /dev/kvm.
func TestNerdctlRefusesNested(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
	n := &nerdctl{bin: "/usr/local/bin/nerdctl"}
	if err := n.CanRun(RunSpec{Nested: true}); err == nil || !strings.Contains(err.Error(), "hull") {
		t.Errorf("nerdctl took a nested run: %v", err)
	}
}

// hull on macOS is asked about hvi; Linux keeps the run's monitor where it
// nests, which is hvi alone.
func TestNestedBackend(t *testing.T) {
	if !NestedOnMac(nil, "darwin") || NestedOnMac(nil, "linux") {
		t.Error("with no runtime, macOS is not told from Linux")
	}
	if !NestedOnMac(&hull{bin: "hull"}, "darwin") || NestedOnMac(&hull{bin: "hull", linux: true}, "linux") {
		t.Error("hull on macOS is not told from hull on Linux")
	}
	for hv, want := range map[string]string{"": "hvi", "vz": "hvi", "hvi": "hvi"} {
		if got, ok := NestedLinuxMonitor(hv); got != want || !ok {
			t.Errorf("Linux %q: %q %v, want %q", hv, got, ok, want)
		}
	}
	for _, hv := range []string{"cloud-hypervisor", "qemu", "firecracker"} {
		if _, ok := NestedLinuxMonitor(hv); ok {
			t.Errorf("Linux %s nests", hv)
		}
	}
}

// writeFakeHvi writes an executable hvi into dir whose `caps --json` prints
// out, or that knows no caps when out is "".
func writeFakeHvi(t *testing.T, dir, out string) string {
	t.Helper()
	caps := "echo \"error: unknown subcommand $1\" >&2; exit 2\n"
	if out != "" {
		caps = "printf '%s' '" + out + "'\n"
	}
	path := filepath.Join(dir, "hvi")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+caps), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// hvi caps --json decides whether the hvi nests. One that predates it, or
// says nothing of nested virtualization, cannot.
func TestHviNests(t *testing.T) {
	for _, tc := range []struct {
		name, out, says string
		ok              bool
	}{
		{"supported", `{"schemaVersion":1,"nestedVirt":{"supported":true,"detail":"Hypervisor.framework reports EL2"}}`,
			"reports EL2", true},
		{"unsupported", `{"schemaVersion":1,"nestedVirt":{"supported":false,"detail":"no EL2 here"}}`,
			"no EL2 here", false},
		{"no nestedVirt", `{"schemaVersion":1}`, "says nothing of nested", false},
		{"no caps", "", "predates nested", false},
	} {
		h := askHviCaps(writeFakeHvi(t, t.TempDir(), tc.out))
		if h.OK != tc.ok || !h.Known || !strings.Contains(h.Detail, tc.says) {
			t.Errorf("%s: %+v", tc.name, h)
		}
	}
}

// brig asks the hvi next to the hull it drives, as hull finds it, before
// the one on PATH.
func TestHviForHull(t *testing.T) {
	bundle := t.TempDir()
	hullBin := filepath.Join(bundle, "hull")
	if err := os.WriteFile(hullBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	beside := writeFakeHvi(t, bundle, "")
	onPath := func(name string) (string, error) { return "/usr/local/bin/" + name, nil }
	if got := hviFor(&hull{bin: hullBin}, onPath); got != beside {
		t.Errorf("hull with hvi beside it: %q, want %q", got, beside)
	}
	if got := hviFor(&hull{bin: filepath.Join(t.TempDir(), "hull")}, onPath); got != "/usr/local/bin/hvi" {
		t.Errorf("hull with no hvi beside it: %q", got)
	}
	none := func(string) (string, error) { return "", errors.New("not found") }
	if got := hviFor(nil, none); got != "" {
		t.Errorf("no hvi anywhere: %q", got)
	}
}

// macOS 15 and an M3 or later nest. An older macOS or an M1 or M2 is known
// not to, and a brand string brig cannot read is unknown, which proceeds.
func TestNestedOnMac(t *testing.T) {
	for _, tc := range []struct {
		version, brand string
		ok, known      bool
	}{
		{"15.0", "Apple M3", true, true},
		{"27.0.1", "Apple M5 Pro", true, true},
		{"26.2", "Apple M4 Max", true, true},
		{"14.5", "Apple M3 Pro", false, true},
		{"15.4", "Apple M1", false, true},
		{"26.1", "Apple M2 Ultra", false, true},
		{"15.4", "Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz", false, false},
		{"15.4", "", false, false},
	} {
		got := nestedOnMac(tc.version, tc.brand)
		if got.OK != tc.ok || got.Known != tc.known {
			t.Errorf("macOS %s on %q: ok %v known %v (%s), want ok %v known %v",
				tc.version, tc.brand, got.OK, got.Known, got.Detail, tc.ok, tc.known)
		}
	}
}

func TestNestedOnLinux(t *testing.T) {
	files := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if v, ok := m[p]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("absent")
		}
	}
	if h := nestedOnLinux(files(map[string]string{"/sys/module/kvm_amd/parameters/nested": "1\n"})); !h.OK || !h.Known {
		t.Errorf("kvm_amd nested=1: %+v", h)
	}
	if h := nestedOnLinux(files(map[string]string{"/sys/module/kvm_intel/parameters/nested": "Y\n"})); !h.OK {
		t.Errorf("kvm_intel nested=Y: %+v", h)
	}
	h := nestedOnLinux(files(map[string]string{"/sys/module/kvm_intel/parameters/nested": "N\n"}))
	if h.OK || !h.Known || !strings.Contains(h.Detail, "modprobe kvm_intel nested=1") {
		t.Errorf("kvm_intel nested=N: %+v", h)
	}
	if h := nestedOnLinux(files(nil)); h.OK || h.Known {
		t.Errorf("no parameter: %+v", h)
	}
}
