package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// linuxHull is the adapter as newHull builds it on a Linux host.
func linuxHull() *hull { return &hull{bin: "hull", linux: true} }

// A policy is served on hvi, the only monitor urunc joins to a gateway, and
// the gateway probe at boot is what can still refuse it there. Every other
// monitor refuses it as unenforced, exit 7, on hull on Linux's own path:
// BRIG_HYPERVISOR=hvi does not make the run read the macOS hvi row.
func TestLinuxHullServesAPolicyOnlyOnHvi(t *testing.T) {
	for _, hv := range []string{"", "vz", "hvi"} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "isolated", Hypervisor: hv,
			Egress: Egress{Default: "deny"}}
		if err := linuxHull().CanRun(spec); err != nil {
			t.Errorf("hypervisor %q: a policy was refused on hull on Linux: %v", hv, err)
		}
		if got := RoutePath(linuxHull(), hv); got != linuxHullPath {
			t.Errorf("hypervisor %q: the run reads %s, not %s", hv, got, linuxHullPath)
		}
	}
	for _, hv := range []string{"cloud-hypervisor", "qemu", "firecracker"} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "isolated", Hypervisor: hv,
			Egress: Egress{Default: "deny"}}
		var ce *CapabilityError
		if err := linuxHull().CanRun(spec); !errors.As(err, &ce) || ce.Path != linuxHullPath || ce.State != CannotEnforce {
			t.Errorf("hypervisor %q: a policy was not refused as unenforced on %s: %v", hv, linuxHullPath, err)
		}
	}
}

// brig.internal and a diverted destination ride the gateway on a networked
// run and are refused on an offline one, which has no gateway to carry them.
func TestLinuxHullRefusesADivert(t *testing.T) {
	for name, d := range map[string]Divert{
		"brig.internal": {BrigInternal: true, Socket: "/tmp/divert.sock"},
		"a route":       {Routes: []DivertRoute{{Host: "169.254.170.2", Port: 80, Mode: v1alpha1.ModeEndpoint}}, Socket: "/tmp/divert.sock"},
	} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "isolated", Hypervisor: "hvi", Egress: Egress{Divert: d}}
		if err := linuxHull().CanRun(spec); err != nil {
			t.Errorf("%s: refused on %s: %v", name, linuxHullPath, err)
		}
		spec.Net = "none"
		var ce *CapabilityError
		if err := linuxHull().CanRun(spec); !errors.As(err, &ce) || ce.Path != linuxHullPath {
			t.Errorf("%s offline: not refused on %s: %v", name, linuxHullPath, err)
		}
	}
}

// The rest of what hull on Linux cannot do yet is refused rather than booted
// without: a window, a network of the sandbox's own, an offline publish, and a
// monitor or a rootfs mode it would not boot.
//
// Each is checked for its own reason, so a case refused by an earlier check
// does not pass for the wrong one. The host is the overlay host with no
// mke2fs, so the snapshotter of the developer's own containerd does not
// refuse the overlay case first.
func TestLinuxHullRefusesWhatItCannotRunYet(t *testing.T) {
	overlayHost(t)
	lookMke2fs = func() bool { return false }
	for name, c := range map[string]struct {
		spec RunSpec
		want string
	}{
		"gui": {RunSpec{GUI: true}, "cannot display on Linux"},
		"isolated, on cloud-hypervisor": {RunSpec{Net: "isolated", GenericBoot: true, Hypervisor: "cloud-hypervisor"},
			"a network only on hvi"},
		"shared, on qemu":  {RunSpec{Net: "shared", GenericBoot: true, Hypervisor: "qemu"}, "a network only on hvi"},
		"offline publish":  {RunSpec{Net: "none", Publish: []Publication{{HostPort: 3000, GuestPort: 3000}}}, "--network offline"},
		"unknown monitor":  {RunSpec{GenericBoot: true, Hypervisor: "xen"}, "not one urunc runs on Linux"},
		"unknown rootfs":   {RunSpec{GenericBoot: true, RootfsMode: "tmpfs"}, "is not a rootfs mode"},
		"overlay, no host": {RunSpec{GenericBoot: true, RootfsMode: RootfsModeOverlayBlock}, "urunc formats the disks"},
	} {
		c.spec.Name, c.spec.Image = "brig-s", "img"
		err := linuxHull().CanRun(c.spec)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal naming %q", name, err, c.want)
		}
	}
}

// The ISOLATION row and the boot ask hull on Linux what CanRun and doctor
// ask: whether urunc can build an overlay root here. They asked the macOS
// question, so with mke2fs on PATH and no Homebrew, doctor said the overlay
// root was available, and the run told the host to brew install e2fsprogs.
func TestHullOnLinuxBootsTheRootfsModeDoctorReports(t *testing.T) {
	overlayHost(t)
	hullMke2fs = "/nonexistent/homebrew/sbin/mke2fs"
	t.Setenv("BRIG_BOOT_ASSETS", "")
	h := linuxHull()
	if got := OverlayRootFor(h); !got.Available {
		t.Fatalf("doctor: %+v, want available", got)
	}
	given := BootAssets{Kernel: "/given/" + bootKernelName(), Initrd: "/given/" + bootInitrdName}
	// Asked for, and the default where the host can build it.
	for _, asked := range []string{RootfsModeOverlayBlock, ""} {
		spec := RunSpec{Name: "brig-s", Image: "img", GenericBoot: true, BootAssets: given,
			Hypervisor: "hvi", RootfsMode: asked}
		if err := h.CanRun(spec); err != nil {
			t.Fatalf("%q: CanRun refused what doctor reports available: %v", asked, err)
		}
		if row := h.Isolation(spec).Detail; !strings.Contains(row, "rootfs "+RootfsModeOverlayBlock) {
			t.Errorf("%q: the ISOLATION row is %q, want the overlay root", asked, row)
		}
		args, _, err := linuxRunArgs(spec, testGatewaySock, testGatewayCIDR, nil)
		if err != nil {
			t.Errorf("%q: the boot refused what doctor reports available: %v", asked, err)
			continue
		}
		if !slices.Contains(args, annotationRootfsMode+"="+RootfsModeOverlayBlock) {
			t.Errorf("%q: the boot hands urunc no overlay root: %q", asked, args)
		}
	}
}

// The ISOLATION row of hull on Linux is the urunc row, whole. Its hypervisor
// is the monitor the guest boots on, hvi without one or with vz, and urunc's
// default where brig names none, as on a boot that brings its own image. Its
// rootfs is the mode brig hands urunc or urunc's default, never hull's macOS
// default or a --rootfs-type hull on Linux does not pass. Each row is the one
// nerdctl prints for the same run, so the two Linux paths cannot drift apart.
func TestLinuxHullIsolationIsTheUruncRow(t *testing.T) {
	overlayHost(t)
	h, n := linuxHull(), &nerdctl{bin: "nerdctl"}
	row := func(rest string) string { return "hull over containerd, " + uruncShim + ", " + rest }
	check := func(host string, cases []struct {
		spec RunSpec
		want string
	}) {
		for _, c := range cases {
			got := h.Isolation(c.spec).Detail
			if got != c.want {
				t.Errorf("%s, %+v: the ISOLATION row is %q, want %q", host, c.spec, got, c.want)
			}
			if same := "hull" + strings.TrimPrefix(n.Isolation(c.spec).Detail, "nerdctl"); got != same {
				t.Errorf("%s, %+v: the row is %q, and nerdctl's for the same run is %q", host, c.spec, got, same)
			}
			// brig plan's RUNTIME row names the same monitor, as nerdctl's does.
			b := h.Backend(c.spec)
			if !strings.Contains(got+",", "hypervisor "+orDefault(b, "urunc default")+",") {
				t.Errorf("%s, %+v: Backend says %q, the row is %q", host, c.spec, b, got)
			}
			if nb := n.Backend(c.spec); b != nb {
				t.Errorf("%s, %+v: Backend says %q, nerdctl's for the same run %q", host, c.spec, b, nb)
			}
		}
	}
	check("overlay host", []struct {
		spec RunSpec
		want string
	}{
		{RunSpec{GenericBoot: true}, row("hypervisor hvi, rootfs overlay-block")},
		{RunSpec{GenericBoot: true, Hypervisor: "vz"}, row("hypervisor hvi, rootfs overlay-block")},
		{RunSpec{GenericBoot: true, Hypervisor: "firecracker"}, row("hypervisor firecracker, rootfs urunc default")},
		{RunSpec{GenericBoot: true, RootfsMode: RootfsModeVirtiofs}, row("hypervisor hvi, rootfs urunc default")},
		// CanRun refuses it; the row names what was asked, not a default.
		{RunSpec{GenericBoot: true, Hypervisor: "krun"}, row("hypervisor krun, rootfs urunc default")},
		// brig names no monitor and no root for an image that brings its own.
		{RunSpec{}, row("hypervisor urunc default")},
		{RunSpec{Hypervisor: "vz"}, row("hypervisor urunc default")},
	})
	lookMke2fs = func() bool { return false }
	check("no mke2fs", []struct {
		spec RunSpec
		want string
	}{
		{RunSpec{GenericBoot: true}, row("hypervisor hvi, rootfs urunc default")},
		{RunSpec{GenericBoot: true, RootfsType: "block"}, row("hypervisor hvi, rootfs urunc default")},
	})
	// brig plan asks a runtime for its backend only through BackendNamer.
	if _, ok := Runtime(h).(BackendNamer); !ok {
		t.Error("hull is not a BackendNamer, so brig plan would name the hypervisor asked, not the monitor")
	}
	if path := RoutePath(h, ""); path.Backend != uruncShim {
		t.Errorf("RoutePath is %+v, want the shim the row names", path)
	}
}

// On macOS hull boots the hypervisor asked for, so brig plan names that one,
// as it did before hull named a backend: only hull on Linux maps vz to hvi.
func TestMacOSHullNamesTheHypervisorAsked(t *testing.T) {
	h := &hull{bin: "hull"}
	for _, hv := range []string{"", "vz", "hvi"} {
		for _, generic := range []bool{false, true} {
			if b := h.Backend(RunSpec{Hypervisor: hv, GenericBoot: generic}); b != hv {
				t.Errorf("%q, generic boot %v: Backend says %q, want the hypervisor asked", hv, generic, b)
			}
		}
	}
}

// What hull on Linux can run, it runs: no policy, on the shared gateway, on
// one of its own or offline, on hvi, which vz and no setting at all boot on.
// Offline, it runs on another monitor urunc runs too.
func TestLinuxHullAcceptsAPlainRun(t *testing.T) {
	for _, net := range []string{"", "shared", "isolated", "none"} {
		for _, hv := range []string{"", "vz", "hvi"} {
			spec := RunSpec{Name: "brig-s", Image: "img", Net: net, Hypervisor: hv, GenericBoot: true}
			if err := linuxHull().CanRun(spec); err != nil {
				t.Errorf("net %q, hypervisor %q: %v", net, hv, err)
			}
		}
	}
	if err := linuxHull().CanRun(RunSpec{Name: "brig-s", Image: "img", Net: "none",
		Hypervisor: "cloud-hypervisor", GenericBoot: true}); err != nil {
		t.Errorf("offline on cloud-hypervisor: %v", err)
	}
	// Offline satisfies every rule set, here as on every other path.
	if err := linuxHull().CanRun(RunSpec{Name: "brig-s", Image: "img", Net: "none",
		Egress: Egress{Default: "deny"}}); err != nil {
		t.Errorf("an offline run under a policy: %v", err)
	}
}

// The route mode table answers for hull on Linux under its own path, so the
// modes it serves never read from another row, whatever BRIG_HYPERVISOR says.
func TestLinuxHullServesNoRouteMode(t *testing.T) {
	for _, hv := range []string{"", "hvi"} {
		path := RoutePath(linuxHull(), hv)
		if path != linuxHullPath {
			t.Errorf("hypervisor %q: route path %s, want %s", hv, path, linuxHullPath)
		}
		if modes := ServedModes(path); len(modes) == 0 {
			t.Errorf("hypervisor %q: hull on Linux serves no route mode", hv)
		}
	}
	// The macOS hull keeps its path.
	if path := RoutePath(&hull{bin: "hull"}, "hvi"); path != (RunPath{"hull", "hvi"}) {
		t.Errorf("macOS hull on hvi: route path %s", path)
	}
}

// brig doctor asks hull on Linux what its run asks: urunc's host check, not
// the macOS mke2fs from Homebrew. A Linux host with mke2fs on PATH and no
// Homebrew reads available, and one without mke2fs is not told to run brew.
func TestDoctorAsksHullOnLinuxTheUruncOverlayRoot(t *testing.T) {
	overlayHost(t)
	hullMke2fs = "/nonexistent/homebrew/sbin/mke2fs"

	if got := OverlayRootFor(linuxHull()); !got.Available {
		t.Errorf("mke2fs on PATH, no Homebrew: %+v, want available", got)
	}
	if got := OverlayRootFor(&hull{bin: "hull"}); got.Available {
		t.Errorf("the macOS hull no longer asks for its own mke2fs: %+v", got)
	}

	lookMke2fs = func() bool { return false }
	got := OverlayRootFor(linuxHull())
	if got.Available || strings.Contains(got.Why, "brew") || !strings.Contains(got.Why, "e2fsprogs") {
		t.Errorf("no mke2fs: %+v, want unavailable with urunc's fix and no brew", got)
	}
}

// The monitor half, as doctor reports it and the run decides it: urunc's
// monitors, not hull's macOS backends. vz, which macOS alone has, keeps the
// bundle's hvi, as on the run.
func TestDoctorAsksHullOnLinuxTheUruncMonitor(t *testing.T) {
	overlayHost(t)
	for _, c := range []struct {
		hv   string
		want bool
	}{
		{"", true}, {"vz", true}, {"hvi", true}, {"cloud-hypervisor", true}, {"qemu", true},
		{"firecracker", false}, {"xen", false},
	} {
		ok, why := OverlayMonitorFor(linuxHull(), c.hv)
		if ok != c.want || (!ok && why == "") {
			t.Errorf("%q: %v %q, want %v with a reason when false", c.hv, ok, why, c.want)
		}
		mode, _ := linuxHullRootfsMode(RunSpec{GenericBoot: true, Hypervisor: c.hv})
		if (mode == RootfsModeOverlayBlock) != ok {
			t.Errorf("%q: doctor says %v and the run picks %q", c.hv, ok, mode)
		}
	}
}

// The gateway the run line tests hand linuxRunArgs, as runLinux would.
const (
	testGatewaySock = "/gw/sandbox-brig-s.sock"
	testGatewayCIDR = "10.45.0.6/30"
)

// linuxBootSpec is a generic boot as wrap hands it to hull on Linux, with its
// boot assets already resolved, a writable home, a read-only share, a value
// the runtime reads for itself and a stored secret.
func linuxBootSpec() RunSpec {
	return RunSpec{Name: "brig-s", Image: "ghcr.io/x/img:1", Digest: "sha256:abc", Net: "shared",
		Mem: 2048, CPUs: 2, GenericBoot: true,
		BootAssets: BootAssets{Kernel: "/assets/vmlinux", Initrd: "/assets/initrd"},
		Shares: []Share{
			{Host: "/host/home", Guest: "/home/agent"},
			{Host: "/host/ref", Guest: "/ref", ReadOnly: true},
		},
		Env: []Var{
			{Name: "HOME", Value: "/home/agent"},
			{Name: "API_KEY", Value: "s3cret-value", Secret: true},
		},
	}
}

// The whole command line of a generic boot on hull on Linux, pinned, so a
// test and a boot cannot drift apart. The secret goes as a bare name, its
// value in the environment only; the read-only share keeps its :ro.
func TestLinuxHullRunArgs(t *testing.T) {
	overlayHost(t)
	args, env, err := linuxRunArgs(linuxBootSpec(), testGatewaySock, testGatewayCIDR, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"run", "--detach", "--name", "brig-s",
		"--net", "shared", "--pull", "missing", "--mem", "2048", "--cpus", "2",
		"--hypervisor", "hvi",
		"--annotation", annotationBootKernel + "=/assets/vmlinux",
		"--annotation", annotationBootInitrd + "=/assets/initrd",
		"--annotation", annotationRootfsMode + "=" + RootfsModeOverlayBlock,
		"--gateway-sock", testGatewaySock, "--gateway-cidr", testGatewayCIDR,
		"--snapshotter", "overlayfs",
		"--shared-dir", "/host/home:/home/agent",
		"--shared-dir", "/host/ref:/ref:ro",
		"--env", "HOME=/home/agent", "--env", "API_KEY",
		"ghcr.io/x/img@sha256:abc", "sleep", "infinity"}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("run line\n got: %s\nwant: %s", strings.Join(args, " "), strings.Join(want, " "))
	}
	if strings.Contains(strings.Join(args, " "), "s3cret-value") {
		t.Errorf("the secret's value is on the command line: %s", strings.Join(args, " "))
	}
	if !slices.Contains(env, "API_KEY=s3cret-value") {
		t.Errorf("the secret's value is not in the runtime's environment: %q", env)
	}
}

// Nothing of the macOS command line but the gateway reaches the Linux hull: no
// rootfs type, no window and no HULL_ROOTFS_MODE. vz, a macOS backend, boots
// on the bundle's hvi.
func TestLinuxHullRunArgsLeaveOutTheMacOSFlags(t *testing.T) {
	overlayHost(t)
	spec := linuxBootSpec()
	spec.Hypervisor, spec.RootfsType, spec.GUI, spec.GUITitle = "vz", "virtiofs", true, "title"
	args, env, err := linuxRunArgs(spec, testGatewaySock, testGatewayCIDR, nil)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	for _, flag := range []string{"--rootfs-type", "--gui", "--gui-title"} {
		if slices.Contains(args, flag) {
			t.Errorf("the Linux run line carries %s: %s", flag, line)
		}
	}
	if !strings.Contains(line, "--hypervisor hvi ") {
		t.Errorf("vz did not boot on hvi: %s", line)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "HULL_ROOTFS_MODE=") {
			t.Errorf("the Linux hull is handed %s", kv)
		}
	}
}

// An image that carries its own kernel boots it: no monitor or kernel of brig's
// is named, and hull is told not to boot the bundle's in its place.
func TestLinuxHullRunArgsOfAnImageWithItsOwnKernel(t *testing.T) {
	spec := linuxBootSpec()
	spec.GenericBoot = false
	args, _, err := linuxRunArgs(spec, testGatewaySock, testGatewayCIDR, nil)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	if !slices.Contains(args, "--no-boot-assets") {
		t.Errorf("the bundle's kernel may boot in the image's place: %s", line)
	}
	if slices.Contains(args, "--hypervisor") || slices.Contains(args, "--annotation") {
		t.Errorf("a monitor or a kernel of brig's is named: %s", line)
	}
}

// Offline is --net none, with no gateway. A networked run is --net shared on
// the gateway it was given, which is how hull takes an isolated one too. With
// no gateway, no networked run reaches the command line, even for a caller
// that skipped runLinux: hull's --net shared alone is its CNI bridge, which
// every sandbox shares.
func TestLinuxHullRunArgsNetwork(t *testing.T) {
	spec := linuxBootSpec()
	spec.Net = "none"
	args, _, err := linuxRunArgs(spec, testGatewaySock, testGatewayCIDR, nil)
	if err != nil || !strings.Contains(strings.Join(args, " "), "--net none ") {
		t.Errorf("offline: %v: %s", err, strings.Join(args, " "))
	}
	if slices.Contains(args, "--gateway-sock") || slices.Contains(args, "--gateway-cidr") {
		t.Errorf("an offline run joins a gateway: %s", strings.Join(args, " "))
	}
	for _, net := range []string{"", "shared", "isolated"} {
		spec.Net = net
		args, _, err := linuxRunArgs(spec, testGatewaySock, testGatewayCIDR, nil)
		line := strings.Join(args, " ")
		if err != nil || !strings.Contains(line, "--net shared ") ||
			!strings.Contains(line, "--gateway-sock "+testGatewaySock+" --gateway-cidr "+testGatewayCIDR+" ") {
			t.Errorf("%q: %v: %s", net, err, line)
		}
		for _, gw := range [][2]string{{"", ""}, {testGatewaySock, ""}, {"", testGatewayCIDR}} {
			if args, _, err := linuxRunArgs(spec, gw[0], gw[1], nil); err == nil {
				t.Errorf("%q with gateway %q reached the command line: %s", net, gw, strings.Join(args, " "))
			}
		}
	}
}

// Run on hull on Linux runs one command, `hull run` with the Linux command
// line, on the shared gateway that is already up.
func TestLinuxHullRunBootsTheLinuxCommandLine(t *testing.T) {
	overlayHost(t)
	sharedGatewayAt(t, "brig-s", 5)
	sock, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "argv.log")
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> "+log+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: bin, linux: true}
	if err := h.Run(linuxBootSpec()); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(blob)), "\n")
	if len(calls) != 1 {
		t.Fatalf("hull was run %d times, want once: %q", len(calls), calls)
	}
	// The address the shared network gave brig-s, which it keeps.
	cidr, err := gatewayCIDR("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(calls[0], "run --detach --name brig-s --net shared ") ||
		!strings.Contains(calls[0], " --gateway-sock "+sock+" --gateway-cidr "+cidr+" ") ||
		!strings.HasSuffix(calls[0], " sleep infinity") {
		t.Errorf("hull was run as: %s", calls[0])
	}
}

// Which runtimes boot the Linux runtime bundle's files: nerdctl and hull on
// Linux do, docker and hull on macOS do not. wrap checks the bundle's files
// against the bundle's own record on the first two.
func TestBootsLinuxBundle(t *testing.T) {
	for _, tt := range []struct {
		name string
		rt   Runtime
		want bool
	}{
		{"nerdctl", &nerdctl{bin: "/usr/bin/nerdctl"}, true},
		{"docker", &nerdctl{bin: "/usr/bin/docker"}, false},
		{"hull on Linux", linuxHull(), true},
		{"hull on macOS", &hull{bin: "hull"}, false},
	} {
		if got := BootsLinuxBundle(tt.rt); got != tt.want {
			t.Errorf("%s: BootsLinuxBundle = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// hull on Linux has no VMM command line to read a network from: inspect
// prints cmdLine empty and the network the run attached as network, also for
// a stopped instance. none and shared are read as such. A gateway, whose
// socket inspect does not name, a missing label and anything else are
// unknown, never shared, and so is the record of another instance.
func TestLinuxHullSandboxNetworkReadsTheNetworkLabel(t *testing.T) {
	const name = "brig-legacy"
	record := func(id, network string) string {
		fixture, _ := json.Marshal(map[string]any{"id": id, "status": "stopped", "cmdLine": nil,
			"containerId": "hull-0123abcd", "network": network})
		return string(fixture)
	}
	for _, tt := range []struct {
		name, fixture, want string
	}{
		{"offline", record(name, "none"), "none"},
		{"shared bridge", record(name, "shared"), "shared"},
		{"a gateway of unknown ownership", record(name, "gateway"), ""},
		{"no label", record(name, ""), ""},
		{"a network this brig does not know", record(name, "isolated"), ""},
		{"another instance", record("brig-other", "shared"), ""},
		{"not json", "{", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := &hull{bin: networkInspectFixture(t, tt.fixture, "", 0, "", 0), linux: true}
			got, err := h.SandboxNetwork(name)
			if got != tt.want || (err != nil) != (tt.want == "") {
				t.Fatalf("SandboxNetwork = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// hull on Linux shares a host directory only on a monitor with a shared
// filesystem, and brig shares at least the workspace on every run. A share on
// firecracker is refused before hull is run, naming the share and the way
// back to hvi. So is the same run without a share, which is the spec brig
// plan and the early check hold: refused on the shares alone, plan accepted
// a run that Run then refused. A share on each monitor that takes one goes
// through, offline: off hvi there is no gateway to give it a network on.
func TestLinuxHullRefusesAShareOnAMonitorWithoutOne(t *testing.T) {
	share := []Share{{Host: "/host/work", Guest: "/work"}}
	spec := RunSpec{Name: "brig-s", Image: "img", GenericBoot: true, Hypervisor: "firecracker", Shares: share}
	err := linuxHull().CanRun(spec)
	if err == nil || !strings.Contains(err.Error(), "/host/work on firecracker") || !strings.Contains(err.Error(), "BRIG_HYPERVISOR") {
		t.Errorf("a share on firecracker: %v, want a refusal naming the share and BRIG_HYPERVISOR", err)
	}
	spec.Shares = nil
	if err := linuxHull().CanRun(spec); err == nil || !strings.Contains(err.Error(), "its workspace on firecracker") {
		t.Errorf("firecracker as brig plan asks: %v, want the refusal Run gives", err)
	}
	for _, hv := range []string{"", "vz", "hvi", "cloud-hypervisor", "qemu"} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "none", GenericBoot: true, Hypervisor: hv, Shares: share}
		if err := linuxHull().CanRun(spec); err != nil {
			t.Errorf("a share on %q: %v", hv, err)
		}
	}
}

// hull on Linux resolves the boot assets as nerdctl does: brig's own
// directory, filled by oras with the pinned reference, and a refetch over
// what is there goes to oras too. hull is never asked, neither `assets dir`
// nor `assets pull`, and doctor checks the directory the run fills. With
// BRIG_BOOT_ASSETS unset, which smoke and the bundle never leave it.
func TestLinuxHullResolvesBootAssetsThroughOras(t *testing.T) {
	emptyAssetHome(t)
	dir := t.TempDir()
	hullLog, orasLog := filepath.Join(dir, "hull.log"), filepath.Join(dir, "oras.log")
	hullBin, oras := filepath.Join(dir, "hull"), filepath.Join(dir, "oras")
	if err := os.WriteFile(hullBin, []byte("#!/bin/sh\necho \"$*\" >> '"+hullLog+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// pull <ref> --output <dir>, writing the two files the boot needs.
	script := "#!/bin/sh\necho \"$*\" >> '" + orasLog + "'\n" +
		"echo k > \"$4/" + bootKernelName() + "\"\necho i > \"$4/" + bootInitrdName + "\"\n"
	if err := os.WriteFile(oras, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	was := lookPath
	lookPath = func(string) (string, error) { return oras, nil }
	t.Cleanup(func() { lookPath = was })

	want, err := defaultBootAssetsDir()
	if err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: hullBin, linux: true}
	ref := "ghcr.io/brig-sh/boot-assets@sha256:" + strings.Repeat("a", 64)
	for _, replace := range []bool{false, true} {
		got, err := h.ResolveBootAssets(BootFetch{Ref: ref, Replace: replace}, nil, nil)
		if err != nil {
			t.Fatalf("replace %v: %v", replace, err)
		}
		if got.Kernel != filepath.Join(want, bootKernelName()) || got.Initrd != filepath.Join(want, bootInitrdName) || got.Named {
			t.Errorf("replace %v: resolved %+v, want the pair in brig's own %s", replace, got, want)
		}
	}
	pulls, _ := os.ReadFile(orasLog)
	if wantPull := "pull " + ref + " --output " + want + "\n"; string(pulls) != wantPull+wantPull {
		t.Errorf("oras ran %q, want the pinned pull into %s, once and once more to replace", pulls, want)
	}

	got, present, _, err := BootAssetsDir(h)
	if err != nil || got != want || !present {
		t.Errorf("doctor checks %s (present %v, %v), want %s, where the run fetched", got, present, err, want)
	}
	if asked, err := os.ReadFile(hullLog); err == nil {
		t.Errorf("hull was asked about the boot assets: %q", asked)
	}
}

// Negative: a hull on Linux whose gateway cannot take the rules, or cannot be
// asked, boots nothing under a policy. The refusal names hull on
// io.containerd.urunc.v2 and never BRIG_HYPERVISOR=hvi, which would send a
// Linux user to a macOS backend.
func TestLinuxHullRefusesAPolicyItsGatewayCannotTake(t *testing.T) {
	for _, tc := range []struct {
		name, help, exit string
		state            Capability
	}{
		{"no flag", "   --socket string\n", "0", CannotEnforce},
		{"failed probe", egressHelp, "2", Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, d := newLinuxHullDouble(t, tc.help, tc.exit)
			spec := linuxBootSpec()
			spec.Net, spec.Egress = "isolated", Egress{Default: "deny"}
			err := h.Run(spec)
			var ce *CapabilityError
			if !errors.As(err, &ce) {
				t.Fatalf("a policy on a gateway that cannot take it was not refused: %v", err)
			}
			if ce.Property != EgressPolicy || ce.State != tc.state || ce.Path != linuxHullPath {
				t.Errorf("refused as %s on %s (%s), want %s on %s (%s)", ce.Property, ce.Path, ce.State,
					EgressPolicy, linuxHullPath, tc.state)
			}
			switch tc.state {
			case CannotEnforce:
				if !strings.Contains(err.Error(), "--egress-default") {
					t.Errorf("the refusal does not say what the gateway lacks: %v", err)
				}
			case Unknown:
				if ce.Err == nil {
					t.Errorf("the refusal of a failed probe carries no cause: %v", err)
				}
				assertProbeRefusal(t, err, d.bin)
			}
			if bootedOn(d) {
				t.Errorf("hull booted a guest under a policy it was refused: %s", d.calls())
			}
			if strings.Contains(err.Error(), "BRIG_HYPERVISOR=hvi") {
				t.Errorf("the refusal sends a Linux user to hvi: %v", err)
			}
			if !strings.Contains(err.Error(), "io.containerd.urunc.v2") {
				t.Errorf("the refusal does not name the Linux run path: %v", err)
			}
		})
	}
}

// A route rides the gateway as the rules do, and urunc joins only hvi to one.
// On another monitor brig.internal and a route's divert are refused as
// unenforced, exit 7, by the run and by brig policy check alike; offline and
// on hvi nothing changes.
func TestLinuxHullServesARouteOnlyOnHvi(t *testing.T) {
	d := Divert{BrigInternal: true, Socket: "/tmp/divert.sock",
		Routes: []DivertRoute{{Host: "169.254.170.2", Port: 80}}}
	for _, hv := range []string{"", "hvi"} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "isolated", Hypervisor: hv, Egress: Egress{Divert: d}}
		if err := linuxHull().CanRun(spec); err != nil {
			t.Errorf("hypervisor %q: a route was refused on hull on Linux: %v", hv, err)
		}
	}
	for _, hv := range []string{"qemu", "cloud-hypervisor"} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "isolated", Hypervisor: hv, Egress: Egress{Divert: d}}
		var ce *CapabilityError
		if err := linuxHull().CanRun(spec); !errors.As(err, &ce) || ce.Path != linuxHullPath || ce.State != CannotEnforce {
			t.Errorf("hypervisor %q: a route was not refused as unenforced on %s: %v", hv, linuxHullPath, err)
		}
		p := RouteModeProperty(v1alpha1.ModeEndpoint)
		if err := RequireGatewayMonitor(p, linuxHull(), hv, "isolated"); !errors.As(err, &ce) || ce.Path != linuxHullPath {
			t.Errorf("hypervisor %q: brig policy check does not refuse the route: %v", hv, err)
		}
		if err := RequireGatewayMonitor(p, linuxHull(), hv, "none"); err != nil {
			t.Errorf("hypervisor %q: an offline run was refused for its monitor: %v", hv, err)
		}
		if err := RequireGatewayMonitor(p, &hull{bin: "hull"}, hv, "isolated"); err != nil {
			t.Errorf("hypervisor %q: the macOS hull was asked about urunc's monitors: %v", hv, err)
		}
	}
}

// The monitor asked for is the one hull on Linux boots: named once on the
// command line Run hands hull, and the one brig plan names. vz, which macOS
// alone has, and no setting at all boot on the bundle's hvi. Offline, so a
// monitor other than hvi needs no gateway. A monitor urunc does not run is
// refused by name, by CanRun, by the command line and by Run, and hull is
// never started for it. firecracker is refused by name too, by Run before
// hull is started: it has no shared filesystem, and every brig run shares
// its workspace (see linuxHullShareMonitors).
func TestLinuxHullRunsTheHypervisorAsked(t *testing.T) {
	spec := func(hv string) RunSpec {
		return RunSpec{Name: "brig-s", Image: "img", Net: "none", GenericBoot: true, Hypervisor: hv,
			BootAssets: BootAssets{Kernel: "/assets/vmlinux", Initrd: "/assets/initrd"}}
	}
	for asked, want := range map[string]string{
		"":                 "hvi",
		"vz":               "hvi",
		"hvi":              "hvi",
		"cloud-hypervisor": "cloud-hypervisor",
		"qemu":             "qemu",
	} {
		t.Run("hypervisor="+asked, func(t *testing.T) {
			h, d := newLinuxHullDouble(t, egressHelp, "0")
			if err := h.CanRun(spec(asked)); err != nil {
				t.Errorf("CanRun refused it: %v", err)
			}
			if err := h.Run(spec(asked)); err != nil {
				t.Fatalf("Run: %v", err)
			}
			var run string
			for _, line := range strings.Split(strings.TrimSpace(d.calls()), "\n") {
				if strings.HasPrefix(line, "run ") {
					if run != "" {
						t.Fatalf("hull was asked to boot twice: %q", d.calls())
					}
					run = line
				}
			}
			if !strings.Contains(run, " --hypervisor "+want+" ") {
				t.Errorf("want monitor %s: %s", want, run)
			}
			if n := strings.Count(run, "--hypervisor"); n != 1 {
				t.Errorf("the monitor is named %d times, want once: %s", n, run)
			}
			if b := h.Backend(spec(asked)); b != want {
				t.Errorf("Backend says %q, the run boots %q", b, want)
			}
		})
	}

	h, d := newLinuxHullDouble(t, egressHelp, "0")
	if err := h.CanRun(spec("bhyve")); err == nil || !strings.Contains(err.Error(), "bhyve") {
		t.Errorf("an unknown monitor must be refused by name: %v", err)
	}
	if _, _, err := linuxRunArgs(spec("bhyve"), "", "", nil); err == nil {
		t.Error("linuxRunArgs must refuse an unknown monitor too")
	}
	for _, hv := range []string{"bhyve", "firecracker"} {
		if err := h.Run(spec(hv)); err == nil || !strings.Contains(err.Error(), hv) {
			t.Errorf("Run must refuse %s by name: %v", hv, err)
		}
	}
	if got := d.calls(); got != "" {
		t.Errorf("hull was started for a monitor it does not boot: %q", got)
	}
}

// A window is refused before hull is started at all, with why hull on Linux
// cannot show one and where it can. Nothing of the run is spent on a boot
// that cannot be what was asked: no gateway, no probe, no `hull run`.
func TestLinuxHullRefusesGUIBeforeRunning(t *testing.T) {
	for _, net := range []string{"", "isolated", "none"} {
		h, d := newLinuxHullDouble(t, egressHelp, "0")
		spec := linuxBootSpec()
		spec.Net, spec.GUI = net, true
		err := h.Run(spec)
		if err == nil {
			t.Fatalf("net %q: a GUI profile was not refused", net)
		}
		if got := d.calls(); got != "" {
			t.Errorf("net %q: hull was started before the refusal: %q", net, got)
		}
		if !strings.Contains(err.Error(), "cannot display on Linux") {
			t.Errorf("net %q: the refusal does not say why this path cannot show a window: %v", net, err)
		}
		if !strings.Contains(err.Error(), "macOS") {
			t.Errorf("net %q: the refusal does not point at where it can run: %v", net, err)
		}
	}
}

// urunc builds the overlay root from an overlayfs snapshot and formats it
// with mke2fs, whichever client hands it the container. On devmapper, or with
// no mke2fs, there is none: doctor says why, the run hands urunc none by
// default, and a run that asks for it is refused by name.
func TestLinuxHullOverlayRoot(t *testing.T) {
	overlayHost(t)
	h := linuxHull()
	if got := OverlayRootFor(h); !got.Available {
		t.Fatalf("everything there: %+v", got)
	}
	asked := RunSpec{Name: "brig-s", Image: "img", GenericBoot: true, RootfsMode: RootfsModeOverlayBlock}
	refused := func(why string) {
		t.Helper()
		if mode, _ := linuxHullRootfsMode(RunSpec{GenericBoot: true}); mode != "" {
			t.Errorf("%s: the run hands urunc %q by default", why, mode)
		}
		if err := h.CanRun(asked); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("an overlay root asked for: want a refusal naming %q, got %v", why, err)
		}
	}

	t.Setenv("CONTAINERD_SNAPSHOTTER", "devmapper")
	if got := OverlayRootFor(h); got.Available || !strings.Contains(got.Why, "devmapper (CONTAINERD_SNAPSHOTTER)") {
		t.Errorf("devmapper: %+v", got)
	}
	refused("devmapper")
	t.Setenv("CONTAINERD_SNAPSHOTTER", "")

	lookMke2fs = func() bool { return false }
	if got := OverlayRootFor(h); got.Available || !strings.Contains(got.Why, "e2fsprogs") {
		t.Errorf("no mke2fs: %+v", got)
	}
	refused("e2fsprogs")
}
