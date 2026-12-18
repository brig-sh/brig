package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The default is the whole promise: containerd hands the container to the
// urunc shim, so the guest on Linux has a kernel of its own the way the macOS
// guest does.
func TestNerdctlReportsAMicroVMOnTheUruncShim(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{})
	if got.Boundary != BoundaryVM {
		t.Errorf("the default shim is urunc, so the boundary is a microVM: %s", got.Line())
	}
	if !strings.Contains(got.Detail, uruncShim) {
		t.Errorf("the row does not name the shim that establishes it: %s", got.Line())
	}
}

// brig now refuses to boot runc, but the row still names it: `brig info`
// resolves the shim without booting, so a reader who set
// BRIG_CONTAINERD_RUNTIME=runc still sees what it would be. It costs the kernel
// boundary, and until this row nothing said so: the block reported the same
// sandbox either way.
func TestNerdctlReportsASharedKernelWhenTheShimIsReplaced(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "runc")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{})
	if got.Boundary != BoundaryContainer {
		t.Errorf("runc shares the host kernel, so this is a container: %s", got.Line())
	}
	if !strings.Contains(got.Detail, "shares the host kernel") {
		t.Errorf("the row does not say what the replacement costs: %s", got.Line())
	}
	if strings.Contains(got.Line(), string(BoundaryVM)) {
		t.Errorf("the row claimed a microVM the shim does not boot: %s", got.Line())
	}
}

// A shim brig does not know may well boot a VM -- kata does -- and brig cannot
// establish that from a name. The row says so rather than picking the answer
// the reader would rather have.
func TestNerdctlWillNotGuessAtAnUnknownShim(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "io.containerd.kata.v2")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{})
	if got.Boundary != BoundaryUnknown {
		t.Errorf("an unrecognised shim is not established either way: %s", got.Line())
	}
	if !strings.Contains(got.Detail, "io.containerd.kata.v2") {
		t.Errorf("the row does not name the shim it cannot place: %s", got.Line())
	}
	if !strings.Contains(got.Detail, "cannot tell") {
		t.Errorf("the row does not say brig cannot tell: %s", got.Line())
	}
}

// One adapter drives nerdctl and docker both, and it used to report "nerdctl"
// for either. A row about a runtime the reader has not installed is a row they
// cannot check.
func TestDockerIsReportedAsDocker(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	d := &nerdctl{bin: "/usr/bin/docker"}
	if got := d.Kind(); got != "docker" {
		t.Errorf("Kind() = %q, want docker", got)
	}
	if got := d.Isolation(RunSpec{}).Detail; !strings.HasPrefix(got, "docker over containerd") {
		t.Errorf("the isolation row does not name docker: %s", got)
	}
	if got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Kind(); got != "nerdctl" {
		t.Errorf("Kind() = %q, want nerdctl", got)
	}
}

// Every hull backend is a hypervisor, so the boundary does not turn on which
// one -- but which one is named, because it decides what that VM can do. An
// unset backend reports the one that would boot rather than a blank.
func TestHullReportsAMicroVMAndTheBackendUnderIt(t *testing.T) {
	for _, tc := range []struct{ asked, want string }{
		{"", "hvi"},
		{"vz", "vz"},
		{"hvi", "hvi"},
		{"qemu", "qemu"},
	} {
		got := (&hull{bin: "hull"}).Isolation(RunSpec{Hypervisor: tc.asked})
		if got.Boundary != BoundaryVM {
			t.Errorf("hull on %q is a microVM: %s", tc.asked, got.Line())
		}
		if !strings.Contains(got.Detail, tc.want+" backend") {
			t.Errorf("hull on %q does not name the %s backend: %s", tc.asked, tc.want, got.Line())
		}
	}
}

// The row reads as one sentence in the envelope's own shape: the boundary,
// then the detail in parentheses, the way the network and sandbox rows do.
func TestIsolationLineIsTheBoundaryThenTheDetail(t *testing.T) {
	got := Isolation{Boundary: BoundaryVM, Detail: "hull, vz backend"}.Line()
	if got != "microVM (hull, vz backend)" {
		t.Errorf("Line() = %q", got)
	}
}

// A path to runc or crun is the same plain container as the bare name, because
// nerdctl runs it as the runc shim's binary. The row says so and names the path
// that was set, rather than calling the boundary unknown.
func TestNerdctlReportsASharedKernelForAPathToRuncOrCrun(t *testing.T) {
	for _, shim := range []string{"/usr/bin/runc", "/usr/bin/crun", "./crun"} {
		t.Setenv("BRIG_CONTAINERD_RUNTIME", shim)

		got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{})
		if got.Boundary != BoundaryContainer {
			t.Errorf("%s shares the host kernel, so this is a container: %s", shim, got.Line())
		}
		if !strings.Contains(got.Detail, shim+": the guest shares the host kernel") {
			t.Errorf("the row does not name the path and what it costs: %s", got.Line())
		}
	}
}

// The runc shim's own binary, by name or by path, boots on io.containerd.runc.v2
// as the bare runtimes do. It passed the refusal and created a container on the
// runc shim (#468), so CanRun must refuse it and Run must not reach the runtime.
func TestNerdctlRefusesTheRuncShimBinaryByNameOrPath(t *testing.T) {
	for _, shim := range []string{
		"containerd-shim-runc-v2",
		"containerd-shim-runc-v1",
		"/home/u/.local/share/brig/data/bin/containerd-shim-runc-v2",
		"./containerd-shim-runc-v2",
	} {
		t.Setenv("BRIG_CONTAINERD_RUNTIME", shim)
		n := &nerdctl{bin: stubRuntimeBin(t, "STUB RAN", 0)}

		got := n.Isolation(RunSpec{})
		if got.Boundary != BoundaryContainer {
			t.Errorf("%s boots the runc shim, so this is a container: %s", shim, got.Line())
		}
		if !strings.Contains(got.Detail, shim+": the guest shares the host kernel") {
			t.Errorf("the row does not name the value and what it costs: %s", got.Line())
		}
		if err := n.CanRun(RunSpec{Name: "brig-x", Image: "img"}); err == nil {
			t.Errorf("%s: CanRun let the runc shim through", shim)
		}
		err := n.Run(RunSpec{Name: "brig-x", Image: "img"})
		if err == nil || strings.Contains(err.Error(), "STUB RAN") {
			t.Errorf("%s: Run reached the runtime instead of refusing: %v", shim, err)
		}
	}
}

// The refusal of the runc shim's binary is keyed on its file name, and the
// microVM shim's binary sits one letter away from it. A urunc binary added to
// the refused set, or a bare containerd-shim-urunc-v2 mistaken for the runc
// shim, would stop brig booting the one shim it exists for. brig cannot see
// nerdctl's PATH, so it does not credit the name with a microVM either: the row
// stays unknown, and CanRun lets it through.
func TestNerdctlKeepsTheUruncShimBinaryAllowedByNameOrPath(t *testing.T) {
	for _, shim := range []string{
		"containerd-shim-urunc-v2",
		"/usr/local/bin/containerd-shim-urunc-v2",
		"./containerd-shim-urunc-v2",
	} {
		t.Setenv("BRIG_CONTAINERD_RUNTIME", shim)
		n := &nerdctl{bin: stubRuntimeBin(t, "STUB RAN", 0)}

		if err := n.CanRun(RunSpec{Name: "brig-x", Image: "img"}); err != nil {
			t.Errorf("%s: CanRun refused the urunc shim binary: %v", shim, err)
		}
		if got := n.Isolation(RunSpec{}); got.Boundary != BoundaryUnknown {
			t.Errorf("%s is neither the runc shim nor provably a microVM: %s", shim, got.Line())
		}
	}
}

// containerd starts a shim by the last two dot-separated parts of the runtime
// name (BinaryName in containerd's pkg/shim), so the rest of the name says
// nothing about what boots. Each name is placed by the shim it resolves to. A
// runc shim under any prefix is a container and refused before the runtime
// runs. urunc's v2 shim alone is a microVM. A shim brig cannot place -- crun
// ships none, so io.containerd.crun.v2 is whatever containerd-shim-crun-v2 is
// -- stays unknown and is allowed, as does a dotted name outside
// io.containerd. that resolves to urunc, since nerdctl may find a binary of
// that name first.
func TestNerdctlPlacesAShimNameByTheShimContainerdStarts(t *testing.T) {
	for _, tc := range []struct {
		shim string
		want Boundary
	}{
		{"io.containerd.runc.v2", BoundaryContainer},
		{"io.containerd.runc.v1", BoundaryContainer},
		{"x.runc.v2", BoundaryContainer},
		{"runc.v2", BoundaryContainer},
		{"io.containerd.foo.runc.v2", BoundaryContainer},
		{"io.containerd.urunc.runc.v2", BoundaryContainer},
		{"io.containerd.urunc.v2", BoundaryVM},
		{"io.containerd.foo.urunc.v2", BoundaryVM},
		{"io.containerd.urunc.v3", BoundaryUnknown},
		{"x.urunc.v2", BoundaryUnknown},
		{"io.containerd.crun.v2", BoundaryUnknown},
		{"io.containerd.kata.v2", BoundaryUnknown},
		// nerdctl's prefix is io.containerd. with its dot, at the start. These
		// two are looked up on PATH first, like x.urunc.v2.
		{"io.containerdx.urunc.v2", BoundaryUnknown},
		{"x.io.containerd.urunc.v2", BoundaryUnknown},
		// containerd refuses a relative name with a slash before it derives a
		// shim, so neither of these starts the shim its last parts name.
		{"io.containerd.x/y.urunc.v2", BoundaryUnknown},
		{"io.containerd.x/y.runc.v2", BoundaryUnknown},
	} {
		t.Setenv("BRIG_CONTAINERD_RUNTIME", tc.shim)
		n := &nerdctl{bin: stubRuntimeBin(t, "STUB RAN", 0)}

		got := n.Isolation(RunSpec{})
		if got.Boundary != tc.want {
			t.Errorf("%s: the row says %s, want %s", tc.shim, got.Line(), tc.want)
		}
		if !strings.Contains(got.Detail, tc.shim) {
			t.Errorf("%s: the row does not name the value that was set: %s", tc.shim, got.Line())
		}
		err := n.CanRun(RunSpec{Name: "brig-x", Image: "img"})
		if refused, want := err != nil, tc.want == BoundaryContainer; refused != want {
			t.Errorf("%s: CanRun refused = %v, want %v (%v)", tc.shim, refused, want, err)
		}
		if tc.want != BoundaryContainer {
			continue
		}
		err = n.Run(RunSpec{Name: "brig-x", Image: "img"})
		if err == nil || strings.Contains(err.Error(), "STUB RAN") {
			t.Errorf("%s: Run reached the runtime instead of refusing: %v", tc.shim, err)
		}
	}
}

// io.containerd.urunc.runc.v2 starts containerd-shim-runc-v2. The row matched
// the io.containerd.urunc. prefix and called that a microVM, which is the one
// mistake the row must not make: the stronger boundary over a plain container.
func TestNerdctlDoesNotCallARuncShimUnderAUruncPrefixAMicroVM(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "io.containerd.urunc.runc.v2")

	n := &nerdctl{bin: "/usr/local/bin/nerdctl"}
	if got := n.Isolation(RunSpec{}); got.Boundary != BoundaryContainer {
		t.Errorf("the name resolves to the runc shim, so this is a container: %s", got.Line())
	}
	if err := n.CanRun(RunSpec{Name: "brig-x", Image: "img"}); err == nil {
		t.Error("CanRun let a runc shim through under a urunc prefix")
	}
}

// The row names only a hypervisor brig hands urunc. Outside a generic boot brig
// passes none, so urunc picks, and BRIG_HYPERVISOR is not passed either: only
// a generic boot carries the annotation.
func TestNerdctlNamesNoHypervisorItDidNotPass(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{Hypervisor: "hvi"}).Line()
	for _, never := range []string{monitorHvi, "cloud-hypervisor"} {
		if strings.Contains(got, never) {
			t.Errorf("the row names %s, which brig did not pass: %s", never, got)
		}
	}
	if !strings.Contains(got, "hypervisor urunc default") {
		t.Errorf("the row does not say urunc picks the hypervisor: %s", got)
	}
}

// docker cannot carry the annotation, so brig refuses the generic boot there
// and passes no monitor. The row must not name the one a nerdctl boot passes.
func TestDockerNamesNoHypervisorOnAGenericBoot(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/bin/docker"}).Isolation(RunSpec{GenericBoot: true}).Line()
	if strings.Contains(got, monitorHvi) {
		t.Errorf("the row names a monitor docker is never handed: %s", got)
	}
}

// RootfsType has no nerdctl flag, so it never reaches urunc. Naming it here
// reports a setting the run ignores.
func TestNerdctlNamesNoRootfsType(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{RootfsType: "block"}).Line()
	if strings.Contains(got, "rootfs") || strings.Contains(got, "block") {
		t.Errorf("the row names a rootfs type nerdctl ignores: %s", got)
	}
}

// The variable is named only when it is the reason for the shim. On a default
// install it is unset, and naming it there sends the reader after a setting
// nobody made.
func TestNerdctlNamesNoSettingWhenUnset(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{}).Line()
	if strings.Contains(got, "BRIG_CONTAINERD_RUNTIME") {
		t.Errorf("the row names a setting that is not set: %s", got)
	}
}

// Set, the variable is what decided the boundary, so the row names it with the
// value. A shared-kernel shim takes no hypervisor, so none is named.
func TestNerdctlNamesTheSettingBehindTheShim(t *testing.T) {
	for _, shim := range []string{"runc", uruncShim, "io.containerd.kata.v2"} {
		t.Setenv("BRIG_CONTAINERD_RUNTIME", shim)

		got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{GenericBoot: true}).Line()
		if !strings.Contains(got, "BRIG_CONTAINERD_RUNTIME="+shim) {
			t.Errorf("the row does not name the setting behind %s: %s", shim, got)
		}
		if shim != uruncShim && strings.Contains(got, "hypervisor") {
			t.Errorf("the row names a hypervisor for %s, which is not urunc: %s", shim, got)
		}
	}
}

// On a generic boot brig tells urunc which monitor to use, so the row names
// that one: the same value runArgs puts in the annotation. hvi is the default
// on Linux, and vz, which exists on macOS only, boots on hvi too. This host
// builds no overlay root, so the root is urunc's own.
func TestNerdctlNamesTheMonitorItPassesOnAGenericBoot(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	n := &nerdctl{bin: "/usr/local/bin/nerdctl"}
	for asked, want := range map[string]string{
		"":                 monitorHvi,
		"vz":               monitorHvi,
		"hvi":              monitorHvi,
		"cloud-hypervisor": "cloud-hypervisor",
		"qemu":             "qemu",
	} {
		spec := RunSpec{GenericBoot: true, Hypervisor: asked}
		got := n.Isolation(spec).Line()
		if !strings.HasSuffix(got, ", hypervisor "+want+", rootfs urunc default)") {
			t.Errorf("%q: the row does not name the monitor brig passes, %s: %s", asked, want, got)
		}
		if m, err := n.monitor(spec); err != nil || m != want {
			t.Errorf("%q: monitor() = %q, %v, want %q, the value the annotation carries", asked, m, err, want)
		}
	}
}

// The row names the rootfs mode brig hands urunc on a generic boot, which is
// overlay-block by default where the host builds it, and urunc's own root
// where it does not or BRIG_ROOTFS_MODE=virtiofs asks for that. Any other
// boot brings its own root, and the row names none.
func TestNerdctlNamesTheRootfsModeItPasses(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
	n := &nerdctl{bin: "/usr/local/bin/nerdctl"}

	if got := n.Isolation(RunSpec{GenericBoot: true}).Line(); !strings.HasSuffix(got, "hypervisor hvi, rootfs urunc default)") {
		t.Errorf("a host with no overlay root: the row does not name urunc's own root: %s", got)
	}

	overlayHost(t)
	for _, spec := range []RunSpec{
		{GenericBoot: true},
		{GenericBoot: true, RootfsMode: RootfsModeOverlayBlock},
	} {
		got := n.Isolation(spec).Line()
		if want := "hypervisor hvi, rootfs overlay-block)"; !strings.HasSuffix(got, want) {
			t.Errorf("%q: the row does not name the default monitor and the rootfs mode, want %q: %s", spec.RootfsMode, want, got)
		}
	}
	got := n.Isolation(RunSpec{GenericBoot: true, RootfsMode: RootfsModeVirtiofs}).Line()
	if !strings.HasSuffix(got, "rootfs urunc default)") {
		t.Errorf("BRIG_ROOTFS_MODE=virtiofs: the row does not name urunc's own root: %s", got)
	}
	for _, spec := range []RunSpec{{}, {RootfsMode: RootfsModeOverlayBlock}} {
		if got := n.Isolation(spec).Line(); strings.Contains(got, "rootfs") {
			t.Errorf("%+v: the row names a rootfs on a boot that brings its own: %s", spec, got)
		}
	}

	got = (&nerdctl{bin: "/usr/bin/docker"}).Isolation(RunSpec{GenericBoot: true, RootfsMode: RootfsModeOverlayBlock}).Line()
	if strings.Contains(got, "overlay-block") {
		t.Errorf("the row names a rootfs mode docker is never handed: %s", got)
	}
}

// A monitor urunc does not run is refused by CanRun. brig info boots nothing,
// so its row names what was asked for, as brig plan does, and not hvi or
// urunc's default.
func TestNerdctlNamesAnUnknownMonitorAsAsked(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{GenericBoot: true, Hypervisor: "bhyve"}).Line()
	if !strings.Contains(got, ", hypervisor bhyve,") {
		t.Errorf("the row does not name the monitor asked for: %s", got)
	}
}

// hull takes --rootfs-type, so the row names the value brig passes. With none
// passed, hull picks per backend, and the row says so without guessing which.
func TestHullNamesTheRootfsTypeItPasses(t *testing.T) {
	got := (&hull{bin: "hull"}).Isolation(RunSpec{Hypervisor: "hvi", RootfsType: "block"}).Line()
	if !strings.Contains(got, "rootfs block") {
		t.Errorf("the row does not name the rootfs type brig passes: %s", got)
	}

	got = (&hull{bin: "hull"}).Isolation(RunSpec{}).Line()
	if !strings.Contains(got, "rootfs hull default") {
		t.Errorf("the row does not say hull picks the rootfs: %s", got)
	}
	for _, never := range []string{"block", "virtiofs", "9pfs"} {
		if strings.Contains(got, never) {
			t.Errorf("the row names %s, which brig did not pass: %s", never, got)
		}
	}
}

// brig tells docker to use the shim it names and cannot see whether docker has
// it, so docker on the default shim is not a boundary brig established. The row
// used to say microVM on the shim's name alone, which is the guess toward the
// stronger boundary that Boundary exists to rule out (#30).
func TestDockerIsAnUnknownBoundaryOnTheDefaultShim(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")

	got := (&nerdctl{bin: "/usr/bin/docker"}).Isolation(RunSpec{})
	if got.Boundary != BoundaryUnknown {
		t.Fatalf("docker on the default shim is %s, want unknown: %s", got.Boundary, got.Line())
	}
	if !strings.Contains(got.Detail, "cannot tell whether docker has that shim") {
		t.Errorf("the row does not say why: %s", got.Line())
	}
	for _, setting := range []string{"BRIG_RUNTIME_BIN", "runtimeBin", "nerdctl"} {
		if !strings.Contains(got.Setting, setting) {
			t.Errorf("the setting behind the boundary does not name %s: %q", setting, got.Setting)
		}
	}
}

// Isolation.Setting is what a refusal tells the reader to change, so it is
// empty exactly when nothing short of a microVM is behind the row.
func TestIsolationNamesTheSettingBehindAWeakerBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, bin, shim string
		boundary        Boundary
		setting         string
	}{
		{"nerdctl on the default shim", "/usr/local/bin/nerdctl", "", BoundaryVM, ""},
		{"nerdctl on runc", "/usr/local/bin/nerdctl", "runc", BoundaryContainer, "BRIG_CONTAINERD_RUNTIME"},
		{"nerdctl on a shim brig cannot place", "/usr/local/bin/nerdctl", "io.containerd.kata.v2", BoundaryUnknown, "BRIG_CONTAINERD_RUNTIME"},
		{"docker on runc names both", "/usr/bin/docker", "runc", BoundaryContainer, "BRIG_CONTAINERD_RUNTIME and the docker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("BRIG_CONTAINERD_RUNTIME", tc.shim)
			got := (&nerdctl{bin: tc.bin}).Isolation(RunSpec{})
			if got.Boundary != tc.boundary {
				t.Errorf("boundary = %s, want %s: %s", got.Boundary, tc.boundary, got.Line())
			}
			if tc.setting == "" && got.Setting != "" {
				t.Errorf("a microVM names a setting to undo: %q", got.Setting)
			}
			if !strings.HasPrefix(got.Setting, tc.setting) {
				t.Errorf("setting = %q, want it to start %q", got.Setting, tc.setting)
			}
		})
	}
}

// hull is a microVM on every backend and has no setting to name.
func TestHullNamesNoSettingBehindItsBoundary(t *testing.T) {
	if got := (&hull{bin: "hull"}).Isolation(RunSpec{Hypervisor: "hvi"}); got.Setting != "" {
		t.Errorf("hull names a setting: %q", got.Setting)
	}
}

// A run that requires a microVM is refused for anything the row does not
// establish as one: a plain container, and a shim brig cannot place, which the
// row calls unknown. Unknown is refused because the requirement is for what
// brig can show, not for what it cannot rule out.
func TestRequireMicroVMRefusesEverythingTheRowDoesNotEstablish(t *testing.T) {
	for _, tc := range []struct {
		name string
		iso  Isolation
		want bool
	}{
		{"a microVM", Isolation{Boundary: BoundaryVM, Detail: "hull, hvi backend"}, false},
		{"a container", Isolation{Boundary: BoundaryContainer, Detail: "nerdctl over containerd, runc"}, true},
		{"an unknown boundary", Isolation{Boundary: BoundaryUnknown, Detail: "kata"}, true},
		{"an unset boundary", Isolation{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireMicroVM(tc.iso)
			if (err != nil) != tc.want {
				t.Fatalf("RequireMicroVM = %v, want refusal %v", err, tc.want)
			}
			var refusal *IsolationError
			if tc.want && !errors.As(err, &refusal) {
				t.Errorf("the refusal is %T, which a caller cannot tell from any other failure", err)
			}
		})
	}
}

// The refusal names the row it read and the setting to change, so the reader
// does not have to work out which of the three things put them there.
func TestIsolationRefusalNamesTheBoundaryAndTheSetting(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "io.containerd.kata.v2")
	iso := (&nerdctl{bin: "/usr/local/bin/nerdctl"}).Isolation(RunSpec{})

	msg := RequireMicroVM(iso).Error()
	for _, want := range []string{
		"--isolation microvm",
		"io.containerd.kata.v2",
		"cannot tell whether that shim boots a kernel of its own",
		"BRIG_CONTAINERD_RUNTIME",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q:\n%s", want, msg)
		}
	}
}

// With no setting to name the refusal says nothing about one, rather than
// sending the reader after a variable nobody set.
func TestIsolationRefusalNamesNoSettingWhenThereIsNone(t *testing.T) {
	msg := RequireMicroVM(Isolation{Boundary: BoundaryUnknown, Detail: "no runtime"}).Error()
	if strings.Contains(msg, "Change") {
		t.Errorf("the refusal names a setting it has none for:\n%s", msg)
	}
}

// A sandbox that is up stands on the shim it was created with, read off the
// runtime, and the answer is the one the ISOLATION row gives for that shim: a
// microVM only for urunc, a container for the runc shim, and unknown for
// anything brig cannot place. The names are what `nerdctl inspect` printed for
// sandboxes created with each shim.
func TestSandboxIsolationReadsWhatTheSandboxWasCreatedWith(t *testing.T) {
	for _, tc := range []struct {
		shim string
		want Boundary
		said []string
	}{
		{"io.containerd.urunc.v2", BoundaryVM, nil},
		{"io.containerd.runc.v2", BoundaryContainer, []string{"the guest shares the host kernel", "brig rm"}},
		{"io.containerd.kata.v2", BoundaryUnknown, []string{"cannot tell whether that shim boots a kernel of its own", "brig rm"}},
	} {
		t.Run(tc.shim, func(t *testing.T) {
			n := &nerdctl{bin: stubBin(t, "#!/bin/sh\n[ \"$1\" = inspect ] && echo "+tc.shim+"\n")}
			got, err := n.SandboxIsolation("brig-claude-code")
			if err != nil {
				t.Fatal(err)
			}
			if got.Boundary != tc.want {
				t.Errorf("Boundary = %s, want %s: %s", got.Boundary, tc.want, got.Line())
			}
			for _, want := range append([]string{tc.shim, "already up"}, tc.said...) {
				if !strings.Contains(got.Line()+" "+got.Setting, want) {
					t.Errorf("the answer does not say %q: %s / %s", want, got.Line(), got.Setting)
				}
			}
			if (got.Boundary == BoundaryVM) != (got.Setting == "") {
				t.Errorf("Setting = %q on %s: it names what to change exactly when the boundary is short of a microVM", got.Setting, got.Boundary)
			}
		})
	}
}

// docker on the VM shim is unknown for a sandbox that is up, as it is for a
// boot: brig cannot see whether docker has the shim it was told to use.
func TestSandboxIsolationOnDockerIsNotShownToBeAMicroVM(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "docker")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho io.containerd.urunc.v2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := (&nerdctl{bin: bin}).SandboxIsolation("brig-claude-code")
	if err != nil {
		t.Fatal(err)
	}
	if got.Boundary != BoundaryUnknown || !strings.Contains(got.Detail, "cannot tell whether docker has that shim") {
		t.Errorf("docker on the VM shim = %s", got.Line())
	}
}

// An inspect that fails, a sandbox that is not there and an answer with no
// runtime in it are errors and never a boundary: the caller asks so that it
// need not guess, and a guess here is toward the stronger one.
func TestSandboxIsolationIsAnErrorWhenItCannotBeRead(t *testing.T) {
	for name, script := range map[string]string{
		"a runtime that fails":        "#!/bin/sh\necho 'cannot connect to the daemon' >&2\nexit 1\n",
		"a sandbox that is not there": "#!/bin/sh\necho 'no such object brig-claude-code' >&2\nexit 1\n",
		"an answer with no runtime":   "#!/bin/sh\necho\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := (&nerdctl{bin: stubBin(t, script)}).SandboxIsolation("brig-claude-code")
			if err == nil {
				t.Fatalf("a boundary %s was given without one being read", got.Line())
			}
		})
	}
	if _, err := (&nerdctl{bin: filepath.Join(t.TempDir(), "not-installed")}).SandboxIsolation("x"); err == nil {
		t.Error("a missing binary was read as a sandbox")
	}
}

// hull reads nothing it was not told: it has no shim, and the one thing it
// records is the isolation it ran the instance with. A record with no
// isolation field is one hull wrote before it had process isolation, and
// every such instance is a microVM, so that is how it reads.
func TestHullDoesNotReadASandboxIsolation(t *testing.T) {
	bin := stubBin(t, "#!/bin/sh\n[ \"$1\" = inspect ] || exit 1\nprintf '{\"id\":\"%s\"}\\n' \"$2\"\n")
	var rt Runtime = &hull{bin: bin}
	reader, ok := rt.(SandboxIsolator)
	if !ok {
		t.Fatal("hull does not read what a sandbox was run with, so a process sandbox joins as a microVM")
	}
	got, err := reader.SandboxIsolation("brig-claude-code")
	if err != nil {
		t.Fatal(err)
	}
	if got.Boundary != BoundaryVM || got.Setting != "" {
		t.Errorf("a record with no isolation reads as %+v, want a microVM", got)
	}
	if _, err := (&hull{bin: brokenBin(t)}).SandboxIsolation("brig-claude-code"); err == nil {
		t.Error("a hull that could not be asked gave an answer")
	}
}

// A process sandbox shares the host kernel, so a run that requires a microVM
// refuses it, naming the boundary and what chose it.
func TestRequireMicroVMRefusesAProcessSandbox(t *testing.T) {
	got := Isolation{Boundary: BoundaryProcess,
		Detail:  "hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel",
		Setting: "BRIG_ISOLATION=process"}
	err := RequireMicroVM(got)
	var refusal *IsolationError
	if !errors.As(err, &refusal) {
		t.Fatalf("a process boundary was not refused as an isolation: %v", err)
	}
	want := "--isolation microvm: this run would stand on process (hull, a host process under Seatbelt " +
		"(sandbox-exec): the process shares the host kernel), a process that shares the host kernel, and brig " +
		"will not boot a sandbox it cannot establish as a microVM. Change BRIG_ISOLATION=process to get one, " +
		"or drop --isolation microvm"
	if err.Error() != want {
		t.Errorf("the refusal reads\n%s\nwant\n%s", err, want)
	}
}
