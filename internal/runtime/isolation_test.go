package runtime

import (
	"errors"
	"strings"
	"testing"
)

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
		{"a container", Isolation{Boundary: BoundaryContainer, Detail: "containerd, runc"}, true},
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
	iso := Isolation{Boundary: BoundaryUnknown,
		Detail:  "io.containerd.kata.v2 shim; brig cannot tell whether that shim boots a kernel of its own",
		Setting: "BRIG_RUNTIME_BIN"}

	msg := RequireMicroVM(iso).Error()
	for _, want := range []string{
		"--isolation microvm",
		"io.containerd.kata.v2",
		"cannot tell whether that shim boots a kernel of its own",
		"Change BRIG_RUNTIME_BIN",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q:\n%s", want, msg)
		}
	}

	// The refusal is built from the row alone, whatever driver read it: a
	// row no adapter produced is refused with its own boundary, detail and
	// setting.
	t.Run("a row with no driver", func(t *testing.T) {
		row := Isolation{Boundary: BoundaryContainer, Detail: "a runtime brig made up, shared kernel",
			Setting: "BRIG_MADE_UP_SETTING"}
		err := RequireMicroVM(row)
		if err == nil {
			t.Fatal("a container row was not refused")
		}
		for _, want := range []string{"--isolation microvm", row.Line(), "Change BRIG_MADE_UP_SETTING"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the refusal does not say %q:\n%s", want, err)
			}
		}
	})
}

// With no setting to name the refusal says nothing about one, rather than
// sending the reader after a variable nobody set.
func TestIsolationRefusalNamesNoSettingWhenThereIsNone(t *testing.T) {
	msg := RequireMicroVM(Isolation{Boundary: BoundaryUnknown, Detail: "no runtime"}).Error()
	if strings.Contains(msg, "Change") {
		t.Errorf("the refusal names a setting it has none for:\n%s", msg)
	}
}

// hull has no shim to read, and says nothing about a sandbox: every sandbox it
// runs is a microVM, so the caller keeps what a boot would be.
func TestHullDoesNotReadASandboxIsolation(t *testing.T) {
	var rt Runtime = &hull{bin: "hull"}
	if _, ok := rt.(SandboxIsolator); ok {
		t.Error("hull claims to read what a sandbox stands on, which it has no shim to do")
	}
}
