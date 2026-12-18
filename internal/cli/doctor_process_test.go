package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/runtime"
)

// doctorRuntimeRow is the runtime row of brig doctor against a hull stub,
// with the stub's path read as <bin>, so two rows compare.
func doctorRuntimeRow(t *testing.T, stub string) string {
	t.Helper()
	healthyHost(t)
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", "")
	bin := filepath.Join(t.TempDir(), "hull")
	if err := os.WriteFile(bin, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := fakeProfile
	agent.RuntimeBin = bin
	return strings.ReplaceAll(findCheck(t, runDoctor(&agent, nil), "runtime").Finding, bin, "<bin>")
}

// The runtime row names what a hull's process sandbox does, from the keys
// its version report carries: the init and its idle mode, which hull reports
// together, and the proxy on macOS, each only when reported, and on Linux
// whether the host maps a user namespace.
func TestDoctorNamesTheProcessCapabilities(t *testing.T) {
	for name, tc := range map[string]struct {
		caps hullstub.Caps
		want string
	}{
		"init, idle and proxy": {hullstub.Caps{Init: true, Proxy: true},
			", process isolation available (init, idle, proxy)"},
		"init and idle": {hullstub.Caps{Init: true},
			", process isolation available (init, idle)"},
	} {
		t.Run(name, func(t *testing.T) {
			row := doctorRuntimeRow(t, hullstub.MacOSProcessWith("#!/bin/sh\necho hull version 0.0.0-test\n", tc.caps))
			if !strings.Contains(row, tc.want) {
				t.Errorf("the runtime row reports %q, want it to say %q", row, tc.want)
			}
			if strings.Contains(row, "user namespace") {
				t.Errorf("the macOS row names a user namespace: %q", row)
			}
		})
	}
	// A proxy key a hull reports without its init is not read, so it is not
	// named: hull's init holds the proxy member.
	row := doctorRuntimeRow(t, hullstub.MacOSProcessWith("#!/bin/sh\necho hull version 0.0.0-test\n",
		hullstub.Caps{Proxy: true}))
	if strings.Contains(row, "proxy") || strings.Contains(row, "available (") {
		t.Errorf("a proxy without the init is named: %q", row)
	}

	// Linux, where the user namespace is the host's to say. brig marks a
	// hull as the Linux one only on a Linux host, so the wording is read off
	// processCapsNote here.
	for _, tc := range []struct {
		caps runtime.ProcessCaps
		want string
	}{
		{runtime.ProcessCaps{Init: true, Userns: true}, " (init, idle, user namespaces)"},
		{runtime.ProcessCaps{Init: true}, " (init, idle, no user namespaces on this host)"},
		{runtime.ProcessCaps{Userns: true}, " (user namespaces)"},
		{runtime.ProcessCaps{Init: true, Proxy: true}, " (init, idle, no user namespaces on this host)"},
		{runtime.ProcessCaps{}, ""},
	} {
		if got := processCapsNote(true, tc.caps); got != tc.want {
			t.Errorf("Linux %+v reads %q, want %q", tc.caps, got, tc.want)
		}
	}
	if got := processCapsNote(false, runtime.ProcessCaps{Userns: true}); got != "" {
		t.Errorf("macOS names a user namespace: %q", got)
	}
}

// A hull whose report carries none of the keys, as every hull before them,
// gets the row it always had, word for word.
func TestDoctorKeepsItsWordsForAHullWithoutThem(t *testing.T) {
	const script = "#!/bin/sh\necho hull version 0.0.0-test\n"
	today := doctorRuntimeRow(t, hullstub.MacOSProcess(script))
	if !strings.Contains(today, ", process isolation available") ||
		strings.Contains(today, "process isolation available (") {
		t.Errorf("a hull without the keys reads %q", today)
	}
	if none := doctorRuntimeRow(t, hullstub.MacOSProcessWith(script, hullstub.Caps{})); none != today {
		t.Errorf("MacOSProcessWith with no caps reads %q, MacOSProcess %q", none, today)
	}
	if got := processCapsNote(true, runtime.ProcessCaps{}); got != "" {
		t.Errorf("a Linux hull without the keys reads %q", got)
	}
}
