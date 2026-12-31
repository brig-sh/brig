package runtime

import (
	"strings"
	"testing"
)

// hull reads no BRIG_CONTAINERD_RUNTIME and boots on urunc whatever it names,
// so a value that names another shim is refused, on either platform, rather than
// boot a run the reader did not set up. Empty is unset, and is not refused, and
// neither is urunc's shim, which is what the run boots on.
func TestHullSaysItDoesNotReadTheContainerdRuntime(t *testing.T) {
	for _, v := range []string{"", uruncShim} {
		t.Setenv("BRIG_CONTAINERD_RUNTIME", v)
		if err := RemovedSettings(); err != nil {
			t.Errorf("BRIG_CONTAINERD_RUNTIME=%q: %v", v, err)
		}
	}
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "io.containerd.runc.v2")
	err := RemovedSettings()
	if err == nil {
		t.Fatal("BRIG_CONTAINERD_RUNTIME=io.containerd.runc.v2 was not refused")
	}
	for _, want := range []string{"BRIG_CONTAINERD_RUNTIME", "removed", uruncShim, "Unset it"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not say %q", err, want)
		}
	}
}
