package runtime

import (
	"strings"
	"testing"
)

// hull reads no BRIG_CONTAINERD_RUNTIME and boots on urunc whatever it names,
// so a value that is set is refused, on either platform, rather than boot a
// run the reader did not set up. Empty is unset, and is not refused.
func TestHullSaysItDoesNotReadTheContainerdRuntime(t *testing.T) {
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
	if err := RemovedSettings(); err != nil {
		t.Errorf("nothing set: %v", err)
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
