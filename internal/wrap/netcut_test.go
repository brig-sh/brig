package wrap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// The record of a cut network goes with a sandbox that is gone and stays with
// one that is not: dropped early, the next boot would be open. The removal a
// run makes before each boot is Runtime.Remove alone, which drops none.
func TestRemoveDropsTheNetworkCutOnlyWithTheSandbox(t *testing.T) {
	for _, tc := range []struct {
		name string
		rt   runtime.Runtime
		kept bool
	}{
		{"removed", &removingRuntime{}, false},
		{"the sandbox stays", &failingRuntime{}, true},
		{"the remove failed and it is gone", &goneRuntime{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			c := mustLoad(t, Options{})
			bootHome(t, c)
			host, err := runtime.HostDir()
			if err != nil {
				t.Fatal(err)
			}
			record := filepath.Join(host, "netcut", c.VMName+".cut")
			if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(record, []byte("cut\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			c.Runtime = tc.rt
			_ = c.Remove()
			_, err = os.Stat(record)
			if kept := err == nil; kept != tc.kept {
				t.Errorf("record kept = %v, want %v", kept, tc.kept)
			}
		})
	}
}
