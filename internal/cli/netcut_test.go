package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// rm --all removes without a wrap.Config, so it drops the record of a cut
// network itself, and keeps the one of a sandbox the runtime still holds.
func TestRemoveAllDropsTheNetworkCutOnlyWithTheSandbox(t *testing.T) {
	const stays, gone = "brig-faker", "brig-faker-refactor"
	rt := &stuckRuntime{removeRuntime: twoSandboxes(), holds: stays}
	removeHost(t, rt)
	swap(t, &revokeRoutes, func(string) error { return nil })
	host, err := runtime.HostDir()
	if err != nil {
		t.Fatal(err)
	}
	record := func(name string) string { return filepath.Join(host, "netcut", name+".cut") }
	if err := os.MkdirAll(filepath.Join(host, "netcut"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{stays, gone} {
		if err := os.WriteFile(record(name), []byte("cut\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := captureStdout(t, func() error { return run([]string{"rm", "--all", "-y"}) }); err != nil {
		t.Fatalf("brig rm --all: %v", err)
	}
	for name, want := range map[string]bool{stays: true, gone: false} {
		_, err := os.Stat(record(name))
		if kept := err == nil; kept != want {
			t.Errorf("the record of %s: kept %v, want %v", name, kept, want)
		}
	}
}
