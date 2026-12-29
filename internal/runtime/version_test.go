package runtime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A wrapper can leave a child holding stdout, whether it then wedges, so the
// deadline kills it, or exits. Version returns within its bound either way.
func TestVersionReturnsWhenAChildHoldsItsOutput(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	old := versionTimeout
	versionTimeout = 2 * time.Second
	t.Cleanup(func() { versionTimeout = old })

	for name, last := range map[string]string{"wedged": "wait\n", "exited": "echo hull 1.0.0\n"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			pidFile := filepath.Join(dir, "survivor")
			bin := filepath.Join(dir, "hull")
			script := "#!/bin/sh\nsleep 30 &\necho $! > '" + pidFile + "'\n" + last
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				blob, err := os.ReadFile(pidFile)
				if err != nil {
					t.Errorf("the stub never started the sleep that holds the pipe: %v", err)
					return
				}
				if pid, err := strconv.Atoi(strings.TrimSpace(string(blob))); err == nil {
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Kill()
					}
				}
			})

			start := time.Now()
			_, err := Version(bin)
			if took := time.Since(start); took > 10*time.Second {
				t.Fatalf("Version took %s, with a bound of %s", took, versionTimeout)
			}
			if err == nil {
				t.Fatal("a probe whose output never closed was read as an answer")
			}
		})
	}
}
