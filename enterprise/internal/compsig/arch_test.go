// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// compsigtest holds the lease signer. compsig itself signs host batch
// statements, but a lease is the deployment's and Brig never signs one, so the
// lease signer stays out of the binary and only tests import it. Both release
// targets are listed, so a file built only for one of them cannot slip the
// signer in while CI runs on the other.
func TestBinaryLinksNoSigner(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		cmd := exec.Command("go", "list", "-deps", "github.com/brig-sh/brig/enterprise/cmd/brig")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps (GOOS=%s): %v", goos, err)
		}
		pkgs := strings.Fields(string(out))
		if len(pkgs) < 50 {
			t.Fatalf("go list -deps (GOOS=%s) named only %d packages", goos, len(pkgs))
		}
		for _, p := range pkgs {
			if strings.HasSuffix(p, "/compsigtest") {
				t.Errorf("cmd/brig (GOOS=%s) links %s", goos, p)
			}
		}
	}
}
