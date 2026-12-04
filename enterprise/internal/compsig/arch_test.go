// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package compsig

import (
	"os/exec"
	"strings"
	"testing"
)

// compsigtest holds a signer. Brig verifies leases and never signs one, so
// the signer stays out of the binary and only tests import it.
func TestBinaryLinksNoSigner(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/brig-sh/brig/enterprise/cmd/brig").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	pkgs := strings.Fields(string(out))
	if len(pkgs) < 50 {
		t.Fatalf("go list -deps named only %d packages", len(pkgs))
	}
	for _, p := range pkgs {
		if strings.HasSuffix(p, "/compsigtest") {
			t.Errorf("cmd/brig links %s", p)
		}
	}
}
