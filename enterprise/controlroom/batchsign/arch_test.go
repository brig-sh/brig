// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package batchsign

import (
	"os/exec"
	"strings"
	"testing"
)

// The warden links this package to sign its batches, so it may link only the
// standard library, the composite signature (enterprise/internal/compsig, and
// circl and golang.org/x/sys/cpu under it) and the batch grammar
// (enterprise/internal/hoststmt): never brig itself, a keychain, or a process
// runner.
func TestLinksOnlyTheSignature(t *testing.T) {
	const self = "github.com/brig-sh/brig/enterprise/controlroom/batchsign"
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", self).Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 {
		t.Fatalf("go list read nothing useful: %v", deps)
	}
	allowed := []string{
		self,
		"github.com/brig-sh/brig/enterprise/internal/compsig",
		"github.com/brig-sh/brig/enterprise/internal/hoststmt",
		"github.com/cloudflare/circl/",
		// circl reads the CPU's features through it to pick its assembly.
		"golang.org/x/sys/cpu",
	}
	for _, d := range deps {
		if first, _, _ := strings.Cut(d, "/"); !strings.Contains(first, ".") {
			continue
		}
		ok := false
		for _, a := range allowed {
			if d == a || (strings.HasSuffix(a, "/") && strings.HasPrefix(d, a)) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("batchsign links %s", d)
		}
	}
	direct, err := exec.Command("go", "list", "-f", `{{join .Imports " "}}`, self).Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(" "+string(direct)+" ", " os/exec ") {
		t.Error("batchsign imports os/exec")
	}
}
