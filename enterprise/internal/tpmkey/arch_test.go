// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package tpmkey

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func goListDeps(t *testing.T, goos string, pkgs ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-deps"}, pkgs...)...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps (GOOS=%s): %v", goos, err)
	}
	return strings.Fields(string(out))
}

// The TPM code is Linux only. The macOS binary, and this package built for
// macOS, link none of it. The Linux build of this package is listed too, so
// the check cannot pass because the TPM code has moved under another name.
func TestMacOSLinksNoTPMCode(t *testing.T) {
	const self = "github.com/brig-sh/brig/enterprise/internal/tpmkey"
	const tpm = "github.com/google/go-tpm/"
	deps := goListDeps(t, "darwin", "github.com/brig-sh/brig/enterprise/cmd/brig", self)
	if len(deps) < 50 || !slices.Contains(deps, self) {
		t.Fatalf("go list -deps (GOOS=darwin) named only %d packages", len(deps))
	}
	for _, p := range deps {
		if strings.HasPrefix(p, tpm) {
			t.Errorf("the macOS build links %s", p)
		}
	}
	if !slices.Contains(goListDeps(t, "linux", self), tpm+"tpm2") {
		t.Error("the Linux build of tpmkey does not link go-tpm, so the check above proves nothing")
	}
}

// Custody hardware is a claim about where the key is. Only the signer over a
// TPM key makes it, so outside tests only the file that defines the grade and
// the file of that signer may name it.
func TestOnlyTheTPMSignerReportsHardware(t *testing.T) {
	allowed := []string{"internal/hoststmt/signer.go", "internal/tpmkey/signer.go"}
	var found []string
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(src), "CustodyHardware") || strings.Contains(string(src), `"hardware"`) {
			rel, _ := filepath.Rel(root, path)
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		if !slices.Contains(allowed, f) {
			t.Errorf("%s names the hardware custody grade", f)
		}
	}
	for _, a := range allowed {
		if !slices.Contains(found, a) {
			t.Errorf("the walk did not find %s, so it proves nothing", a)
		}
	}
}
