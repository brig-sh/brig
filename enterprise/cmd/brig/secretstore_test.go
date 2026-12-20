// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// BRIG_SECRET_STORE moves brig login's token and the host record into the
// store it names, and that store's driver registers itself from its own
// package. This binary opens both, so it must link the driver; one that did
// not would refuse the setting with "built without that store".
func TestTheBinaryLinksTheRemoteSecretStore(t *testing.T) {
	const driver = "github.com/brig-sh/brig/internal/secret/remote/gcpsm"
	for _, goos := range []string{"darwin", "linux"} {
		cmd := exec.Command("go", "list", "-deps", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps (GOOS=%s): %v", goos, err)
		}
		if !slices.Contains(strings.Fields(string(out)), driver) {
			t.Errorf("GOOS=%s: brig does not link %s", goos, driver)
		}
	}
}
