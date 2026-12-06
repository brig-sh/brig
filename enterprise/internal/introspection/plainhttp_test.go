// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// oras pulls over plain HTTP only when the credential says so, and a build
// without the test tag never says so: not for ghcr.io, and not for the local
// registry a test build accepts, whose reference it refuses anyway.
func TestPlainHTTPOnlyForTheTestRegistry(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for _, ref := range []string{"ghcr.io/nofireai/brig-introspection" + digest, "127.0.0.1:5050/nofireai/brig-introspection" + digest} {
		if c := credentialFor(Bundle{Ref: ref, Pull: Pull{Token: "t"}}); c.PlainHTTP != testRegistries["127.0.0.1:5050"] && strings.HasPrefix(ref, "127.") {
			t.Fatalf("%s: plain %v", ref, c.PlainHTTP)
		} else if strings.HasPrefix(ref, "ghcr.io") && c.PlainHTTP {
			t.Fatalf("a ghcr.io pull is plain: %+v", c)
		}
	}

	var args []string
	run := func(c *exec.Cmd) ([]byte, error) { args = c.Args; return nil, nil }
	if err := (ORASPuller{Bin: "oras", Run: run}).Pull(context.Background(), "r", Credential{}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(args, "--plain-http") {
		t.Fatalf("plain http without being asked: %v", args)
	}
	if err := (ORASPuller{Bin: "oras", Run: run}).Pull(context.Background(), "r", Credential{PlainHTTP: true}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--plain-http") {
		t.Fatalf("no --plain-http: %v", args)
	}
}
