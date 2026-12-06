// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build !introspection_testsigner

package introspection

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// A build without the test tag, as every release is, pins no key signer: a
// descriptor that names one is refused for any repository, and cosign is never
// run in key mode.
func TestTheReleaseBuildAcceptsNoKeySigner(t *testing.T) {
	if testSigners != nil || testRegistries != nil || keySignersAllowed {
		t.Fatal("a build without introspection_testsigner pins a test signer")
	}
	digest := "@sha256:" + strings.Repeat("a", 64)
	for _, ref := range []string{"127.0.0.1:5050/nofireai/brig-introspection" + digest, "ghcr.io/nofireai/brig-introspection" + digest} {
		b := Bundle{Ref: ref, Signer: Signer{Key: "dGVzdA=="}}
		if err := checkSigner(b); !errors.Is(err, ErrSigner) {
			t.Fatalf("%s: a key signer was accepted: %v", ref, err)
		}
	}
	v := CosignVerifier{Bin: "cosign", Run: func(*exec.Cmd) ([]byte, error) {
		t.Fatal("cosign ran in key mode")
		return nil, nil
	}}
	if err := v.VerifyImage(context.Background(), "x", Signer{Key: "dGVzdA=="}, Credential{}); !errors.Is(err, ErrSigner) {
		t.Fatalf("key mode: %v", err)
	}
}
