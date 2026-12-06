// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build introspection_testsigner

package introspection

import (
	"errors"
	"strings"
	"testing"
)

// Under the test tag the test key is pinned for the local registry's
// repository only: the same key for the canonical repository, and another key
// for the local one, are refused.
func TestTheTestSignerIsPinnedForItsRepositoryOnly(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	ok := Bundle{Ref: testSignerRepo + digest, Signer: Signer{Key: testSignerKey}}
	if c := credentialFor(ok); !c.PlainHTTP {
		t.Fatalf("the test registry pull is not plain HTTP: %+v", c)
	}
	if !pullHostAllowed(testSignerRegistry) || pullHostAllowed("127.0.0.1:5051") {
		t.Fatal("the test build admits a registry other than its own")
	}
	if err := checkSigner(ok); err != nil {
		t.Fatalf("the pinned test key was refused: %v", err)
	}
	for name, b := range map[string]Bundle{
		"the test key for ghcr": {Ref: "ghcr.io/nofireai/brig-introspection" + digest, Signer: Signer{Key: testSignerKey}},
		"another key":           {Ref: testSignerRepo + digest, Signer: Signer{Key: "b3RoZXI="}},
	} {
		if err := checkSigner(b); !errors.Is(err, ErrSigner) {
			t.Fatalf("%s: accepted (%v)", name, err)
		}
	}
}
