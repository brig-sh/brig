// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build introspection_testsigner

package introspection

import "github.com/brig-sh/brig/internal/buildinfo"

// TEST ONLY. This file pins a cosign key pair made for the introspection
// end-to-end test, for a bundle in a local registry, because a keyless
// signature needs the bundle repository's release workflow. It is compiled in
// only with -tags introspection_testsigner, which no release build passes
// (.goreleaser.yaml, Makefile), and it refuses to start in a binary that
// carries a release version stamp, so a release cannot accept this key even
// if the tag were added by mistake.
const (
	testSignerRegistry = "127.0.0.1:5050"
	testSignerRepo     = testSignerRegistry + "/nofireai/brig-introspection"
	// testSignerKey is base64 of the test key's PEM public key.
	testSignerKey = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFVVVUbHl4RzZ3cGJUM3FXbEZCNi8xUzExOU0zaApCZk02UkJib0ZrOEtLUmpFNzFJRGhOdEM2ZWx4djRlWEJKdVpRL2kzUmY1TThGdG56YVE4UWJQaUVBPT0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg=="
)

func init() {
	if buildinfo.Released() {
		panic("brig: this build carries the introspection test signer and a release version; it must not run")
	}
	testSigners = map[string]Signer{testSignerRepo: {Key: testSignerKey}}
	testRegistries = map[string]bool{testSignerRegistry: true}
	keySignersAllowed = true
}
