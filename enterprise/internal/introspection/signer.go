// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

// ErrSigner is a descriptor whose signer brig does not accept for the
// bundle's repository.
var ErrSigner = newVerifyError("the descriptor names a signer this Brig does not accept for the bundle")

// signers pins, for each repository brig installs an introspection bundle
// from, the one cosign identity and issuer it accepts. The descriptor names
// the signer too, so a reader of it sees whose signature is checked, but a
// deployment cannot widen it: a descriptor whose signer is not exactly the
// pinned one is refused.
//
// The identity is the release workflow of the private bundle repository run
// for a release tag (v and a digit, then the rest of the tag), written as brig
// writes the boot assets' identity (verify.BootAssetsPolicy): anchored at both
// ends, with the dots escaped, so a certificate from a branch, a pull request
// or a look-alike workflow name does not pass.
var signers = map[string]Signer{
	"ghcr.io/nofireai/brig-introspection": {
		IdentityRegexp: `^https://github\.com/NOFireAI/brig-standalone-linux-priv/\.github/workflows/release\.yml@refs/tags/v[0-9][0-9A-Za-z.+_-]*$`,
		Issuer:         "https://token.actions.githubusercontent.com",
	},
}

// testSigners and keySignersAllowed are set only by testsigner_on.go, which
// the introspection_testsigner build tag compiles in for an end-to-end test
// against a local registry, and which refuses to start in a binary that
// carries a release version (buildinfo.Released). A build without the tag
// compiles neither in: testSigners is nil, so checkSigner refuses a
// descriptor that names a key signer, and CosignVerifier refuses key mode.
//
// testRegistries is the local registry a test build pulls from, plain HTTP;
// nil without the tag, so a release pulls from ghcr.io alone.
var (
	testSigners       map[string]Signer
	testRegistries    map[string]bool
	keySignersAllowed bool
)

// checkSigner checks that the bundle's repository is one brig installs from,
// and that the descriptor's signer is the one pinned for it.
func checkSigner(b Bundle) error {
	m := refPattern.FindStringSubmatch(b.Ref)
	if m == nil {
		return ErrSigner
	}
	repo := m[1] + "/" + m[2]
	pinned, ok := signers[repo]
	if !ok {
		pinned, ok = testSigners[repo]
	}
	if !ok || b.Signer != pinned {
		return ErrSigner
	}
	return nil
}
