package wrap

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/verify"
)

// A run on hull on macOS whose BRIG_BOOT_ASSETS names a directory with a
// release's complete signed record, as the macOS introspection package's
// guest has. The boot bundle in the registry is not asked about.
func macRecordRun(t *testing.T, mode verify.Mode, kernel []byte, blob string) (*Config, *resolvingRuntime, string) {
	t.Helper()
	c, rr, log := bundleRecordRun(t, mode, runtimeBundleDir(t, kernel), blob)
	rr.kind = "hull"
	return c, rr, log
}

// The macOS introspection package keeps a release's signed record beside its
// telemetry guest, which the boot bundle does not list. On hull on macOS that
// record vouches for it, under warn and under require, and the boot bundle is
// not asked: checked against the boot bundle, every introspected run warned
// that nothing vouches for its kernel, and require refused it.
func TestASignedRecordVouchesOnAMacHull(t *testing.T) {
	for _, mode := range []verify.Mode{verify.Warn, verify.Require} {
		c, rr, log := macRecordRun(t, mode, publishedKernel, "ok")

		_ = c.EnsureRunning(creds.Set{})

		reachedRun(t, string(mode), rr)
		said := c.Err.(*bytes.Buffer).String()
		if !strings.Contains(said, "image and boot assets verified") {
			t.Errorf("%s: the summary does not name the boot assets:\n%s", mode, said)
		}
		if strings.Contains(said, "nothing vouches") || strings.Contains(said, "Linux runtime bundle") {
			t.Errorf("%s: the run said what is not so of a signed record on a Mac:\n%s", mode, said)
		}
		calls := cosignCalls(t, log)
		if strings.Contains(calls, "boot-assets") || !strings.Contains(calls, "verify-blob") {
			t.Errorf("%s: cosign did not check the record instead of the boot bundle:\n%s", mode, calls)
		}
	}
}

// The policy the record is checked against is RuntimePolicy, the same knob as
// on Linux: BRIG_VERIFY_RUNTIME_IDENTITY, which introspection sets to the
// package's signer.
func TestASignedRecordOnAMacHullIsCheckedAgainstTheRuntimePolicy(t *testing.T) {
	c, rr, log := macRecordRun(t, verify.Require, publishedKernel, "ok")
	c.RuntimePolicy = verify.Policy{Identity: `^https://github\.com/me/package/`, Issuer: "https://issuer.example"}
	_ = c.EnsureRunning(creds.Set{})
	reachedRun(t, "require", rr)
	calls := cosignCalls(t, log)
	if !strings.Contains(calls, `--certificate-identity-regexp ^https://github\.com/me/package/`) ||
		!strings.Contains(calls, "--certificate-oidc-issuer https://issuer.example") {
		t.Errorf("the record was not checked against RuntimePolicy:\n%s", calls)
	}
}

// A signature that does not verify refuses under warn as under require: the
// release chose these files, so there is no reading of a bad signature that
// boots them. The refusal does not send a Mac user to the Linux installer.
func TestASignedRecordWhoseSignatureFailsRefusesOnAMacHull(t *testing.T) {
	for _, mode := range []verify.Mode{verify.Warn, verify.Require} {
		c, rr, _ := macRecordRun(t, mode, publishedKernel, "bad")

		err := c.EnsureRunning(creds.Set{})

		refused(t, string(mode), err, rr)
		msg := err.Error()
		if !strings.Contains(msg, "did not verify") || !strings.Contains(msg, "none of the expected identities") {
			t.Errorf("%s: the refusal does not give cosign's reason: %v", mode, err)
		}
		if strings.Contains(msg, "install.sh") || strings.Contains(msg, "Linux runtime bundle") {
			t.Errorf("%s: the refusal names the Linux runtime bundle on a Mac: %v", mode, err)
		}
	}
}

// A kernel the record does not list refuses in every mode but off, and says
// which file.
func TestAKernelASignedRecordDoesNotListRefusesOnAMacHull(t *testing.T) {
	for _, mode := range []verify.Mode{verify.Warn, verify.Require} {
		c, rr, _ := macRecordRun(t, mode, modifiedKernel, "ok")

		err := c.EnsureRunning(creds.Set{})

		refused(t, string(mode), err, rr)
		if !strings.Contains(err.Error(), "bzImage is sha256:"+hexDigest(modifiedKernel)) {
			t.Errorf("%s: the refusal does not name the file and its digest: %v", mode, err)
		}
	}
}

// A record brig cannot check, Sigstore out of reach, is "cannot check": said
// under warn, in words about the directory and not the Linux bundle, and a
// refusal under require.
func TestASignedRecordBrigCannotCheckOnAMacHullWarnsOrRefuses(t *testing.T) {
	c, rr, _ := macRecordRun(t, verify.Warn, publishedKernel, "offline")
	_ = c.EnsureRunning(creds.Set{})
	reachedRun(t, "warn", rr)
	said := c.Err.(*bytes.Buffer).String()
	if !strings.Contains(said, "cannot check the kernel and initrd in") ||
		!strings.Contains(said, "could not reach Sigstore") || strings.Contains(said, "Linux runtime bundle") {
		t.Errorf("warn did not say what it could not check and why:\n%s", said)
	}
	if strings.Contains(said, "boot assets verified") {
		t.Errorf("the summary claimed the boot assets verified:\n%s", said)
	}

	c, rr, _ = macRecordRun(t, verify.Require, publishedKernel, "offline")
	err := c.EnsureRunning(creds.Set{})
	refused(t, "require", err, rr)
	if !strings.Contains(err.Error(), "BRIG_VERIFY=require") {
		t.Errorf("the refusal does not name the setting: %v", err)
	}
}

// A record with one of its release files missing is not a signed record on
// a Mac. It is somebody's build, as a SHA256SUMS alone is, and gets the boot
// bundle's check; a record whose signature is missing does not get to say
// "cannot check" instead of being compared with the boot bundle.
func TestAnIncompleteRecordOnAMacHullGetsTheBootBundlesCheck(t *testing.T) {
	for _, missing := range []string{"checksums.txt", "checksums.txt.sig", "checksums.txt.pem"} {
		assets := runtimeBundleDir(t, publishedKernel)
		if err := os.Remove(filepath.Join(filepath.Dir(assets.Kernel), missing)); err != nil {
			t.Fatal(err)
		}
		c, rr, log := bundleRecordRun(t, verify.Require, assets, "ok")
		rr.kind = "hull"
		registryServes(t, published())

		err := c.EnsureRunning(creds.Set{})

		refused(t, "without "+missing, err, rr)
		if !strings.Contains(err.Error(), "ghcr.io/brig-sh/boot-assets") || strings.Contains(err.Error(), "signed record") {
			t.Errorf("without %s: the refusal is not the boot bundle's: %v", missing, err)
		}
		if calls := cosignCalls(t, log); strings.Contains(calls, "verify-blob") || !strings.Contains(calls, "boot-assets") {
			t.Errorf("without %s: the boot bundle's signature was not checked:\n%s", missing, calls)
		}
	}
}
