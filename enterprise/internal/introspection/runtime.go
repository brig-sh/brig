// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/brig-sh/brig/internal/verify"
)

// On a Mac there is one brig. Once Enable has installed the macOS package for
// a deployment, every run of that deployment boots on the package's hull with
// introspection on: brig points its runtime at <prefix>/libexec/hull and its
// boot assets at the package's telemetry guest, and hands hull the
// HULL_INTROSPECT settings, so hull starts the sidecar against hvi-telemetry
// and writes the capture where the warden reads it. hull keeps its default
// store, so the sandboxes from before stay listed and the warden reads the
// same instance records. Disable removes the record, and runs go back to the
// stock runtime.
//
// The record is a file in brig's state directory, not a field of the host
// record, so a run decides without reading the keychain. It names no key.

// runtimeRecordName is the record of the package runs boot on, relative to the
// state directory.
const runtimeRecordName = "host/introspection-runtime.json"

// RuntimeRecord is what Enable records for runs on a Mac.
type RuntimeRecord struct {
	// Deployment is the deployment whose runs are introspected: the
	// deployment of the host record Enable ran for.
	Deployment string `json:"deployment"`
	Platform   string `json:"platform"`
	// Prefix is where the package is installed.
	Prefix  string `json:"prefix"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
	// SignerIdentity and SignerIssuer are the keyless signer of the package,
	// from the descriptor Enable installed: the identity regexp and issuer of
	// bsl-priv's release workflow. The package's record of its guest is
	// signed by the same workflow, so a run checks it against them. Empty
	// for a record from before Enable kept them, and for a key signer.
	SignerIdentity string `json:"signer_identity_regexp,omitempty"`
	SignerIssuer   string `json:"signer_issuer,omitempty"`
}

// The package files a run uses, relative to the prefix.
const (
	pkgHull         = "libexec/hull"
	pkgSidecar      = "libexec/sidecar"
	pkgKernel       = "data/kernel/vmlinux"
	pkgBootAssets   = "data/boot"
	pkgIntrospectTo = "state/introspect"
)

// writeRuntimeRecord records r under the state directory, 0600.
func writeRuntimeRecord(stateRoot *os.Root, r RuntimeRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFile(stateRoot, runtimeRecordName, b, 0o600)
}

// removeRuntimeRecord removes the record when it is for deployment.
func removeRuntimeRecord(stateRoot *os.Root, deployment string) error {
	r, ok := readRuntimeRecord(stateRoot)
	if !ok || r.Deployment != deployment {
		return nil
	}
	return removeFile(stateRoot, runtimeRecordName)
}

// readRuntimeRecord reads the record, or ok false when there is none or it is
// not a regular file holding one.
func readRuntimeRecord(stateRoot *os.Root) (RuntimeRecord, bool) {
	b, err := readSmall(stateRoot, runtimeRecordName)
	if err != nil {
		return RuntimeRecord{}, false
	}
	var r RuntimeRecord
	if json.Unmarshal(b, &r) != nil || r.Deployment == "" || r.Prefix == "" {
		return RuntimeRecord{}, false
	}
	return r, true
}

// ReadRuntimeRecord reads the record in stateDir, for brig host introspection
// status.
func ReadRuntimeRecord(stateDir string) (RuntimeRecord, bool) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return RuntimeRecord{}, false
	}
	defer root.Close()
	return readRuntimeRecord(root)
}

// Activation is what a run does about introspection.
type Activation struct {
	// Env are the KEY=value settings that make the run introspected; nil
	// when it is not.
	Env []string
	// Runtime is the hull an introspected run boots on.
	Runtime string
	// Notice is one line saying why a run that would be introspected is not,
	// or "" when there is nothing to say: introspection is not on for the
	// run's deployment, or the run is introspected.
	Notice string
}

// ErrPackageBroken is a recorded package whose files a run needs are not there.
var ErrPackageBroken = errors.New("the introspection package is not all there")

// Activate decides whether a run of deployment on platform is introspected,
// from the record in stateDir and the run's environment.
//
// Only darwin/arm64 is decided here; on Linux the bundle's own runtime is the
// one runs use, and nothing changes. With no record, or a record for another
// deployment, the run is not introspected and nothing is said.
//
// A setting the person made beats the package: BRIG_RUNTIME other than hull,
// BRIG_RUNTIME_BIN, BRIG_BOOT_ASSETS or HULL_BOOT_ASSETS naming anything but
// the package's, a hypervisor other than hvi, BRIG_VERIFY=require for a
// package with no signed record of its guest, or, for one with it,
// BRIG_VERIFY_RUNTIME_IDENTITY or _ISSUER other than the package's signer.
// The run then goes their way, and the notice says it is not introspected and
// which setting is why. The settings the core reads per agent are read the
// way it reads them, BRIG_<AGENT>_<KEY> before BRIG_<KEY>, for each of
// agents, the words after the verb that may name the agent.
//
// The package's guest is the telemetry kernel, which brig's published boot
// assets do not list. A package from rc13 on keeps a complete signed record
// of it in data/boot (MacInstaller.keepBootRecord), and the core checks a
// named boot directory with one against that record on every run, with the
// identity in BRIG_VERIFY_RUNTIME_IDENTITY and _ISSUER. Activate sets both to
// the package's signer, which Enable recorded from the descriptor, so the
// run's guest is verified and require boots it. A package without the record
// is checked against the published boot assets, so warn says on every run
// that nothing vouches for its kernel, and require would refuse every run:
// for that package require stays an override.
// hull keeps its default store, ~/.hull/store, which is the one the warden
// reads: brig passes no --store-dir and hull reads no variable for it, so
// only a wrapper in BRIG_RUNTIME_BIN could move it, and that is one of the
// settings above.
//
// A package whose files are not there, as after an uninstall by hand, or
// whose boot record no longer binds to its release, does not stop the run: it runs on the stock runtime, and the notice says it is
// not introspected and how to put the package back. Refusing would stop every
// run on the host over a broken install, and the run is still bound by its
// lease and policies; it is only not watched, and it says so every time.
func Activate(stateDir, deployment, platform string, getenv func(string) string, agents ...string) Activation {
	if platform != PlatformDarwinARM64 {
		return Activation{}
	}
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return Activation{}
	}
	defer root.Close()
	r, ok := readRuntimeRecord(root)
	if !ok || r.Deployment != deployment {
		return Activation{}
	}
	at := func(rel string) string { return filepath.Join(r.Prefix, filepath.FromSlash(rel)) }
	hull, boot := at(pkgHull), at(pkgBootAssets)
	// The core reads the record itself before the boot and checks it, and
	// that check is the one that decides. CheckPackage below makes sure only
	// that the record still binds, which is cheap; Enable records the signer
	// only when the installer kept the record.
	hasRecord := verify.HasSignedRecord(boot)
	signed := hasRecord && r.SignerIdentity != "" && r.SignerIssuer != ""
	if why := userOverride(getenv, agents, hull, boot, signed, r); why != "" {
		return Activation{Notice: "brig: this run is not introspected: " + why +
			". Unset it to have the run introspected for " + deployment}
	}
	err = CheckPackage(r.Prefix)
	if err == nil && hasRecord && !signed {
		// A record with no signer recorded would be checked against the Linux
		// bundle's workflow, which did not sign it, and refused in every
		// mode. Enable records the signer of a record it finds kept.
		err = fmt.Errorf("%w: the boot record in %s has no signer recorded for it", ErrPackageBroken, boot)
	}
	if err != nil {
		return Activation{Notice: "brig: this run is not introspected and boots on the stock runtime: " +
			err.Error() + ". brig host introspection enable installs it again"}
	}
	env := []string{
		"BRIG_RUNTIME=hull",
		"BRIG_RUNTIME_BIN=" + hull,
		// brig boots a directory named here as the kernel and initrd it names,
		// rather than its own boot bundle. The package's guest is the
		// telemetry kernel and the initrd that starts the in-guest producer.
		"BRIG_BOOT_ASSETS=" + boot,
		"HULL_BOOT_ASSETS=" + boot,
		"HULL_INTROSPECT=1",
		"HULL_INTROSPECT_KERNEL=" + at(pkgKernel),
		"HULL_INTROSPECT_SIDECAR=" + at(pkgSidecar),
		"HULL_INTROSPECT_DIR=" + at(pkgIntrospectTo),
	}
	if signed {
		env = append(env,
			"BRIG_VERIFY_RUNTIME_IDENTITY="+r.SignerIdentity,
			"BRIG_VERIFY_RUNTIME_ISSUER="+r.SignerIssuer,
		)
	}
	return Activation{Runtime: hull, Env: env}
}

// userOverride names the setting of the person's that keeps a run off the
// package, or "". signed says the package keeps a signed record of its guest
// that r's signer can check.
func userOverride(getenv func(string) string, agents []string, hull, boot string, signed bool, r RuntimeRecord) string {
	if v := getenv("BRIG_RUNTIME"); v != "" && v != "hull" {
		return "BRIG_RUNTIME is " + v + ", and introspection runs on hull"
	}
	if v := getenv("BRIG_RUNTIME_BIN"); v != "" && v != hull {
		return "BRIG_RUNTIME_BIN is " + v + ", and introspection runs on " + hull
	}
	if n, v := agentSetting(getenv, agents, "HYPERVISOR"); v != "" && v != "hvi" {
		return n + " is " + v + ", and hull introspects on hvi only"
	}
	if n, v := agentSetting(getenv, agents, "VERIFY"); v != "" && isRequire(v) && !signed {
		return n + " is " + strings.TrimSpace(v) + ", which checks the guest against brig's published boot assets, " +
			"and an introspected run boots the package's telemetry kernel, which this package keeps no signed record of"
	}
	if signed {
		// The core reads both per agent, and the person's value wins over the
		// one Activate sets, so the run would check the package's record
		// against a signer the package does not have and refuse.
		for _, s := range []struct{ key, want string }{
			{"VERIFY_RUNTIME_IDENTITY", r.SignerIdentity},
			{"VERIFY_RUNTIME_ISSUER", r.SignerIssuer},
		} {
			if n, v := agentSetting(getenv, agents, s.key); v != "" && v != s.want {
				return n + " is " + v + ", and an introspected run checks the package's guest against the package's own signer"
			}
		}
	}
	for _, k := range []string{"BRIG_BOOT_ASSETS", "HULL_BOOT_ASSETS"} {
		if v := getenv(k); v != "" && v != boot {
			return k + " is " + v + ", and introspection boots the guest in " + boot
		}
	}
	return ""
}

// isRequire reports whether v is a spelling of verify.Require, read as the
// core reads BRIG_VERIFY, so require and strict are both caught.
func isRequire(v string) bool {
	m, err := verify.ParseModeStrict(v)
	return err == nil && m == verify.Require
}

// agentSetting returns the name and value of the setting key a run of one of
// agents reads, with the precedence of wrap.Env: BRIG_<AGENT>_<KEY> for the
// first agent that has one, then BRIG_<KEY>. An empty value is no setting.
func agentSetting(getenv func(string) string, agents []string, key string) (name, value string) {
	for _, a := range agents {
		n := "BRIG_" + strings.ToUpper(strings.ReplaceAll(a, "-", "_")) + "_" + key
		if v := getenv(n); v != "" {
			return n, v
		}
	}
	return "BRIG_" + key, getenv("BRIG_" + key)
}

// CheckPackage reports what of the package at prefix a run needs is missing:
// its marker, an executable hull and sidecar, the guest kernel the sidecar
// reads, the boot assets and the capture directory. A link in place of any
// of them counts as missing.
//
// A complete signed record beside the guest must still bind: the release's
// checksums.txt must list the SHA256SUMS beside it. The core refuses a
// record that does not bind in every mode but off, so a package reinstalled
// by hand over a kept checksums.txt would stop every run on the host, the
// outage the stock-runtime fallback exists to prevent. Only the two small
// files are read, since every verb asks: the guest's kernel and initrd are
// not hashed here. The core hashes them before each boot, and refuses one
// that differs, which is a change to the files and not a stale record.
func CheckPackage(prefix string) error {
	if err := checkMacPrefix(prefix); err != nil {
		return err
	}
	root, err := os.OpenRoot(prefix)
	if err != nil {
		return fmt.Errorf("%w: no package at %s", ErrPackageBroken, prefix)
	}
	defer root.Close()
	for _, c := range []struct {
		rel  string
		kind fs.FileMode // 0 a file, fs.ModeDir a directory
		exec bool
	}{
		{macMarker, 0, false},
		{pkgHull, 0, true},
		{pkgSidecar, 0, true},
		{pkgKernel, 0, false},
		{pkgBootAssets, fs.ModeDir, false},
		{pkgIntrospectTo, fs.ModeDir, false},
	} {
		fi, err := root.Lstat(c.rel)
		switch {
		case err != nil:
			return fmt.Errorf("%w: %s is not there", ErrPackageBroken, path.Join(prefix, c.rel))
		case c.kind == fs.ModeDir && !fi.IsDir():
			return fmt.Errorf("%w: %s is not a directory", ErrPackageBroken, path.Join(prefix, c.rel))
		case c.kind == 0 && !fi.Mode().IsRegular():
			return fmt.Errorf("%w: %s is not a regular file", ErrPackageBroken, path.Join(prefix, c.rel))
		case c.exec && fi.Mode().Perm()&0o100 == 0:
			return fmt.Errorf("%w: %s is not executable", ErrPackageBroken, path.Join(prefix, c.rel))
		}
	}
	boot := filepath.Join(prefix, filepath.FromSlash(pkgBootAssets))
	if verify.HasSignedRecord(boot) {
		if _, err := verify.ReadBundleRecord(boot); err != nil {
			return fmt.Errorf("%w: its boot record in %s does not match its release: %v", ErrPackageBroken, boot, err)
		}
	}
	return nil
}
