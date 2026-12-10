// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/brig-sh/brig/internal/verify"
)

// The macOS introspection package (darwin/arm64) installs under a prefix of
// its own. It carries no brig: the brig that installed it boots its runs on
// the package's hull (runtime.go). Its install-macos.sh runs from inside the
// unpacked package, so Brig unpacks the checked tarball first. Under the
// prefix:
//
//	libexec/hull, hvi, sidecar     the introspecting runtime
//	libexec/warden                 the warden, and brig-warden-start
//	data/boot, data/kernel         the telemetry guest, and the vmlinux the
//	                               sidecar reads
//	state/introspect               the captures and hold sockets
//	bin/brig-introspection-warden  start, stop, restart of the warden's agent
//	state/warden/control-room.env  the warden's Control Room settings
//	.brig-introspection            the marker of an install
//
// The warden is the launchd agent macWardenLabel. Its launcher reads
// state/warden/control-room.env as systemd's EnvironmentFile= would, so Brig
// writes the same settings there that it writes for brig-warden on Linux,
// with AgentDir set to <prefix>/state.
const (
	macPrefixName   = ".brig-introspection"
	macMarker       = ".brig-introspection"
	macWardenCtl    = "bin/brig-introspection-warden"
	macWardenLabel  = "sh.brig.introspection.warden"
	macLaunchAgents = "Library/LaunchAgents"
)

// ErrInstallerMismatch is a package whose own install-macos.sh is not the
// installer the descriptor named and Brig checked.
var ErrInstallerMismatch = errors.New("the package's install-macos.sh is not the installer Brig checked")

// ErrBadPrefix is an install prefix the package cannot take or Brig cannot
// name in the warden's settings.
var ErrBadPrefix = errors.New("the introspection prefix is not usable")

// DefaultMacPrefix is where Brig installs the macOS package: the package's own
// default, ~/.brig-introspection.
//
// Not under brig's state directory: install-macos.sh refuses a prefix inside
// ~/.brig, so that an install or an --uninstall can never touch the state of
// the brig beside it. Brig passes the prefix with --prefix all the same, so
// the installer and the warden settings Brig writes name the same directory
// whatever the environment says.
func DefaultMacPrefix() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	p := filepath.Join(home, macPrefixName)
	if err := checkMacPrefix(p); err != nil {
		return "", err
	}
	return p, nil
}

// checkMacPrefix refuses a prefix that is not absolute and clean, or that
// holds a space, which install-macos.sh refuses because the warden's flags
// are split on spaces, or a character the warden's env file cannot carry.
func checkMacPrefix(p string) error {
	switch {
	case !filepath.IsAbs(p) || filepath.Clean(p) != p:
		return fmt.Errorf("%w: %q is not an absolute, clean path", ErrBadPrefix, p)
	case strings.ContainsFunc(p, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsGraphic(r) }):
		return fmt.Errorf("%w: %q has a space in it, and the package's warden splits its flags on spaces", ErrBadPrefix, p)
	case strings.ContainsAny(p, "\"'\\$`"):
		return fmt.Errorf("%w: %q holds a character the warden's env file cannot carry", ErrBadPrefix, p)
	}
	return nil
}

// MacAgentDir is the state tree the warden's Control Room settings go under,
// for a package at prefix.
func MacAgentDir(prefix string) string { return filepath.Join(prefix, "state") }

// MacInstaller runs the macOS package's install-macos.sh. It unpacks the
// checked tarball into a fresh private directory, refuses a package whose
// install-macos.sh is not byte for byte the installer Brig checked against the
// descriptor, and runs that script under bash from inside the package with
// --prefix. The environment is an allowlist, as for ScriptInstaller.
//
// It passes no --report-only: the Linux installer has no such knob and its
// warden enforces, and the macOS warden does the same by default. Nor does it
// pass the publisher identity: install-macos.sh checks the package against its
// own manifest and runs no cosign; Brig checked the signature before this.
type MacInstaller struct {
	// Prefix is where the package installs; DefaultMacPrefix in a real run.
	Prefix string
	// TempDir is where the package is unpacked; "" is os.TempDir.
	TempDir string
	// Run runs the command; the default is (*exec.Cmd).Run. Tests replace it.
	// The unpacked package is removed when Install returns, so Run must not
	// keep a path into it.
	Run func(*exec.Cmd) error
	// Environ is the environment the allowlist reads; the default is
	// os.Environ.
	Environ func() []string
	// Cosign is the cosign that checks the package's boot record; "" is
	// BRIG_COSIGN_BIN, else cosign on PATH, as for CosignVerifier.
	Cosign string
}

// macInstallerEnv are the variables of the caller's environment
// install-macos.sh gets. It sets XDG_* of its own for what it installs.
var macInstallerEnv = []string{"HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TMPDIR"}

// Command is the command Install runs for the package unpacked at pkg.
func (m MacInstaller) Command(ctx context.Context, pkg string) *exec.Cmd {
	environ := m.Environ
	if environ == nil {
		environ = os.Environ
	}
	cmd := exec.CommandContext(ctx, "bash", filepath.Join(pkg, macInstallerName), "--prefix", m.Prefix)
	cmd.Dir = pkg
	cmd.Env = allowEnv(environ(), macInstallerEnv)
	cmd.Stdin = nil
	return cmd
}

// Install implements Installer.
func (m MacInstaller) Install(ctx context.Context, req InstallRequest) error {
	if err := checkMacPrefix(m.Prefix); err != nil {
		return err
	}
	want, err := readRegular(req.Script, maxInstallerSize)
	if err != nil {
		return fmt.Errorf("cannot read the checked installer: %w", err)
	}
	dir, err := os.MkdirTemp(m.TempDir, "brig-introspection-pkg-")
	if err != nil {
		return err
	}
	defer func() {
		// install-macos.sh copies what it installs out of the package, so
		// nothing under the prefix points back here.
		_ = os.RemoveAll(dir)
	}()
	top, err := unpackPackage(req.Bundle, dir)
	if err != nil {
		return fmt.Errorf("cannot unpack the introspection package: %w", err)
	}
	pkg := filepath.Join(dir, top)
	got, err := readRegular(filepath.Join(pkg, macInstallerName), maxInstallerSize)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInstallerMismatch, err)
	}
	if !bytes.Equal(got, want) {
		return ErrInstallerMismatch
	}
	run := m.Run
	if run == nil {
		run = (*exec.Cmd).Run
	}
	if err := run(m.Command(ctx, pkg)); err != nil {
		return fmt.Errorf("the package installer stopped: %w", err)
	}
	return m.keepBootRecord(req)
}

// keepBootRecord makes the package's guest a release record brig checks on
// every run.
//
// A run boots the package's telemetry kernel and initrd from data/boot, which
// the boot bundle in the registry does not list, so without a record every
// introspected run warned that nothing vouches for its kernel, and
// BRIG_VERIFY=require refused it. The package lists the two files in
// data/boot/SHA256SUMS, and its release's checksums.txt lists that file; the
// artifact carries checksums.txt with the publisher's keyless signature of
// it. Copied beside SHA256SUMS, the four files are the complete signed record
// the core's boot-asset check binds to on any runtime
// (verify.HasSignedRecord), and Activate points that check at the
// descriptor's signer.
//
// The record is checked here as a run will check it, files, listing and
// signature, so a package whose record does not verify fails enable rather
// than every run after it. On a failure the copies are removed again: a
// record that does not verify refuses every run in every mode, and without
// one the runs keep the warning they had before.
//
// Nothing is kept, and the runs keep that warning, for a package with no
// data/boot/SHA256SUMS (rc11 and rc12 have none), for an artifact that
// carries no signature of its checksums.txt, which an older publisher made
// and which leaves nothing to vouch for the record with, and for a key
// signer, which only a test build accepts and whose signature the core's
// keyless record check cannot take. Whatever release files stand beside the
// guest are removed then too: install-macos.sh may leave data/boot as it
// was, and a checksums.txt of an earlier install beside this package's
// SHA256SUMS is a complete record that no longer binds, which the core
// refuses in every mode but off.
func (m MacInstaller) keepBootRecord(req InstallRequest) error {
	root, err := os.OpenRoot(m.Prefix)
	if err != nil {
		return err
	}
	defer root.Close()
	keep := req.Checksums != "" && req.ChecksumsSig != "" && req.ChecksumsCert != "" &&
		req.IdentityRegexp != "" && req.Issuer != ""
	fi, err := root.Lstat(path.Join(pkgBootAssets, verify.RecordFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		keep = false
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%w: %s", ErrLinkInPlace, path.Join(pkgBootAssets, verify.RecordFile))
	}
	if !keep {
		return dropBootRecord(root)
	}
	undo := func() { _ = dropBootRecord(root) }
	for _, f := range []struct{ src, name string }{
		{req.Checksums, checksumsName},
		{req.ChecksumsSig, checksumsSigName},
		{req.ChecksumsCert, checksumsCertName},
	} {
		b, err := readRegular(f.src, maxRecordFileSize)
		if err != nil {
			undo()
			return fmt.Errorf("cannot read the bundle's %s: %w", f.name, err)
		}
		rel := path.Join(pkgBootAssets, f.name)
		if err := writeFile(root, rel, b, 0o644); err != nil {
			undo()
			return fmt.Errorf("cannot keep %s beside the package's guest: %w", f.name, err)
		}
	}
	policy := verify.Policy{Identity: req.IdentityRegexp, Issuer: req.Issuer, Cosign: m.cosign()}
	if err := checkBootRecord(filepath.Join(m.Prefix, filepath.FromSlash(pkgBootAssets)), policy); err != nil {
		undo()
		return fmt.Errorf("%w: %v", ErrBootRecord, err)
	}
	return nil
}

// dropBootRecord removes the release files beside the package's guest, so
// what is left there is no signed record. A link in place of one is removed,
// not followed: os.Root removes the link itself. A directory in place of one
// is an error, since removing it is not Brig's to do.
func dropBootRecord(root *os.Root) error {
	for _, name := range []string{checksumsName, checksumsSigName, checksumsCertName} {
		rel := path.Join(pkgBootAssets, name)
		fi, err := root.Lstat(rel)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return err
		case fi.IsDir():
			return fmt.Errorf("%w: %s", ErrLinkInPlace, rel)
		}
		if err := root.Remove(rel); err != nil {
			return err
		}
	}
	return nil
}

// maxRecordFileSize caps each file of the boot record Brig copies, as
// readSmall caps what it reads from the artifact.
const maxRecordFileSize = 1 << 20

// ErrBootRecord is a package whose record of its guest does not verify.
var ErrBootRecord = errors.New("the introspection package's record of its guest did not verify, so it was not kept")

// pkgGuestFiles are the files of data/boot a run boots, which the record must
// list: hull's names for an arm64 kernel and the initrd.
var pkgGuestFiles = []string{"Image", "container-initrd"}

// checkBootRecord checks the record in dir as the core checks it before a
// boot: the release's checksums.txt lists SHA256SUMS, the guest's kernel and
// initrd are beside it with the digests SHA256SUMS lists for them, and policy
// verifies the signature on checksums.txt. Only the two files a run boots are
// hashed, as the core hashes only those: a further name in the record is no
// file a run reads, and failing enable over it would refuse a package whose
// guest verifies.
func checkBootRecord(dir string, policy verify.Policy) error {
	rec, err := verify.ReadBundleRecord(dir)
	if err != nil {
		return err
	}
	for _, name := range pkgGuestFiles {
		want := rec.Files[name]
		if want == "" {
			return fmt.Errorf("%s lists no %s", verify.RecordFile, name)
		}
		got, err := verify.FileDigest(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%s is %s, not the %s that %s lists", name, got, want, verify.RecordFile)
		}
	}
	switch res := policy.Blob(rec.Checksums, rec.Signature, rec.Cert); res.Outcome {
	case verify.Verified:
		return nil
	case verify.NoTooling:
		return fmt.Errorf("cosign is not there to check the signature on %s", checksumsName)
	default:
		return fmt.Errorf("the signature on %s did not verify: %s", checksumsName, res.Detail)
	}
}

// cosign is the cosign binary keepBootRecord runs.
func (m MacInstaller) cosign() string {
	if m.Cosign != "" {
		return m.Cosign
	}
	if bin := os.Getenv("BRIG_COSIGN_BIN"); bin != "" {
		return bin
	}
	return "cosign"
}

// readRegular reads the regular file p of at most max bytes. A link in its
// place is refused, not followed.
func readRegular(p string, max int64) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, fmt.Errorf("%w: %s", ErrLinkInPlace, p)
	}
	return os.ReadFile(p)
}

// MacPackageInstalled reports whether the package at prefix is installed
// whole, so Enable may skip installing it when the descriptor is the one it
// installed last. When it says no, Enable installs again:
//
//   - CheckPackage finds it broken: no marker after an --uninstall by hand, a
//     file a run needs gone, or a boot record that no longer matches its
//     release. Activate sends every run of such a package to the stock
//     runtime and says that enable installs it again, so enable must.
//   - Its guest has a SHA256SUMS and no complete signed record beside it: a
//     package an earlier Brig installed, which kept no record, or one whose
//     record keepBootRecord removed. Installing again keeps the record when
//     the artifact carries its signature. An artifact without one installs
//     again on every enable and still keeps none; no published artifact of a
//     package with a SHA256SUMS lacks it.
func MacPackageInstalled(prefix string) func() bool {
	return func() bool {
		if CheckPackage(prefix) != nil {
			return false
		}
		boot := filepath.Join(prefix, filepath.FromSlash(pkgBootAssets))
		return verify.HasSignedRecord(boot) || !verify.HasBundleRecord(boot)
	}
}

// LaunchdRestart restarts the macOS package's warden through the package's own
// bin/brig-introspection-warden restart, which boots the launchd agent out and
// in again so its launcher reads the new settings.
type LaunchdRestart struct {
	Prefix string
	// Run runs the command; the default is (*exec.Cmd).CombinedOutput.
	Run func(*exec.Cmd) ([]byte, error)
}

// Restart is a Deps.RestartWarden.
func (l LaunchdRestart) Restart(ctx context.Context) error {
	ctl := filepath.Join(l.Prefix, filepath.FromSlash(macWardenCtl))
	fi, err := os.Lstat(ctl)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("no %s, so the launchd agent %s was not restarted; is the package installed at %s?", ctl, macWardenLabel, l.Prefix)
	}
	cmd := exec.CommandContext(ctx, "sh", ctl, "restart")
	cmd.Env = allowEnv(os.Environ(), []string{"HOME", "USER", "LOGNAME", "PATH", "TMPDIR"})
	return runTool(l.Run, cmd, macWardenCtl+" restart")
}

// MacTarBackup is TarBackup for the macOS package: brig's state directory and
// what install-macos.sh replaces that is not in the signed package as it
// stands, which is the warden's flags and policies (etc), the package's
// share, and the launchd agent's plist. libexec and data are left out:
// install-macos.sh takes both whole from the package, and they are hundreds
// of megabytes of binaries any release package of that version restores.
// state is left out because the installer keeps it.
func MacTarBackup(backupDir, stateDir, prefix string, now func() time.Time) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return tarBackup(ctx, home, backupDir, []string{
			stateDir,
			filepath.Join(prefix, "etc"),
			filepath.Join(prefix, "share"),
			filepath.Join(home, macLaunchAgents, macWardenLabel+".plist"),
		}, now)
	}
}
