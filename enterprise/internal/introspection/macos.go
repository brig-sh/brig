// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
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
	return nil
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

// MacPackageInstalled reports whether the package's marker is at prefix. An
// --uninstall by hand removes it, and Enable then installs again even though
// the descriptor it installed last is the one the deployment describes.
func MacPackageInstalled(prefix string) func() bool {
	return func() bool {
		fi, err := os.Lstat(filepath.Join(prefix, macMarker))
		return err == nil && fi.Mode().IsRegular()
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
