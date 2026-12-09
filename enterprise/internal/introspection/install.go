// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// InstallRequest is one run of the bundle's installer.
type InstallRequest struct {
	// Script and Bundle are absolute paths of the checked installer and
	// tarball.
	Script, Bundle string
	// IdentityRegexp and Issuer are the publisher identity the installer's
	// own cosign check takes, from the descriptor.
	IdentityRegexp, Issuer string
	// Checksums, ChecksumsSig and ChecksumsCert are the absolute paths of the
	// artifact's checksums.txt and of the keyless signature and certificate
	// cosign sign-blob made for it, when the artifact carries both. All three
	// are "" for an artifact that carries no signature of its checksums.txt.
	// The macOS installer keeps them beside the package's guest, where they
	// make the package's boot record (see MacInstaller.Install); the Linux
	// installer takes no record from Brig and ignores them.
	Checksums, ChecksumsSig, ChecksumsCert string
}

// Installer runs the bundle's installer. ScriptInstaller is the one Enable uses.
type Installer interface {
	Install(ctx context.Context, req InstallRequest) error
}

// ScriptInstaller runs install.sh --user under sh. It hands the installer an
// environment built from an allowlist, so nothing of Brig's own environment,
// a token or a key among it, reaches the installer or its children.
type ScriptInstaller struct {
	// Run runs the command; the default is (*exec.Cmd).Run. Tests replace it.
	Run func(*exec.Cmd) error
	// Environ is the environment the allowlist reads; the default is
	// os.Environ.
	Environ func() []string
}

// installerEnv are the variables of the caller's environment the installer
// gets. Everything else is dropped.
var installerEnv = []string{"HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "DBUS_SESSION_BUS_ADDRESS"}

// Command is the command Install runs, for tests and for -v output.
func (s ScriptInstaller) Command(ctx context.Context, req InstallRequest) *exec.Cmd {
	environ := s.Environ
	if environ == nil {
		environ = os.Environ
	}
	cmd := exec.CommandContext(ctx, "sh", req.Script, "--user")
	env := allowEnv(environ(), installerEnv)
	env = append(env,
		"INSTALL_BRIG_BUNDLE="+req.Bundle,
		"INSTALL_BRIG_REQUIRE_SIGCHECK=true",
		"INSTALL_BRIG_SIG_IDENTITY="+req.IdentityRegexp,
		"INSTALL_BRIG_SIG_ISSUER="+req.Issuer,
		"INSTALL_BRIG_SYSTEMD=yes",
	)
	cmd.Env = env
	cmd.Stdin = nil
	return cmd
}

// allowEnv is the entries of environ whose names allow lists, in environ's
// order.
func allowEnv(environ, allow []string) []string {
	var env []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		for _, a := range allow {
			if k == a {
				env = append(env, kv)
			}
		}
	}
	return env
}

// Install implements Installer.
func (s ScriptInstaller) Install(ctx context.Context, req InstallRequest) error {
	run := s.Run
	if run == nil {
		run = (*exec.Cmd).Run
	}
	cmd := s.Command(ctx, req)
	if err := run(cmd); err != nil {
		return fmt.Errorf("the bundle installer stopped: %w", err)
	}
	return nil
}
