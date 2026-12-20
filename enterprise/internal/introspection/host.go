// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ORASPuller pulls with the oras binary, as brig pulls its boot assets.
type ORASPuller struct {
	// Bin is the oras to run; "" is oras on PATH.
	Bin string
	// Run runs the command; the default is (*exec.Cmd).CombinedOutput. Tests
	// replace it.
	Run func(*exec.Cmd) ([]byte, error)
}

// Pull implements Puller. A credential goes to oras in a 0600 registry config
// file in its own 0700 directory, removed when the pull ends. An anonymous
// pull gets an empty one, so the host's Docker config is never read.
func (p ORASPuller) Pull(ctx context.Context, ref string, cred Credential, dir string) error {
	bin := p.Bin
	if bin == "" {
		bin = "oras"
	}
	args := []string{"pull", ref, "--output", dir}
	if cred.PlainHTTP {
		args = append(args, "--plain-http")
	}
	cfgDir, cleanup, err := registryConfig(cred)
	if err != nil {
		return err
	}
	defer cleanup()
	args = append(args, "--registry-config", filepath.Join(cfgDir, "config.json"))
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = toolEnv("")
	return anonymousHint(cred, runTool(p.Run, cmd, "oras pull"))
}

// CosignVerifier checks the keyless cosign signature on an artifact with the
// cosign binary, as brig checks its boot assets: cosign verify with the
// signer's identity regexp and issuer.
type CosignVerifier struct {
	// Bin is the cosign to run; "" is BRIG_COSIGN_BIN, else cosign on PATH.
	Bin string
	// Run runs the command; the default is (*exec.Cmd).CombinedOutput.
	Run func(*exec.Cmd) ([]byte, error)
}

// VerifyImage implements ImageVerifier. A credential reaches cosign through
// DOCKER_CONFIG, which names a 0700 directory holding a 0600 config.json. An
// anonymous check gets an empty one, so the host's Docker config is never read.
func (c CosignVerifier) VerifyImage(ctx context.Context, ref string, signer Signer, cred Credential) error {
	bin := c.Bin
	if bin == "" {
		bin = os.Getenv("BRIG_COSIGN_BIN")
	}
	if bin == "" {
		bin = "cosign"
	}
	args := []string{"verify"}
	if signer.Key != "" {
		// Key mode exists for the test signer only, and so does skipping the
		// transparency log: the test key signs with no Rekor upload.
		if !keySignersAllowed {
			return ErrSigner
		}
		keyFile, cleanupKey, err := writeSignerKey(signer.Key)
		if err != nil {
			return err
		}
		defer cleanupKey()
		args = append(args, "--key", keyFile, "--insecure-ignore-tlog=true")
	} else {
		args = append(args, "--certificate-identity-regexp", signer.IdentityRegexp,
			"--certificate-oidc-issuer", signer.Issuer)
	}
	if cred.PlainHTTP {
		args = append(args, "--allow-http-registry")
	}
	args = append(args, ref)
	cfgDir, cleanup, err := registryConfig(cred)
	if err != nil {
		return err
	}
	defer cleanup()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = toolEnv(cfgDir)
	return anonymousHint(cred, runTool(c.Run, cmd, "cosign verify"))
}

// writeSignerKey writes a key signer's public key, base64 of its PEM, to a
// 0600 file in a fresh 0700 directory for cosign --key.
func writeSignerKey(b64 string) (string, func(), error) {
	pem, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return "", nil, ErrSigner
	}
	dir, err := os.MkdirTemp("", "brig-introspection-key-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	f := filepath.Join(dir, "signer.pub")
	if err := os.WriteFile(f, pem, 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return f, cleanup, nil
}

// registryConfig writes a docker-style registry config holding cred, in a
// fresh 0700 directory, and returns the directory and its cleanup.
//
// The token goes in registrytoken, which oras and cosign send as the bearer
// token. ghcr.io refuses the same token as a basic-auth password, because a
// basic credential is exchanged at its token endpoint again.
//
// With no token the config is "{}", and it is still written. An anonymous pull
// that wrote nothing left oras and cosign to read ~/.docker/config.json, as
// HOME is in toolEnv, and to run the credential helper named there before any
// request. A credsStore left by a Docker Desktop that was removed failed the
// pull, and one whose app was not running hung it. "{}" and not an empty
// directory, because with no config.json cosign's keychain reads podman's
// auth.json next.
func registryConfig(cred Credential) (string, func(), error) {
	dir, err := os.MkdirTemp("", "brig-introspection-auth-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	cfg := map[string]any{}
	if cred.Token != "" {
		cfg["auths"] = map[string]any{cred.Registry: map[string]string{"registrytoken": cred.Token}}
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return dir, cleanup, nil
}

// toolEnv is the environment oras and cosign run with: an allowlist of the
// caller's, plus DOCKER_CONFIG when a config directory is given. oras is given
// none and reads --registry-config instead.
func toolEnv(dockerConfig string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy":
			env = append(env, kv)
		}
	}
	if dockerConfig != "" {
		env = append(env, "DOCKER_CONFIG="+dockerConfig)
	}
	return env
}

// anonymousHint adds to a call the registry refused that it ran without a
// login, when it had no token. The registry only says denied, and a person who
// ran `oras login` or `docker login` would look for the fault there, where
// nothing is read. Any other failure, such as a signer that does not match, is
// not about a login and stays as it is.
func anonymousHint(cred Credential, err error) error {
	if err == nil || cred.Token != "" {
		return err
	}
	said := strings.ToLower(err.Error())
	if !strings.Contains(said, "denied:") && !strings.Contains(said, "unauthorized") {
		return err
	}
	return fmt.Errorf("%w (the deployment gave no pull token, so this ran without a login; "+
		"your own registry login is not used)", err)
}

func runTool(run func(*exec.Cmd) ([]byte, error), cmd *exec.Cmd, name string) error {
	if run == nil {
		run = (*exec.Cmd).CombinedOutput
	}
	out, err := run(cmd)
	if err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, firstLine(out))
	}
	return nil
}

// DefaultAgentDir is the bundle's state tree of a user install:
// $XDG_DATA_HOME/brig/agent, else ~/.local/share/brig/agent.
func DefaultAgentDir() (string, error) {
	if x := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, "brig", "agent"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "brig", "agent"), nil
}

// TarBackup returns a Backup that writes the user install's tree, brig's
// config and its state directory to a gzipped tar in backupDir, named by the
// time. Paths that are not there are left out.
func TarBackup(backupDir, stateDir string, now func() time.Time) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return tarBackup(ctx, home, backupDir, []string{
			filepath.Join(home, ".local", "share", "brig", "data"),
			filepath.Join(home, ".config", "brig"),
			stateDir,
			filepath.Join(home, ".config", "systemd", "user", "brig-containerd.service"),
			filepath.Join(home, ".config", "systemd", "user", "brig-warden.service"),
		}, now)
	}
}

// tarBackup writes the paths under home that are there to a gzipped tar in
// backupDir, named by the time, and says where. With none there it writes
// nothing and returns "".
func tarBackup(ctx context.Context, home, backupDir string, paths []string, now func() time.Time) (string, error) {
	var rel []string
	for _, p := range paths {
		r, err := filepath.Rel(home, p)
		if err != nil || r == ".." || filepath.IsAbs(r) {
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			rel = append(rel, r)
		}
	}
	if len(rel) == 0 {
		return "", nil
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	out := filepath.Join(backupDir, "brig-before-introspection-"+now().UTC().Format("20060102T150405Z")+".tar.gz")
	args := []string{"-czf", out, "-C", home, "--exclude=*.sock", "--exclude=host/introspection-work"}
	// The backup directory sits in the state directory the archive takes,
	// so it is left out: tar would read the archive it is writing, and an
	// earlier backup would be copied into each new one. A real run on xob0
	// failed with "file changed as we read it" before this.
	if r, err := filepath.Rel(home, backupDir); err == nil && r != ".." && !strings.HasPrefix(r, "../") && !filepath.IsAbs(r) {
		args = append(args, "--exclude="+r)
	}
	args = append(args, rel...)
	cmd := exec.CommandContext(ctx, "tar", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if b, err := cmd.CombinedOutput(); err != nil {
		// A partial archive is no backup; it is not left to be taken for one.
		_ = os.Remove(out)
		return "", fmt.Errorf("tar: %v: %s", err, firstLine(b))
	}
	return out, nil
}

// SystemdRestart restarts the user's brig-warden unit.
func SystemdRestart(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "systemctl", "--user", "restart", "brig-warden")
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl --user restart brig-warden: %v: %s", err, firstLine(b))
	}
	return nil
}

func firstLine(b []byte) string {
	for i, c := range b {
		if c == '\n' {
			return string(b[:i])
		}
	}
	return string(b)
}
