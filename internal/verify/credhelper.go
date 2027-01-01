package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// timeoutDetail is Detail for err, a cosign cut off at cosignTimeout or one
// that did not get its turn. It is built here and not from cosign's output:
// what cosign printed before it was killed is its deprecation warning, or
// nothing, and neither is the reason.
//
// For a package brig publishes cosign never read the host's Docker config (see
// cosignEnv), so a helper set there is not what it waited on and is not named.
func (p Policy) timeoutDetail(ref string, err error) string {
	var waited *lockTimeoutError
	if errors.As(err, &waited) {
		return waited.Error()
	}
	detail := fmt.Sprintf("cosign did not answer within %s", cosignTimeout)
	if p.anonymous(ref) {
		return detail
	}
	if path, helper, key := credentialHelper(ref); helper != "" {
		// cosign inherits brig's environment, and brigd's when brigd runs the
		// boot, so DOCKER_CONFIG has to be set where brigd starts too.
		detail += fmt.Sprintf(". It waits on docker-credential-%s, set by %s in %s. "+
			"Start the app that helper belongs to, or run brig with DOCKER_CONFIG set "+
			"to a directory whose config.json holds only {} (and restart brigd with it "+
			"set, if brigd is running)",
			helper, key, path)
	}
	return detail
}

// anonymous reports whether cosign checks ref with no credentials: a package
// brig publishes, under a policy brig ships.
//
// The boot assets policy names a repository and not a prefix that ends in a
// slash, so boot-assets-mirror passes its prefix test too. Its signature is
// still checked, but it is not a package brig publishes. The pull reads it with
// the host's credentials, so the check uses them too. The digest read after the
// check is still anonymous, so a private mirror fails there.
func (p Policy) anonymous(ref string) bool {
	return !p.Replaced() && (strings.HasSuffix(p.Registry, "/") || InRepo(ref, p.Registry))
}

// Anonymous reports whether a runtime pulls ref with no credentials under p: a
// package brig publishes, under a policy brig ships. It is anonymous held to
// the refs p covers. cosign never checks an image outside p's registry, but a
// runtime pulls one, and a private image elsewhere needs the host's login.
func (p Policy) Anonymous(ref string) bool {
	if p.Replaced() {
		return false
	}
	if strings.HasSuffix(p.Registry, "/") {
		return strings.HasPrefix(normalizeRef(ref), p.Registry)
	}
	return InRepo(ref, p.Registry)
}

// cosignEnv is the environment cosign checks ref with under p, and a function
// that removes what it made. nil keeps brig's own.
//
// A shipped policy checks public packages under ghcr.io/brig-sh, which need no
// credentials. cosign still reads the host's Docker config before it sends a
// request, and runs the credential helper named there. A credsStore left by a
// Docker Desktop that is no longer installed failed every check with "error
// getting credentials", reported as a registry that cannot be reached, and a
// Docker Desktop that is installed but not running hung each one for
// cosignTimeout. So under a shipped policy cosign gets an empty Docker config,
// and the check does not depend on Docker being set up on the host at all.
//
// A replaced policy keeps the host's config: it can point at a private
// registry, and the credentials for that live there.
//
// A denial is not tried again with the host's config. ghcr answers a package
// that is private and one that does not exist with the same DENIED, so a
// second try would run the credential helper for every mistyped image and for
// `brig doctor cursor`, and a helper that hangs would hold each for
// cosignTimeout. A private package under ghcr.io/brig-sh is checked with
// its agent's BRIG_<AGENT>_VERIFY_REGISTRY set to that package: the identity
// and the issuer stay, the policy reads as replaced, and cosign gets the host's
// config. The global BRIG_VERIFY_REGISTRY would leave every other agent's
// brig-sh image unchecked.
func (p Policy) cosignEnv(ref string) (env []string, cleanup func(), err error) {
	if !p.anonymous(ref) {
		return nil, func() {}, nil
	}
	return EmptyDockerConfig()
}

// EmptyDockerConfig makes a Docker config that names no credentials and no
// credential helper, for a client that fetches a public package. It returns
// the environment that points a client at it, and a function that removes it.
//
// The directory holds a config.json of "{}", not nothing. With no config.json
// in DOCKER_CONFIG and none in ~/.docker, cosign's keychain looks for podman's
// auth.json next, and that is host state too. It is made with MkdirTemp, mode
// 0700, so no other user of the machine can put a config.json in it first.
func EmptyDockerConfig() (env []string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "brig-docker-config-")
	if err != nil {
		return nil, nil, fmt.Errorf("make an empty Docker config: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}\n"), 0o600); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("make an empty Docker config: %w", err)
	}
	return []string{"DOCKER_CONFIG=" + dir}, cleanup, nil
}

// cosign runs cosign with args, in the environment cosignEnv gives for ref.
func (p Policy) cosign(ref string, args ...string) (string, error) {
	env, cleanup, err := p.cosignEnv(ref)
	if err != nil {
		return "", err
	}
	defer cleanup()
	return p.runCosign(env, args...)
}

// dockerConfig is the part of Docker's config.json that names credential
// helpers. The file also holds registry credentials under "auths", and those
// are not decoded, so nothing from them can reach a message.
// internal/wrap/workspace.go treats the same file as sensitive for the same
// reason.
type dockerConfig struct {
	CredsStore  string            `json:"credsStore"`
	CredHelpers map[string]string `json:"credHelpers"`
}

// credentialHelper names the Docker credential helper cosign asks for ref's
// registry, where it is set, and under which key. It returns empty strings
// when no helper is set or the file cannot be read or parsed.
//
// cosign reads $DOCKER_CONFIG/config.json, or ~/.docker/config.json when
// DOCKER_CONFIG is unset or empty. A credHelpers entry for the host wins over
// credsStore, the same order Docker's keychain uses.
//
// It is read only after cosign has timed out, so a normal boot does not open
// the file.
func credentialHelper(ref string) (path, helper, key string) {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", "", ""
		}
		dir = filepath.Join(home, ".docker")
	}
	path = filepath.Join(dir, "config.json")
	b, err := readSmallFile(path)
	if err != nil {
		return "", "", ""
	}
	var cfg dockerConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", "", ""
	}
	// credHelpers is keyed on the bare host, and normalizeRef gives the host
	// in the spelling Docker uses: lower case, no default port.
	host, _, _ := strings.Cut(normalizeRef(ref), "/")
	if h := cfg.CredHelpers[host]; h != "" {
		return path, h, "credHelpers"
	}
	if cfg.CredsStore != "" {
		return path, cfg.CredsStore, "credsStore"
	}
	return "", "", ""
}

// maxDockerConfig caps the read. A real config.json is a few kilobytes; one
// larger than this is not parsed, and the hint names no helper.
const maxDockerConfig = 1 << 20

// readSmallFile reads path only when it is a regular file, and at most
// maxDockerConfig bytes of it. This runs after cosign has already been cut off,
// and a FIFO or a device in place of config.json would otherwise block the
// read and turn a bounded timeout into a hang with no message at all.
func readSmallFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxDockerConfig))
}
