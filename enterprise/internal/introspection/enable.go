// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom/batchsign"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/verify"
)

// Deps are what Enable and Disable need from the host. Every field is set by
// the caller; the tests set fakes.
type Deps struct {
	HTTP      *http.Client
	Puller    Puller
	Verifier  ImageVerifier
	Installer Installer
	// Backup copies the tree the installer replaces, and says where.
	Backup func(ctx context.Context) (string, error)
	// RestartWarden restarts the warden so it reads its new settings.
	RestartWarden func(ctx context.Context) error
	// StateDir is brig's state directory (~/.brig), which holds host/.
	StateDir string
	// AgentDir is the bundle's state tree (~/.local/share/brig/agent), which
	// holds warden/. On macOS it is the package's <prefix>/state
	// (MacAgentDir), which the installer makes: Enable does not create it
	// before the installer runs, since install-macos.sh refuses a prefix that
	// holds anything but an install of its own.
	AgentDir string
	// InstalledOnDisk reports whether the bundle Enable installed last is
	// still on disk. When it says no, Enable installs again, even though the
	// descriptor is the one installed last. nil is yes, as on Linux; on macOS
	// it is MacPackageInstalled, so an --uninstall by hand is noticed.
	InstalledOnDisk func() bool
	// RuntimePrefix is, on macOS, the package's prefix. Enable then records
	// it, so the runs of the deployment boot on the package's hull (see
	// Activate), and Disable removes the record. "" on Linux, where the
	// bundle's runtime is the one runs use.
	RuntimePrefix string
	// BrokerAudit are the broker audit logs of this host's user.
	BrokerAudit []string
	// Platform is this host's platform, such as linux/amd64.
	Platform string
	// SaveRecord keeps the host record after Enable or Disable changed its
	// Introspection flag.
	SaveRecord func(hostlease.HostRecord) error
	// GenerateKey makes the warden connector's composite key; nil is
	// compsig.GenerateKey.
	GenerateKey func() (*compsig.PrivateKey, error)
	Version     string
	Now         func() time.Time
}

// Result says what Enable did.
type Result struct {
	Version   string
	Digest    string
	Installed bool // false when the installed bundle was already this one
	Backup    string
	Kinds     []string
}

// Refusals of Enable that stop it before it writes anything.
var (
	ErrNotAccepted  = errors.New("this host's person has not accepted the contain question, which covers introspection. brig login asks")
	ErrNotLeased    = errors.New("the lease this host holds does not grant introspection")
	ErrRevokedHost  = errors.New("this host's enrollment is revoked")
	ErrExpired      = errors.New("the introspection descriptor has expired")
	ErrNotInstalled = errors.New("this host cannot install the bundle the deployment describes")
)

// installedName is the descriptor Enable last installed, in StateDir/host.
func installedName(deployment string) string {
	sum := sha256.Sum256([]byte(deployment))
	return "host/introspection-" + hex.EncodeToString(sum[:8]) + ".json"
}

type installedFile struct {
	Statement []byte `json:"statement"`
	Signature []byte `json:"signature"`
	KeyID     string `json:"key_id"`
	// WardenConnector and WardenKeyID name the warden connector Enable
	// enrolled, which Disable revokes. Neither is secret.
	WardenConnector string `json:"warden_connector,omitempty"`
	WardenKeyID     string `json:"warden_key_id,omitempty"`
}

// readInstalled is the installed file of rec's deployment, or ok false.
func readInstalled(root *os.Root, rec hostlease.HostRecord) (installedFile, bool) {
	fi, err := root.Lstat(installedName(rec.Deployment))
	if err != nil || !fi.Mode().IsRegular() {
		return installedFile{}, false
	}
	b, err := root.ReadFile(installedName(rec.Deployment))
	if err != nil {
		return installedFile{}, false
	}
	var f installedFile
	if json.Unmarshal(b, &f) != nil {
		return installedFile{}, false
	}
	return f, true
}

// Installed is the descriptor Enable last installed for the record's
// deployment, verified again with the pinned key. ok is false when there is
// none or it no longer verifies.
func Installed(rec hostlease.HostRecord, stateDir string, now time.Time) (Descriptor, bool) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return Descriptor{}, false
	}
	defer root.Close()
	f, ok := readInstalled(root, rec)
	if !ok {
		return Descriptor{}, false
	}
	d, err := VerifyDescriptor(rec, Signed{Statement: f.Statement, Signature: f.Signature, KeyID: f.KeyID}, now)
	return d, err == nil
}

// Enable makes the host an introspection host under the lease and the sign-in
// token. lease must come from hostlease.VerifyLease against rec.
func Enable(ctx context.Context, deps Deps, rec hostlease.HostRecord, lease hostlease.Lease, token string) (Result, error) {
	now := deps.Now()
	switch {
	case rec.Revoked:
		return Result{}, ErrRevokedHost
	case rec.Contain != hostlease.ContainAccepted:
		return Result{}, ErrNotAccepted
	case lease.Expired(now) || !lease.Grants(hostlease.CapabilityIntrospect):
		return Result{}, ErrNotLeased
	}
	signed, err := FetchDescriptor(ctx, deps.HTTP, rec, token, deps.Platform, VariantRootless, deps.Version)
	if err != nil {
		return Result{}, err
	}
	d, err := VerifyDescriptor(rec, signed, now)
	if err != nil {
		return Result{}, err
	}
	if d.Expired(now) {
		return Result{}, ErrExpired
	}
	if why := d.Installable(deps.Platform); why != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrNotInstalled, why)
	}

	stateRoot, err := os.OpenRoot(deps.StateDir)
	if err != nil {
		return Result{}, err
	}
	defer stateRoot.Close()

	res := Result{Version: d.Bundle.Version, Digest: d.Bundle.Ref, Kinds: d.Kinds}
	prev, had := Installed(rec, deps.StateDir, now)
	onDisk := deps.InstalledOnDisk == nil || deps.InstalledOnDisk()
	if !had || prev.Bundle.Ref != d.Bundle.Ref || !onDisk {
		backup, err := installBundle(ctx, deps, stateRoot, d, credentialFor(d.Bundle))
		if err != nil {
			return Result{}, err
		}
		res.Installed, res.Backup = true, backup
	}
	// Opened after the installer ran: on macOS the agent tree is inside the
	// package's prefix, which the installer refuses to install into when it
	// already holds something that is not an install of its own.
	agentRoot, err := openOrMakeRoot(deps.AgentDir)
	if err != nil {
		return Result{}, err
	}
	defer agentRoot.Close()

	// A fresh warden connector each time: its key is made here and never
	// leaves this host, and the deployment replaces the warden it had.
	gen := deps.GenerateKey
	if gen == nil {
		gen = compsig.GenerateKey
	}
	wkey, err := gen()
	if err != nil {
		return Result{}, err
	}
	enrolled, err := enrollWarden(ctx, deps.HTTP, rec, lease, token, wkey, now, deps.Version)
	if err != nil {
		return Result{}, err
	}
	private, err := wkey.MarshalString()
	if err != nil {
		return Result{}, err
	}
	signing, err := batchsign.KeyFile{
		Connector: enrolled.ConnectorID, MachineID: rec.MachineID, KeyID: wkey.KeyID(), PrivateKey: private,
	}.Marshal()
	if err != nil {
		return Result{}, err
	}
	cfg := WardenConfig{URL: rec.Deployment, Kinds: d.Kinds, BrokerAudit: deps.BrokerAudit, Key: enrolled.Key, SigningKey: signing}
	if err := writeWardenConfig(agentRoot, deps.AgentDir, cfg); err != nil {
		return Result{}, err
	}
	b, err := json.Marshal(installedFile{Statement: d.Statement, Signature: d.Signature, KeyID: d.KeyID,
		WardenConnector: enrolled.ConnectorID, WardenKeyID: wkey.KeyID()})
	if err != nil {
		return Result{}, err
	}
	if err := writeFile(stateRoot, installedName(rec.Deployment), b, 0o600); err != nil {
		return Result{}, err
	}
	if deps.RuntimePrefix != "" {
		rr := RuntimeRecord{
			Deployment: rec.Deployment, Platform: d.Bundle.Platform, Prefix: deps.RuntimePrefix,
			Version: d.Bundle.Version, Digest: d.Bundle.Ref,
		}
		// The signer only of a record the installer kept: this run's install,
		// or an earlier one of the same package, since a package with a
		// SHA256SUMS and no record is installed again (MacPackageInstalled).
		// A signer recorded with no record beside the guest would vouch for
		// nothing, and a run would hand it to the core all the same.
		if verify.HasSignedRecord(filepath.Join(deps.RuntimePrefix, filepath.FromSlash(pkgBootAssets))) {
			rr.SignerIdentity, rr.SignerIssuer = d.Bundle.Signer.IdentityRegexp, d.Bundle.Signer.Issuer
		}
		if err := writeRuntimeRecord(stateRoot, rr); err != nil {
			return Result{}, err
		}
	}
	rec.Introspection = true
	if err := deps.SaveRecord(rec); err != nil {
		return Result{}, fmt.Errorf("cannot keep the host record: %w", err)
	}
	if err := deps.RestartWarden(ctx); err != nil {
		return Result{}, fmt.Errorf("the settings are written, but the warden did not restart: %w", err)
	}
	return res, nil
}

// installBundle pulls the artifact by digest, checks the publisher's cosign
// signature on it, checks its two files against the descriptor and the
// artifact's checksums.txt, backs up, and runs the installer.
func installBundle(ctx context.Context, deps Deps, stateRoot *os.Root, d Descriptor, cred Credential) (string, error) {
	work := "host/introspection-work"
	if err := clearDir(stateRoot, work); err != nil {
		return "", err
	}
	abs := func(rel string) string { return filepath.Join(deps.StateDir, filepath.FromSlash(rel)) }
	ref := d.Bundle.pullRef()
	if err := deps.Puller.Pull(ctx, ref, cred, abs(work)); err != nil {
		return "", fmt.Errorf("cannot pull the introspection bundle: %w", err)
	}
	if err := deps.Verifier.VerifyImage(ctx, ref, d.Bundle.Signer, cred); err != nil {
		return "", fmt.Errorf("the publisher's signature on the bundle did not verify: %w", err)
	}
	files := d.Bundle.Files
	for _, f := range []File{files.Bundle, files.Installer} {
		if err := verifyFile(stateRoot, path.Join(work, f.Name), f); err != nil {
			return "", err
		}
	}
	sums, err := readSmall(stateRoot, path.Join(work, "checksums.txt"))
	if err != nil {
		return "", fmt.Errorf("the bundle carries no checksums.txt: %w", err)
	}
	for _, f := range []File{files.Bundle, files.Installer} {
		if err := checkListed(sums, f.Name, f.Digest); err != nil {
			return "", err
		}
	}
	req := InstallRequest{
		Script: abs(path.Join(work, files.Installer.Name)), Bundle: abs(path.Join(work, files.Bundle.Name)),
		IdentityRegexp: d.Bundle.Signer.IdentityRegexp, Issuer: d.Bundle.Signer.Issuer,
	}
	signed, err := checksumsSigned(stateRoot, work)
	if err != nil {
		return "", err
	}
	if signed {
		req.Checksums = abs(path.Join(work, checksumsName))
		req.ChecksumsSig = abs(path.Join(work, checksumsSigName))
		req.ChecksumsCert = abs(path.Join(work, checksumsCertName))
	}
	backup, err := deps.Backup(ctx)
	if err != nil {
		return "", fmt.Errorf("cannot back up the brig tree, so nothing was installed: %w", err)
	}
	if err := deps.Installer.Install(ctx, req); err != nil {
		return backup, err
	}
	return backup, nil
}

// The artifact's checksums.txt, and the keyless signature and certificate
// cosign sign-blob made for it. The publisher's cosign signature on the
// artifact covers the artifact; this one covers checksums.txt alone, so the
// release record that lists the package's boot assets can be checked where
// the package is installed, on every run, without the artifact (see
// MacInstaller.Install).
const (
	checksumsName     = "checksums.txt"
	checksumsSigName  = "checksums.txt.sig"
	checksumsCertName = "checksums.txt.pem"
)

// checksumsSigned reports whether the artifact pulled into work carries the
// signature and certificate of its checksums.txt, both regular files of at
// most 1 MiB. An artifact with neither is one from before its publisher
// signed checksums.txt, and is not an error. One with only one of them, or a
// link or an oversized file in place of either, is a broken artifact.
func checksumsSigned(root *os.Root, work string) (bool, error) {
	found := 0
	for _, name := range []string{checksumsSigName, checksumsCertName} {
		rel := path.Join(work, name)
		if _, err := root.Lstat(rel); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if _, err := readSmall(root, rel); err != nil {
			return false, fmt.Errorf("the bundle's %s is not usable: %w", name, err)
		}
		found++
	}
	switch found {
	case 0:
		return false, nil
	case 1:
		return false, fmt.Errorf("the bundle carries one of %s and %s and not the other", checksumsSigName, checksumsCertName)
	}
	return true, nil
}

// readSmall reads a regular file of at most 1 MiB under root. A link in its
// place is refused.
func readSmall(root *os.Root, rel string) ([]byte, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil, fmt.Errorf("%w: %s", ErrLinkInPlace, rel)
	}
	return root.ReadFile(rel)
}

// Disable revokes the warden connector at the deployment, turns the warden's
// reporting off and removes its key files. The bundle stays installed: the
// warden goes on enforcing. When the revocation fails the files are still
// removed, and the error says the key stays valid at the deployment until an
// administrator revokes it.
func Disable(ctx context.Context, deps Deps, rec hostlease.HostRecord, token string) error {
	var revokeErr error
	if root, err := os.OpenRoot(deps.StateDir); err == nil {
		// First, so that runs go back to the stock runtime whatever fails
		// after it.
		if err := removeRuntimeRecord(root, rec.Deployment); err != nil {
			root.Close()
			return err
		}
		if f, ok := readInstalled(root, rec); ok && f.WardenConnector != "" {
			revokeErr = revokeWarden(ctx, deps.HTTP, rec, token, deps.Version)
		}
		root.Close()
	}
	agentRoot, err := os.OpenRoot(deps.AgentDir)
	if errors.Is(err, fs.ErrNotExist) {
		return revokeErr
	}
	if err != nil {
		return err
	}
	defer agentRoot.Close()
	if err := writeWardenConfig(agentRoot, deps.AgentDir, WardenConfig{}); err != nil {
		return err
	}
	rec.Introspection = false
	if err := deps.SaveRecord(rec); err != nil {
		return fmt.Errorf("cannot keep the host record: %w", err)
	}
	if err := deps.RestartWarden(ctx); err != nil {
		return err
	}
	if revokeErr != nil {
		return fmt.Errorf("the warden no longer reports and its keys are removed, but the deployment did not revoke its key; ask an administrator to: %w", revokeErr)
	}
	return nil
}

func openOrMakeRoot(dir string) (*os.Root, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}
