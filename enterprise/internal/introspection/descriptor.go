// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// DescriptorType is the type field of a descriptor statement. A lease carries
// hostlease.LeaseType, so neither statement ever verifies as the other.
const DescriptorType = "brig.introspection-bundle/v0"

// The platforms and variants this build installs. A descriptor for any other
// is valid but refused by Enable, so a newer deployment that adds a platform
// does not break the status of an older host.
const (
	PlatformLinuxAMD64  = "linux/amd64"
	PlatformLinuxARM64  = "linux/arm64"
	PlatformDarwinARM64 = "darwin/arm64"
	VariantRootless     = "rootless"
)

// The record kinds the warden can report. A descriptor's reporting.kinds may
// name others; they are dropped.
const (
	KindWardenFinding = "warden_finding"
	KindModelToolCall = "model_tool_call"
	KindModelCall     = "model_call"
	KindBrokerRoute   = "broker_route"
	KindMCPCall       = "mcp_call"
)

var knownKinds = []string{KindWardenFinding, KindModelToolCall, KindModelCall, KindBrokerRoute, KindMCPCall}

// maxBundleSize bounds the bundle a descriptor may name. Today's is 255 MB.
const maxBundleSize = 2 << 30

// maxInstallerSize bounds the installer script. Today's is 55 KB.
const maxInstallerSize = 1 << 20

// The installer's file name in the OCI artifact, per platform. The Linux
// bundle's install.sh is handed the tarball (ScriptInstaller); the macOS
// package's install-macos.sh runs from inside the unpacked package
// (MacInstaller). The two take different arguments, so Installable pairs each
// platform with its own, and the artifact's checksums.txt lists each under
// its own name.
const (
	installerName    = "install.sh"
	macInstallerName = "install-macos.sh"
)

// installerFor is the installer a bundle for platform must carry, or "" for
// a platform this build does not install on.
func installerFor(platform string) string {
	switch platform {
	case PlatformLinuxAMD64, PlatformLinuxARM64:
		return installerName
	case PlatformDarwinARM64:
		return macInstallerName
	}
	return ""
}

// knownInstaller reports whether name is the installer of some platform. A
// descriptor whose installer is named anything else is valid on no host.
func knownInstaller(name string) bool { return name == installerName || name == macInstallerName }

// Signed is a descriptor as the deployment sent it. Nothing in it is trusted
// until VerifyDescriptor has checked it against the host record.
type Signed struct {
	Statement []byte
	Signature []byte
	KeyID     string
}

// Descriptor is a verified descriptor. Only VerifyDescriptor makes one with
// its fields set, and only such a Descriptor is acted on.
type Descriptor struct {
	Signed

	Account   string
	Connector string
	Host      string
	MachineID string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Bundle    Bundle
	// Kinds are the record kinds the deployment wants reported that this build
	// knows, in the order the statement lists them, each once.
	Kinds []string
}

// Expired reports whether the descriptor is past its expiry at now. The
// expiry is a placeholder: what an expired descriptor means for an installed
// bundle goes with the licence checks.
func (d Descriptor) Expired(now time.Time) bool { return !now.Before(d.ExpiresAt) }

// Bundle is the bundle a descriptor names: an OCI artifact the publisher
// signed with keyless cosign, named by digest, as brig names its boot assets.
type Bundle struct {
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Variant  string `json:"variant"`
	// Ref is the artifact's canonical reference, pinned to its manifest
	// digest: repository@sha256:<hex>. The repository picks the signer brig
	// accepts (see signers).
	Ref string `json:"ref"`
	// Files are the two files of the artifact that Enable uses, by name,
	// digest and size. The artifact also carries the publisher's
	// checksums.txt, which must list both.
	Files struct {
		Bundle    File `json:"bundle"`
		Installer File `json:"installer"`
	} `json:"files"`
	// Pull says where this host pulls the artifact from, when not from Ref.
	Pull Pull `json:"pull"`
	// Signer is the identity and issuer of the cosign certificate. It must be
	// the one brig pins for Ref's repository.
	Signer Signer `json:"signer"`
}

// File is one file of the artifact.
type File struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Pull is how a host pulls the private artifact. Token, when set, is the
// short-lived ghcr pull token the deployment vended beside the descriptor.
// Ref, when set, names the same digest as Bundle.Ref in another ghcr.io
// repository. With neither, the host pulls Bundle.Ref anonymously.
type Pull struct {
	Ref   string `json:"ref,omitempty"`
	Token string `json:"token,omitempty"`
}

// Signer is a cosign keyless certificate's identity regexp and issuer, or,
// for a test build only, a cosign public key (Key, base64 of its PEM). A
// release build pins no key signer, so a descriptor that names one is refused
// (signer.go).
type Signer struct {
	IdentityRegexp string `json:"identity_regexp,omitempty"`
	Issuer         string `json:"issuer,omitempty"`
	Key            string `json:"key,omitempty"`
}

// ErrDescriptorInvalid is what every verification failure matches.
var ErrDescriptorInvalid = errors.New("the introspection descriptor did not verify")

type verifyError struct{ msg string }

func (e *verifyError) Error() string        { return e.msg }
func (e *verifyError) Is(target error) bool { return target == ErrDescriptorInvalid }

func newVerifyError(msg string) error { return &verifyError{msg} }

// The checks of VerifyDescriptor, in the order it makes them. None names a
// key, a signature, a token or the statement bytes.
var (
	ErrSigningAlgorithm = newVerifyError("this host is pinned to a signing algorithm this Brig does not accept. Run `brig logout`, then `brig login`")
	ErrKeyID            = newVerifyError("the descriptor names a signing key this host did not pin")
	ErrSignature        = newVerifyError("the descriptor signature does not match the pinned signing key")
	ErrStatement        = newVerifyError("the descriptor statement is not a valid introspection descriptor")
	ErrWrongConnector   = newVerifyError("the descriptor is for another host enrollment")
	ErrWrongMachine     = newVerifyError("the descriptor is for another machine")
	ErrIssuedAhead      = newVerifyError("the descriptor was issued in the future of this machine's clock")
	ErrTimes            = newVerifyError("the descriptor times are not valid")
	ErrBundle           = newVerifyError("the bundle the descriptor names is not valid")
)

type statement struct {
	Type      string    `json:"type"`
	Account   string    `json:"account"`
	Connector string    `json:"connector"`
	Host      string    `json:"host"`
	MachineID string    `json:"machine_id"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Bundle    Bundle    `json:"bundle"`
	Reporting struct {
		Kinds []string `json:"kinds"`
	} `json:"reporting"`
}

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// refPattern is a reference pinned to a digest: a registry host, a
	// repository path and @sha256:<hex>, with no tag.
	refPattern = regexp.MustCompile(`^([a-z0-9.-]+(?::[0-9]+)?)/([a-z0-9._-]+(?:/[a-z0-9._-]+)*)@(sha256:[0-9a-f]{64})$`)
)

// VerifyDescriptor checks a descriptor against the host record, as
// hostlease.VerifyLease checks a lease, and stops at the first failure:
//
//  1. the record pinned a mldsa87-ecdsa-p384 key, keyID is its id, and both
//     halves of the composite signature verify over the bytes as received
//  2. the bytes are JSON of type DescriptorType with no unknown field at any
//     level, and nothing after it
//  3. connector and machine_id are the record's
//  4. issued_at is no later than now plus hostlease.ClockAllowance, and
//     expires_at is after issued_at
//  5. the bundle has a version, a platform and a variant; a reference pinned
//     to a digest; its two files by name, digest and size within bounds; a
//     pull reference, if any, that names the same digest at ghcr.io or at the
//     deployment; and a signer
//  6. the signer is the one brig pins for the reference's repository
//     (ErrSigner)
//
// An expired descriptor is valid; Enable refuses it. Every error matches
// ErrDescriptorInvalid.
func VerifyDescriptor(rec hostlease.HostRecord, s Signed, now time.Time) (Descriptor, error) {
	if rec.Algorithm() != compsig.Algorithm {
		return Descriptor{}, ErrSigningAlgorithm
	}
	if rec.SigningKeyID == "" || s.KeyID != rec.SigningKeyID {
		return Descriptor{}, ErrKeyID
	}
	if len(rec.SigningPublicKey) != compsig.PublicKeySize ||
		len(s.Signature) < compsig.MinSignatureSize || len(s.Signature) > compsig.MaxSignatureSize {
		return Descriptor{}, ErrSignature
	}
	pk, err := compsig.ParsePublicKey(rec.SigningPublicKey)
	if err != nil || !pk.Verify(s.Statement, s.Signature) {
		return Descriptor{}, ErrSignature
	}

	var st statement
	dec := json.NewDecoder(bytes.NewReader(s.Statement))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || st.Type != DescriptorType {
		return Descriptor{}, ErrStatement
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Descriptor{}, ErrStatement
	}
	if st.Connector == "" || st.Connector != rec.ConnectorID {
		return Descriptor{}, ErrWrongConnector
	}
	if hostlease.CheckMachine(rec.MachineID, st.MachineID) != nil {
		return Descriptor{}, ErrWrongMachine
	}
	if st.IssuedAt.IsZero() || st.ExpiresAt.IsZero() {
		return Descriptor{}, ErrTimes
	}
	if st.IssuedAt.After(now.Add(hostlease.ClockAllowance)) {
		return Descriptor{}, ErrIssuedAhead
	}
	if !st.ExpiresAt.After(st.IssuedAt) {
		return Descriptor{}, ErrTimes
	}
	if !validBundle(st.Bundle) {
		return Descriptor{}, ErrBundle
	}
	if err := checkSigner(st.Bundle); err != nil {
		return Descriptor{}, err
	}
	return Descriptor{
		Signed:    Signed{Statement: append([]byte(nil), s.Statement...), Signature: append([]byte(nil), s.Signature...), KeyID: s.KeyID},
		Account:   st.Account,
		Connector: st.Connector,
		Host:      st.Host,
		MachineID: st.MachineID,
		IssuedAt:  st.IssuedAt.UTC(),
		ExpiresAt: st.ExpiresAt.UTC(),
		Bundle:    st.Bundle,
		Kinds:     keepKnownKinds(st.Reporting.Kinds),
	}, nil
}

func validBundle(b Bundle) bool {
	if !printable(b.Version, 64) || !printable(b.Platform, 32) || !printable(b.Variant, 32) {
		return false
	}
	m := refPattern.FindStringSubmatch(b.Ref)
	if m == nil {
		return false
	}
	if !validFile(b.Files.Bundle, maxBundleSize) || !validFile(b.Files.Installer, maxInstallerSize) ||
		!knownInstaller(b.Files.Installer.Name) || knownInstaller(b.Files.Bundle.Name) {
		return false
	}
	if b.Pull.Ref != "" {
		pm := refPattern.FindStringSubmatch(b.Pull.Ref)
		if pm == nil || pm[3] != m[3] || !pullHostAllowed(pm[1]) {
			return false
		}
	}
	if b.Pull.Token != "" && !printable(b.Pull.Token, 4096) {
		return false
	}
	return validSigner(b.Signer)
}

// validSigner admits a keyless signer, an identity regexp and an issuer, or a
// key signer that names no identity. Whether either is accepted for the
// bundle's repository is checkSigner's to say.
func validSigner(s Signer) bool {
	if s.Key != "" {
		return s.IdentityRegexp == "" && s.Issuer == "" && printable(s.Key, 4096)
	}
	return printable(s.IdentityRegexp, 512) && printable(s.Issuer, 512)
}

// pullHostAllowed admits ghcr.io, where the bundle is published, and the
// local registry of a test build (testsigner_on.go). A deployment cannot send
// the host to pull anywhere else.
func pullHostAllowed(host string) bool {
	return host == "ghcr.io" || testRegistries[host]
}

func validFile(f File, maxSize int64) bool {
	return printable(f.Name, 255) && !strings.ContainsAny(f.Name, "/\\") && !strings.HasPrefix(f.Name, ".") &&
		digestPattern.MatchString(f.Digest) && f.Size > 0 && f.Size <= maxSize
}

// printable is a non-empty string of at most max bytes with no control or
// format rune.
func printable(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) })
}

func keepKnownKinds(raw []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range raw {
		known := false
		for _, kk := range knownKinds {
			if k == kk {
				known = true
			}
		}
		if !known || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// Installable reports why this build cannot install the descriptor's bundle,
// or "" when it can.
//
// The installer must be the one of the host's platform: a Linux bundle that
// names install-macos.sh, or a macOS one that names install.sh, is refused
// before anything is pulled. Each installer is run its own way, and the other
// way would hand it arguments it does not take.
func (d Descriptor) Installable(platform string) string {
	want := installerFor(platform)
	switch {
	case d.Bundle.Platform != platform:
		return "the bundle is for " + d.Bundle.Platform + ", and this host is " + platform
	case d.Bundle.Variant != VariantRootless:
		return "the bundle is the " + d.Bundle.Variant + " variant, and this Brig installs only the rootless one"
	case want == "":
		return "this Brig installs introspection on Linux (linux/amd64, linux/arm64) and Apple Silicon macOS (darwin/arm64) only"
	case d.Bundle.Files.Installer.Name != want:
		return "the bundle's installer is " + d.Bundle.Files.Installer.Name + ", and on " + platform + " this Brig runs only " + want
	}
	return ""
}

// pullRef is the reference Enable pulls: the descriptor's pull reference
// when it names one, else the canonical reference.
func (b Bundle) pullRef() string {
	if b.Pull.Ref != "" {
		return b.Pull.Ref
	}
	return b.Ref
}
