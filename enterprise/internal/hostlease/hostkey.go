// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/tpmkey"
)

// ErrKeyGone means the record's key is in a TPM that no longer makes it: the
// TPM was cleared, or the record was copied to another machine. Nothing can
// sign as this host again, so it has to leave and enroll anew.
var ErrKeyGone = errors.New("the TPM no longer holds this host's signing key; " +
	"run brig host leave, then brig host enroll with a new enrollment token")

// HostSigner signs for this host with its own key. Public is the composite
// public key, which the enrollment request carries.
type HostSigner interface {
	hoststmt.Signer
	Public() []byte
}

// TPM makes and opens the ECDSA half of a host key in this machine's TPM.
// SystemTPM is the real one; a test puts a fake in its place, so no test
// needs a TPM.
type TPM interface {
	Create() (TPMKey, error)
	Open(tpmkey.Ref) (TPMKey, error)
}

// TPMKey is a key a TPM holds. Signer joins it with the ML-DSA-87 seed, the
// half no TPM can hold, and is the only way to sign with it.
type TPMKey interface {
	Ref() tpmkey.Ref
	Signer(mldsaSeed []byte) (HostSigner, error)
}

// SystemTPM is this machine's TPM through tpmkey, or nil off Linux: Brig uses
// a TPM on Linux only, and the macOS binary links no TPM code.
func SystemTPM() TPM {
	if runtime.GOOS != "linux" {
		return nil
	}
	return systemTPM{}
}

type systemTPM struct{}

func (systemTPM) Create() (TPMKey, error) {
	k, err := tpmkey.Create()
	if err != nil {
		return nil, err
	}
	return systemKey{k}, nil
}

func (systemTPM) Open(ref tpmkey.Ref) (TPMKey, error) {
	k, err := tpmkey.Open(ref)
	if err != nil {
		return nil, err
	}
	return systemKey{k}, nil
}

type systemKey struct{ k *tpmkey.Key }

func (k systemKey) Ref() tpmkey.Ref { return k.k.Ref() }

func (k systemKey) Signer(mldsaSeed []byte) (HostSigner, error) {
	s, err := tpmkey.NewSigner(mldsaSeed, k.k)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// ErrTPMOpen matches a TPM that failed to open the record's key and did not say
// the key is gone: it timed out, was busy, is off or out of reach. The key may
// be there the next time. A record whose key does not parse does not match it.
var ErrTPMOpen = errors.New("the TPM could not open the host's signing key")

// tpmOpenError is a failure to open a TPM key. It matches ErrTPMOpen, and
// keeps the message and the identity of the error it wraps.
type tpmOpenError struct{ err error }

func (e tpmOpenError) Error() string        { return e.err.Error() }
func (e tpmOpenError) Unwrap() error        { return e.err }
func (e tpmOpenError) Is(target error) bool { return target == ErrTPMOpen }

// tpmKeyPrefix starts the record form of a key whose ECDSA half is in a TPM:
// the prefix, the unpadded base64url ML-DSA-87 seed, a dot, and the
// tpmkey.Ref string. It is not standard base64, so a Brig that predates it
// fails to parse the key whole and never signs with the seed alone.
const tpmKeyPrefix = "tpm-v1:"

func encodeTPMKey(mldsaSeed []byte, ref tpmkey.Ref) string {
	return tpmKeyPrefix + base64.RawURLEncoding.EncodeToString(mldsaSeed) + "." + ref.String()
}

// decodeTPMKey reads the form encodeTPMKey writes, strictly. The error names
// no byte of it.
func decodeTPMKey(s string) ([]byte, tpmkey.Ref, error) {
	bad := errors.New("the host record's TPM key is not valid")
	body, ok := strings.CutPrefix(s, tpmKeyPrefix)
	if !ok {
		return nil, tpmkey.Ref{}, bad
	}
	seedStr, refStr, ok := strings.Cut(body, ".")
	if !ok {
		return nil, tpmkey.Ref{}, bad
	}
	seed, err := base64.RawURLEncoding.Strict().DecodeString(seedStr)
	// The decoder skips newlines, so only the one encoding of the seed passes.
	if err != nil || len(seed) != compsig.SeedSize || base64.RawURLEncoding.EncodeToString(seed) != seedStr {
		return nil, tpmkey.Ref{}, bad
	}
	ref, err := tpmkey.ParseRef(refStr)
	if err != nil {
		return nil, tpmkey.Ref{}, bad
	}
	return seed, ref, nil
}

// KeyInTPM reports whether the record's own signing key has its ECDSA half in
// a TPM. It reads the form only and opens no TPM.
func (r HostRecord) KeyInTPM() bool {
	return strings.HasPrefix(r.ReportingKey, tpmKeyPrefix)
}

// Signer is the signer of the host's own key in the record, and the one way
// to it: a software key signs from memory at user-readable, a TPM key through
// t at hardware. The custody comes from the signer, so no caller chooses it.
// It does not check the key against ReportingKeyID; a caller that relies on
// the id checks it. A TPM key whose TPM no longer makes it, now or at a later
// signature, is ErrKeyGone, and so is one on a system with no TPM support. On
// Linux, a TPM device that is missing or cannot be opened is
// tpmkey.ErrUnavailable instead: the TPM may only be off or out of reach, and
// the key comes back with it. Every failure to open the key other than
// ErrKeyGone matches ErrTPMOpen.
func (r HostRecord) Signer(t TPM) (HostSigner, error) {
	if r.ReportingKey == "" {
		return nil, errors.New("the host record holds no signing key")
	}
	if !r.KeyInTPM() {
		key, err := compsig.ParsePrivateKeyString(r.ReportingKey)
		if err != nil {
			return nil, err
		}
		return hoststmt.NewMemorySigner(key), nil
	}
	seed, ref, err := decodeTPMKey(r.ReportingKey)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrKeyGone
	}
	k, err := t.Open(ref)
	if err = tpmError(err); errors.Is(err, ErrKeyGone) {
		return nil, err
	}
	if err != nil {
		return nil, tpmOpenError{err}
	}
	s, err := k.Signer(seed)
	if err != nil {
		return nil, tpmError(err)
	}
	return tpmSigner{s}, nil
}

// tpmError turns the TPM's key gone into ErrKeyGone, which says what to do.
func tpmError(err error) error {
	if errors.Is(err, tpmkey.ErrKeyGone) {
		return ErrKeyGone
	}
	return err
}

// tpmSigner maps a key that goes between two signatures to ErrKeyGone too.
type tpmSigner struct{ HostSigner }

func (s tpmSigner) Sign(statement []byte) ([]byte, error) {
	sig, err := s.HostSigner.Sign(statement)
	return sig, tpmError(err)
}

// KeyChoice is where a managed enrollment makes the host's key.
type KeyChoice int

const (
	// KeyTPMIfAny makes the key in the TPM when one is usable, and in
	// software when tpmkey.ErrUnavailable says there is none, with the reason
	// in HostRecord.NoTPM.
	KeyTPMIfAny KeyChoice = iota
	// KeyRequireTPM refuses to enroll unless the key is made in the TPM.
	KeyRequireTPM
	// KeySoftware makes the key in software and never opens the TPM.
	KeySoftware
)

// ErrTPMFailed is a TPM that is there and failed to make the new key or to
// sign with it. The enrollment stops before the request, rather than fall
// back to a software key the operator did not ask for.
var ErrTPMFailed = errors.New("the TPM failed to make the host's signing key")

// hostKey is a new key of this host: its signer, its record form, and why it
// is in software when the TPM was asked first.
type hostKey struct {
	signer HostSigner
	stored string
	noTPM  error
}

// makeKey makes the host's new key and checks it with a test signature. Only
// a managed enrollment uses the TPM; a laptop's key stays in software.
func makeKey(deps Deps, managed bool) (hostKey, error) {
	if !managed || deps.Key == KeySoftware {
		return softwareKey(deps, nil)
	}
	if deps.TPM == nil {
		if deps.Key == KeyRequireTPM {
			return hostKey{}, fmt.Errorf("%w: Brig uses a TPM on Linux only", tpmkey.ErrUnavailable)
		}
		return softwareKey(deps, nil)
	}
	k, err := deps.TPM.Create()
	if errors.Is(err, tpmkey.ErrUnavailable) {
		if deps.Key == KeyRequireTPM {
			return hostKey{}, err
		}
		return softwareKey(deps, err)
	}
	if err != nil {
		return hostKey{}, fmt.Errorf("%w: %w", ErrTPMFailed, err)
	}
	seed := make([]byte, compsig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return hostKey{}, errors.New("cannot generate the host's signing key")
	}
	s, err := k.Signer(seed)
	if err == nil {
		err = selfTest(s)
	}
	if err != nil {
		return hostKey{}, fmt.Errorf("%w: %w", ErrTPMFailed, err)
	}
	return hostKey{signer: tpmSigner{s}, stored: encodeTPMKey(seed, k.Ref())}, nil
}

func softwareKey(deps Deps, noTPM error) (hostKey, error) {
	key, err := deps.GenerateReportingKey()
	if err != nil {
		return hostKey{}, errors.New("cannot generate the host's signing key")
	}
	s := hoststmt.NewMemorySigner(key)
	if err := selfTest(s); err != nil {
		return hostKey{}, err
	}
	stored, err := key.MarshalString()
	if err != nil {
		return hostKey{}, errors.New("cannot encode the host's signing key")
	}
	return hostKey{signer: s, stored: stored, noTPM: noTPM}, nil
}

// selfTest signs a fixed message with a new key and verifies the composite
// signature with the key's own public half, before the public half goes to
// the deployment and the token is spent on it.
func selfTest(s HostSigner) error {
	msg := []byte("brig host key self-test")
	sig, err := s.Sign(msg)
	if err != nil {
		return fmt.Errorf("the host's new signing key cannot sign: %w", err)
	}
	pub, err := compsig.ParsePublicKey(s.Public())
	if err != nil || !pub.Verify(msg, sig) {
		return errors.New("the host's new signing key made a signature that does not verify")
	}
	return nil
}
