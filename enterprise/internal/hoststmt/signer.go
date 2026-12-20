// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import "github.com/brig-sh/brig/enterprise/internal/compsig"

// Custody grades say how the host's signing key is held. They travel in each
// batch statement, so the server records with every batch how well the key
// that signed it was protected. A grade is a claim by the host about itself; it
// is not proof. See the package doc for what a signature at user-readable
// custody does and does not establish.
const (
	// CustodyHardware: a signature needs a key that a TPM holds and that
	// cannot be copied off the machine, and that key signs inside the TPM. For
	// the composite key that is the ECDSA P-384 half. The ML-DSA-87 half is in
	// software: Brig asks a TPM only for ECC P-384, as few TPMs implement the
	// ML-DSA of TPM 2.0 library specification 1.85 (see internal/tpmkey). So a
	// copy of the host's record cannot sign, but a process that can use the
	// TPM on that machine can still ask it to sign: the key has no password.
	// Only internal/tpmkey's Signer reports it.
	CustodyHardware = "hardware"
	// CustodyOSProtected: the key is held by an operating-system keystore that
	// gates its use, such as a keychain behind the login session.
	CustodyOSProtected = "os-protected"
	// CustodyUserReadable: the key is a value any process of the user can read,
	// such as a file in the user's home. The in-memory signer reports this.
	CustodyUserReadable = "user-readable"
)

// Signer makes the signature over a batch statement and names the key that made
// it. It is an interface so a hardware-backed signer can replace the in-memory
// one without a change above it: the host that signs a batch asks a Signer for
// the signature, the key id and the custody grade, and knows nothing more about
// how the key is held.
type Signer interface {
	// Sign returns the composite signature over the statement bytes exactly as
	// given. The verifier checks the signature over those same bytes.
	Sign(statement []byte) ([]byte, error)
	// KeyID is the id the statement carries and the server pinned at enrollment.
	KeyID() string
	// Custody is the grade of how the key is held, one of the Custody constants.
	Custody() string
}

// MemorySigner signs with a composite private key held in this process's
// memory, read from wherever the caller loaded it. Its custody is
// user-readable: it does not hold the key in hardware or behind an OS gate, and
// it does not pretend to. It does not read or write the keychain; loading the
// key is the caller's job.
type MemorySigner struct {
	key *compsig.PrivateKey
}

// NewMemorySigner wraps an in-memory composite private key as a Signer.
func NewMemorySigner(key *compsig.PrivateKey) *MemorySigner {
	return &MemorySigner{key: key}
}

// Sign signs the statement bytes as given.
func (s *MemorySigner) Sign(statement []byte) ([]byte, error) {
	return s.key.Sign(statement)
}

// KeyID is the id of the wrapped key.
func (s *MemorySigner) KeyID() string { return s.key.KeyID() }

// Public is the composite public key bytes of the wrapped key.
func (s *MemorySigner) Public() []byte { return s.key.Public() }

// Custody is always user-readable for an in-memory key.
func (s *MemorySigner) Custody() string { return CustodyUserReadable }
