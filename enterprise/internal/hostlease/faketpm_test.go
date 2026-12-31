// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
	"syscall"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/tpmkey"
)

// fakeTPM stands in for a machine's TPM: it keeps the ECDSA keys it made by
// their Ref, so another fakeTPM, like another machine, has none of them.
type fakeTPM struct {
	mu sync.Mutex
	// createErr fails Create, openErr fails Open, signErr fails each signature.
	createErr, openErr, signErr error
	// cleared makes every key gone, as a TPM clear does.
	cleared bool
	// badSig makes the ECDSA half sign the wrong digest; wrongPub makes the
	// signer report the public key of another key.
	badSig, wrongPub bool
	keys             map[string]*ecdsa.PrivateKey
	creates, opens   int
}

func (f *fakeTPM) Create() (TPMKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	if f.createErr != nil {
		return nil, f.createErr
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	unique := make([]byte, 32)
	rand.Read(unique)
	point, _ := ec.PublicKey.Bytes()
	ref, err := tpmkey.ParseRef("tpm-p384-v1:" + base64.RawURLEncoding.EncodeToString(append(unique, point...)))
	if err != nil {
		return nil, err
	}
	if f.keys == nil {
		f.keys = map[string]*ecdsa.PrivateKey{}
	}
	f.keys[ref.String()] = ec
	return fakeTPMKey{f, ref, ec}, nil
}

func (f *fakeTPM) Open(ref tpmkey.Ref) (TPMKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	if f.openErr != nil {
		return nil, f.openErr
	}
	ec, ok := f.keys[ref.String()]
	if !ok || f.cleared {
		return nil, tpmkey.ErrKeyGone
	}
	return fakeTPMKey{f, ref, ec}, nil
}

type fakeTPMKey struct {
	f   *fakeTPM
	ref tpmkey.Ref
	ec  *ecdsa.PrivateKey
}

func (k fakeTPMKey) Ref() tpmkey.Ref { return k.ref }

func (k fakeTPMKey) Signer(seed []byte) (HostSigner, error) {
	key, err := compsig.NewPrivateKey(seed, fakeEC(k))
	if err != nil {
		return nil, err
	}
	s := fakeHWSigner{key: key, pub: key.Public()}
	if k.f.wrongPub {
		other, _ := compsig.GenerateKey()
		s.pub = other.Public()
	}
	return s, nil
}

// fakeEC is the ECDSA half as the TPM holds it: it signs only while the TPM
// still makes the key.
type fakeEC fakeTPMKey

func (e fakeEC) Public() crypto.PublicKey { return &e.ec.PublicKey }

func (e fakeEC) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	switch {
	case e.f.signErr != nil:
		return nil, e.f.signErr
	case e.f.cleared:
		return nil, tpmkey.ErrKeyGone
	case e.f.badSig:
		digest = make([]byte, len(digest))
	}
	return e.ec.Sign(r, digest, opts)
}

// fakeHWSigner reports hardware, as tpmkey.Signer does.
type fakeHWSigner struct {
	key *compsig.PrivateKey
	pub []byte
}

func (s fakeHWSigner) Sign(m []byte) ([]byte, error) { return s.key.Sign(m) }
func (s fakeHWSigner) KeyID() string                 { return compsig.KeyID(s.pub) }
func (s fakeHWSigner) Public() []byte                { return s.pub }
func (s fakeHWSigner) Custody() string               { return hoststmt.CustodyHardware }

// noTPM are the ErrUnavailable errors tpmkey returns, as it words them.
var noTPM = map[string]error{
	"no device": fmt.Errorf("%w: %w", tpmkey.ErrUnavailable,
		&fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: syscall.ENOENT}),
	"no permission": fmt.Errorf("%w: %w", tpmkey.ErrUnavailable,
		&fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: syscall.EACCES}),
	"not a device": fmt.Errorf("%w: /dev/tpmrm0 is not a character device", tpmkey.ErrUnavailable),
	"no P-384":     fmt.Errorf("%w: the TPM has no ECC P-384", tpmkey.ErrUnavailable),
}

// tpmRecord is a managed record whose key the fake TPM f holds.
func tpmRecord(t *testing.T, f *fakeTPM) HostRecord {
	t.Helper()
	k, err := f.Create()
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, compsig.SeedSize)
	rand.Read(seed)
	s, err := k.Signer(seed)
	if err != nil {
		t.Fatal(err)
	}
	return HostRecord{
		Deployment: "https://cr.example", ConnectorID: "c1", Host: "web-1", MachineID: "MACHINE-1",
		HostKey: testHostKey, Managed: true,
		ReportingKeyID: s.KeyID(), ReportingKey: encodeTPMKey(seed, k.Ref()), ReportingCustody: s.Custody(),
	}
}

// signs signs a statement with s and verifies it against s.Public.
func signs(t *testing.T, s HostSigner) error {
	t.Helper()
	sig, err := s.Sign([]byte("statement"))
	if err != nil {
		return err
	}
	pub, err := compsig.ParsePublicKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify([]byte("statement"), sig) {
		return errors.New("the signature does not verify")
	}
	return nil
}
