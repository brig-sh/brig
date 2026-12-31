// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"time"

	"github.com/google/go-tpm/tpm2"
	"golang.org/x/sys/unix"
)

// devicePath is the kernel's resource manager. It gives each open file its
// own handle space and flushes what a file leaves behind when it closes, so
// Brig shares the TPM with every other user of it. /dev/tpm0 does neither.
const devicePath = "/dev/tpmrm0"

// opTimeout bounds one whole operation: open, create, sign, flush, close.
// A P-384 primary key takes a TPM well under a second to make; the rest is
// room for a TPM that another user of the resource manager keeps busy.
const opTimeout = 15 * time.Second

// maxResponse is the largest response a TPM 2.0 sends, and the size of the
// kernel's buffer for one.
const maxResponse = 4096

// device is one open connection to a TPM: a command in, its response out.
// It is the seam the tests drive with a fake that answers real response
// bytes.
type device interface {
	Send(cmd []byte) ([]byte, error)
	Close() error
}

type fileDevice struct{ f *os.File }

func (d fileDevice) Send(cmd []byte) ([]byte, error) {
	if _, err := d.f.Write(cmd); err != nil {
		return nil, err
	}
	return readResponse(d.f, unix.Read)
}

// readResponse waits for the TPM to answer. Go opens the device non-blocking,
// and there the kernel runs a command after the write returns: until the
// response is ready a read gives 0 bytes and no error, which File.Read reports
// as the end of the file. Here it means wait, and closing f ends the wait.
func readResponse(f *os.File, read func(fd int, p []byte) (int, error)) ([]byte, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, maxResponse)
	var n int
	var rerr error
	err = rc.Read(func(fd uintptr) bool {
		for {
			n, rerr = read(int(fd), buf)
			if rerr != unix.EINTR {
				break
			}
		}
		return n > 0 || (rerr != nil && rerr != unix.EAGAIN)
	})
	if err != nil {
		return nil, err
	}
	if rerr != nil {
		return nil, rerr
	}
	return buf[:n], nil
}

func (d fileDevice) Close() error { return d.f.Close() }

func openDevice() (device, error) {
	f, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		f.Close()
		return nil, fmt.Errorf("%w: %s is not a character device", ErrUnavailable, devicePath)
	}
	return fileDevice{f}, nil
}

// Key is the ECDSA P-384 half of a host key, held by this machine's TPM. It
// is a crypto.Signer: P-384 public key, SHA-384 digests only, ASN.1 DER
// signatures. It holds no handle and no secret, so it is safe for concurrent
// use; each call to Sign is a session of its own with the TPM. On a
// cloud VM's virtual TPM one takes about 40 ms.
type Key struct {
	ref     Ref
	open    func() (device, error)
	timeout time.Duration
}

// Create makes a new key: 32 random bytes for the template, and the primary
// key the TPM derives from them. It first asks the TPM whether it has P-384.
func Create() (*Key, error) {
	return create(openDevice, opTimeout)
}

// Open makes the key a Ref names again and refuses it if the TPM derives
// another public key: then it returns ErrKeyGone.
func Open(ref Ref) (*Key, error) {
	return open(ref, openDevice, opTimeout)
}

func create(dev func() (device, error), timeout time.Duration) (*Key, error) {
	k := &Key{open: dev, timeout: timeout}
	if _, err := rand.Read(k.ref.unique[:]); err != nil {
		return nil, err
	}
	err := k.do(func(t *strictTPM) error {
		if err := hasP384(t); err != nil {
			return err
		}
		pub, err := withPrimary(t, k.ref.unique, nil, nil)
		k.ref.pub = pub
		if ownerClosed(err) {
			return fmt.Errorf("%w: its owner hierarchy has a password or is disabled: %w", ErrUnavailable, err)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return k, nil
}

// ownerClosed reports whether the TPM refused the owner hierarchy itself: it
// has a password, which Brig does not know, or it is disabled. Such a TPM works
// and cannot hold a key for Brig.
func ownerClosed(err error) bool {
	return errors.Is(err, tpm2.TPMRCBadAuth) || errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCHierarchy)
}

func open(ref Ref, dev func() (device, error), timeout time.Duration) (*Key, error) {
	if ref.pub == nil {
		return nil, errors.New("the TPM key reference is empty")
	}
	k := &Key{ref: ref, open: dev, timeout: timeout}
	err := k.do(func(t *strictTPM) error {
		_, err := withPrimary(t, ref.unique, ref.pub, nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return k, nil
}

// Ref is what a record keeps to open this key again.
func (k *Key) Ref() Ref { return k.ref }

// Public is the P-384 public key, an *ecdsa.PublicKey.
func (k *Key) Public() crypto.PublicKey { return k.ref.pub }

// Sign signs a SHA-384 digest inside the TPM and returns an ASN.1 DER
// signature that has been verified with Public. The reader is not used: the
// TPM makes its own nonce.
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != crypto.SHA384.Size() {
		return nil, errors.New("the TPM key signs SHA-384 digests only")
	}
	if k.ref.pub == nil || k.open == nil {
		return nil, errors.New("the TPM key was not made by Create or Open")
	}
	var der []byte
	err := k.do(func(t *strictTPM) error {
		_, err := withPrimary(t, k.ref.unique, k.ref.pub, func(h tpm2.TPMHandle, name tpm2.TPM2BName) error {
			var err error
			der, err = sign(t, h, name, digest)
			return err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(k.ref.pub, digest, der) {
		return nil, errors.New("the TPM returned a signature that does not verify")
	}
	return der, nil
}

var errTimeout = errors.New("the TPM did not answer in time")

// do runs f on a newly opened device and closes it, within the timeout. On a
// timeout the device is closed under f, which unblocks a read of the device;
// the resource manager flushes what f left when the file closes.
func (k *Key) do(f func(*strictTPM) error) error {
	dev, err := k.open()
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- f(&strictTPM{dev: dev}) }()
	timer := time.NewTimer(k.timeout)
	defer timer.Stop()
	select {
	case err = <-done:
	case <-timer.C:
		err = errTimeout
	}
	dev.Close()
	return err
}

// template is the public area of the key: ECC P-384, ECDSA with SHA-384, a
// signing key that is not restricted, made and kept inside this TPM.
func template(unique [uniqueSize]byte) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			// The key has an empty auth, so the lockout that guards against
			// guessing one gives it nothing, and without this any other user
			// of the TPM could bring on a lockout in which it cannot sign. It
			// is part of what the key is derived from: to change any of these
			// is to lose every key made so far.
			NoDA:        true,
			SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA384}),
			},
			CurveID: tpm2.TPMECCNistP384,
			KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: slices.Clone(unique[:])},
		}),
	}
}

// withPrimary makes the primary key, calls use, if any, with its handle, and
// flushes it on every path, the failed ones included. It returns the public
// key the TPM made, after checking that the TPM made the key the template
// asks for and, if want is set, that it is want: if not, the key is gone, and
// use is not called.
func withPrimary(t *strictTPM, unique [uniqueSize]byte, want *ecdsa.PublicKey, use func(tpm2.TPMHandle, tpm2.TPM2BName) error) (*ecdsa.PublicKey, error) {
	tmpl := template(unique)
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(tmpl),
	}.Execute(t)
	if err == nil {
		err = t.exact(1, tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.CreationData), tpm2.Marshal(rsp.CreationHash),
			tpm2.Marshal(rsp.CreationTicket), tpm2.Marshal(rsp.Name))
	}
	if err != nil {
		// The response was refused, but the key may be live all the same. If
		// not even its handle can be read, the resource manager flushes it
		// when the device closes.
		if h, ok := t.createdHandle(); ok {
			flush(t, h)
		}
		return nil, fmt.Errorf("the TPM did not make the key: %w", err)
	}
	pub, err := publicKey(rsp.OutPublic, tmpl)
	switch {
	case err != nil:
	case want != nil && !pub.Equal(want):
		err = ErrKeyGone
	case use != nil:
		err = use(rsp.ObjectHandle, rsp.Name)
	}
	if ferr := flush(t, rsp.ObjectHandle); err == nil && ferr != nil {
		err = fmt.Errorf("the TPM did not flush the key: %w", ferr)
	}
	return pub, err
}

func flush(t *strictTPM, h tpm2.TPMHandle) error {
	_, err := tpm2.FlushContext{FlushHandle: h}.Execute(t)
	if err == nil {
		err = t.exact(0)
	}
	return err
}

// publicKey reads the point out of the public area the TPM returned, and
// refuses an area that is not the template with the point in place of the
// unique value: another curve, scheme or attribute is not the key asked for.
func publicKey(out tpm2.TPM2BPublic, tmpl tpm2.TPMTPublic) (*ecdsa.PublicKey, error) {
	raw := out.Bytes()
	got, err := tpm2.Unmarshal[tpm2.TPMTPublic](raw)
	if err != nil || !bytes.Equal(tpm2.Marshal(got), raw) {
		return nil, errors.New("the TPM returned a public area that does not parse")
	}
	point, err := got.Unique.ECC()
	if err != nil {
		return nil, errors.New("the TPM returned a key that is not ECC")
	}
	asked := tmpl
	asked.Unique = got.Unique
	if !bytes.Equal(tpm2.Marshal(asked), raw) {
		return nil, errors.New("the TPM returned a key other than the template: not ECDSA P-384 with SHA-384")
	}
	const n = 48
	x, y := point.X.Buffer, point.Y.Buffer
	if len(x) > n || len(y) > n {
		return nil, errors.New("the TPM returned a point that is not on P-384")
	}
	enc := make([]byte, pointSize)
	enc[0] = 4
	copy(enc[1+n-len(x):1+n], x)
	copy(enc[1+2*n-len(y):], y)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), enc)
	if err != nil {
		return nil, errors.New("the TPM returned a point that is not on P-384")
	}
	return pub, nil
}

func sign(t *strictTPM, h tpm2.TPMHandle, name tpm2.TPM2BName, digest []byte) ([]byte, error) {
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: h, Name: name, Auth: tpm2.PasswordAuth(nil)},
		Digest:     tpm2.TPM2BDigest{Buffer: digest},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(t)
	if err == nil {
		err = t.exact(0, tpm2.Marshal(rsp.Signature))
	}
	if err != nil {
		return nil, fmt.Errorf("the TPM did not sign: %w", err)
	}
	if rsp.Signature.SigAlg != tpm2.TPMAlgECDSA {
		return nil, errors.New("the TPM signed with a scheme other than ECDSA")
	}
	sig, err := rsp.Signature.Signature.ECDSA()
	if err != nil || sig.Hash != tpm2.TPMAlgSHA384 {
		return nil, errors.New("the TPM signed with a hash other than SHA-384")
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig.SignatureR.Buffer),
		new(big.Int).SetBytes(sig.SignatureS.Buffer),
	})
}

// hasP384 asks the TPM for its ECC curves. A TPM without P-384 cannot hold
// this key, which is a TPM Brig cannot use, not a fault.
func hasP384(t *strictTPM) error {
	rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapECCCurves, PropertyCount: 64}.Execute(t)
	if err == nil {
		more := []byte{0}
		if rsp.MoreData {
			more[0] = 1
		}
		err = t.exact(0, more, tpm2.Marshal(rsp.CapabilityData))
	}
	if err != nil {
		return fmt.Errorf("the TPM did not list its curves: %w", err)
	}
	curves, err := rsp.CapabilityData.Data.ECCCurves()
	if err != nil {
		return errors.New("the TPM answered with another capability than its curves")
	}
	if !slices.Contains(curves.ECCCurves, tpm2.TPMECCNistP384) {
		return fmt.Errorf("%w: the TPM has no ECC P-384", ErrUnavailable)
	}
	return nil
}

// strictTPM checks the frame of every response before go-tpm reads it, and
// keeps it so exact can check the parameters after: go-tpm checks neither the
// tag nor the size field, and ignores bytes after the parameters it reads.
type strictTPM struct {
	dev device
	// raw is the last response as it came; last is the same response once
	// its frame has passed.
	raw, last []byte
}

const headerSize = 10

func (t *strictTPM) Send(cmd []byte) ([]byte, error) {
	t.raw, t.last = nil, nil
	if len(cmd) < headerSize {
		return nil, errors.New("a TPM command is shorter than its header")
	}
	rsp, err := t.dev.Send(cmd)
	if err != nil {
		return nil, err
	}
	t.raw = rsp
	if len(rsp) < headerSize {
		return nil, errors.New("the TPM response is shorter than its header")
	}
	if int(binary.BigEndian.Uint32(rsp[2:6])) != len(rsp) {
		return nil, errors.New("the TPM response size does not match its length")
	}
	tag := tpm2.TPMST(binary.BigEndian.Uint16(rsp[0:2]))
	rc := binary.BigEndian.Uint32(rsp[6:10])
	switch {
	case rc != 0 && (tag != tpm2.TPMSTNoSessions || len(rsp) != headerSize):
		return nil, errors.New("the TPM error response is not a bare header")
	case rc == 0 && tag != tpm2.TPMST(binary.BigEndian.Uint16(cmd[0:2])):
		return nil, errors.New("the TPM response tag does not match the command")
	}
	t.last = rsp
	return rsp, nil
}

// exact checks that the last response holds the given number of handles and
// then exactly the given parameters, as go-tpm marshals them back: nothing
// after them, and nothing encoded in a way the TPM would not encode it. In a
// response with sessions, go-tpm has already refused bytes after the session
// area, so the declared parameter size is the one thing left to check.
func (t *strictTPM) exact(handles int, params ...[]byte) error {
	rsp := t.last
	if rsp == nil {
		return errors.New("no TPM response to check")
	}
	want := bytes.Join(params, nil)
	body := rsp[headerSize:]
	if len(body) < 4*handles {
		return errors.New("the TPM response is shorter than its handles")
	}
	body = body[4*handles:]
	if tpm2.TPMST(binary.BigEndian.Uint16(rsp[0:2])) == tpm2.TPMSTSessions {
		if len(body) < 4 || int(binary.BigEndian.Uint32(body)) != len(want) {
			return errUnaccounted
		}
		body = body[4 : 4+len(want)]
	}
	if !bytes.Equal(body, want) {
		return errUnaccounted
	}
	return nil
}

var errUnaccounted = errors.New("the TPM response has bytes its parameters do not account for")

// createdHandle is the object handle in the last successful response, when
// there is one: the key may be live in the TPM even if the response around it
// was refused, and it is flushed all the same.
func (t *strictTPM) createdHandle() (tpm2.TPMHandle, bool) {
	rsp := t.raw
	if len(rsp) < headerSize+4 || binary.BigEndian.Uint32(rsp[6:10]) != 0 {
		return 0, false
	}
	h := tpm2.TPMHandle(binary.BigEndian.Uint32(rsp[headerSize:]))
	return h, h>>24 == tpm2.TPMHandle(tpm2.TPMHTTransient)
}
