// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/google/go-tpm/tpm2"
)

const testTimeout = 5 * time.Second

func digest(msg string) []byte {
	d := sha512.Sum384([]byte(msg))
	return d[:]
}

func createOn(t *testing.T, f *fakeTPM) *Key {
	t.Helper()
	k, err := create(f.open, testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Create makes a key, Sign signs with it, Open from the string form makes the
// same key, and no transient object is left in the TPM after any of them.
func TestCreateSignOpen(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	if f.sent(tpm2.TPMCCGetCapability) != 1 {
		t.Error("Create did not check the curves")
	}
	d := digest("statement")
	der, err := k.Sign(nil, d, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(k.Public().(*ecdsa.PublicKey), d, der) {
		t.Error("the signature does not verify")
	}
	ref, err := ParseRef(k.Ref().String())
	if err != nil {
		t.Fatal(err)
	}
	again, err := open(ref, f.open, testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Public().(*ecdsa.PublicKey).Equal(k.Public()) {
		t.Error("Open made another key")
	}
	if _, err := again.Sign(nil, d, crypto.SHA384); err != nil {
		t.Fatal(err)
	}
	if n := f.leftOver(); n != 0 {
		t.Errorf("%d transient objects left in the TPM", n)
	}
	if f.opened != f.closed {
		t.Errorf("opened the device %d times, closed it %d", f.opened, f.closed)
	}
	// Two keys from two Creates differ: the 32 bytes are fresh each time.
	if other := createOn(t, f); other.Public().(*ecdsa.PublicKey).Equal(k.Public()) {
		t.Error("two Creates made the same key")
	}
}

// After the TPM is cleared, the same Ref derives another key: Open says the
// key is gone, and so does a Sign on a Key made before the clear.
func TestClearedTPMIsKeyGone(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	f.clear()
	if _, err := open(k.Ref(), f.open, testTimeout); !errors.Is(err, ErrKeyGone) {
		t.Errorf("Open after a clear = %v, want ErrKeyGone", err)
	}
	if _, err := k.Sign(nil, digest("m"), crypto.SHA384); !errors.Is(err, ErrKeyGone) {
		t.Errorf("Sign after a clear = %v, want ErrKeyGone", err)
	}
	if !strings.Contains(ErrKeyGone.Error(), "enroll again") {
		t.Error("ErrKeyGone does not say the host must enroll again")
	}
	if n := f.leftOver(); n != 0 {
		t.Errorf("%d transient objects left in the TPM", n)
	}
}

// A sign the TPM refuses still flushes the key it made for it.
func TestFlushAfterFailedSign(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	f.signRC = tpm2.TPMRCValue
	flushes := f.sent(tpm2.TPMCCFlushContext)
	if _, err := k.Sign(nil, digest("m"), crypto.SHA384); err == nil {
		t.Fatal("a failed sign returned a signature")
	}
	if f.sent(tpm2.TPMCCFlushContext) != flushes+1 || f.leftOver() != 0 {
		t.Error("the key was not flushed after a failed sign")
	}
}

// A TPM that signs with another key, or over another digest, gives no
// signature, and neither does a composite key built on it.
func TestSignatureThatDoesNotVerify(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	f.badSig = true
	if der, err := k.Sign(nil, digest("m"), crypto.SHA384); err == nil || der != nil {
		t.Fatalf("Sign = %x, %v", der, err)
	}
	s, err := NewSigner(make([]byte, 32), k)
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := s.Sign([]byte("statement")); err == nil || sig != nil {
		t.Fatalf("the composite signer signed: %v", err)
	}
	if f.leftOver() != 0 {
		t.Error("a transient object was left")
	}
}

// A TPM without P-384 is a TPM Brig cannot use.
func TestNoP384IsUnavailable(t *testing.T) {
	f := newFake(t)
	f.curves = []tpm2.TPMECCCurve{tpm2.TPMECCNistP256}
	if _, err := create(f.open, testTimeout); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "P-384") {
		t.Errorf("Create = %v, want ErrUnavailable naming P-384", err)
	}
	if f.sent(tpm2.TPMCCCreatePrimary) != 0 {
		t.Error("Create made a key on a TPM without P-384")
	}
}

// A TPM whose owner hierarchy has a password or is disabled is a TPM Brig
// cannot use. The codes are as a TPM sends them, with the session or the
// handle they are about. Any other refusal is a TPM that failed.
func TestClosedOwnerHierarchyIsUnavailable(t *testing.T) {
	const session1, handle1 = 0x900, 0x100
	for name, c := range map[string]struct {
		rc          tpm2.TPMRC
		unavailable bool
	}{
		"password":  {tpm2.TPMRCBadAuth | session1, true},
		"auth fail": {tpm2.TPMRCAuthFail | session1, true},
		"disabled":  {tpm2.TPMRCHierarchy | handle1, true},
		"failure":   {tpm2.TPMRCFailure, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.primaryRC = c.rc
			_, err := create(f.open, testTimeout)
			if err == nil || errors.Is(err, ErrUnavailable) != c.unavailable {
				t.Fatalf("Create = %v, want ErrUnavailable: %v", err, c.unavailable)
			}
			if c.unavailable && !strings.Contains(err.Error(), "owner hierarchy has a password or is disabled") {
				t.Errorf("Create = %v does not name the owner hierarchy", err)
			}
		})
	}
}

// A TPM that makes a key on another curve than the template asks for is
// refused, and the key it made is flushed.
func TestWrongCurveRefused(t *testing.T) {
	f := newFake(t)
	f.p256 = true
	if _, err := create(f.open, testTimeout); err == nil {
		t.Fatal("a P-256 key was accepted")
	}
	if f.leftOver() != 0 {
		t.Error("the refused key was not flushed")
	}
}

// Each response that is out of shape is refused, whatever command it answers,
// and a key the TPM made before a refused response is flushed.
func TestMalformedResponses(t *testing.T) {
	setRC := func(rc tpm2.TPMRC) func([]byte) []byte {
		return func(r []byte) []byte { return errorRsp(rc) }
	}
	faults := map[string]func([]byte) []byte{
		"wrong tag": func(r []byte) []byte {
			binary.BigEndian.PutUint16(r, 0x00c4) // TPM_ST_RSP_COMMAND, a TPM 1.2 tag
			return r
		},
		"swapped session tag": func(r []byte) []byte {
			binary.BigEndian.PutUint16(r, uint16(tpm2.TPMSTNoSessions^tpm2.TPMSTSessions^tpm2.TPMST(binary.BigEndian.Uint16(r))))
			return r
		},
		"short":          func(r []byte) []byte { return r[:6] },
		"short body":     func(r []byte) []byte { return fixSize(r[:len(r)-3]) },
		"size field":     func(r []byte) []byte { binary.BigEndian.PutUint32(r[2:], uint32(len(r)+1)); return r },
		"trailing bytes": func(r []byte) []byte { return fixSize(append(r, 0)) },
		"error code":     setRC(tpm2.TPMRCFailure),
		"error with body": func(r []byte) []byte {
			return fixSize(append(errorRsp(tpm2.TPMRCFailure), 0, 0))
		},
	}
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCGetCapability, tpm2.TPMCCCreatePrimary, tpm2.TPMCCSign, tpm2.TPMCCFlushContext} {
		for name, fault := range faults {
			f := newFake(t)
			var k *Key
			if cc == tpm2.TPMCCSign || cc == tpm2.TPMCCFlushContext {
				k = createOn(t, f)
			}
			f.mutate = func(got tpm2.TPMCC, r []byte) []byte {
				if got == cc {
					return fault(r)
				}
				return r
			}
			var err error
			if k == nil {
				_, err = create(f.open, testTimeout)
			} else {
				_, err = k.Sign(nil, digest("m"), crypto.SHA384)
			}
			if err == nil {
				t.Errorf("%v, %s: accepted", cc, name)
			}
			// Where the response is too broken to name the handle, or is an
			// error the fake sent after it made the key (a real TPM would not
			// have made one), the resource manager flushes it on close.
			if f.liveCount() != 0 {
				t.Errorf("%v, %s: %d transient objects left", cc, name, f.liveCount())
			}
		}
	}
}

// trailing bytes inside the parameter area, with every size field adjusted
// so that only the parameter check can see them.
func TestTrailingBytesInParameters(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	f.mutate = func(cc tpm2.TPMCC, r []byte) []byte {
		if cc != tpm2.TPMCCSign {
			return r
		}
		// Sign: header, parameter size, parameters, 5 bytes of session.
		params := binary.BigEndian.Uint32(r[headerSize:])
		out := append([]byte(nil), r[:headerSize+4+int(params)]...)
		out = append(out, 0xee)
		binary.BigEndian.PutUint32(out[headerSize:], params+1)
		return fixSize(append(out, r[len(r)-5:]...))
	}
	if _, err := k.Sign(nil, digest("m"), crypto.SHA384); err == nil {
		t.Error("a signature with a byte after it inside the parameters was accepted")
	}
	if f.leftOver() != 0 {
		t.Error("a transient object was left")
	}
}

func fixSize(r []byte) []byte {
	binary.BigEndian.PutUint32(r[2:], uint32(len(r)))
	return r
}

// Sign takes SHA-384 digests only.
func TestSignRefusesOtherHashes(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	for name, c := range map[string]struct {
		d []byte
		o crypto.SignerOpts
	}{
		"SHA-256":      {make([]byte, 32), crypto.SHA256},
		"short digest": {make([]byte, 32), crypto.SHA384},
		"no opts":      {digest("m"), nil},
	} {
		if _, err := k.Sign(nil, c.d, c.o); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, err := (&Key{}).Sign(nil, digest("m"), crypto.SHA384); err == nil {
		t.Error("a zero Key signed")
	}
}

// Without the device, or without access to it, the opener says
// ErrUnavailable and names the cause. On a machine with a usable TPM there is
// nothing to check.
func TestOpenDeviceUnavailable(t *testing.T) {
	dev, err := openDevice()
	if err == nil {
		dev.Close()
		t.Skip(devicePath + " is usable here")
	}
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), devicePath) {
		t.Errorf("openDevice = %v, want ErrUnavailable naming %s", err, devicePath)
	}
}

// A TPM that does not answer is bounded by the timeout, and the device is
// closed under it.
func TestTimeout(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	block := make(chan struct{})
	defer close(block)
	k.open = func() (device, error) { return stuckDevice{block}, nil }
	k.timeout = 50 * time.Millisecond
	if _, err := k.Sign(nil, digest("m"), crypto.SHA384); !errors.Is(err, errTimeout) {
		t.Errorf("Sign = %v, want a timeout", err)
	}
}

type stuckDevice struct{ c chan struct{} }

func (d stuckDevice) Send([]byte) ([]byte, error) { <-d.c; return nil, errors.New("closed") }
func (d stuckDevice) Close() error                { return nil }

// Key is safe for concurrent use: each Sign is a session of its own.
func TestConcurrentSign(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			d := digest("m")
			der, err := k.Sign(rand.Reader, d, crypto.SHA384)
			if err == nil && !ecdsa.VerifyASN1(k.Public().(*ecdsa.PublicKey), d, der) {
				err = errors.New("does not verify")
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if f.leftOver() != 0 {
		t.Error("a transient object was left")
	}
}

// The signer over a TPM key reports hardware, signs what the composite
// verifier accepts, and cannot be built without a TPM key; the software
// signer of a key with the same halves still reports user-readable.
func TestSignerCustody(t *testing.T) {
	f := newFake(t)
	k := createOn(t, f)
	seed := make([]byte, 32)
	rand.Read(seed)
	s, err := NewSigner(seed, k)
	if err != nil {
		t.Fatal(err)
	}
	var _ hoststmt.Signer = s
	if s.Custody() != hoststmt.CustodyHardware {
		t.Errorf("Custody = %q", s.Custody())
	}
	pub, err := compsig.ParsePublicKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign([]byte("statement"))
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify([]byte("statement"), sig) || compsig.KeyID(s.Public()) != s.KeyID() {
		t.Error("the hardware signer's signature does not verify")
	}
	for name, bad := range map[string]*Key{"nil": nil, "zero": {}} {
		if _, err := NewSigner(seed, bad); err == nil {
			t.Errorf("%s Key: a hardware signer was built", name)
		}
	}
	soft, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if hoststmt.NewMemorySigner(soft).Custody() != hoststmt.CustodyUserReadable {
		t.Error("a software key does not report user-readable")
	}
}
