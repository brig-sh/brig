// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/big"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// fakeTPM answers the four commands this package sends with response bytes
// laid out as a TPM 2.0 lays them out. It derives a primary key from its seed
// and the template, as a TPM does, so the same template gives the same key
// until the seed changes, which is what clearing the TPM does. Its fields
// below the mutex are the faults a test plants.
type fakeTPM struct {
	mu     sync.Mutex
	seed   [32]byte
	live   map[tpm2.TPMHandle]*ecdsa.PrivateKey
	next   tpm2.TPMHandle
	calls  []tpm2.TPMCC
	opened int
	closed int
	// rmFlushed counts the objects the resource manager flushed because a
	// connection closed with them still loaded: Brig did not flush them.
	rmFlushed int

	curves []tpm2.TPMECCCurve
	signRC tpm2.TPMRC
	// primaryRC, when set, is the answer to every CreatePrimary.
	primaryRC tpm2.TPMRC
	badSig    bool
	p256      bool
	mutate    func(cc tpm2.TPMCC, rsp []byte) []byte
}

func newFake(t *testing.T) *fakeTPM {
	t.Helper()
	f := &fakeTPM{live: map[tpm2.TPMHandle]*ecdsa.PrivateKey{}, next: 0x80000000,
		curves: []tpm2.TPMECCCurve{tpm2.TPMECCNistP256, tpm2.TPMECCNistP384}}
	if _, err := rand.Read(f.seed[:]); err != nil {
		t.Fatal(err)
	}
	return f
}

// clear is TPM2_Clear: a new owner seed, so every primary key changes.
func (f *fakeTPM) clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	rand.Read(f.seed[:])
}

func (f *fakeTPM) open() (device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened++
	return &fakeConn{f: f}, nil
}

// liveCount is the transient objects still in the TPM.
func (f *fakeTPM) liveCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.live)
}

// leftOver is the objects Brig did not flush itself: those still loaded, and
// those the resource manager flushed for it when the device closed.
func (f *fakeTPM) leftOver() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.live) + f.rmFlushed
}

func (f *fakeTPM) sent(cc tpm2.TPMCC) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == cc {
			n++
		}
	}
	return n
}

// fakeConn is one open file of /dev/tpmrm0. Like the resource manager, it
// flushes on close the objects loaded through it.
type fakeConn struct {
	f      *fakeTPM
	closed bool
	mine   []tpm2.TPMHandle
}

func (c *fakeConn) Close() error {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.f.closed++
		for _, h := range c.mine {
			if _, ok := c.f.live[h]; ok {
				delete(c.f.live, h)
				c.f.rmFlushed++
			}
		}
	}
	return nil
}

func (c *fakeConn) Send(cmd []byte) ([]byte, error) {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.closed {
		return nil, errors.New("closed")
	}
	cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
	f.calls = append(f.calls, cc)
	var rsp []byte
	switch cc {
	case tpm2.TPMCCCreatePrimary:
		rsp = f.createPrimary(cmd)
		if len(rsp) >= headerSize+4 && binary.BigEndian.Uint32(rsp[6:10]) == 0 {
			c.mine = append(c.mine, tpm2.TPMHandle(binary.BigEndian.Uint32(rsp[headerSize:])))
		}
	case tpm2.TPMCCSign:
		rsp = f.sign(cmd)
	case tpm2.TPMCCFlushContext:
		h := tpm2.TPMHandle(binary.BigEndian.Uint32(cmd[10:14]))
		if _, ok := f.live[h]; !ok {
			rsp = errorRsp(tpm2.TPMRCHandle)
		} else {
			delete(f.live, h)
			rsp = frame(tpm2.TPMSTNoSessions, nil)
		}
	case tpm2.TPMCCGetCapability:
		data := tpm2.TPMSCapabilityData{Capability: tpm2.TPMCapECCCurves,
			Data: tpm2.NewTPMUCapabilities(tpm2.TPMCapECCCurves, &tpm2.TPMLECCCurve{ECCCurves: f.curves})}
		rsp = frame(tpm2.TPMSTNoSessions, append([]byte{0}, tpm2.Marshal(data)...))
	default:
		rsp = errorRsp(tpm2.TPMRCFailure)
	}
	if f.mutate != nil {
		rsp = f.mutate(cc, rsp)
	}
	return rsp, nil
}

// frame puts the header on a response body.
func frame(tag tpm2.TPMST, body []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(tag))
	out = binary.BigEndian.AppendUint32(out, uint32(headerSize+len(body)))
	out = binary.BigEndian.AppendUint32(out, 0)
	return append(out, body...)
}

func errorRsp(rc tpm2.TPMRC) []byte {
	out := frame(tpm2.TPMSTNoSessions, nil)
	binary.BigEndian.PutUint32(out[6:10], uint32(rc))
	return out
}

// withSession is a response body with handles, the parameter size, the
// parameters, and the response of one password session: an empty nonce,
// continueSession, an empty HMAC.
func withSession(handles, params []byte) []byte {
	body := append(append([]byte(nil), handles...), binary.BigEndian.AppendUint32(nil, uint32(len(params)))...)
	body = append(body, params...)
	return frame(tpm2.TPMSTSessions, append(body, 0, 0, 1, 0, 0))
}

// readAuthArea skips the handles and the authorization area of a command
// with sessions and returns the parameters.
func readAuthArea(cmd []byte, handles int) []byte {
	off := headerSize + 4*handles
	size := int(binary.BigEndian.Uint32(cmd[off:]))
	return cmd[off+4+size:]
}

func read2B(b []byte) (val, rest []byte) {
	n := int(binary.BigEndian.Uint16(b))
	return b[2 : 2+n], b[2+n:]
}

func (f *fakeTPM) createPrimary(cmd []byte) []byte {
	if f.primaryRC != 0 {
		return errorRsp(f.primaryRC)
	}
	params := readAuthArea(cmd, 1)
	_, params = read2B(params) // inSensitive
	pubBytes, _ := read2B(params)
	tmpl, err := tpm2.Unmarshal[tpm2.TPMTPublic](pubBytes)
	if err != nil {
		return errorRsp(tpm2.TPMRCValue)
	}
	curve, size := elliptic.P384(), 48
	if f.p256 {
		curve, size = elliptic.P256(), 32
	}
	// The key is a function of the seed and the template, as in a TPM.
	sum := sha512.Sum384(append(f.seed[:], pubBytes...))
	d := new(big.Int).SetBytes(sum[:size])
	d.Mod(d, new(big.Int).Sub(curve.Params().N, big.NewInt(1))).Add(d, big.NewInt(1))
	key, err := ecdsa.ParseRawPrivateKey(curve, d.FillBytes(make([]byte, size)))
	if err != nil {
		return errorRsp(tpm2.TPMRCFailure)
	}
	point, _ := key.PublicKey.Bytes()
	out := *tmpl
	if f.p256 {
		parms, _ := out.Parameters.ECCDetail()
		p := *parms
		p.CurveID = tpm2.TPMECCNistP256
		out.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &p)
	}
	out.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: point[1 : 1+size]},
		Y: tpm2.TPM2BECCParameter{Buffer: point[1+size:]},
	})
	outPub := tpm2.Marshal(out)
	name := sha256.Sum256(outPub)
	h := f.next
	f.next++
	f.live[h] = key
	creation := tpm2.Marshal(tpm2.New2B(tpm2.TPMSCreationData{
		ParentNameAlg: tpm2.TPMAlgNull,
		ParentName:    tpm2.TPM2BName{Buffer: binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner))},
	}))
	hash := sha256.Sum256(creation)
	params = bytes.Join([][]byte{
		tpm2.Marshal(tpm2.New2B(out)),
		creation,
		tpm2.Marshal(tpm2.TPM2BDigest{Buffer: hash[:]}),
		tpm2.Marshal(tpm2.TPMTTKCreation{Tag: tpm2.TPMSTCreation, Hierarchy: tpm2.TPMRHOwner, Digest: tpm2.TPM2BDigest{Buffer: hash[:]}}),
		tpm2.Marshal(tpm2.TPM2BName{Buffer: append([]byte{0, 0x0b}, name[:]...)}),
	}, nil)
	return withSession(binary.BigEndian.AppendUint32(nil, uint32(h)), params)
}

func (f *fakeTPM) sign(cmd []byte) []byte {
	key, ok := f.live[tpm2.TPMHandle(binary.BigEndian.Uint32(cmd[10:14]))]
	if !ok {
		return errorRsp(tpm2.TPMRCHandle)
	}
	if f.signRC != 0 {
		return errorRsp(f.signRC)
	}
	digest, _ := read2B(readAuthArea(cmd, 1))
	if f.badSig {
		digest = append([]byte{1}, digest[1:]...)
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return errorRsp(tpm2.TPMRCFailure)
	}
	sig := tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
		Hash:       tpm2.TPMAlgSHA384,
		SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 48))},
		SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 48))},
	})}
	return withSession(nil, tpm2.Marshal(sig))
}
