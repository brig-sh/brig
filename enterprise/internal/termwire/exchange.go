// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The labels of the key schedule. The two infos differ, so the two directions
// have different keys.
const (
	transcriptLabel = "brig.terminal/v1\x00"
	browserInfo     = "brig.terminal/v1 client"
	hostInfo        = "brig.terminal/v1 host"
)

// Keys are the two keys of an attachment. The host opens the browser's frames
// with Browser and seals its own with Host.
type Keys struct {
	Browser Key // of the frames that the browser sends
	Host    Key // of the frames that the host sends
}

// Answer is the host's half of an exchange.
type Answer struct {
	Hello     []byte // the exact bytes that were signed
	Signature []byte
	Keys      Keys
}

// AnswerGrant answers the first grant of an attachment: it makes the host's
// share, signs the hello that carries it and derives the keys of both
// directions. The host's private values are fresh for each call, and nothing
// holds them after it.
//
// grant is the exact signed bytes and g is what CheckTerminalGrant returned for
// them. The two must belong together: both sides hash the bytes into the keys,
// so with other bytes no frame opens. The caller runs CheckFirstGrant before.
//
// It refuses a grant whose serial is not 1 as bad_renewal: a renewal keeps the
// keys it has. It refuses a client share that has the wrong length, whose
// point is off the curve or whose encapsulation key fails the check of FIPS 203
// as malformed.
func AnswerGrant(grant []byte, g hoststmt.TerminalGrant, generation uint32, signer hoststmt.Signer) (Answer, error) {
	point, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return Answer{}, err
	}
	return answerGrant(grant, g, generation, signer, point, (*mlkem.EncapsulationKey1024).Encapsulate)
}

// answerGrant takes the host's private values, so that a test can run the
// vectors, which fix them.
func answerGrant(grant []byte, g hoststmt.TerminalGrant, generation uint32, signer hoststmt.Signer,
	point *ecdh.PrivateKey, encapsulate func(*mlkem.EncapsulationKey1024) (shared, ciphertext []byte)) (Answer, error) {
	if g.Serial != 1 {
		return Answer{}, ErrBadRenewal
	}
	attachment, err := ParseAttachmentID(g.Attachment)
	if err != nil {
		return Answer{}, err
	}
	share, shared, err := answerShare(g.ClientShare, point, encapsulate)
	if err != nil {
		return Answer{}, err
	}
	defer clear(shared)
	digest := sha256.Sum256(grant)
	hello, signature, err := hoststmt.SignTerminalHostHello(hoststmt.TerminalHostHello{
		TerminalAttachment: g.TerminalAttachment,
		Generation:         int64(generation),
		GrantSHA256:        hex.EncodeToString(digest[:]),
		HostShare:          share,
	}, signer)
	if err != nil {
		return Answer{}, err
	}
	prk, err := extract(shared, transcript(grant, hello))
	if err != nil {
		return Answer{}, err
	}
	defer clear(prk)
	keys := Keys{
		Browser: Key{from: Browser, attachment: attachment, epoch: g.Epoch},
		Host:    Key{from: Host, attachment: attachment, epoch: g.Epoch},
	}
	if keys.Browser.secret, err = expand(prk, browserInfo); err != nil {
		return Answer{}, err
	}
	if keys.Host.secret, err = expand(prk, hostInfo); err != nil {
		return Answer{}, err
	}
	return Answer{Hello: hello, Signature: signature, Keys: keys}, nil
}

// answerShare reads the client's share, an ML-KEM-1024 encapsulation key and an
// uncompressed P-384 point, and returns the host's share for it, a ciphertext
// and a point, with the shared secret of both halves: the ML-KEM secret and
// then the x coordinate of ECDH. Both halves must be broken to read a session.
func answerShare(client []byte, point *ecdh.PrivateKey, encapsulate func(*mlkem.EncapsulationKey1024) (shared, ciphertext []byte)) (share, secret []byte, err error) {
	if len(client) != hoststmt.TerminalShareSize {
		return nil, nil, ErrMalformed
	}
	kem, err := mlkem.NewEncapsulationKey1024(client[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		return nil, nil, ErrMalformed
	}
	peer, err := ecdh.P384().NewPublicKey(client[mlkem.EncapsulationKeySize1024:])
	if err != nil {
		return nil, nil, ErrMalformed
	}
	x, err := point.ECDH(peer)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	defer clear(x)
	shared, ciphertext := encapsulate(kem)
	defer clear(shared)
	share = append(ciphertext, point.PublicKey().Bytes()...)
	return share, append(append(make([]byte, 0, len(shared)+len(x)), shared...), x...), nil
}

// transcript is the hash of the two statements as they were signed, each behind
// its length. The grant holds the client's share and the hello the host's, so
// a server in the middle that changes a share, the role or the epoch leaves
// the two sides with different keys.
func transcript(grant, hello []byte) []byte {
	h := sha512.New384()
	h.Write([]byte(transcriptLabel))
	for _, statement := range [][]byte{grant, hello} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(statement)))
		h.Write(n[:])
		h.Write(statement)
	}
	return h.Sum(nil)
}

// extract is HKDF-Extract with SHA-384 and the transcript as the salt.
func extract(secret, transcript []byte) ([]byte, error) {
	return hkdf.Extract(sha512.New384, secret, transcript)
}

// expand is HKDF-Expand with SHA-384 for one direction, cut into key and iv.
func expand(prk []byte, info string) (func() *secret, error) {
	b, err := hkdf.Expand(sha512.New384, prk, info, keySize+ivSize)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	s := &secret{}
	copy(s.key[:], b)
	copy(s.iv[:], b[keySize:])
	return func() *secret { return s }, nil
}
