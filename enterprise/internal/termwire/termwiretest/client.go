// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwiretest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

// ErrBadHello is the browser's refusal of a hello that does not answer its
// grant. A host never makes it.
var ErrBadHello = hoststmt.NewRefusal("bad_hello", "the hello does not match the grant")

// AttachAnswer is what the deployment told the browser about its attachment.
type AttachAnswer struct {
	Session, BootID, Attachment, Role string
	Epoch                             uint64
}

// Client holds the browser's private values for one attachment.
type Client struct {
	kem   *mlkem.DecapsulationKey1024
	point *ecdh.PrivateKey
}

// NewClient makes a client with fresh private values, and fails the test if it
// cannot.
func NewClient(t testing.TB) *Client {
	t.Helper()
	kem, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	point, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{kem: kem, point: point}
}

// ParseClient makes a client from an ML-KEM seed and a P-384 scalar.
func ParseClient(seed, scalar []byte) (*Client, error) {
	kem, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, err
	}
	point, err := ecdh.P384().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	return &Client{kem: kem, point: point}, nil
}

// Share is the client's share.
func (c *Client) Share() []byte {
	return append(c.kem.EncapsulationKey().Bytes(), c.point.PublicKey().Bytes()...)
}

// CheckHello makes the browser's checks of a hello: its signature and shape,
// then that it answers this grant for the attachment the browser asked for.
func CheckHello(grant, hello, signature []byte, host *compsig.PublicKey, want AttachAnswer) (hoststmt.TerminalHostHello, error) {
	h, err := hoststmt.CheckTerminalHostHello(hello, signature, host)
	if err != nil {
		return h, err
	}
	digest := sha256.Sum256(grant)
	if h.GrantSHA256 != hex.EncodeToString(digest[:]) || want != (AttachAnswer{
		Session: h.Session, BootID: h.BootID, Attachment: h.Attachment, Role: h.Role, Epoch: h.Epoch,
	}) {
		return hoststmt.TerminalHostHello{}, ErrBadHello
	}
	return h, nil
}

// Accept checks the hello as a browser does and derives the keys. It refuses
// a grant that does not hold the client's own share as bad_hello.
func (c *Client) Accept(grant, hello, signature []byte, host *compsig.PublicKey, want AttachAnswer) (Schedule, error) {
	h, err := CheckHello(grant, hello, signature, host, want)
	if err != nil {
		return Schedule{}, err
	}
	var g struct {
		ClientShare []byte `json:"client_share"`
	}
	if json.Unmarshal(grant, &g) != nil || !bytes.Equal(g.ClientShare, c.Share()) {
		return Schedule{}, ErrBadHello
	}
	return c.Derive(grant, hello, h.HostShare)
}

// Schedule is every value on the way from the shares to the keys.
type Schedule struct {
	Transcript, Secret, PRK []byte
	Browser, Host           Direction
}

// Derive runs the key schedule over any grant, hello and share. It checks
// nothing, so a test can go on where a browser would stop.
func (c *Client) Derive(grant, hello, hostShare []byte) (Schedule, error) {
	if len(hostShare) != 1568+97 {
		return Schedule{}, termwire.ErrMalformed
	}
	peer, err := ecdh.P384().NewPublicKey(hostShare[1568:])
	if err != nil {
		return Schedule{}, termwire.ErrMalformed
	}
	x, err := c.point.ECDH(peer)
	if err != nil {
		return Schedule{}, termwire.ErrMalformed
	}
	shared, err := c.kem.Decapsulate(hostShare[:1568])
	if err != nil {
		return Schedule{}, termwire.ErrMalformed
	}
	in := []byte("brig.terminal/v1\x00")
	in = append(binary.BigEndian.AppendUint32(in, uint32(len(grant))), grant...)
	in = append(binary.BigEndian.AppendUint32(in, uint32(len(hello))), hello...)
	transcript := sha512.Sum384(in)
	secret := append(shared, x...)
	// HKDF by hand: extract is one HMAC, and one block of expand is enough.
	prk := mac(transcript[:], secret)
	direction := func(info string) Direction {
		okm := mac(prk, append([]byte(info), 1))
		return Direction{Key: okm[:32], IV: okm[32:44]}
	}
	return Schedule{
		Transcript: transcript[:], Secret: secret, PRK: prk,
		Browser: direction("brig.terminal/v1 client"), Host: direction("brig.terminal/v1 host"),
	}, nil
}

func mac(key, message []byte) []byte {
	h := hmac.New(sha512.New384, key)
	h.Write(message)
	return h.Sum(nil)
}
