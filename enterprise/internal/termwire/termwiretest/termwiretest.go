// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termwiretest is the browser's side of a terminal, for tests that
// need somebody to talk to. Only tests import it: a host never makes a client
// share, checks a hello or seals a browser's frame. It is written from the
// format on its own and calls no cryptography of package termwire, so a test
// that uses it checks termwire against the format and not against itself.
package termwiretest

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

// Direction is the key and the iv of one direction.
type Direction struct{ Key, IV []byte }

// Seal returns a whole frame with the header h around the plaintext. It fills
// in the length and judges nothing, so a test can make a frame that is
// authentic and wrong.
func (d Direction) Seal(h termwire.Header, plaintext []byte) []byte {
	b := []byte{1, byte(h.Type), 0, 0}
	b = append(b, h.Attachment[:]...)
	b = binary.BigEndian.AppendUint32(b, h.Generation)
	b = binary.BigEndian.AppendUint64(b, h.Epoch)
	b = binary.BigEndian.AppendUint64(b, h.Counter)
	b = binary.BigEndian.AppendUint64(b, h.Position)
	b = binary.BigEndian.AppendUint32(b, uint32(len(plaintext)+16))
	return append(b, d.aead().Seal(nil, d.nonce(h.Counter), plaintext, b)...)
}

// Open returns the plaintext of a frame, by the counter in its own header.
func (d Direction) Open(frame []byte) ([]byte, error) {
	if len(frame) < 52 {
		return nil, errors.New("the frame has no header")
	}
	counter := binary.BigEndian.Uint64(frame[32:])
	return d.aead().Open(nil, d.nonce(counter), frame[52:], frame[:52])
}

func (d Direction) aead() cipher.AEAD {
	block, err := aes.NewCipher(d.Key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func (d Direction) nonce(counter uint64) []byte {
	n := append([]byte(nil), d.IV...)
	for i := range 8 {
		n[len(n)-1-i] ^= byte(counter >> (8 * i))
	}
	return n
}
