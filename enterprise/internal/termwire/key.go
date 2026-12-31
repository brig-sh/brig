// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

// The two parts of a direction's secret, as the key schedule cuts them.
const (
	keySize = 32
	ivSize  = 12
)

// Key is the secret of one direction of one attachment. It also holds which
// side seals with it, for which attachment and under which epoch, so a caller
// cannot pair it with the wrong ones. It prints as a fixed placeholder under
// every verb.
type Key struct {
	from       Side
	attachment AttachmentID
	epoch      uint64
	// secret is a function because fmt looks through everything else. It does
	// not call Format on an unexported field of a caller's struct, nor under
	// %p, and with a verb that does not fit it even follows a pointer.
	secret func() *secret
}

type secret struct {
	key [keySize]byte
	iv  [ivSize]byte
	// sealing is set once a Sealer has the key.
	sealing atomic.Bool
}

const keyPlaceholder = "[terminal key]"

// Format writes the placeholder, whatever the verb. For %p and %T, fmt asks no
// method, and prints nothing secret.
func (Key) Format(f fmt.State, _ rune) { io.WriteString(f, keyPlaceholder) }

var errNoKey = errors.New("the terminal key is empty")

// aead is AES-256-GCM under the key.
func (k Key) aead() (cipher.AEAD, error) {
	if k.secret == nil {
		return nil, errNoKey
	}
	block, err := aes.NewCipher(k.secret().key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// nonce is the iv with its last 8 bytes XORed with the counter. A counter is
// used once under a key, so a nonce is too.
func (k Key) nonce(counter uint64) []byte {
	n := k.secret().iv
	tail := n[ivSize-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^counter)
	return n[:]
}

// allows reports whether h may come from the side of the key: the type is that
// side's, the attachment is the key's, and the position is one the type may
// have.
func (k Key) allows(h Header) bool {
	return types[h.Type].from == k.from && h.Attachment == k.attachment && h.positionAllowed()
}
