// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

// What the tests see beyond the API: a stream that starts in the middle, as the
// vectors have it, and a key from its parts.

// NewKey makes a key from its parts.
func NewKey(from Side, attachment AttachmentID, epoch uint64, key, iv []byte) Key {
	s := &secret{}
	copy(s.key[:], key)
	copy(s.iv[:], iv)
	return Key{from: from, attachment: attachment, epoch: epoch, secret: func() *secret { return s }}
}

// Parts returns the key and the iv.
func (k Key) Parts() (key, iv []byte) { return k.secret().key[:], k.secret().iv[:] }

// NewOpenerAt is an opener whose next counter is next.
func NewOpenerAt(k Key, next uint64) (*Opener, error) {
	o, err := NewOpener(k)
	if err == nil {
		o.counter.next = next
	}
	return o, err
}

// NewSealerAt is a sealer whose next counter is next. It takes a key that
// already has a sealer.
func NewSealerAt(k Key, next uint64) (*Sealer, error) {
	aead, err := k.aead()
	return &Sealer{key: k, seal: aead.Seal, counter: counter{next: next}}, err
}

// The steps of an exchange, so that a test can fix the host's private values
// and compare what lies between the shares and the keys.
var (
	AnswerGrantWith = answerGrant
	AnswerShare     = answerShare
	Transcript      = transcript
	Extract         = extract
)
