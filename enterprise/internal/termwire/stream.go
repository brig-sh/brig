// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import (
	"errors"
	"math"
)

// Frame is a frame that opened: its header is authentic and its payload has
// the shape its type requires.
type Frame struct {
	Header  Header
	Payload Payload
}

// counter is the counter of one direction. It starts at 0 and goes up by one
// for each frame. After the last value there is no next one: it does not wrap,
// because a counter used twice is a nonce used twice.
type counter struct {
	next  uint64
	spent bool
}

func (c *counter) advance() {
	if c.next == math.MaxUint64 {
		c.spent = true
		return
	}
	c.next++
}

// Sealer makes the frames of one direction. It is not for use from two
// goroutines: the reader takes frames only in the order they were sealed, so
// one goroutine must seal and send.
type Sealer struct {
	key Key
	// seal is the method and not the cipher, which holds the key in a form
	// that fmt could print.
	seal    func(dst, nonce, plaintext, header []byte) []byte
	counter counter
}

// NewSealer returns the sealer of the host's key, and refuses the browser's:
// the browser seals with that one, and a second sealer would start at counter 0
// again and use every nonce twice. For the same reason a key gives one sealer
// only.
func NewSealer(k Key) (*Sealer, error) {
	aead, err := k.aead()
	if err != nil {
		return nil, err
	}
	if k.from != Host {
		return nil, errors.New("the terminal key is the browser's to seal with")
	}
	if k.secret().sealing.Swap(true) {
		return nil, errors.New("the terminal key already has a sealer")
	}
	return &Sealer{key: k, seal: aead.Seal}, nil
}

// Seal returns the next frame of the direction, whole. It refuses a frame that
// the reader would refuse, with the word the reader would use, and a
// generation that no program can have, as bad_frame. A refused frame uses no
// counter, so the sealer goes on. After the last counter it refuses every
// frame as broken_stream.
func (s *Sealer) Seal(generation uint32, position uint64, p Payload) ([]byte, error) {
	if s.counter.spent {
		return nil, ErrBrokenStream
	}
	plaintext, err := payloadBytes(p)
	if err != nil {
		return nil, err
	}
	h := Header{
		Type:       p.Type(),
		Attachment: s.key.attachment,
		Generation: generation,
		Epoch:      s.key.epoch,
		Counter:    s.counter.next,
		Position:   position,
	}
	// The reader checks the length with the header, before the payload.
	if !s.key.allows(h) || !validGeneration(generation) || len(plaintext) > MaxPlaintextSize {
		return nil, ErrBadFrame
	}
	if _, err := DecodePayload(h.Type, plaintext); err != nil {
		return nil, err
	}
	h.Length = uint32(len(plaintext) + TagSize)
	header, err := h.Encode()
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, HeaderSize+int(h.Length))
	frame = append(frame, header...)
	frame = s.seal(frame, s.key.nonce(h.Counter), plaintext, header)
	s.counter.advance()
	return frame, nil
}

// Opener opens the frames of one direction, in order. It is not for use from
// two goroutines.
type Opener struct {
	key     Key
	unseal  func(dst, nonce, sealed, header []byte) ([]byte, error) // as in Sealer
	counter counter
	// refused is the first refusal. The stream cannot be trusted after it.
	refused error
}

// NewOpener returns the opener of the key's direction.
func NewOpener(k Key) (*Opener, error) {
	aead, err := k.aead()
	if err != nil {
		return nil, err
	}
	return &Opener{key: k, unseal: aead.Open}, nil
}

// Open opens message, one whole frame. It checks, in this order:
//
//  1. bad_frame, unsupported_version: the header alone, as DecodeHeader does
//  2. broken_stream: the counter is the next one, so a frame that was dropped,
//     repeated or moved ends the stream
//  3. bad_payload: the payload opens, with the header as associated data
//  4. bad_frame: the type is the sending side's, the attachment is the key's,
//     and the position is one the type may have
//  5. malformed: the plaintext is what the type requires
//
// The first refusal ends the stream: every later call gives the same refusal,
// whatever it is handed. The epoch and the rules that follow it take what is
// known of the attachment. See Rules.
func (o *Opener) Open(message []byte) (Frame, error) {
	if o.refused != nil {
		return Frame{}, o.refused
	}
	f, err := o.open(message)
	if err != nil {
		o.refused = err
		return Frame{}, err
	}
	o.counter.advance()
	return f, nil
}

func (o *Opener) open(message []byte) (Frame, error) {
	h, err := DecodeHeader(message)
	if err != nil {
		return Frame{}, err
	}
	if o.counter.spent || h.Counter != o.counter.next {
		return Frame{}, ErrBrokenStream
	}
	plaintext, err := o.unseal(nil, o.key.nonce(h.Counter), message[HeaderSize:], message[:HeaderSize])
	if err != nil {
		return Frame{}, ErrBadPayload
	}
	if !o.key.allows(h) {
		return Frame{}, ErrBadFrame
	}
	p, err := DecodePayload(h.Type, plaintext)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Header: h, Payload: p}, nil
}
