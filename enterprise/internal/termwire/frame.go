// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// The sizes of a frame.
const (
	// Version is the first byte of every frame.
	Version = 1
	// HeaderSize is the size of the header, which travels in the clear.
	HeaderSize = 52
	// TagSize is what the seal adds to a plaintext.
	TagSize = 16
	// MaxFrameSize is the largest whole frame.
	MaxFrameSize = 64 << 10
	// MaxPlaintextSize is the largest plaintext of one frame.
	MaxPlaintextSize = MaxFrameSize - HeaderSize - TagSize
)

// Side is one end of an attachment.
type Side uint8

// The two sides. The relay between them is neither: it has no key.
const (
	Browser Side = iota + 1
	Host
)

func (s Side) String() string {
	switch s {
	case Browser:
		return "browser"
	case Host:
		return "host"
	}
	return "unknown"
}

// Type says what a frame carries. Each type belongs to one side.
type Type uint8

// The types a browser sends, then the types a host sends.
const (
	TypeResume      Type = 1
	TypeInput       Type = 2
	TypeResize      Type = 3
	TypeSignal      Type = 4
	TypeAck         Type = 5
	TypeDiffRequest Type = 6

	TypeOutput     Type = 16
	TypeSnapshot   Type = 17
	TypeGap        Type = 18
	TypeInputAck   Type = 19
	TypeExit       Type = 20
	TypeAlive      Type = 21
	TypeStarted    Type = 22
	TypeDiff       Type = 23
	TypeDiffFailed Type = 24
)

// positionRule is what the position of a type may be.
type positionRule uint8

const (
	// anyOffset: an offset in the output, which counts from 0.
	anyOffset positionRule = iota
	// inputNumber: the number of an input, which counts from 1.
	inputNumber
	// noPosition: the type has no position, and the field is 0.
	noPosition
)

// types is the table of the format. A type that is not in it is unknown.
var types = map[Type]struct {
	name     string
	from     Side
	position positionRule
	// write: only an attachment with a write grant may send it.
	write bool
}{
	TypeResume:      {name: "resume", from: Browser, position: anyOffset},
	TypeInput:       {name: "input", from: Browser, position: inputNumber, write: true},
	TypeResize:      {name: "resize", from: Browser, position: noPosition, write: true},
	TypeSignal:      {name: "signal", from: Browser, position: noPosition, write: true},
	TypeAck:         {name: "ack", from: Browser, position: anyOffset},
	TypeDiffRequest: {name: "diff_request", from: Browser, position: noPosition, write: true},

	TypeOutput:     {name: "output", from: Host, position: anyOffset},
	TypeSnapshot:   {name: "snapshot", from: Host, position: anyOffset},
	TypeGap:        {name: "gap", from: Host, position: anyOffset},
	TypeInputAck:   {name: "input_ack", from: Host, position: inputNumber},
	TypeExit:       {name: "exit", from: Host, position: anyOffset},
	TypeAlive:      {name: "alive", from: Host, position: anyOffset},
	TypeStarted:    {name: "started", from: Host, position: noPosition},
	TypeDiff:       {name: "diff", from: Host, position: noPosition},
	TypeDiffFailed: {name: "diff_failed", from: Host, position: noPosition},
}

func (t Type) String() string {
	if info, ok := types[t]; ok {
		return info.name
	}
	return "unknown"
}

// AttachmentID is the attachment of a header: a UUID as its 16 bytes.
type AttachmentID [16]byte

// ParseAttachmentID reads the text a grant holds: a UUID in lower case.
func ParseAttachmentID(s string) (AttachmentID, error) {
	var a AttachmentID
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != len(a) {
		return AttachmentID{}, ErrMalformed
	}
	copy(a[:], b)
	// Only the one spelling comes back the same.
	if a.String() != s {
		return AttachmentID{}, ErrMalformed
	}
	return a, nil
}

func (a AttachmentID) String() string {
	h := hex.EncodeToString(a[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Header is the header of a frame. The version, which is always Version, and
// the two zero bytes after the type have no field.
//
//	 0  1  version
//	 1  1  type
//	 2  2  zero
//	 4 16  attachment
//	20  4  generation
//	24  8  epoch
//	32  8  counter
//	40  8  position
//	48  4  length of the sealed payload
//
// Integers are big endian.
type Header struct {
	Type       Type
	Attachment AttachmentID
	// Generation is the run of the program that the frame is about. No check
	// here judges it: a host drops the input, resize and signal of a
	// generation that does not run, so that keys typed for one program never
	// reach the next.
	Generation uint32
	Epoch      uint64
	Counter    uint64
	Position   uint64
	Length     uint32 // of the sealed payload, its tag included
}

// valid reports whether the reader's first step would take the values of h.
func (h Header) valid() bool {
	_, known := types[h.Type]
	return known && h.Length >= TagSize && h.Length <= MaxPlaintextSize+TagSize
}

// Encode returns the HeaderSize bytes of h. It refuses, as bad_frame, a header
// that DecodeHeader would refuse.
func (h Header) Encode() ([]byte, error) {
	if !h.valid() {
		return nil, ErrBadFrame
	}
	b := make([]byte, HeaderSize)
	b[0], b[1] = Version, byte(h.Type)
	copy(b[4:20], h.Attachment[:])
	binary.BigEndian.PutUint32(b[20:], h.Generation)
	binary.BigEndian.PutUint64(b[24:], h.Epoch)
	binary.BigEndian.PutUint64(b[32:], h.Counter)
	binary.BigEndian.PutUint64(b[40:], h.Position)
	binary.BigEndian.PutUint32(b[48:], h.Length)
	return b, nil
}

// DecodeHeader reads the header of message, one whole frame. It is the first
// step of a reader, and needs no key: it refuses, in this order, a message
// that is too short for a header (bad_frame), another version
// (unsupported_version), and an unknown type, a set zero byte, a length out of
// its bounds and a message that is not exactly header and payload (bad_frame).
//
// Nothing vouches for the header yet. Only an Opener does.
func DecodeHeader(message []byte) (Header, error) {
	if len(message) < HeaderSize {
		return Header{}, ErrBadFrame
	}
	if message[0] != Version {
		return Header{}, ErrUnsupportedVersion
	}
	h := Header{
		Type:       Type(message[1]),
		Attachment: AttachmentID(message[4:20]),
		Generation: binary.BigEndian.Uint32(message[20:]),
		Epoch:      binary.BigEndian.Uint64(message[24:]),
		Counter:    binary.BigEndian.Uint64(message[32:]),
		Position:   binary.BigEndian.Uint64(message[40:]),
		Length:     binary.BigEndian.Uint32(message[48:]),
	}
	// valid comes before the sum, so the length is small enough to add.
	if message[2] != 0 || message[3] != 0 || !h.valid() || len(message) != HeaderSize+int(h.Length) {
		return Header{}, ErrBadFrame
	}
	return h, nil
}

// positionAllowed reports whether the position is one its type may have.
func (h Header) positionAllowed() bool {
	switch types[h.Type].position {
	case inputNumber:
		return h.Position >= 1
	case noPosition:
		return h.Position == 0
	}
	return true
}
