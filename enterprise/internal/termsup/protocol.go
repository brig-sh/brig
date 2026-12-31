// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"regexp"
)

// A message on the socket is a length of 4 bytes, one byte of type and a body.
// The length counts the type and the body. Every number is big-endian.
const (
	// MaxMessage is the most a message holds, its type byte included.
	MaxMessage = 64 << 10
	// MaxInput is the most that one Input holds. A longer paste is several.
	MaxInput = MaxMessage - 1
	// maxOutput is the most that one Output holds, after its offset.
	maxOutput = MaxMessage - 1 - 8
)

const (
	typeSubscribe = 0x01
	typeInput     = 0x02
	typeResize    = 0x03
	typeSignal    = 0x04
	typeEnd       = 0x05

	typeOutput  = 0x81
	typeNotHeld = 0x82
	typeExit    = 0x83
	typeReport  = 0x84
)

// Message is one message of the protocol. A client sends Subscribe, Input,
// Resize, Signal and End. The supervisor sends Output, NotHeld, Exit and
// Report.
type Message interface {
	// encode returns the type byte and the body.
	encode() []byte
}

// Subscribe asks for the output from Offset on: what is held of it, then what
// follows. A second one moves the client to its offset. An offset past the end
// of the output belongs to another generation, and closes the client.
type Subscribe struct{ Offset int64 }

// Input is bytes for the program's terminal.
type Input struct{ Data []byte }

// Resize sets the size of the program's terminal.
type Resize struct{ Cols, Rows uint16 }

// Signal asks for an interrupt, a termination or a hang up of the program.
type Signal byte

const (
	// Interrupt writes the terminal's interrupt character, as ^C does.
	Interrupt Signal = 1
	// Terminate sends SIGTERM to the program's process group on the host.
	Terminate Signal = 2
	// HangUp sends SIGHUP to the program's process group on the host.
	HangUp Signal = 3
)

// End asks the supervisor to end the program. See the package comment.
type End struct{}

// Output is what the program wrote. Offset is that of the first byte of Data.
type Output struct {
	Offset int64
	Data   []byte
}

// NotHeld says that the output the client was due next is no longer held.
// First is the oldest offset that is, and the next Output starts there.
type NotHeld struct{ First int64 }

// Exit says how the program ended. A subscriber gets it after the last byte of
// the output.
type Exit struct {
	Kind ExitKind
	Code int
}

// Report says which program the supervisor holds and where that stands. A
// client gets one when it connects, and one at each change.
type Report struct {
	Status     Status
	Generation int
	StartID    string
}

// The place of a value in these lists is its number on the wire.
var (
	wireStatus = []Status{"", Starting, Running, Exited, Lost}
	wireKind   = []ExitKind{NotStarted, ByExit, BySignal}
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// errMessage is fixed text: a message can hold what a person typed, and an
// error is logged.
var errMessage = errors.New("termsup: a message is not valid")

func (m Subscribe) encode() []byte {
	return binary.BigEndian.AppendUint64([]byte{typeSubscribe}, uint64(m.Offset))
}

func (m Input) encode() []byte { return append([]byte{typeInput}, m.Data...) }

func (m Resize) encode() []byte {
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{typeResize}, m.Cols), m.Rows)
}

func (m Signal) encode() []byte { return []byte{typeSignal, byte(m)} }

func (End) encode() []byte { return []byte{typeEnd} }

func (m Output) encode() []byte {
	b := make([]byte, 0, 1+8+len(m.Data))
	return append(binary.BigEndian.AppendUint64(append(b, typeOutput), uint64(m.Offset)), m.Data...)
}

func (m NotHeld) encode() []byte {
	return binary.BigEndian.AppendUint64([]byte{typeNotHeld}, uint64(m.First))
}

func (m Exit) encode() []byte {
	return binary.BigEndian.AppendUint32([]byte{typeExit, indexOf(wireKind, m.Kind)}, uint32(int32(m.Code)))
}

func (m Report) encode() []byte {
	b := binary.BigEndian.AppendUint64([]byte{typeReport, indexOf(wireStatus, m.Status)}, uint64(m.Generation))
	return append(b, m.StartID...)
}

func indexOf[T comparable](list []T, v T) byte {
	for i, w := range list {
		if w == v {
			return byte(i)
		}
	}
	return 0
}

// decode reads the type byte and the body of one message. It accepts only what
// encode writes, so a message has one form.
func decode(p []byte) (Message, error) {
	if len(p) == 0 || len(p) > MaxMessage {
		return nil, errMessage
	}
	kind, body := p[0], p[1:]
	// The types whose body has a fixed length.
	if want, ok := map[byte]int{typeSubscribe: 8, typeResize: 4, typeSignal: 1, typeEnd: 0,
		typeNotHeld: 8, typeExit: 5, typeReport: 1 + 8 + 36}[kind]; ok && len(body) != want {
		return nil, errMessage
	}
	number := func(b []byte) (int64, bool) {
		n := binary.BigEndian.Uint64(b)
		return int64(n), n <= math.MaxInt64
	}
	switch kind {
	case typeSubscribe:
		if off, ok := number(body); ok {
			return Subscribe{off}, nil
		}
	case typeInput:
		return Input{body}, nil
	case typeResize:
		m := Resize{binary.BigEndian.Uint16(body), binary.BigEndian.Uint16(body[2:])}
		if m.Cols != 0 && m.Rows != 0 {
			return m, nil
		}
	case typeSignal:
		if m := Signal(body[0]); m >= Interrupt && m <= HangUp {
			return m, nil
		}
	case typeEnd:
		return End{}, nil
	case typeOutput:
		if len(body) >= 8 {
			if off, ok := number(body); ok {
				return Output{off, body[8:]}, nil
			}
		}
	case typeNotHeld:
		if off, ok := number(body); ok {
			return NotHeld{off}, nil
		}
	case typeExit:
		if int(body[0]) < len(wireKind) {
			return Exit{wireKind[body[0]], int(int32(binary.BigEndian.Uint32(body[1:])))}, nil
		}
	case typeReport:
		gen, ok := number(body[1:9])
		id := string(body[9:])
		if ok && body[0] != 0 && int(body[0]) < len(wireStatus) && uuidPattern.MatchString(id) {
			return Report{wireStatus[body[0]], int(gen), id}, nil
		}
	}
	return nil, errMessage
}

func writeMessage(w io.Writer, m Message) error {
	p := m.encode()
	if len(p) > MaxMessage {
		return errMessage
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(p)), uint32(len(p))), p...))
	return err
}

// readMessage reads one message. The length is checked before anything of that
// size is allocated.
func readMessage(r io.Reader) (Message, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > MaxMessage {
		return nil, errMessage
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	return decode(p)
}
