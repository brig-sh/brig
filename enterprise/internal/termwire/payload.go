// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// Text is what a person typed or a program wrote. It prints as a fixed
// placeholder, also in JSON, so a frame that ends up in an error or a log takes
// no content with it. Convert it to []byte to use it.
//
// Two ways past it remain, because fmt asks no method there: %p of a struct
// that holds one, which go vet refuses, and an unexported field. So do not keep
// a Text in an unexported field of a struct that is ever printed.
type Text []byte

const textPlaceholder = "[terminal text]"

// Format writes the placeholder, whatever the verb.
func (Text) Format(f fmt.State, _ rune) { io.WriteString(f, textPlaceholder) }

// MarshalText returns the placeholder: encoding/json and log/slog use it.
func (Text) MarshalText() ([]byte, error) { return []byte(textPlaceholder), nil }

// Payload is the plaintext of a frame, decoded. The types below are all there
// are, one for each Type, each used as a value and not as a pointer.
type Payload interface{ Type() Type }

// Resume is the first frame of a browser, and comes once. The position is the
// next output offset it wants.
type Resume struct {
	// Generation is the one whose output the browser holds, 0 for a new view.
	Generation uint32
}

// Input is typed text. The position is the number of the input, from 1 in each
// attachment.
type Input struct{ Data Text }

// Resize is a new size of the browser's terminal.
type Resize struct{ Cols, Rows uint16 }

// Signal asks for a signal to the program.
type Signal struct{ Signal uint8 }

// The values of Signal.
const (
	SignalInterrupt uint8 = 1
	SignalTerminate uint8 = 2
	SignalHangUp    uint8 = 3
)

// Ack says how far the browser has drawn: the position is that offset.
type Ack struct{}

// DiffRequest asks for the diff of the workspace.
type DiffRequest struct{}

// Output is what the program wrote. The position is the offset of the first
// byte. Offsets count from 0 in each generation.
type Output struct{ Data Text }

// Snapshot is one part of the screen as the host's model has it, for a viewer
// that missed output. The position is the offset it stands for. Old raw output
// is never sent again in its place: the browser's terminal would answer the
// questions in it as if the person had typed the answers.
type Snapshot struct {
	Index, Count uint16 // Index counts from 0 and is below Count
	Data         Text   // may be empty
}

// Gap says that output was left out. The position is the first missing offset.
type Gap struct {
	Next uint64 // the offset the output goes on from
}

// InputAck says which input was applied last: the position is its number.
type InputAck struct{}

// Exit says that the program ended. The position is the last output offset.
type Exit struct {
	Kind uint8
	Code uint32 // 0 for ExitLost and ExitNotStarted
}

// The values of Exit.Kind.
const (
	ExitExited     uint8 = 1 // Code is the exit status
	ExitSignalled  uint8 = 2 // Code is the signal
	ExitLost       uint8 = 3
	ExitNotStarted uint8 = 4
)

// Alive says that the host still answers. It comes every 15 seconds, and the
// relay cannot make one. The position is the last output offset.
type Alive struct {
	HostTime uint64 // Unix seconds
}

// Started says that a new generation runs. The output or the snapshot of the one
// before can have ended inside a sequence, also inside a question to the
// terminal. So a viewer writes CAN to its terminal and then resets it, before
// any output of the new one.
type Started struct{ Generation uint32 }

// Diff is one part of the diff of the workspace.
type Diff struct {
	Index, Count uint16 // Index counts from 0 and is below Count
	Data         Text   // may be empty: no change is one empty part
}

// DiffFailed says why there is no diff.
type DiffFailed struct{ Reason uint8 }

// The values of DiffFailed.Reason.
const (
	DiffNoRepository uint8 = 1
	DiffTooLarge     uint8 = 2
	DiffGitFailed    uint8 = 3
	DiffBusy         uint8 = 4
)

func (Resume) Type() Type      { return TypeResume }
func (Input) Type() Type       { return TypeInput }
func (Resize) Type() Type      { return TypeResize }
func (Signal) Type() Type      { return TypeSignal }
func (Ack) Type() Type         { return TypeAck }
func (DiffRequest) Type() Type { return TypeDiffRequest }
func (Output) Type() Type      { return TypeOutput }
func (Snapshot) Type() Type    { return TypeSnapshot }
func (Gap) Type() Type         { return TypeGap }
func (InputAck) Type() Type    { return TypeInputAck }
func (Exit) Type() Type        { return TypeExit }
func (Alive) Type() Type       { return TypeAlive }
func (Started) Type() Type     { return TypeStarted }
func (Diff) Type() Type        { return TypeDiff }
func (DiffFailed) Type() Type  { return TypeDiffFailed }

// EncodePayload returns the plaintext of p. It refuses, as malformed, a value
// that DecodePayload would refuse.
func EncodePayload(p Payload) ([]byte, error) {
	b, err := payloadBytes(p)
	if err != nil {
		return nil, err
	}
	// The reader's own decode judges the values, so there is one set of rules.
	if _, err := DecodePayload(p.Type(), b); err != nil {
		return nil, err
	}
	return b, nil
}

// payloadBytes writes the values of p without judging them. It refuses a p that
// is not one of the payloads as malformed: nil, and a pointer to one, which can
// be nil too.
func payloadBytes(p Payload) ([]byte, error) {
	var b []byte
	switch p := p.(type) {
	case Resume:
		b = binary.BigEndian.AppendUint32(b, p.Generation)
	case Input:
		b = append(b, p.Data...)
	case Resize:
		b = binary.BigEndian.AppendUint16(b, p.Cols)
		b = binary.BigEndian.AppendUint16(b, p.Rows)
	case Signal:
		b = append(b, p.Signal)
	case Ack, DiffRequest, InputAck:
	case Output:
		b = append(b, p.Data...)
	case Snapshot:
		b = appendPart(b, p.Index, p.Count, p.Data)
	case Gap:
		b = binary.BigEndian.AppendUint64(b, p.Next)
	case Exit:
		b = append(b, p.Kind)
		b = binary.BigEndian.AppendUint32(b, p.Code)
	case Alive:
		b = binary.BigEndian.AppendUint64(b, p.HostTime)
	case Started:
		b = binary.BigEndian.AppendUint32(b, p.Generation)
	case Diff:
		b = appendPart(b, p.Index, p.Count, p.Data)
	case DiffFailed:
		b = append(b, p.Reason)
	default:
		return nil, ErrMalformed
	}
	return b, nil
}

// DecodePayload reads the plaintext of a frame of type t, and refuses as
// malformed what the type does not allow. The Data of the payload is part of
// b, not a copy.
func DecodePayload(t Type, b []byte) (Payload, error) {
	if p, ok := decodePayload(t, b); ok && len(b) <= MaxPlaintextSize {
		return p, nil
	}
	return nil, ErrMalformed
}

func decodePayload(t Type, b []byte) (Payload, bool) {
	switch t {
	case TypeResume:
		n, ok := decodeUint32(b)
		return Resume{Generation: n}, ok && n <= hoststmt.ManagedMaxGeneration
	case TypeInput:
		return Input{Data: b}, len(b) > 0
	case TypeResize:
		if len(b) != 4 {
			return nil, false
		}
		p := Resize{Cols: binary.BigEndian.Uint16(b), Rows: binary.BigEndian.Uint16(b[2:])}
		return p, validSize(p.Cols) && validSize(p.Rows)
	case TypeSignal:
		n, ok := decodeWord(b, SignalHangUp)
		return Signal{Signal: n}, ok
	case TypeAck:
		return Ack{}, len(b) == 0
	case TypeDiffRequest:
		return DiffRequest{}, len(b) == 0
	case TypeOutput:
		return Output{Data: b}, len(b) > 0
	case TypeSnapshot:
		index, count, data, ok := decodePart(b)
		return Snapshot{Index: index, Count: count, Data: data}, ok
	case TypeGap:
		n, ok := decodeUint64(b)
		return Gap{Next: n}, ok
	case TypeInputAck:
		return InputAck{}, len(b) == 0
	case TypeExit:
		if len(b) != 5 {
			return nil, false
		}
		p := Exit{Kind: b[0], Code: binary.BigEndian.Uint32(b[1:])}
		hasCode := p.Kind == ExitExited || p.Kind == ExitSignalled
		return p, hasCode || (p.Kind == ExitLost || p.Kind == ExitNotStarted) && p.Code == 0
	case TypeAlive:
		n, ok := decodeUint64(b)
		return Alive{HostTime: n}, ok
	case TypeStarted:
		n, ok := decodeUint32(b)
		return Started{Generation: n}, ok && validGeneration(n)
	case TypeDiff:
		index, count, data, ok := decodePart(b)
		return Diff{Index: index, Count: count, Data: data}, ok
	case TypeDiffFailed:
		n, ok := decodeWord(b, DiffBusy)
		return DiffFailed{Reason: n}, ok
	}
	return nil, false
}

func appendPart(b []byte, index, count uint16, data Text) []byte {
	b = binary.BigEndian.AppendUint16(b, index)
	b = binary.BigEndian.AppendUint16(b, count)
	return append(b, data...)
}

// decodePart reads the plaintext a snapshot and a diff share.
func decodePart(b []byte) (index, count uint16, data Text, ok bool) {
	if len(b) < 4 {
		return 0, 0, nil, false
	}
	index, count = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
	return index, count, b[4:], index < count
}

func decodeUint32(b []byte) (uint32, bool) {
	if len(b) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}

func decodeUint64(b []byte) (uint64, bool) {
	if len(b) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

// decodeWord reads one byte from 1 to last.
func decodeWord(b []byte, last uint8) (uint8, bool) {
	if len(b) != 1 {
		return 0, false
	}
	return b[0], b[0] >= 1 && b[0] <= last
}

// validSize and validGeneration hold the bounds of the terminal_start command,
// which set the first size and the first generation.
func validSize(n uint16) bool { return n >= 1 && n <= hoststmt.ManagedMaxTerminalSize }

func validGeneration(n uint32) bool { return n >= 1 && n <= hoststmt.ManagedMaxGeneration }
