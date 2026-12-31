// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"reflect"
	"testing"
)

const testID = "0f8fad5b-d9cb-469f-a165-70867728950e"

// Whatever is written, in whatever pieces, the ring holds the last bytes of it
// and its memory does not grow.
func TestRingHoldsTheEndOfTheStream(t *testing.T) {
	const size = 64
	r := newRing(size)
	var all []byte
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		p := make([]byte, rng.IntN(3*size))
		for i := range p {
			p[i] = byte(rng.Uint32())
		}
		r.write(p)
		all = append(all, p...)
		if r.end != int64(len(all)) || r.first() != max(0, r.end-size) || len(r.buf) != size {
			t.Fatalf("after %d bytes: first %d, end %d, size %d", len(all), r.first(), r.end, len(r.buf))
		}
		off := r.first() + rng.Int64N(r.end-r.first()+1)
		got := make([]byte, rng.IntN(2*size))
		got = got[:r.read(off, got)]
		if want := all[off:]; !bytes.HasPrefix(want, got) || (len(got) == 0 && len(want) != 0 && cap(got) != 0) {
			t.Fatalf("read from %d = %x, want the start of %x", off, got, want)
		}
	}
}

var everyMessage = []Message{
	Subscribe{0}, Subscribe{1 << 40}, Input{[]byte("ls\r")}, Resize{80, 24}, Interrupt, Terminate, HangUp, End{},
	Output{7, []byte("out")}, NotHeld{99}, Exit{ByExit, 3}, Exit{BySignal, 9}, Exit{NotStarted, -1},
	Report{Running, 4, testID}, Report{Lost, 0, testID},
}

func TestMessagesSurviveTheWire(t *testing.T) {
	var wire bytes.Buffer
	for _, m := range everyMessage {
		if err := writeMessage(&wire, m); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range everyMessage {
		if got, err := readMessage(&wire); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("read %#v, %v, want %#v", got, err, want)
		}
	}
	if _, err := readMessage(&wire); err != io.EOF {
		t.Errorf("at the end: %v", err)
	}
}

func TestDecodeRefuses(t *testing.T) {
	for name, p := range map[string][]byte{
		"nothing":                nil,
		"an unknown type":        {0x7f},
		"a short offset":         {typeSubscribe, 0, 0},
		"a negative offset":      {typeSubscribe, 0xff, 0, 0, 0, 0, 0, 0, 0},
		"a size of zero":         {typeResize, 0, 0, 0, 24},
		"an unknown signal":      {typeSignal, 9},
		"an end with a body":     {typeEnd, 1},
		"an output of no offset": {typeOutput, 1},
		"an unknown exit kind":   {typeExit, 9, 0, 0, 0, 0},
		"an unknown status":      append([]byte{typeReport, 9, 0, 0, 0, 0, 0, 0, 0, 0}, testID...),
		"a start id of no form":  append([]byte{typeReport, 1, 0, 0, 0, 0, 0, 0, 0, 0}, bytes.Repeat([]byte("x"), 36)...),
		"too much":               make([]byte, MaxMessage+1),
	} {
		if m, err := decode(p); err == nil {
			t.Errorf("%s was read as %#v", name, m)
		}
	}
}

// An oversized message is refused on both ends, and by its length alone.
func TestMessagesAreBounded(t *testing.T) {
	var wire bytes.Buffer
	if err := writeMessage(&wire, Input{make([]byte, MaxInput)}); err != nil {
		t.Errorf("the largest input: %v", err)
	}
	if m, err := readMessage(&wire); err != nil || len(m.(Input).Data) != MaxInput {
		t.Errorf("the largest input read back: %v", err)
	}
	if err := writeMessage(&wire, Input{make([]byte, MaxInput+1)}); err == nil || wire.Len() != 0 {
		t.Errorf("an oversized input: %v, %d bytes written", err, wire.Len())
	}
	for _, n := range []uint32{0, MaxMessage + 1, 1 << 31} {
		// Nothing follows the length, so a reader that waited for it reports the
		// end of the input and not the refusal.
		if _, err := readMessage(bytes.NewReader(binary.BigEndian.AppendUint32(nil, n))); err != errMessage {
			t.Errorf("a length of %d: %v", n, err)
		}
	}
}

// The decoder never panics, and what it accepts has one form: encoding it gives
// the same bytes.
func FuzzDecode(f *testing.F) {
	for _, m := range everyMessage {
		f.Add(m.encode())
	}
	f.Add([]byte{})
	f.Add([]byte{0x7f, 1})
	f.Fuzz(func(t *testing.T, p []byte) {
		m, err := decode(p)
		if err != nil {
			if m != nil || err != errMessage {
				t.Errorf("a refusal gave %#v, %v", m, err)
			}
			return
		}
		if got := m.encode(); !bytes.Equal(got, p) {
			t.Errorf("%x was read as %#v, which is written %x", p, m, got)
		}
	})
}

// A stream of any bytes is read to its end or refused, and gives no message
// over the bound.
func FuzzReadMessage(f *testing.F) {
	var wire bytes.Buffer
	for _, m := range everyMessage {
		_ = writeMessage(&wire, m)
	}
	f.Add(wire.Bytes())
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, p []byte) {
		r := bytes.NewReader(p)
		for {
			m, err := readMessage(r)
			if err != nil {
				return
			}
			if n := len(m.encode()); n > MaxMessage {
				t.Fatalf("a message of %d bytes", n)
			}
		}
	})
}
