// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
	"github.com/brig-sh/brig/enterprise/internal/termwire/termwiretest"
)

func openerAt(tb testing.TB, k termwire.Key, next uint64) *termwire.Opener {
	tb.Helper()
	o, err := termwire.NewOpenerAt(k, next)
	if err != nil {
		tb.Fatal(err)
	}
	return o
}

func sealerAt(tb testing.TB, k termwire.Key, next uint64) *termwire.Sealer {
	tb.Helper()
	s, err := termwire.NewSealerAt(k, next)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// refuses reports an error unless o refuses the message with want and returns
// no part of it.
func refuses(t *testing.T, name string, o *termwire.Opener, message []byte, want error) {
	t.Helper()
	f, err := o.Open(message)
	if !errors.Is(err, want) {
		t.Errorf("%s: err = %v, want %v", name, err, want)
	}
	if f != (termwire.Frame{}) {
		t.Errorf("%s: refused, but returned a frame", name)
	}
}

// Every bit of the header is authentic, as is every byte of the payload.
func TestOpenerRefusesEveryChange(t *testing.T) {
	m := readManifest(t)
	for _, tc := range []struct {
		from termwire.Side
		p    termwire.Payload
		at   uint64
	}{
		{termwire.Browser, termwire.Input{Data: termwire.Text("ls\r")}, 1},
		{termwire.Host, termwire.Output{Data: termwire.Text("ls\r\n")}, 5120},
	} {
		key, _ := m.vectorKey(t, tc.from)
		frame, err := sealerAt(t, key, 7).Seal(1, tc.at, tc.p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openerAt(t, key, 7).Open(frame); err != nil {
			t.Fatalf("the frame unchanged: %v", err)
		}
		for bit := range termwire.HeaderSize * 8 {
			changed := bytes.Clone(frame)
			changed[bit/8] ^= 1 << (bit % 8)
			if f, err := openerAt(t, key, 7).Open(changed); err == nil || f != (termwire.Frame{}) {
				t.Errorf("%s: the frame opens with header bit %d flipped", tc.from, bit)
			}
		}
		for i := termwire.HeaderSize; i < len(frame); i++ {
			changed := bytes.Clone(frame)
			changed[i] ^= 0x40
			refuses(t, "a changed payload", openerAt(t, key, 7), changed, termwire.ErrBadPayload)
		}
	}
}

// A frame with two faults is refused for the one that is checked first.
func TestOpenerOrder(t *testing.T) {
	key, d := readManifest(t).vectorKey(t, termwire.Browser)
	good := termwire.Header{
		Type: termwire.TypeInput, Attachment: vectorAttachment(t), Generation: 1, Epoch: vectorEpoch, Counter: 5, Position: 1,
	}
	with := func(change func(*termwire.Header)) termwire.Header {
		h := good
		change(&h)
		return h
	}
	spoil := func(frame []byte) []byte {
		frame[len(frame)-1] ^= 1
		return frame
	}
	version2 := func(frame []byte) []byte {
		frame[0] = 2
		return frame
	}
	otherCounter := with(func(h *termwire.Header) { h.Counter = 6 })
	hostType := with(func(h *termwire.Header) { h.Type = termwire.TypeOutput })
	for name, tc := range map[string]struct {
		message []byte
		want    error
	}{
		"good":                             {d.Seal(good, []byte("x")), nil},
		"version and counter":              {version2(d.Seal(otherCounter, []byte("x"))), termwire.ErrUnsupportedVersion},
		"unknown type and counter":         {d.Seal(with(func(h *termwire.Header) { h.Type, h.Counter = 7, 6 }), []byte("x")), termwire.ErrBadFrame},
		"counter and payload":              {spoil(d.Seal(otherCounter, []byte("x"))), termwire.ErrBrokenStream},
		"an earlier counter":               {d.Seal(with(func(h *termwire.Header) { h.Counter = 4 }), []byte("x")), termwire.ErrBrokenStream},
		"payload and side":                 {spoil(d.Seal(hostType, []byte("x"))), termwire.ErrBadPayload},
		"side":                             {d.Seal(hostType, []byte("x")), termwire.ErrBadFrame},
		"attachment and plaintext":         {d.Seal(with(func(h *termwire.Header) { h.Attachment[0]++ }), nil), termwire.ErrBadFrame},
		"input 0 and plaintext":            {d.Seal(with(func(h *termwire.Header) { h.Position = 0 }), nil), termwire.ErrBadFrame},
		"plaintext":                        {d.Seal(good, nil), termwire.ErrMalformed},
		"resize with a position":           {d.Seal(with(func(h *termwire.Header) { h.Type = termwire.TypeResize }), []byte{0, 1, 0, 1}), termwire.ErrBadFrame},
		"signal with a position":           {d.Seal(with(func(h *termwire.Header) { h.Type = termwire.TypeSignal }), []byte{1}), termwire.ErrBadFrame},
		"diff_request with a position":     {d.Seal(with(func(h *termwire.Header) { h.Type = termwire.TypeDiffRequest }), nil), termwire.ErrBadFrame},
		"another epoch is for Rules":       {d.Seal(with(func(h *termwire.Header) { h.Epoch = 9 }), []byte("x")), nil},
		"generation is for the caller":     {d.Seal(with(func(h *termwire.Header) { h.Generation = 0 }), []byte("x")), nil},
		"the largest frame":                {d.Seal(good, make([]byte, 65468)), nil},
		"a byte more than the largest one": {d.Seal(good, make([]byte, 65469)), termwire.ErrBadFrame},
	} {
		o := openerAt(t, key, 5)
		if tc.want == nil {
			if _, err := o.Open(tc.message); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		refuses(t, name, o, tc.message, tc.want)
		// The next good frame does not bring the stream back.
		for _, next := range []uint64{5, 6} {
			refuses(t, name+", then a good frame", o, d.Seal(with(func(h *termwire.Header) { h.Counter = next }), []byte("x")), tc.want)
		}
	}
}

func TestSealer(t *testing.T) {
	key, d := readManifest(t).vectorKey(t, termwire.Host)
	s, err := termwire.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := termwire.NewSealer(key); err == nil || second != nil {
		t.Error("a key gave a second sealer, which would use the same nonces")
	}
	browser, _ := readManifest(t).vectorKey(t, termwire.Browser)
	if s, err := termwire.NewSealer(browser); err == nil || s != nil {
		t.Error("the browser's key gave a sealer, which would use the browser's nonces")
	}
	o := openerAt(t, key, 0)
	for name, tc := range map[string]struct {
		generation uint32
		position   uint64
		p          termwire.Payload
		want       error
	}{
		"browser's type":          {1, 1, termwire.Input{Data: termwire.Text("x")}, termwire.ErrBadFrame},
		"started with a position": {1, 5, termwire.Started{Generation: 1}, termwire.ErrBadFrame},
		"input_ack of input 0":    {1, 0, termwire.InputAck{}, termwire.ErrBadFrame},
		"generation 0":            {0, 0, termwire.Output{Data: termwire.Text("x")}, termwire.ErrBadFrame},
		"a large generation":      {1 << 31, 0, termwire.Output{Data: termwire.Text("x")}, termwire.ErrBadFrame},
		"empty output":            {1, 0, termwire.Output{}, termwire.ErrMalformed},
		"output too long":         {1, 0, termwire.Output{Data: make(termwire.Text, 65469)}, termwire.ErrBadFrame},
		"lost with a code":        {1, 0, termwire.Exit{Kind: termwire.ExitLost, Code: 1}, termwire.ErrMalformed},
		"nothing":                 {1, 0, nil, termwire.ErrMalformed},
		"a nil pointer":           {1, 0, (*termwire.Output)(nil), termwire.ErrMalformed},
		"position and payload":    {1, 5, termwire.Started{}, termwire.ErrBadFrame},
	} {
		if b, err := s.Seal(tc.generation, tc.position, tc.p); !errors.Is(err, tc.want) || b != nil {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	// The refused frames used no counter, so the reader misses nothing.
	for i, p := range []termwire.Payload{
		termwire.Output{Data: make(termwire.Text, 65468)}, termwire.Alive{HostTime: 1},
	} {
		frame, err := s.Seal(1, 0, p)
		if err != nil {
			t.Fatal(err)
		}
		if len(frame) > 65536 {
			t.Errorf("a frame of %d bytes", len(frame))
		}
		if plaintext, err := d.Open(frame); err != nil || !bytes.Equal(plaintext, must(termwire.EncodePayload(p))) {
			t.Errorf("frame %d does not open by hand: %v", i, err)
		}
		if f, err := o.Open(frame); err != nil || f.Header.Counter != uint64(i) || f.Header.Epoch != vectorEpoch {
			t.Errorf("frame %d: %+v, %v", i, f.Header, err)
		}
	}
}

// The counter does not come back to 0, on either side.
func TestCounterDoesNotWrap(t *testing.T) {
	key, d := readManifest(t).vectorKey(t, termwire.Host)
	s, o := sealerAt(t, key, math.MaxUint64-1), openerAt(t, key, math.MaxUint64-1)
	for range 2 {
		frame, err := s.Seal(1, 0, termwire.Alive{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.Open(frame); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if b, err := s.Seal(1, 0, termwire.Alive{}); !errors.Is(err, termwire.ErrBrokenStream) || b != nil {
			t.Errorf("after the last counter: err = %v, want broken_stream", err)
		}
	}
	for _, counter := range []uint64{0, math.MaxUint64} {
		o := openerAt(t, key, math.MaxUint64)
		last := termwire.Header{Type: termwire.TypeAlive, Attachment: vectorAttachment(t), Counter: math.MaxUint64}
		if _, err := o.Open(d.Seal(last, make([]byte, 8))); err != nil {
			t.Fatal(err)
		}
		last.Counter = counter
		refuses(t, "after the last counter", o, d.Seal(last, make([]byte, 8)), termwire.ErrBrokenStream)
	}
}

func TestEmptyKey(t *testing.T) {
	if s, err := termwire.NewSealer(termwire.Key{}); err == nil || s != nil {
		t.Error("an empty key gave a sealer")
	}
	if o, err := termwire.NewOpener(termwire.Key{}); err == nil || o != nil {
		t.Error("an empty key gave an opener")
	}
}

func TestRules(t *testing.T) {
	const epoch = 3
	frame := func(p termwire.Payload, position uint64) termwire.Frame {
		return termwire.Frame{Header: termwire.Header{Type: p.Type(), Epoch: epoch, Position: position}, Payload: p}
	}
	resume, input := frame(termwire.Resume{}, 0), func(n uint64) termwire.Frame { return frame(termwire.Input{}, n) }
	resize, signal := frame(termwire.Resize{}, 0), frame(termwire.Signal{}, 0)
	ack, diff := frame(termwire.Ack{}, 9), frame(termwire.DiffRequest{}, 0)
	epochOf := func(f termwire.Frame, e uint64) termwire.Frame {
		f.Header.Epoch = e
		return f
	}
	writer := hoststmt.TerminalGrant{TerminalAttachment: hoststmt.TerminalAttachment{Role: "write", Epoch: epoch}}
	reader := hoststmt.TerminalGrant{TerminalAttachment: hoststmt.TerminalAttachment{Role: "read"}}
	read := func(f termwire.Frame) termwire.Frame { return epochOf(f, 0) }
	for name, tc := range map[string]struct {
		grant  hoststmt.TerminalGrant
		frames []termwire.Frame // all but the last are accepted
		want   error
	}{
		"writer":                         {writer, []termwire.Frame{resume, input(1), resize, signal, ack, diff, input(2)}, nil},
		"input numbers may be left out":  {writer, []termwire.Frame{resume, input(2), input(9)}, nil},
		"no resume first":                {writer, []termwire.Frame{input(1)}, termwire.ErrBadFrame},
		"ack first":                      {writer, []termwire.Frame{ack}, termwire.ErrBadFrame},
		"a second resume":                {writer, []termwire.Frame{resume, resume}, termwire.ErrBadFrame},
		"a later resume":                 {writer, []termwire.Frame{resume, input(1), resume}, termwire.ErrBadFrame},
		"an older epoch":                 {writer, []termwire.Frame{epochOf(resume, 2)}, termwire.ErrBadFrame},
		"a newer epoch":                  {writer, []termwire.Frame{resume, epochOf(input(1), 4)}, termwire.ErrBadFrame},
		"the same input":                 {writer, []termwire.Frame{resume, input(1), input(1)}, termwire.ErrDuplicateInput},
		"an earlier input":               {writer, []termwire.Frame{resume, input(5), ack, input(4)}, termwire.ErrDuplicateInput},
		"epoch before a repeated input":  {writer, []termwire.Frame{resume, input(1), epochOf(input(1), 4)}, termwire.ErrBadFrame},
		"reader":                         {reader, []termwire.Frame{read(resume), read(ack), read(ack)}, nil},
		"reader's input":                 {reader, []termwire.Frame{read(resume), read(input(1))}, termwire.ErrNotWriter},
		"reader's resize":                {reader, []termwire.Frame{read(resume), read(resize)}, termwire.ErrNotWriter},
		"reader's signal":                {reader, []termwire.Frame{read(resume), read(signal)}, termwire.ErrNotWriter},
		"reader's diff_request":          {reader, []termwire.Frame{read(resume), read(diff)}, termwire.ErrNotWriter},
		"reader with the writer's epoch": {reader, []termwire.Frame{read(resume), input(1)}, termwire.ErrBadFrame},
		"reader's input before a resume": {reader, []termwire.Frame{read(input(1))}, termwire.ErrBadFrame},
	} {
		r := termwire.NewRules(tc.grant)
		for i, f := range tc.frames {
			want := tc.want
			if i < len(tc.frames)-1 {
				want = nil
			}
			if err := r.Check(f); !errors.Is(err, want) {
				t.Errorf("%s: frame %d: err = %v, want %v", name, i, err, want)
			}
		}
	}
}

// After a refusal the attachment is over, so a good frame gets it again.
func TestRulesKeepTheRefusal(t *testing.T) {
	r := termwire.NewRules(hoststmt.TerminalGrant{TerminalAttachment: hoststmt.TerminalAttachment{Role: "write", Epoch: 3}})
	resume := termwire.Frame{Header: termwire.Header{Type: termwire.TypeResume, Epoch: 2}, Payload: termwire.Resume{}}
	if err := r.Check(resume); !errors.Is(err, termwire.ErrBadFrame) {
		t.Fatalf("a resume of another epoch: err = %v", err)
	}
	resume.Header.Epoch = 3
	if err := r.Check(resume); !errors.Is(err, termwire.ErrBadFrame) {
		t.Errorf("the next frame: err = %v, want the first refusal", err)
	}
}

// FuzzOpener opens the message as it is, and again sealed by hand under the
// right key: no fuzzer gets past the seal alone. What opens, sealed again, is
// the same frame.
func FuzzOpener(f *testing.F) {
	m := readManifest(f)
	m.frames(f, func(from termwire.Side, counter uint64, frame []byte) {
		f.Add(from == termwire.Host, counter, frame, false)
		_, d := m.vectorKey(f, from)
		if plaintext, err := d.Open(frame); err == nil {
			f.Add(from == termwire.Host, counter, append(bytes.Clone(frame[:termwire.HeaderSize]), plaintext...), true)
		}
	})
	type side struct {
		key  termwire.Key
		hand termwiretest.Direction
	}
	sides := map[bool]side{}
	for host, from := range map[bool]termwire.Side{false: termwire.Browser, true: termwire.Host} {
		key, d := m.vectorKey(f, from)
		sides[host] = side{key, d}
	}
	f.Fuzz(func(t *testing.T, host bool, next uint64, message []byte, seal bool) {
		s := sides[host]
		if seal {
			if len(message) < termwire.HeaderSize {
				return
			}
			// The header as the message has it, with a length that is right
			// for the plaintext, so that DecodeHeader reads it.
			plaintext := message[termwire.HeaderSize:]
			head := append(bytes.Clone(message[:48]), 0, 0, byte((len(plaintext)+16)>>8), byte(len(plaintext)+16))
			h, err := termwire.DecodeHeader(append(head, make([]byte, len(plaintext)+16)...))
			if err != nil {
				return
			}
			message = s.hand.Seal(h, plaintext)
		}
		o := openerAt(t, s.key, next)
		got, err := o.Open(message)
		if err != nil {
			refuses(t, "after a refusal", o, message, err)
			return
		}
		if got.Header.Epoch != vectorEpoch || got.Header.Generation == 0 || got.Header.Generation > math.MaxInt32 {
			return // the sealer has its own epoch, and no such generation
		}
		again, err := sealerAt(t, s.key, next).Seal(got.Header.Generation, got.Header.Position, got.Payload)
		if err != nil || !bytes.Equal(again, message) {
			t.Errorf("%x seals to %x, %v", message, again, err)
		}
	})
}
