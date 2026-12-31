// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

// goodPayloads are payloads at the bounds of every type, with their bytes.
var goodPayloads = []struct {
	p   termwire.Payload
	hex string
}{
	{termwire.Resume{}, "00000000"},
	{termwire.Resume{Generation: math.MaxInt32}, "7fffffff"},
	{termwire.Input{Data: termwire.Text("ls\r")}, "6c730d"},
	{termwire.Resize{Cols: 1, Rows: 1000}, "000103e8"},
	{termwire.Resize{Cols: 1000, Rows: 1}, "03e80001"},
	{termwire.Signal{Signal: termwire.SignalInterrupt}, "01"},
	{termwire.Signal{Signal: termwire.SignalTerminate}, "02"},
	{termwire.Signal{Signal: termwire.SignalHangUp}, "03"},
	{termwire.Ack{}, ""},
	{termwire.DiffRequest{}, ""},
	{termwire.Output{Data: termwire.Text{0}}, "00"},
	{termwire.Snapshot{Index: 0, Count: 1, Data: termwire.Text{}}, "00000001"},
	{termwire.Snapshot{Index: 65534, Count: 65535, Data: termwire.Text("x")}, "fffeffff78"},
	{termwire.Gap{Next: math.MaxUint64}, "ffffffffffffffff"},
	{termwire.InputAck{}, ""},
	{termwire.Exit{Kind: termwire.ExitExited, Code: math.MaxUint32}, "01ffffffff"},
	{termwire.Exit{Kind: termwire.ExitSignalled, Code: 9}, "0200000009"},
	{termwire.Exit{Kind: termwire.ExitLost}, "0300000000"},
	{termwire.Exit{Kind: termwire.ExitNotStarted}, "0400000000"},
	{termwire.Alive{HostTime: 1}, "0000000000000001"},
	{termwire.Started{Generation: 1}, "00000001"},
	{termwire.Started{Generation: math.MaxInt32}, "7fffffff"},
	{termwire.Diff{Index: 0, Count: 1, Data: termwire.Text{}}, "00000001"},
	{termwire.DiffFailed{Reason: termwire.DiffNoRepository}, "01"},
	{termwire.DiffFailed{Reason: termwire.DiffTooLarge}, "02"},
	{termwire.DiffFailed{Reason: termwire.DiffGitFailed}, "03"},
	{termwire.DiffFailed{Reason: termwire.DiffBusy}, "04"},
}

func TestPayloads(t *testing.T) {
	seen := map[termwire.Type]bool{}
	for _, tc := range goodPayloads {
		seen[tc.p.Type()] = true
		want, _ := hex.DecodeString(tc.hex)
		b, err := termwire.EncodePayload(tc.p)
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("%s %s: encoded to %x, %v", tc.p.Type(), tc.hex, b, err)
		}
		p, err := termwire.DecodePayload(tc.p.Type(), want)
		if err != nil || !reflect.DeepEqual(p, tc.p) {
			t.Errorf("%s %s: decoded to %#v, %v", tc.p.Type(), tc.hex, p, err)
		}
	}
	for n := range 256 {
		typ := termwire.Type(n)
		if known := typ.String() != "unknown"; known != seen[typ] {
			t.Errorf("type %d: known is %v, tested is %v", n, known, seen[typ])
		}
	}
	if len(seen) != 15 {
		t.Errorf("%d types, want 15", len(seen))
	}
}

func TestPayloadsRefused(t *testing.T) {
	for _, tc := range []struct {
		typ termwire.Type
		hex string // plaintexts apart by a space, - is an empty one
	}{
		{termwire.TypeResume, "- 000000 0000000000 80000000 ffffffff"},
		{termwire.TypeInput, "-"},
		{termwire.TypeResize, "- 000100 0001000100 00000001 00010000 000103e9 03e90001"},
		{termwire.TypeSignal, "- 00 04 0100"},
		{termwire.TypeAck, "00"},
		{termwire.TypeDiffRequest, "00"},
		{termwire.TypeOutput, "-"},
		{termwire.TypeSnapshot, "- 000000 00000000 00010001 00020001"},
		{termwire.TypeGap, "- 00000000000000 000000000000000000"},
		{termwire.TypeInputAck, "00"},
		{termwire.TypeExit, "- 01000000 010000000000 0000000000 0500000000 0300000001 0400000001"},
		{termwire.TypeAlive, "- 00000000000000 000000000000000000"},
		{termwire.TypeStarted, "- 000000 0000000100 00000000 80000000"},
		{termwire.TypeDiff, "- 000000 00000000 00010001"},
		{termwire.TypeDiffFailed, "- 00 05 0100"},
		{0, "- 00"}, {7, "- 00"}, {15, "- 00"}, {25, "- 00"}, {255, "- 00"},
	} {
		for s := range strings.FieldsSeq(tc.hex) {
			b, _ := hex.DecodeString(strings.Trim(s, "-"))
			if p, err := termwire.DecodePayload(tc.typ, b); !errors.Is(err, termwire.ErrMalformed) || p != nil {
				t.Errorf("%s %s: decoded to %#v, %v; want malformed", tc.typ, s, p, err)
			}
		}
	}
	for _, p := range []termwire.Payload{
		nil, &termwire.Ack{}, termwire.Input{}, termwire.Output{Data: make(termwire.Text, 65469)},
		termwire.Snapshot{Index: 0, Count: 1, Data: make(termwire.Text, 65465)}, termwire.Diff{Index: 1, Count: 1},
		termwire.Resume{Generation: 1 << 31}, termwire.Started{}, termwire.Resize{Cols: 1001, Rows: 1},
		termwire.Exit{Kind: termwire.ExitLost, Code: 1}, termwire.Signal{}, termwire.DiffFailed{Reason: 5},
	} {
		if b, err := termwire.EncodePayload(p); !errors.Is(err, termwire.ErrMalformed) || b != nil {
			t.Errorf("%T: err = %v, want malformed", p, err)
		}
	}
	for _, p := range []termwire.Payload{
		termwire.Input{Data: make(termwire.Text, 65468)}, termwire.Diff{Count: 1, Data: make(termwire.Text, 65464)},
	} {
		if b, err := termwire.EncodePayload(p); err != nil || len(b) != 65468 {
			t.Errorf("%T of the largest size: %d bytes, %v", p, len(b), err)
		}
	}
}

func TestHeaderRefused(t *testing.T) {
	good := termwire.Header{Type: termwire.TypeOutput, Generation: 1, Length: 17}
	b, err := good.Encode()
	if err != nil {
		t.Fatal(err)
	}
	message := append(b, make([]byte, 17)...)
	if got, err := termwire.DecodeHeader(message); err != nil || got != good {
		t.Fatalf("got %+v, %v", got, err)
	}
	set := func(at int, v ...byte) []byte {
		c := bytes.Clone(message)
		copy(c[at:], v)
		return c
	}
	// A length that wraps an int32 or the sum with the header.
	for name, tc := range map[string]struct {
		message []byte
		want    error
	}{
		"empty":                       {nil, termwire.ErrBadFrame},
		"51 bytes":                    {message[:51], termwire.ErrBadFrame},
		"51 bytes of another version": {set(0, 2)[:51], termwire.ErrBadFrame},
		"version 0":                   {set(0, 0), termwire.ErrUnsupportedVersion},
		"version 2 and unknown type":  {set(0, 2, 99), termwire.ErrUnsupportedVersion},
		"type 0":                      {set(1, 0), termwire.ErrBadFrame},
		"type 7":                      {set(1, 7), termwire.ErrBadFrame},
		"byte 2":                      {set(2, 1), termwire.ErrBadFrame},
		"byte 3":                      {set(3, 1), termwire.ErrBadFrame},
		"header alone":                {message[:52], termwire.ErrBadFrame},
		"a byte short":                {message[:68], termwire.ErrBadFrame},
		"a byte long":                 {append(bytes.Clone(message), 0), termwire.ErrBadFrame},
		"length 15":                   {set(48, 0, 0, 0, 15)[:67], termwire.ErrBadFrame},
		"length 65485":                {append(set(48, 0, 0, 0xff, 0xcd)[:52], make([]byte, 65485)...), termwire.ErrBadFrame},
		"length 0xffffffff":           {set(48, 0xff, 0xff, 0xff, 0xff), termwire.ErrBadFrame},
		"length 0xffffffdd":           {set(48, 0xff, 0xff, 0xff, 0xdd), termwire.ErrBadFrame},
	} {
		if h, err := termwire.DecodeHeader(tc.message); !errors.Is(err, tc.want) || h != (termwire.Header{}) {
			t.Errorf("%s: got %+v, %v; want %v", name, h, err, tc.want)
		}
	}
	for _, h := range []termwire.Header{
		{Type: 0, Length: 16}, {Type: 7, Length: 16}, {Type: termwire.TypeAck, Length: 15}, {Type: termwire.TypeOutput, Length: 65485},
	} {
		if b, err := h.Encode(); !errors.Is(err, termwire.ErrBadFrame) || b != nil {
			t.Errorf("%+v: err = %v, want bad_frame", h, err)
		}
	}
}

func TestAttachmentID(t *testing.T) {
	const good = "5b0f9d7e-1c2a-4e3b-8f6d-7a8b9c0d1e2f"
	if a, err := termwire.ParseAttachmentID(good); err != nil || a.String() != good || a[0] != 0x5b || a[15] != 0x2f {
		t.Errorf("got %s, %v", a, err)
	}
	for _, bad := range []string{"", strings.ToUpper(good), strings.ReplaceAll(good, "-", ""), good[1:], good + "0", "-" + good[:35], "5b0f9d7e1-c2a-4e3b-8f6d-7a8b9c0d1e2f"} {
		if _, err := termwire.ParseAttachmentID(bad); !errors.Is(err, termwire.ErrMalformed) {
			t.Errorf("%q: err = %v, want malformed", bad, err)
		}
	}
}

// printed is v under every verb of verbs, in JSON and in both slog formats.
func printed(t *testing.T, verbs string, v any) string {
	t.Helper()
	var b bytes.Buffer
	for _, verb := range verbs {
		for _, flags := range []string{"", "+", "#", " ", "0", "-20.3"} {
			fmt.Fprintf(&b, "%"+flags+string(verb)+"\n", v)
		}
	}
	fmt.Fprintln(&b, v)
	// JSON has no form for some of these, and that is an error and no leak.
	if j, err := json.Marshal(v); err == nil {
		b.Write(j)
	}
	slog.New(slog.NewJSONHandler(&b, nil)).Info("m", "v", v)
	slog.New(slog.NewTextHandler(&b, nil)).Info("m", "v", v)
	return b.String()
}

// spellings are the ways a byte string could show up in a text.
func spellings(secret []byte) []string {
	dec := strings.Trim(fmt.Sprint(secret), "[]")
	return []string{
		// The first word of an AES key schedule is the start of the key.
		fmt.Sprint(binary.BigEndian.Uint32(secret)), fmt.Sprint(binary.LittleEndian.Uint32(secret)),
		string(secret), hex.EncodeToString(secret), strings.ToUpper(hex.EncodeToString(secret)), dec,
		strings.ReplaceAll(dec, " ", ", "), strings.Trim(fmt.Sprintf("%#v", secret), "[]byte{}"),
		fmt.Sprintf("% x", secret), string(must(json.Marshal(secret))[1:9]),
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// A keystroke or a key that is printed prints as a placeholder, also inside
// the types that hold it.
func TestNothingSecretPrints(t *testing.T) {
	text := []byte("hunter2-hunter2")
	keyBytes, iv := []byte("0123456789abcdefghijklmnopqrstuv"), []byte("ABCDEFGHIJKL")
	key := termwire.NewKey(termwire.Host, termwire.AttachmentID{}, 1, keyBytes, iv)
	sealer, err := termwire.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := termwire.NewOpener(key)
	if err != nil {
		t.Fatal(err)
	}
	type caller struct {
		key    termwire.Key
		sealer *termwire.Sealer
	}
	const verbs = "vTtbcdoOqxXUeEfFgGs"
	for _, tc := range []struct {
		verbs string
		v     any
	}{
		{verbs + "p", termwire.Text(text)},
		{verbs, termwire.Input{Data: text}},
		{verbs, &termwire.Output{Data: text}},
		{verbs, termwire.Snapshot{Count: 1, Data: text}},
		{verbs, termwire.Diff{Count: 1, Data: text}},
		{verbs, termwire.Frame{Payload: termwire.Input{Data: text}}},
		{verbs, []termwire.Frame{{Payload: termwire.Input{Data: text}}}},
		{verbs + "p", key},
		{verbs + "p", &key},
		{verbs + "p", sealer},
		{verbs + "p", *sealer},
		{verbs + "p", opener},
		{verbs + "p", *opener},
		{verbs + "p", caller{key, sealer}},
		{verbs + "p", &caller{key, sealer}},
	} {
		out := printed(t, tc.verbs, tc.v)
		for _, s := range [][]byte{text, keyBytes, iv} {
			for _, spelled := range spellings(s) {
				if strings.Contains(out, spelled) {
					t.Errorf("%T prints %q", tc.v, spelled)
				}
			}
		}
	}
	if s := fmt.Sprintf("%v %+v %#v %s %x %d", key, key, key, key, key, key); s != strings.TrimSpace(strings.Repeat("[terminal key] ", 6)) {
		t.Errorf("a key prints %q", s)
	}
}

func FuzzHeader(f *testing.F) {
	readManifest(f).frames(f, func(_ termwire.Side, _ uint64, frame []byte) { f.Add(frame) })
	f.Fuzz(func(t *testing.T, message []byte) {
		h, err := termwire.DecodeHeader(message)
		if err != nil {
			return
		}
		if b, err := h.Encode(); err != nil || !bytes.Equal(b, message[:termwire.HeaderSize]) {
			t.Errorf("%x encodes to %x, %v", message[:termwire.HeaderSize], b, err)
		}
	})
}

func FuzzPayload(f *testing.F) {
	m := readManifest(f)
	m.frames(f, func(from termwire.Side, _ uint64, frame []byte) {
		_, d := m.vectorKey(f, from)
		if b, err := d.Open(frame); err == nil {
			f.Add(frame[1], b)
		}
	})
	f.Fuzz(func(t *testing.T, typ uint8, b []byte) {
		p, err := termwire.DecodePayload(termwire.Type(typ), b)
		if err != nil {
			return
		}
		if p.Type() != termwire.Type(typ) {
			t.Errorf("type %d decodes to a %s", typ, p.Type())
		}
		if again, err := termwire.EncodePayload(p); err != nil || !bytes.Equal(again, b) {
			t.Errorf("type %d: %x encodes to %x, %v", typ, b, again, err)
		}
	})
}
