// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// fuzzScreen writes out to a screen in one piece for each size, and to another
// in small pieces. Both must stay valid, end up the same and come back from
// their snapshot.
func fuzzScreen(t *testing.T, out []byte, cols, rows uint8, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 1))
	size := func(n uint8) uint16 { return uint16(n) % 48 }

	// A viewer comes at any byte.
	s, at := New(size(cols), size(rows)), rng.IntN(len(out)+1)
	s.Write(out[:at/2])
	if seed%3 != 0 {
		s.Resize(uint16(rng.IntN(48)), uint16(rng.IntN(48)))
	}
	s.Write(out[at/2 : at])
	settle(s)
	// In at most 32 pieces, as each costs two snapshots.
	goesOn(t, s, out[at:], 1+(len(out)-at)/32+rng.IntN(len(out)-at+1))

	whole, split := New(size(cols), size(rows)), New(size(cols), size(rows))
	for len(out) > 0 {
		// A third of the inputs is never resized.
		n := len(out)
		if seed%3 != 0 {
			n = 1 + rng.IntN(len(out))
		}
		whole.Write(out[:n])
		for p := out[:n]; len(p) > 0; {
			k := 1 + rng.IntN(min(len(p), 8))
			split.Write(p[:k])
			p = p[k:]
		}
		out = out[n:]
		if len(out) > 0 {
			c, r := uint16(rng.IntN(48)), uint16(rng.IntN(48))
			whole.Resize(c, r)
			split.Resize(c, r)
		}
		check(t, whole)
		check(t, split)
	}
	if a, b := whole.Snapshot(), split.Snapshot(); !bytes.Equal(a, b) {
		t.Fatalf("in one piece\n%q\nin many\n%q", a, b)
	}
	if a, b := whole.Answers(), split.Answers(); !bytes.Equal(a, b) {
		t.Fatalf("in one piece the answers are %q, in many %q", a, b)
	}
	checkRoundTrip(t, whole, "\x1b[2;3r\x1b[?6h\x1b[?1049h\x1b(0\x0e\x1b[4;20h\x1b[41mabc\x1b[3g\x1b[>3u\x1b7")
}

func FuzzWrite(f *testing.F) {
	for _, name := range []string{"prompt", "full screen", "wide characters", "progress"} {
		var out []byte
		for _, e := range recorded[name] {
			out = append(out, e.out...)
		}
		f.Add(out, uint8(20), uint8(6), uint64(0))
		f.Add(out, uint8(7), uint8(3), uint64(1))
	}
	f.Fuzz(func(t *testing.T, out []byte, cols, rows uint8, seed uint64) {
		if len(out) > 1<<14 {
			t.Skip()
		}
		fuzzScreen(t, out, cols, rows, seed)
	})
}

// tokens are the pieces that FuzzSequences puts together. A '#' stands for a
// number.
var tokens = []string{
	"a", "bcdefgh", " ", "漢", "\u0301", "\u200d", "👩", "\xe2", "\x80", "\u009b", "q",
	"\r", "\n", "\b", "\t", "\x0e", "\x0f", "\x18", "\x1b", "\a",
	"\x1b[#A", "\x1b[#B", "\x1b[#C", "\x1b[#D", "\x1b[#G", "\x1b[#d", "\x1b[#;#H", "\x1b[H", "\x1b[#;#r", "\x1b[r",
	"\x1b[#@", "\x1b[#P", "\x1b[#X", "\x1b[#L", "\x1b[#M", "\x1b[#S", "\x1b[#T", "\x1b[#b", "\x1b[#I", "\x1b[#Z", "\x1b[#e",
	"\x1b[J", "\x1b[1J", "\x1b[2J", "\x1b[3J", "\x1b[K", "\x1b[1K", "\x1b[2K", "\x1b[g", "\x1b[3g", "\x1bH",
	"\x1b[m", "\x1b[#m", "\x1b[3#;4#m", "\x1b[38;5;#m", "\x1b[48:2::#:#:#m", "\x1b[4:#m", "\x1b[58:5:#m", "\x1b[41m",
	"\x1b7", "\x1b8", "\x1bD", "\x1bE", "\x1bM", "\x1bc", "\x1b=", "\x1b>", "\x1b(0", "\x1b(B", "\x1b)0", "\x1b)B", "\x1b[!p",
	"\x1b[4h", "\x1b[4l", "\x1b[20h", "\x1b[20l", "\x1b[?6h", "\x1b[?6l", "\x1b[?7h", "\x1b[?7l", "\x1b[?25l", "\x1b[?25h",
	"\x1b[?1049h", "\x1b[?1049l", "\x1b[?1047h", "\x1b[?1047l", "\x1b[?1048h", "\x1b[?1048l",
	"\x1b[?1;66;1003;1004;1006;2004;2026h", "\x1b[?1;66;1000;1004;1015;2004;2026l", "\x1b[# q",
	"\x1b[>#u", "\x1b[<#u", "\x1b[=#;#u", "\x1b[>4;#m", "\x1b[?u", "\x1b[c", "\x1b[6n", "\x1b[?#$p", "\x1b]10;?\a", "\x1b]52;c;aGk=\x1b\\", "\x1bP$q", "\x1b_G",
}

// FuzzSequences takes a byte of the input for a token and one for each number,
// which leads deeper into the screen than bytes of any kind.
func FuzzSequences(f *testing.F) {
	index := map[string]byte{}
	for i, token := range tokens {
		index[token] = byte(i)
	}
	for _, seed := range [][]string{
		{"bcdefgh", "bcdefgh", "\u0301", "\x1b7", "\x1b[?1049h", "bcdefgh", "漢"},
		{"\x1b(0", "\xe2", "q", "\x1b[?7l", "bcdefgh", "漢", "\x1b[1J"},
		{"\x1b[41m", "bcdefgh", "\n", "bcdefgh", "bcdefgh", "\x1b[2J", "\x1b[?6h", "\x1b8"},
	} {
		var in []byte
		for _, token := range seed {
			in = append(in, index[token])
		}
		f.Add(in, uint8(6), uint8(3), uint64(1))
	}
	f.Fuzz(func(t *testing.T, in []byte, cols, rows uint8, seed uint64) {
		if len(in) > 1<<10 {
			t.Skip()
		}
		var out []byte
		for i := 0; i < len(in); i++ {
			for _, b := range []byte(tokens[int(in[i])%len(tokens)]) {
				if b != '#' {
					out = append(out, b)
					continue
				}
				if i++; i < len(in) {
					out = append(out, itoa(int(in[i]))...)
				}
			}
		}
		fuzzScreen(t, out, cols, rows, seed)
	})
}
