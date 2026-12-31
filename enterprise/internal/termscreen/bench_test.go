// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// plainOutput is lines of text as a build prints them.
func plainOutput() []byte {
	var b bytes.Buffer
	for i := range 1000 {
		fmt.Fprintf(&b, "%06d compiling package number %d of the project, no warnings\r\n", i, i*7)
	}
	return b.Bytes()
}

// colorOutput changes a colour of 24 bits for every few characters.
func colorOutput() []byte {
	var b bytes.Buffer
	for i := range 1000 {
		for j := range 10 {
			fmt.Fprintf(&b, "\x1b[1;38;2;%d;%d;%dmword\x1b[0m \x1b[48;5;%dm%02d\x1b[m", i%256, j*20, 200, j+16, j)
		}
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

func benchmarkWrite(b *testing.B, cols, rows uint16, p []byte) {
	s := New(cols, rows)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for b.Loop() {
		s.Write(p)
		s.Answers()
	}
}

func BenchmarkWritePlain(b *testing.B) { benchmarkWrite(b, 120, 40, plainOutput()) }

func BenchmarkWriteColor(b *testing.B) { benchmarkWrite(b, 120, 40, colorOutput()) }

func BenchmarkWriteWide(b *testing.B) {
	benchmarkWrite(b, 120, 40, []byte(strings.Repeat("漢字とかな交じり文 e\u0301 ─│┌ 👍\r\n", 1000)))
}

// The sequences that change the most of the largest screen for a few bytes.
func BenchmarkWriteHostile(b *testing.B) {
	for _, bm := range []struct{ name, unit string }{
		{"erase display", "\x1b[2J"},
		{"reset", "\x1bc"},
		{"line feed", "\n"},
		{"last column", "x\n"},
		{"insert line", "\x1b[H\x1b[L"},
		{"insert cell", "\x1b[H\x1b[@"},
		{"insert mode", "\x1b[4h\ra"},
		{"repeat", "a\x1b[65535b"},
		{"repeat marks", "a\u0301\u0301\u0301\u0301\u0301\u0301\u0301\x1b[65535b"},
		{"repeat in insert mode", "\x1b[4ha\x1b[65535b"},
		{"repeat wide in insert mode", "\x1b[4h漢\x1b[65535b"},
		{"scroll", "\x1b[65535S"},
		{"alternate", "\x1b[?1049h\x1b[?1049l"},
		{"tab", "\r\x1b[65535I"},
		{"marks", "a\u0301\b"},
		{"clear above", "\x1b[3J\x1b[999Hx\n"},
		{"rare characters", "\u1ab0\u1cd0\u1dc0\u20d0\ua66f\ua8e0\ufe20\U00010a01"},
		{"parameters", "\x1b[" + strings.Repeat("38;", 40) + "m"},
		{"string", "\x1b]" + strings.Repeat("0123456789", 100)},
		{"query", "\x1b[c"},
	} {
		b.Run(bm.name, func(b *testing.B) {
			benchmarkWrite(b, maxCols, maxRows, []byte("\x1b[999;999H"+strings.Repeat(bm.unit, 20000/len(bm.unit))))
		})
	}
}

func BenchmarkSnapshot(b *testing.B) {
	s := New(120, 40)
	s.Write(colorOutput())
	b.ReportAllocs()
	for b.Loop() {
		s.Snapshot()
	}
}
