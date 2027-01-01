// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"bytes"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func (l *line) String() string {
	var b strings.Builder
	for _, c := range l.cells[:l.n] {
		if c.part != tail {
			b.WriteRune(c.r)
			b.WriteString(string(l.marksOf(c)))
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// textOf is the screen that is shown, without the blanks at the end of a line
// and the blank lines at the end.
func textOf(s *Screen) string {
	var b strings.Builder
	for _, l := range s.buffer().rows {
		b.WriteString(l.String() + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func aboveOf(s *Screen) string {
	var lines []string
	for i := range s.history.count {
		lines = append(lines, s.history.at(i).String())
	}
	return strings.Join(lines, "\n")
}

func screenOf(cols, rows uint16, in string) *Screen {
	s := New(cols, rows)
	s.Write([]byte(in))
	return s
}

// check looks for a state that no input may lead to.
func check(t testing.TB, s *Screen) {
	t.Helper()
	bad := func(format string, a ...any) { t.Helper(); t.Fatalf("not a valid screen: "+format, a...) }
	c := s.cursor
	if c.x < 0 || c.x >= s.cols || c.y < 0 || c.y >= s.rows || c.pending && c.x != s.cols-1 {
		bad("the cursor is at %d,%d, pending %v", c.x, c.y, c.pending)
	}
	if b := s.buffer(); c.origin && (c.y < b.top || c.y > b.bottom) {
		bad("the cursor left the region")
	}
	if s.history.count > maxHistory || len(s.history.slots) > maxHistory {
		bad("%d lines above, %d slots", s.history.count, len(s.history.slots))
	}
	if len(s.answers) > maxAnswers {
		bad("%d bytes of answers", len(s.answers))
	}
	lines := append(slices.Clone(s.main.rows), s.alt.rows...)
	if len(lines) != 2*s.rows {
		bad("%d rows in both buffers", len(lines))
	}
	for i := range s.history.count {
		lines = append(lines, s.history.at(i))
	}
	seen := map[*line]bool{}
	for _, l := range lines {
		if seen[l] {
			bad("one line is in two places")
		}
		seen[l] = true
		if l.n > s.cols || l.cells != nil && len(l.cells) != s.cols || len(l.marks) > marksLimit(s.cols) {
			bad("a line has %d of %d cells, %d marks", l.n, len(l.cells), len(l.marks))
		}
		for x, c := range l.cells[:l.n] {
			if c.part == head && (x+1 >= l.n || l.cells[x+1].part != tail) || c.part == tail && (x == 0 || l.cells[x-1].part != head) {
				bad("half a wide character at %d", x)
			}
			if c.part != tail && (!drawable(c.r) || classify(c.r) == combining) {
				bad("a cell holds %U", c.r)
			}
			for _, m := range l.marksOf(c) {
				if classify(m) != combining {
					bad("a cell has the mark %U", m)
				}
			}
		}
	}
	for _, b := range []*buffer{&s.main, s.buffer()} {
		if b.top < 0 || b.bottom >= s.rows || b.top > b.bottom || b.saved.x >= s.cols || b.saved.y >= s.rows || b.saved.y < 0 {
			bad("region %d to %d, saved cursor %d,%d", b.top, b.bottom, b.saved.x, b.saved.y)
		}
	}
}

// drawable says that a character may be in a snapshot.
func drawable(r rune) bool {
	return r >= ' ' && r != 0x7f && !(r >= 0x80 && r <= 0x9f) && classify(r) != dropped
}

func TestText(t *testing.T) {
	const lines = "1\r\n2\r\n3\r\n4\r\n5"
	for _, tt := range []struct {
		name string
		in   string
		// The screen is 10 by 5.
		text string
		x, y int
	}{
		{"text", "ab\r\ncd", "ab\ncd", 2, 1},
		{"C0", "abc\bX\rY\x00\x07\x7f\vZ\fW", "YbX\n Z\n  W", 3, 2},
		{"tab", "a\tb\tc", "a       bc", 9, 0},
		{"line feed keeps the column", "ab\nc", "ab\n  c", 3, 1},
		{"LNM", "\x1b[20hab\nc\x1b[20l\nd", "ab\nc\n d", 2, 2},

		{"wrap", "abcdefghijkl", "abcdefghij\nkl", 2, 1},
		{"wrap waits", "abcdefghij", "abcdefghij", 9, 0},
		{"wrap is off", "\x1b[?7labcdefghijkl", "abcdefghil", 9, 0},
		{"backspace in a full line", "abcdefghij\bX", "abcdefghXj", 9, 0},
		{"tab in a full line", "abcdefghij\tX", "abcdefghij\nX", 1, 1},
		{"erase in a full line", "abcdefghij\x1b[KX", "abcdefghij\nX", 1, 1},
		{"move in a full line", "abcdefghij\x1b[CX", "abcdefghiX", 9, 0},
		{"DECRC to a full line", "abcdefghij\x1b7\x1b[H\x1b8X", "abcdefghiX", 9, 0},

		{"CUP", "\x1b[3;4HX\x1b[HY\x1b[2fZ", "Y\nZ\n   X", 1, 1},
		{"CUP past the edge", "\x1b[99;99HX\x1b[0;0HY", "Y\n\n\n\n         X", 1, 0},
		{"CUU CUD CUF CUB", "\x1b[3;3H\x1b[AA\x1b[2BB\x1b[2CC\x1b[4DD", "\n  A\n\n   D  C", 4, 3},
		{"CNL CPL", "\x1b[3;3H\x1b[EA\x1b[2FB", "\nB\n\nA", 1, 1},
		{"CHA HPA VPA", "\x1b[5GA\x1b[3`B\x1b[2dC\x1b[2eD\x1b[aE", "  B A\n   C\n\n    D E", 7, 3},
		{"CHT CBT", "\x1b[IA\x1b[ZB\x1b[2ZC", "C       B", 1, 0},
		{"HTS TBC", "\x1b[3G\x1bH\r\tA\x1b[3G\x1b[g\r\tB\x1b[3g\r\tC", "  A     BC", 9, 0},

		{"ED 0", "abc\r\ndef\r\nghi\x1b[2;2H\x1b[J", "abc\nd", 1, 1},
		{"ED 1", "abc\r\ndef\r\nghi\x1b[2;2H\x1b[1J", "\n  f\nghi", 1, 1},
		{"ED 2", "abc\r\ndef\x1b[2JX", "\n   X", 4, 1},
		{"DECSED", "abc\r\ndef\x1b[?2JX", "\n   X", 4, 1},
		{"EL", "abcd\r\nabcd\r\nabcd\x1b[2G\x1b[K\x1b[A\x1b[1K\x1b[A\x1b[2K", "\n  cd\na", 1, 0},
		{"ECH", "abcdef\x1b[2G\x1b[2X", "a  def", 1, 0},
		{"ICH", "abcdefghij\x1b[2G\x1b[2@X", "aX bcdefgh", 2, 0},
		{"DCH", "abcdefghij\x1b[2G\x1b[2PX", "aXefghij", 2, 0},
		{"IRM", "abcdefghij\x1b[2G\x1b[4hXY\x1b[4lZ", "aXYZcdefgh", 4, 0},
		{"REP", "ab\x1b[3bc", "abbbbc", 6, 0},
		{"REP of a wide character", "中\x1b[2b", "中中中", 6, 0},
		{"REP is a line at most", "a\x1b[65535b", "aaaaaaaaaa\na", 1, 1},
		{"REP in insert mode", "\r\nxyz\x1b[1;8H\x1b[4ha\x1b[5b", "       aaa\naaaxyz", 3, 1},
		{"REP of a wide character in insert mode", "0123456789\x1b[1;4H\x1b[4h中\x1b[3b", "012中中中\n中", 2, 1},
		{"REP of a wide character in insert mode, no wrap", "\x1b[?7labcdefgh\x1b[2G\x1b[4h中\x1b[9b", "a中中中中b", 9, 0},
		{"REP after a control", "a\r\x1b[3b", "a", 0, 0},
		{"REP after a sequence", "a\x1b[m\x1b[3b", "a", 1, 0},

		{"IL", lines + "\x1b[2;3H\x1b[2LX", "1\nX\n\n2\n3", 1, 1},
		{"DL", lines + "\x1b[2;3H\x1b[2MX", "1\nX\n5", 1, 1},
		{"IL outside the region", lines + "\x1b[2;3r\x1b[4;2H\x1b[LX", lineText("1", "2", "3", "4X", "5"), 2, 3},
		{"SU SD", lines + "\x1b[2S\x1b[T", "\n3\n4\n5", 1, 4},
		{"region", lines + "\x1b[2;4r\x1b[4;1H\nX", "1\n3\n4\nX\n5", 1, 3},
		{"region and RI", lines + "\x1b[2;4r\x1b[2;1H\x1bMX", "1\nX\n2\n3\n5", 1, 1},
		{"region that is no region", "ab\x1b[3;3rc\x1b[4;2rd", "abcd", 4, 0},
		{"below the region", lines + "\x1b[2;4r\x1b[5;1H\n\nX", "1\n2\n3\n4\nX", 1, 4},
		{"CUU stops at the region", "\x1b[2;4r\x1b[3;1H\x1b[9AX\x1b[9BY", "\nX\n\n Y", 2, 3},
		{"IND NEL RI", "a\x1bDb\x1bEc\x1bMd", "a\n d\nc", 2, 1},
		{"DECOM", "\x1b[2;4r\x1b[?6hA\x1b[9;9HB\x1b[2dC", "\nA\n         C\n        B", 9, 2},
		{"DECOM off", "\x1b[2;4r\x1b[?6h\x1b[?6lA", "A", 1, 0},

		{"wide", "中文", "中文", 4, 0},
		{"wide at the margin", "abcdefghi中", "abcdefghi\n中", 2, 1},
		{"wide at the margin, no wrap", "\x1b[?7labcdefghi中", "abcdefghi", 9, 0},
		{"wide after a full line, no wrap", "\x1b[?7labcdefgh中中\x1b[?7hX", "abcdefgh X", 9, 0},
		{"over the first half", "中x\x1b[HA", "A x", 1, 0},
		{"over the second half", "中x\x1b[2GA", " Ax", 2, 0},
		{"erase half", "a中文\x1b[3G\x1b[2X", "a", 2, 0},
		{"insert into the middle", "中x\x1b[2G\x1b[@", "   x", 1, 0},
		{"delete half", "a中b\x1b[2G\x1b[P", "a b", 1, 0},
		{"wide leaves at the margin", "abcdefgh中\x1b[H\x1b[@", " abcdefgh", 0, 0},
		{"ambiguous", "§±", "§±", 2, 0},
		{"marks", "e\u0301x\u0308", "e\u0301x\u0308", 2, 0},
		{"mark in a full line", "abcdefghij\u0301k", "abcdefghij\u0301\nk", 1, 1},
		{"mark on a wide character", "中\u0301x", "中\u0301x", 3, 0},
		{"mark at the start", "\u0301a", "a", 1, 0},
		{"too many marks", "a" + strings.Repeat("\u0301", 20), "a" + strings.Repeat("\u0301", 7), 1, 0},
		{"joiner", "👩\u200d💻x", "👩\u200d💻x", 5, 0},
		{"variation selector", "❤\ufe0fx", "❤\ufe0fx", 2, 0},
		{"syllable of parts", "\u1112\u1161\u11abx", "\u1112\u1161\u11abx", 3, 0},
		{"private use", "\ue0b0x", "\ue0b0x", 2, 0},
		{"characters that are dropped", "a\u202e\u2066\u200b\u200f\u061c\ufeff\u2028\u2029\u00ad\U000e0041\ufffeb", "ab", 2, 0},

		{"not UTF-8", "a\xffb\xe2\x82c\xc0\xafd\xed\xa0\x80", "a�b��c��d�\n��", 2, 1},
		{"C1 as characters", "a\u009b1mb\u0084c\u0085d\u008de", "ab\n ec\nd", 2, 1},
		{"C1 as bytes", "a\x9b1m", "a�1m", 4, 0},

		{"line drawing", "\x1b(0lqk\x1b(Bq", "┌─┐q", 4, 0},
		{"line drawing in G1", "\x1b)0q\x0eq~ \x0fq", "q─· q", 5, 0},

		{"line drawing after half a character", "\x1b(0\xe2q\x1b(B\xe2q", "�─�q", 4, 0},

		{"SCOSC", "ab\x1b[scd\x1b[uX", "abXd", 3, 0},
		{"DECRC with nothing saved", "ab\x1b8X", "Xb", 1, 0},
		{"DECSC saves DECAWM", "\x1b[?7l\x1b7\x1b[?7h\x1b8abcdefghijkl", "abcdefghil", 9, 0},
		{"DECRC sets DECAWM", "\x1b7\x1b[?7l\x1b8abcdefghijkl", "abcdefghij\nkl", 2, 1},
		{"DECRC with nothing saved sets DECAWM", "\x1b[?7l\x1b8abcdefghijkl", "abcdefghij\nkl", 2, 1},
		{"1049 restores DECAWM", "\x1b[?7l\x1b[?1049h\x1b[?7h\x1b[?1049labcdefghijkl", "abcdefghil", 9, 0},
		{"DECSTR leaves DECAWM saved", "\x1b[?7l\x1b7\x1b[!p\x1b8abcdefghijkl", "abcdefghil", 9, 0},
		{"DECSTR leaves the character sets saved", "\x1b(0\x1b7\x1b[!pq\x1b8xq", "│─", 2, 0},
		{"1049", "ab\x1b[?1049hcd\x1b[?1049lX", "abX", 3, 0},
		{"1049 shown", "ab\x1b[?1049hcd", "  cd", 4, 0},
		{"1047 leaves the cursor", "ab\x1b[?1047hcd\x1b[?1047lX", "ab  X", 5, 0},
		{"47 clears too", "\x1b[?47hcd\x1b[?47l\x1b[?47h", "", 2, 0},
		{"1048", "ab\x1b[?1048hcd\x1b[?1048lX", "abXd", 3, 0},
		{"RIS", "\x1b[2;3r\x1b(0ab\x1bcq", "q", 1, 0},
		{"DECSTR", "\x1b[4h\x1b[?6h\x1b(0ab\x1b[!p\x1b[Dq", "▒q", 2, 0},

		{"CAN", "\x1b[3\x18mA", "mA", 2, 0},
		{"SUB in a string", "\x1b]0;x\x1aA", "A", 1, 0},
		{"C0 in a sequence", "ab\x1b[1\rmX", "Xb", 1, 0},
		{"ESC in a sequence", "a\x1b[3\x1b[2CX", "a  X", 4, 0},
		{"not a byte of a sequence", "\x1b[1é2mX", "2mX", 3, 0},
		{"prefix in the wrong place", "\x1b[1?2JX", "X", 1, 0},
		{"parameter after an intermediate byte", "\x1b[1$2pX", "X", 1, 0},
		{"too many intermediate bytes", "\x1b[ !\"#pX\x1b(((0q", "Xq", 2, 0},
		{"too large a number", "\x1b[99999999999999999999GX\x1b[0;4294967297HY", "         Y", 9, 0},
		{"too many parameters", "\x1b[" + strings.Repeat("1;", 100) + "HX", "X", 1, 0},

		{"title", "a\x1b]0;title\ab\x1b]2;title\x1b\\c", "abc", 3, 0},
		{"clipboard", "a\x1b]52;c;aGk=\ab", "ab", 2, 0},
		{"hyperlink", "\x1b]8;id=1;https://example.com/\x1b\\link\x1b]8;;\x1b\\", "link", 4, 0},
		{"string that ends at U+009C", "\x1b]0;é✓\u009cb", "b", 1, 0},
		{"images", "a\x1bPq#0;2;0;0;0~~\x1b\\b\x1b_Gf=24;AAAA\x1b\\c", "abc", 3, 0},
		{"SOS and PM", "a\x1bXx\ay\x1b\\b\x1b^z\x1b\\c", "abc", 3, 0},
		{"DCS that is no DCS", "\x1bP1?2\x01$zabc\adef\x1b\\X", "X", 1, 0},
		{"window operations", "a\x1b[8;50;50t\x1b[3;1;1t\x1b[22;0tb", "ab", 2, 0},
	} {
		s := screenOf(10, 5, tt.in)
		check(t, s)
		if got := textOf(s); got != tt.text || s.cursor.x != tt.x || s.cursor.y != tt.y {
			t.Errorf("%s: %q shows\n%s\nwith the cursor at %d,%d, want\n%s\nat %d,%d",
				tt.name, tt.in, got, s.cursor.x, s.cursor.y, tt.text, tt.x, tt.y)
		}
	}
}

// REP places a run at once, and must show what the character shows when it comes
// that many times.
func TestRepeatIsTheCharacterAgain(t *testing.T) {
	const cols = 7
	for _, char := range []string{"a", "漢"} {
		for _, modes := range []string{"", "\x1b[4h", "\x1b[?7l", "\x1b[4h\x1b[?7l"} {
			for _, region := range []string{"", "\x1b[1;2r"} {
				for x := 1; x <= cols; x++ {
					for y := 1; y <= 3; y++ {
						start := region + "\x1b[1;1H\x1b[44m漢bcde\x1b[2;1Hf漢漢hi漢j漢k\x1b[m" + modes + "\x1b[" + itoa(y) + ";" + itoa(x) + "H" + char
						for n := 1; n <= cols; n++ {
							got := screenOf(cols, 3, start+"\x1b["+itoa(n)+"b")
							check(t, got)
							want := screenOf(cols, 3, start+strings.Repeat(char, n))
							if !bytes.Equal(got.Snapshot(), want.Snapshot()) {
								t.Fatalf("%q and %d more shows\n%s\nwant\n%s", start, n, textOf(got), textOf(want))
							}
						}
					}
				}
			}
		}
	}
}

// In insert mode each run moves the rest of the line, so REP must not be a run
// for each character.
func TestRepeatInInsertModeIsBounded(t *testing.T) {
	for _, tt := range []struct {
		char  string
		lines int
	}{{"a", 2}, {"漢", 3}} {
		for _, wrap := range []string{"\x1b[?7h", "\x1b[?7l"} {
			most := 0
			for x := range maxCols {
				s := screenOf(maxCols, 2, wrap+"\x1b[4h\x1b["+itoa(x+1)+"G"+tt.char)
				s.shifted = 0
				s.Write([]byte("\x1b[65535b"))
				most = max(most, s.shifted)
			}
			if most > tt.lines*maxCols {
				t.Errorf("%q%s: REP moves %d cells of lines of %d", wrap, tt.char, most, maxCols)
			}
		}
	}
}

func lineText(lines ...string) string { return strings.Join(lines, "\n") }

func TestAttributes(t *testing.T) {
	rgb := func(r, g, b color) color { return colorRGB | r<<16 | g<<8 | b }
	for _, tt := range []struct {
		in   string
		want attr
	}{
		{"1;2;3;5;7;8;9", attr{style: bold | faint | italic | blink | inverse | invisible | strike}},
		{"1;2;3;5;7;8;9;22;23;25;27;28;29", attr{}},
		{"6", attr{style: blink}},
		{"1;0", attr{}},
		{"1;", attr{}},
		{"4", attr{style: underlineOne}},
		{"21", attr{style: 2 * underlineOne}},
		{"4:3", attr{style: 3 * underlineOne}},
		{"4:5;4:2", attr{style: 2 * underlineOne}},
		{"4:3;4:0", attr{}},
		{"4;24", attr{}},
		{"4;3", attr{style: underlineOne | italic}},
		{"31;42", attr{fg: colorBase | 1, bg: colorBase | 2}},
		{"91;102", attr{fg: colorBase | 9, bg: colorBase | 10}},
		{"31;42;39;49", attr{}},
		{"38;5;200;1", attr{fg: colorIndexed | 200, style: bold}},
		{"48:5:200;1", attr{bg: colorIndexed | 200, style: bold}},
		{"38;2;1;2;3;1", attr{fg: rgb(1, 2, 3), style: bold}},
		{"38:2:1:2:3;1", attr{fg: rgb(1, 2, 3), style: bold}},
		{"38:2::1:2:3;1", attr{fg: rgb(1, 2, 3), style: bold}},
		{"58:2::1:2:3;4:3", attr{ul: rgb(1, 2, 3), style: 3 * underlineOne}},
		{"58;5;7", attr{ul: colorIndexed | 7}},
		{"58:5:7;59", attr{}},
		{"38;2;999;0;0", attr{fg: rgb(255, 0, 0)}},
		// What is cut short or unknown takes nothing after it.
		{"1;38;2;1;2", attr{style: bold}},
		{"1;38;5", attr{style: bold}},
		{"38:2:1:2;1", attr{style: bold}},
		{"38;1;1", attr{style: bold}},
		{"38", attr{}},
		{"1:2;3", attr{style: italic}},
		{"10;26;53;73;65535;1", attr{style: bold}},
	} {
		s := screenOf(5, 2, "\x1b["+tt.in+"m")
		if s.cursor.pen != tt.want {
			t.Errorf("SGR %s = %+v, want %+v", tt.in, s.cursor.pen, tt.want)
		}
	}
	// The keyboard sequences of xterm end in m too.
	if s := screenOf(5, 2, "\x1b[>4;1m\x1b[?1m\x1b[<1m"); s.cursor.pen != (attr{}) {
		t.Errorf("a private sequence set %+v", s.cursor.pen)
	}
}

// What is erased or scrolls in has the background in use, and nothing else.
func TestErasedCellsHaveTheBackground(t *testing.T) {
	const red = colorBase | 1
	for _, in := range []string{
		"\x1b[2J", "\x1b[J", "\x1b[H\x1b[2K", "\x1b[H\x1b[K", "\x1b[H\x1b[9X", "\x1b[H\x1b[9@", "\x1b[H\x1b[9P",
		"\x1b[H\x1b[L", "\x1b[H\x1b[M\x1b[2A\x1b[2M", "\x1b[9S", "\x1b[9T", "\x1b[?1049h",
	} {
		s := screenOf(4, 1, "abc\x1b[1;4;41;32m\r"+in)
		for x := range 4 {
			if got := s.row().at(x); got != blank(red) {
				t.Errorf("%q leaves %+v at %d, want a blank on red", in, got, x)
			}
		}
	}
}

func TestLinesAboveTheMainScreen(t *testing.T) {
	for _, tt := range []struct{ name, in, above, text string }{
		{"scroll", "1\r\n2\r\n3\r\n4\r\n5", "1\n2", "3\n4\n5"},
		{"wrap", "abcdefghijkl", "abc", "def\nghi\njkl"},
		{"region from the first row", "1\r\n2\r\n3\x1b[1;2r\x1b[2;1H\n\n", "1\n2", "\n\n3"},
		{"region from another row", "1\r\n2\r\n3\x1b[2;3r\x1b[3;1H\n\n", "", "1"},
		{"SU and DL", "1\r\n2\r\n3\x1b[S\x1b[H\x1b[M", "", "3"},
		{"alternate screen", "0\r\n\n\n1\x1b[?1049h\r\n2\r\n3\r\n4", "0", "2\n3\n4"},
		{"ED 3", "1\r\n2\r\n3\r\n4\x1b[3J", "", "2\n3\n4"},
		{"RIS", "1\r\n2\r\n3\r\n4\x1bc", "", ""},
	} {
		s := screenOf(3, 3, tt.in)
		check(t, s)
		if above, text := aboveOf(s), textOf(s); above != tt.above || text != tt.text {
			t.Errorf("%s: %q above\n%s\nwant %q above\n%s", tt.name, above, text, tt.above, tt.text)
		}
	}

	s := New(8, 2)
	for i := range 3000 {
		fmt.Fprintf(writerTo{s}, "%d\r\n", i)
	}
	check(t, s)
	if s.history.count != 1000 || s.history.at(0).String() != "1999" || s.history.at(999).String() != "2998" {
		t.Errorf("%d lines above, from %s to %s", s.history.count, s.history.at(0), s.history.at(s.history.count-1))
	}
}

type writerTo struct{ s *Screen }

func (w writerTo) Write(p []byte) (int, error) { w.s.Write(p); return len(p), nil }

// Which lines belong together is what a viewer needs to copy them as one.
func TestWrappedLines(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want []bool
	}{
		{"abcd", []bool{false, true, false}},
		{"ab中", []bool{false, true, false}},
		{"abc\r\nd", []bool{false, false, false}},
		{"abcd\r\x1b[K", []bool{false, false, false}},
		{"abcd\x1b[2K", []bool{false, false, false}},
		{"abcd\x1b[1;3H\x1b[1J", []bool{false, false, false}},
		{"abcd\x1b[H\n", []bool{false, false, false}},
		{"abcd\x1b[H\x1b[L", []bool{false, false, true}},
	} {
		s := screenOf(3, 3, tt.in)
		for y, l := range s.main.rows {
			if l.cont != tt.want[y] {
				t.Errorf("%q: line %d goes on from the one above: %v", tt.in, y, l.cont)
			}
		}
	}
}

func TestAnswers(t *testing.T) {
	const (
		text   = "\x1b]10;rgb:ffff/ffff/ffff\x1b\\"
		back   = "\x1b]11;rgb:0000/0000/0000\x1b\\"
		cursor = "\x1b]12;rgb:ffff/ffff/ffff\x1b\\"
	)
	for _, tt := range []struct{ in, want string }{
		{"\x1b[c", "\x1b[?1;2c"}, {"\x1b[0c", "\x1b[?1;2c"}, {"\x1b[1c", ""}, {"\x1b[>c", "\x1b[>0;276;0c"}, {"\x1b[=c", ""},
		{"\x1b[5n", "\x1b[0n"}, {"\x1b[2;3H\x1b[6n", "\x1b[2;3R"}, {"\x1b[2;3H\x1b[?6n", "\x1b[?2;3R"}, {"\x1b[7n\x1b[?5n", ""},
		{"0123456789\x1b[6n", "\x1b[1;10R"},
		{"\x1b[>q", "\x1bP>|terminal\x1b\\"}, {"\x1b[>0q", "\x1bP>|terminal\x1b\\"}, {"\x1b[>1q", ""},
		{"\x1b]10;?\a", text}, {"\x1b]11;?\x1b\\", back}, {"\x1b]12;?\u009c", cursor},
		{"\x1b]10;?;?;?;?\a", text + back + cursor}, {"\x1b]10;red;?\a", back}, {"\x1b]11;?\x18", ""},
		{"\x1b]1;?\a\x1b]13;?\a\x1b]4;1;?\a\x1b]110;?\a\x1b]52;c;?\a", ""},
		{"\x1b]10;?;" + strings.Repeat("?;", 40) + "\a", ""},
		{"\x1b[18t", "\x1b[8;4;10t"}, {"\x1b[14t\x1b[16t\x1b[21t", ""},
		{"\x1bP$qm\x1b\\", "\x1bP0$r\x1b\\"}, {"\x1bP$q\"p\u009c", "\x1bP0$r\x1b\\"}, {"\x1bP$qm\x18", ""}, {"\x1bP+q544e\x1b\\", ""},
		{"\x1b[?u", "\x1b[?0u"}, {"\x1b[>5u\x1b[?u", "\x1b[?5u"},
		{"\x1b[4$p\x1b[4h\x1b[4$p", "\x1b[4;2$y\x1b[4;1$y"}, {"\x1b[20h\x1b[20$p", "\x1b[20;1$y"}, {"\x1b[2$p", "\x1b[2;0$y"},
		{"\x1b[?9999$p", "\x1b[?9999;0$y"}, {"\x1b[?99999999999$p", "\x1b[?2147483647;0$y"}, {"\x1b[?70000$p", "\x1b[?70000;0$y"}, {"\x1b[>4$p", ""},
	} {
		s := screenOf(10, 4, tt.in)
		if got := string(s.Answers()); got != tt.want {
			t.Errorf("%q answers %q, want %q", tt.in, got, tt.want)
		}
		if got := s.Answers(); got != nil {
			t.Errorf("%q is answered twice: %q", tt.in, got)
		}
	}
}

func TestModes(t *testing.T) {
	state := func(s *Screen, mode int) string {
		s.Answers()
		fmt.Fprintf(writerTo{s}, "\x1b[?%d$p", mode)
		return string(s.Answers())
	}
	for _, mode := range []int{1, 6, 7, 25, 47, 66, 1000, 1002, 1003, 1004, 1005, 1006, 1015, 1047, 1049, 2004, 2026} {
		s := New(10, 4)
		for _, tt := range []struct {
			set  string
			want int
		}{{"h", 1}, {"l", 2}} {
			fmt.Fprintf(writerTo{s}, "\x1b[?%d%s", mode, tt.set)
			if got, want := state(s, mode), fmt.Sprintf("\x1b[?%d;%d$y", mode, tt.want); got != want {
				t.Errorf("after %d%s the mode is %q, want %q", mode, tt.set, got, want)
			}
		}
	}
	if s := screenOf(10, 4, "\x1b[?1000;1003;1006;1h"); s.modes.mouse != 1003 || s.modes.mouseEncoding != encodeSGR || !s.modes.cursorKeys {
		t.Errorf("modes in one sequence: %+v", s.modes)
	}
	if s := screenOf(10, 4, "\x1b[?1000h\x1b[?1003h\x1b[?1000l"); s.modes.mouse != 0 {
		t.Errorf("the mouse mode is %d after a reset", s.modes.mouse)
	}
	if s := screenOf(10, 4, "\x1b=\x1b[4 q\x1b[9 q\x1b[>4;2m"); !s.modes.keypad || s.modes.shape != 4 || s.modes.otherKeys != 2 {
		t.Errorf("%+v", s.modes)
	}
	for _, off := range []string{"\x1b[>4m", "\x1b[>4;0m", "\x1b[>m", "\x1b[>4n", "\x1bc"} {
		if s := screenOf(10, 4, "\x1b[>4;2m"+off); s.modes.otherKeys != 0 {
			t.Errorf("%q leaves modifyOtherKeys on", off)
		}
	}
}

func TestKittyKeyboard(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want uint8
	}{
		{"\x1b[>1u", 1}, {"\x1b[>1u\x1b[>3u", 3}, {"\x1b[>1u\x1b[>3u\x1b[<u", 1}, {"\x1b[>1u\x1b[>3u\x1b[<2u", 0}, {"\x1b[<99u", 0},
		{"\x1b[=5u", 5}, {"\x1b[=5u\x1b[=2;2u", 7}, {"\x1b[=5u\x1b[=1;3u", 4}, {"\x1b[=5u\x1b[=1;9u", 5}, {"\x1b[>255u", 31},
		{"\x1b[=5u\x1b[>1u\x1b[<u", 5}, {"\x1b[=5u\x1b[>1u\x1b[<2u", 0},
		// Each buffer has its own.
		{"\x1b[>1u\x1b[?1049h", 0}, {"\x1b[>1u\x1b[?1049h\x1b[>2u\x1b[?1049l", 1}, {"\x1b[?1049h\x1b[>2u\x1b[?1049l\x1b[?1049h", 0},
		// The oldest go first when there are too many.
		{strings.Repeat("\x1b[>1u", 20) + strings.Repeat("\x1b[>2u", 15) + "\x1b[<14u", 2},
		{strings.Repeat("\x1b[>1u", 20) + strings.Repeat("\x1b[>2u", 15) + "\x1b[<15u", 1},
		{strings.Repeat("\x1b[>1u", 20) + strings.Repeat("\x1b[>2u", 15) + "\x1b[<16u", 0},
	} {
		s := screenOf(10, 4, tt.in)
		if k := s.buffer().keys; k.flags[k.n] != tt.want {
			t.Errorf("%q leaves the flags %d, want %d", tt.in, k.flags[k.n], tt.want)
		}
	}
}

// A program that asks and never reads cannot grow the answers, nor get part of
// one.
func TestAnswersAreBounded(t *testing.T) {
	s := screenOf(80, 24, strings.Repeat("\x1b[c", 1<<16))
	got := string(s.Answers())
	if n := len("\x1b[?1;2c"); len(got) != maxAnswers/n*n || strings.Trim(got, "\x1b[?1;2c") != "" {
		t.Errorf("%d bytes of answers", len(got))
	}
}

func TestResize(t *testing.T) {
	const five = "1\r\n2\r\n3\r\n4\r\n5"
	for _, tt := range []struct {
		name        string
		in          string // on a screen of 6 by 5
		cols, rows  uint16
		above, text string
		x, y        int
	}{
		{"same", five + "\x1b[2;3r", 6, 5, "", five, 0, 0},
		{"fewer rows, cursor in the last", five, 6, 3, "1\n2", "3\n4\n5", 1, 2},
		{"fewer rows, cursor in the first", five + "\x1b[H", 6, 3, "", "1\n2\n3", 0, 0},
		{"fewer rows, cursor between", five + "\x1b[4;1H", 6, 3, "1", "2\n3\n4", 0, 2},
		{"more rows, cursor in the last", "0\r\n" + five, 6, 7, "", "0\n" + five, 1, 5},
		{"more rows, cursor in the first", "0\r\n" + five + "\x1b[H", 6, 7, "0", five, 0, 0},
		{"one cell", five + "abc", 1, 1, "1\n2\n3\n4", "5", 0, 0},
		{"fewer columns", "abcdef\x1b[1;5H", 3, 5, "", "abc", 2, 0},
		{"fewer columns, full line", "abcdef", 3, 5, "", "abc", 2, 0},
		{"more columns, full line", "abcdef", 8, 5, "", "abcdef", 6, 0},
		{"more rows, full line", "abcdef", 6, 6, "", "abcdef", 5, 0},
		{"through a wide character", "a中b", 2, 5, "", "a", 1, 0},
		{"no size", "abc", 0, 0, "", "a", 0, 0},
		{"alternate, fewer rows", "m\x1b[?1049h\x1b[H" + five, 6, 3, "", "3\n4\n5", 1, 2},
		{"alternate, more rows", "m\x1b[?1049h\x1b[H" + five, 6, 7, "", five, 1, 4},
		{"main behind the alternate, fewer rows", five + "\x1b[?1049h\x1b[H", 6, 3, "1\n2", "", 0, 0},
	} {
		s := screenOf(6, 5, tt.in)
		s.Resize(tt.cols, tt.rows)
		check(t, s)
		text := textOf(s)
		tt.text = strings.ReplaceAll(tt.text, "\r", "")
		if above := aboveOf(s); above != tt.above || text != tt.text || s.cursor.x != tt.x || s.cursor.y != tt.y {
			t.Errorf("%s: %q above\n%s\nat %d,%d, want %q above\n%s\nat %d,%d",
				tt.name, above, text, s.cursor.x, s.cursor.y, tt.above, tt.text, tt.x, tt.y)
		}
	}

	// The main screen comes back at the size of now, with the cursor where the
	// program left it.
	s := screenOf(6, 5, five+"\x1b[?1049h")
	s.Resize(6, 3)
	s.Resize(8, 4)
	s.Write([]byte("\x1b[?1049lX"))
	check(t, s)
	if got := textOf(s); got != "2\n3\n4\n5X" {
		t.Errorf("the main screen came back as\n%s", got)
	}
	// What REP repeats no longer fits.
	s = screenOf(2, 2, "漢")
	s.Resize(1, 2)
	s.Write([]byte("\x1b[b"))
	check(t, s)
	if got := textOf(s); got != "\ufffd" {
		t.Errorf("a wide character on one column is %q", got)
	}
	// Tab stops of the program stay, and new columns get one at every eighth after
	// the last.
	s = screenOf(10, 1, "\x1b[3g\x1b[3G\x1bH")
	s.Resize(20, 1)
	s.Write([]byte("\ra\tb\tc"))
	if got := textOf(s); got != "a b       c" {
		t.Errorf("the tab stops give %q", got)
	}
	// A coloured line does not colour the columns that are new.
	s = screenOf(3, 1, "\x1b[41m\x1b[2J")
	s.Resize(5, 1)
	if s.row().at(2) != blank(colorBase|1) || s.row().at(3) != blank(0) {
		t.Errorf("the line is %+v, %+v", s.row().at(2), s.row().at(3))
	}
}

// stopsOf returns the columns of the tab stops that are on the screen.
func stopsOf(b *buffer, cols int) []int {
	var stops []int
	for x := range cols {
		if b.tabs.has(x) {
			stops = append(stops, x)
		}
	}
	return stops
}

// The stops here are those of xterm.js 6.1.0-beta.340.
func TestTabStopsOfEachBuffer(t *testing.T) {
	const (
		own   = "\x1b[3g\x1b[4G\x1bH" // one stop, in column 3
		enter = "\x1b[?1049h"
		leave = "\x1b[?1049l"
	)
	for _, tt := range []struct {
		name  string
		steps []event // on a screen of 20 by 2
		main  []int
		alt   []int
	}{
		{"new", nil, []int{0, 8, 16}, []int{0, 8, 16}},
		{"of the main screen", []event{{out: own + enter}}, []int{3}, []int{0, 8, 16}},
		{"of the alternate screen", []event{{out: enter + own}}, []int{0, 8, 16}, []int{3}},
		{"of both", []event{{out: own + enter + "\x1b[3g\x1b[6G\x1bH"}}, []int{3}, []int{5}},
		{"47", []event{{out: "\x1b[?47h" + own}}, []int{0, 8, 16}, []int{3}},
		{"left", []event{{out: enter + own + leave}}, []int{0, 8, 16}, []int{0, 8, 16}},
		{"entered again", []event{{out: enter + own + leave + enter}}, []int{0, 8, 16}, []int{0, 8, 16}},
		{"RIS", []event{{out: own + enter + own + "\x1bc"}}, []int{0, 8, 16}, []int{0, 8, 16}},
		{"DECSTR", []event{{out: own + "\x1b[!p"}}, []int{3}, []int{0, 8, 16}},
		{"more columns", []event{{out: own + enter}, {cols: 30, rows: 2}}, []int{3, 11, 19, 27}, []int{0, 8, 16, 24}},
		{"more columns for the alternate screen", []event{{out: enter + own}, {cols: 30, rows: 2}}, []int{0, 8, 16, 24}, []int{3, 11, 19, 27}},
		{"more rows", []event{{out: own}, {cols: 20, rows: 3}}, []int{3, 11, 19}, []int{0, 8, 16}},
		{"more rows and no stops", []event{{out: "\x1b[3g"}, {cols: 20, rows: 3}}, []int{0, 8, 16}, []int{0, 8, 16}},
		{"fewer columns and more", []event{{out: "\x1b[3g\x1b[4G\x1bH\x1b[18G\x1bH"}, {cols: 10, rows: 2}, {cols: 20, rows: 2}}, []int{3, 17}, []int{0, 8, 16}},
		{"as many columns as a stop that was cut", []event{{out: "\x1b[3g\x1b[4G\x1bH\x1b[18G\x1bH"}, {cols: 5, rows: 2}, {cols: 17, rows: 2}}, []int{3}, []int{0, 8, 16}},
		{"left after a resize", []event{{out: enter}, {cols: 10, rows: 2}, {out: leave + enter + "\x1b[3g\x1b[4G\x1bH"}, {cols: 20, rows: 2}}, []int{0, 8, 16}, []int{3, 11, 19}},
	} {
		s := New(20, 2)
		for _, e := range tt.steps {
			if e.cols > 0 {
				s.Resize(e.cols, e.rows)
			} else {
				s.Write([]byte(e.out))
			}
			check(t, s)
		}
		if got := stopsOf(&s.main, s.cols); !slices.Equal(got, tt.main) {
			t.Errorf("%s: the stops of the main screen are %v, want %v", tt.name, got, tt.main)
		}
		if got := stopsOf(&s.alt, s.cols); !slices.Equal(got, tt.alt) {
			t.Errorf("%s: the stops of the alternate screen are %v, want %v", tt.name, got, tt.alt)
		}
		checkRoundTrip(t, s, "\x1b[3g\x1b[2G\x1bH\x1b[?1049h\x1b[3g\x1b[5G\x1bH")
	}
}

func TestSizeIsBounded(t *testing.T) {
	for _, tt := range []struct {
		cols, rows uint16
		c, r       int
	}{{0, 0, 1, 1}, {80, 24, 80, 24}, {65535, 65535, 1000, 1000}} {
		s := New(tt.cols, tt.rows)
		r := New(5, 5)
		r.Resize(tt.cols, tt.rows)
		for _, s := range []*Screen{s, r} {
			s.Write([]byte("中ab\r\n\tc\x1b[999;999Hd\n\x1b[H\x1b[L\x1b[M\x1b[@\x1b[P\x1b[Z"))
			check(t, s)
			if s.cols != tt.c || s.rows != tt.r {
				t.Errorf("a size of %d by %d is %d by %d", tt.cols, tt.rows, s.cols, s.rows)
			}
		}
	}
}

// maxMemory is what the package comment states for the largest screen.
const maxMemory = 200 << 20

// heapInUse is what is reachable on the heap.
func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// A line that stays must not keep those that a resize took away.
func TestMemoryIsBoundedOverResizes(t *testing.T) {
	before := heapInUse()
	s := New(1000, 1000)
	row := []byte(strings.Repeat("x\u0301", 1000))
	for range 4 {
		for range 1000 {
			s.Write(row)
		}
		s.Write([]byte("\x1b[6;1H"))
		s.Resize(1000, 2)
		s.Resize(1000, 1000)
	}
	s.Resize(1000, 2)
	s.Write([]byte("\x1b[3J"))
	if n := heapInUse() - before; n > 8<<20 {
		t.Errorf("a screen of 2 rows takes %d MiB after some resizes", n>>20)
	}
	check(t, s)
}

// Nor may the room that a scroll of many lines works in.
func TestMemoryIsBoundedAfterALargeScroll(t *testing.T) {
	row := []byte(strings.Repeat("x\u0301", 1000))
	for name, scroll := range map[string]string{
		"SU": "\x1b[999S", "SD": "\x1b[999T", "IL": "\x1b[H\x1b[999L", "DL": "\x1b[H\x1b[999M",
	} {
		before := heapInUse()
		s := New(1000, 1000)
		s.Write([]byte("\x1b[?1049h"))
		for range 1000 {
			s.Write(row)
		}
		s.Write([]byte(scroll))
		s.Resize(1000, 2)
		if n := heapInUse() - before; n > 8<<20 {
			t.Errorf("%s: a screen of 2 rows takes %d MiB after the scroll", name, n>>20)
		}
		check(t, s)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	before := heapInUse()
	s := New(1000, 1000)
	if n := heapInUse() - before; n > 1<<20 {
		t.Errorf("an empty screen takes %d bytes", n)
	}
	// Every cell of both screens and above them, each with a mark, written a
	// few times over, and strings that never end between.
	row := []byte(strings.Repeat("x\u0301", 1000))
	str := []byte("\x1b]" + strings.Repeat("0123456789", 1<<12) + "\x1b\\\x1bP" + strings.Repeat("0123456789", 1<<12) + "\x1b\\")
	for range 2200 {
		s.Write(row)
	}
	s.Write([]byte("\x1b[?1049h"))
	for range 1100 {
		s.Write(row)
	}
	for range 100 {
		s.Write(str)
		s.Write([]byte("\x1b[c\x1b[>1u"))
	}
	if n := heapInUse() - before; n > maxMemory {
		t.Errorf("a full screen takes %d bytes, want at most %d", n, maxMemory)
	} else {
		t.Logf("a full screen takes %d MiB", n>>20)
	}
	check(t, s)
}

// The marks of characters that were overwritten are not kept.
func TestMarksThatAreOverwrittenGo(t *testing.T) {
	s := screenOf(20, 2, strings.Repeat("abc\u0301defg\u0308h\r", 10000))
	check(t, s)
	if got := textOf(s); got != "abc\u0301defg\u0308h" {
		t.Errorf("the line is %q", got)
	}
}

// Nor are those that a line had room for before a resize.
func TestMarksGoWhenALineGetsShorter(t *testing.T) {
	s := screenOf(47, 3, strings.Repeat("a\u0301\r", 40)+"a\u0301b\u0308")
	s.Resize(1, 3)
	check(t, s)
	if got := textOf(s); got != "a\u0301" {
		t.Errorf("the line is %q", got)
	}
	checkRoundTrip(t, s, "")

	// A line that was cleared does not keep room for them.
	s = screenOf(1000, 3, strings.Repeat("a\u0301", 1000)+"\x1b[2J")
	s.Resize(1, 3)
	for y, l := range s.main.rows {
		if cap(l.marks) > marksLimit(1) {
			t.Errorf("line %d has room for %d marks", y, cap(l.marks))
		}
	}
}

func TestFormatShowsNothing(t *testing.T) {
	s := screenOf(20, 2, "hunter2")
	for _, v := range []any{s, *s, []*Screen{s}, struct{ S *Screen }{s}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%c", "%!"} {
			got := fmt.Sprintf(verb, v)
			// 104 is the h in decimal, 68 in hexadecimal.
			if strings.Contains(got, "hunter") || strings.Contains(got, "104") || strings.Contains(got, "68") {
				t.Errorf("%s prints the text: %.80q", verb, got)
			}
		}
	}
	if got := fmt.Sprintf("%d", s); got != "[terminal screen]" {
		t.Errorf("a screen prints as %q", got)
	}
}
