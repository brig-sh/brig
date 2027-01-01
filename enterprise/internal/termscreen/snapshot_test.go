// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// event is output of a program, or a new size if cols is not 0.
type event struct {
	out        string
	cols, rows uint16
}

// recorded is what programs write, by hand but as they do it. Each starts on a
// screen of 20 by 6.
var recorded = map[string][]event{
	"prompt": {
		{out: "\x1b[?2004h\x1b]0;user@host: ~\a\x1b[01;32muser@host\x1b[00m:\x1b[01;34m~\x1b[00m$ "},
		{out: "ls -\b \b--color\r\n\x1b[?2004l\r"},
		{out: "\x1b[0m\x1b[01;34mbin\x1b[0m  \x1b[38;5;208mnotes.txt\x1b[0m  \x1b[48:2::40:40:60mlong-name-that-wraps\x1b[0m\r\n"},
		{cols: 30, rows: 4},
		{out: "\x1b[?2004h\x1b[01;32muser@host\x1b[00m$ \x1b[K\x1b[4 q"},
	},
	"full screen": {
		{out: "$ edit\r\n\x1b[?1049h\x1b[22;0;0t\x1b[?1h\x1b=\x1b[?1006;1000h\x1b[>4;2m\x1b[>1u\x1b[?25l\x1b[H\x1b[2J"},
		{out: "\x1b[1;5r\x1b[1;1Hone\x1b[2;1Htwo\x1b[3;1Hthree\x1b[4;1Hfour\x1b[5;1Hfive\x1b[6;1H\x1b[7m status \x1b[27m\x1b[44m\x1b[K\x1b[m"},
		{out: "\x1b[5;1H\nsix\x1b[1;1H\x1bMzero\x1b[2;4r\x1b[2;1H\x1b[L\x1b[32m+ new\x1b[39m\x1b[r"},
		{cols: 24, rows: 5},
		{out: "\x1b[?2026h\x1b[H\x1b(0lqqk\x1b(B\x1b[2;3H\x1b7\x1b[?2026l\x1b[4;3H\x1b[?12l\x1b[?25h\x1b[2 q"},
		{cols: 20, rows: 6},
		{out: "\x1b[c\x1b[?u\x1b]11;?\x1b\\"},
	},
	"wide characters": {
		{out: "漢字とかな交じり文の行です、折り返す\r\n123456789012345678漢1234567890123456789漢\r\n"},
		{out: "e\u0301e\u0301\x1b[3;20He\u0301x\u0308\x1b[4;19H👩\u200d💻❤\ufe0f\x1b[4;20Hx\x1b[H\x1b[2@\x1b[3P"},
		{cols: 7, rows: 6},
		{out: "\x1b[2;7H漢\x1b[1;7H字\u0301"},
	},
	"progress": {
		{out: "fetch\r\n\x1b[?25l\r[=>        ]  10%\r[===>      ]  30%\x1b[K\r[=====>    ]"},
		{cols: 14, rows: 3},
		{out: "\r\x1b[32m[==========]\x1b[0m 100%\x1b[K\r\n\x1b[1A\x1b[2K\rdone\r\n\x1b[?25h"},
	},
}

func randomOutput(rng *rand.Rand, n int) string {
	pick := func(s ...string) string { return s[rng.IntN(len(s))] }
	var b strings.Builder
	for range n {
		switch rng.IntN(16) {
		case 0, 1:
			b.WriteString("the quick brown fox jumps over"[:1+rng.IntN(30)])
		case 2:
			b.WriteString(pick("漢", "字", "é", "─", "e\u0301", "\u0308", "👩\u200d💻", "\u202e", "\ue0b0", "\u009b", "\u0084"))
		case 3:
			b.WriteString(pick("\r\n", "\n", "\r", "\b", "\t", "\x0e", "\x0f", "\a", "\x18"))
		case 4, 5:
			fmt.Fprintf(&b, "\x1b[%d;%dH", rng.IntN(12), rng.IntN(25))
		case 6, 7:
			fmt.Fprintf(&b, "\x1b[%d%c", rng.IntN(9), "ABCDEFGHIJKLMPSTXZ@`abdefgrsu"[rng.IntN(29)])
		case 8:
			fmt.Fprintf(&b, "\x1b[%d;%dr", rng.IntN(6), rng.IntN(12))
		case 9:
			fmt.Fprintf(&b, "\x1b[%d;%dm", rng.IntN(110), rng.IntN(110))
		case 10:
			b.WriteString(pick("\x1b[38;5;99m", "\x1b[48;2;1;2;3m", "\x1b[4:3m", "\x1b[58:5:9m", "\x1b[58:2::9:8:7m", "\x1b[m"))
		case 11:
			fmt.Fprintf(&b, "\x1b[?%s%s", pick("1", "6", "7", "25", "47", "66", "1000", "1003", "1004", "1006", "1015", "1047", "1048", "1049", "2004", "2026"), pick("h", "h", "l"))
		case 12:
			b.WriteString(pick("\x1b7", "\x1b8", "\x1bD", "\x1bE", "\x1bH", "\x1bM", "\x1b=", "\x1b>", "\x1b(0", "\x1b)0", "\x1b(B", "\x1b[!p", "\x1b[4h", "\x1b[20h", "\x1b[4l"))
		case 13:
			b.WriteString(pick("\x1b[c", "\x1b[>c", "\x1b[6n", "\x1b[?6n", "\x1b[?1$p", "\x1b]10;?\a", "\x1b]52;c;?\a", "\x1b[>q", "\x1b[?u", "\x1b[18t", "\x1bP$qm\x1b\\", "\x1bP+q41\x1b\\"))
		case 14:
			b.WriteString(pick("\x1b[>1u", "\x1b[>9u", "\x1b[<u", "\x1b[=3u", "\x1b[=8;2u", "\x1b[>4;2m", "\x1b[>4m", "\x1b[3 q", "\x1b[g", "\x1b[3g"))
		case 15:
			b.WriteByte(byte(rng.Uint32()))
		}
	}
	return b.String()
}

// allowed is every sequence that may be in a snapshot. None of them makes a
// terminal answer.
var allowed = regexp.MustCompile(`^(?:\x1b(?:` + strings.Join([]string{
	`[78=>H]`, `[()][0B]`, // cursor, keypad, tab stop, character sets
	`\[!p`, `\[r`, `\[\d+;\d+r`, `\[[23]J`, `\[3g`, `\[H`, `\[\d+;\d+H`, `\[\d+G`, `\[D`,
	`\[[\d:;]*m`,
	`\[(?:4|20)[hl]`,
	`\[\?(?:1|6|7|25|1000|1002|1003|1004|1005|1006|1015|2004)[hl]`, `\[\?1047h`, `\[\?1049l`, `\[\?2026l`,
	`\[<99u`, `\[=\d+;1u`, `\[>\d+u`, `\[>4;[0-3]m`, `\[[0-6] q`,
}, "|") + `)|\r\n|\r|\x0e|\x0f)`)

// begun is every start of a sequence or a string that a snapshot may end with.
var begun = regexp.MustCompile(`^\x1b(?:` + strings.Join([]string{
	`[ -/]{0,3}`, `[\[P](?:0\?|[<-?]?[\d:;]*[ -/]{0,3})`,
	`\]\?;`, `\]1?`, `\]1[0-2]`, `\]1[0-2];[^\x00-\x1f]{0,29}`,
	`P0\?~`, `P\$q(?:\?|[\x00-\x17\x19\x1c-\x1f\x7f]*(?:[ -/][\x00-\x17\x19\x1c-\x1f\x7f]*){0,2}(?:[@-~][\x00-\x17\x19\x1c-\x1f\x7f]*)?)`,
}, "|") + `)$`)

func checkSnapshot(t testing.TB, snap []byte) {
	t.Helper()
	if len(snap) > maxSnapshot {
		t.Fatalf("a snapshot of %d bytes", len(snap))
	}
	// It cancels what the terminal is inside of, once and first of all.
	snap, ok := bytes.CutPrefix(snap, []byte{can})
	if !ok {
		t.Fatalf("a snapshot starts with %.4q", snap)
	}
	// It may end inside a character.
	for i := range min(len(snap), utf8.UTFMax) {
		if p := snap[len(snap)-1-i:]; utf8.RuneStart(p[0]) {
			if !utf8.FullRune(p) {
				snap = snap[:len(snap)-len(p)]
			}
			break
		}
	}
	for p := snap; len(p) > 0; {
		if p[0] < ' ' {
			n := len(allowed.Find(p[:min(len(p), 128)]))
			if n == 0 && len(p) < 256 && begun.Match(p) {
				return
			}
			if n == 0 {
				t.Fatalf("a snapshot holds %.20q", p)
			}
			p = p[n:]
			continue
		}
		r, size := utf8.DecodeRune(p)
		if r == utf8.RuneError && size == 1 || !drawable(r) {
			t.Fatalf("a snapshot holds %.4q", p)
		}
		p = p[size:]
	}
}

// same compares all that a snapshot of full detail keeps.
func same(t testing.TB, got, want *Screen) {
	t.Helper()
	lines := func(s *Screen) (ls []*line) {
		for i := range s.history.count {
			ls = append(ls, s.history.at(i))
		}
		ls = append(ls, s.main.rows...)
		if s.onAlt {
			ls = append(ls, s.alt.rows...)
		}
		return ls
	}
	g, w := lines(got), lines(want)
	if len(g) != len(w) {
		t.Fatalf("%d lines, want %d", len(g), len(w))
	}
	for i := range w {
		// Nothing is above the first line of a buffer for it to go on from.
		first := i == 0 || want.onAlt && i == len(w)-want.rows
		if g[i].cont != w[i].cont && !first {
			t.Fatalf("line %d goes on from the one above: %v", i, g[i].cont)
		}
		for x := range want.cols {
			a, b := g[i].at(x), w[i].at(x)
			if am, bm := string(g[i].marksOf(a)), string(w[i].marksOf(b)); am != bm {
				t.Fatalf("line %d, column %d has the marks %+q, want %+q", i, x, am, bm)
			}
			a.marks, b.marks = 0, 0
			if a != b {
				t.Fatalf("line %d, column %d is %+v, want %+v", i, x, a, b)
			}
		}
	}
	m := want.modes
	m.synchronized = false
	if got.modes != m || got.cursor != want.cursor || got.onAlt != want.onAlt {
		t.Fatalf("%+v, cursor %+v, want %+v, %+v", got.modes, got.cursor, m, want.cursor)
	}
	buffers := [][2]*buffer{{&got.main, &want.main}}
	if want.onAlt {
		buffers = append(buffers, [2]*buffer{&got.alt, &want.alt})
	}
	for _, b := range buffers {
		if g, w := stopsOf(b[0], got.cols), stopsOf(b[1], want.cols); !slices.Equal(g, w) {
			t.Fatalf("a buffer has the tab stops %v, want %v", g, w)
		}
		if b[0].top != b[1].top || b[0].bottom != b[1].bottom || b[0].saved != b[1].saved || b[0].keys.n != b[1].keys.n ||
			!bytes.Equal(b[0].keys.flags[:b[0].keys.n+1], b[1].keys.flags[:b[1].keys.n+1]) {
			t.Fatalf("a buffer has region %d to %d, saved cursor %+v, keys %v, want %d to %d, %+v, %v", b[0].top, b[0].bottom,
				b[0].saved, b[0].keys, b[1].top, b[1].bottom, b[1].saved, b[1].keys)
		}
	}
}

// checkRoundTrip draws the snapshot of s on a new screen and on one that was
// used, and wants the same state and the same snapshot from both.
func checkRoundTrip(t testing.TB, s *Screen, before string) {
	t.Helper()
	snap := s.Snapshot()
	checkSnapshot(t, snap)
	used := New(uint16(s.cols), uint16(s.rows))
	used.Write([]byte(before))
	// What the program of before began is not part of the terminal's state.
	used.parser = parser{}
	used.Answers()
	for _, again := range []*Screen{New(uint16(s.cols), uint16(s.rows)), used} {
		again.Write(snap)
		check(t, again)
		if a := again.Answers(); a != nil {
			t.Fatalf("a snapshot is answered with %q", a)
		}
		same(t, again, s)
		if got := again.Snapshot(); !bytes.Equal(got, snap) {
			t.Fatalf("the snapshot of a snapshot is\n%q\nwant\n%q", got, snap)
		}
	}
}

// play runs events on a new screen. cut returns how much of the output to write
// at once.
func play(events []event, cut func(left int) int) *Screen {
	s := New(20, 6)
	for _, e := range events {
		if e.cols > 0 {
			s.Resize(e.cols, e.rows)
			continue
		}
		for p := []byte(e.out); len(p) > 0; {
			n := cut(len(p))
			s.Write(p[:n])
			p = p[n:]
		}
	}
	return s
}

// However the output is cut, inside a character or a sequence too, the screen
// is the same.
func TestAnySplitGivesTheSameScreen(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	streams := map[string][]event{}
	for name, events := range recorded {
		streams[name] = events
	}
	for i := range 200 {
		streams[fmt.Sprint("random ", i)] = []event{
			{out: randomOutput(rng, 40)}, {cols: uint16(1 + rng.IntN(30)), rows: uint16(1 + rng.IntN(9))}, {out: randomOutput(rng, 40)},
		}
	}
	for name, events := range streams {
		whole := play(events, func(left int) int { return left })
		check(t, whole)
		want, answers := whole.Snapshot(), whole.Answers()
		for i := range 20 {
			s := play(events, func(left int) int {
				if i == 0 {
					return 1
				}
				return 1 + rng.IntN(min(left, 2*i))
			})
			if got := s.Snapshot(); !bytes.Equal(got, want) {
				t.Fatalf("%s: split %d gives\n%q\nwant\n%q", name, i, got, want)
			}
			if got := s.Answers(); !bytes.Equal(got, answers) {
				t.Fatalf("%s: split %d answers %q, want %q", name, i, got, answers)
			}
		}
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	for name, events := range recorded {
		t.Run(name, func(t *testing.T) {
			// After each event, as a viewer can come at any time.
			for i := range events {
				checkRoundTrip(t, play(events[:i+1], func(left int) int { return left }), recorded["full screen"][0].out)
			}
		})
	}
	t.Run("random", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(1, 2))
		for range 3000 {
			s := New(uint16(1+rng.IntN(24)), uint16(1+rng.IntN(10)))
			s.Write([]byte(randomOutput(rng, 1+rng.IntN(60))))
			if rng.IntN(3) == 0 {
				s.Resize(uint16(1+rng.IntN(24)), uint16(1+rng.IntN(10)))
				s.Write([]byte(randomOutput(rng, rng.IntN(10))))
			}
			check(t, s)
			checkRoundTrip(t, s, randomOutput(rng, 30))
		}
	})
	// The states that take most to write out.
	for _, in := range []string{
		"", "0123456789", "01234567漢", "\x1b[41m0123456789\x1b[m", "abc\r\n0123456789\u0301",
		"\x1b[?7l0123456789", "\x1b)0\x0e0123456789", "\x1b[4h0123456789", "\x1b[?25l0123456789",
		"\x1b[2;3r\x1b[?6h\x1b[2;4H\x1b[31m\x1b(0\x1b7\x1b[?6l\x1b[m\x1b(B\x1b[H",
		"\x1b[2;3r\x1b7\x1b[?6h0123456789\x1b[?1049h\x1b[1;2r\x1b[?6habcdefghij",
		"\x1b[42m0123456789漢\x1b[41m0123456789012345678901234567890123456789",
		// The alternate screen needs lines that wrap after the saved cursor of the
		// main one is written.
		"\x1b[?7l\x1b7\x1b[?7h0123456789a", "\x1b[?7l\x1b7\x1b[?1049h\x1b[?7h0123456789a", "\x1b7\x1b[?7l0123456789a",
		"\x1b[3g\x1b[4G\x1bH\x1b[?1049h", "\x1b[?1049h\x1b[3g\x1b[4G\x1bH", "\x1b[3g\x1b[?1049h\x1b[4G\x1bH",
		"\x1b[3g", "\x1b[H\x1bH\x1b[10G\x1bH", "\x1b[=1u\x1b[>2u\x1b[?1049h\x1b[=4u\x1b[>8u\x1b[>16u",
	} {
		s := New(10, 4)
		s.Write([]byte(in))
		checkRoundTrip(t, s, "\x1b[=1u\x1b[>2u\x1b[?1049h\x1b[>3u\x1b[2;3r\x1b[?6h\x1b[4;20h\x1b[41mabc\x1b[3g")
	}
}

// What a program sends to the terminal and not to the screen is in no snapshot.
func TestSnapshotHoldsNothingElse(t *testing.T) {
	const secret = "c2VjcmV0"
	for _, in := range []string{
		"\x1b]52;c;" + secret + "\a", "\x1b]0;" + secret + "\a", "\x1b]8;;https://example.com/" + secret + "\x1b\\", "\x1b]1337;File=:" + secret + "\a",
		"\x1bP+q" + secret + "\x1b\\", "\x1bPq" + secret + "\x1b\\", "\x1b_G" + secret + "\x1b\\", "\x1b^" + secret + "\x1b\\", "\x1bX" + secret + "\x1b\\",
		"\x1b[8;33;44t", "\x1b[?996n", "\x1b[>7;33m", "\x1b[33;44\"p", "\x1b[?33m", "\x1b[33\x18",
	} {
		s := screenOf(20, 3, "a"+in)
		if got, want := s.Snapshot(), screenOf(20, 3, "a").Snapshot(); !bytes.Equal(got, want) && in != "\x1b[33\x18" {
			t.Errorf("%q changes the snapshot to\n%q\nfrom\n%q", in, got, want)
		}
		// Of an unfinished one it holds the start, if that is no string.
		cut := in[:len(in)-1]
		got, ok := bytes.CutPrefix(screenOf(20, 3, "a"+cut).Snapshot(), screenOf(20, 3, "a").Snapshot())
		if !ok || bytes.Contains(got, []byte(secret)) || cut[1] == '[' && string(got) != cut {
			t.Errorf("%q cut short ends the snapshot with %q", in, got)
		}
	}
}

// settle takes from s what a snapshot does not hold, as the package comment
// says, so that s goes on as a terminal that got its snapshot.
func settle(s *Screen) {
	s.last = 0
	s.modes.synchronized = false
	s.main.rows[0].cont = s.main.rows[0].cont && s.history.count > 0
	if s.history.count > 0 {
		s.history.at(0).cont = false
	}
	s.alt.rows[0].cont = false
}

// goesOn has s and a new screen that got the snapshot of s read rest. After each
// piece of it both must be the same and have given the same answers.
func goesOn(t testing.TB, s *Screen, rest []byte, piece int) {
	t.Helper()
	s.Answers()
	snap := s.Snapshot()
	checkSnapshot(t, snap)
	viewer := New(uint16(s.cols), uint16(s.rows))
	viewer.Write(snap)
	if a := viewer.Answers(); a != nil {
		t.Fatalf("the snapshot %q is answered with %q", snap, a)
	}
	for read := 0; ; {
		got, want := viewer.Snapshot(), s.Snapshot()
		if !bytes.Equal(got, want) {
			t.Fatalf("after a snapshot that ends with %q and then %q the screen is\n%q\nwant\n%q", snap[max(0, len(snap)-40):], rest[:read], got, want)
		}
		if got, want := viewer.Answers(), s.Answers(); !bytes.Equal(got, want) {
			t.Fatalf("after a snapshot that ends with %q the answers to %q are %q, want %q", snap[max(0, len(snap)-40):], rest[:read], got, want)
		}
		if read == len(rest) {
			return
		}
		n := min(piece, len(rest)-read)
		viewer.Write(rest[read : read+n])
		s.Write(rest[read : read+n])
		read += n
	}
}

// A viewer that gets a snapshot and the output after it sees what one sees that
// got all of the output, wherever the two meet, and is asked the same.
func TestOutputGoesOnAfterASnapshot(t *testing.T) {
	long := strings.Repeat("x", 2*maxString)
	for _, tt := range []struct {
		name, in string
		// answers is how many answers all of it gets.
		answers int
	}{
		{"parameters", "\x1b[1;31mred\x1b[2;3Hx\x1b[;5Hy\x1b[5;Hz\x1b[00002Cw", 0},
		{"colons", "\x1b[4:3mu\x1b[38:2::1:2:3mc\x1b[58:5:9mv\x1b[48;2;250;251;252;38;2;100;101;102;58:2::103:104:105;1;3mlonger than 64", 0},
		{"prefix", "\x1b[?6;2004hx\x1b[>4;2m\x1b[>5u\x1b[=3;2u\x1b[<u", 0},
		{"intermediates", "\x1b[4 qx\x1b[!py\x1b[1\"qz\x1b[?1;2$rw", 0},
		{"character sets", "\x1b(0lqk\x1b)0\x0ex\x1b(B\x0fq\x1b#8", 0},
		{"escape sequences", "ab\x1b7\x1b[3;4H\x1b8c\x1bMd\x1bEe\x1bc\x1b=f", 0},
		{"C1 controls", "\u009b31mred\u009b6n\u009d0;title\u009cx\u0085y", 1},
		{"device attributes", "a\x1b[c\x1b[0c\x1b[>c\x1b[>0cb", 4},
		{"status", "ab\x1b[5n\x1b[6n\x1b[?6nc", 3},
		{"modes", "a\x1b[?2004$p\x1b[4$p\x1b[?99999$pb\x1b[?99999999999$p", 4},
		{"colours", "a\x1b]10;?\ab\x1b]11;?\x1b\\c\x1b]12;?\u009cd\x1b]10;?;?;?\ae\x1b]10;red;?\a", 7},
		{"name, keyboard and size", "a\x1b[>q\x1b[>0q\x1b[?u\x1b[18tb", 4},
		{"DECRQSS", "a\x1bP$qm\x1b\\b\x1bP$q q\x1b\\c\x1bP1$q\"p\u009cd\x1bP$q\x1b\\e", 4},
		{"DECRQSS with control characters", "a\x1bP$q\rm\n\x1b\\b\x1bP$q \x7fq\x1b\\c\n\x1bP$qm\x18\nd", 2},
		{"DECRQSS of nothing", "a\x1bP$qmm\x1b\\b\x1bP$q$$$}\x1b\\c\x1bP$q字\x1b\\d\x1bP$q" + long + "\x1b\\e", 4},
		{"DECRQSS that ends in nothing", "a\x1bP$qm\x18b\x1bP$q" + long + "\x1ac", 0},
		{"title", "a\x1b]0;title\ab\x1b]2;title\x1b\\c\x1b]1;icon\ad\x1b]0;漢字\u0081e", 0},
		{"long title", "a\x1b]0;" + long + "\ab\x1b]2;" + long + "\x1b\\c", 0},
		{"OSC that is almost a query", "a\x1b]1;?\ab\x1b]13;?\ac\x1b]110;?\ad\x1b]10;" + long + ";?\ae\x1b]?;10;?\af\x1b]\ag", 0},
		{"query in another string", "a\x1b]0;10;?\ab\x1b]52;c;?\x1b\\c\x1b_10;?\x1b\\d\x1b]0;[6n\ae", 0},
		{"clipboard", "a\x1b]52;c;aGVsbG8gd29ybGQ=\x1b\\b\x1b]52;c;aGk=\ac", 0},
		{"link", "a\x1b]8;;https://example.com/10;?\x1b\\text\x1b]8;;\x1b\\b", 0},
		{"DCS", "a\x1bPqabc\ad\x1b\\b\x1bP+q544e\x1b\\c\x1bP1;2|17/ab\x1b\\d\x1bP1:2$$$q漢\x1b\\e\x1bP1?2qx\x1b\\f", 0},
		{"APC, PM and SOS", "a\x1b_Gf=100;AAAA\a\x1b\\b\x1b^" + long + "\x1b\\c\x1bX漢字\n\u009cd", 0},
		{"too many parameters", "a\x1b[" + strings.Repeat("0;", maxParams-1) + "31;1mb\x1b[" + strings.Repeat("0:", maxParams+4) + "4;7mc", 0},
		{"large numbers", "ab\x1b[99999999999Dc\x1b[0000000000000000000000000000000000000000000000000000000000000000000000002Cd", 0},
		{"too many intermediates", "a\x1b[1$$$pb\x1b[6$$$$nc\x1b[!!pd\x1b(((0qe\x1b((0qf", 0},
		{"no sequence", "a\x1b[1?6nb\x1b[6$6nc\x1b[1<2$mD\x1b[??6ne", 0},
		{"C0 inside", "ab\x1b[1\n;3\r1\bmc\x1b[\x0e?\x0f6\tnd\x1b(\n0q\x1b\nEe\x1b]10\n;?\n\af", 2},
		{"CAN inside", "a\x1b[3\x181mb\x1b(\x180c\x1b\x18Dd\x1b]10;?\x18e\x1bP1\x18qf", 0},
		{"SUB inside", "a\x1b[3\x1a1mb\x1b(\x1a0c\x1b\x1aDd\x1b]10;?\x1ae\x1b_G\x1aqf", 0},
		{"ESC inside", "a\x1b[3\x1b[1mb\x1b(\x1b(0q\x1b\x1b(Bq\x1b]10;?\x1b[6nc\x1b]0;t\x1b[5nd", 3},
		{"DEL inside", "a\x1b[3\x7f1mb\x1b\x7f(0q\x1b]10;?\x7f\a", 0},
		{"characters", "é漢e\u0301👩\u200d💻─\x1b[3é1m", 0},
		{"no characters", "a\xe2\x82b\xf0\x9f\x91\x1b[31mc\xe2\xe2\x82\xac\xff\x80d\xc2\xc2\x9b6n\x1b[3\xe21me\x1b]0;\xf0\x9f\a\x1b]10;\xe2\x82\a\xc2", 1},
		{"text with colours", "\x1b[1;32muser\x1b[m:\x1b[34m~\x1b[m$ ls\r\n\x1b[38;5;208mnotes.txt\x1b[0m  \x1b[48:2::40:40:60mlong-name-that-wraps\x1b[K\x1b[m\r\n", 0},
		{"alternate screen", "a\x1b[31m\x1b[?1049h\x1b[2;3rb\x1b[?6h\x1b[6n\x1b[?1049lc", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			whole := screenOf(20, 5, tt.in)
			// Every answer starts with one ESC, and some end with another.
			if n := bytes.Count(whole.Answers(), []byte("\x1b")) - bytes.Count(screenOf(20, 5, tt.in).Answers(), []byte("\x1b\\")); n != tt.answers {
				t.Errorf("%d answers, want %d", n, tt.answers)
			}
			for at := range len(tt.in) + 1 {
				// Nothing has to be settled in any of these.
				goesOn(t, screenOf(20, 5, tt.in[:at]), []byte(tt.in[at:]), 1)
				goesOn(t, screenOf(20, 5, tt.in[:at]), []byte(tt.in[at:]), len(tt.in))
			}
		})
	}
}

// The end of a snapshot is what the program began, and nothing where that could
// be taken for more than it is.
func TestSnapshotEnd(t *testing.T) {
	empty := New(20, 5).Snapshot()
	params := strings.Repeat("65535:", maxParams-1) + "65535"
	for _, tt := range []struct{ in, want string }{
		{"", ""}, {"\x1b[m", ""}, {"\x1b]0;t\a", ""}, {"\x1b[3\x18", ""},
		{"\x1b", "\x1b"}, {"\x1b(", "\x1b("}, {"\x1b((((", "\x1b(( "},
		{"\x1b[", "\x1b["}, {"\u009b", "\x1b["}, {"\x1b[?1;;20", "\x1b[?1;;20"}, {"\x1b[4:", "\x1b[4:"}, {"\x1b[:;", "\x1b[:;"},
		{"\x1b[1\a;\x002 \a", "\x1b[1;2 "}, {"\x1b[6$$$", "\x1b[6$$ "}, {"\x1b[6?6", "\x1b[0?"},
		{"\x1b[" + params + "9", "\x1b[" + params + "9"}, {"\x1b[" + params + ";12;13", "\x1b[" + params + ";"},
		{"\x1b]", "\x1b]"}, {"\x1b]1", "\x1b]1"}, {"\x1b]11;?", "\x1b]11;?"}, {"\x1b]10;?;", "\x1b]10;?;"},
		{"\x1b]5", noOSC}, {"\x1b]13", noOSC}, {"\x1b]104", noOSC}, {"\x1b]52;c;aGk=", noOSC}, {"\x1b]8;;http:", noOSC}, {"\x1b]0;t", noOSC},
		{"\x1b]10;" + strings.Repeat("?", maxString), noOSC},
		{"\x1bP", "\x1bP"}, {"\x1bP1$", "\x1bP1$"}, {"\x1bPq#0", noString}, {"\x1b_G", noString}, {"\x1b^", noString}, {"\x1bX", noString},
		{"\x1bP$q", "\x1bP$q"}, {"\x1bP$q ", "\x1bP$q "}, {"\x1bP$q q", "\x1bP$q q"}, {"\x1bP$qmm", "\x1bP$q?"},
		{"\x1bP$q\r \x7fq\n", "\x1bP$q\r \x7fq\n"}, {"\x1bP$qm\nm", "\x1bP$q?"}, {"\x1bP$q" + strings.Repeat("\n", maxString+1), "\x1bP$q?"},
		{"\x1b[?70000", "\x1b[?70000"}, {"\x1b[99999999999;", "\x1b[2147483647;"},
		{"\xe6\xbc", "\xe6\xbc"}, {"\x1b[1\xe6", "\x1b[1\xe6"}, {"\x1b]0;t\xc2", noOSC + "\xc2"},
	} {
		s := screenOf(20, 5, tt.in)
		got, ok := bytes.CutPrefix(s.Snapshot(), empty)
		if !ok || string(got) != tt.want {
			t.Errorf("after %q the snapshot ends with %q, want %q", tt.in, got, tt.want)
		}
		checkRoundTrip(t, s, "\x1b[?1049h")
	}
}

// The end counts toward the limit, and is there however little room is left.
func TestSnapshotEndFits(t *testing.T) {
	s := New(100, 50)
	for i := range 100 * 1100 {
		n := itoa(100 + i%2)
		s.Write([]byte("\x1b[38;2;" + n + ";100;100;48;2;" + n + ";100;100;58:2::" + n + ":100:100mx"))
	}
	end := "\x1b[" + strings.Repeat("65535;", maxParams-1) + "65535$$"
	s.Write([]byte("\x1b[H"))
	least := maxSnapshot
	// Each step takes less from the screen than the end is long, and all of them
	// more than a line above it is, so that one leaves less room than the end takes.
	for range 50 {
		s.Write([]byte("\x18\x1b[mxx" + end))
		snap := s.Snapshot()
		if len(snap) > maxSnapshot || !bytes.HasSuffix(snap, []byte(end)) {
			t.Fatalf("a snapshot of %d bytes ends with %q", len(snap), snap[len(snap)-20:])
		}
		least = min(least, maxSnapshot-len(snap))
	}
	if least >= len(end) {
		t.Errorf("%d bytes were left at least, which does not test the limit", least)
	}
}

func TestSnapshotFits(t *testing.T) {
	// A colour of its own and marks for each cell, on the largest screen.
	flood := func(cells int, unit func(i int) string) string {
		var b strings.Builder
		for i := range cells {
			b.WriteString(unit(i))
		}
		return b.String()
	}
	colors := func(i int) string { return fmt.Sprintf("\x1b[38;2;%d;%d;1mx", i%256, i/256%256) }
	marks := func(int) string { return "e\u0301\u0302\u0303" }
	long := func(int) string { return "𝐱" }
	plain := func(int) string { return "x" }
	for _, tt := range []struct {
		name       string
		cols, rows uint16
		in         string
		// what of the text at the top left of the main and the shown screen is
		// left, and whether it has a colour
		main, shown           string
		mainColor, shownColor bool
		above                 int
	}{
		{"lines above", 200, 50, flood(200*1000, colors), "x", "x", true, true, 1},
		{"attributes", 500, 400, flood(500*400, colors), "x", "x", false, false, 0},
		{"attributes of the main screen", 300, 300, flood(300*300, colors) + "\x1b[?1049h\x1b[H" + flood(300*300, colors), "x", "x", false, true, 0},
		{"marks", 500, 500, flood(500*500, colors) + "\x1b[m\x1b[?1049h\x1b[H" + flood(500*500, marks), "x", "e", false, false, 0},
		{"the largest that keeps its text", 500, 500, flood(500*500, long) + "\x1b[?1049h\x1b[H" + flood(500*500, long), "𝐱", "𝐱", false, false, 0},
		{"text of the main screen", 1000, 1000, flood(1000*1000, plain) + "\x1b[?1049h\x1b[H" + flood(1000*300, long), "", "𝐱", false, false, 0},
		{"characters", 1000, 1000, flood(1000*1000, long), "?", "?", false, false, 0},
		{"characters of the alternate screen", 1000, 1000, "x\x1b[?1049h\x1b[H" + flood(1000*500, func(int) string { return "漢" }) + "\x1b[H" + flood(1000*600, long), "", "?", false, false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := New(tt.cols, tt.rows)
			s.Write([]byte(tt.in))
			snap := s.Snapshot()
			checkSnapshot(t, snap)
			again := New(tt.cols, tt.rows)
			again.Write(snap)
			if !bytes.Equal(again.Snapshot(), snap) {
				t.Error("the snapshot of the snapshot is not the same")
			}
			main, shown := again.main.rows[0], again.buffer().rows[0]
			if got := strings.TrimSpace(string(main.at(0).r)); got != tt.main || (main.at(0).fg != 0) != tt.mainColor {
				t.Errorf("the main screen starts with %q, color %x", got, main.at(0).fg)
			}
			if got := string(shown.at(0).r); got != tt.shown || (shown.at(0).fg != 0) != tt.shownColor {
				t.Errorf("the screen starts with %q, color %x", got, shown.at(0).fg)
			}
			if (again.history.count > 0) != (tt.above > 0) || tt.above > 0 && again.history.count >= s.history.count {
				t.Errorf("%d lines above of %d", again.history.count, s.history.count)
			}
			if again.cursor != s.cursor {
				t.Errorf("the cursor is %+v, want %+v", again.cursor, s.cursor)
			}
		})
	}
}

// maxSnapshotMemory is what the package comment states for one call.
const maxSnapshotMemory = 10 << 20

// Every viewer that comes late costs a call, so a call must not take what the
// whole of a hostile screen would be as text.
func TestSnapshotMemoryIsBounded(t *testing.T) {
	// A row of the cells that take the most to write out. Each changes all three
	// colours and every style, and has all its marks.
	var b strings.Builder
	for i := range maxCols {
		n := 100 + i%2
		fmt.Fprintf(&b, "\x1b[38;2;%d;%d;%d;48;2;%d;%d;%d;58:2::%d:%d:%dm", n, n, n, n, n, n, n, n, n)
		b.WriteString([]string{"\x1b[22;1;3;5;7;9;4:3m", "\x1b[22;2;23;25;27;29;4:5m"}[i%2])
		b.WriteString("𝐱" + strings.Repeat("\U00010a01", maxMarks))
	}
	hostile := screenOf(maxCols, 1, b.String()).row()
	fill := func(lines []*line) {
		for _, l := range lines {
			// To write that text for every line would take most of a minute.
			*l = line{cells: slices.Clone(hostile.cells), n: hostile.n, marks: slices.Clone(hostile.marks)}
		}
	}
	for _, tt := range []struct {
		name string
		rows uint16
		alt  bool
	}{
		{"both screens", maxRows, true},
		{"main screen", maxRows, false},
		{"lines above", 1, false},
	} {
		s := New(maxCols, tt.rows)
		s.Write([]byte(strings.Repeat("\n", maxHistory+maxRows)))
		if tt.alt {
			s.Write([]byte("\x1b[?1049h"))
			fill(s.alt.rows)
		}
		fill(s.main.rows)
		fill(s.history.slots)

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		snap := s.Snapshot()
		runtime.ReadMemStats(&after)
		checkSnapshot(t, snap)
		n := after.TotalAlloc - before.TotalAlloc
		if n > maxSnapshotMemory {
			t.Errorf("%s: a snapshot allocates %d bytes, want at most %d", tt.name, n, maxSnapshotMemory)
		}
		t.Logf("%s: a snapshot of %d bytes allocates %.1f MiB", tt.name, len(snap), float64(n)/(1<<20))
	}
}
