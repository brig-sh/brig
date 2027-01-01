// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"bytes"
	"strconv"
	"unicode/utf8"
)

// maxSnapshot is the most that Snapshot returns.
const maxSnapshot = 2 << 20

// startOver makes a terminal that was used before a blank one. The modes that
// putModes writes in either case are not here.
const startOver = "\x18\x1b[?2026l" + // show what follows
	"\x1b[?1049l" + // the main screen
	"\x1b[!p" + // a soft reset, for what a terminal has beyond this model
	"\x1b[?25l" + // no cursor that runs over the screen
	"\x1b[?7h\x1b[?6l\x1b[4l\x1b[20l" +
	plainText +
	"\x1b[r\x1b[H\x1b[2J\x1b[3J"

// plainText is the default attributes and character sets.
const plainText = "\x1b[m\x1b(B\x1b)B\x0f"

// detail is how much of the two screens a snapshot holds. Each step leaves out
// what the ones before it do, and one thing more.
type detail int

const (
	everything detail = iota
	noMainAttrs
	noAttrs
	noMarks
	noMainText
	onlyASCII
)

// The starts of a sequence and of two strings that mean nothing. A terminal
// reads what follows to the end that the sequence or string has, and drops it.
const (
	// A '?' after a parameter is an error, for which a terminal ignores the rest.
	noSequence = "0?"
	// A terminal looks for a number here.
	noOSC = "\x1b]?;"
	// It also stands for an APC, a PM and a SOS string, as all of them end alike.
	noString = "\x1bP" + noSequence + "~"
	// A terminal says of this request that it is not valid, as the model does.
	noRequest = "?"
)

// writer builds a snapshot. Only fixed text, numbers and the characters of
// cells go into it, and at its end what begun writes.
type writer struct {
	b    []byte
	cols int
	// room is how many bytes are of use. Cells and lines are written only until b
	// is longer than that.
	room int
	// pen is what the terminal prints with, after what is in b.
	pen attr
}

// Snapshot returns a stream that draws the present state on a terminal of the
// same size, whatever that terminal showed before. See "The snapshot" in the
// package comment.
func (s *Screen) Snapshot() []byte {
	var end writer
	end.begun(&s.parser)
	// One buffer serves every try and the lines above. In full, the largest
	// screen is a hundred times what fits.
	w := &writer{cols: s.cols, room: maxSnapshot - len(startOver) - len(end.b)}
	s.screens(w, everything)
	for d := everything + 1; len(w.b) > w.room && d <= onlyASCII; d++ {
		w.b, w.pen = w.b[:0], attr{}
		s.screens(w, d)
	}
	ends := s.above(w)
	b := make([]byte, 0, len(startOver)+ends[len(ends)-1]+len(end.b))
	b = append(b, startOver...)
	// The newest line was written first.
	for i := len(ends) - 1; i > 0; i-- {
		b = append(b, w.b[ends[i-1]:ends[i]]...)
	}
	b = append(b, w.b[:ends[0]]...)
	return append(b, end.b...)
}

// above writes as many of the newest lines above the main screen as fit, each
// with what leads to the next one. It returns where the first of them starts
// and where each ends.
func (s *Screen) above(w *writer) []int {
	w.pen = attr{}
	next := s.main.rows[0]
	ends := []int{len(w.b)}
	for i := s.history.count - 1; i >= 0; i-- {
		l := s.history.at(i)
		w.line(l, everything, next.cont)
		if len(w.b) > w.room {
			break
		}
		ends = append(ends, len(w.b))
		next = l
	}
	return ends
}

// screens writes the main screen and, if it is shown, the alternate one, then
// all else that a program set. What it leaves in w is of no use if that is over
// the room.
func (s *Screen) screens(w *writer, d detail) {
	shown := &s.main
	if s.onAlt {
		mainDetail := min(d, noMainText)
		if d == noMainAttrs {
			mainDetail = noAttrs
		}
		w.rows(s.main.rows, mainDetail)
		w.tabs(&s.main.tabs)
		w.saved(&s.main)
		w.region(&s.main, s.rows)
		w.keys(&s.main.keys)
		// 1049 would save the cursor again.
		w.add("\x1b[?1047h\x1b[r\x1b[H\x1b[2J")
		shown = &s.alt
	}
	if d == noMainAttrs {
		d = everything
	}
	if d == noMainText {
		d = noMarks
	}
	w.rows(shown.rows, d)
	w.tabs(&shown.tabs)
	w.saved(shown)
	w.region(shown, s.rows)
	w.keys(&shown.keys)
	w.modes(s.modes)
	w.position(s.cursor, shown)
	if s.cursor.pending {
		w.pend(shown.rows[s.cursor.y], d)
	}
	// These come after the cell that pend prints, and do not move the cursor.
	w.prints(s.cursor)
	w.mode("", 4, s.modes.insert)
	w.mode("", 20, s.modes.newline)
	w.mode("?", 7, !s.cursor.noWrap)
	w.mode("?", 25, !s.modes.hidden)
}

// more says whether w has room left, and makes some for the next cell. append
// alone would grow a large buffer by a quarter at a time, which copies it often
// and ends far over the room.
func (w *writer) more() bool {
	const (
		cell = 128      // more than any takes, with its attributes and marks
		rest = 32 << 10 // more than all takes that is not a cell
	)
	if len(w.b) > w.room {
		return false
	}
	if cap(w.b)-len(w.b) < cell {
		b := make([]byte, len(w.b), min(2*cap(w.b)+cell, w.room+rest))
		copy(b, w.b)
		w.b = b
	}
	return true
}

func (w *writer) add(s string) { w.b = append(w.b, s...) }

func (w *writer) num(n int) { w.b = strconv.AppendInt(w.b, int64(n), 10) }

// csi writes a control sequence with one number.
func (w *writer) csi(prefix string, n int, final string) {
	w.add("\x1b[" + prefix)
	w.num(n)
	w.add(final)
}

func (w *writer) mode(prefix string, n int, on bool) {
	if on {
		w.csi(prefix, n, "h")
	} else {
		w.csi(prefix, n, "l")
	}
}

func (w *writer) rows(rows []*line, d detail) {
	for i, l := range rows {
		if !w.more() {
			return
		}
		if i == len(rows)-1 {
			w.text(l, d, false)
			return
		}
		w.line(l, d, rows[i+1].cont && d != noMainText)
	}
}

// line writes a line and moves to the next one, which goes on from it if joined
// is set. To say so, it fills the line and prints one more character, which
// makes the terminal wrap by itself. That character is a blank in the default
// colours, as the line that may scroll in takes its background from it.
func (w *writer) line(l *line, d detail, joined bool) {
	w.text(l, d, joined)
	if joined {
		w.add(" \r")
	} else {
		w.add("\r\n")
	}
}

// text writes the cells of a line, without the default blanks at its end unless
// full is set.
func (w *writer) text(l *line, d detail, full bool) {
	end := w.cols
	if !full {
		if l.fill == 0 || d == noAttrs || d >= noMarks {
			end = l.n
		}
		for end > 0 && shownAs(l.at(end-1), d) == blank(0) {
			end--
		}
	}
	for x := 0; x < end && w.more(); x++ {
		w.cell(l, l.at(x), d)
	}
	w.sgr(attr{})
}

// shownAs returns what a snapshot of less detail makes of a cell. It keeps what
// each cell takes, so nothing moves.
func shownAs(c cell, d detail) cell {
	if d >= noAttrs {
		c.attr = attr{}
	}
	if d >= noMarks {
		c.marks = 0
	}
	switch {
	case d == noMainText:
		return blank(0)
	case d == onlyASCII && c.part == tail:
		c.r, c.part = ' ', whole
	case d == onlyASCII && c.r > '~':
		c.r, c.part = '?', whole
	}
	return c
}

func (w *writer) cell(l *line, c cell, d detail) {
	c = shownAs(c, d)
	if c.part == tail {
		return
	}
	w.sgr(c.attr)
	w.b = utf8.AppendRune(w.b, c.r)
	for _, m := range l.marksOf(c) {
		w.b = utf8.AppendRune(w.b, m)
	}
}

// pend prints the last character of a line again, which leaves the wrap that
// waits after it.
func (w *writer) pend(l *line, d detail) {
	x := w.cols - 1
	c := l.at(x)
	if shownAs(c, d).part == tail {
		w.add("\x1b[D")
		c = l.at(x - 1)
	}
	w.cell(l, c, d)
}

// tabs writes all stops on the screen, the default ones too: a terminal that was
// used before can have others, and one that has a single set for both screens has
// those of the main one when the alternate one is entered.
func (w *writer) tabs(t *tabStops) {
	w.add("\x1b[3g")
	for x := range w.cols {
		if t.has(x) {
			w.csi("", x+1, "G\x1bH")
		}
	}
}

// saved makes the terminal save the cursor that b holds, and undoes what that
// took. The scroll region is the whole screen, so every row can be reached, and
// lines wrap, as what comes after it may need that.
func (w *writer) saved(b *buffer) {
	c := b.saved
	w.position(c, &buffer{})
	w.prints(c)
	if c.noWrap {
		w.add("\x1b[?7l\x1b7\x1b[?7h")
	} else {
		w.add("\x1b7")
	}
	w.add("\x1b[?6l" + plainText)
	w.pen = attr{}
}

// position sets DECOM and moves the cursor.
func (w *writer) position(c cursor, b *buffer) {
	w.mode("?", 6, c.origin)
	y := c.y
	if c.origin {
		y -= b.top
	}
	w.add("\x1b[")
	w.num(y + 1)
	w.add(";")
	w.num(c.x + 1)
	w.add("H")
}

// prints sets the attributes and the character sets of c.
func (w *writer) prints(c cursor) {
	w.sgr(c.pen)
	if c.drawing[0] {
		w.add("\x1b(0")
	}
	if c.drawing[1] {
		w.add("\x1b)0")
	}
	if c.shift == 1 {
		w.add("\x0e")
	}
}

func (w *writer) region(b *buffer, rows int) {
	if b.top == 0 && b.bottom == rows-1 {
		w.add("\x1b[r")
		return
	}
	w.add("\x1b[")
	w.num(b.top + 1)
	w.add(";")
	w.num(b.bottom + 1)
	w.add("r")
}

// keys empties the terminal's stack, by a count over what one holds, and fills
// it again. A terminal that does not know the protocol ignores all of it.
func (w *writer) keys(k *keys) {
	w.add("\x1b[<99u")
	w.csi("=", int(k.flags[0]), ";1u")
	for _, f := range k.flags[1 : k.n+1] {
		w.csi(">", int(f), "u")
	}
}

// modes writes the modes that change nothing on the screen.
func (w *writer) modes(m modes) {
	w.mode("?", 1, m.cursorKeys)
	if m.keypad {
		w.add("\x1b=")
	} else {
		w.add("\x1b>")
	}
	w.mode("?", 1004, m.focus)
	w.mode("?", 2004, m.paste)
	w.mode("?", 1000, false)
	w.mode("?", 1002, false)
	w.mode("?", 1003, false)
	if m.mouse != 0 {
		w.mode("?", m.mouse, true)
	}
	// Where only one encoding holds, 1006 is the one that must win.
	w.mode("?", 1005, m.mouseEncoding&encodeUTF8 != 0)
	w.mode("?", 1015, m.mouseEncoding&encodeURXVT != 0)
	w.mode("?", 1006, m.mouseEncoding&encodeSGR != 0)
	w.csi(">4;", int(m.otherKeys), "m")
	w.csi("", int(m.shape), " q")
}

// sgr changes the attributes that the terminal prints with to a.
func (w *writer) sgr(a attr) {
	from := w.pen
	if a == from {
		return
	}
	w.pen = a
	if a == (attr{}) {
		w.add("\x1b[m")
		return
	}
	w.add("\x1b[")
	on := a.style &^ from.style
	off := from.style &^ a.style
	if off&(bold|faint) != 0 {
		// One number switches both off.
		w.add("22;")
		on |= a.style & (bold | faint)
	}
	for n, st := range styleOf {
		// 6 is a second number for 5.
		if st == 0 || n == 6 {
			continue
		}
		if on&st != 0 {
			w.num(n)
			w.add(";")
		} else if off&st != 0 && n > 2 {
			w.num(20 + n)
			w.add(";")
		}
	}
	if u := a.style & underlineMask; u != from.style&underlineMask {
		switch u {
		case 0:
			w.add("24;")
		case underlineOne:
			w.add("4;")
		default:
			w.add("4:")
			w.num(int(u / underlineOne))
			w.add(";")
		}
	}
	if a.fg != from.fg {
		w.color(a.fg, 30)
	}
	if a.bg != from.bg {
		w.color(a.bg, 40)
	}
	if a.ul != from.ul {
		w.color(a.ul, 50)
	}
	// The last ';' becomes the end of the sequence.
	w.b[len(w.b)-1] = 'm'
}

// color writes a colour and a ';'. base is the number of the first of the 16
// colours of its kind: the text or the background, or 50 for the underline,
// which has none.
func (w *writer) color(c color, base int) {
	n := int(c &^ colorKind)
	// The underline colour is written with colons: a terminal that does not
	// know 58 would take what follows a ';' for other attributes.
	sep, space := ";", ";"
	if base == 50 {
		sep, space = ":", "::"
	}
	switch c & colorKind {
	case 0:
		w.num(base + 9)
	case colorBase:
		if n >= 8 {
			n += 60 - 8
		}
		w.num(base + n)
	case colorIndexed:
		w.num(base + 8)
		w.add(sep + "5" + sep)
		w.num(n)
	case colorRGB:
		w.num(base + 8)
		w.add(sep + "2" + space)
		w.num(n >> 16)
		w.add(sep)
		w.num(n >> 8 & 255)
		w.add(sep)
		w.num(n & 255)
	}
	w.add(";")
}

// begun writes the start of the sequence, the string and the character that the
// output ended in. Without it, a terminal would show the rest as text, and would
// not be asked a query that ends there. C0 controls inside a sequence have run
// already, and the parser does not hold them.
func (w *writer) begun(ps *parser) {
	start := "\x1b["
	if ps.dcs {
		start = "\x1bP"
	}
	switch ps.state {
	case escape, escapeInter:
		w.add("\x1b")
		w.inter(ps)
	case seqEntry, seqParam, seqInter:
		w.add(start)
		w.params(ps)
		w.inter(ps)
	case seqIgnore:
		w.add(start + noSequence)
	case inOSC:
		// Any other OSC is dropped: a part of a title or of what goes to the
		// clipboard must not be taken for the whole.
		if str := ps.str[:ps.strN]; !ps.strLong && maybeColors(str) {
			w.add("\x1b]")
			w.b = append(w.b, str...)
		} else {
			w.add(noOSC)
		}
	case inDCS, inString:
		switch str := ps.str[:ps.strN]; {
		case !ps.status:
			w.add(noString)
		case !ps.strLong && maybeRequest(str):
			w.add("\x1bP$q")
			w.b = append(w.b, str...)
		default:
			w.add("\x1bP$q" + noRequest)
		}
	}
	w.b = append(w.b, ps.split[:ps.splitN]...)
}

// params writes the prefix and the parameters of a sequence that is not over.
func (w *writer) params(ps *parser) {
	if ps.prefix != 0 {
		w.b = append(w.b, ps.prefix)
	}
	for i, v := range ps.params[:ps.paramsN] {
		switch {
		case i == 0:
		case ps.joined>>i&1 != 0:
			w.add(":")
		default:
			w.add(";")
		}
		if v >= 0 {
			w.num(int(v))
		}
	}
	if ps.full {
		// One too many, so that the digits that follow are not for the last one.
		w.add(";")
	}
}

// inter writes the intermediate bytes of a sequence that is not over.
func (w *writer) inter(ps *parser) {
	w.b = append(w.b, ps.inter[:min(ps.interN, maxInter)]...)
	if ps.interN > maxInter {
		// Whatever the others were, there are too many.
		w.add(" ")
	}
}

// maybeColors reports whether an OSC that starts with str can be a colour query.
func maybeColors(str []byte) bool {
	return (len(str) < 1 || str[0] == '1') &&
		(len(str) < 2 || str[1] >= '0' && int(str[1]-'0') < len(defaultColors)) &&
		(len(str) < 3 || str[2] == ';')
}

// maybeRequest reports whether a DECRQSS that starts with str can be valid. What
// it asks for is the end of a sequence: intermediate bytes and a final one.
// Control characters do not count: a terminal that drops them can find it valid,
// and one that does not is to find the same ones in it.
func maybeRequest(str []byte) bool {
	str = bytes.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, str)
	n := 0
	for n < len(str) && n < maxInter && str[n] >= ' ' && str[n] < '0' {
		n++
	}
	return n == len(str) || n == len(str)-1 && str[n] >= '@' && str[n] <= '~'
}
