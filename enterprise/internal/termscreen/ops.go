// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

// printASCII prints characters of ' ' to '~'.
func (s *Screen) printASCII(p []byte) {
	c := &s.cursor
	s.last = s.drawn(p[len(p)-1])
	drawing := c.drawing[c.shift]
	for len(p) > 0 {
		if c.pending && !s.cursor.noWrap {
			s.wrap()
		}
		k := min(len(p), s.cols-c.x)
		cells := s.place(k)
		if drawing {
			for i := range cells {
				cells[i] = cell{r: s.drawn(p[i]), attr: c.pen}
			}
		} else {
			for i := range cells {
				cells[i] = cell{r: rune(p[i]), attr: c.pen}
			}
		}
		s.advance(k)
		p = p[k:]
	}
}

// drawn returns what an ASCII character looks like in the character set in use.
func (s *Screen) drawn(b byte) rune {
	if s.cursor.drawing[s.cursor.shift] && b >= '_' {
		return lineDrawing[b-'_']
	}
	return rune(b)
}

// place returns k cells at the cursor, which are to be written, in a row that
// has room for them.
func (s *Screen) place(k int) []cell {
	l, x := s.row(), s.cursor.x
	if s.modes.insert {
		s.shifted += s.cols - x
		l.insert(x, k, s.cols, 0)
	} else {
		l.split(x)
		l.split(x + k)
	}
	l.reach(x, s.cols)
	l.n = max(l.n, x+k)
	return l.cells[x : x+k]
}

// advance moves the cursor over k cells that were written.
func (s *Screen) advance(k int) {
	c := &s.cursor
	c.x += k
	c.pending = c.x == s.cols
	if c.pending {
		c.x--
	}
}

// print prints a character that is not ASCII.
func (s *Screen) print(r rune) {
	switch k := s.classes.of(r); k {
	case dropped:
	case combining:
		s.combine(r)
	default:
		s.last = r
		s.put(r, k == wide, 1)
	}
}

// put prints a character n times. It places all that fit in a line at once, as
// in insert mode each call of place moves the rest of the line.
func (s *Screen) put(r rune, wide bool, n int) {
	c := &s.cursor
	if wide && s.cols < 2 {
		r, wide = replacement, false
	}
	for n > 0 {
		if c.pending && !s.cursor.noWrap {
			s.wrap()
		}
		if !wide {
			k := min(n, s.cols-c.x)
			cells := s.place(k)
			for i := range cells {
				cells[i] = cell{r: r, attr: c.pen}
			}
			s.advance(k)
			n -= k
			continue
		}
		if c.x == s.cols-1 {
			// Half of the character fits, so it goes to the next line whole. If
			// lines do not wrap it goes nowhere, and the cursor is then on the last
			// column and no longer after it.
			if s.cursor.noWrap {
				c.pending = false
				return
			}
			s.place(1)[0] = cell{r: ' ', attr: c.pen}
			s.wrap()
		}
		k := min(n, (s.cols-c.x)/2)
		cells := s.place(2 * k)
		for i := 0; i < len(cells); i += 2 {
			cells[i] = cell{r: r, attr: c.pen, part: head}
			cells[i+1] = cell{attr: c.pen, part: tail}
		}
		s.advance(2 * k)
		n -= k
	}
}

// combine puts a mark on the character before the cursor. At the start of a
// line there is none, and the mark is dropped.
func (s *Screen) combine(r rune) {
	x := s.cursor.x
	if !s.cursor.pending {
		x--
	}
	if x < 0 {
		return
	}
	s.row().mark(x, r, s.cols)
}

// repeat is REP. It prints one line of characters at most: programs use it for
// a run inside a line, and a few bytes must not fill a screen. It leaves the
// marks of the character out.
func (s *Screen) repeat(n int) {
	if s.last == 0 {
		return
	}
	s.put(s.last, s.classes.of(s.last) == wide, min(n, s.cols))
}

// wrap goes on in the next line.
func (s *Screen) wrap() {
	s.cursor.x = 0
	if s.index() {
		s.row().cont = true
	}
}

// index moves down one line and scrolls at the bottom of the region. It says
// whether the cursor is in another line of text after it.
func (s *Screen) index() bool {
	b := s.buffer()
	s.cursor.pending = false
	switch s.cursor.y {
	case b.bottom:
		s.scrollUp(b.top, b.bottom, 1, true)
	case s.rows - 1:
		return false
	default:
		s.cursor.y++
	}
	return true
}

func (s *Screen) reverseIndex() {
	b := s.buffer()
	s.cursor.pending = false
	switch s.cursor.y {
	case b.top:
		s.scrollDown(b.top, b.bottom, 1)
	case 0:
	default:
		s.cursor.y--
	}
}

func (s *Screen) nextLine() {
	s.cursor.x = 0
	s.index()
}

// scrollUp takes n rows out at top and adds blank ones at bottom. With keep, a
// row that leaves at the top of the main screen goes above it.
func (s *Screen) scrollUp(top, bottom, n int, keep bool) {
	rows := s.buffer().rows[top : bottom+1]
	n = min(n, len(rows))
	s.moved = append(s.moved[:0], rows[:n]...)
	copy(rows, rows[n:])
	keep = keep && top == 0 && !s.onAlt
	for i, l := range s.moved {
		if keep {
			l = s.history.push(l)
		}
		l.clear(s.cursor.pen.bg)
		rows[len(rows)-n+i] = l
	}
	clear(s.moved)
}

// scrollDown takes n rows out at bottom and adds blank ones at top.
func (s *Screen) scrollDown(top, bottom, n int) {
	rows := s.buffer().rows[top : bottom+1]
	n = min(n, len(rows))
	s.moved = append(s.moved[:0], rows[len(rows)-n:]...)
	copy(rows[n:], rows)
	for i, l := range s.moved {
		l.clear(s.cursor.pen.bg)
		rows[i] = l
	}
	clear(s.moved)
}

// control runs a C0 control.
func (s *Screen) control(b byte) {
	c := &s.cursor
	switch b {
	case '\b':
		c.pending = false
		c.x = max(c.x-1, 0)
	case '\t':
		// In a line that is full, it keeps the wrap that waits.
		if !c.pending {
			c.x = s.buffer().tabs.next(c.x, s.cols)
		}
	case '\n', '\v', '\f':
		// The program ended the line, so what is below does not go on from it.
		if s.index() {
			s.row().cont = false
		}
		if s.modes.newline {
			c.x = 0
		}
	case '\r':
		c.x, c.pending = 0, false
	case 0x0e:
		c.shift = 1
	case 0x0f:
		c.shift = 0
	}
	s.last = 0
}

// escape runs an escape sequence that ends in b.
func (s *Screen) escape(b byte) {
	ps := &s.parser
	if ps.interN == 1 {
		switch ps.inter[0] {
		case '(':
			s.cursor.drawing[0] = b == '0'
		case ')':
			s.cursor.drawing[1] = b == '0'
		}
	}
	if ps.interN > 0 {
		return
	}
	switch b {
	case '7':
		s.save()
	case '8':
		s.restore()
	case 'D':
		s.index()
	case 'E':
		s.nextLine()
	case 'H':
		s.buffer().tabs.set(s.cursor.x)
	case 'M':
		s.reverseIndex()
	case 'c':
		s.reset()
	case '=':
		s.modes.keypad = true
	case '>':
		s.modes.keypad = false
	}
}

func (s *Screen) save() {
	b := s.buffer()
	b.saved = s.cursor
	b.saved.pending = false
}

func (s *Screen) restore() {
	s.cursor = s.buffer().saved
	s.keepOrigin()
}

// keepOrigin puts the cursor back in the scroll region if it may not leave it.
func (s *Screen) keepOrigin() {
	if b := s.buffer(); s.cursor.origin {
		s.cursor.y = min(max(s.cursor.y, b.top), b.bottom)
	}
}

// moveTo puts the cursor at a column and a row of the screen.
func (s *Screen) moveTo(x, y int) {
	s.cursor.x = min(max(x, 0), s.cols-1)
	s.cursor.y = min(max(y, 0), s.rows-1)
	s.cursor.pending = false
}

// moveToRow is moveTo with a row that DECOM counts from the scroll region.
func (s *Screen) moveToRow(x, y int) {
	if b := s.buffer(); s.cursor.origin {
		y = min(y+b.top, b.bottom)
	}
	s.moveTo(x, y)
}

// up and down stop at the edge of the scroll region, unless the cursor is
// already past it.
func (s *Screen) up(n int) {
	limit := s.buffer().top
	if s.cursor.y < limit {
		limit = 0
	}
	s.moveTo(s.cursor.x, max(s.cursor.y-n, limit))
}

func (s *Screen) down(n int) {
	limit := s.buffer().bottom
	if s.cursor.y > limit {
		limit = s.rows - 1
	}
	s.moveTo(s.cursor.x, min(s.cursor.y+n, limit))
}

// csi runs a control sequence that ends in b.
func (s *Screen) csi(b byte) {
	ps, c := &s.parser, &s.cursor
	if ps.interN > 0 {
		s.csiInter(b)
		return
	}
	switch ps.prefix {
	case '?':
		s.csiPrivate(b)
		return
	case '>', '<', '=':
		s.csiKeys(b)
		return
	}
	switch b {
	case 'm':
		s.sgr()
	case 'H', 'f':
		s.moveToRow(ps.count(1)-1, ps.count(0)-1)
	case 'A':
		s.up(ps.count(0))
	case 'B':
		s.down(ps.count(0))
	case 'e':
		s.moveTo(c.x, c.y+ps.count(0))
		s.keepOrigin()
	case 'C', 'a':
		s.moveTo(c.x+ps.count(0), c.y)
	case 'D':
		s.moveTo(c.x-ps.count(0), c.y)
	case 'E':
		s.down(ps.count(0))
		c.x = 0
	case 'F':
		s.up(ps.count(0))
		c.x = 0
	case 'G', '`':
		s.moveTo(ps.count(0)-1, c.y)
	case 'd':
		s.moveToRow(c.x, ps.count(0)-1)
	case 'I':
		for range min(ps.count(0), s.cols) {
			s.control('\t')
		}
	case 'Z':
		c.pending = false
		for range min(ps.count(0), s.cols) {
			c.x = s.buffer().tabs.previous(c.x)
		}
	case 'g':
		switch ps.arg(0) {
		case 0:
			s.buffer().tabs.unset(c.x)
		case 3:
			s.buffer().tabs = tabStops{}
		}
	case 'J':
		s.eraseDisplay(ps.arg(0))
	case 'K':
		s.eraseLine(ps.arg(0))
	case 'X':
		c.pending = false
		s.row().erase(c.x, min(c.x+ps.count(0), s.cols), s.cols, c.pen.bg)
	case '@':
		c.pending = false
		s.row().insert(c.x, ps.count(0), s.cols, c.pen.bg)
	case 'P':
		c.pending = false
		s.row().remove(c.x, ps.count(0), s.cols, c.pen.bg)
	case 'L', 'M':
		buf := s.buffer()
		c.pending = false
		if c.y < buf.top || c.y > buf.bottom {
			return
		}
		c.x = 0
		if b == 'L' {
			s.scrollDown(c.y, buf.bottom, ps.count(0))
		} else {
			s.scrollUp(c.y, buf.bottom, ps.count(0), false)
		}
	case 'S':
		s.scrollUp(s.buffer().top, s.buffer().bottom, ps.count(0), false)
	case 'T':
		// With more parameters it is a mouse request of xterm.
		if ps.paramsN <= 1 {
			s.scrollDown(s.buffer().top, s.buffer().bottom, ps.count(0))
		}
	case 'b':
		s.repeat(ps.count(0))
	case 'r':
		s.setRegion(ps.count(0)-1, ps.arg(1)-1)
	case 's':
		s.save()
	case 'u':
		s.restore()
	case 'h', 'l':
		for i := range ps.paramsN {
			switch ps.arg(i) {
			case 4:
				s.modes.insert = b == 'h'
			case 20:
				s.modes.newline = b == 'h'
			}
		}
	case 'c':
		if ps.arg(0) == 0 {
			s.answer("\x1b[?1;2c")
		}
	case 'n':
		s.report(ps.arg(0), "")
	case 't':
		if ps.arg(0) == 18 {
			s.answer("\x1b[8;" + itoa(s.rows) + ";" + itoa(s.cols) + "t")
		}
	}
}

// csiInter runs a control sequence with intermediate bytes.
func (s *Screen) csiInter(b byte) {
	ps := &s.parser
	if ps.interN != 1 {
		return
	}
	switch {
	case ps.inter[0] == '$' && b == 'p':
		s.reportMode(ps.number(0))
	case ps.prefix != 0:
	case ps.inter[0] == ' ' && b == 'q':
		if n := ps.arg(0); n <= 6 {
			s.modes.shape = uint8(n)
		}
	case ps.inter[0] == '!' && b == 'p':
		s.softReset()
	}
}

// softReset is DECSTR. It leaves the text, the position and the mouse alone.
func (s *Screen) softReset() {
	b, m := s.buffer(), &s.modes
	b.top, b.bottom = 0, s.rows-1
	// The character sets, DECOM and DECAWM that DECSC saved stay.
	b.saved.x, b.saved.y, b.saved.pen = 0, 0, attr{}
	s.cursor = cursor{x: s.cursor.x, y: s.cursor.y, pending: s.cursor.pending}
	m.cursorKeys, m.keypad, m.paste, m.focus = false, false, false, false
	m.insert, m.hidden = false, false
}

// csiPrivate runs a control sequence that starts with '?'.
func (s *Screen) csiPrivate(b byte) {
	ps := &s.parser
	switch b {
	case 'h', 'l':
		for i := range ps.paramsN {
			s.setMode(ps.arg(i), b == 'h')
		}
	case 'J':
		s.eraseDisplay(ps.arg(0))
	case 'K':
		s.eraseLine(ps.arg(0))
	case 'n':
		if ps.arg(0) == 6 {
			s.report(6, "?")
		}
	case 'u':
		k := &s.buffer().keys
		s.answer("\x1b[?" + itoa(int(k.flags[k.n])) + "u")
	}
}

// csiKeys runs the control sequences that start with '>', '<' or '=', which are
// about the keyboard and the terminal's name.
func (s *Screen) csiKeys(b byte) {
	ps, k := &s.parser, &s.buffer().keys
	flags := uint8(ps.arg(0) & 31)
	switch string([]byte{ps.prefix, b}) {
	case ">c":
		if ps.arg(0) == 0 {
			s.answer("\x1b[>0;276;0c")
		}
	case ">q":
		if ps.arg(0) == 0 {
			s.answer("\x1bP>|terminal\x1b\\")
		}
	case ">u":
		k.push(flags)
	case "<u":
		k.pop(ps.count(0))
	case "=u":
		switch ps.count(1) {
		case 1:
			k.flags[k.n] = flags
		case 2:
			k.flags[k.n] |= flags
		case 3:
			k.flags[k.n] &^= flags
		}
	case ">m":
		if n := ps.arg(1); ps.paramsN == 0 || ps.arg(0) == 4 && n <= 3 {
			s.modes.otherKeys = uint8(n)
		}
	case ">n":
		if ps.arg(0) == 4 {
			s.modes.otherKeys = 0
		}
	}
}

func (s *Screen) setRegion(top, bottom int) {
	if bottom < 0 || bottom >= s.rows {
		bottom = s.rows - 1
	}
	if top >= bottom && s.rows > 1 {
		return
	}
	b := s.buffer()
	b.top, b.bottom = min(top, bottom), bottom
	s.moveToRow(0, 0)
}

func (s *Screen) eraseDisplay(how int) {
	rows, y := s.buffer().rows, s.cursor.y
	switch how {
	case 0:
		s.eraseLine(0)
		rows = rows[y+1:]
	case 1:
		s.eraseLine(1)
		// The line below goes on from one whose end is gone.
		if s.cursor.x == s.cols-1 && y+1 < s.rows {
			rows[y+1].cont = false
		}
		rows[y].cont = false
		rows = rows[:y]
	case 2:
	case 3:
		s.history.clear()
		return
	default:
		return
	}
	for _, l := range rows {
		l.clear(s.cursor.pen.bg)
	}
}

func (s *Screen) eraseLine(how int) {
	c, l := &s.cursor, s.row()
	switch how {
	case 0:
		// In a line that is full, the cursor is after the last column.
		if !c.pending {
			l.erase(c.x, s.cols, s.cols, c.pen.bg)
			l.cont = l.cont && c.x > 0
		}
	case 1:
		l.erase(0, c.x+1, s.cols, c.pen.bg)
	case 2:
		l.clear(c.pen.bg)
	}
}

// setMode is DECSET and DECRST.
func (s *Screen) setMode(mode int, on bool) {
	m := &s.modes
	switch mode {
	case 1:
		m.cursorKeys = on
	case 6:
		s.cursor.origin = on
		s.moveToRow(0, 0)
	case 7:
		s.cursor.noWrap = !on
	case 25:
		m.hidden = !on
	case 47, 1047:
		s.showAlt(on)
	case 66:
		m.keypad = on
	case 1000, 1002, 1003:
		// One replaces another, and to switch any off switches the mouse off.
		m.mouse = 0
		if on {
			m.mouse = mode
		}
	case 1004:
		m.focus = on
	case 1005, 1006, 1015:
		m.mouseEncoding &^= encoding(mode)
		if on {
			m.mouseEncoding |= encoding(mode)
		}
	case 1048:
		if on {
			s.save()
		} else {
			s.restore()
		}
	case 1049:
		if on {
			s.save()
			s.showAlt(true)
		} else {
			s.showAlt(false)
			s.restore()
		}
	case 2004:
		m.paste = on
	case 2026:
		m.synchronized = on
	}
}

func encoding(mode int) uint8 {
	switch mode {
	case 1005:
		return encodeUTF8
	case 1015:
		return encodeURXVT
	}
	return encodeSGR
}

// showAlt changes the screen. The cursor stays where it is.
func (s *Screen) showAlt(on bool) {
	if on == s.onAlt {
		return
	}
	s.onAlt = on
	if on {
		s.alt.reset(s.rows, s.cursor.pen.bg)
	} else {
		// xterm.js clears the buffer when it is left. A resize until it is entered
		// again changes the stops, so when they are reset makes a difference.
		s.alt.tabs.reset(s.cols)
	}
	s.keepOrigin()
}
