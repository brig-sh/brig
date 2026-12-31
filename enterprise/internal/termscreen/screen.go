// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"fmt"
	"io"
	"math/bits"
)

const (
	// maxCols and maxRows bound the size. The marks of a line are counted in
	// the 16 bits of cell.marks, and the size bounds what a snapshot can need.
	maxCols = 1000
	maxRows = 1000
	// maxHistory is how many lines above the main screen are kept.
	maxHistory = 1000
	// maxKeys is how many sets of kitty keyboard flags a buffer stacks. The
	// protocol lets a terminal drop the oldest of too many.
	maxKeys = 16
)

// tabStops has one bit for each column. The stops that a resize to fewer columns
// takes off the screen stay, as they do in xterm.js.
type tabStops [(maxCols + 63) / 64]uint64

func (t *tabStops) set(x int)   { t[x/64] |= 1 << (x % 64) }
func (t *tabStops) unset(x int) { t[x/64] &^= 1 << (x % 64) }

func (t *tabStops) has(x int) bool { return t[x/64]>>(x%64)&1 != 0 }

// reset leaves a stop at every eighth column.
func (t *tabStops) reset(cols int) {
	*t = tabStops{}
	t.resize(cols)
}

// resize is what xterm.js does for a new size, when only the rows change too: it
// puts a stop at every eighth column after the last one on the screen. If the
// program took all away, that is every eighth of the line.
func (t *tabStops) resize(cols int) {
	if t.has(cols) {
		return
	}
	for x := t.previous(cols); x < cols; x += 8 {
		t.set(x)
	}
}

// next returns the first stop after x, or the last column.
func (t *tabStops) next(x, cols int) int {
	x++
	for i := x / 64; i < len(t); i++ {
		w := t[i]
		if i == x/64 {
			w &= ^uint64(0) << (x % 64)
		}
		if w != 0 {
			return min(i*64+bits.TrailingZeros64(w), cols-1)
		}
	}
	return cols - 1
}

// previous returns the last stop before x, or the first column.
func (t *tabStops) previous(x int) int {
	for i := x / 64; i >= 0; i-- {
		w := t[i]
		if i == x/64 {
			w &= 1<<(x%64) - 1
		}
		if w != 0 {
			return i*64 + bits.Len64(w) - 1
		}
	}
	return 0
}

// cursor is the position and what DECSC saves with it.
type cursor struct {
	x, y int
	// pending says that the last column was written and the next character
	// wraps first. x is then the last column. DECSC does not save it.
	pending bool
	pen     attr
	// drawing says of G0 and G1 whether it is the DEC line drawing set, and
	// shift which of them is in use.
	drawing [2]bool
	shift   uint8
	// origin is DECOM. While it is set, y is inside the scroll region.
	origin bool
	// noWrap is the reverse of DECAWM.
	noWrap bool
}

// keys is the stack of the kitty keyboard flags. The last is in force.
type keys struct {
	flags [maxKeys]uint8
	n     int // how many are stacked on top of the first
}

func (k *keys) push(f uint8) {
	if k.n == maxKeys-1 {
		copy(k.flags[:], k.flags[1:])
		k.n--
	}
	k.n++
	k.flags[k.n] = f
}

// pop drops n sets of flags. One that empties the stack resets the flags.
func (k *keys) pop(n int) {
	if n > k.n {
		*k = keys{}
		return
	}
	k.n -= n
}

// buffer is the main screen or the alternate one.
type buffer struct {
	rows []*line
	// top and bottom are the first and the last row of the scroll region.
	top, bottom int
	saved       cursor
	keys        keys
	tabs        tabStops
}

// The mouse modes. The three that say what is reported replace each other, and
// a terminal that knows more than one encoding uses the last of these.
const (
	encodeUTF8 = 1 << iota
	encodeURXVT
	encodeSGR
)

// modes is what the program switched on, apart from DECOM and DECAWM, which are
// in cursor.
type modes struct {
	cursorKeys, keypad bool // DECCKM, DECKPAM
	insert, newline    bool // IRM, LNM
	hidden             bool // the reverse of DECTCEM
	paste, focus       bool // 2004, 1004
	synchronized       bool // 2026
	mouse              int  // 0, 1000, 1002 or 1003
	mouseEncoding      uint8
	shape, otherKeys   uint8 // DECSCUSR, and modifyOtherKeys of XTMODKEYS
}

// Screen is the model of one terminal screen. See the package comment. One
// goroutine at a time uses it.
type Screen struct {
	cols, rows int
	cursor     cursor
	main, alt  buffer
	// onAlt says that the alternate screen is shown. The rows of alt mean
	// nothing while it is not, and it is cleared each time it is entered.
	onAlt   bool
	modes   modes
	history history

	parser  parser
	classes classes
	// last is the character printed last, for REP, or 0. Anything but a
	// character forgets it.
	last rune
	// moved is room for the lines that a scroll moves. It is empty between
	// scrolls, so it keeps no line that a resize takes away.
	moved []*line
	// shifted counts the cells that insert mode moved or wrote over, for the
	// test that bounds them.
	shifted int
	answers []byte
}

// New returns the model of an empty screen. A size of 0 is taken as 1, and one
// over 1,000 as 1,000.
func New(cols, rows uint16) *Screen {
	s := &Screen{}
	s.cols, s.rows = clampSize(cols, rows)
	for _, b := range []*buffer{&s.main, &s.alt} {
		b.rows = blankLines(s.rows)
	}
	s.reset()
	return s
}

func clampSize(cols, rows uint16) (int, int) {
	return min(max(int(cols), 1), maxCols), min(max(int(rows), 1), maxRows)
}

// blankLines allocates each line on its own. In one array, a line that stays
// would keep the cells of all those that a resize took away.
func blankLines(n int) []*line {
	lines := make([]*line, n)
	for i := range lines {
		lines[i] = &line{}
	}
	return lines
}

// Format writes a fixed text for every verb: what a terminal shows can hold a
// secret, and a Screen in a log line must not carry it there.
func (Screen) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[terminal screen]") }

// reset is RIS: everything as New makes it, apart from the answers that wait.
func (s *Screen) reset() {
	s.onAlt = false
	s.cursor, s.modes = cursor{}, modes{}
	s.history.clear()
	s.main.reset(s.rows, 0)
	s.main.tabs.reset(s.cols)
	s.alt.tabs.reset(s.cols)
}

// reset clears the buffer and all that belongs to it but the tab stops.
func (b *buffer) reset(rows int, bg color) {
	for _, l := range b.rows {
		l.clear(bg)
	}
	b.top, b.bottom, b.saved, b.keys = 0, rows-1, cursor{}, keys{}
}

func (s *Screen) buffer() *buffer {
	if s.onAlt {
		return &s.alt
	}
	return &s.main
}

func (s *Screen) row() *line { return s.buffer().rows[s.cursor.y] }

// Resize sets the size, clamped as New does. It moves no text to another
// column: a line that is too long is cut, and lines that had wrapped are no
// longer joined.
//
// Fewer rows take away the rows below the cursor, then those at the top, which
// go above the main screen and are lost on the alternate one. More rows bring
// lines back from above the main screen if the cursor is in the last row, and
// add blank ones otherwise. The scroll regions are the whole screen after it.
func (s *Screen) Resize(cols, rows uint16) {
	c, r := clampSize(cols, rows)
	if c == s.cols && r == s.rows {
		return
	}
	if c != s.cols {
		s.setCols(c)
	}
	// While the alternate screen is shown, the program's place in the main one
	// is its saved cursor.
	if s.onAlt {
		s.setRows(&s.alt, s.cursor.y, r, &s.cursor.y, &s.alt.saved.y)
		s.setRows(&s.main, s.main.saved.y, r, &s.main.saved.y)
	} else {
		s.setRows(&s.main, s.cursor.y, r, &s.cursor.y, &s.main.saved.y)
		s.alt.rows = blankLines(r)
	}
	s.rows = r
	s.main.tabs.resize(c)
	s.alt.tabs.resize(c)
}

func (s *Screen) setCols(cols int) {
	for _, b := range []*buffer{&s.main, &s.alt} {
		for _, l := range b.rows {
			l.resize(s.cols, cols)
		}
		b.saved.x = min(b.saved.x, cols-1)
	}
	s.history.resize(s.cols, cols)
	if s.cursor.pending {
		// The place after the last character exists now, if the line grew.
		s.cursor.pending = false
		s.cursor.x++
	}
	s.cursor.x = min(s.cursor.x, cols-1)
	s.cols = cols
}

// setRows gives b another number of rows. at is the row that must stay on the
// screen, and each of ys a row number that moves with the text.
func (s *Screen) setRows(b *buffer, at, rows int, ys ...*int) {
	shift := 0
	if cut := len(b.rows) - rows; cut > 0 {
		below := min(cut, len(b.rows)-1-at)
		shift = below - cut
		if b == &s.main {
			for _, l := range b.rows[:-shift] {
				s.history.push(l)
			}
		}
		b.rows = append([]*line(nil), b.rows[-shift:len(b.rows)-below]...)
	} else {
		added := blankLines(-cut)
		if b == &s.main && at == len(b.rows)-1 {
			shift = min(-cut, s.history.count)
			for i := shift - 1; i >= 0; i-- {
				added[i] = s.history.pop()
			}
		}
		b.rows = append(append(added[:shift:shift], b.rows...), added[shift:]...)
	}
	b.top, b.bottom = 0, rows-1
	for _, y := range ys {
		*y = min(max(*y+shift, 0), rows-1)
	}
}
