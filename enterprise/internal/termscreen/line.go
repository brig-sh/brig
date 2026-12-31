// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import "slices"

// maxMarks is how many combining marks a cell keeps after its character. More
// are dropped, or one cell could hold a whole stream.
const maxMarks = 7

// color is a colour as the program asked for it: 0 is the default, and any
// other has its kind in the top byte and its number below.
type color uint32

const (
	// colorBase is one of the 16 colours of SGR 30 to 37 and 90 to 97. It is
	// not colorIndexed with the same number: a terminal may brighten only the
	// first with bold.
	colorBase    color = 1 << 24
	colorIndexed color = 2 << 24
	colorRGB     color = 3 << 24
	colorKind    color = 0xff << 24
)

type style uint16

const (
	bold style = 1 << iota
	faint
	italic
	blink
	inverse
	invisible
	strike
	// The style of the underline is a number of 0 to 5 in the bits from here.
	underlineOne
	underlineMask = 7 * underlineOne
)

// attr is what SGR sets. The zero attr is the default one.
type attr struct {
	fg, bg, ul color
	style      style
}

// part says which half of a wide character a cell is.
type part uint8

const (
	whole part = iota
	// head holds the character, and the cell after it is its tail.
	head
	tail
)

// cell holds no pointer, so that the collector does not scan a screen.
type cell struct {
	r rune
	attr
	// marks is 1 plus the index of the cell's marks in its line, or 0.
	marks uint16
	part  part
}

func blank(bg color) cell { return cell{r: ' ', attr: attr{bg: bg}} }

// line is one row. A wide head is always followed by its tail.
type line struct {
	// cells is nil until something is written, so a blank screen of any size is
	// small. Only the first n mean anything: the rest are blanks on fill, which
	// makes clearing a line cost the same at any width.
	cells []cell
	n     int
	fill  color
	marks [][maxMarks]rune
	// cont says that the line goes on from the one above it, which wrapped.
	cont bool
}

func (l *line) at(x int) cell {
	if x < l.n {
		return l.cells[x]
	}
	return blank(l.fill)
}

func (l *line) clear(bg color) {
	l.n, l.fill, l.marks, l.cont = 0, bg, l.marks[:0], false
}

// reach makes the first n cells real ones.
func (l *line) reach(n, cols int) {
	if l.cells == nil {
		l.cells = make([]cell, cols)
	}
	if n > l.n {
		b := blank(l.fill)
		for i := l.n; i < n; i++ {
			l.cells[i] = b
		}
		l.n = n
	}
}

// split blanks a wide character that lies across the edge before x, as what
// comes next changes only one side of it.
func (l *line) split(x int) {
	if x < l.n && l.cells[x].part == tail {
		l.cells[x-1].unset()
		l.cells[x].unset()
	}
}

func (c *cell) unset() { c.r, c.marks, c.part = ' ', 0, whole }

// erase blanks the cells of [from, to).
func (l *line) erase(from, to, cols int, bg color) {
	l.split(from)
	l.split(to)
	if to >= l.n && bg == l.fill {
		l.n = min(l.n, from)
		return
	}
	l.reach(from, cols)
	if to >= cols {
		l.n, l.fill = from, bg
		return
	}
	l.reach(to, cols)
	b := blank(bg)
	for i := from; i < to; i++ {
		l.cells[i] = b
	}
}

// insert opens k blanks at x and drops what leaves the line.
func (l *line) insert(x, k, cols int, bg color) {
	k = min(k, cols-x)
	l.split(x)
	l.reach(cols, cols)
	copy(l.cells[x+k:], l.cells[x:])
	if last := &l.cells[cols-1]; last.part == head {
		last.unset()
	}
	b := blank(bg)
	for i := x; i < x+k; i++ {
		l.cells[i] = b
	}
}

// remove takes k cells out at x and fills the end of the line with blanks.
func (l *line) remove(x, k, cols int, bg color) {
	k = min(k, cols-x)
	l.split(x)
	l.split(x + k)
	l.reach(cols, cols)
	copy(l.cells[x:], l.cells[x+k:])
	l.n, l.fill = cols-k, bg
}

// mark puts a combining mark on the character at x.
func (l *line) mark(x int, r rune, cols int) {
	l.reach(x+1, cols)
	if l.cells[x].part == tail {
		x--
	}
	c := &l.cells[x]
	if c.marks == 0 {
		// The marks of a character that was overwritten stay in the list, so it
		// is packed when it is full. That leaves at least a quarter of it free,
		// so the cost of packing is shared by as many marks.
		if limit := marksLimit(cols); len(l.marks) >= limit {
			l.pack(limit)
		}
		l.marks = append(l.marks, [maxMarks]rune{r})
		c.marks = uint16(len(l.marks))
		return
	}
	m := &l.marks[c.marks-1]
	if i := slices.Index(m[:], 0); i >= 0 {
		m[i] = r
	}
}

// marksLimit is how many cells of a line can have marks before it is packed. It
// is more than a line has cells.
func marksLimit(cols int) int { return cols + cols/4 + 16 }

func (l *line) pack(limit int) {
	kept := make([][maxMarks]rune, 0, limit)
	for i := range l.cells[:l.n] {
		if c := &l.cells[i]; c.marks != 0 {
			kept = append(kept, l.marks[c.marks-1])
			c.marks = uint16(len(kept))
		}
	}
	l.marks = kept
}

// marksOf returns the marks of a cell of this line.
func (l *line) marksOf(c cell) []rune {
	if c.marks == 0 {
		return nil
	}
	m := l.marks[c.marks-1][:]
	if i := slices.Index(m, 0); i >= 0 {
		m = m[:i]
	}
	return m
}

// resize cuts the line or widens it with default blanks.
func (l *line) resize(from, to int) {
	// The line above no longer ends where this one goes on.
	l.cont = false
	if to > from && l.fill != 0 {
		l.reach(from, from)
		l.fill = 0
	}
	if l.cells == nil {
		return
	}
	l.split(to)
	l.n = min(l.n, to)
	cells := make([]cell, to)
	copy(cells, l.cells[:l.n])
	l.cells = cells
	// Or a screen that is small now would keep the memory of a large one. A line
	// that was cleared has it too, so this asks for what the list can hold.
	if limit := marksLimit(to); cap(l.marks) > limit {
		l.pack(limit)
	}
}

// history is the lines above the main screen, the oldest first.
type history struct {
	// slots is a ring of maxHistory once it is full. A slot past count can hold
	// a line that was cleared, which push hands back for its memory.
	slots        []*line
	first, count int
}

func (h *history) at(i int) *line { return h.slots[(h.first+i)%maxHistory] }

// push adds a line and returns one that the caller can use again.
func (h *history) push(l *line) *line {
	i := (h.first + h.count) % maxHistory
	if h.count == maxHistory {
		h.first = (h.first + 1) % maxHistory
	} else {
		h.count++
	}
	if i == len(h.slots) {
		h.slots = append(h.slots, l)
		return &line{}
	}
	old := h.slots[i]
	h.slots[i] = l
	return old
}

// pop takes the newest line out.
func (h *history) pop() *line {
	h.count--
	i := (h.first + h.count) % maxHistory
	l := h.slots[i]
	h.slots[i] = &line{}
	return l
}

func (h *history) clear() { h.first, h.count = 0, 0 }

func (h *history) resize(from, to int) {
	slots := make([]*line, h.count)
	for i := range slots {
		slots[i] = h.at(i)
		slots[i].resize(from, to)
	}
	h.slots, h.first = slots, 0
}
