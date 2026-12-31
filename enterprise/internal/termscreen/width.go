// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"unicode"

	"golang.org/x/text/width"
)

const (
	joiner    = '\u200d'
	nonJoiner = '\u200c'
	// replacement stands for a byte that is not UTF-8.
	replacement = '\ufffd'
)

// class says what the screen does with a character.
type class uint8

const (
	// dropped is a character that a cell never holds.
	dropped class = iota
	// combining goes on the cell before the cursor and takes no cell.
	combining
	narrow
	wide
)

// ignorable is the code points that Unicode reserves for characters that are
// not drawn, and those that never are characters.
var ignorable = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x2065, Hi: 0x2065, Stride: 1},
		{Lo: 0xfdd0, Hi: 0xfdef, Stride: 1},
		{Lo: 0xfff0, Hi: 0xfff8, Stride: 1},
	},
	R32: []unicode.Range32{{Lo: 0xe0000, Hi: 0xe0fff, Stride: 1}},
}

// classify returns the class of a character that is not a C0 or C1 control or
// DEL. See "Characters" in the package comment.
func classify(r rune) class {
	switch {
	case r < 0x300 && r != 0xad:
		return narrow
	case r == joiner || r == nonJoiner:
		return combining
	// The vowels and final consonants of Hangul join the consonant before them
	// into one syllable of two cells.
	case r >= 0x1160 && r <= 0x11ff:
		return combining
	case unicode.In(r, unicode.Mn, unicode.Me):
		return combining
	case r&0xfffe == 0xfffe || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, ignorable):
		return dropped
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return wide
	}
	return narrow
}

// classes remembers the class of the characters seen last. The tables of
// Unicode are searched, and a stream repeats few characters.
type classes [256]struct {
	r rune
	c class
}

func (cs *classes) of(r rune) class {
	e := &cs[uint32(r)%uint32(len(cs))]
	if e.r != r {
		e.r, e.c = r, classify(r)
	}
	return e.c
}

// lineDrawing is the DEC special graphics set for '_' to '~'.
var lineDrawing = [...]rune{
	' ', '◆', '▒', '␉', '␌', '␍', '␊', '°', '±', '␤', '␋', '┘', '┐', '┌', '└', '┼',
	'⎺', '⎻', '─', '⎼', '⎽', '├', '┤', '┴', '┬', '│', '≤', '≥', 'π', '≠', '£', '·',
}
