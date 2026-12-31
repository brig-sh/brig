// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"bytes"
	"strconv"
)

// maxAnswers is how much waits for a call to Answers. A program that asks and
// never reads must not grow it.
const maxAnswers = 4 << 10

func itoa(n int) string { return strconv.Itoa(n) }

// Answers returns what a terminal would have answered to the queries since the
// last call, and forgets it. An answer that no longer fits is dropped whole. It
// is nil when there is none.
//
// While a terminal is attached it answers for itself, so the caller drops
// these.
func (s *Screen) Answers() []byte {
	a := s.answers
	s.answers = nil
	return a
}

// answer takes fixed text and numbers only, never what the program wrote: the
// program reads it as if a person had typed it.
func (s *Screen) answer(a string) {
	if len(s.answers)+len(a) <= maxAnswers {
		s.answers = append(s.answers, a...)
	}
}

// report is DSR, with "?" before the position for DECXCPR.
func (s *Screen) report(what int, prefix string) {
	switch what {
	case 5:
		s.answer("\x1b[0n")
	case 6:
		s.answer("\x1b[" + prefix + itoa(s.cursor.y+1) + ";" + itoa(s.cursor.x+1) + "R")
	}
}

// reportMode is DECRQM. It answers 1 for a mode that is set, 2 for one that is
// not and 0 for one that the model does not know.
func (s *Screen) reportMode(mode int) {
	m, prefix := &s.modes, ""
	var on bool
	known := true
	switch s.parser.prefix {
	case 0:
		switch mode {
		case 4:
			on = m.insert
		case 20:
			on = m.newline
		default:
			known = false
		}
	case '?':
		prefix = "?"
		switch mode {
		case 1:
			on = m.cursorKeys
		case 6:
			on = s.cursor.origin
		case 7:
			on = !s.cursor.noWrap
		case 25:
			on = !m.hidden
		case 47, 1047, 1049:
			on = s.onAlt
		case 66:
			on = m.keypad
		case 1000, 1002, 1003:
			on = m.mouse == mode
		case 1004:
			on = m.focus
		case 1005, 1006, 1015:
			on = m.mouseEncoding&encoding(mode) != 0
		case 1048:
			// Saving the cursor is not a state, and xterm says that it is set.
			on = true
		case 2004:
			on = m.paste
		case 2026:
			on = m.synchronized
		default:
			known = false
		}
	default:
		return
	}
	state := "0"
	if known {
		state = "2"
		if on {
			state = "1"
		}
	}
	s.answer("\x1b[" + prefix + itoa(mode) + ";" + state + "$y")
}

// The default colours, light text on dark, as OSC 10, 11 and 12 ask for them:
// text, background and cursor.
var defaultColors = [...]string{"ffff/ffff/ffff", "0000/0000/0000", "ffff/ffff/ffff"}

// osc answers a colour query and ignores all else. A query for 10 can go on
// with one for 11 and one for 12: "10;?;?;?".
func (s *Screen) osc(str []byte) {
	fields := bytes.Split(str, []byte{';'})
	if len(fields[0]) != 2 || fields[0][0] != '1' {
		return
	}
	first := int(fields[0][1]) - '0'
	for i, f := range fields[1:] {
		if n := first + i; n >= 0 && n < len(defaultColors) && string(f) == "?" {
			s.answer("\x1b]1" + itoa(n) + ";rgb:" + defaultColors[n] + "\x1b\\")
		}
	}
}
