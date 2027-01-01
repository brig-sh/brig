// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

import (
	"math"
	"unicode/utf8"
)

const (
	// maxParams and maxInter bound what a control sequence holds. Parameters past
	// the bound are dropped, and a sequence with more intermediate bytes does
	// nothing. A number over maxNumber is read as that, as xterm.js reads it, and
	// is maxParam to everything but an answer that repeats it.
	maxParams = 32
	maxParam  = 65535
	maxNumber = math.MaxInt32
	maxInter  = 2
	// maxString is how much of an OSC or a DECRQSS is kept, enough for a query.
	// No other string is kept at all.
	maxString = 32
)

const (
	can = 0x18
	sub = 0x1a
	esc = 0x1b
)

type state uint8

const (
	ground state = iota
	escape
	escapeInter
	// The states of a control sequence, and of the start of a DCS string, which
	// has the same form.
	seqEntry
	seqParam
	seqInter
	seqIgnore
	// inOSC ends at BEL too. inDCS and inString end only at ST.
	inOSC
	inDCS
	inString
)

// parser is the state between two bytes, so a Write can end anywhere.
type parser struct {
	state state
	// dcs says that the sequence starts a DCS string.
	dcs bool
	// split is the start of a character whose end has not come yet.
	split  [utf8.UTFMax]byte
	splitN int

	prefix byte // one of < = > ? or 0
	inter  [maxInter]byte
	interN int // maxInter+1 when there were more

	params  [maxParams]int32 // -1 is one that was left out
	paramsN int
	// joined has a bit for each parameter that a colon joins to the one before.
	joined uint32
	full   bool

	str     [maxString]byte
	strN    int
	strLong bool
	// status says that the DCS string is a DECRQSS.
	status bool
}

// Write takes output of the program. It never fails and never blocks, and it
// takes a time in proportion to len(p): one character or sequence costs at most
// what it costs to change every column once and to move every row once. Only REP
// can cost two or three times that, as its run can go on in the lines below.
func (s *Screen) Write(p []byte) {
	ps := &s.parser
	for len(p) > 0 {
		if ps.splitN > 0 {
			ps.split[ps.splitN] = p[0]
			ps.splitN++
			p = p[1:]
			s.joinSplit()
			continue
		}
		switch ps.state {
		case ground:
			if n := printable(p); n > 0 {
				s.printASCII(p[:n])
				p = p[n:]
				continue
			}
		case inOSC, inDCS, inString:
			if n := plain(p); n > 0 {
				if ps.state == inOSC || ps.status {
					ps.store(p[:n])
				}
				p = p[n:]
				continue
			}
		}
		if p[0] < utf8.RuneSelf {
			s.step(rune(p[0]))
			p = p[1:]
			continue
		}
		if !utf8.FullRune(p) {
			ps.splitN = copy(ps.split[:], p)
			return
		}
		// DecodeRune gives replacement for a byte that is not UTF-8.
		r, size := utf8.DecodeRune(p)
		s.step(r)
		p = p[size:]
	}
}

// joinSplit takes what is complete out of split.
func (s *Screen) joinSplit() {
	ps := &s.parser
	for ps.splitN > 0 && utf8.FullRune(ps.split[:ps.splitN]) {
		r, size := utf8.DecodeRune(ps.split[:ps.splitN])
		ps.splitN = copy(ps.split[:], ps.split[size:ps.splitN])
		s.step(r)
	}
}

// printable returns the length of the run of ASCII characters that p starts
// with.
func printable(p []byte) int {
	for i, b := range p {
		if b < ' ' || b > '~' {
			return i
		}
	}
	return len(p)
}

// plain returns how much of p cannot end a string: neither a C0 control nor the
// byte that a C1 control starts with in UTF-8. That byte is never the second or
// a later one of a character, so no character has to be decoded to skip it.
func plain(p []byte) int {
	for i, b := range p {
		if b < ' ' || b == 0xc2 {
			return i
		}
	}
	return len(p)
}

func (ps *parser) store(p []byte) {
	n := copy(ps.str[ps.strN:], p)
	ps.strN += n
	ps.strLong = ps.strLong || n < len(p)
}

// step takes one character in any state.
func (s *Screen) step(r rune) {
	ps := &s.parser
	switch {
	case r == can || r == sub:
		// They cancel what was begun, so a query in it gets no answer.
		ps.state = ground
		s.last = 0
		return
	case r == esc:
		s.endString()
		ps.begin(escape)
		return
	case r >= 0x80 && r <= 0x9f:
		s.endString()
		s.c1(byte(r))
		return
	}
	if r < ' ' {
		switch {
		case ps.state == inOSC && r == '\a':
			s.endString()
			ps.state = ground
		case ps.state == inDCS && ps.status:
			// Some terminals take it for a part of the request.
			ps.store([]byte{byte(r)})
		case ps.state >= inOSC || ps.state >= seqEntry && ps.dcs:
		default:
			s.control(byte(r))
		}
		return
	}
	if ps.state == ground {
		switch {
		case r < 0x7f:
			// It came after a character that was cut short by it.
			s.printASCII([]byte{byte(r)})
		case r > 0x7f:
			s.print(r)
		}
		return
	}
	if ps.state >= inOSC {
		// A character here is one that plain stopped at, or DEL.
		if r == 0x7f {
			ps.store([]byte{byte(r)})
			return
		}
		ps.strLong = true
		return
	}
	if r == 0x7f {
		return
	}
	if r > 0x7f {
		// Not a byte of any sequence.
		ps.state = ground
		s.last = 0
		return
	}
	s.sequence(byte(r))
}

// begin forgets the sequence before.
func (ps *parser) begin(st state) {
	ps.state, ps.dcs, ps.status = st, false, false
	ps.prefix, ps.interN = 0, 0
	ps.paramsN, ps.joined, ps.full = 0, 0, false
	ps.strN, ps.strLong = 0, false
}

func (ps *parser) collect(b byte) {
	if ps.interN < maxInter {
		ps.inter[ps.interN] = b
	}
	ps.interN = min(ps.interN+1, maxInter+1)
}

// sequence takes a byte of 0x20 to 0x7e in an escape or a control sequence.
func (s *Screen) sequence(b byte) {
	ps := &s.parser
	switch ps.state {
	case escape, escapeInter:
		if b < '0' {
			ps.collect(b)
			ps.state = escapeInter
			return
		}
		if ps.state == escape {
			// The second byte of ESC [ and its like is a C1 control less 0x40.
			switch b {
			case '[', ']', 'P', 'X', '^', '_':
				s.c1(b + 0x40)
				return
			}
		}
		ps.state = ground
		s.escape(b)
		s.last = 0
	case seqEntry, seqParam:
		switch {
		case b < '0':
			ps.collect(b)
			ps.state = seqInter
		case b <= ';':
			ps.param(b)
			ps.state = seqParam
		case b <= '?':
			if ps.state == seqParam {
				ps.state = seqIgnore
				return
			}
			ps.prefix = b
			ps.state = seqParam
		default:
			s.final(b)
		}
	case seqInter:
		switch {
		case b < '0':
			ps.collect(b)
		case b < '@':
			ps.state = seqIgnore
		default:
			s.final(b)
		}
	case seqIgnore:
		if b >= '@' {
			ps.interN = maxInter + 1
			s.final(b)
		}
	}
}

// param takes a digit, ':' or ';'.
func (ps *parser) param(b byte) {
	if ps.paramsN == 0 {
		ps.paramsN, ps.params[0] = 1, -1
	}
	if ps.full {
		return
	}
	if b <= '9' {
		v := &ps.params[ps.paramsN-1]
		*v = int32(min(int64(max(*v, 0))*10+int64(b-'0'), maxNumber))
		return
	}
	if ps.paramsN == maxParams {
		ps.full = true
		return
	}
	if b == ':' {
		ps.joined |= 1 << ps.paramsN
	}
	ps.params[ps.paramsN] = -1
	ps.paramsN++
}

// arg returns a parameter, 0 when it was left out.
func (ps *parser) arg(i int) int { return min(ps.number(i), maxParam) }

// number is arg with the number as it came.
func (ps *parser) number(i int) int {
	if i >= ps.paramsN {
		return 0
	}
	return max(int(ps.params[i]), 0)
}

// count returns a parameter for which 0 means 1.
func (ps *parser) count(i int) int { return max(ps.arg(i), 1) }

// final takes the last byte of a sequence.
func (s *Screen) final(b byte) {
	ps := &s.parser
	ps.state = ground
	if ps.dcs {
		ps.state = inDCS
		ps.status = ps.prefix == 0 && ps.interN == 1 && ps.inter[0] == '$' && b == 'q'
		return
	}
	if ps.interN <= maxInter {
		s.csi(b)
	}
	s.last = 0
}

// c1 runs a C1 control, which came as one character or as ESC and a byte.
func (s *Screen) c1(b byte) {
	ps := &s.parser
	ps.begin(ground)
	switch b {
	case 0x84:
		s.index()
	case 0x85:
		s.nextLine()
	case 0x88:
		s.buffer().tabs.set(s.cursor.x)
	case 0x8d:
		s.reverseIndex()
	case 0x90:
		ps.state, ps.dcs = seqEntry, true
	case 0x9b:
		ps.state = seqEntry
		// REP is a control sequence, so what it repeats is still needed.
		return
	case 0x9d:
		ps.state = inOSC
	case 0x98, 0x9e, 0x9f:
		ps.state = inString
	}
	s.last = 0
}

// endString answers the string that ends here, if there is one and it is a
// query. Any other string is gone without a trace.
func (s *Screen) endString() {
	ps := &s.parser
	switch {
	case ps.state == inOSC && !ps.strLong:
		s.osc(ps.str[:ps.strN])
	case ps.state == inDCS && ps.status:
		s.answer("\x1bP0$r\x1b\\")
	}
	if ps.state >= inOSC {
		s.last = 0
	}
}
