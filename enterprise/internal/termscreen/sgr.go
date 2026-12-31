// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termscreen

// sgr is SGR: it changes the attributes of what is printed next.
func (s *Screen) sgr() {
	ps, a := &s.parser, &s.cursor.pen
	if ps.paramsN == 0 {
		*a = attr{}
		return
	}
	for i := 0; i < ps.paramsN; {
		// The parameters up to next belong to this one.
		next := i + 1
		for next < ps.paramsN && ps.joined>>next&1 != 0 {
			next++
		}
		p := ps.arg(i)
		switch {
		case p == 38 || p == 48 || p == 58:
			c, used, ok := ps.color(i+1, next)
			next = used
			if !ok {
				break
			}
			switch p {
			case 38:
				a.fg = c
			case 48:
				a.bg = c
			case 58:
				a.ul = c
			}
		case p == 4 && next > i+1:
			n := ps.arg(i + 1)
			if n > 5 {
				n = 1
			}
			a.underline(n)
		case next > i+1:
			// No other attribute has parts.
		default:
			a.set(p)
		}
		i = next
	}
}

func (a *attr) underline(n int) {
	a.style = a.style&^underlineMask | style(n)*underlineOne
}

// styleOf is the style that SGR 1 to 9 switches on, apart from the underline.
var styleOf = [...]style{1: bold, 2: faint, 3: italic, 5: blink, 6: blink, 7: inverse, 8: invisible, 9: strike}

func (a *attr) set(p int) {
	switch {
	case p == 0:
		*a = attr{}
	case p == 4:
		a.underline(1)
	case p < 10:
		a.style |= styleOf[p]
	case p == 21:
		a.underline(2)
	case p == 22:
		a.style &^= bold | faint
	case p == 24:
		a.underline(0)
	case p == 23 || p == 25 || p >= 27 && p <= 29:
		a.style &^= styleOf[p-20]
	case p >= 30 && p <= 37:
		a.fg = colorBase | color(p-30)
	case p == 39:
		a.fg = 0
	case p >= 40 && p <= 47:
		a.bg = colorBase | color(p-40)
	case p == 49:
		a.bg = 0
	case p == 59:
		a.ul = 0
	case p >= 90 && p <= 97:
		a.fg = colorBase | color(p-90+8)
	case p >= 100 && p <= 107:
		a.bg = colorBase | color(p-100+8)
	}
}

// color reads what follows a 38, 48 or 58 at i. Parameters up to joined are
// joined to that one by colons. It returns the place after what it used.
//
// A colour of 24 bits has a colour space before its parts when it is written
// with colons, which many programs leave out.
func (ps *parser) color(i, joined int) (c color, next int, ok bool) {
	part := func(i int) color { return color(min(ps.arg(i), 255)) }
	end := joined
	if joined == i {
		// Written with semicolons: the length depends on the kind.
		switch ps.arg(i) {
		case 5:
			end = i + 2
		case 2:
			end = i + 4
		default:
			end = i + 1
		}
		if end > ps.paramsN {
			return 0, ps.paramsN, false
		}
	}
	switch n := end - i; {
	case ps.arg(i) == 5 && n >= 2:
		return colorIndexed | part(i+1), end, true
	case ps.arg(i) == 2 && n >= 4:
		if joined > i && n >= 5 {
			i++
		}
		return colorRGB | part(i+1)<<16 | part(i+2)<<8 | part(i+3), end, true
	}
	return 0, end, false
}
