// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"bytes"
	"io"
	"slices"
)

// masked replaces a value in the spool.
const masked = "[masked]"

// minMask is the shortest value masked. A shorter one, a "1" or a "yes",
// would mangle ordinary output to hide almost nothing.
const minMask = 4

// masker replaces each value in what is written to it and writes the rest on.
//
// It is written here, not lifted from the broker's redactor
// (internal/broker/redact.go): that one is a response body tied to the
// trailers it drops, masks every non-empty string, and marks with another
// word. Sharing it would change code the broker's promise rests on.
//
// A value can span two writes and can hold a newline. The masker holds back
// only an end of what it has that is the start of a value, so output that
// cannot begin one reaches the spool at once.
//
// Values that overlap are one mask, however long the chain of them runs. The
// mask is written as soon as the first value of a chain is certain, and the
// bytes it covers are dropped: a value that repeats into itself, a "0000" in
// a run of zeros, would otherwise be held without bound and rescanned on
// every write. What stays held is never more than the longest value less one
// byte, so the work of a write is in proportion to its length.
type masker struct {
	w io.Writer
	// values is longest first, so a value that holds a shorter one is masked
	// whole rather than in part.
	values [][]byte
	first  [256]bool
	held   []byte
	// runEnd is where in held the open masked run ends, or 0 when none is
	// open. A value that starts before it is part of the run already masked.
	runEnd int
	// examined counts the positions looked up, for the test that the work
	// is linear.
	examined int
}

func newMasker(w io.Writer, values []string) *masker {
	m := &masker{w: w}
	for _, v := range values {
		if len(v) >= minMask {
			m.values = append(m.values, []byte(v))
			m.first[v[0]] = true
		}
	}
	slices.SortFunc(m.values, func(a, b []byte) int { return len(b) - len(a) })
	return m
}

func (m *masker) Write(p []byte) (int, error) {
	m.held = append(m.held, p...)
	return len(p), m.scan(false)
}

// flush writes what is held, when no more can arrive. A held start of a value
// is masked when it is minMask or longer: a command cut off in the middle of
// printing a token would otherwise leave most of the token in the spool.
func (m *masker) flush() error { return m.scan(true) }

func (m *masker) scan(final bool) error {
	data := m.held
	var out []byte
	// plain is where the bytes still to be written in the clear begin: after
	// a mask, the end of its run.
	i, plain, end := 0, 0, m.runEnd
	for i < len(data) {
		if !m.first[data[i]] {
			i++
			continue
		}
		n, wait := m.at(data[i:], final)
		if wait {
			break
		}
		switch {
		case i < end:
			// A value that starts inside the run extends it, so the tail of
			// a value that overlaps another is not left in the clear.
			end = max(end, i+n)
			plain = end
		case n > 0:
			out = append(append(out, data[plain:i]...), masked...)
			end, plain = i+n, i+n
		}
		i++
	}
	if plain < i {
		out = append(out, data[plain:i]...)
	}
	m.held = append(m.held[:0], data[i:]...)
	m.runEnd = max(end-i, 0)
	if len(out) == 0 {
		return nil
	}
	_, err := m.w.Write(out)
	return err
}

// at returns the length of the value that rest starts with, or wait when
// rest is the start of a longer value that more output could complete.
func (m *masker) at(rest []byte, final bool) (n int, wait bool) {
	m.examined++
	for _, v := range m.values {
		if len(rest) >= len(v) {
			if bytes.HasPrefix(rest, v) {
				return len(v), false
			}
		} else if bytes.HasPrefix(v, rest) {
			if !final {
				return 0, true
			}
			if len(rest) >= minMask {
				return len(rest), false
			}
		}
	}
	return 0, false
}

// capWriter writes at most room bytes on and discards the rest, so a command
// that prints without end is never blocked on a full spool. A write that
// fails ends the spool there, and counts as truncated.
type capWriter struct {
	w         io.Writer
	room      int64
	truncated bool
}

func (c *capWriter) Write(p []byte) (int, error) {
	n := int64(len(p))
	if n > c.room {
		n, c.truncated = c.room, true
	}
	if n > 0 {
		if _, err := c.w.Write(p[:n]); err != nil {
			c.room, c.truncated = 0, true
		} else {
			c.room -= n
		}
	}
	return len(p), nil
}
