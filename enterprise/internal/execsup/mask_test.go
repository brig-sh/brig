// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"bytes"
	"strings"
	"testing"
)

// Each value is masked whole, wherever the writes split it; a value under 4
// bytes is left alone.
func TestMaskerMasksAcrossWrites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		writes []string
		want   string
	}{
		{"split", []string{"s3cret-v"}, []string{"a s3cr", "et-v b"}, "a [masked] b"},
		{"split per byte", []string{"s3cret-v"}, strings.Split("xs3cret-vx", ""), "x[masked]x"},
		{"newline", []string{"line1\nline2"}, []string{"<line1\n", "line2>"}, "<[masked]>"},
		{"short", []string{"abc"}, []string{"abc ab", "c"}, "abc abc"},
		{"longest first", []string{"abcd", "abcdefgh"}, []string{"abcdefgh abcd", "X"}, "[masked] [masked]X"},
		{"longer pending", []string{"abcd", "abcdefgh"}, []string{"abcde", "fgh"}, "[masked]"},
		{"shorter inside a held start", []string{"abcdefgh", "bcde"}, []string{"xabcdef"}, "xa[masked]f"},
	} {
		var spool bytes.Buffer
		m := newMasker(&spool, tc.values)
		for _, w := range tc.writes {
			if _, err := m.Write([]byte(w)); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.flush(); err != nil {
			t.Fatal(err)
		}
		if spool.String() != tc.want {
			t.Errorf("%s: spool is %q, want %q", tc.name, spool.String(), tc.want)
		}
	}
}

// Only the start of a value is held back: the rest of a write reaches the
// spool at once, a line of an event stream included.
func TestMaskerHoldsOnlyTheStartOfAValue(t *testing.T) {
	var spool bytes.Buffer
	m := newMasker(&spool, []string{"world!!"})
	_, _ = m.Write([]byte("event: one\nhello wor"))
	if got := spool.String(); got != "event: one\nhello " {
		t.Errorf("after a partial value the spool is %q", got)
	}
	_, _ = m.Write([]byte("k\n"))
	if got := spool.String(); got != "event: one\nhello work\n" {
		t.Errorf("after the value failed to complete the spool is %q", got)
	}
}

// Past the cap, writes are accepted and discarded, so the command is never
// blocked, and the spool says it was truncated.
func TestCapWriterDiscardsPastTheCap(t *testing.T) {
	var spool bytes.Buffer
	c := &capWriter{w: &spool, room: 5}
	for _, w := range []string{"abc", "defg", "hij"} {
		if n, err := c.Write([]byte(w)); n != len(w) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", w, n, err)
		}
	}
	if spool.String() != "abcde" || !c.truncated {
		t.Errorf("spool %q truncated %v", spool.String(), c.truncated)
	}
}
