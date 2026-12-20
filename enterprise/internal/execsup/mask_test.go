// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"bytes"
	"slices"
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
		{"shorter inside a held start", []string{"abcdefgh", "bcde"}, []string{"xabcdef"}, "x[masked]"},
		{"overlapping values", []string{"abcd", "bcdefghij"}, []string{"xabcdefghijy"}, "x[masked]y"},
		{"overlapping values, split", []string{"abcd", "bcdefghij"}, []string{"xabcde", "fghijy"}, "x[masked]y"},
		{"a chain of overlaps", []string{"abcd", "cdef", "efgh"}, []string{"abcdefghi"}, "[masked]i"},
		{"cut off in a value", []string{"s3cret-value"}, []string{"token=s3cret-val"}, "token=[masked]"},
		{"cut off under 4 bytes", []string{"s3cret-value"}, []string{"it ends s3c"}, "it ends s3c"},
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

// The supervisor keeps every setting of the agent but those that name or hold
// a value of the job. A value too short to mask takes none with it.
func TestLaunchEnvDropsOnlyWhatHoldsAValue(t *testing.T) {
	job := Job{Argv: []string{"true"}, Env: []Var{{"TOKEN", NewValue("s3cret-value")}, {"FLAG", NewValue("1")}, {"EMPTY", NewValue("")}}}
	got := launchEnv([]string{"PATH=/bin:/opt/s3cret-value", "HOME=/root", "TOKEN=other", "URL=https://s3cret-value@host", "VERBOSE=1", "FLAG=0", "BLANK="}, job)
	if want := []string{"PATH=/bin:/opt/s3cret-value", "HOME=/root", "VERBOSE=1", "BLANK="}; !slices.Equal(got, want) {
		t.Errorf("launchEnv = %q, want %q", got, want)
	}
}
