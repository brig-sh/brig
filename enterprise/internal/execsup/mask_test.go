// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"bytes"
	"math/rand/v2"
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
// a value of the job, other than the names the runtime reads (see
// TestLaunchEnvKeepsWhatTheRuntimeReads). A value too short to mask takes none
// with it.
func TestLaunchEnvDropsOnlyWhatHoldsAValue(t *testing.T) {
	job := Job{Argv: []string{"true"}, Env: []Var{{"TOKEN", NewValue("s3cret-value")}, {"FLAG", NewValue("1")}, {"EMPTY", NewValue("")}}}
	got := launchEnv([]string{"PATH=/bin:/opt/s3cret-value", "HOME=/root", "TOKEN=other", "URL=https://s3cret-value@host", "VERBOSE=1", "FLAG=0", "BLANK="}, job)
	if want := []string{"PATH=/bin:/opt/s3cret-value", "HOME=/root", "VERBOSE=1", "BLANK="}; !slices.Equal(got, want) {
		t.Errorf("launchEnv = %q, want %q", got, want)
	}
}

// refMask is the masker's rule applied to the whole input at once: at each
// position the longest value that starts there, or at the end a start of a
// value of minMask bytes or more, opens a mask, and every value that starts
// inside it extends it. The streaming masker must write exactly this.
func refMask(values []string, data string) string {
	var vs []string
	for _, v := range values {
		if len(v) >= minMask {
			vs = append(vs, v)
		}
	}
	at := func(k int) int {
		n := 0
		for _, v := range vs {
			rest := data[k:]
			if strings.HasPrefix(rest, v) {
				n = max(n, len(v))
			} else if len(rest) >= minMask && strings.HasPrefix(v, rest) {
				n = max(n, len(rest))
			}
		}
		return n
	}
	var out strings.Builder
	for i := 0; i < len(data); {
		n := at(i)
		if n == 0 {
			out.WriteByte(data[i])
			i++
			continue
		}
		end := i + n
		for k := i + 1; k < end; k++ {
			end = max(end, k+at(k))
		}
		out.WriteString(masked)
		i = end
	}
	return out.String()
}

// The masker writes what refMask does for any input split into any writes.
func TestMaskerMatchesTheWholeInputRule(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	word := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.IntN(len(alphabet))]
		}
		return string(b)
	}
	fixed := [][]string{
		{"abab"}, {"aaaa"}, {"abab", "babab", "ababab"}, {"abaab", "aab", "baab"},
		{"0000", "8080", "080808"}, {"abcd", "cdef", "efgh"}, {"abcdefgh", "bcde"},
	}
	hits := make([]int, len(fixed))
	for iter := range 20000 {
		var values []string
		if iter < len(fixed)*500 {
			values = fixed[iter%len(fixed)]
		} else {
			for range 1 + rng.IntN(4) {
				values = append(values, word("ab", 2+rng.IntN(6)))
			}
		}
		// The input is cut from the values themselves, with a byte between
		// now and then: random letters would almost never spell a long one.
		data := ""
		for size := rng.IntN(120); len(data) < size; {
			v := values[rng.IntN(len(values))]
			from := rng.IntN(len(v))
			switch rng.IntN(4) {
			case 0:
				data += word("abx", 1)
			case 1:
				data += v
			default:
				data += v[from : from+1+rng.IntN(len(v)-from)]
			}
		}
		var spool bytes.Buffer
		m := newMasker(&spool, values)
		for rest := data; rest != ""; {
			n := 1 + rng.IntN(min(len(rest), 1+rng.IntN(16)))
			if _, err := m.Write([]byte(rest[:n])); err != nil {
				t.Fatal(err)
			}
			rest = rest[n:]
		}
		if err := m.flush(); err != nil {
			t.Fatal(err)
		}
		want := refMask(values, data)
		if spool.String() != want {
			t.Fatalf("values %q, input %q: spool %q, want %q", values, data, spool.String(), want)
		}
		if iter < len(fixed)*500 && strings.Contains(want, masked) {
			hits[iter%len(fixed)]++
		}
	}
	for i, n := range hits {
		if n < 100 {
			t.Errorf("values %q were masked in %d of 500 inputs: the inputs do not test them", fixed[i], n)
		}
	}
}

// A value that repeats into itself, printed without end, is masked once and
// at once, and never held whole: whatever the size of the writes, the masker
// holds less than the longest value, and the work is linear in the output.
func TestMaskerHoldsARepeatingValueWithinABound(t *testing.T) {
	values := []string{"0000", "8080", "abab", "abcabcab"}
	longest := 8
	for _, run := range []string{"0", "80", "ab"} {
		for _, size := range []int{1, 3, 7, 4096} {
			var spool bytes.Buffer
			m := newMasker(&spool, values)
			if _, err := m.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			stream := []byte(strings.Repeat(run, (1<<18)/len(run)))
			total, writes := 1, 1
			for off := 0; off < len(stream); off += size {
				if _, err := m.Write(stream[off:min(off+size, len(stream))]); err != nil {
					t.Fatal(err)
				}
				total, writes = min(off+size, len(stream))+1, writes+1
				if len(m.held) > longest-1 || m.runEnd > len(m.held) {
					t.Fatalf("run %q in writes of %d: holds %d bytes, run end %d", run, size, len(m.held), m.runEnd)
				}
			}
			if spool.String() != "x"+masked {
				t.Fatalf("run %q in writes of %d: before the flush the spool is %.40q", run, size, spool.String())
			}
			// Each position is looked up once, and those held again on the
			// next write: never more than the longest value per write.
			if m.examined > total+writes*(longest-1) {
				t.Errorf("run %q in writes of %d: %d positions examined for %d bytes", run, size, m.examined, total)
			}
			if err := m.flush(); err != nil {
				t.Fatal(err)
			}
			if spool.String() != "x"+masked || len(m.held) != 0 {
				t.Errorf("run %q in writes of %d: after the flush the spool is %.40q", run, size, spool.String())
			}
		}
	}
}

// The names the runtime reads for itself are the exception: they stay when the
// job names them and when they hold a value, so the runtime can start. Any
// other setting that holds the value is still dropped.
func TestLaunchEnvKeepsWhatTheRuntimeReads(t *testing.T) {
	job := Job{Argv: []string{"true"}, Env: []Var{{"XDG_RUNTIME_DIR", NewValue("/guest/run")}, {"TOKEN", NewValue("s3cret-value")}}}
	kept := []string{
		"PATH=/bin:/opt/s3cret-value", "HOME=/home/s3cret-value", "TMPDIR=/tmp/s3cret-value",
		"XDG_RUNTIME_DIR=/run/user/1000", "XDG_CONFIG_HOME=/s3cret-value",
	}
	got := launchEnv(append(kept, "TOKEN=other", "URL=https://s3cret-value@host", "RUN=/guest/run"), job)
	if !slices.Equal(got, kept) {
		t.Errorf("launchEnv = %q, want %q", got, kept)
	}
}

// The agent's containerd selectors stay when they hold a value of the job:
// without them the runtime would look for the sandbox in its default place.
// The runtime's other settings are still dropped.
func TestLaunchEnvKeepsTheContainerdSelectors(t *testing.T) {
	job := Job{Argv: []string{"true"}, Env: []Var{{"STAGE", NewValue("prod")}}}
	kept := []string{
		"CONTAINERD_NAMESPACE=brig-prod", "CONTAINERD_ADDRESS=/run/prod/containerd.sock",
		"ROOTLESSKIT_STATE_DIR=/run/prod/rootless",
	}
	got := launchEnv(append(slices.Clone(kept), "CNI_PATH=/opt/prod/cni", "HULL_BOOT_ASSETS=/opt/prod/boot"), job)
	if !slices.Equal(got, kept) {
		t.Errorf("launchEnv = %q, want %q", got, kept)
	}
}
