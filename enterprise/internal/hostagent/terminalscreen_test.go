// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// What the ring says that it holds is what was written there, whatever the
// split, the offset it began at and the times it went round.
func TestOutputRingHoldsTheEndOfTheOutput(t *testing.T) {
	for _, base := range []uint64{0, 1, terminalRingBytes - 3, 5*terminalRingBytes + 7} {
		r := outputRing{}
		r.restart(base)
		if r.first() != base || r.end != base {
			t.Fatalf("a new ring at %d holds %d to %d", base, r.first(), r.end)
		}
		var all []byte
		for _, n := range []int{1, 100, 64 << 10, terminalRingBytes - 1, 0, terminalRingBytes, 3, terminalRingBytes + 5, 7, 2*terminalRingBytes + 1, 9} {
			p := make([]byte, n)
			for i := range p {
				p[i] = byte(rand.Uint32())
			}
			all = append(all, p...)
			r.write(p)
			held := min(len(all), terminalRingBytes)
			if want := base + uint64(len(all)); r.end != want || r.first() != want-uint64(held) {
				t.Fatalf("after %d bytes from %d the ring holds %d to %d", len(all), base, r.first(), r.end)
			}
			if got := r.read(r.first(), held+10); !bytes.Equal(got, all[len(all)-held:]) {
				t.Fatalf("after %d bytes from %d the ring does not hold their end", len(all), base)
			}
			if got := r.read(r.end, 10); len(got) != 0 {
				t.Fatalf("%d bytes were read past the end", len(got))
			}
		}
		if len(r.buf) != terminalRingBytes {
			t.Errorf("the ring has %d bytes of memory", len(r.buf))
		}
	}
}
