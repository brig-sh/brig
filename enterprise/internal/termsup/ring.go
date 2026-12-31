// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

// ringBytes is how much of the output a supervisor holds.
const ringBytes = 1 << 20

// ring keeps the last len(buf) bytes of a stream, whose offsets count from 0.
// Its memory is allocated once and never grows, whatever is written.
type ring struct {
	buf []byte
	// end is the offset after the last byte written.
	end int64
}

func newRing(size int) *ring { return &ring{buf: make([]byte, size)} }

// first is the offset of the oldest byte still held.
func (r *ring) first() int64 { return max(0, r.end-int64(len(r.buf))) }

func (r *ring) write(p []byte) {
	size := int64(len(r.buf))
	if skip := int64(len(p)) - size; skip > 0 {
		r.end += skip
		p = p[skip:]
	}
	n := copy(r.buf[r.end%size:], p)
	copy(r.buf, p[n:])
	r.end += int64(len(p))
}

// read copies what is held from offset off into p and returns how much that
// was. off is between first and end.
func (r *ring) read(off int64, p []byte) int {
	size := int64(len(r.buf))
	p = p[:min(int64(len(p)), r.end-off)]
	n := copy(p, r.buf[off%size:])
	copy(p[n:], r.buf)
	return len(p)
}
