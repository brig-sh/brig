// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

// terminalRingBytes is how much of the output of a program the agent holds, for
// all of its viewers together.
const terminalRingBytes = 1 << 20

// screen is a model of the terminal. Its methods are called from one goroutine
// at a time.
type screen interface {
	// Write takes output of the program, in any split of it.
	Write(p []byte)
	Resize(cols, rows uint16)
	// Snapshot is what draws the screen as it is on an empty terminal. It has at
	// most 2 MiB, and holds no whole sequence that asks the terminal a question.
	// If the output ended inside a sequence or a character, it ends with the start
	// of that, so that the terminal can go on from there. That can be the start of
	// a question, as the output itself can: see termwire.Started.
	Snapshot() []byte
	// Answers returns what a terminal would have answered to the queries in what
	// was written, and forgets it.
	Answers() []byte
}

// outputRing keeps the end of the output of one program, whose offsets count
// from 0. Unlike the ring of a supervisor it can begin at any offset: an agent
// that finds a program gets what the supervisor still holds.
type outputRing struct {
	buf []byte
	// base is the offset that the ring began at, and end the one after the last
	// byte written.
	base, end uint64
}

// restart empties the ring, whose next byte is the one at offset. The memory is
// allocated once.
func (r *outputRing) restart(offset uint64) {
	if r.buf == nil {
		r.buf = make([]byte, terminalRingBytes)
	}
	r.base, r.end = offset, offset
}

// first is the offset of the oldest byte still held.
func (r *outputRing) first() uint64 {
	if held := uint64(len(r.buf)); r.end-r.base > held {
		return r.end - held
	}
	return r.base
}

func (r *outputRing) write(p []byte) {
	size := uint64(len(r.buf))
	if n := uint64(len(p)); n > size {
		r.end += n - size
		p = p[n-size:]
	}
	n := copy(r.buf[r.end%size:], p)
	copy(r.buf, p[n:])
	r.end += uint64(len(p))
}

// read returns a copy of at most n bytes from offset on, which is between first
// and end.
func (r *outputRing) read(offset uint64, n int) []byte {
	p := make([]byte, min(uint64(n), r.end-offset))
	copied := copy(p, r.buf[offset%uint64(len(r.buf)):])
	copy(p[copied:], r.buf)
	return p
}
