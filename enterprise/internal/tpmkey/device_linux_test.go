// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// /dev/tpmrm0 answers a read that comes before the response with 0 bytes and
// no error, which a pipe never does, so the read is replaced by one that does
// it twice. That is not the end of the response.
func TestReadResponseTakesNoBytesAsNotYet(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	early := make(chan struct{}, 2)
	calls := 0
	read := func(fd int, p []byte) (int, error) {
		if calls++; calls <= 2 {
			early <- struct{}{}
			return 0, nil
		}
		return unix.Read(fd, p)
	}
	go func() {
		// Each write wakes the reader once more.
		<-early
		w.Write([]byte("an"))
		<-early
		w.Write([]byte("swer"))
	}()
	if b, err := readResponse(r, read); err != nil || string(b) != "answer" {
		t.Errorf("readResponse = %q, %v", b, err)
	}
	if calls != 3 {
		t.Errorf("%d reads, want 3", calls)
	}
}

// A response that comes after the read began is waited for, and closing the
// device ends the wait: the timeout depends on that.
func TestReadResponseWaits(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	type result struct {
		b   []byte
		err error
	}
	got := make(chan result, 1)
	read := func() { b, err := readResponse(r, unix.Read); got <- result{b, err} }
	go read()
	time.Sleep(50 * time.Millisecond)
	if _, err := w.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	if g := <-got; g.err != nil || string(g.b) != "late" {
		t.Errorf("readResponse = %q, %v", g.b, g.err)
	}

	go read()
	time.Sleep(50 * time.Millisecond)
	r.Close()
	select {
	case g := <-got:
		if g.err == nil {
			t.Error("a read of a closed device gave no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the device did not end the read")
	}
}
