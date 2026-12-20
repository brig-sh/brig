// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build linux

package tpmkey

import (
	"os"
	"testing"
	"time"
)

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
	read := func() { b, err := readResponse(r); got <- result{b, err} }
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
