// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestParseRelayMessage(t *testing.T) {
	for in, want := range map[string]string{
		`{"type":"grant","statement":"a","signature":"b"}`:   "grant",
		` {"signature":"b","statement":"a","type":"grant"} `: "grant",
		`{"type":"detach","attachment":"x"}`:                 "detach",
		`{"type":"closed","attachment":"","reason":"r"}`:     "closed",
		`{"type":"drain"}`:                                                  "drain",
		`{"type":"drain","more":"x"}`:                                       "",
		`{"type":"drain","type":"drain"}`:                                   "",
		`{"type":"detach"}`:                                                 "",
		`{"type":"detach","attachment":"x","attachment":"y"}`:               "",
		`{"type":"detach","attachment":7}`:                                  "",
		`{"type":"detach","attachment":null}`:                               "",
		`{"type":"detach","attachment":{"a":"b"}}`:                          "",
		`{"type":"detach","Attachment":"x"}`:                                "",
		`{"type":"closed","attachment":"x"}`:                                "",
		`{"type":"connect","statement":"a","signature":"b"}`:                "",
		`{"type":"hello","attachment":"x","statement":"a","signature":"b"}`: "",
		`{"type":"drain"}{"type":"drain"}`:                                  "",
		`{"type":"drain"}x`:                                                 "",
		`{"type":"drain"`:                                                   "",
		`{"type":"drain",}`:                                                 "",
		`{7:"drain"}`:                                                       "",
		`["drain"]`:                                                         "",
		`"drain"`:                                                           "",
		`{}`:                                                                "",
		``:                                                                  "",
	} {
		typ, fields, err := parseRelayMessage([]byte(in))
		if typ != want || (err == nil) != (want != "") || want != "" && len(fields) != len(relayKeys[want]) {
			t.Errorf("%s: %q %v %v, want %q", in, typ, fields, err, want)
		}
	}
}

// What is acknowledged frees its part of the window and all before it, also
// across programs, and an acknowledgement of what was never sent frees nothing.
func TestTerminalViewWindow(t *testing.T) {
	v := &terminalView{gen: 1}
	room := func(what string, want uint64) {
		t.Helper()
		if got := v.room(); got != want {
			t.Errorf("%s: room for %d, want %d", what, got, want)
		}
	}
	v.sentTo(1000)
	v.sentTo(3000)
	room("after 3000 bytes", viewWindow-3000)
	v.drawn(1, 1000)
	room("after 1000 drawn", viewWindow-2000)
	v.drawn(1, 500)
	v.drawn(1, 3001)
	v.drawn(2, 0)
	room("after what was not sent", viewWindow-2000)
	// A gap and a snapshot at 9000.
	v.pos = 9000
	v.unackd = append(v.unackd, viewSpan{gen: 1, from: 9000, to: 9000, snapshot: true})
	v.sentTo(9500)
	v.drawn(1, 3000)
	room("before the snapshot is drawn", viewWindow-500)
	if len(v.unackd) != 2 {
		t.Errorf("%d spans are left, want the snapshot and the output after it", len(v.unackd))
	}
	v.drawn(1, 9000)
	if len(v.unackd) != 1 {
		t.Errorf("%d spans are left, want the output after the snapshot", len(v.unackd))
	}
	v.gen, v.pos = 2, 0
	v.sentTo(viewWindow - 500)
	room("with a full window", 0)
	v.drawn(1, 9500)
	room("with the first program drawn", 500)
	v.drawn(2, viewWindow-500)
	room("with all drawn", viewWindow)
}

// A connection that was up for long starts the waits at the shortest one again,
// however long the one before it took to come. Any other end makes the next
// wait longer, up to the bound.
func TestTheWaitForTheRelayStartsAgain(t *testing.T) {
	p := terminalPace{backoffMin: time.Second, backoffMax: 30 * time.Second}
	for name, c := range map[string]struct {
		delay       time.Duration
		up          bool
		end         socketEnd
		least, most time.Duration
		next        time.Duration
	}{
		"the first":                         {time.Second, false, socketEnd{}, time.Second, time.Second, 2 * time.Second},
		"one of a row":                      {8 * time.Second, false, socketEnd{}, 4 * time.Second, 8 * time.Second, 16 * time.Second},
		"the longest":                       {30 * time.Second, false, socketEnd{}, 15 * time.Second, 30 * time.Second, 30 * time.Second},
		"after one that was up":             {30 * time.Second, true, socketEnd{}, time.Second, time.Second, 2 * time.Second},
		"after one that was asked to go":    {30 * time.Second, true, socketEnd{told: true}, time.Second, time.Second, 2 * time.Second},
		"up, and told to try again later":   {16 * time.Second, true, socketEnd{code: websocket.CloseTryAgainLater}, 8 * time.Second, 16 * time.Second, 30 * time.Second},
		"another connection has it":         {time.Second, true, socketEnd{code: websocket.CloseNormalClosure}, 30 * time.Second, 30 * time.Second, time.Second},
		"the relay said why, and closed it": {2 * time.Second, false, socketEnd{code: websocket.CloseNormalClosure, told: true}, time.Second, 2 * time.Second, 4 * time.Second},
	} {
		for range 200 {
			wait, next := p.reconnect(c.delay, c.up, c.end)
			if wait < c.least || wait > c.most || next != c.next {
				t.Fatalf("%s: the wait is %v and the next delay %v, want %v to %v and %v", name, wait, next, c.least, c.most, c.next)
			}
		}
	}
}
