// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
	"github.com/brig-sh/brig/enterprise/internal/termwire/termwiretest"
)

const (
	writes = hoststmt.TerminalRoleWrite
	reads  = hoststmt.TerminalRoleRead
)

// A person attaches, types, resizes, interrupts and ends the program, and sees
// all that it answers. The view then goes on with the next program.
func TestTerminalLinkServesABrowser(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.terminalPace.alive = 20 * time.Millisecond
	conn, _ := x.up(t)
	if c := conn.connect; c.Connector != managedConnector || c.Session != termSession || c.BootID != testBootID || c.Audience != "127.0.0.1" ||
		!c.IssuedAt.Equal(x.clock.now().Truncate(1e9)) {
		t.Errorf("the connect statement is %+v", c)
	}
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	b.sees("[screen 80x24]")

	b.acked(b.typed(1, "hello\n"))
	b.sees("got hello")
	b.send(1, 0, termwire.Resize{Cols: 101, Rows: 41})
	b.sees("size 41 101")
	b.send(1, 0, termwire.Signal{Signal: termwire.SignalInterrupt})
	b.sees("int")
	b.send(1, 0, termwire.DiffRequest{})
	b.got("diff_failed", func(f seenFrame) bool { return f.payload == termwire.DiffFailed{Reason: termwire.DiffNoRepository} })
	alive := b.got("alive", func(f seenFrame) bool { return f.Type == termwire.TypeAlive })
	if got := alive.payload.(termwire.Alive).HostTime; got != uint64(x.clock.now().Unix()) {
		t.Errorf("alive holds the time %d, want the host's, %d", got, x.clock.now().Unix())
	}

	// A second one looks on, from a snapshot at the size the first one set.
	r := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	r.sees("[screen 101x41]")

	b.terminate()
	for _, v := range []*browser{b, r} {
		exit := v.got("exit", func(f seenFrame) bool { return f.Type == termwire.TypeExit })
		if exit.payload != (termwire.Exit{Kind: termwire.ExitExited, Code: 7}) || exit.Generation != 1 || exit.Position != v.next {
			t.Errorf("the exit is %+v at %s, want status 7 after the last output", exit, v.where())
		}
	}
	late := b.typed(1, "too late\n")
	x.launch(t, 2)
	for _, v := range []*browser{b, r} {
		v.got("started", func(f seenFrame) bool { return f.payload == termwire.Started{Generation: 2} && f.Generation == 2 })
		v.sees("ready")
	}
	// Input for the program before does not reach this one, and is not
	// acknowledged.
	old := b.typed(1, "old\n")
	b.acked(b.typed(2, "new\n"))
	b.sees("got new")
	for _, f := range b.seen {
		if f.Type == termwire.TypeInputAck && (f.Position == late || f.Position == old) {
			t.Errorf("input %d of an ended program was acknowledged", f.Position)
		}
	}
	if x.relay.connected() != 1 {
		t.Errorf("the host made %d connections, want one for both programs", x.relay.connected())
	}
}

// Every grant that is not for this host, session, boot and time is refused with
// its word, opens nothing, and leaves the attachments that are open alone.
func TestTerminalLinkRefusesGrants(t *testing.T) {
	x := newLinkEnv(t)
	conn, _ := x.up(t)
	output := x.watching(t)
	w := x.browser(t, conn, 1, writes, 5).attach().resume(0, 0)
	w.sees("ready")
	n := 1
	refused := func(what, word, role string, epoch uint64, change func(map[string]any)) *browser {
		t.Helper()
		n++
		b := x.browser(t, conn, n, role, epoch)
		change(b.fields)
		b.grant()
		conn.closed(t, b.id, word)
		if conn.told("hello", b.id) != nil {
			t.Errorf("%s: the host answered with a hello", what)
		}
		return b
	}
	at := func(d time.Duration) string { return x.clock.now().Add(d).UTC().Format(time.RFC3339) }
	set := func(k string, v any) func(map[string]any) { return func(f map[string]any) { f[k] = v } }
	refused("another connector", "wrong_connector", reads, 0, set("connector", termSession))
	refused("another session", "wrong_session", writes, 6, set("session", termStart(9)))
	refused("another sandbox", "wrong_session", writes, 6, set("sandbox", "brig-ubuntu-build-2"))
	refused("another boot", "wrong_boot", writes, 6, set("boot_id", strings.Repeat("0", 32)))
	refused("one that ended", "grant_expired", writes, 6, func(f map[string]any) { f["issued_at"], f["not_after"] = at(-2*time.Minute), at(-time.Minute) })
	refused("one from ahead", "grant_not_yet_valid", writes, 6, func(f map[string]any) { f["issued_at"], f["not_after"] = at(2*time.Minute), at(3*time.Minute) })
	refused("a lower epoch", "stale_epoch", writes, 4, func(map[string]any) {})
	refused("the epoch of another", "stale_epoch", writes, 5, func(map[string]any) {})
	refused("a second serial first", "bad_renewal", writes, 6, set("serial", 2))
	share := bytes.Repeat([]byte{0xff}, hoststmt.TerminalShareSize)
	refused("a share that is no key", "malformed", reads, 0, set("client_share", share))

	// One that does not verify names no attachment that could be answered. The
	// share is the relay's own here, which is what the signature is for.
	forged := x.browser(t, conn, 50, writes, 9)
	forged.grant()
	hello := func() bool { return conn.told("hello", forged.id) != nil }
	if !waitFor(t, hello) {
		t.Fatal("the genuine grant was not answered")
	}
	conn.closed(t, w.id, "superseded")
	swapped := x.browser(t, conn, 51, writes, 10)
	genuine := statement(t, swapped.fields)
	swapped.fields["client_share"] = termwiretest.NewClient(t).Share()
	conn.text(map[string]any{"type": "grant", "statement": statement(t, swapped.fields), "signature": x.signer.Sign(genuine)})
	if !waitFor(t, func() bool { return x.logged("refused a terminal grant for " + managedSandbox + ": bad_signature") }) {
		t.Errorf("the bad signature is not in the log\n%s", x.out)
	}
	conn.text(map[string]any{"type": "grant", "statement": "%%%", "signature": ""})
	if !waitFor(t, func() bool { return x.logged("refused a terminal grant for " + managedSandbox + ": malformed") }) {
		t.Errorf("the grant that is no base64 is not in the log\n%s", x.out)
	}

	// Renewals: the next one is taken, and each that does not follow ends the
	// attachment for good.
	for i, change := range []func(*browser){
		func(b *browser) { b.fields["serial"] = 5 },
		func(b *browser) { b.fields["client_share"] = termwiretest.NewClient(t).Share() },
	} {
		b := x.browser(t, conn, 60+i, writes, uint64(20+i)).attach().resume(0, 0)
		b.renew()
		b.acked(b.typed(1, "renewed\n"))
		change(b)
		b.renew()
		conn.closed(t, b.id, "bad_renewal")
		b.typed(1, "refused\n")
	}
	again := x.browser(t, conn, 60, writes, 30)
	before := len(conn.all("closed"))
	again.grant()
	if !waitFor(t, func() bool { return len(conn.all("closed")) > before }) {
		t.Fatal("a grant for an attachment that ended was not answered")
	}
	if last := conn.all("closed")[before]; last["attachment"] != again.id || last["reason"] != "bad_renewal" {
		t.Errorf("a grant for an attachment that ended was answered with %v", last)
	}

	// The bound counts the open ones, and not a writer that is about to go.
	for i := range maxAttachments - 1 {
		x.browser(t, conn, 70+i, reads, 0).attach()
	}
	x.browser(t, conn, 80, writes, 40).attach()
	x.browser(t, conn, 81, writes, 41).attach()
	refused("one more", "too_many_attachments", reads, 0, func(map[string]any) {})
	if strings.Contains(output(), "refused") {
		t.Errorf("input of a refused attachment reached the program: %q", output())
	}
	if x.relay.connected() != 1 || conn.ended() {
		t.Error("a refused grant ended the connection")
	}
}

// all is every text of the type, in order.
func (c *hostConn) all(typ string) []map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(c.texts), func(m map[string]string) bool { return m["type"] != typ })
}

// A frame that was changed, repeated or is not the attachment's to send ends
// that attachment with its word, and what it held is not applied.
func TestTerminalLinkRefusesFrames(t *testing.T) {
	x := newLinkEnv(t)
	conn, _ := x.up(t)
	output := x.watching(t)
	input := func(b *browser, n uint64) []byte {
		return b.seal(termwire.TypeInput, 1, n, termwire.Input{Data: []byte("evil\n")})
	}
	for i, c := range []struct {
		what, word, role string
		resumed          bool
		frame            func(b *browser) []byte
	}{
		{"another generation in the header", "bad_payload", writes, true, func(b *browser) []byte { f := input(b, 1); f[23]++; return f }},
		{"another epoch in the header", "bad_payload", writes, true, func(b *browser) []byte { f := input(b, 1); f[31]++; return f }},
		{"another position in the header", "bad_payload", writes, true, func(b *browser) []byte { f := input(b, 1); f[47]++; return f }},
		{"another payload", "bad_payload", writes, true, func(b *browser) []byte { f := input(b, 1); f[len(f)-20]++; return f }},
		{"another version", "unsupported_version", writes, true, func(b *browser) []byte { f := input(b, 1); f[0]++; return f }},
		{"a part of a frame", "bad_frame", writes, true, func(b *browser) []byte { f := input(b, 1); return f[:len(f)-1] }},
		{"a frame left out", "broken_stream", writes, true, func(b *browser) []byte { input(b, 1); return input(b, 2) }},
		{"input before the resume", "bad_frame", writes, false, func(b *browser) []byte { return input(b, 1) }},
		{"input of a reader", "not_writer", reads, true, func(b *browser) []byte { return input(b, 1) }},
		{"a second resume", "bad_frame", writes, true, func(b *browser) []byte { return b.seal(termwire.TypeResume, 0, 0, termwire.Resume{}) }},
		{"an input number again", "duplicate_input", writes, true, func(b *browser) []byte { b.acked(b.typed(1, "fine\n")); return input(b, 1) }},
	} {
		epoch := uint64(0)
		if c.role == writes {
			epoch = uint64(i + 1)
		}
		b := x.browser(t, conn, i+1, c.role, epoch).attach()
		if c.resumed {
			b.resume(0, 0)
		}
		conn.send(websocket.BinaryMessage, c.frame(b))
		conn.closed(t, b.id, c.word)
		// The attachment is over, and what still comes for it is dropped.
		conn.send(websocket.BinaryMessage, input(b, 9))
	}
	// Neither is of an attachment.
	conn.send(websocket.BinaryMessage, []byte("short"))
	conn.send(websocket.BinaryMessage, make([]byte, 100))
	last := x.browser(t, conn, 99, writes, 99).attach().resume(0, 0)
	last.acked(last.typed(1, "last\n"))
	last.sees("got last")
	if strings.Contains(output(), "evil") || !strings.Contains(output(), "got fine") {
		t.Errorf("the program was sent %q", output())
	}
	if conn.ended() {
		t.Error("a refused frame ended the connection")
	}
}

// An attachment goes on as long as its grants do, and ends by itself with the
// last one. A frame that comes after that is not applied, also before the agent
// has looked at the clock.
func TestTerminalLinkEndsWithTheLastGrant(t *testing.T) {
	for _, looks := range []bool{true, false} {
		t.Run(fmt.Sprint("looks ", looks), func(t *testing.T) {
			x := newLinkEnv(t)
			if !looks {
				x.cfg.terminalPace.tick = time.Hour
			}
			conn, _ := x.up(t)
			output := x.watching(t)
			b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
			b.sees("ready")
			x.clock.add(time.Minute)
			b.renew()
			b.acked(b.typed(1, "one\n"))
			// Late by less than what clocks may differ.
			x.clock.add(time.Minute + termwire.GrantLateness)
			b.acked(b.typed(1, "two\n"))
			b.sees("got two")
			x.clock.add(time.Second)
			if !looks {
				b.typed(1, "three\n")
			}
			conn.closed(t, b.id, "grant_expired")
			b.typed(1, "four\n")
			b2 := x.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
			b2.acked(b2.typed(1, "five\n"))
			b2.sees("got five")
			if got := output(); strings.Contains(got, "three") || strings.Contains(got, "four") {
				t.Errorf("the program was sent %q after the last grant", got)
			}
		})
	}
}

// blocked does not read until the file is there. Then it shows what it was
// sent, without the letter a.
func (x *linkEnv) blocked(t *testing.T) (open func()) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "go")
	x.runs(`stty raw -echo; trap 'echo size $(stty size)' WINCH; echo ready; while [ ! -e '` + file + `' ]; do sleep 0.02; done; exec tr -d a`)
	return func() {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const paste = 60000

// pasted types n pastes, which are all of the letter that blocked leaves out.
func (b *browser) pasted(n int) {
	b.t.Helper()
	for range n {
		b.typed(1, strings.Repeat("a", paste))
	}
}

// backedUp types until the supervisor takes no more for a program that does not
// read, and then less than an attachment may have waiting. How much that is
// depends on how fast the supervisor passes the first of it on.
func (b *browser) backedUp() {
	b.t.Helper()
	const most = 3 << 20
	for range most / paste {
		n := b.typed(1, strings.Repeat("a", paste))
		took := func() bool {
			b.look()
			return slices.ContainsFunc(b.seen, func(f seenFrame) bool { return f.Type == termwire.TypeInputAck && f.Position >= n })
		}
		for until := time.Now().Add(2 * time.Second); !took(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(until) {
				b.pasted(7)
				return
			}
		}
	}
	b.t.Fatalf("a supervisor takes %d bytes for a program that does not read", most)
}

// A program that does not read holds up its input alone: a resize, a renewal
// and the output go on, and a new writer ends the old one, whose input that
// still waited is dropped.
func TestTerminalLinkInputOfAProgramThatDoesNotRead(t *testing.T) {
	x := newLinkEnv(t)
	open := x.blocked(t)
	conn, _ := x.up(t)
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	b.backedUp()
	b.send(1, 0, termwire.Resize{Cols: 90, Rows: 30})
	b.sees("size 30 90")
	b.renew()
	b.send(1, 0, termwire.Resize{Cols: 91, Rows: 31})
	b.sees("size 31 91")
	old := b.typed(1, "OLD\n")

	next := x.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
	conn.closed(t, b.id, "superseded")
	n := next.typed(1, "NEW\n")
	open()
	next.acked(n)
	next.sees("NEW")
	if bytes.Contains(next.text, []byte("OLD")) {
		t.Error("input of the old writer was applied after the new one came")
	}
	b.look()
	if slices.ContainsFunc(b.seen, func(f seenFrame) bool { return f.Type == termwire.TypeInputAck && f.Position >= old }) {
		t.Error("input that was dropped was acknowledged")
	}
}

// The input that waits is bounded. Past the bound the attachment ends, so that
// its browser attaches again: one that stayed would see the program go on and
// have every later key and interrupt dropped.
func TestTerminalLinkEndsAWriterWhoseInputBacksUp(t *testing.T) {
	x := newLinkEnv(t)
	open := x.blocked(t)
	conn, _ := x.up(t)
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	r := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	b.sees("ready")
	b.pasted(60)
	conn.closed(t, b.id, "broken_stream")
	last := b.typed(1, "LOST\n")
	open()
	again := x.browser(t, conn, 3, writes, 2).attach().resume(0, 0)
	again.acked(again.typed(1, "AGAIN\n"))
	again.sees("AGAIN")
	r.sees("AGAIN")
	if bytes.Contains(r.text, []byte("LOST")) {
		t.Error("input that came after the part left out was applied")
	}
	b.look()
	if slices.ContainsFunc(b.seen, func(f seenFrame) bool { return f.Type == termwire.TypeInputAck && f.Position >= last }) {
		t.Error("input that was dropped was acknowledged")
	}
	if conn.told("closed", r.id) != nil {
		t.Error("a viewer was closed too")
	}
}

// When the supervisor goes while it is sent input, nobody knows how much the
// program got: the writer is told so, and nothing is sent again.
func TestTerminalLinkInputWithADeadSupervisor(t *testing.T) {
	x := newLinkEnv(t)
	x.blocked(t)
	conn, _ := x.up(t)
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	r := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	b.sees("ready")
	r.sees("ready")
	b.backedUp()
	// The agent has what came before it, so its sender is at a send that waits.
	// Input that comes once the program is lost is dropped with no word.
	b.send(1, 0, termwire.Resize{Cols: 90, Rows: 30})
	r.sees("size 30 90")
	x.crash(t)
	conn.closed(t, b.id, "broken_stream")
	r.got("exit", func(f seenFrame) bool { return f.payload == termwire.Exit{Kind: termwire.ExitLost} })
	if conn.told("closed", r.id) != nil {
		t.Error("a viewer was closed too")
	}
}

// onceBroken is a connection to a supervisor whose first input arrives there, and
// whose sender is told that it did not.
type onceBroken struct {
	programClient
	broken *atomic.Bool
}

func (c onceBroken) Send(m termsup.Message) error {
	err := c.programClient.Send(m)
	if _, input := m.(termsup.Input); input && c.broken.CompareAndSwap(false, true) {
		return errors.New("broken by the test")
	}
	return err
}

// A send that fails may have arrived. The supervisor lives on and would take the
// same input again, so what the program got is counted.
func TestTerminalLinkInputOfAFailedSendGoesOnce(t *testing.T) {
	x := newLinkEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	var broken atomic.Bool
	x.dial = func(dir string) (programClient, error) {
		c, err := dialSupervisor(dir)
		if err != nil {
			return nil, err
		}
		return onceBroken{c, &broken}, nil
	}
	conn := x.served(t, m, log)
	output := x.watching(t)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")
	n := a.typed(1, "once\n")
	conn.closed(t, a.id, "broken_stream")
	// What is typed next reaches the same program, after anything sent again.
	b := x.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
	b.acked(b.typed(1, "after\n"))
	b.sees("got after")
	if got := strings.Count(output(), "got once"); got != 1 {
		t.Errorf("the program got the input of the failed send %d times, want once: %q", got, output())
	}
	a.look()
	if slices.ContainsFunc(a.seen, func(f seenFrame) bool { return f.Type == termwire.TypeInputAck && f.Position >= n }) {
		t.Error("input whose send failed was acknowledged")
	}
}

// A new writer ends the old one before anything of it is applied, and is on
// disk before it is answered.
func TestTerminalLinkNewWriterSupersedes(t *testing.T) {
	x := newLinkEnv(t)
	conn, _ := x.up(t)
	output := x.watching(t)
	a := x.browser(t, conn, 1, writes, 3).attach().resume(0, 0)
	a.acked(a.typed(1, "first\n"))
	b := x.browser(t, conn, 2, writes, 7).attach()
	if rec, _, err := x.record(); err != nil || rec.Terminal.Epoch != 7 || rec.Terminal.Writer != b.id {
		t.Errorf("with the hello sent, the record holds %+v (%v)", rec.Terminal, err)
	}
	conn.closed(t, a.id, "superseded")
	a.typed(1, "stale\n")
	b.resume(0, 0)
	b.acked(b.typed(1, "second\n"))
	b.sees("got second")
	if strings.Contains(output(), "stale") {
		t.Errorf("the program was sent %q", output())
	}
	// A reader is nobody's rival.
	r := x.browser(t, conn, 3, reads, 0).attach().resume(0, 0)
	r.sees("got second")
	b.acked(b.typed(1, "third\n"))
}

// The next agent finds the program as it was, takes no write grant that an
// earlier writer was given, and draws the screen again at the size it had. The
// questions in the output from before are not answered once more.
func TestTerminalLinkSurvivesAnAgentRestart(t *testing.T) {
	x := newLinkEnv(t)
	x.runs(`stty -echo; printf '\033[6n'; ` + echoing)
	conn, stop := x.up(t)
	output := x.watching(t)
	answers := func() int { return strings.Count(output(), "got answered") }
	// Nobody is there to answer the first question but the screen model.
	if !waitFor(t, func() bool { return answers() == 1 }) {
		t.Fatalf("the question was not answered: %q", output())
	}
	b := x.browser(t, conn, 1, writes, 5).attach().resume(0, 0)
	b.sees("ready")
	b.typed(1, "ask\n")
	b.sees(cursorQuestion)
	b.send(1, 0, termwire.Resize{Cols: 101, Rows: 41})
	b.sees("size 41 101")
	if !waitFor(t, func() bool { r, _, _ := x.record(); return r.Terminal.Size != nil && r.Terminal.Size.Cols == 101 }) {
		t.Fatal("the size is not on disk")
	}
	program := x.inspect(t)
	stop()
	// The relay may see it a moment later.
	if !waitFor(t, conn.ended) {
		t.Error("the agent ended and its connection did not")
	}

	sizes := strings.Count(output(), "size 41 101")
	stop = x.runAgent(t)
	conn = x.relay.conn(t, 2)
	for i, epoch := range []uint64{4, 5} {
		old := x.browser(t, conn, 10+i, writes, epoch)
		old.grant()
		conn.closed(t, old.id, "stale_epoch")
	}
	b = x.browser(t, conn, 2, writes, 6).attach().resume(0, 0)
	b.sees("[screen 101x41]")
	if !waitFor(t, func() bool { return strings.Count(output(), "size 41 101") > sizes }) {
		t.Errorf("the program was not made to draw again: %q", output())
	}
	b.acked(b.typed(1, "again\n"))
	b.sees("got again")
	if got := x.inspect(t); got.PID != program.PID || got.StartID != program.StartID {
		t.Errorf("the program is %+v, was %+v", got, program)
	}
	if n := answers(); n != 1 {
		t.Errorf("the program was answered %d times, want once by the model: %q", n, output())
	}
	stop()
}

// After a lost connection a view goes on where it was, when what it missed is
// still held, and otherwise is told what is missing and gets the screen.
func TestTerminalLinkLosesItsConnectionDuringOutput(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(fmt.Sprint("held ", held), func(t *testing.T) {
			x := newLinkEnv(t)
			file := filepath.Join(t.TempDir(), "go")
			n := 100
			if !held {
				n = 2 << 20
			}
			x.runs(fmt.Sprintf(`echo ready; while [ ! -e '%s' ]; do sleep 0.02; done; head -c %d /dev/zero | tr '\0' x; echo done; exec sleep 100`, file, n))
			conn, _ := x.up(t)
			output := x.watching(t)
			b := x.browser(t, conn, 1, reads, 0).attach().resume(0, 0)
			b.sees("ready")
			program := x.inspect(t).PID
			x.relay.set(func() {
				x.relay.answer = func(w http.ResponseWriter, _ *http.Request) bool {
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
			})
			conn.Conn.Close()
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if !waitFor(t, func() bool { return strings.Contains(output(), "done") }) {
				t.Fatal("the program was held up")
			}
			x.relay.set(func() { x.relay.answer = nil })

			// The id of the lost one is not taken again.
			conn = x.relay.conn(t, 2)
			same := x.browser(t, conn, 1, reads, 0)
			same.grant()
			conn.closed(t, same.id, "bad_renewal")
			c := x.browser(t, conn, 2, reads, 0).attach().resume(1, b.next)
			c.sees("done")
			first := c.seen[0]
			if held && (first.Type != termwire.TypeOutput || first.Position != b.next || c.place(termwire.TypeSnapshot) >= 0) {
				t.Errorf("the first frame is %+v, want the output from %d on", first.Header, b.next)
			}
			if !held && (first.Type != termwire.TypeGap || first.Position != b.next || c.place(termwire.TypeSnapshot) != 1) {
				t.Errorf("the first frame is %+v, want a gap from %d and a snapshot", first.Header, b.next)
			}
			if held {
				if whole := string(b.text) + string(c.text); !strings.HasSuffix(whole, output()) {
					t.Errorf("the two views saw %q, the program wrote %q", whole, output())
				}
			}
			if got := x.inspect(t).PID; got != program {
				t.Errorf("the supervisor is %d, was %d", got, program)
			}
		})
	}
}

// A question in the output is answered once. A writer that comes back to a place
// before one that has its answer gets the screen in place of it, as its terminal
// would answer again, as if the person typed it. A reader, whose terminal
// answers nothing, and a writer that is past it get the output.
func TestTerminalLinkAsksNoWriterAnOldQuestion(t *testing.T) {
	for _, name := range []string{"the model answered", "the model of an earlier agent answered", "another writer answered"} {
		t.Run(name, func(t *testing.T) {
			x := newLinkEnv(t)
			conn, stop := x.up(t)
			output := x.watching(t)
			a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
			a.sees("ready")
			left := a.next
			if name == "another writer answered" {
				a.typed(1, "ask\n")
				a.sees(cursorQuestion)
				a.acked(a.typed(1, "after\n"))
				a.detach()
			} else {
				a.detach()
				x.beside(t, "ask\n")
				if !waitFor(t, func() bool { return strings.Contains(output(), "got answered") }) {
					t.Fatalf("the model did not answer: %q", output())
				}
			}
			if name == "the model of an earlier agent answered" {
				stop()
				x.runAgent(t)
				conn = x.relay.conn(t, 2)
			}
			b := x.browser(t, conn, 2, writes, 2).attach().resume(1, left)
			b.sees("[screen")
			if gap := b.seen[0]; gap.Type != termwire.TypeGap || gap.Position != left || b.place(termwire.TypeSnapshot) != 1 {
				t.Errorf("the writer got %+v first, want a gap from %d and a snapshot", gap, left)
			}
			b.acked(b.typed(1, "on\n"))
			b.sees("got on")
			if slices.ContainsFunc(b.seen, func(f seenFrame) bool {
				o, ok := f.payload.(termwire.Output)
				return ok && bytes.Contains(o.Data, []byte(cursorQuestion))
			}) {
				t.Error("the writer was sent a question that had its answer")
			}

			r := x.browser(t, conn, 3, reads, 0).attach().resume(1, left)
			r.sees("got on")
			if r.place(termwire.TypeSnapshot) >= 0 || !bytes.Contains(r.text, []byte(cursorQuestion)) {
				t.Errorf("the reader got %+v first and %q, want the output from %d on", r.seen[0], r.text, left)
			}
			b.detach()
			c := x.browser(t, conn, 4, writes, 3).attach().resume(1, b.next)
			c.acked(c.typed(1, "last\n"))
			c.sees("got last")
			if c.place(termwire.TypeSnapshot) >= 0 {
				t.Errorf("a writer past every question got %+v first, want the output", c.seen[0])
			}
		})
	}
}

// flood writes without end.
const flood = `echo ready; exec yes 0123456789012345678901234567890123456789012345678901234567890123456789`

// A viewer that stops drawing gets no more than its window, and holds up
// neither the program nor another viewer. When it goes on, it gets the screen
// in place of what it missed.
func TestTerminalLinkStalledViewer(t *testing.T) {
	x := newLinkEnv(t)
	// At a pace that a viewer which draws can keep.
	x.runs(`echo ready; while :; do head -c 50000 /dev/zero | tr '\0' x; sleep 0.01; done`)
	x.big = 100 << 10 // more than one part
	conn, _ := x.up(t)
	slow := x.browser(t, conn, 1, reads, 0).attach().resume(0, 0)
	quick := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	sent := func() (n int) {
		slow.look()
		for _, f := range slow.seen {
			if o, ok := f.payload.(termwire.Output); ok {
				n += len(o.Data)
			}
		}
		return n
	}
	if !waitFor(t, func() bool { return sent() == viewWindow }) {
		t.Fatalf("the stalled viewer was sent %d bytes, want its window", sent())
	}
	from := quick.next
	if !waitFor(t, func() bool { quick.look(); quick.ack(); return quick.next > from+3<<20 }) {
		t.Fatalf("the other viewer is held up at %d", quick.next)
	}
	if n := sent(); n != viewWindow || slow.place(termwire.TypeGap) >= 0 {
		t.Errorf("the stalled viewer was sent %d bytes past its window", n-viewWindow)
	}
	at := slow.next
	slow.ack()
	gap := slow.got("gap", func(f seenFrame) bool { return f.Type == termwire.TypeGap })
	if gap.Position != at || gap.payload.(termwire.Gap).Next < at+1<<20 {
		t.Errorf("the gap is %+v, want from %d on", gap, at)
	}
	parts := slow.got("whole snapshot", func(f seenFrame) bool {
		s, ok := f.payload.(termwire.Snapshot)
		return ok && f.Position == gap.payload.(termwire.Gap).Next && s.Index+1 == s.Count
	})
	if parts.payload.(termwire.Snapshot).Count != 4 {
		t.Errorf("the snapshot has %d parts, want 4", parts.payload.(termwire.Snapshot).Count)
	}
	if !waitFor(t, func() bool { slow.look(); slow.ack(); return slow.next > gap.payload.(termwire.Gap).Next+1<<20 }) {
		t.Errorf("the viewer does not go on after its snapshot: %s", slow.where())
	}
}

// ending does what stops the sandbox of a test, by its name in endings.
func (x *linkEnv) ending(t *testing.T, name string) {
	t.Helper()
	if name == "refusal" {
		x.mr.answer(http.StatusForbidden, `{"error":{"code":"host_revoked","reason":"contained"}}`)
		x.mr.room.mu.Lock()
		defer x.mr.room.mu.Unlock()
		x.mr.room.pollStatus, x.mr.room.pollBody = http.StatusForbidden, `{"error":{"code":"manage_not_granted"}}`
		return
	}
	if command := endings[name]; command != nil {
		x.deliver(command(t, x.termEnv))
		return
	}
	x.clock.add(testStopAfter)
}

// Whatever ends the boot closes its connection, and waits neither for a relay
// that does not read, with a flood on its way there, nor for one that never
// answers the dial.
func TestTerminalLinkEndsWithItsBoot(t *testing.T) {
	names := []string{"refusal"}
	for name := range endings {
		names = append(names, name)
	}
	for _, name := range names {
		for _, relay := range []string{"reads", "does not read", "does not answer"} {
			t.Run(name+", the relay "+relay, func(t *testing.T) {
				x := newLinkEnv(t)
				came := x.watchOps()
				x.runs(flood)
				hang := make(chan struct{})
				defer close(hang)
				asked := make(chan struct{}, 10)
				if relay == "does not answer" {
					x.relay.answer = func(http.ResponseWriter, *http.Request) bool { asked <- struct{}{}; <-hang; return true }
				}
				run, cancel := x.start(t)
				x.launch(t, 1)
				var conn *hostConn
				if relay == "does not answer" {
					<-asked
				} else {
					conn = x.relay.conn(t, 1)
					if relay == "does not read" {
						conn.mu.Lock()
						conn.stall = hang
						conn.mu.Unlock()
					}
					// The frames of each go as far as its window.
					for i := range 6 {
						if relay == "reads" {
							x.browser(t, conn, i+1, reads, 0).attach().resume(0, 0)
						} else {
							x.browser(t, conn, i+1, reads, 0).grant()
						}
					}
				}
				began := time.Now()
				x.ending(t, name)
				if name != "refusal" {
					select {
					case <-came:
					case <-time.After(15 * time.Second):
						t.Fatalf("the sandbox was not stopped\n%s", x.out)
					}
				}
				if !waitFor(t, func() bool { return !x.active(testBootID) }) {
					t.Fatalf("the program runs on\n%s", x.out)
				}
				if relay == "reads" {
					if !waitFor(t, conn.ended) {
						t.Fatal("the connection is still there")
					}
					// The refusal ends the agent, and the others the boot.
					if want := map[bool]int{true: websocket.CloseGoingAway, false: websocket.CloseNormalClosure}[name == "refusal"]; conn.code != want {
						t.Errorf("the connection was closed with %d, want %d", conn.code, want)
					}
				}
				cancel()
				if err := ended(t, run); err != nil && !errors.Is(err, hostlease.ErrContained) {
					t.Error(err)
				}
				noLinksLeft(t)
				// Any wait for the relay would be one of 10 s: the dial's or
				// that of a write.
				if d := time.Since(began); d > 8*time.Second {
					t.Errorf("the end took %v", d)
				}
				if n := x.relay.connected(); relay != "does not answer" && n != 1 {
					t.Errorf("the host made %d connections, want one", n)
				}
			})
		}
	}
}

// A credential revoke leaves the sandbox up. Neither this agent nor the next
// connects its terminal again, until a start is accepted.
func TestTerminalLinkStaysClosedAfterARevoke(t *testing.T) {
	x := newLinkEnv(t)
	x.watchOps()
	conn, stop := x.up(t)
	x.ending(t, "credential revoke")
	if !waitFor(t, conn.ended) {
		t.Fatal("the connection is still there")
	}
	if !waitFor(t, func() bool { r, _, _ := x.record(); return r.Terminal.Closed && !x.active(testBootID) }) {
		t.Fatalf("the record does not say that the terminal is closed\n%s", x.out)
	}
	// Each report is a look at the sandboxes.
	looks := func() {
		t.Helper()
		sent := x.sent()
		if !waitFor(t, func() bool { x.clock.add(time.Second); return x.sent() > sent+2 }) {
			t.Fatal("the agent does not go on")
		}
	}
	looks()
	stop()
	stop = x.runAgent(t)
	looks()
	if n := x.relay.connected(); n != 1 {
		t.Errorf("the host made %d connections, want none after the revoke", n)
	}
	x.launch(t, 2)
	x.relay.conn(t, 2)
	stop()
}

// The connection comes back after whatever ended it, at once after none, and
// nothing that the relay wrote gets into the log.
func TestTerminalLinkConnectsAgain(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.terminalPace.backoffMax = 400 * time.Millisecond
	elsewhere := 0
	text := func(s string) func(*hostConn) {
		return func(c *hostConn) { c.send(websocket.TextMessage, []byte(s)) }
	}
	code := func(n int) func(*hostConn) {
		return func(c *hostConn) {
			c.send(websocket.CloseMessage, websocket.FormatCloseMessage(n, "s3cret words"))
		}
	}
	steps := []struct {
		greet func(*hostConn)
		log   string
		// least is the shortest wait before the next connection.
		least time.Duration
	}{
		{text(`{"type":"drain"}`), "the relay asked for another connection", 0},
		{text(`{"type":"closed","attachment":"","reason":"session_unknown"}`), "the relay refused the connection: session_unknown", 0},
		{text(`{"type":"closed","attachment":"","reason":"s3cret words"}`), "the relay refused the connection: a reason that is no word", 0},
		{text(`{"type":"s3cret"}`), "the relay sent a message that is not of the protocol", 0},
		{text(`{"type":"drain"} {}`), "the relay sent a message that is not of the protocol", 0},
		{func(c *hostConn) { c.send(websocket.BinaryMessage, make([]byte, termwire.MaxFrameSize+1)) }, "the relay sent a message that is too large", 0},
		{code(websocket.CloseTryAgainLater), "the relay closed it with code 1013", 0},
		{func(c *hostConn) { c.Conn.Close() }, "the connection broke", 0},
		// Another connection has the session.
		{code(websocket.CloseNormalClosure), "the relay closed it with code 1000", 400 * time.Millisecond},
	}
	var ends []time.Time
	x.relay.greet = func(c *hostConn) {
		x.relay.mu.Lock()
		n := len(x.relay.conns)
		ends = append(ends, time.Now())
		x.relay.mu.Unlock()
		if n <= len(steps) {
			steps[n-1].greet(c)
		}
	}
	x.up(t)
	last := x.relay.conn(t, len(steps)+1)
	b := x.browser(t, last, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	x.relay.mu.Lock()
	for i, s := range steps {
		if !x.logged(s.log) {
			t.Errorf("the log does not hold %q", s.log)
		}
		if d := ends[i+1].Sub(ends[i]); d < max(s.least, 5*time.Millisecond) {
			t.Errorf("after %q the host came back in %v", s.log, d)
		}
	}
	// A key goes to the deployment alone.
	x.relay.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/terminal-relay/host" && elsewhere < 3 {
			elsewhere++
			http.Redirect(w, r, "/terminal-relay/host?elsewhere", http.StatusTemporaryRedirect)
			return true
		}
		return false
	}
	x.relay.mu.Unlock()
	last.Conn.Close()
	x.relay.conn(t, len(steps)+2)
	if !x.logged("the relay answered with HTTP 307") {
		t.Error("the log does not hold the redirect")
	}
	if x.logged("s3cret") {
		t.Errorf("words of the relay are in the log\n%s", x.out)
	}
}

// The waits grow while the relay is away, so a host does not ask without end.
func TestTerminalLinkBacksOff(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.terminalPace.backoffMin, x.cfg.terminalPace.backoffMax = 20*time.Millisecond, 160*time.Millisecond
	x.relay.answer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusBadGateway); return true }
	stop := x.runAgent(t)
	x.launch(t, 1)
	tries := func() []time.Time { x.relay.mu.Lock(); defer x.relay.mu.Unlock(); return slices.Clone(x.relay.tries) }
	if !waitFor(t, func() bool { return len(tries()) >= 7 }) {
		t.Fatalf("the host tried %d times", len(tries()))
	}
	stop()
	at := tries()
	for i, least := range []time.Duration{20, 20, 40, 80, 80, 80} {
		// The host waits from the answer on, which is after the request came.
		if d := at[i+1].Sub(at[i]); d < least*time.Millisecond {
			t.Errorf("wait %d was %v, want %v at least", i+1, d, least*time.Millisecond)
		}
	}
	if n := x.count("the relay answered with HTTP 502"); n != 1 {
		t.Errorf("a relay that stays away is %d lines", n)
	}
}

// Pings are answered and keep a quiet connection. One from which nothing comes
// is given up.
func TestTerminalLinkGivesUpASilentRelay(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.terminalPace.silence = 2 * time.Second
	pongs := make(chan struct{}, 1000)
	x.relay.greet = func(c *hostConn) {
		if x.relay.connected() > 1 {
			return
		}
		c.SetPongHandler(func(string) error { pongs <- struct{}{}; return nil })
		go func() {
			for range 60 {
				c.send(websocket.PingMessage, []byte("p"))
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
	x.up(t)
	for range 60 {
		select {
		case <-pongs:
		case <-time.After(15 * time.Second):
			t.Fatal("a ping was not answered")
		}
	}
	if n := x.relay.connected(); n != 1 {
		t.Fatalf("the host made %d connections while the relay sent pings", n)
	}
	x.relay.conn(t, 2)
	if !x.logged("the relay is silent") {
		t.Errorf("the log does not say why\n%s", x.out)
	}
}

// The agent of brig host serve has a screen model, so it announces that a
// browser can attach. Who comes late gets the screen as that model has it: what
// was erased is not on it, and the colors are.
func TestTheAgentServesTerminalsWithARealScreen(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.newScreen = serveConfig("https://controlroom.example").newScreen
	x.runs(`printf 'erased\033[2J\033[H\033[31mm4rk\033[0m\r\n'; ` + echoing)
	conn, _ := x.up(t)
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	b.acked(b.typed(1, "hello\n"))
	b.sees("got hello")
	late := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	late.sees("got hello")
	if text := string(late.text); !strings.Contains(text, "m4rk") || strings.Contains(text, "erased") || !strings.Contains(text, "31") {
		t.Errorf("the snapshot is %q", text)
	}
}

// Without a screen model there is no connection, and nothing is announced: the
// poll of the test holds the exact body.
func TestTerminalLinkNeedsAScreen(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.newScreen = nil
	x.mr.room.pollWant = managedPollBody
	stop := x.runAgent(t)
	x.launch(t, 1)
	stop()
	x.relay.mu.Lock()
	defer x.relay.mu.Unlock()
	if len(x.relay.tries) != 0 {
		t.Errorf("the host asked the relay %d times", len(x.relay.tries))
	}
}

// A generation or a size that no statement can have opens no connection, and is
// not cut to one that it can.
func TestTerminalLinkRefusesARecordOutOfBounds(t *testing.T) {
	good := terminalStart{Start: termStart(1), Generation: 1, Cols: 80, Rows: 24}
	for name, c := range map[string]struct {
		change func(*terminalStart, *terminalSize)
		opens  bool
	}{
		"in bounds":            {func(*terminalStart, *terminalSize) {}, true},
		"generation 0":         {func(s *terminalStart, z *terminalSize) { s.Generation, z.Generation = 0, 0 }, false},
		"a generation of 2^32": {func(s *terminalStart, z *terminalSize) { s.Generation, z.Generation = 1<<32+1, 1<<32+1 }, false},
		"no columns":           {func(_ *terminalStart, z *terminalSize) { z.Cols = 0 }, false},
		"2^16 columns":         {func(_ *terminalStart, z *terminalSize) { z.Cols = 1<<16 + 80 }, false},
		"no rows":              {func(_ *terminalStart, z *terminalSize) { z.Rows = 0 }, false},
		"2^16 rows":            {func(_ *terminalStart, z *terminalSize) { z.Rows = 1<<16 + 24 }, false},
		"rows of the start":    {func(s *terminalStart, z *terminalSize) { z.Generation, s.Rows = 7, 1<<16+24 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			var log strings.Builder
			ls := &terminalLinks{now: time.Now, logf: func(f string, a ...any) { fmt.Fprintf(&log, f, a...) },
				newScreen: func(cols, rows uint16) screen { return &fakeScreen{cols: cols, rows: rows} }}
			s, size := good, terminalSize{Generation: 1, Cols: 80, Rows: 24}
			c.change(&s, &size)
			rec := sandboxRecord{Sandbox: "one", BootID: testBootID, Terminal: &terminalRecord{Starts: []terminalStart{s}, Size: &size}}
			l := newTerminalLink(ls, terminalHost{}, rec, s, false)
			if got := l != nil; got != c.opens || got == (log.Len() > 0) {
				t.Errorf("a link: %v, want %v; the log: %q", got, c.opens, log.String())
			}
		})
	}
}

// Nothing of what a person types or a program writes, of a grant or of the
// agent key is in the log or in a file of the host.
func TestTerminalLinkKeepsContentToItself(t *testing.T) {
	x := newLinkEnv(t)
	x.runs(`m=m4rk; echo "$m-out"; ` + echoing)
	conn, stop := x.up(t)
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("m4rk-out")
	b.acked(b.typed(1, "m4rk-in\n"))
	b.sees("got m4rk-in")
	b.renew()
	b.send(1, 0, termwire.Resize{Cols: 90, Rows: 30})
	b.sees("size 30 90")
	bad := b.seal(termwire.TypeInput, 1, 9, termwire.Input{Data: []byte("m4rk-in\n")})
	bad[len(bad)-1]++
	conn.send(websocket.BinaryMessage, bad)
	conn.closed(t, b.id, "bad_payload")
	stop()
	// The next one replays the output, and finds the program gone in the end.
	stop = x.runAgent(t)
	conn = x.relay.conn(t, 2)
	b2 := x.browser(t, conn, 2, writes, 2).attach().resume(0, 0)
	b2.sees("got m4rk-in")
	b2.terminate()
	stop()

	secrets := []string{"m4rk", testHostKey, base64.StdEncoding.EncodeToString(b.client.Share())[:40], conn.told("hello", b2.id)["signature"][:40]}
	look := func(where string, content []byte) {
		for i, s := range secrets {
			if bytes.Contains(content, []byte(s)) {
				t.Errorf("%s holds secret %d", where, i)
			}
		}
	}
	look("the log", []byte(x.out.String()))
	files := 0
	if err := filepath.WalkDir(x.stateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		files++
		content, err := os.ReadFile(path)
		look(path, content)
		return err
	}); err != nil || files < 5 {
		t.Errorf("%d files were looked at: %v", files, err)
	}
}

// An attach that waits for the lock of the sandbox, which another command
// holds, holds up nobody else, and a stop closes the connection all the same.
func TestTerminalLinkAttachWaitsAlone(t *testing.T) {
	x := newLinkEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	conn := x.served(t, m, log)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")

	unlock := m.locks.lock(managedSandbox)
	b := x.browser(t, conn, 2, writes, 2)
	b.grant()
	r := x.browser(t, conn, 3, reads, 0).attach().resume(0, 0)
	r.sees("ready")
	a.renew()
	a.acked(a.typed(1, "meanwhile\n"))
	r.sees("got meanwhile")
	if conn.told("hello", b.id) != nil {
		t.Error("a writer was answered before its epoch was on disk")
	}
	// Its browser goes before it is answered, and so never opens.
	conn.text(map[string]any{"type": "detach", "attachment": b.id})
	a.acked(a.typed(1, "still\n"))
	unlock()
	c := x.browser(t, conn, 4, writes, 3).attach().resume(0, 0)
	conn.closed(t, a.id, "superseded")
	c.sees("got still")
	if conn.told("hello", b.id) != nil {
		t.Error("an attachment whose browser went was opened")
	}

	unlock = m.locks.lock(managedSandbox)
	d := x.browser(t, conn, 5, writes, 4)
	d.grant()
	c.acked(c.typed(1, "last\n"))
	x.terms.endBoot(testBootID)
	if !waitFor(t, conn.ended) {
		t.Error("the end of the boot waited for the attach")
	}
	unlock()
}

// A renewal can come before its attachment is open, as that waits for the lock of
// the sandbox. It is judged once the attachment is there, by the same rules, and
// only so many of them wait.
func TestTerminalLinkRenewalOfAPendingAttachment(t *testing.T) {
	x := newLinkEnv(t)
	log := &termAnswers{}
	m := x.commander(t, log)
	conn := x.served(t, m, log)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")
	// pending is attachment n as it waits, after its renewals and once the agent
	// has them, and open lets it go on.
	pending := func(n int, renewals func(*browser)) (b *browser, open func()) {
		t.Helper()
		open = sync.OnceFunc(m.locks.lock(managedSandbox))
		t.Cleanup(open)
		b = x.browser(t, conn, n, writes, uint64(n))
		b.grant()
		renewals(b)
		r := x.browser(t, conn, 100+n, reads, 0).attach()
		r.conn.text(map[string]any{"type": "detach", "attachment": r.id})
		return b, open
	}

	b, open := pending(2, func(b *browser) {
		for range maxEarlyRenewals {
			x.clock.add(10 * time.Second)
			b.renew()
		}
	})
	if conn.told("closed", b.id) != nil {
		t.Fatalf("a renewal of a pending attachment was answered with %v", conn.told("closed", b.id))
	}
	open()
	b.greeted().resume(0, 0)
	conn.closed(t, a.id, "superseded")
	// The first grant is over by now, and the last one is not.
	x.clock.add(40 * time.Second)
	b.acked(b.typed(1, "renewed\n"))
	b.sees("got renewed")
	b.renew()
	b.acked(b.typed(1, "once more\n"))

	// Each in its turn, as the epochs go up.
	for i, c := range []struct {
		what     string
		renewals func(*browser)
	}{
		{"a serial left out", func(b *browser) { b.fields["serial"] = 2; b.renew() }},
		{"another share", func(b *browser) { b.fields["client_share"] = termwiretest.NewClient(t).Share(); b.renew() }},
		{"the first grant again", (*browser).grant},
		{"too many", func(b *browser) {
			for range maxEarlyRenewals + 1 {
				b.renew()
			}
		}},
	} {
		bad, open := pending(3+i, c.renewals)
		open()
		conn.closed(t, bad.id, "bad_renewal")
		b.acked(b.typed(1, c.what+"\n"))
		if conn.told("hello", bad.id) != nil || conn.told("closed", b.id) != nil {
			t.Errorf("%s: the attachment was opened, or ended the writer", c.what)
		}
	}
}

// gated is served with the managed gate in the hand of the test, which opens it
// first.
func (x *linkEnv) gated(t *testing.T) (m *managedCommander, conn *hostConn, gate *atomic.Bool) {
	t.Helper()
	log := &termAnswers{}
	m, gate = x.commander(t, log), &atomic.Bool{}
	gate.Store(true)
	m.permitted = gate.Load
	return m, x.served(t, m, log), gate
}

// turnedAway sends first grants that a closed gate refuses, one after the other.
// Each refusal goes to the relay the way that frames do, so what the host would
// send has had its turns.
func (x *linkEnv) turnedAway(t *testing.T, conn *hostConn, n int, epoch uint64) {
	t.Helper()
	for i := range 3 {
		b := x.browser(t, conn, n+i, writes, epoch)
		if i == 1 {
			b = x.browser(t, conn, n+i, reads, 0)
		}
		b.grant()
		conn.closed(t, b.id, "unavailable")
		if conn.told("hello", b.id) != nil {
			t.Error("a grant was answered while the gate was closed")
		}
	}
}

func (s *fakeScreen) shows(text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Contains(s.text, []byte(text))
}

// While the managed gate is closed nothing goes between a browser and the
// program, which goes on. A gap that is over before the last grant of an
// attachment ends does not cut it: what waited is applied and sent, renewals
// included.
func TestTerminalLinkHoldsWhileTheGateIsClosed(t *testing.T) {
	// One at a time: an interrupt has the kernel drop the keys that the program
	// has not read, and a shell can lose what it reads as a trap runs.
	for name, c := range map[string]struct {
		send func(*browser)
		// sees is what the program makes of it, in this order.
		sees []string
	}{
		"keys":         {func(b *browser) { b.typed(1, "one\n"); b.typed(1, "two\n") }, []string{"got one", "got two"}},
		"a size":       {func(b *browser) { b.send(1, 0, termwire.Resize{Cols: 90, Rows: 30}) }, []string{"size 30 90"}},
		"an interrupt": {func(b *browser) { b.send(1, 0, termwire.Signal{Signal: termwire.SignalInterrupt}) }, []string{"int"}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newLinkEnv(t)
			x.cfg.terminalPace.alive = 20 * time.Millisecond
			_, conn, gate := x.gated(t)
			output := x.watching(t)
			a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
			r := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
			a.sees("ready")
			r.sees("ready")

			gate.Store(false)
			c.send(a)
			x.turnedAway(t, conn, 10, 7)
			if rec, _, err := x.record(); err != nil || rec.Terminal.Epoch != 1 {
				t.Errorf("a grant that was not taken is in the record: %+v (%v)", rec.Terminal, err)
			}
			// What was on its way as the gate closed has come.
			a.look()
			r.look()
			before := [2]int{a.carried(), r.carried()}
			x.beside(t, "beside\n")
			if !waitFor(t, func() bool { return x.screens[0].shows("got beside") }) {
				t.Fatal("the program does not go on")
			}
			x.turnedAway(t, conn, 20, 7)
			a.look()
			r.look()
			if now := [2]int{a.carried(), r.carried()}; now != before {
				t.Errorf("the browsers got %v frames while the gate was closed, and %v before", now, before)
			}
			// Without these a browser takes the host for gone.
			alive := [2]int{a.read, r.read}
			if !waitFor(t, func() bool { a.look(); r.look(); return a.read > alive[0] && r.read > alive[1] }) {
				t.Error("the browsers get no sign of life while the gate is closed")
			}
			for _, text := range c.sees {
				if got := output(); strings.Contains(got, text) {
					t.Errorf("the program was sent %q while the gate was closed", got)
				}
			}
			x.clock.add(40 * time.Second)
			a.renew()
			r.renew()
			x.turnedAway(t, conn, 30, 7)

			gate.Store(true)
			for _, b := range []*browser{a, r} {
				b.sees("got beside")
				for _, text := range c.sees {
					b.sees(text)
				}
			}
			if got := output(); strings.Index(got, c.sees[0]) > strings.Index(got, c.sees[len(c.sees)-1]) {
				t.Errorf("the input was applied out of order: %q", got)
			}
			// Past the first grants, so the renewals were taken.
			x.clock.add(40 * time.Second)
			a.acked(a.typed(1, "on\n"))
			r.sees("got on")
		})
	}
}

// A frame can come as the gate has just opened, before anything else looks at the
// renewals that waited. Its attachment goes by them, and not by the last grant
// before them.
func TestTerminalLinkFrameAfterTheGateOpens(t *testing.T) {
	x := newLinkEnv(t)
	x.cfg.terminalPace.tick = time.Hour
	_, conn, gate := x.gated(t)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")
	gate.Store(false)
	x.clock.add(40 * time.Second)
	a.renew()
	x.turnedAway(t, conn, 10, 7)
	x.clock.add(40 * time.Second)
	gate.Store(true)
	a.acked(a.typed(1, "on\n"))
	a.sees("got on")
}

// An attachment whose last grant ends while the gate is closed is over, also
// when a renewal came. What it typed and signalled never reaches the program,
// which goes on, and its browser attaches again once the gate opens.
func TestTerminalLinkEndsWhenTheGateStaysClosed(t *testing.T) {
	x := newLinkEnv(t)
	_, conn, gate := x.gated(t)
	output := x.watching(t)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	r := x.browser(t, conn, 2, reads, 0).attach().resume(0, 0)
	a.sees("ready")
	r.sees("ready")

	gate.Store(false)
	a.typed(1, "never\n")
	a.send(1, 0, termwire.Signal{Signal: termwire.SignalTerminate})
	x.clock.add(40 * time.Second)
	a.renew()
	r.renew()
	x.turnedAway(t, conn, 10, 7)
	if conn.told("closed", a.id) != nil || conn.told("closed", r.id) != nil {
		t.Fatal("a short gap of the gate cut an attachment")
	}
	x.clock.add(40 * time.Second)
	conn.closed(t, a.id, "unavailable")
	conn.closed(t, r.id, "unavailable")

	gate.Store(true)
	b := x.browser(t, conn, 3, writes, 8).attach().resume(0, 0)
	b.acked(b.typed(1, "after\n"))
	b.sees("got after")
	if got := output(); strings.Contains(got, "never") || !x.active(testBootID) {
		t.Errorf("the program was sent what an ended attachment left: %q, active %v", got, x.active(testBootID))
	}
}

// The gate is asked again once an attachment has waited for the lock of the
// sandbox, before the record is written.
func TestTerminalLinkGateClosesDuringAnAttach(t *testing.T) {
	x := newLinkEnv(t)
	m, conn, gate := x.gated(t)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")
	unlock := sync.OnceFunc(m.locks.lock(managedSandbox))
	t.Cleanup(unlock)
	b := x.browser(t, conn, 2, writes, 2)
	b.grant()
	a.acked(a.typed(1, "meanwhile\n")) // the grant came before it
	gate.Store(false)
	unlock()
	conn.closed(t, b.id, "unavailable")
	if rec, _, err := x.record(); err != nil || rec.Terminal.Epoch != 1 || rec.Terminal.Writer != a.id {
		t.Errorf("the record holds %+v (%v), want the writer before", rec.Terminal, err)
	}
	gate.Store(true)
	a.acked(a.typed(1, "on\n"))
	a.sees("got on")
	if conn.told("hello", b.id) != nil || conn.told("closed", a.id) != nil {
		t.Error("the grant was answered, or ended the writer before")
	}
}

// The gate can also close while the hello is signed, when the record has the new
// writer. The attachment does not open, and the writer before it goes on.
func TestTerminalLinkGateClosesDuringTheSignature(t *testing.T) {
	x := newLinkEnv(t)
	_, conn, gate := x.gated(t)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")
	x.terms.links.mu.Lock()
	l := x.terms.links.open[testBootID]
	x.terms.links.mu.Unlock()
	l.mu.Lock()
	signer := l.host.signer
	l.host.signer = closingSigner{signer, func() { gate.Store(false) }}
	l.mu.Unlock()
	for n, role := range map[int]string{2: writes, 3: reads} {
		b := x.browser(t, conn, n, role, map[string]uint64{writes: 2, reads: 0}[role])
		b.grant()
		conn.closed(t, b.id, "unavailable")
		if conn.told("hello", b.id) != nil || conn.told("closed", a.id) != nil {
			t.Errorf("a grant to %s was answered, or ended the writer before", role)
		}
		gate.Store(true)
	}
	a.acked(a.typed(1, "on\n"))
	a.sees("got on")
}

// closingSigner calls done after it signed.
type closingSigner struct {
	hoststmt.Signer
	done func()
}

func (s closingSigner) Sign(statement []byte) ([]byte, error) {
	defer s.done()
	return s.Signer.Sign(statement)
}

// linkOfAWriter is a link with a writer that has its place, and no goroutine.
func linkOfAWriter(t *testing.T, open *atomic.Bool) (*terminalLink, *terminalView) {
	t.Helper()
	v := &terminalView{id: "w", grant: hoststmt.TerminalGrant{TerminalAttachment: hoststmt.TerminalAttachment{Role: writes}}, gen: 1, resumed: true, placed: true}
	l := &terminalLink{links: &terminalLinks{now: time.Now, logf: t.Logf}, host: terminalHost{permitted: open.Load},
		pace: terminalPace{tick: time.Millisecond, alive: time.Hour}, followW: newWakeup(), controlW: newWakeup(), inputW: newWakeup(),
		attachments: attachments{views: []*terminalView{v}, pending: map[string]bool{}, ended: map[string]time.Time{}, early: map[string][]hoststmt.TerminalGrant{}}}
	l.ctx, l.cancel = context.WithCancelCause(t.Context())
	l.cur = generation{start: "s", n: 1, cols: 80, rows: 24, screen: &fakeScreen{cols: 80, rows: 24}}
	l.cur.ring.restart(0)
	v.aliveAt = time.Now()
	return l, v
}

// A question that is left to the terminal of a writer and never sent to it gets
// the answer of the model, once and in its order. One that was sent does not: the
// terminal may have answered it.
func TestTerminalLinkAnswersWhatItsWriterWasNotAsked(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(l *terminalLink, v *terminalView, open *atomic.Bool)
		want int
	}{
		{"it goes before it is asked", func(l *terminalLink, v *terminalView, _ *atomic.Bool) { l.endViewLocked(v, "") }, 1},
		{"it goes after it was asked", func(l *terminalLink, v *terminalView, _ *atomic.Bool) {
			if f, ok := l.nextOutputLocked(v); !ok || f.payload.Type() != termwire.TypeOutput {
				t.Errorf("the writer is sent %+v", f)
			}
			l.endViewLocked(v, "")
		}, 0},
		{"it was asked more than are kept, and goes before the last", func(l *terminalLink, v *terminalView, _ *atomic.Bool) {
			for range maxLeftAnswers + 1 {
				if _, ok := l.nextOutputLocked(v); !ok {
					t.Fatal("the writer is sent nothing")
				}
				l.output([]byte(cursorQuestion))
			}
			l.endViewLocked(v, "")
		}, 1},
		{"it is not sent more than are kept", func(l *terminalLink, _ *terminalView, _ *atomic.Bool) {
			for range maxLeftAnswers {
				l.output([]byte(cursorQuestion))
			}
		}, maxLeftAnswers + 1},
		{"it goes after the part before the question", func(l *terminalLink, v *terminalView, _ *atomic.Bool) {
			if _, ok := l.nextOutputLocked(v); !ok {
				t.Fatal("the writer is sent nothing")
			}
			l.output([]byte(strings.Repeat("x", viewPart) + cursorQuestion))
			if f, ok := l.nextOutputLocked(v); !ok || v.pos >= l.cur.ring.end {
				t.Errorf("the writer is sent %+v, all that there is", f)
			}
			l.endViewLocked(v, "")
		}, 1},
		{"it has no room for the whole question", func(l *terminalLink, v *terminalView, _ *atomic.Bool) {
			if _, ok := l.nextOutputLocked(v); !ok {
				t.Fatal("the writer is sent nothing")
			}
			v.unackd = []viewSpan{{gen: 1, to: viewWindow - 2}}
			l.output([]byte(cursorQuestion))
			if f, ok := l.nextOutputLocked(v); ok {
				t.Errorf("the writer is sent %+v, a part of a question", f)
			}
			l.endViewLocked(v, "")
		}, 1},
		{"it goes after the part with the question", func(l *terminalLink, v *terminalView, _ *atomic.Bool) {
			if _, ok := l.nextOutputLocked(v); !ok {
				t.Fatal("the writer is sent nothing")
			}
			l.output([]byte(cursorQuestion + strings.Repeat("x", viewPart)))
			if f, ok := l.nextOutputLocked(v); !ok || v.pos >= l.cur.ring.end {
				t.Errorf("the writer is sent %+v, all that there is", f)
			}
			l.endViewLocked(v, "")
		}, 0},
		{"the gate closes", func(l *terminalLink, v *terminalView, open *atomic.Bool) {
			v.grant.NotAfter = time.Now().Add(time.Hour)
			open.Store(false)
			l.wg.Go(l.tick)
			if !waitFor(t, func() bool {
				l.mu.Lock()
				defer l.mu.Unlock()
				return len(l.queue) > 0
			}) {
				t.Error("the program waits for the gate")
			}
			l.cancel(nil)
			l.wg.Wait()
		}, 1},
		{"it falls out of the output", func(l *terminalLink, v *terminalView, _ *atomic.Bool) { l.snapshotLocked(v) }, 1},
		{"the gate closes, and there is another question", func(l *terminalLink, _ *terminalView, open *atomic.Bool) {
			open.Store(false)
			l.output([]byte(cursorQuestion))
		}, 2},
		{"it is there", func(*terminalLink, *terminalView, *atomic.Bool) {}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var open atomic.Bool
			open.Store(true)
			l, v := linkOfAWriter(t, &open)
			l.output([]byte("$ " + cursorQuestion))
			if len(l.queue) != 0 {
				t.Fatalf("the model answers a question that a writer is to answer: %+v", l.queue)
			}
			c.do(l, v, &open)
			answers := 0
			for _, it := range l.queue {
				answers += strings.Count(string(it.data), cursorAnswer)
			}
			if answers != c.want || c.want > 0 && l.cur.answered != l.cur.ring.end {
				t.Errorf("the model gave %d answers, up to %d of %d, want %d", answers, l.cur.answered, l.cur.ring.end, c.want)
			}
		})
	}
}

// viewerOf is the terminal of a browser. It reads what the link sends to v, and
// returns what it answered.
func viewerOf(t *testing.T, l *terminalLink, v *terminalView, terminal screen) string {
	t.Helper()
	for {
		f, ok := l.nextOutputLocked(v)
		if !ok {
			return string(terminal.Answers())
		}
		switch p := f.payload.(type) {
		case termwire.Snapshot:
			terminal.Write(p.Data)
		case termwire.Output:
			terminal.Write(p.Data)
		case termwire.Gap:
		default:
			t.Fatalf("the viewer is sent %+v", p)
		}
	}
}

// The program gets one answer to a question that a snapshot falls into: of the
// terminal of the writer if that is sent the end of it, and of the model if not.
func TestTerminalLinkSnapshotInsideAQuestion(t *testing.T) {
	for _, q := range []struct{ begin, end, answer string }{
		{"\x1b[", "6n", "\x1b[1;3R"},
		{"\x1b]10;?", "\a", "\x1b]10;rgb:ffff/ffff/ffff\x1b\\"},
		{"\x1bP$q", "m\x1b\\", "\x1bP0$r\x1b\\"},
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%q, falls behind %v", q.begin, late), func(t *testing.T) {
				var open atomic.Bool
				open.Store(true)
				l, v := linkOfAWriter(t, &open)
				newScreen := serveConfig("https://controlroom.example").newScreen
				l.cur.screen = newScreen(80, 24)
				terminal := newScreen(80, 24)

				// The writer attaches between the two parts of the question.
				v.placed, v.resume = false, &viewPlace{}
				l.output([]byte("$ " + q.begin))
				got := viewerOf(t, l, v, terminal)
				if late {
					v.drawn(v.gen, v.pos)
				}
				l.output([]byte(q.end))
				if late {
					l.output(bytes.Repeat([]byte("x"), terminalRingBytes))
				}
				got += viewerOf(t, l, v, terminal)
				if (got == "") != late {
					t.Errorf("the terminal of the writer answers %q", got)
				}
				for _, it := range l.queue {
					got += string(it.data)
				}
				if got != q.answer {
					t.Errorf("the program gets %q, want %q", got, q.answer)
				}
			})
		}
	}
}

// sentClient is a supervisor that notes the input it is sent.
type sentClient struct{ sent chan string }

func (c sentClient) Send(m termsup.Message) error {
	if in, ok := m.(termsup.Input); ok {
		c.sent <- string(in.Data)
	}
	return nil
}
func (sentClient) Next() (termsup.Message, error) {
	return termsup.Report{StartID: "s"}, nil
}
func (sentClient) Close() error { return nil }

// A piece of input that was taken off the queue as the gate closed goes back to
// its place, so that the answers of the model behind it pass.
func TestTerminalLinkInputHeldByTheGateLetsAnswersPass(t *testing.T) {
	var open, seen atomic.Bool
	l, v := linkOfAWriter(t, &open)
	// Open for the look at the queue alone, until the test opens it.
	l.host.permitted = func() bool { return open.Load() || !seen.Swap(true) }
	c := sentClient{make(chan string, 8)}
	l.links.path, l.links.dial = func(string) string { return "" }, func(string) (programClient, error) { return c, nil }
	l.queueInputLocked(inputItem{v: v, start: "s", gen: 1, number: 1, data: []byte("one")})
	l.queueInputLocked(inputItem{v: v, start: "s", gen: 1, number: 2, data: []byte("two")})
	l.answerLocked(leftAnswer{data: []byte(cursorAnswer)})
	l.wg.Go(l.input)
	defer l.wg.Wait()
	defer l.cancel(nil)
	next := func(want string) {
		t.Helper()
		select {
		case got := <-c.sent:
			if got != want {
				t.Errorf("the program is sent %q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("the program is not sent %q", want)
		}
	}
	next(cursorAnswer)
	if !seen.Load() || len(c.sent) != 0 {
		t.Error("keys passed the closed gate")
	}
	open.Store(true)
	l.inputW.ping()
	next("one")
	next("two")

	l.mu.Lock()
	l.endViewLocked(v, "")
	l.mu.Unlock()
	if l.holdInput(inputItem{v: v}) {
		t.Error("the input of an attachment that ended goes back on the queue")
	}
}

// While the gate is closed the terminal of a writer is sent nothing, so the
// model of the screen answers the program, ahead of the keys that wait, and the
// writer is not asked when the gate opens.
func TestTerminalLinkModelAnswersWhileTheGateIsClosed(t *testing.T) {
	x := newLinkEnv(t)
	_, conn, gate := x.gated(t)
	output := x.watching(t)
	a := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	a.sees("ready")
	gate.Store(false)
	a.typed(1, "held\n")
	x.beside(t, "ask\n")
	if !waitFor(t, func() bool { return strings.Contains(output(), "got answered") }) {
		t.Fatalf("the program got no answer: %q", output())
	}
	if strings.Contains(output(), "held") {
		t.Errorf("the keys that wait were sent with the answer: %q", output())
	}
	gate.Store(true)
	a.sees("[screen")
	a.sees("got held")
	if a.place(termwire.TypeGap) < 0 || slices.ContainsFunc(a.seen, func(f seenFrame) bool {
		o, ok := f.payload.(termwire.Output)
		return ok && bytes.Contains(o.Data, []byte(cursorQuestion))
	}) {
		t.Errorf("the writer was asked too: %+v", a.seen)
	}
}

// The gate that the terminal goes by is that of the commands: a managed lease
// that grants less closes it, and the next one that grants all opens it.
func TestTerminalLinkGoesByTheManagedLease(t *testing.T) {
	x := newLinkEnv(t)
	conn, _ := x.up(t)
	lease := func(caps ...string) {
		x.mr.mu.Lock()
		x.mr.caps = caps
		x.mr.mu.Unlock()
		x.clock.add(x.mr.lifetime/2 + time.Second)
	}
	lease(hostlease.CapabilityReport, hostlease.CapabilityContain)
	if !waitFor(t, func() bool { return x.logged("the gate is closed") }) {
		t.Fatalf("the gate did not close\n%s", x.out)
	}
	x.turnedAway(t, conn, 1, 1)
	lease()
	if !waitFor(t, func() bool { return x.logged("goes on: the managed lease allows it") }) {
		t.Fatalf("the gate did not open\n%s", x.out)
	}
	b := x.browser(t, conn, 9, writes, 1).attach().resume(0, 0)
	b.acked(b.typed(1, "open\n"))
	b.sees("got open")
}

// A start whose program never ran is a generation of its own to a viewer, and
// so is the one after it.
func TestTerminalLinkTellsOfAFailedStart(t *testing.T) {
	x := newLinkEnv(t)
	conn, _ := x.up(t)
	b := x.browser(t, conn, 1, writes, 1).attach().resume(0, 0)
	b.sees("ready")
	b.send(1, 0, termwire.Signal{Signal: termwire.SignalHangUp})
	b.got("exit", func(f seenFrame) bool { return f.payload == termwire.Exit{Kind: termwire.ExitExited, Code: 3} })
	x.onLaunch(func(sandboxRecord) error { return errors.New("no runtime") })
	x.deliver(x.startCommand("s2", startArgs(2, 2)))
	b.got("second generation", func(f seenFrame) bool { return f.payload == termwire.Started{Generation: 2} })
	b.got("exit of it", func(f seenFrame) bool {
		return f.payload == termwire.Exit{Kind: termwire.ExitNotStarted} && f.Generation == 2 && f.Position == 0
	})
	x.onLaunch(nil)
	x.launch(t, 3)
	b.sees("ready")
	b.acked(b.typed(3, "third\n"))
	b.sees("got third")
}
