// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
	"github.com/brig-sh/brig/enterprise/internal/termwire/termwiretest"
)

// echoing answers each line that is typed, each new size and each interrupt,
// asks where the cursor is when it is told to, and exits with 7 when it is told
// to terminate.
const echoing = `stty -echo; trap 'echo int' INT; trap 'exit 7' TERM; trap 'exit 3' HUP; trap 'echo size $(stty size)' WINCH
echo ready; while :; do if read -r l; then echo "got $l"; [ "$l" = ask ] && printf '\033[6n'; fi; done`

// fakeScreen is a terminal that keeps the text it was given, and answers a
// question about the cursor.
type fakeScreen struct {
	mu         sync.Mutex
	cols, rows uint16
	text       []byte
	asked      int
	// big, when set, is the size of a snapshot.
	big int
}

const (
	cursorQuestion = "\x1b[6n"
	// A line, so that a program that reads lines can say that it came.
	cursorAnswer = "answered\n"
)

func (s *fakeScreen) Write(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tail := s.text[max(0, len(s.text)-len(cursorQuestion)+1):]
	s.asked += bytes.Count(append(slices.Clone(tail), p...), []byte(cursorQuestion))
	s.text = append(s.text, p...)
	if n := len(s.text) - 4096; n > 0 {
		s.text = slices.Clone(s.text[n:])
	}
}

func (s *fakeScreen) Resize(cols, rows uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cols, s.rows = cols, rows
}

func (s *fakeScreen) Snapshot() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := fmt.Appendf(nil, "[screen %dx%d]", s.cols, s.rows)
	b = append(b, bytes.ReplaceAll(s.text, []byte(cursorQuestion), nil)...)
	return append(b, bytes.Repeat([]byte("."), max(0, s.big-len(b)))...)
}

func (s *fakeScreen) Answers() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.asked
	s.asked = 0
	return bytes.Repeat([]byte(cursorAnswer), n)
}

// fakeRelay is the relay of the deployment, on the origin of the other routes.
type fakeRelay struct {
	t   *testing.T
	pub *compsig.PublicKey
	up  websocket.Upgrader

	mu sync.Mutex
	// answer, when set, takes a request in place of the upgrade.
	answer func(w http.ResponseWriter, r *http.Request) bool
	// greet, when set, is called with each new connection, once its connect was
	// read and before anything else is.
	greet  func(*hostConn)
	conns  []*hostConn
	nonces map[string]bool
	tries  []time.Time
}

// hostConn is one connection of a host at the relay.
type hostConn struct {
	*websocket.Conn
	connect hoststmt.TerminalHostConnect

	wmu sync.Mutex // one writer at a time

	mu     sync.Mutex
	texts  []map[string]string
	frames map[string][][]byte // by attachment
	over   bool
	code   int
	stall  chan struct{} // while it is set, nothing is read
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	answer, greet := f.answer, f.greet
	f.tries = append(f.tries, time.Now())
	f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testHostKey || r.Header["Origin"] != nil || r.URL.RawQuery != "" ||
		!slices.Equal(websocket.Subprotocols(r), []string{"brig-terminal.v1"}) || r.Header["Sec-Websocket-Extensions"] != nil {
		f.t.Errorf("the relay was asked for %s with %v", r.URL, r.Header)
	}
	if answer != nil && answer(w, r) {
		return
	}
	ws, err := f.up.Upgrade(w, r, nil)
	if err != nil {
		f.t.Errorf("no upgrade: %v", err)
		return
	}
	defer ws.Close()
	c := &hostConn{Conn: ws, frames: map[string][][]byte{}}
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.over = true
	}()
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	kind, b, err := ws.ReadMessage()
	if err != nil {
		return // the agent stopped meanwhile
	}
	var m relayMessage
	if err := json.Unmarshal(b, &m); err != nil || kind != websocket.TextMessage || m.Type != "connect" {
		f.t.Errorf("the first message is %q", b)
		return
	}
	if c.connect, err = hoststmt.CheckTerminalHostConnect(m.Statement, m.Signature, f.pub); err != nil {
		f.t.Errorf("the connect statement: %v", err)
		return
	}
	_ = ws.SetReadDeadline(time.Time{})
	f.mu.Lock()
	if f.nonces[c.connect.Nonce] {
		f.t.Error("a nonce came twice")
	}
	f.nonces[c.connect.Nonce] = true
	f.conns = append(f.conns, c)
	f.mu.Unlock()
	if greet != nil {
		greet(c)
	}
	for {
		c.mu.Lock()
		stall := c.stall
		c.mu.Unlock()
		if stall != nil {
			<-stall
		}
		kind, b, err := ws.ReadMessage()
		c.mu.Lock()
		if err != nil {
			if e, ok := err.(*websocket.CloseError); ok {
				c.code = e.Code
			}
			c.mu.Unlock()
			return
		}
		if kind == websocket.TextMessage {
			var fields map[string]string
			if err := json.Unmarshal(b, &fields); err != nil {
				f.t.Errorf("the host sent %q", b)
			}
			c.texts = append(c.texts, fields)
		} else {
			h, err := termwire.DecodeHeader(b)
			if err != nil {
				f.t.Errorf("the host sent a frame that has no header: %v", err)
			}
			c.frames[h.Attachment.String()] = append(c.frames[h.Attachment.String()], b)
		}
		c.mu.Unlock()
	}
}

func (f *fakeRelay) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeRelay) connected() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.conns)
}

// conn is the nth connection, from 1, once it is there.
func (f *fakeRelay) conn(t *testing.T, n int) *hostConn {
	t.Helper()
	if !waitFor(t, func() bool { return f.connected() >= n }) {
		t.Fatalf("the host has made %d connections, want %d", f.connected(), n)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns[n-1]
}

func (c *hostConn) ended() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.over
}

func (c *hostConn) send(kind int, b []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	// One that fails is of a connection that the host has ended.
	_ = c.WriteMessage(kind, b)
}

func (c *hostConn) text(fields map[string]any) {
	b, _ := json.Marshal(fields)
	c.send(websocket.TextMessage, b)
}

// told is the first text of the type for the attachment, or nil.
func (c *hostConn) told(typ, attachment string) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.texts {
		if m["type"] == typ && m["attachment"] == attachment {
			return m
		}
	}
	return nil
}

// closed waits for the word that the attachment was closed with.
func (c *hostConn) closed(t *testing.T, attachment, want string) {
	t.Helper()
	var m map[string]string
	if !waitFor(t, func() bool { m = c.told("closed", attachment); return m != nil }) {
		t.Fatalf("attachment %s was not closed, want %s", attachment, want)
	}
	if m["reason"] != want || len(m) != 3 {
		t.Errorf("attachment %s was closed with %v, want %s", attachment, m, want)
	}
}

// linkEnv is a managed host whose agent has a screen model, with a relay.
type linkEnv struct {
	*termEnv
	relay *fakeRelay
	pub   *compsig.PublicKey
	// dial takes the place of the one to a supervisor, for served.
	dial func(dir string) (programClient, error)

	smu     sync.Mutex
	screens []*fakeScreen
	big     int
}

func newLinkEnv(t *testing.T) *linkEnv {
	t.Helper()
	return linkEnvOn(t, newTermEnv(t))
}

// linkEnvOn is newLinkEnv for a host that is there already.
func linkEnvOn(t *testing.T, on *termEnv) *linkEnv {
	t.Helper()
	x := &linkEnv{termEnv: on}
	pub, err := compsig.ParsePublicKey(x.reportPub)
	if err != nil {
		t.Fatal(err)
	}
	x.pub = pub
	x.relay = &fakeRelay{t: t, pub: pub, up: websocket.Upgrader{Subprotocols: []string{"brig-terminal.v1"}}, nonces: map[string]bool{}}
	x.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/terminal-relay/host" {
			x.relay.ServeHTTP(w, r)
			return
		}
		x.mr.ServeHTTP(w, r)
	})
	x.mr.room.pollWant = `{"wait_s":25,"capabilities":["sandbox_policy","terminal_v1","terminal_transport_v1"]}`
	x.cfg.HTTPClient = x.srv.Client()
	// What is announced goes by the system: see hostFacts.servesTerminal.
	x.cfg.facts = func() factReaders { return fakeFactReaders("linux", "amd64", "", "") }
	x.cfg.newScreen = func(cols, rows uint16) screen {
		x.smu.Lock()
		defer x.smu.Unlock()
		s := &fakeScreen{cols: cols, rows: rows, big: x.big}
		x.screens = append(x.screens, s)
		return s
	}
	x.cfg.terminalPace = terminalPace{backoffMin: 5 * time.Millisecond, backoffMax: 40 * time.Millisecond, tick: 5 * time.Millisecond,
		replay: 5 * time.Second, redraw: 20 * time.Millisecond}
	x.runs(echoing)
	return x
}

// runAgent runs the agent until stop, which waits for its end and looks that
// nothing of the terminal connections is left.
func (x *linkEnv) runAgent(t *testing.T) (stop func()) {
	t.Helper()
	run, cancel := x.start(t)
	stop = sync.OnceFunc(func() {
		cancel()
		if err := ended(t, run); err != nil {
			t.Error(err)
		}
		noLinksLeft(t)
	})
	t.Cleanup(stop)
	return stop
}

// noLinksLeft fails the test when a goroutine of a terminal connection runs. The
// agent has waited for them, so the only ones that may be seen are those that
// close a connection at the end of a context, which are about to return. The
// limit is far below that of any wait for a relay.
func noLinksLeft(t *testing.T) {
	t.Helper()
	var left []string
	for began := time.Now(); time.Since(began) < 2*time.Second; time.Sleep(5 * time.Millisecond) {
		buf := make([]byte, 4<<20)
		left = strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n")
		left = slices.DeleteFunc(left, func(g string) bool {
			return !strings.Contains(g, "hostagent.(*terminalLink") && !strings.Contains(g, "hostagent.(*terminalRelay)")
		})
		if len(left) == 0 {
			return
		}
	}
	t.Errorf("goroutines are left:\n%s", strings.Join(left, "\n\n"))
}

// launch starts generation n through the agent.
func (x *linkEnv) launch(t *testing.T, n int) {
	t.Helper()
	id := fmt.Sprint("s", n)
	x.deliver(x.startCommand(id, startArgs(n, n)))
	if !waitFor(t, func() bool {
		return slices.ContainsFunc(x.results(), func(r roomResult) bool { return r.id == cid(id) })
	}) {
		t.Fatalf("start %d was not answered\n%s", n, x.out)
	}
	checkConfirmed(t, id, managedPayload(t, x.resultFor(t, cid(id))), int64(n))
}

// up is an agent with the first generation started and its connection there.
func (x *linkEnv) up(t *testing.T) (*hostConn, func()) {
	t.Helper()
	stop := x.runAgent(t)
	x.launch(t, 1)
	return x.relay.conn(t, 1), stop
}

// served is the terminal connection of a commander with no agent around it, whose
// locks and gate the test has, with the first generation started.
func (x *linkEnv) served(t *testing.T, m *managedCommander, log *termAnswers) *hostConn {
	t.Helper()
	cfg := x.cfg.resolved()
	p, ok, why := cfg.gate(x.stateDir).check()
	if !ok {
		t.Fatal(why)
	}
	x.out = &syncBuffer{}
	x.terms.logf = func(f string, a ...any) { fmt.Fprintf(x.out, f+"\n", a...) }
	x.terms.links = cfg.newTerminalLinks(x.terms)
	if x.dial != nil {
		x.terms.links.dial = x.dial
	}
	cfg.terminals = x.terms
	cfg.serveTerminals(p, m, x.terms.logf)
	t.Cleanup(func() {
		x.terms.links.endAll()
		x.terms.links.wait()
		noLinksLeft(t)
	})
	checkConfirmed(t, "the start", answerTo(t, m, log, x.startCommand("s1", startArgs(1, 1))), 1)
	return x.relay.conn(t, 1)
}

// browser is one attachment at a browser. It holds the output to the rules of
// the format as it comes: the counters follow each other, and so do the
// offsets, but for a gap or a snapshot.
type browser struct {
	t      *testing.T
	x      *linkEnv
	conn   *hostConn
	id     string
	client *termwiretest.Client
	fields map[string]any // of its grant

	statement []byte
	keys      termwiretest.Schedule
	wire      termwire.AttachmentID
	counter   uint64
	inputs    uint64

	read int // frames taken from conn
	seen []seenFrame
	gen  uint32
	next uint64
	// text is what its terminal shows since the last snapshot, parts what came
	// of one, and gap is set until the snapshot after one.
	text  []byte
	parts int
	gap   bool
}

type seenFrame struct {
	termwire.Header
	payload termwire.Payload
}

func attachmentID(n int) string { return fmt.Sprintf("9d1c7b52-6a0e-4f3b-8c2d-%012d", n) }

// browser makes attachment n with a grant of the role and the epoch. It sends
// nothing yet.
func (x *linkEnv) browser(t *testing.T, conn *hostConn, n int, role string, epoch uint64) *browser {
	t.Helper()
	b := &browser{t: t, x: x, conn: conn, id: attachmentID(n), client: termwiretest.NewClient(t)}
	now := x.clock.now()
	b.fields = map[string]any{"type": hoststmt.TerminalGrantType, "connector": managedConnector, "sandbox": managedSandbox,
		"session": termSession, "boot_id": testBootID, "attachment": b.id, "role": role, "epoch": epoch, "serial": 1,
		"client_share": b.client.Share(), "issued_at": now.UTC().Format(time.RFC3339), "not_after": now.Add(time.Minute).UTC().Format(time.RFC3339)}
	return b
}

// grant sends the browser's grant, signed.
func (b *browser) grant() {
	b.t.Helper()
	stmt, err := json.Marshal(b.fields)
	if err != nil {
		b.t.Fatal(err)
	}
	b.statement = stmt
	b.conn.text(map[string]any{"type": "grant", "statement": stmt, "signature": b.x.signer.Sign(stmt)})
}

// renew sends the next grant, issued now.
func (b *browser) renew() {
	b.t.Helper()
	first := b.statement
	now := b.x.clock.now()
	b.fields["serial"] = b.fields["serial"].(int) + 1
	b.fields["issued_at"], b.fields["not_after"] = now.UTC().Format(time.RFC3339), now.Add(time.Minute).UTC().Format(time.RFC3339)
	b.grant()
	b.statement = first
}

// attach sends the grant and takes the hello.
func (b *browser) attach() *browser {
	b.t.Helper()
	b.grant()
	return b.greeted()
}

// greeted takes the hello.
func (b *browser) greeted() *browser {
	b.t.Helper()
	var hello map[string]string
	if !waitFor(b.t, func() bool {
		hello = b.conn.told("hello", b.id)
		return hello != nil || b.conn.told("closed", b.id) != nil
	}) || hello == nil {
		b.t.Fatalf("no hello for %s: %v\n%s", b.id, b.conn.told("closed", b.id), b.x.out)
	}
	raw, _ := json.Marshal(hello)
	var m relayMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		b.t.Fatal(err)
	}
	var err error
	if b.keys, err = b.client.Accept(b.statement, m.Statement, m.Signature, b.x.pub, termwiretest.AttachAnswer{
		Session: termSession, BootID: testBootID, Attachment: b.id, Role: b.fields["role"].(string), Epoch: b.epoch()}); err != nil {
		b.t.Fatalf("the hello: %v", err)
	}
	if b.wire, err = termwire.ParseAttachmentID(b.id); err != nil {
		b.t.Fatal(err)
	}
	return b
}

func (b *browser) epoch() uint64 { return b.fields["epoch"].(uint64) }

// seal is the next frame of the browser.
func (b *browser) seal(typ termwire.Type, gen uint32, pos uint64, payload termwire.Payload) []byte {
	b.t.Helper()
	p, err := termwire.EncodePayload(payload)
	if err != nil {
		b.t.Fatal(err)
	}
	f := b.keys.Browser.Seal(termwire.Header{Type: typ, Attachment: b.wire, Generation: gen, Epoch: b.epoch(), Counter: b.counter, Position: pos}, p)
	b.counter++
	return f
}

func (b *browser) send(gen uint32, pos uint64, payload termwire.Payload) {
	b.t.Helper()
	b.conn.send(websocket.BinaryMessage, b.seal(payload.Type(), gen, pos, payload))
}

// resume asks for the output from offset of gen on, or for a new view.
func (b *browser) resume(gen uint32, offset uint64) *browser {
	b.t.Helper()
	b.gen, b.next = gen, offset
	b.send(gen, offset, termwire.Resume{Generation: gen})
	return b
}

func (b *browser) typed(gen uint32, text string) uint64 {
	b.t.Helper()
	b.inputs++
	b.send(gen, b.inputs, termwire.Input{Data: []byte(text)})
	return b.inputs
}

// carried is how many frames came that are more than a sign of life.
func (b *browser) carried() (n int) {
	for _, f := range b.seen {
		if _, alive := f.payload.(termwire.Alive); !alive {
			n++
		}
	}
	return n
}

func (b *browser) ack() { b.send(b.gen, b.next, termwire.Ack{}) }

// look takes the frames that came since, in their order.
func (b *browser) look() {
	b.t.Helper()
	b.conn.mu.Lock()
	frames := b.conn.frames[b.id][b.read:]
	b.conn.mu.Unlock()
	for _, f := range frames {
		h, err := termwire.DecodeHeader(f)
		if err != nil {
			b.t.Fatal(err)
		}
		if h.Counter != uint64(b.read) || h.Epoch != b.epoch() {
			b.t.Fatalf("frame %d has the header %+v", b.read, h)
		}
		b.read++
		plain, err := b.keys.Host.Open(f)
		if err != nil {
			b.t.Fatalf("a frame does not open: %v", err)
		}
		p, err := termwire.DecodePayload(h.Type, plain)
		if err != nil {
			b.t.Fatal(err)
		}
		b.seen = append(b.seen, seenFrame{h, p})
		b.show(h, p)
	}
}

func (b *browser) show(h termwire.Header, p termwire.Payload) {
	b.t.Helper()
	wrong := func(why string) {
		b.t.Errorf("a %s at %d of generation %d %s: %+v", h.Type, h.Position, h.Generation, why, b.where())
	}
	switch p := p.(type) {
	case termwire.Output:
		if b.gap || b.parts != 0 || h.Position != b.next || h.Generation != b.gen {
			wrong("does not follow")
		}
		b.text = append(b.text, p.Data...)
		b.next += uint64(len(p.Data))
	case termwire.Snapshot:
		if int(p.Index) != b.parts || p.Index > 0 && (h.Position != b.next || h.Generation != b.gen) {
			wrong("is out of order")
		}
		if p.Index == 0 {
			b.text = nil
		}
		b.text = append(b.text, p.Data...)
		b.parts++
		if p.Index+1 == p.Count {
			b.parts, b.gap = 0, false
		}
		b.gen, b.next = h.Generation, h.Position
	case termwire.Gap:
		if h.Position != b.next || h.Generation != b.gen || p.Next <= h.Position {
			wrong("does not follow")
		}
		b.gap, b.next = true, p.Next
	case termwire.Exit:
		if h.Position != b.next && h.Generation == b.gen {
			wrong("leaves output out")
		}
	case termwire.Started:
		b.gen, b.next, b.gap, b.text = p.Generation, 0, false, nil
	}
}

func (b *browser) where() string {
	return fmt.Sprintf("generation %d at %d, gap %v, part %d", b.gen, b.next, b.gap, b.parts)
}

// sees waits for text on the browser's terminal, and acknowledges what it drew.
func (b *browser) sees(text string) {
	b.t.Helper()
	if !waitFor(b.t, func() bool { b.look(); return bytes.Contains(b.text, []byte(text)) }) {
		b.t.Fatalf("attachment %s does not see %q, but %q; closed %v\n%s", b.id, text, b.text[max(0, len(b.text)-300):], b.conn.told("closed", b.id), b.x.out)
	}
	b.ack()
}

// got waits for a frame that match takes, and returns it.
func (b *browser) got(what string, match func(seenFrame) bool) seenFrame {
	b.t.Helper()
	i := -1
	if !waitFor(b.t, func() bool { b.look(); i = slices.IndexFunc(b.seen, match); return i >= 0 }) {
		b.t.Fatalf("attachment %s got no %s; closed %v\n%s", b.id, what, b.conn.told("closed", b.id), b.x.out)
	}
	return b.seen[i]
}

// terminate tells the program to terminate until it has exited: the shell of the
// test loses a signal now and then that comes while it runs the trap of another,
// here that of a new size.
func (b *browser) terminate() {
	b.t.Helper()
	if !waitFor(b.t, func() bool {
		b.send(1, 0, termwire.Signal{Signal: termwire.SignalTerminate})
		time.Sleep(50 * time.Millisecond)
		return b.place(termwire.TypeExit) >= 0
	}) {
		b.t.Fatalf("attachment %s got no exit\n%s", b.id, b.x.out)
	}
}

// place is where the first frame of the type came, or -1.
func (b *browser) place(typ termwire.Type) int {
	b.t.Helper()
	b.look()
	return slices.IndexFunc(b.seen, func(f seenFrame) bool { return f.Type == typ })
}

// acked waits for the answer to input number n.
func (b *browser) acked(n uint64) {
	b.t.Helper()
	b.got(fmt.Sprintf("input_ack %d", n), func(f seenFrame) bool { return f.Type == termwire.TypeInputAck && f.Position >= n })
}

// watching reads the output of the program at its supervisor, beside the agent.
func (x *linkEnv) watching(t *testing.T) func() string {
	t.Helper()
	c, err := termsup.Dial(x.terms.path(testBootID))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Send(termsup.Subscribe{}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var all []byte
	go func() {
		for {
			m, err := c.Next()
			if err != nil {
				return
			}
			if o, ok := m.(termsup.Output); ok {
				mu.Lock()
				all = append(all, o.Data...)
				mu.Unlock()
			}
		}
	}()
	return func() string { mu.Lock(); defer mu.Unlock(); return string(all) }
}

// beside types text into the program at its supervisor, beside the agent.
func (x *linkEnv) beside(t *testing.T, text string) {
	t.Helper()
	c, err := termsup.Dial(x.terms.path(testBootID))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Send(termsup.Input{Data: []byte(text)}); err != nil {
		t.Fatal(err)
	}
}

// detach ends the attachment as the relay does when its browser is gone, and
// returns once the agent knows.
func (b *browser) detach() {
	b.t.Helper()
	b.conn.text(map[string]any{"type": "detach", "attachment": b.id})
	if !waitFor(b.t, func() bool { return b.x.logged("terminal attachment " + b.id + " of " + managedSandbox + " is over") }) {
		b.t.Fatalf("attachment %s is not over\n%s", b.id, b.x.out)
	}
}
