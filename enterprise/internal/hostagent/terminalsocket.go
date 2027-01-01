// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"regexp"
	"slices"
	"time"

	"github.com/gorilla/websocket"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

// The types of a text message between a host and the relay.
const (
	relayConnect = "connect" // host to relay, the first message
	relayGrant   = "grant"   // relay to host
	relayHello   = "hello"   // host to relay
	relayDetach  = "detach"  // relay to host
	relayClosed  = "closed"  // both ways
	relayDrain   = "drain"   // relay to host
)

const (
	// maxRelayTexts bounds the text messages that wait for a relay that does not
	// read. Past it the connection is given up: a closed must not be lost.
	maxRelayTexts = 64
	// farewell is how long a connection that this host ends may take to say so.
	farewell = 200 * time.Millisecond
)

// relayMessage is a text message to the relay. The bytes are encoded as
// standard base64.
type relayMessage struct {
	Type       string `json:"type"`
	Attachment string `json:"attachment,omitempty"`
	Statement  []byte `json:"statement,omitempty"`
	Signature  []byte `json:"signature,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// relayKeys are the keys that a message of the relay has beside its type, all
// of them and no other.
var relayKeys = map[string][]string{
	relayGrant:  {"signature", "statement"},
	relayDetach: {"attachment"},
	relayClosed: {"attachment", "reason"},
	relayDrain:  {},
}

var errRelayMessage = errors.New("the relay sent a message that is not of the protocol")

// parseRelayMessage reads a text message of the relay: one object with a known
// type, exactly the keys of it, each once and a string, and nothing after. The
// strings are not judged.
func parseRelayMessage(b []byte) (typ string, fields map[string]string, err error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return "", nil, errRelayMessage
	}
	fields = map[string]string{}
	for d.More() {
		k, err1 := d.Token()
		v, err2 := d.Token()
		key, ok1 := k.(string)
		value, ok2 := v.(string)
		if _, seen := fields[key]; err1 != nil || err2 != nil || !ok1 || !ok2 || seen {
			return "", nil, errRelayMessage
		}
		fields[key] = value
	}
	if _, err := d.Token(); err != nil {
		return "", nil, errRelayMessage
	}
	if _, err := d.Token(); err != io.EOF {
		return "", nil, errRelayMessage
	}
	typ = fields["type"]
	want, known := relayKeys[typ]
	_, typed := fields["type"]
	delete(fields, "type")
	if !known || !typed || len(fields) != len(want) {
		return "", nil, errRelayMessage
	}
	for _, k := range want {
		if _, ok := fields[k]; !ok {
			return "", nil, errRelayMessage
		}
	}
	return typ, fields, nil
}

// relayWord is a reason of the relay as a log line may hold it.
func relayWord(reason string) string {
	if relayWordPattern.MatchString(reason) {
		return reason
	}
	return "a reason that is no word"
}

var relayWordPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// relaySocket is one connection to the relay that is up.
type relaySocket struct {
	*relayConn
	// texts wait to be sent. The mu of the link guards them.
	texts []relayMessage
	wake  wakeup
	// failed is closed by the first failure of a write.
	failed chan struct{}
}

// drop ends the connection at once, also while something reads or writes it.
func (s *relaySocket) drop() { s.raw.Close() }

// sayLocked queues a text message on s, ahead of all output.
func (l *terminalLink) sayLocked(s *relaySocket, m relayMessage) {
	if s == nil {
		return
	}
	if len(s.texts) >= maxRelayTexts {
		s.drop()
		return
	}
	s.texts = append(s.texts, m)
	s.wake.ping()
}

// wakeWriterLocked has the goroutine that writes to the relay look for frames.
func (l *terminalLink) wakeWriterLocked() {
	if l.sock != nil {
		l.sock.wake.ping()
	}
}

// socketEnd is why a connection to the relay ended.
type socketEnd struct {
	// why is a fixed text with reason words and numbers of this program in it.
	why string
	// told is set when the relay said why before it closed.
	told bool
	// code is that of the relay's close message, or 0.
	code int
}

// connect keeps a connection to the relay until the session is over. Neither
// the program nor its supervisor depends on it.
func (l *terminalLink) connect() {
	delay := l.pace.backoffMin
	said := ""
	for {
		began := time.Now()
		end := l.serveRelay()
		if l.ctx.Err() != nil {
			return
		}
		up := time.Since(began) >= l.pace.stable
		var wait time.Duration
		wait, delay = l.pace.reconnect(delay, up, end)
		// A relay that is down for a day is one line.
		if up || end.why != said {
			said = end.why
			l.logf("no terminal connection for %s: %s; connecting again", l.sandbox, end.why)
		}
		if !sleepCtx(l.ctx, wait) {
			return
		}
	}
}

// reconnect is the wait after a connection that ended so, and the delay to pass
// for the one after it. up says that it was there for stable.
func (p terminalPace) reconnect(delay time.Duration, up bool, end socketEnd) (wait, next time.Duration) {
	if end.code == websocket.CloseNormalClosure && !end.told {
		// A newer connection has the session, maybe of another agent. Coming
		// back at once would take it away again.
		return p.backoffMax, delay
	}
	if up && end.code != websocket.CloseTryAgainLater {
		// Before the wait is drawn: what came before this connection does not
		// hold up the one after it.
		delay = p.backoffMin
	}
	wait = max(p.backoffMin, delay/2)
	wait += rand.N(max(delay-wait, 0) + 1)
	return wait, min(2*delay, p.backoffMax)
}

// serveRelay is one connection to the relay, from the dial to its end.
func (l *terminalLink) serveRelay() socketEnd {
	// Before the dial, as the relay waits for it and a TPM is slow.
	statement, signature, err := l.host.relay.connectStatement(l.host.connector, l.session, l.boot, l.links.now(), l.host.signer)
	if err != nil {
		return socketEnd{why: "the connect statement could not be signed"}
	}
	conn, err := l.host.relay.dial(l.ctx)
	if err != nil {
		return socketEnd{why: err.Error()}
	}
	s := &relaySocket{relayConn: conn, wake: newWakeup(), failed: make(chan struct{})}
	s.texts = []relayMessage{{Type: relayConnect, Statement: statement, Signature: signature}}
	parted := make(chan struct{})
	part := context.AfterFunc(l.ctx, func() {
		defer close(parted)
		code := websocket.CloseGoingAway
		if context.Cause(l.ctx) == errBootOver {
			code = websocket.CloseNormalClosure
		}
		// The relay may hang, and this must not.
		_ = s.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(farewell))
		s.drop()
	})
	l.mu.Lock()
	l.sock = s
	l.mu.Unlock()
	ctx, cancel := context.WithCancel(l.ctx)
	written := make(chan struct{})
	go func() {
		defer close(written)
		l.writeRelay(ctx, s)
	}()

	end := l.readRelay(s)

	l.mu.Lock()
	l.detachAllLocked()
	l.sock = nil
	l.mu.Unlock()
	cancel()
	if part() {
		s.drop()
	} else {
		<-parted
	}
	<-written
	return end
}

// readRelay takes what the relay sends until the connection ends or is to end.
func (l *terminalLink) readRelay(s *relaySocket) socketEnd {
	s.SetReadLimit(termwire.MaxFrameSize)
	alive := func() { _ = s.SetReadDeadline(time.Now().Add(l.pace.silence)) }
	alive()
	s.SetPingHandler(func(data string) error {
		alive()
		// A pong may go beside a frame. When it does not get through, the next
		// write or read finds out.
		_ = s.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(l.pace.write))
		return nil
	})
	s.SetPongHandler(func(string) error { alive(); return nil })
	for {
		kind, b, err := s.ReadMessage()
		if err != nil {
			return l.readFailure(s, err)
		}
		alive()
		if kind == websocket.BinaryMessage {
			l.frame(b)
			continue
		}
		typ, fields, err := parseRelayMessage(b)
		if err != nil {
			return socketEnd{why: err.Error()}
		}
		switch typ {
		case relayGrant:
			statement, err1 := base64.StdEncoding.Strict().DecodeString(fields["statement"])
			signature, err2 := base64.StdEncoding.Strict().DecodeString(fields["signature"])
			if err1 != nil || err2 != nil {
				l.logf("refused a terminal grant for %s: %s", l.sandbox, hoststmt.ErrTerminalMalformed.Reason)
				continue
			}
			l.grant(s, statement, signature)
		case relayDetach:
			l.detach(fields["attachment"])
		case relayClosed:
			if fields["attachment"] == "" {
				return socketEnd{why: "the relay refused the connection: " + relayWord(fields["reason"]), told: true}
			}
			l.detach(fields["attachment"])
		case relayDrain:
			return socketEnd{why: "the relay asked for another connection", told: true}
		}
	}
}

// readFailure words the end of a connection. The error of a read can hold what
// the relay wrote in its close message, so none is logged.
func (l *terminalLink) readFailure(s *relaySocket, err error) socketEnd {
	var closed *websocket.CloseError
	var timeout net.Error
	switch {
	case errors.As(err, &closed) && closed.Code != websocket.CloseAbnormalClosure:
		return socketEnd{why: fmt.Sprintf("the relay closed it with code %d", closed.Code), code: closed.Code}
	case errors.Is(err, websocket.ErrReadLimit):
		return socketEnd{why: "the relay sent a message that is too large"}
	case errors.As(err, &timeout) && timeout.Timeout():
		return socketEnd{why: "the relay is silent"}
	}
	select {
	case <-s.failed:
		return socketEnd{why: "the relay does not take what is sent to it"}
	default:
	}
	return socketEnd{why: "the connection broke"}
}

// writeRelay is the one goroutine that writes messages to s, and so the only
// one that seals for the attachments of s. It picks and seals each frame just
// before it writes it. So no sealed frame ever waits or is dropped, and the
// frames of an attachment leave in the order of their counters.
func (l *terminalLink) writeRelay(ctx context.Context, s *relaySocket) {
	for {
		var text *relayMessage
		var f viewFrame
		var ok bool
		open := l.host.open()
		l.mu.Lock()
		if len(s.texts) > 0 {
			text, ok = &s.texts[0], true
			s.texts = slices.Clone(s.texts[1:])
		} else if open {
			f, ok = l.nextFrameLocked()
		}
		l.mu.Unlock()
		if !ok {
			if !s.wake.wait(ctx) {
				return
			}
			continue
		}
		var b []byte
		var err error
		kind := websocket.TextMessage
		if text != nil {
			b, err = json.Marshal(text)
		} else {
			kind = websocket.BinaryMessage
			b, err = f.v.sealer.Seal(f.gen, f.pos, f.payload)
		}
		if err != nil {
			// The screen model gave a part that no frame can hold, or the
			// counter is used up. The browser would miss it.
			l.mu.Lock()
			if f.v != nil {
				l.endViewLocked(f.v, wordBrokenStream)
			}
			l.mu.Unlock()
			continue
		}
		_ = s.SetWriteDeadline(time.Now().Add(l.pace.write))
		if s.WriteMessage(kind, b) != nil {
			close(s.failed)
			s.drop()
			return
		}
	}
}
