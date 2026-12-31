// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"slices"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

const (
	// maxAttachments bounds the open attachments of a session.
	maxAttachments = 8
	// viewWindow is how much output may be on its way to a viewer that has not
	// said that it drew it.
	viewWindow = 1 << 20
	// viewPart is the most output in one frame. It is less than a frame holds,
	// so that a slow relay does not keep the other attachments waiting long.
	viewPart = 32 << 10
	// endedFor is how long the id of an ended attachment is remembered. It is
	// longer than a grant can live by any clock that termwire accepts.
	endedFor = 5 * time.Minute
	// maxEarlyRenewals bounds the renewals of an attachment that wait for it to
	// open, or for the managed gate. One comes every 20 seconds, and a grant ends
	// after 60.
	maxEarlyRenewals = 4
)

// The words of a closed that no package below has.
const (
	wordSuperseded   = "superseded"
	wordTooMany      = "too_many_attachments"
	wordUnavailable  = "unavailable"
	wordBrokenStream = "broken_stream"
)

// attachments are the browsers of a session. The mu of the link guards them.
type attachments struct {
	// epoch and writer are of the last write grant that was accepted. The disk
	// has them first.
	epoch  uint64
	writer string
	// views are the open attachments, the next one to get output first.
	views []*terminalView
	// pending are the attachments whose hello is being made, and ended when
	// each earlier one ended. An id in both ended while its hello was made.
	pending map[string]bool
	ended   map[string]time.Time
	// early are the renewals that came before they could be judged, by
	// attachment and in their order.
	early map[string][]hoststmt.TerminalGrant
	// sock is the connection to the relay, or nil. An attachment ends with the
	// one it came on.
	sock *relaySocket
}

// terminalView is one open attachment.
type terminalView struct {
	id    string
	wire  termwire.AttachmentID
	grant hoststmt.TerminalGrant // the last one accepted

	// opener and rules are of the goroutine that reads the relay, and sealer of
	// the one that writes to it.
	opener *termwire.Opener
	rules  *termwire.Rules
	sealer *termwire.Sealer

	// The mu of the link guards the rest.

	over bool

	// inputAck is the number of an input to say was applied, or 0. The number of
	// a later one stands for those before it.
	inputAck    uint64
	inputAckGen uint32
	busy        int // diff requests to refuse, as another diff is under way
	aliveAt     time.Time

	waiting int // the cost of its input on the queue

	// resume is where the browser asked to go on from, until the answer to that
	// is chosen. resumed is set from the first frame on.
	resumed bool
	resume  *viewPlace
	// gen and pos are where the next output is taken from.
	gen uint32
	pos uint64
	// snapshot is what is left to send of one, of parts parts. It stands for the
	// output up to pos.
	snapshot [][]byte
	parts    int
	exitTold bool
	unackd   []viewSpan
	// placed is set once pos is a place that v was given. From then on the
	// terminal of a writer gets the output as it comes, and so answers what the
	// program asks of a terminal.
	placed bool
}

type viewPlace struct {
	gen    uint32
	offset uint64
}

// viewSpan is output that was sent and not acknowledged, or a snapshot, which
// spans nothing.
type viewSpan struct {
	gen      uint32
	from, to uint64
	snapshot bool
}

// viewFrame is a frame to seal.
type viewFrame struct {
	v       *terminalView
	gen     uint32
	pos     uint64
	payload termwire.Payload
}

func (v *terminalView) writes() bool { return v.grant.Role == hoststmt.TerminalRoleWrite }

func (l *terminalLink) viewLocked(id string) *terminalView {
	if i := slices.IndexFunc(l.views, func(v *terminalView) bool { return v.id == id }); i >= 0 {
		return l.views[i]
	}
	return nil
}

// grant takes a grant that the relay handed on. One that does not verify names
// no attachment, so nothing is answered.
func (l *terminalLink) grant(s *relaySocket, statement, signature []byte) {
	g, err := hoststmt.CheckTerminalGrant(statement, signature, l.host.pub)
	if err != nil {
		l.logf("refused a terminal grant for %s: %s", l.sandbox, refusalWord(err))
		return
	}
	now, open := l.links.now(), l.host.open()
	l.mu.Lock()
	defer l.mu.Unlock()
	state := l.state(l.epoch, l.writer)
	if v := l.viewLocked(g.Attachment); v != nil {
		if !l.keepRenewalLocked(g) {
			err = termwire.ErrBadRenewal
		} else if open {
			err = l.renewLocked(v)
		}
		if err != nil {
			l.endViewLocked(v, refusalWord(err))
		}
		return
	}
	_, ended := l.ended[g.Attachment]
	if l.pending[g.Attachment] && !ended && g.Serial > 1 {
		// Its attachment can wait long for the lock of the sandbox, and is there
		// to be renewed only after that.
		if !l.keepRenewalLocked(g) {
			l.refuseLocked(s, g.Attachment, termwire.ErrBadRenewal.Reason)
		}
		return
	}
	err = termwire.CheckFirstGrant(g, state, now)
	taken := len(l.views) + len(l.pending)
	if g.Role == hoststmt.TerminalRoleWrite && slices.ContainsFunc(l.views, (*terminalView).writes) {
		taken-- // it makes room for this one
	}
	switch {
	case err != nil:
		l.refuseLocked(s, g.Attachment, refusalWord(err))
	case ended, l.pending[g.Attachment]:
		l.refuseLocked(s, g.Attachment, termwire.ErrBadRenewal.Reason)
	case !open:
		// Its browser comes again with another grant.
		l.refuseLocked(s, g.Attachment, wordUnavailable)
	case taken >= maxAttachments:
		l.refuseLocked(s, g.Attachment, wordTooMany)
	default:
		l.pending[g.Attachment] = true
		gen := l.cur.n
		// The record waits for the lock of the sandbox and the signature for a
		// TPM, and neither may hold up the other attachments.
		l.wg.Go(func() { l.attach(s, statement, g, gen) })
	}
}

// keepRenewalLocked keeps g until it can be judged. It is false when too many
// wait already.
func (l *terminalLink) keepRenewalLocked(g hoststmt.TerminalGrant) bool {
	if len(l.early[g.Attachment]) >= maxEarlyRenewals {
		return false
	}
	l.early[g.Attachment] = append(l.early[g.Attachment], g)
	return true
}

// renewLocked judges the renewals that were kept for v.
func (l *terminalLink) renewLocked(v *terminalView) error {
	kept := l.early[v.id]
	delete(l.early, v.id)
	for _, g := range kept {
		if err := termwire.CheckRenewal(g, v.grant, l.state(l.epoch, l.writer), l.links.now()); err != nil {
			return err
		}
		v.grant = g
	}
	return nil
}

// refuseLocked answers a grant that opens nothing, and keeps its id from ever
// opening anything.
func (l *terminalLink) refuseLocked(s *relaySocket, id, word string) {
	l.logf("refused terminal attachment %s of %s: %s", id, l.sandbox, word)
	l.ended[id] = l.links.now()
	l.sayLocked(s, relayMessage{Type: relayClosed, Attachment: id, Reason: word})
}

// attach answers the first grant of an attachment and opens it. A write grant
// is in the record of the sandbox before the hello is made, so that no later
// agent takes one of a lower epoch.
func (l *terminalLink) attach(s *relaySocket, statement []byte, g hoststmt.TerminalGrant, gen uint32) {
	v, hello, err := l.answer(statement, g, gen)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pending, g.Attachment)
	defer delete(l.early, g.Attachment)
	_, ended := l.ended[g.Attachment]
	switch word := refusalWord(err); {
	case ended || l.sock != s || l.ctx.Err() != nil:
		l.ended[g.Attachment] = l.links.now()
		return
	case err != nil && word == "":
		l.logf("could not answer terminal attachment %s of %s: %s", g.Attachment, l.sandbox, cleanReason(err))
		l.refuseLocked(s, g.Attachment, wordUnavailable)
		return
	case err != nil:
		l.refuseLocked(s, g.Attachment, word)
		return
	case v.writes() && g.Epoch < l.epoch:
		// A later writer was quicker.
		l.refuseLocked(s, g.Attachment, termwire.ErrStaleEpoch.Reason)
		return
	}
	// Before it takes the place of another writer.
	if err := l.renewLocked(v); err != nil {
		l.refuseLocked(s, g.Attachment, refusalWord(err))
		return
	}
	if !l.host.open() {
		// It closed while the signature was made.
		l.refuseLocked(s, g.Attachment, wordUnavailable)
		return
	}
	if v.writes() {
		for _, other := range slices.Clone(l.views) {
			if other.writes() {
				l.endViewLocked(other, wordSuperseded)
			}
		}
		l.epoch, l.writer = g.Epoch, g.Attachment
	}
	l.views = append(l.views, v)
	l.logf("opened terminal attachment %s of %s to %s", v.id, l.sandbox, g.Role)
	l.sayLocked(s, hello)
}

var errGateClosed = errors.New("the managed lease no longer allows it")

// answer records a write grant and makes the hello and the keys. A refusal of
// it is one of termwire.
func (l *terminalLink) answer(statement []byte, g hoststmt.TerminalGrant, gen uint32) (*terminalView, relayMessage, error) {
	if g.Role == hoststmt.TerminalRoleWrite {
		err := l.host.change(l.sandbox, l.boot, func(t *terminalRecord) error {
			// Judged again: the wait for the lock can outlast the grant, and
			// another one may have come first.
			if err := termwire.CheckFirstGrant(g, l.state(t.Epoch, t.Writer), l.links.now()); err != nil {
				return err
			}
			if !l.host.open() {
				return errGateClosed
			}
			t.Epoch, t.Writer = g.Epoch, g.Attachment
			return nil
		})
		if err != nil {
			return nil, relayMessage{}, err
		}
	}
	a, err := termwire.AnswerGrant(statement, g, gen, l.host.signer)
	if err != nil {
		return nil, relayMessage{}, err
	}
	v := &terminalView{id: g.Attachment, grant: g, rules: termwire.NewRules(g), gen: gen, aliveAt: time.Now()}
	if v.wire, err = termwire.ParseAttachmentID(g.Attachment); err != nil {
		return nil, relayMessage{}, err
	}
	if v.opener, err = termwire.NewOpener(a.Keys.Browser); err != nil {
		return nil, relayMessage{}, err
	}
	if v.sealer, err = termwire.NewSealer(a.Keys.Host); err != nil {
		return nil, relayMessage{}, err
	}
	return v, relayMessage{Type: relayHello, Attachment: g.Attachment, Statement: a.Hello, Signature: a.Signature}, nil
}

// endViewLocked ends v, and tells the relay the word unless that is empty. What
// v typed and the program did not get is dropped.
func (l *terminalLink) endViewLocked(v *terminalView, word string) {
	if v.over {
		return
	}
	v.over = true
	l.ended[v.id] = l.links.now()
	l.views = slices.DeleteFunc(l.views, func(o *terminalView) bool { return o == v })
	l.queue = slices.DeleteFunc(l.queue, func(it inputItem) bool { return it.v == v })
	delete(l.early, v.id)
	if v.writes() {
		l.answerUnsentLocked()
	}
	if v.writes() && len(l.signals) > 0 && !l.host.open() {
		// They would reach the program when the gate opens, maybe much later.
		l.signals = nil
	}
	l.dropDiffLocked(v)
	if word == "" {
		l.logf("terminal attachment %s of %s is over", v.id, l.sandbox)
		return
	}
	l.logf("ended terminal attachment %s of %s: %s", v.id, l.sandbox, word)
	l.sayLocked(l.sock, relayMessage{Type: relayClosed, Attachment: v.id, Reason: word})
}

// detach ends the attachment id, whose browser is gone.
func (l *terminalLink) detach(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.viewLocked(id); v != nil {
		l.endViewLocked(v, "")
	} else if l.pending[id] {
		l.ended[id] = l.links.now()
	}
}

// detachAllLocked ends the attachments of a connection to the relay that is
// gone. Their browsers get new ones with the next.
func (l *terminalLink) detachAllLocked() {
	for _, v := range slices.Clone(l.views) {
		l.endViewLocked(v, "")
	}
	for id := range l.pending {
		l.ended[id] = l.links.now()
	}
}

// lapsed reports whether the last grant of v has ended.
func (v *terminalView) lapsed(now time.Time) bool {
	return now.After(v.grant.NotAfter.Add(termwire.GrantLateness))
}

// expireViewLocked ends v if its last grant is over at now. open says whether the
// managed gate is open, and then the renewals that waited for it are judged
// first. While it is closed the host takes no renewal, which is not the
// browser's fault: it is told that it may attach again.
func (l *terminalLink) expireViewLocked(v *terminalView, now time.Time, open bool) {
	word := wordUnavailable
	if open {
		if err := l.renewLocked(v); err != nil {
			l.endViewLocked(v, refusalWord(err))
			return
		}
		word = termwire.ErrGrantExpired.Reason
	}
	if v.lapsed(now) {
		l.endViewLocked(v, word)
	}
}

// expireLocked ends what is over at now.
func (l *terminalLink) expireLocked(now time.Time, open bool) {
	for _, v := range slices.Clone(l.views) {
		l.expireViewLocked(v, now, open)
	}
	for id, at := range l.ended {
		if now.Sub(at) > endedFor && !l.pending[id] {
			delete(l.ended, id)
		}
	}
	// A sign of life that is due goes out with the next wake up.
	l.wakeWriterLocked()
}

// frame takes one frame of a browser. A frame of an attachment that is not open
// is dropped: it was on its way when that ended.
func (l *terminalLink) frame(message []byte) {
	if len(message) < termwire.HeaderSize {
		return
	}
	id := termwire.AttachmentID(message[4:20])
	open := l.host.open()
	l.mu.Lock()
	i := slices.IndexFunc(l.views, func(v *terminalView) bool { return v.wire == id })
	if i < 0 {
		l.mu.Unlock()
		return
	}
	v := l.views[i]
	l.expireViewLocked(v, l.links.now(), open)
	l.mu.Unlock()

	f, err := v.opener.Open(message)
	if err == nil {
		err = v.rules.Check(f)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// A new writer may have come meanwhile.
	if v.over {
		return
	}
	if err != nil {
		l.endViewLocked(v, refusalWord(err))
		return
	}
	// Keys typed for one program must not reach the next.
	runs := f.Header.Generation == l.cur.n && l.cur.exit == nil
	switch p := f.Payload.(type) {
	case termwire.Resume:
		v.resumed, v.resume = true, &viewPlace{gen: p.Generation, offset: f.Header.Position}
	case termwire.Ack:
		v.drawn(f.Header.Generation, f.Header.Position)
		if v.writes() && v.gen == l.cur.n && f.Header.Generation == v.gen && f.Header.Position <= v.pos {
			l.cur.answered = max(l.cur.answered, f.Header.Position)
		}
	case termwire.DiffRequest:
		l.requestDiffLocked(v)
	case termwire.Input:
		if runs {
			l.queueInputLocked(inputItem{v: v, start: l.cur.start, gen: l.cur.n, number: f.Header.Position, data: p.Data})
		}
	case termwire.Resize:
		if runs {
			l.cur.cols, l.cur.rows = p.Cols, p.Rows
			l.cur.screen.Resize(p.Cols, p.Rows)
			l.sized, l.unsaved = true, true
			l.controlW.ping()
		}
	case termwire.Signal:
		if runs {
			l.signalLocked(v, p.Signal)
		}
	}
	l.wakeWriterLocked()
}

// signalLocked passes a signal on. An interrupt goes with the input, in its
// place behind what was typed before it: see termsup. The others go around it.
func (l *terminalLink) signalLocked(v *terminalView, signal uint8) {
	sig := termsup.Terminate
	switch signal {
	case termwire.SignalInterrupt:
		l.queueInputLocked(inputItem{v: v, start: l.cur.start, gen: l.cur.n, interrupt: true})
		return
	case termwire.SignalHangUp:
		sig = termsup.HangUp
	}
	if !slices.Contains(l.signals, sig) {
		l.signals = append(l.signals, sig)
		l.controlW.ping()
	}
}

// drawn frees what the browser says that it drew: the output of gen before
// offset, and all that was sent before that.
func (v *terminalView) drawn(gen uint32, offset uint64) {
	if gen > v.gen || gen == v.gen && offset > v.pos {
		return // it was not sent
	}
	for len(v.unackd) > 0 {
		s := &v.unackd[0]
		if s.gen > gen || s.gen == gen && s.from > offset {
			return
		}
		if s.gen == gen && s.to > offset {
			s.from = offset
			return
		}
		v.unackd = v.unackd[1:]
	}
}

// room is how much more output v may be sent.
func (v *terminalView) room() uint64 {
	var sent uint64
	for _, s := range v.unackd {
		sent += s.to - s.from
	}
	return viewWindow - min(viewWindow, sent)
}

// sentTo notes that v was sent the output up to end.
func (v *terminalView) sentTo(end uint64) {
	if n := len(v.unackd); n > 0 && !v.unackd[n-1].snapshot && v.unackd[n-1].gen == v.gen && v.unackd[n-1].to == v.pos {
		v.unackd[n-1].to = end
	} else {
		v.unackd = append(v.unackd, viewSpan{gen: v.gen, from: v.pos, to: end})
	}
	v.pos = end
}

// nextFrameLocked is the next frame of any attachment, or false when none has
// one to send now. What answers a browser goes before output, and the output
// of the attachments takes turns. The parts of a diff take turns with all output,
// so a diff holds up none for longer than one part takes.
//
// While the managed gate is not open there are signs of life alone: without them
// a browser would take the host for gone before its last grant ends.
func (l *terminalLink) nextFrameLocked(open bool) (viewFrame, bool) {
	if !open {
		for _, v := range l.views {
			if f, ok := l.nextAliveLocked(v); ok {
				return f, true
			}
		}
		return viewFrame{}, false
	}
	for _, v := range l.views {
		if f, ok := l.nextAnswerLocked(v); ok {
			return f, true
		}
	}
	if l.diffTurn {
		if f, ok := l.nextDiffLocked(); ok {
			l.diffTurn = false
			return f, true
		}
	}
	for range l.views {
		v := l.views[0]
		l.views = append(l.views[1:], v)
		if f, ok := l.nextOutputLocked(v); ok {
			l.diffTurn = true
			return f, true
		}
	}
	return l.nextDiffLocked()
}

func (l *terminalLink) nextAnswerLocked(v *terminalView) (viewFrame, bool) {
	switch {
	case v.inputAck != 0:
		f := viewFrame{v, v.inputAckGen, v.inputAck, termwire.InputAck{}}
		v.inputAck = 0
		return f, true
	case v.busy > 0:
		v.busy--
		return viewFrame{v, v.gen, 0, termwire.DiffFailed{Reason: termwire.DiffBusy}}, true
	}
	return l.nextAliveLocked(v)
}

// nextAliveLocked is the sign of life of v, once one is due.
func (l *terminalLink) nextAliveLocked(v *terminalView) (viewFrame, bool) {
	now := time.Now()
	if now.Sub(v.aliveAt) < l.pace.alive {
		return viewFrame{}, false
	}
	v.aliveAt = now
	// Of the program that the browser knows of.
	end := v.pos
	switch v.gen {
	case l.cur.n:
		end = l.cur.ring.end
	case l.prev.n:
		end = l.prev.end
	}
	return viewFrame{v, v.gen, end, termwire.Alive{HostTime: uint64(l.links.now().Unix())}}, true
}

// nextOutputLocked is the next frame of the output as v is to see it: the
// output itself while v keeps up, and otherwise a gap and a snapshot in its
// place. It never holds up the reader of the output: a viewer that falls out of
// the ring has lost its place there. So has a writer before output whose
// questions have their answer.
func (l *terminalLink) nextOutputLocked(v *terminalView) (viewFrame, bool) {
	if !v.resumed || l.cur.replaying {
		return viewFrame{}, false
	}
	ring := &l.cur.ring
	if len(v.snapshot) > 0 {
		f := viewFrame{v, v.gen, v.pos, termwire.Snapshot{Index: uint16(v.parts - len(v.snapshot)), Count: uint16(v.parts), Data: v.snapshot[0]}}
		v.snapshot = v.snapshot[1:]
		return f, true
	}
	if v.gen != l.cur.n {
		return l.nextGenerationLocked(v), true
	}
	if r := v.resume; r != nil {
		v.resume, v.placed = nil, true
		if r.gen != v.gen || r.offset > ring.end {
			l.snapshotLocked(v)
			return l.nextOutputLocked(v)
		}
		// Also one that it cannot go on from: it gets its gap below.
		v.pos = r.offset
	}
	if v.pos < ring.first() || v.writes() && v.pos < l.cur.answered {
		// A second snapshot for a browser that has not drawn the first would
		// only fall behind too.
		if slices.ContainsFunc(v.unackd, func(s viewSpan) bool { return s.snapshot && s.gen == v.gen }) {
			return viewFrame{}, false
		}
		f := viewFrame{v, v.gen, v.pos, termwire.Gap{Next: ring.end}}
		l.snapshotLocked(v)
		return f, true
	}
	if v.pos < ring.end {
		n := min(v.room(), viewPart)
		if v.writes() {
			// Cut in two, a piece with a question would leave open whether the
			// writer was asked it.
			for _, a := range l.cur.left {
				if end := v.pos + n; a.from >= v.pos && a.from < end && end < a.to {
					n = a.from - v.pos
				}
			}
		}
		if n == 0 {
			return viewFrame{}, false
		}
		data := ring.read(v.pos, int(n))
		f := viewFrame{v, v.gen, v.pos, termwire.Output{Data: data}}
		v.sentTo(v.pos + uint64(len(data)))
		if v.writes() {
			l.cur.left = slices.DeleteFunc(l.cur.left, func(a leftAnswer) bool { return a.to <= v.pos })
		}
		return f, true
	}
	if l.cur.exit != nil && !v.exitTold {
		v.exitTold = true
		return viewFrame{v, v.gen, v.pos, *l.cur.exit}, true
	}
	return viewFrame{}, false
}

// nextGenerationLocked takes v one step on to the program that runs, from an
// earlier one. The output of that is held no more, so a viewer that missed the
// end of it is told so.
func (l *terminalLink) nextGenerationLocked(v *terminalView) viewFrame {
	if v.gen == l.prev.n && v.placed && !v.exitTold {
		if v.pos < l.prev.end {
			f := viewFrame{v, v.gen, v.pos, termwire.Gap{Next: l.prev.end}}
			v.pos = l.prev.end
			return f
		}
		v.exitTold = true
		return viewFrame{v, v.gen, v.pos, l.prev.exit}
	}
	v.gen, v.pos, v.exitTold = l.cur.n, 0, false
	return viewFrame{v, v.gen, 0, termwire.Started{Generation: v.gen}}
}

// snapshotLocked has v go on from the screen as it is now.
func (l *terminalLink) snapshotLocked(v *terminalView) {
	if v.writes() {
		l.answerUnsentLocked()
	}
	b := l.cur.screen.Snapshot()
	v.snapshot = nil
	// An empty one is one part too.
	for {
		n := min(len(b), viewPart)
		v.snapshot = append(v.snapshot, b[:n])
		if b = b[n:]; len(b) == 0 {
			break
		}
	}
	v.parts = len(v.snapshot)
	v.pos = l.cur.ring.end
	v.unackd = append(v.unackd, viewSpan{gen: v.gen, from: v.pos, to: v.pos, snapshot: true})
}
