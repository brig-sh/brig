// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

const (
	// maxWaitingInput bounds the input of one attachment that waits for a
	// program that does not read. Each piece counts inputCost more than it
	// holds, so that many small ones are bounded too.
	maxWaitingInput = 1 << 20
	inputCost       = 64
	// maxWaitingAnswers bounds the answers of the screen model that wait.
	maxWaitingAnswers = 64 << 10
	// maxLeftAnswers bounds the answers that are left to the terminal of a
	// writer, each for a piece of output.
	maxLeftAnswers = 1024
	// questionPiece is the output that is looked at for questions at a time. A
	// writer is sent a piece with a question whole or not at all, so it is well
	// below viewPart.
	questionPiece = 1 << 10
	// programRetry is the wait before a supervisor that did not answer is asked
	// again.
	programRetry = 50 * time.Millisecond
	// fullOutput is the data of a full termsup.Output. A supervisor sends a
	// smaller one only when nothing more is held.
	fullOutput = termsup.MaxMessage - 1 - 8
)

// terminalLink is the terminal session of one boot as this agent serves it: the
// programs of its generations, one after the other, the screen and the output
// that the viewers share, and the connection to the relay.
//
// Its goroutines are follow, which reads the output of the program at all
// times, control and input, which write to it, connect, which has the relay, and
// tick. input has a connection to the supervisor of its own: a program that does
// not read blocks everything behind the input on the same connection, and a
// resize or a signal must not be behind it. All of them share mu, which none
// holds while it waits for anything.
type terminalLink struct {
	links    *terminalLinks
	host     terminalHost
	pace     terminalPace
	sandbox  string
	session  string
	boot     string
	booted   time.Time // the boot in the record of the sandbox
	opened   time.Time // by the real clock
	ctx      context.Context
	cancel   context.CancelCauseFunc
	wg       sync.WaitGroup
	followW  wakeup
	controlW wakeup
	inputW   wakeup

	mu sync.Mutex
	// starts are those that follow has yet to go on to.
	starts []terminalStart
	cur    generation
	prev   endedGeneration
	// prog is follow's connection to the supervisor of cur, or nil.
	prog *programConn

	// nudge, sized and signals are what control has yet to send, and unsaved is
	// a size that is not on disk.
	nudge, sized bool
	signals      []termsup.Signal
	unsaved      bool
	saving       bool

	// queue is what input has yet to send, and answering how many of its bytes
	// are answers of the screen model.
	queue     []inputItem
	answering int

	// diff is the diff that is made or sent, or nil. diffTurn is set when a part
	// of it goes before the next output.
	diff     *linkDiff
	diffTurn bool

	attachments
}

// generation is one run of the program.
type generation struct {
	start      string // its start id
	n          uint32
	cols, rows uint16
	ring       outputRing
	screen     screen
	// replaying is set for a program that this agent did not launch, while what
	// its supervisor held from before is read. Nobody is shown the screen until
	// then, and its answers are dropped: an earlier agent or a browser gave them.
	replaying bool
	// skipped is set when output was lost on the way here, so that the screen is
	// not what the program drew.
	skipped bool
	// answered is the offset up to which the questions in the output have their
	// answer, from the screen model or from the terminal of a writer. The output
	// before it goes to no writer, whose terminal would answer them once more as
	// if the person typed it.
	answered uint64
	// left are the answers of the screen model that the terminal of a writer is
	// to give in its place, until the writer was sent the questions.
	left []leftAnswer
	// exit is how it ended, once the last of the output is in the ring.
	exit *termwire.Exit
}

// leftAnswer is what the screen model answers to the output from from to to.
type leftAnswer struct {
	from, to uint64
	data     termwire.Text
}

// endedGeneration is what is left of the generation before: a viewer that has
// not seen its end is still told of it.
type endedGeneration struct {
	n    uint32
	end  uint64
	exit termwire.Exit
}

// inputItem is one piece of input for the program of a generation, or its
// interrupt.
type inputItem struct {
	v         *terminalView // nil for an answer of the screen model
	start     string
	gen       uint32
	number    uint64
	data      termwire.Text
	interrupt bool
}

func (it inputItem) cost() int { return len(it.data) + inputCost }

// newTerminalLink is nil when the record holds a generation or a size that no
// statement can have.
func newTerminalLink(ls *terminalLinks, h terminalHost, rec sandboxRecord, s terminalStart, found bool) *terminalLink {
	l := &terminalLink{links: ls, host: h, pace: ls.pace, sandbox: rec.Sandbox, session: rec.Terminal.Session, boot: rec.BootID,
		booted: rec.BootedAt, opened: time.Now(), followW: newWakeup(), controlW: newWakeup(), inputW: newWakeup(),
		attachments: attachments{epoch: rec.Terminal.Epoch, writer: rec.Terminal.Writer, pending: map[string]bool{}, ended: map[string]time.Time{},
			early: map[string][]hoststmt.TerminalGrant{}}}
	l.ctx, l.cancel = context.WithCancelCause(context.Background())
	size := rec.Terminal.Size
	if size == nil || size.Generation != s.Generation {
		size = &terminalSize{Cols: s.Cols, Rows: s.Rows}
	}
	if !l.beginLocked(s, size.Cols, size.Rows) {
		l.cancel(nil)
		return nil
	}
	l.cur.replaying = found && !s.Failed
	return l
}

func (l *terminalLink) logf(format string, args ...any) { l.links.logf(format, args...) }

// run serves the session until it is cancelled.
func (l *terminalLink) run() {
	defer l.cancel(nil)
	for _, f := range []func(){l.follow, l.control, l.input, l.connect, l.tick} {
		l.wg.Go(f)
	}
	l.wg.Wait()
}

// start has the session go on to the program of s.
func (l *terminalLink) start(s terminalStart) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.starts = append(l.starts, s)
	l.followW.ping()
}

// beginLocked makes the program of s the current one. The parser of a statement
// bounds these numbers, but they are read from disk here, so one that is out of
// bounds is refused before it goes to a smaller type.
func (l *terminalLink) beginLocked(s terminalStart, cols, rows int64) bool {
	if s.Generation < 1 || s.Generation > hoststmt.ManagedMaxGeneration ||
		cols < 1 || cols > hoststmt.ManagedMaxTerminalSize || rows < 1 || rows > hoststmt.ManagedMaxTerminalSize {
		l.logf("the record of %s names generation %d and a size of %d by %d; its terminal is not connected", l.sandbox, s.Generation, cols, rows)
		return false
	}
	if l.cur.exit != nil {
		l.prev = endedGeneration{n: l.cur.n, end: l.cur.ring.end, exit: *l.cur.exit}
	}
	ring := l.cur.ring
	ring.restart(0)
	l.cur = generation{start: s.Start, n: uint32(s.Generation), cols: uint16(cols), rows: uint16(rows), ring: ring}
	l.cur.screen = l.links.newScreen(l.cur.cols, l.cur.rows)
	l.nudge, l.sized, l.signals, l.unsaved = false, false, nil, false
	if s.Failed {
		l.cur.exit = &termwire.Exit{Kind: termwire.ExitNotStarted}
	}
	l.wakeWriterLocked()
	return true
}

// follow reads the output of each program from its first byte that is held to
// its last, whether anybody looks or not.
func (l *terminalLink) follow() {
	for {
		l.mu.Lock()
		start, over := l.cur.start, l.cur.exit != nil
		l.mu.Unlock()
		if !over {
			exit, ok := l.followProgram(start)
			if !ok {
				return
			}
			l.mu.Lock()
			l.cur.exit, l.cur.replaying = &exit, false
			l.wakeWriterLocked()
			l.mu.Unlock()
		}
		for {
			l.mu.Lock()
			if len(l.starts) > 0 {
				s := l.starts[0]
				l.starts = l.starts[1:]
				began := l.beginLocked(s, s.Cols, s.Rows)
				l.mu.Unlock()
				if began {
					break
				}
				continue
			}
			l.mu.Unlock()
			if !l.followW.wait(l.ctx) {
				return
			}
		}
	}
}

// followProgram reads the output of the program of start until its end, over as
// many connections as that takes. ok is false when the session is over first.
func (l *terminalLink) followProgram(start string) (exit termwire.Exit, ok bool) {
	for {
		if c, err := l.dialProgram(start); err == nil {
			exit, ok := l.read(c)
			c.close()
			if ok {
				return exit, true
			}
		}
		if l.ctx.Err() != nil {
			return exit, false
		}
		if st, gone := l.programState(start); gone {
			return exitOf(st), true
		}
		if !sleepCtx(l.ctx, programRetry) {
			return exit, false
		}
	}
}

// exitOf is how the browser is told of the end in st.
func exitOf(st termsup.State) termwire.Exit {
	if st.Status != termsup.Exited {
		return termwire.Exit{Kind: termwire.ExitLost}
	}
	switch st.ExitKind {
	case termsup.ByExit:
		return termwire.Exit{Kind: termwire.ExitExited, Code: uint32(st.ExitCode)}
	case termsup.BySignal:
		return termwire.Exit{Kind: termwire.ExitSignalled, Code: uint32(st.ExitCode)}
	}
	return termwire.Exit{Kind: termwire.ExitNotStarted}
}

// programState is how the program of start ended. gone is false while it runs,
// and while that cannot be read. A program that left no state is lost.
func (l *terminalLink) programState(start string) (st termsup.State, gone bool) {
	st, err := termsup.Inspect(l.links.path(l.boot))
	switch {
	case errors.Is(err, fs.ErrNotExist), err == nil && st.StartID != start:
		return termsup.State{Status: termsup.Lost}, true
	case err != nil:
		return st, false
	}
	return st, st.Status != termsup.Starting && st.Status != termsup.Running
}

// programClient is what the connections need of a termsup.Client.
type programClient interface {
	Send(termsup.Message) error
	Next() (termsup.Message, error)
	Close() error
}

func dialSupervisor(dir string) (programClient, error) {
	c, err := termsup.Dial(dir)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// programConn is a connection to a supervisor that the end of the session
// closes, whatever waits on it.
type programConn struct {
	programClient
	stop func() bool
}

func (c *programConn) close() {
	c.stop()
	c.Close()
}

var errOtherProgram = errors.New("the supervisor holds another program")

// dialProgram connects to the supervisor of the program of start.
func (l *terminalLink) dialProgram(start string) (*programConn, error) {
	client, err := l.links.dial(l.links.path(l.boot))
	if err != nil {
		return nil, err
	}
	c := &programConn{programClient: client, stop: context.AfterFunc(l.ctx, func() { client.Close() })}
	m, err := c.Next()
	if r, ok := m.(termsup.Report); err == nil && (!ok || r.StartID != start) {
		err = errOtherProgram
	}
	if err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// read reads the output on c. ok is false when c ended before the program did.
func (l *terminalLink) read(c *programConn) (exit termwire.Exit, ok bool) {
	l.mu.Lock()
	from := l.cur.ring.end
	l.mu.Unlock()
	if c.Send(termsup.Subscribe{Offset: int64(from)}) != nil {
		return exit, false
	}
	l.mu.Lock()
	l.prog = c
	l.controlW.ping()
	l.mu.Unlock()
	// A program that has written nothing sends no output to end the replay.
	replay := time.AfterFunc(l.pace.replay, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.prog == c {
			l.caughtUpLocked()
		}
	})
	defer func() {
		replay.Stop()
		l.mu.Lock()
		l.prog = nil
		l.mu.Unlock()
	}()
	for {
		m, err := c.Next()
		if err != nil {
			return exit, false
		}
		switch m := m.(type) {
		case termsup.Output:
			l.output(m.Data)
		case termsup.NotHeld:
			l.mu.Lock()
			l.cur.ring.restart(uint64(m.First))
			l.cur.skipped = true
			l.mu.Unlock()
		case termsup.Report:
			if m.Status == termsup.Lost {
				return termwire.Exit{Kind: termwire.ExitLost}, true
			}
		case termsup.Exit:
			return exitOf(termsup.State{Status: termsup.Exited, ExitKind: m.Kind, ExitCode: m.Code}), true
		}
	}
}

// output takes output of the program into the ring and the screen.
func (l *terminalLink) output(p []byte) {
	open := l.host.open()
	l.mu.Lock()
	defer l.mu.Unlock()
	// The terminal of a writer answers what it is sent. Until it has its place in
	// the output, and while the managed gate is closed, it is sent nothing.
	asks := open && slices.ContainsFunc(l.views, func(v *terminalView) bool { return v.writes() && v.placed })
	// In short pieces, as the model says that there was a question and not where.
	for piece := range slices.Chunk(p, questionPiece) {
		from := l.cur.ring.end
		l.cur.ring.write(piece)
		l.cur.screen.Write(piece)
		answers := l.cur.screen.Answers()
		if len(answers) == 0 {
			continue
		}
		a := leftAnswer{from: from, to: l.cur.ring.end, data: answers}
		if asks && len(l.cur.left) < maxLeftAnswers {
			l.cur.left = append(l.cur.left, a)
			continue
		}
		// Those before it first. A writer that is behind them goes on from a
		// snapshot, and is asked none.
		l.answerUnsentLocked()
		l.answerLocked(a)
	}
	if len(p) < fullOutput {
		l.caughtUpLocked()
	}
	l.wakeWriterLocked()
}

// answerLocked has the program get a, unless the output is from before this
// agent, and no writer be asked for it.
func (l *terminalLink) answerLocked(a leftAnswer) {
	l.cur.answered = max(l.cur.answered, a.to)
	if !l.cur.replaying && l.answering+len(a.data) <= maxWaitingAnswers {
		l.answering += len(a.data)
		l.queue = append(l.queue, inputItem{start: l.cur.start, gen: l.cur.n, data: a.data})
		l.inputW.ping()
	}
}

// answerUnsentLocked gives the program the answers that were left to the
// terminal of a writer which was not sent the questions, and will not be.
func (l *terminalLink) answerUnsentLocked() {
	left := l.cur.left
	l.cur.left = nil
	for _, a := range left {
		l.answerLocked(a)
	}
}

// caughtUpLocked ends a replay, and has the program draw again when the screen
// may not be what it drew.
func (l *terminalLink) caughtUpLocked() {
	if !l.cur.replaying && !l.cur.skipped {
		return
	}
	l.cur.replaying, l.cur.skipped = false, false
	l.nudge = true
	l.controlW.ping()
	l.wakeWriterLocked()
}

// control sends the program its size and its signals. It uses the connection
// that follow reads from, on which no input goes, so it never waits for a
// program that does not read.
func (l *terminalLink) control() {
	for {
		c, m, pause := l.nextControl()
		if m == nil {
			if !l.controlW.wait(l.ctx) {
				return
			}
			continue
		}
		if err := c.Send(m); err != nil {
			// follow connects again, or finds that the program ended. A signal
			// is not sent twice.
			if _, resize := m.(termsup.Resize); resize {
				l.mu.Lock()
				l.sized = true
				l.mu.Unlock()
			}
			if !sleepCtx(l.ctx, programRetry) {
				return
			}
		}
		if pause > 0 && !sleepCtx(l.ctx, pause) {
			return
		}
	}
}

func (l *terminalLink) nextControl() (c *programConn, m termsup.Message, pause time.Duration) {
	open := l.host.open()
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case !open || l.prog == nil || l.cur.exit != nil:
		return nil, nil, 0
	case l.nudge:
		// The kernel tells a program of its size only when that changes, so one
		// that is to draw again gets another size first.
		l.nudge, l.sized = false, true
		rows := l.cur.rows + 1
		if l.cur.rows > 1 {
			rows = l.cur.rows - 1
		}
		return l.prog, termsup.Resize{Cols: l.cur.cols, Rows: rows}, l.pace.redraw
	case l.sized:
		l.sized = false
		return l.prog, termsup.Resize{Cols: l.cur.cols, Rows: l.cur.rows}, 0
	case len(l.signals) > 0:
		m, l.signals = l.signals[0], l.signals[1:]
		return l.prog, m, 0
	}
	return nil, nil, 0
}

// input sends the programs what is typed, in the order it came, whoever typed
// it: what one writer sent goes before what the next one does. Each piece is
// sent once at most.
func (l *terminalLink) input() {
	var c *programConn
	var start string // whose program c is connected to
	drop := func() {
		if c != nil {
			c.close()
			c = nil
		}
	}
	defer drop()
	for {
		it, ok := l.nextInput()
		if !ok {
			if !l.inputW.wait(l.ctx) {
				return
			}
			continue
		}
		if start != it.start {
			drop()
			start = it.start
		}
		held := false
		for l.wanted(it) {
			if it.v != nil && !l.host.open() {
				// It closed since the piece was taken off the queue. The answers
				// behind it do not wait for the gate.
				held = l.holdInput(it)
				break
			}
			if c != nil {
				break
			}
			var err error
			if c, err = l.dialProgram(start); err == nil {
				continue
			}
			if _, gone := l.programState(start); gone || !sleepCtx(l.ctx, programRetry) {
				break
			}
		}
		if held {
			continue
		}
		if c == nil || !l.wanted(it) {
			l.settleInput(it, false)
			continue
		}
		var m termsup.Message = termsup.Input{Data: it.data}
		if it.interrupt {
			m = termsup.Interrupt
		}
		err := c.Send(m)
		l.settleInput(it, err == nil)
		if err == nil || l.ctx.Err() != nil {
			continue
		}
		drop()
		// Nobody knows how much of it the program got, so it is not sent again
		// and the writer has to look. A program that ended took nothing from
		// anybody.
		if st, gone := l.programState(start); !gone || st.Status != termsup.Exited {
			l.mu.Lock()
			if it.v != nil {
				l.endViewLocked(it.v, wordBrokenStream)
			}
			l.mu.Unlock()
		}
	}
}

// nextInput takes the next piece of input off the queue. While the managed gate
// is closed that is an answer of the screen model, which comes from this host: a
// program that runs on gets it in time, as it does when nobody is attached.
func (l *terminalLink) nextInput() (inputItem, bool) {
	open := l.host.open()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.queue) == 0 {
		// Without this, the queue keeps the memory of its longest time.
		l.queue = nil
		return inputItem{}, false
	}
	if !open {
		i := slices.IndexFunc(l.queue, func(it inputItem) bool { return it.v == nil })
		if i < 0 {
			return inputItem{}, false
		}
		it := l.queue[i]
		l.queue = slices.Delete(l.queue, i, i+1)
		return it, true
	}
	it := l.queue[0]
	l.queue[0] = inputItem{}
	l.queue = l.queue[1:]
	return it, true
}

// holdInput puts it back in its place on the queue. It is false when the
// attachment ended meanwhile.
func (l *terminalLink) holdInput(it inputItem) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if it.v.over {
		return false
	}
	l.queue = slices.Insert(l.queue, 0, it)
	return true
}

// wanted reports whether it is still for the program that runs, from somebody
// who may type.
func (l *terminalLink) wanted(it inputItem) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ctx.Err() == nil && l.cur.n == it.gen && l.cur.exit == nil && (it.v == nil || !it.v.over)
}

// settleInput notes that it is off the queue, and with sent set that the
// supervisor has it.
func (l *terminalLink) settleInput(it inputItem, sent bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if it.v == nil {
		l.answering -= len(it.data)
		return
	}
	it.v.waiting -= it.cost()
	if sent && !it.interrupt {
		it.v.inputAck, it.v.inputAckGen = it.number, it.gen
		l.wakeWriterLocked()
	}
}

// queueInputLocked queues it for the program, unless too much of the same
// attachment waits already. That ends the attachment: a part left out in the
// middle would make another command of the rest, and a browser that stayed
// attached would type on into nothing once the program reads again.
func (l *terminalLink) queueInputLocked(it inputItem) {
	v := it.v
	if v.waiting+it.cost() > maxWaitingInput {
		l.logf("terminal attachment %s of %s: %d bytes of input wait for a program that does not read, and no more is taken from it",
			v.id, l.sandbox, v.waiting)
		l.endViewLocked(v, wordBrokenStream)
		return
	}
	v.waiting += it.cost()
	l.queue = append(l.queue, it)
	l.inputW.ping()
}

// tick ends the attachments whose grant has ended, sends the signs of life,
// writes a new size to disk, and has what waits for the managed gate looked at
// again.
func (l *terminalLink) tick() {
	t := time.NewTicker(l.pace.tick)
	defer t.Stop()
	closed := false
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-t.C:
		}
		open := l.host.open()
		if closed == open {
			closed = !open
			if closed {
				l.logf("the terminal of %s is held while the managed lease does not allow it; its program goes on", l.sandbox)
			} else {
				l.logf("the terminal of %s goes on: the managed lease allows it", l.sandbox)
			}
		}
		if open {
			l.inputW.ping()
			l.controlW.ping()
		}
		l.mu.Lock()
		l.expireLocked(l.links.now(), open)
		if !open {
			// The writer is sent no question until the gate opens, and the program
			// goes on.
			l.answerUnsentLocked()
		}
		if l.unsaved && !l.saving {
			l.unsaved, l.saving = false, true
			size := terminalSize{Generation: int64(l.cur.n), Cols: int64(l.cur.cols), Rows: int64(l.cur.rows)}
			// The lock of the sandbox can be held for long.
			l.wg.Go(func() { l.saveSize(size) })
		}
		l.mu.Unlock()
	}
}

// saveSize puts the size of the program in the record of the sandbox, where the
// next agent finds it. termsup does not keep it.
func (l *terminalLink) saveSize(size terminalSize) {
	err := l.host.change(l.sandbox, l.boot, func(t *terminalRecord) error {
		// A later start has a size of its own.
		if size.Generation == t.Generation {
			t.Size = &size
		}
		return nil
	})
	if err != nil && l.ctx.Err() == nil {
		l.logf("could not note the size of the terminal of %s: %s", l.sandbox, cleanReason(err))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saving = false
}

// state is what a grant is judged against.
func (l *terminalLink) state(epoch uint64, writer string) termwire.Session {
	return termwire.Session{Connector: l.host.connector, Sandbox: l.sandbox, Session: l.session, BootID: l.boot,
		LastEpoch: epoch, LastWriter: writer}
}

// refusalWord is the stable word of err, or "" when it has none.
func refusalWord(err error) string {
	var r *hoststmt.RefusalError
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}
