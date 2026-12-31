// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// terminalPace is the cadence of the terminal connections. A zero field takes
// the default.
type terminalPace struct {
	// backoffMin and backoffMax bound the wait before the next connection. One
	// that was up for stable starts the wait at backoffMin again.
	backoffMin, backoffMax, stable time.Duration
	// silence is how long a relay from which nothing arrives counts as there,
	// and write is the deadline of a write to it.
	silence, write time.Duration
	// alive is how often a browser is told that the host is there, and tick how
	// often a connection looks for what is due.
	alive, tick time.Duration
	// replay bounds how long the output that a supervisor held from before this
	// agent counts as old. redraw is how long a program has for a size that is
	// off by one row: see terminalLink.control.
	replay, redraw time.Duration
	// diff bounds the making of one diff of a workspace.
	diff time.Duration
}

func (p terminalPace) resolved() terminalPace {
	p.backoffMin = orDefault(p.backoffMin, time.Second)
	p.backoffMax = orDefault(p.backoffMax, 30*time.Second)
	p.stable = orDefault(p.stable, 30*time.Second)
	// The relay sends a ping every 20 seconds.
	p.silence = orDefault(p.silence, 60*time.Second)
	p.write = orDefault(p.write, 10*time.Second)
	p.alive = orDefault(p.alive, 15*time.Second)
	p.tick = orDefault(p.tick, 500*time.Millisecond)
	p.replay = orDefault(p.replay, 2*time.Second)
	p.redraw = orDefault(p.redraw, 100*time.Millisecond)
	p.diff = orDefault(p.diff, 2*time.Minute)
	return p
}

// terminalHost is what the connections need of the enrolled host.
type terminalHost struct {
	connector string
	// pub is the lease public key pinned at enrollment, which the commands are
	// checked with too.
	pub     *compsig.PublicKey
	signer  hoststmt.Signer
	relay   *terminalRelay
	records sandboxRecords
	// change changes the session of a boot in its record, under the lock of the
	// sandbox. It can wait long for that lock.
	change func(sandbox, boot string, f func(*terminalRecord) error) error
	// permitted reports whether the managed gate is open: see
	// managedCommander.permitted.
	permitted func() bool
	// diff makes the diff of the workspace of a boot, in parts that each fit a
	// frame, or says with a reason of termwire.DiffFailed why there is none. It
	// takes no lock of the sandbox, and ends soon after ctx does.
	diff func(ctx context.Context, sandbox, boot string) (parts [][]byte, failure uint8)
}

// open reports whether the managed gate is open. While it is closed, no grant
// is taken, and nothing goes from a browser to the program or back. As with the
// output of an exec, what waits goes on once the gate opens.
//
// It is asked before the mu of a link is taken where that can be: the lease has
// a lock of its own, which is held while a new lease is written to disk.
func (h *terminalHost) open() bool { return h.permitted != nil && h.permitted() }

// errBootOver is why a connection ended whose boot did.
var errBootOver = errors.New("the boot of the terminal is over")

// terminalLinks are the outbound terminal connections of this host, one for
// each boot whose program was started. A nil one opens none, and so does one
// that serve was not called on.
//
// Nothing here waits for a connection but wait, which the agent calls as it
// ends: a stop, a kill and a refusal only cancel one.
type terminalLinks struct {
	newScreen func(cols, rows uint16) screen
	pace      terminalPace
	now       func() time.Time
	logf      func(string, ...any)
	// path is the termsup directory of a boot.
	path func(boot string) string
	// dial connects to the supervisor in a termsup directory.
	dial func(dir string) (programClient, error)

	wg sync.WaitGroup

	// mu is never held while that of a link is taken, so an end does not wait
	// for one.
	mu   sync.Mutex
	host *terminalHost
	open map[string]*terminalLink
	// over are the boots that were told to end, which open no connection until
	// the next start is accepted: the runtime may list the sandbox a while yet.
	over map[string]bool
	shut bool
}

// newTerminalLinks is nil for an agent that has no screen model, which then
// neither connects nor announces that it could.
func (c Config) newTerminalLinks(t *terminals) *terminalLinks {
	if c.newScreen == nil {
		return nil
	}
	return &terminalLinks{newScreen: c.newScreen, pace: c.terminalPace.resolved(), now: c.Now, logf: t.logf, path: t.path, dial: dialSupervisor,
		open: map[string]*terminalLink{}, over: map[string]bool{}}
}

// serve lets the connections open. The agent calls it before its loops run.
func (ls *terminalLinks) serve(h terminalHost) {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.host = &h
}

// enabled reports whether this agent opens terminal connections.
func (ls *terminalLinks) enabled() bool {
	if ls == nil {
		return false
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.host != nil
}

// allow lets boot have a connection again: a start of it was accepted.
func (ls *terminalLinks) allow(boot string) {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	delete(ls.over, boot)
}

// started has the connection of the boot go on to the program of s, which was
// launched, or never will be when s has failed. The first program of a boot
// opens the connection.
func (ls *terminalLinks) started(rec sandboxRecord, s terminalStart) {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	l := ls.open[rec.BootID]
	if l == nil && !s.Failed {
		ls.openLocked(rec, s, false)
	}
	ls.mu.Unlock()
	if l != nil {
		l.start(s)
	}
}

// openLocked opens the connection of rec, whose last start is s. found is set
// for a program that this agent did not launch itself.
func (ls *terminalLinks) openLocked(rec sandboxRecord, s terminalStart, found bool) {
	if ls.shut || ls.host == nil || ls.over[rec.BootID] || ls.open[rec.BootID] != nil {
		return
	}
	l := newTerminalLink(ls, *ls.host, rec, s, found)
	if l == nil {
		ls.over[rec.BootID] = true // the record says the same the next time
		return
	}
	ls.open[rec.BootID] = l
	ls.wg.Go(l.run)
}

// end closes the connection of boot, and does not wait for it.
func (ls *terminalLinks) end(boot string) {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.over[boot] = true
	ls.closeLocked(boot)
}

func (ls *terminalLinks) closeLocked(boot string) {
	if l := ls.open[boot]; l != nil {
		l.cancel(errBootOver)
		delete(ls.open, boot)
	}
}

// endAll closes every connection and opens no more. It does not wait.
func (ls *terminalLinks) endAll() {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.shut = true
	for boot, l := range ls.open {
		l.cancel(nil)
		delete(ls.open, boot)
	}
}

// wait returns once nothing of the connections runs. The caller has called
// endAll, and holds the lock of no sandbox.
func (ls *terminalLinks) wait() {
	if ls != nil {
		ls.wg.Wait()
	}
}

// sync opens the connection of each recorded session whose boot runs, for an
// agent that found it, and closes each whose boot does not, for a sandbox that
// stopped by itself. began is when the refresh of view did: a connection
// opened since is of a boot that it may not have seen. launching says whether a
// start of a boot is in progress, which opens the connection itself.
func (ls *terminalLinks) sync(view *sandboxView, began time.Time, launching func(boot string) bool) {
	if !ls.enabled() {
		return
	}
	_, fresh := view.Snapshot()
	ls.mu.Lock()
	records := ls.host.records
	for boot, l := range ls.open {
		// A runtime that cannot be read for a moment is no news of a boot.
		if fresh && l.opened.Before(began) && !view.Up(l.sandbox, l.booted) {
			ls.closeLocked(boot)
		}
	}
	ls.mu.Unlock()

	files, err := os.ReadDir(records.dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			ls.logf("could not read the sandbox records for their terminals: %s", cleanReason(err))
		}
		return
	}
	named, whole := map[string]bool{}, true
	for _, f := range files {
		sandbox, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok {
			continue
		}
		rec, ok, err := records.read(sandbox)
		if err != nil {
			// The stopper, which reads the same files, logs it.
			whole = false
			continue
		}
		if !ok || !rec.interactive() {
			continue
		}
		named[rec.BootID] = true
		last := rec.Terminal.last()
		if last == nil || rec.Terminal.Closed || !rec.Started || !ls.now().Before(rec.StopAt) ||
			!view.Up(rec.Sandbox, rec.BootedAt) || launching(rec.BootID) {
			continue
		}
		ls.mu.Lock()
		ls.openLocked(rec, *last, true)
		ls.mu.Unlock()
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for boot := range ls.over {
		if whole && !named[boot] {
			delete(ls.over, boot)
		}
	}
}

// wakeup is a channel of one place that says that something changed.
type wakeup chan struct{}

func newWakeup() wakeup { return make(wakeup, 1) }

func (w wakeup) ping() {
	select {
	case w <- struct{}{}:
	default:
	}
}

// wait reports whether w was pinged, and false once ctx is over.
func (w wakeup) wait(ctx context.Context) bool {
	select {
	case <-w:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
