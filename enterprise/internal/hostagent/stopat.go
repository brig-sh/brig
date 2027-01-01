// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

const (
	// stopEvery is how often the stopper looks for a sandbox past its stop
	// time. With the time a stop takes, it keeps a sandbox from running more
	// than 60 s past it.
	stopEvery = 10 * time.Second
	// stopPatience is how long a command of the runtime may go without an answer
	// before it counts as one that hangs, and no longer holds up the next: the
	// runtime's commands have no timeout of their own, and one that hangs must
	// not be the last. It is a time and not a number of looks, so that a runtime
	// that takes longer than one look is not taken for one that hangs.
	stopPatience = 20 * time.Second
	// maxStopTries bounds how many of those wait at once, for one sandbox and
	// for the list.
	maxStopTries = 3
	// stopHold is how long an agent that ends for a restart stays for the
	// stops that are due.
	stopHold = 30 * time.Second
	// stopDrain is how long an agent that ends waits for a stop in progress.
	stopDrain = 5 * time.Second
	// createGrace is how long after its stop time a sandbox that the runtime
	// lists as being created still counts as one that may run. A runtime that was
	// killed during the pull of the image leaves such a record for good, and
	// refuses to stop it, as nothing runs. One that still pulls has the same
	// record, and the end of the create does not end it: see wrap.Options.Ctx. It
	// can boot the sandbox after this, and an agent that has ended for good by
	// then does not stop it.
	createGrace = 10 * time.Minute
	// stateCreating is hull's word for a sandbox whose image is being pulled.
	stateCreating = "creating"
	// listKey and stayKey are the keys of the stopper's log lines that are of no
	// one sandbox: of a list that hangs, and of an agent that stays.
	listKey, stayKey = "list", "stay"
	// saidStopped stands in for the last line of a sandbox that was stopped
	// while the runtime's list could not be read. Without a list each look stops
	// it again, and that is not news.
	saidStopped = "stopped"
)

// errNoList is of a runtime that does not answer with its list in time.
var errNoList = errors.New("the runtime does not answer")

// stopper stops each sandbox of a version 1 create at the stop time its record
// holds. It is a goroutine of brig host serve apart from the main loop and the
// command loop, which both wait for the network, and it asks neither the gate
// nor the lease: a stop time stands whatever became of the host's permission to
// run anything new. It goes by the records on disk alone, so that it takes up
// what an earlier agent armed, also before the reboot of the host, and it
// starts before the gate is judged.
//
// It reads the records of every connector of this host, as a host that enrolled
// again has another one, with the sandboxes of the earlier one still there.
//
// The host's wall clock decides, read anew at each look, so a clock that jumps
// moves the stop with it and never drops it. A stop once begun goes on until
// the runtime says that the sandbox is stopped, also when the clock jumps back
// before that. The record stays, so a sandbox someone starts again past its
// time is stopped again.
//
// It takes no lock of the command loop. A stop is what a kill does, and a
// create or a remove in progress holds those locks for minutes.
type stopper struct {
	stateDir string
	now      func() time.Time
	logf     func(string, ...any)
	list     func() ([]brigruntime.Instance, error)
	kill     func(sandbox string) readBack
	// end tells the interactive program of a boot to end, and does not wait.
	end      func(bootID string)
	boot     func(sandbox string) bootInfo
	every    time.Duration
	hold     time.Duration
	patience time.Duration

	// mu guards the maps, which are keyed by the path of a record.
	mu sync.Mutex
	// held is each record with a stop time as it was last read, for one that
	// cannot be read later.
	held map[string]armedStop
	// begun is the command of each record whose stop has begun and is not
	// confirmed.
	begun map[string]string
	// tries is the calls to the runtime that have not returned, and said is the
	// last line logged of a record.
	tries map[string]*stopTries
	said  map[string]string
	wg    sync.WaitGroup
}

// armedStop is a record with a stop time.
type armedStop struct {
	path    string
	records sandboxRecords
	// home is the guest home the agent keeps for the sandbox.
	home string
	rec  sandboxRecord
}

// stopTries is the calls to the runtime about one key.
type stopTries struct {
	// running counts those that have not returned, and silent those of them that
	// began since the last one that did. The first of the silent ones began at
	// first, and the last at last.
	running, silent int
	first, last     time.Time
}

// newStopper builds the stopper of brig host serve. The runtime is found when
// it is first needed, and looked for again until it is found: at the boot of a
// host the agent can come up before it.
func (c Config) newStopper(stateDir string, logf func(string, ...any)) *stopper {
	s := &stopper{stateDir: stateDir, now: c.Now, logf: logf, list: c.contain.list, kill: c.contain.kill, boot: c.contain.boot,
		every: orDefault(c.contain.stopEvery, stopEvery), hold: orDefault(c.contain.stopHold, stopHold),
		patience: stopPatience}
	if c.terminals != nil {
		s.end = c.terminals.endBoot
	}
	var mu sync.Mutex
	var rt sandboxRuntime
	find := func() (sandboxRuntime, error) {
		mu.Lock()
		defer mu.Unlock()
		if rt != nil {
			return rt, nil
		}
		found, err := c.runtime()
		if err != nil {
			return nil, err
		}
		rt = found
		return rt, nil
	}
	if s.list == nil {
		s.list = func() ([]brigruntime.Instance, error) {
			rt, err := find()
			if err != nil {
				return nil, errors.New(noRuntime(err).Detail)
			}
			return rt.List()
		}
	}
	if s.kill == nil {
		s.kill = func(sandbox string) readBack {
			rt, err := find()
			if err != nil {
				return noRuntime(err)
			}
			return killer{rt: rt}.kill(sandbox)
		}
	}
	return s
}

// run looks for sandboxes past their stop time until ctx ends, at once and
// then every s.every.
func (s *stopper) run(ctx context.Context) {
	t := time.NewTicker(s.every)
	defer t.Stop()
	for {
		s.sweep()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// arm takes the stop time of rec, whose record was just written, and is an
// error when this host would not keep it. The record is read back from the
// disk, the way the next agent finds it.
func (s *stopper) arm(rec sandboxRecord) error {
	for _, a := range s.armed() {
		if a.rec.Command != rec.Command || a.rec.Sandbox != rec.Sandbox {
			continue
		}
		switch {
		case !a.rec.StopAt.Equal(rec.StopAt) || a.rec.BootID != rec.BootID:
			return errors.New("the sandbox record reads back with another stop time or boot id")
		case !s.now().Before(a.rec.StopAt):
			return errStopAtPassed
		}
		return nil
	}
	return errors.New("the sandbox record does not read back")
}

// armed reads each record with a stop time. One that cannot be read now and
// could before is as it was then: it may be of a sandbox that runs.
func (s *stopper) armed() []armedStop {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := map[string]armedStop{}
	// keep keeps what is held under prefix, for a read that failed.
	keep := func(prefix string, err error) {
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		s.sayLocked(prefix, "could not read the stop times at "+prefix+": "+cleanReason(err))
		for path, a := range s.held {
			if strings.HasPrefix(path, prefix) {
				found[path] = a
			}
		}
	}
	host := filepath.Join(s.stateDir, hostlease.HostDirName)
	conns, err := os.ReadDir(host)
	if err != nil {
		keep(host, err)
	}
	for _, conn := range conns {
		id, ok := strings.CutPrefix(conn.Name(), "managed-")
		if !ok || !conn.IsDir() {
			continue
		}
		records, homes := newSandboxRecords(s.stateDir, id), newSandboxHomes(s.stateDir, id)
		files, err := os.ReadDir(records.dir)
		if err != nil {
			keep(records.dir, err)
			continue
		}
		for _, f := range files {
			sandbox, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok {
				continue
			}
			path := filepath.Join(records.dir, f.Name())
			rec, ok, err := records.read(sandbox)
			switch {
			case err != nil:
				keep(path, err)
			case ok && !rec.StopAt.IsZero():
				found[path] = armedStop{path: path, records: records, home: homes.path(sandbox), rec: rec}
			}
		}
	}
	for path := range s.held {
		if _, ok := found[path]; !ok {
			delete(s.begun, path)
			delete(s.said, path)
		}
	}
	s.held = found
	out := make([]armedStop, 0, len(found))
	for _, a := range found {
		out = append(out, a)
	}
	return out
}

// due is each armed record whose stop time has come, or whose stop has begun.
func (s *stopper) due() []armedStop {
	armed := s.armed()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.DeleteFunc(armed, func(a armedStop) bool {
		if s.begun[a.path] == a.rec.Command {
			return false
		}
		if now.Before(a.rec.StopAt) {
			return true
		}
		if s.begun == nil {
			s.begun = map[string]string{}
		}
		s.begun[a.path] = a.rec.Command
		return false
	})
}

// sweep stops each sandbox that is due and that the runtime does not list as
// stopped. The runtime is asked in goroutines of its own, so that one that does
// not answer holds up neither the next look nor another sandbox. A list that
// cannot be read, or that hangs, stops nothing from being stopped. One that is
// only slow is waited for, as a stop without it stops each sandbox that is past
// its time once more, the stopped ones too.
func (s *stopper) sweep() {
	due := s.due()
	if len(due) == 0 {
		return
	}
	if s.hangs("") {
		s.say(listKey, "the runtime has not answered with its list of sandboxes, so the agent stops each one that is past its stop time without it")
		for _, a := range due {
			s.begin(a)
		}
	}
	if !s.take("") {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.give("")
		state, err := s.states()
		if err == nil {
			s.listed(due)
		}
		for _, a := range due {
			if err == nil && stoppedState(state(a.rec.Sandbox)) {
				s.settle(a, true)
				s.listed([]armedStop{a})
				continue
			}
			s.begin(a)
		}
	}()
}

// begin stops the sandbox of a in a goroutine of its own, unless as many stops
// of it wait as may. That is logged, as none of those can say that it failed.
func (s *stopper) begin(a armedStop) {
	if !s.take(a.path) {
		if s.full(a.path) {
			s.say(a.path, fmt.Sprintf("sandbox %s is past its stop time, %s, and could not be stopped: %d tries have had no answer from the runtime, and the agent waits for one of them",
				a.rec.Sandbox, a.rec.StopAt.UTC().Format(time.RFC3339), maxStopTries))
		}
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.give(a.path)
		s.stop(a)
	}()
}

// listed notes that the runtime listed its sandboxes, so that a stop of one of
// due, or a list that hangs, is news again. A list that took as long as one that
// hangs is no such news: a runtime that is always so slow would be a line for
// each.
func (s *stopper) listed(due []armedStop) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hangsLocked("") {
		delete(s.said, listKey)
	}
	for _, a := range due {
		if s.said[a.path] == saidStopped {
			delete(s.said, a.path)
		}
	}
}

// states reads the runtime's list once, and returns what it says of a sandbox.
// A name listed twice reads as namedState says, so that a stopped row does not
// keep a sandbox that runs up past its stop time.
func (s *stopper) states() (func(sandbox string) string, error) {
	list, err := s.list()
	if err != nil {
		return nil, err
	}
	return func(sandbox string) string {
		_, state := namedState(list, sandbox)
		return state
	}, nil
}

// stop stops the sandbox of a. The record is read once more first: a remove
// and a new create of the name may have come since the look.
func (s *stopper) stop(a armedStop) {
	rec, ok, err := a.records.read(a.rec.Sandbox)
	if err == nil {
		if !ok || rec.Command != a.rec.Command {
			return
		}
		a.rec = rec
	}
	if s.anothers(a) {
		s.settle(a, false)
		s.say(a.path, "sandbox "+a.rec.Sandbox+" is past the stop time of the Control Room's sandbox of that name, and is a person's: it is left as it is")
		return
	}
	at := a.rec.StopAt.UTC().Format(time.RFC3339)
	s.mu.Lock()
	first := s.said[a.path] == ""
	s.mu.Unlock()
	if first {
		s.say(a.path, "stopping sandbox "+a.rec.Sandbox+": its stop time, "+at+", has come")
	}
	if s.end != nil && a.rec.interactive() {
		s.end(a.rec.BootID)
	}
	if rb := s.kill(a.rec.Sandbox); !rb.Confirmed {
		s.say(a.path, "sandbox "+a.rec.Sandbox+" is past its stop time, "+at+", and could not be stopped; the agent tries again: "+rb.Detail)
		return
	}
	s.settle(a, true)
}

// anothers reports whether the sandbox under the name of a is shown to be a
// person's: it is not the boot the agent recorded, and its guest home is not the
// agent's. A person who starts the agent's own sandbox again boots it on the
// agent's home, and it is stopped.
//
// brig records the home before the boot, and the boot once the runtime has made
// it, so a sandbox that still boots is told by its home alone. The home of a
// boot that brig did not record is that of the session it remembers.
func (s *stopper) anothers(a armedStop) bool {
	b := s.boot(a.rec.Sandbox)
	if !b.BootedAt.IsZero() && b.BootedAt.Equal(a.rec.BootedAt) {
		return false
	}
	homes := []string{b.Home}
	if b.Home == "" {
		homes = wrap.HomesOfSandbox(a.rec.Sandbox)
	}
	return slices.ContainsFunc(homes, func(h string) bool { return h != a.home })
}

// settle notes that nothing is left to stop for a. With stopped set, the
// runtime says that its sandbox is stopped, which is logged after a line that
// says that the stop began or failed.
func (s *stopper) settle(a armedStop, stopped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.begun[a.path] == a.rec.Command {
		delete(s.begun, a.path)
	}
	if said := s.said[a.path]; stopped && said != "" && said != saidStopped {
		s.said[a.path] = saidStopped
		s.logf("sandbox %s is stopped, by its stop time", a.rec.Sandbox)
	}
}

// hangs reports whether a call about key has been without an answer for
// s.patience, and none has returned since it began.
func (s *stopper) hangs(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hangsLocked(key)
}

func (s *stopper) hangsLocked(key string) bool {
	t := s.tries[key]
	return t != nil && t.silent > 0 && time.Since(t.first) >= s.patience
}

// full reports whether as many calls about key wait as may.
func (s *stopper) full(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tries[key]
	return t != nil && t.running >= maxStopTries
}

// take reports whether the runtime may be asked about key now, and counts the
// call. While one is without an answer, another may start after s.patience, up
// to maxStopTries of them.
func (s *stopper) take(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tries[key]
	if t == nil {
		if s.tries == nil {
			s.tries = map[string]*stopTries{}
		}
		t = &stopTries{}
		s.tries[key] = t
	}
	if t.running >= maxStopTries || t.silent > 0 && time.Since(t.last) < s.patience {
		return false
	}
	t.last = time.Now()
	if t.silent == 0 {
		t.first = t.last
	}
	t.running++
	t.silent++
	return true
}

// give notes that a call about key returned. The runtime answers, so an earlier
// call that still hangs holds up nothing from here on.
func (s *stopper) give(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.tries[key]; t != nil {
		t.silent = 0
		if t.running--; t.running == 0 {
			delete(s.tries, key)
		}
	}
}

// say logs line unless it is the last one logged for key, so that a stop that
// fails for an hour is not a line for each try.
func (s *stopper) say(key, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sayLocked(key, line)
}

func (s *stopper) sayLocked(key, line string) {
	if s.said[key] == line {
		return
	}
	if s.said == nil {
		s.said = map[string]string{}
	}
	s.said[key] = line
	s.logf("%s", line)
}

// owing is whether a sandbox with a stop time still runs, or may, and why the
// runtime's list could not say, or nil when it did.
type owing struct {
	owed   bool
	unread error
}

// owes reports whether a sandbox with a stop time still runs, or may: with due
// set, only one whose time has come. A runtime that does not answer within
// limit has not said that it is stopped.
func (s *stopper) owes(due bool, limit time.Duration) owing {
	look := s.armed
	if due {
		look = s.due
	}
	armed := look()
	if len(armed) == 0 {
		return owing{}
	}
	const key = "owes"
	if !s.take(key) {
		return owing{owed: true, unread: errNoList}
	}
	answer := make(chan owing, 1)
	go func() {
		defer s.give(key)
		state, err := s.states()
		if err != nil {
			answer <- owing{owed: true, unread: err}
			return
		}
		answer <- owing{owed: slices.ContainsFunc(armed, func(a armedStop) bool {
			now := state(a.rec.Sandbox)
			left := now == stateCreating && s.now().Sub(a.rec.StopAt) > createGrace
			return !stoppedState(now) && !left && !s.anothers(a)
		})}
	}()
	select {
	case o := <-answer:
		return o
	case <-time.After(limit):
		return owing{owed: true, unread: errNoList}
	}
}

// stay keeps an agent that ends with err for the stops it still owes, and
// returns the error to end with. No agent follows one whose end no restart
// fixes, as systemd does not start it again: it stays until no sandbox with a
// stop time runs, a signal comes, or marker says that a restart is asked for,
// as brig host enroll does. One that systemd starts again stays only for the
// stops that are due, and s.hold at most: a start that fails at once each time
// would otherwise cut each of them off. A marker that asks for a restart ends
// that too, as the next agent goes on with them.
//
// An agent that ends for good stays also while the runtime's list cannot be
// read. A sandbox may then still run past its time, and no other agent would
// stop it. The log says so, since only a person can end that wait.
//
// The runtime is asked in a goroutine, one at a time: a signal or a marker ends
// the wait while it does not answer. brig host enroll takes its marker away
// after a few seconds.
func (s *stopper) stay(ctx context.Context, err error, marker func() (string, bool)) error {
	if err == nil || ctx.Err() != nil {
		return err
	}
	last := errors.Is(err, ErrNoRestart)
	until := time.Now().Add(s.hold)
	check := time.NewTicker(min(stopCheck, s.every))
	defer check.Stop()
	var looked time.Time
	answer := make(chan owing, 1)
	for asking := false; ; {
		if !asking && (looked.IsZero() || time.Since(looked) >= s.every/2) {
			asking = true
			go func() { answer <- s.owes(!last, s.patience) }()
		}
		select {
		case <-ctx.Done():
			if last {
				return nil
			}
			return err
		case o := <-answer:
			if !o.owed {
				return err
			}
			asking, looked = false, time.Now()
			if last {
				s.say(stayKey, stayLine(o, err))
			}
		case <-check.C:
		}
		if !last && time.Now().After(until) {
			return err
		}
		if reason, stands := marker(); stands && hostlease.RestartOnly(reason) {
			if last {
				return stopMarkerError(reason)
			}
			return err
		}
	}
}

// stayLine is what the log says of an agent that ended with err for good and
// stays for the stops that o says it still owes.
func stayLine(o owing, err error) string {
	if o.unread == nil {
		return "the agent takes no more commands and stays until the sandboxes that have a stop time are stopped: " + cleanReason(err)
	}
	return "the agent takes no more commands and stays, because the runtime's list of sandboxes cannot be read (" + cleanReason(o.unread) +
		") and a sandbox may still run past its stop time. It waits for a list that shows each sandbox with a stop time stopped. " +
		"To end the wait, make the runtime answer again, or stop the agent's service once you have seen that no such sandbox runs. " +
		"The agent ended because: " + cleanReason(err)
}

// drain waits for the calls to the runtime in progress, stopDrain at most.
func (s *stopper) drain() {
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(stopDrain):
	}
}
