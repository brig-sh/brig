// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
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
	// stopAgainAfter is after how many looks one that still waits for the
	// runtime no longer holds up the next: the runtime's commands have no
	// timeout of their own, and one that hangs must not be the last.
	stopAgainAfter = 2
	// maxStopTries bounds how many of those wait at once, for one sandbox and
	// for the list.
	maxStopTries = 3
	// stopHold is how long an agent that ends for a restart stays for the
	// stops that are due.
	stopHold = 30 * time.Second
	// stopDrain is how long an agent that ends waits for a stop in progress.
	stopDrain = 5 * time.Second
)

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
	end   func(bootID string)
	boot  func(sandbox string) bootInfo
	every time.Duration
	hold  time.Duration

	// mu guards the maps, which are keyed by the path of a record.
	mu sync.Mutex
	// held is each record with a stop time as it was last read, for one that
	// cannot be read later.
	held map[string]armedStop
	// begun is the command of each record whose stop has begun and is not
	// confirmed.
	begun map[string]string
	// tries counts the calls to the runtime that have not returned, and said
	// is the last line logged of a record.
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

type stopTries struct{ running, waited int }

// newStopper builds the stopper of brig host serve. The runtime is found when
// it is first needed, and looked for again until it is found: at the boot of a
// host the agent can come up before it.
func (c Config) newStopper(stateDir string, logf func(string, ...any)) *stopper {
	s := &stopper{stateDir: stateDir, now: c.Now, logf: logf, list: c.contain.list, kill: c.contain.kill, boot: c.contain.boot,
		every: orDefault(c.contain.stopEvery, stopEvery), hold: orDefault(c.contain.stopHold, stopHold)}
	if c.terminals != nil {
		s.end = c.terminals.end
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
// not answer holds up neither the next look nor another sandbox.
func (s *stopper) sweep() {
	due := s.due()
	if len(due) == 0 || !s.take("") {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.give("")
		// A list that cannot be read stops nothing from being stopped.
		stopped, err := s.stopped()
		for _, a := range due {
			if err == nil && stopped(a.rec.Sandbox) {
				s.settle(a, true)
				continue
			}
			if !s.take(a.path) {
				continue
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer s.give(a.path)
				s.stop(a)
			}()
		}
	}()
}

// stopped reads the runtime's list once, and returns whether it says of a
// sandbox that it does not run.
func (s *stopper) stopped() (func(sandbox string) bool, error) {
	list, err := s.list()
	if err != nil {
		return nil, err
	}
	states := map[string]string{}
	for _, in := range list {
		states[in.Name] = runtimeState(in.State)
	}
	return func(sandbox string) bool {
		state, ok := states[sandbox]
		return !ok || stoppedState(state)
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
// person's: brig recorded another boot of the name since, and remembers a
// session for it on a guest home that is not the agent's. A person who starts
// the agent's own sandbox again boots it on the agent's home, and it is stopped.
func (s *stopper) anothers(a armedStop) bool {
	at := s.boot(a.rec.Sandbox).BootedAt
	if at.IsZero() || at.Equal(a.rec.BootedAt) {
		return false
	}
	return slices.ContainsFunc(wrap.HomesOfSandbox(a.rec.Sandbox), func(h string) bool { return h != a.home })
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
	if stopped && s.said[a.path] != "" {
		delete(s.said, a.path)
		s.logf("sandbox %s is stopped, by its stop time", a.rec.Sandbox)
	}
}

// take reports whether the runtime may be asked about key now, and counts the
// call. While one still waits, another may start after stopAgainAfter looks, up
// to maxStopTries.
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
	if t.running > 0 {
		if t.waited++; t.waited < stopAgainAfter || t.running >= maxStopTries {
			return false
		}
	}
	t.waited = 0
	t.running++
	return true
}

func (s *stopper) give(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.tries[key]; t != nil {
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

// owes reports whether a sandbox with a stop time still runs, or may: with due
// set, only one whose time has come. A runtime that does not answer within
// limit has not said that it is stopped.
func (s *stopper) owes(due bool, limit time.Duration) bool {
	look := s.armed
	if due {
		look = s.due
	}
	armed := look()
	if len(armed) == 0 {
		return false
	}
	const key = "owes"
	if !s.take(key) {
		return true
	}
	answer := make(chan bool, 1)
	go func() {
		defer s.give(key)
		stopped, err := s.stopped()
		answer <- err != nil || slices.ContainsFunc(armed, func(a armedStop) bool {
			return !stopped(a.rec.Sandbox) && !s.anothers(a)
		})
	}()
	select {
	case owed := <-answer:
		return owed
	case <-time.After(limit):
		return true
	}
}

// stay keeps an agent that ends with err for the stops it still owes, and
// returns the error to end with. No agent follows one whose end no restart
// fixes, as systemd does not start it again: it stays until no sandbox with a
// stop time runs, a signal comes, or marker says that a restart is asked for,
// as brig host enroll does. One that systemd starts again stays only for the
// stops that are due, and s.hold at most: a start that fails at once each time
// would otherwise cut each of them off.
func (s *stopper) stay(ctx context.Context, err error, marker func() (string, bool)) error {
	if err == nil || ctx.Err() != nil {
		return err
	}
	last := errors.Is(err, ErrNoRestart)
	until := time.Now().Add(s.hold)
	check := time.NewTicker(min(stopCheck, s.every))
	defer check.Stop()
	var looked time.Time
	for said := false; ; said = true {
		if looked.IsZero() || time.Since(looked) >= s.every/2 {
			if !s.owes(!last, s.every) {
				return err
			}
			looked = time.Now()
		}
		if !last && time.Now().After(until) {
			return err
		}
		if !said && last {
			s.logf("the agent takes no more commands and stays until the sandboxes that have a stop time are stopped: %s", cleanReason(err))
		}
		select {
		case <-ctx.Done():
			if last {
				return nil
			}
			return err
		case <-check.C:
		}
		if reason, stands := marker(); last && stands && hostlease.RestartOnly(reason) {
			return stopMarkerError(reason)
		}
	}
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
