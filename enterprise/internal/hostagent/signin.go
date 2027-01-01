// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
)

const (
	// signInEvery is the least time between two questions to one program, from
	// start to start, and signInLimit how long one may take.
	signInEvery = time.Minute
	signInLimit = 10 * time.Second
	// signInLook is how often the agent looks which programs are due.
	signInLook = time.Second
	// signInMax bounds the answer. The guest cuts it, and so does this host.
	signInMax = 64 << 10
)

// signIns asks the program of each native start that runs whether a person is
// signed in to it. It keeps one word of the answer for each boot, in memory
// alone, and drops the rest at once: the program answers with the e-mail
// address, the organization and the plan of the person.
type signIns struct {
	guest   func(rec sandboxRecord, home string) (nativeGuest, error)
	records sandboxRecords
	homes   sandboxHomes
	terms   *terminals
	now     func() time.Time
	// every is signInEvery, look signInLook and limit signInLimit.
	every, look, limit time.Duration

	mu sync.Mutex
	of map[string]*signIn // by boot id
}

// signIn is what the agent holds of one boot. There is one for a boot and not
// for a start, so that a question of an earlier start still open holds the next
// one back.
type signIn struct {
	start string
	state string
	guest *nativeGuest
	due   time.Time
	busy  bool
}

func newSignIns(guest func(sandboxRecord, string) (nativeGuest, error), records sandboxRecords, homes sandboxHomes, terms *terminals, now func() time.Time) *signIns {
	return &signIns{guest: guest, records: records, homes: homes, terms: terms, now: now,
		every: signInEvery, look: signInLook, limit: signInLimit, of: map[string]*signIn{}}
}

// state is the word for the start of boot. It is unknown for one that does not
// run: nobody asks it any more.
func (s *signIns) state(boot, start string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.of[boot]; e != nil && e.start == start {
		return e.state
	}
	return controlroom.SignInUnknown
}

// watch asks each program that is due until ctx ends.
func (s *signIns) watch(ctx context.Context) {
	tick := time.NewTicker(s.look)
	defer tick.Stop()
	for {
		s.askDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// first asks every program that an earlier agent left running, and waits for
// the answers, so that the first report of this agent has a state of its own to
// send. It waits no longer than one question may take, and not at all when none
// runs.
func (s *signIns) first(ctx context.Context) {
	answered := make(chan struct{})
	open := s.askDue(ctx)
	go func() { defer close(answered); open.Wait() }()
	limit := time.NewTimer(s.limit)
	defer limit.Stop()
	select {
	case <-answered:
	case <-limit.C:
	case <-ctx.Done():
	}
}

// askDue begins the questions that are due, and returns what ends with them.
func (s *signIns) askDue(ctx context.Context) *sync.WaitGroup {
	var open sync.WaitGroup
	running, unread := s.running()
	s.mu.Lock()
	defer s.mu.Unlock()
	for boot, e := range s.of {
		// What could not be read says nothing of the boot: without its entry, the
		// next look would ask the program again at once.
		if _, ok := running[boot]; ok || unread {
			continue
		}
		if e.start = ""; !e.busy {
			delete(s.of, boot)
		}
	}
	for boot, rec := range running {
		last := rec.Terminal.last()
		e := s.of[boot]
		if e == nil {
			e = &signIn{}
			s.of[boot] = e
		}
		if e.start != last.Start {
			e.start, e.state, e.guest, e.due = last.Start, controlroom.SignInUnknown, nil, time.Time{}
		}
		if e.busy || time.Now().Before(e.due) {
			continue
		}
		e.busy, e.due = true, time.Now().Add(s.every)
		guest := e.guest
		open.Go(func() { s.askOne(ctx, e, rec, last.Start, guest) })
	}
	return &open
}

// running are the records of the boots whose last start is native and runs.
// unread is set when something could not be read, so one can be missing.
func (s *signIns) running() (out map[string]sandboxRecord, unread bool) {
	out = map[string]sandboxRecord{}
	boots, err := s.terms.boots()
	if err != nil {
		return out, true
	}
	// Before the records are read, since mostly none runs.
	up := map[string]string{}
	for _, boot := range boots {
		st, err := termsup.Inspect(s.terms.path(boot))
		if err != nil {
			// No state is no program, as stateOf has it.
			unread = unread || !errors.Is(err, fs.ErrNotExist)
		} else if st.Status == termsup.Running {
			up[boot] = st.StartID
		}
	}
	if len(up) == 0 {
		return out, unread
	}
	names, err := s.records.names()
	if err != nil {
		return out, true
	}
	for _, name := range names {
		rec, ok, err := s.records.read(name)
		unread = unread || err != nil
		if last := rec.Terminal.last(); err == nil && ok && last.native() && up[rec.BootID] == last.Start {
			out[rec.BootID] = rec
		}
	}
	return out, unread
}

// askOne asks the program of the start of rec once, and keeps the word.
func (s *signIns) askOne(ctx context.Context, e *signIn, rec sandboxRecord, start string, guest *nativeGuest) {
	state := controlroom.SignInUnknown
	if guest == nil {
		// Once for a start: the program that runs does not change with the
		// profile.
		if g, err := s.guest(rec, s.homes.path(rec.Sandbox)); err == nil {
			guest = &g
		}
	}
	if guest != nil {
		// The error can hold words of the guest, so it is dropped as well.
		if out, err := guest.ask(ctx, signInScript, s.limit); err == nil {
			state = signInState(out, s.now())
		}
	}
	s.mu.Lock()
	e.busy = false
	changed := e.start == start && e.state != state
	if e.start == start {
		e.state, e.guest = state, guest
	}
	s.mu.Unlock()
	if changed {
		s.terms.changed()
	}
}

// signInScript asks the program for its sign-in, and prints the answer and the
// status it exited with. One byte more than signInMax is let through, so that
// an answer that was cut is seen to be.
const signInScript = `timeout -k 1 8 claude auth status </dev/null 2>/dev/null | head -c 65537
printf '\nexit %s\n' "${PIPESTATUS[0]}"`

var signInExit = regexp.MustCompile(`\nexit ([01])\n$`)

// signInState is the one word of out, the answer of signInScript, at now. The
// program says with a JSON object and its exit status whether somebody is
// signed in, and when that sign-in ends for good. It goes on to say that
// somebody is after that time, so expired is judged here. Anything else than
// such an answer is unknown.
func signInState(out string, now time.Time) string {
	exit := signInExit.FindStringSubmatchIndex(out)
	if exit == nil || exit[0] > signInMax {
		return controlroom.SignInUnknown
	}
	in, until, err := parseSignIn(out[:exit[0]])
	switch {
	case err != nil || in != (out[exit[2]:exit[3]] == "0"):
		return controlroom.SignInUnknown
	case !in:
		return controlroom.SignInSignedOut
	case !until.IsZero() && !now.Before(until):
		return controlroom.SignInExpired
	}
	return controlroom.SignInSignedIn
}

var errSignInShape = errors.New("the answer has another shape")

// parseSignIn reads the two keys of the answer that the word is made of. The
// others are not looked at. The errors of the decoder can quote the answer, so
// the caller drops them.
func parseSignIn(s string) (in bool, until time.Time, err error) {
	dec := json.NewDecoder(strings.NewReader(s))
	var all map[string]json.RawMessage
	if err := dec.Decode(&all); err != nil {
		return false, until, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return false, until, errSignInShape
	}
	switch string(all["loggedIn"]) {
	case "true":
		in = true
	case "false":
	default:
		return false, until, errSignInShape
	}
	if v, ok := all["loginExpiresAt"]; ok && !bytes.Equal(v, []byte("null")) {
		err = json.Unmarshal(v, &until)
	}
	return in, until, err
}
