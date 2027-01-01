// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/internal/profile"
)

// personMark is in every answer of the program below that is about a person.
const personMark = "person-of-the-sign-in"

// signedInUntil is the answer of a program that somebody is signed in to, with
// all that it says of them.
func signedInUntil(until string) string {
	return `printf '%s\n' '{"loggedIn": true, "authMethod": "claude.ai", "email": "` + personMark + `@example.com", "orgName": "` + personMark +
		`", "subscriptionType": "` + personMark + `", "loginExpiresAt": "` + until + `"}'`
}

// far and past are the two sides of the clock of the tests.
var (
	far  = testNow.Add(1000 * time.Hour).UTC().Format(time.RFC3339Nano)
	past = testNow.Add(-1000 * time.Hour).UTC().Format(time.RFC3339Nano)
)

// The word is made of an answer in the shape of the program's alone.
func TestTheSignInIsOneWord(t *testing.T) {
	const person = `"email":"` + personMark + `@example.com"`
	for _, tc := range []struct{ name, out, want string }{
		{"signed out", `{"loggedIn":false,"loginExpiresAt":null}` + "\n\nexit 1\n", "signed_out"},
		{"signed in", `{"loggedIn":true,"loginExpiresAt":"` + far + `",` + person + "}\n\nexit 0\n", "signed_in"},
		{"with no end", `{"loggedIn":true,"loginExpiresAt":null}` + "\nexit 0\n", "signed_in"},
		{"with no word of an end", `{"loggedIn":true}` + "\nexit 0\n", "signed_in"},
		{"expired", `{"loggedIn":true,"loginExpiresAt":"` + past + `",` + person + "}\n\nexit 0\n", "expired"},

		{"nothing", "", "unknown"},
		{"no answer", "\nexit 0\n", "unknown"},
		{"garbage", "\x00\xff" + personMark + "\nexit 0\n", "unknown"},
		{"a word of its own", `"signed_in"` + "\nexit 0\n", "unknown"},
		{"the state as a text", `{"loggedIn":"true"}` + "\nexit 0\n", "unknown"},
		{"a key in capitals", `{"LoggedIn":true}` + "\nexit 0\n", "unknown"},
		{"an end that is no time", `{"loggedIn":true,"loginExpiresAt":"` + personMark + `"}` + "\nexit 0\n", "unknown"},
		{"an end that is a number", `{"loggedIn":true,"loginExpiresAt":1}` + "\nexit 0\n", "unknown"},
		{"two answers", `{"loggedIn":true}{"loggedIn":false}` + "\nexit 0\n", "unknown"},
		{"signed in and a status that says no", `{"loggedIn":true}` + "\nexit 1\n", "unknown"},
		{"signed out and a status that says yes", `{"loggedIn":false}` + "\nexit 0\n", "unknown"},
		{"a crash", `{"loggedIn":true}` + "\nexit 139\n", "unknown"},
		{"cut", `{"loggedIn":true}` + "\nexit 0", "unknown"},
		{"no status", `{"loggedIn":true}`, "unknown"},
		{"too long", `{"loggedIn":true}` + strings.Repeat(" ", signInMax) + "\nexit 0\n", "unknown"},
	} {
		if got := signInState(tc.out, testNow); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// running starts the program with a native sign-in and returns what asks it, on
// the agent's own cadence.
func (x *nativeEnv) running(t *testing.T) (*managedCommander, *termAnswers, *signIns) {
	t.Helper()
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), 1)
	return m, log, newSignIns(x.ops.nativeGuest, newSandboxRecords(x.stateDir, managedConnector), newSandboxHomes(x.stateDir, managedConnector), x.terms, x.clock.now)
}

// asked is how often the program was asked.
func (x *nativeEnv) asked() int {
	b, _ := os.ReadFile(x.guest.path("/asked"))
	return strings.Count(string(b), "x")
}

// The program in the guest is asked, and whatever it does ends in one of the
// four words, in time.
func TestTheProgramIsAskedForItsSignIn(t *testing.T) {
	x := newNativeEnv(t)
	_, _, signs := x.running(t)
	signs.every = 0
	if real, err := exec.LookPath("timeout"); err == nil {
		// The bound in the guest, made shorter: timeout -k 1 8 claude ...
		if err := os.WriteFile(x.guest.path("/bin/timeout"), []byte("#!/bin/bash\nshift 3\nexec '"+real+"' -k 1 0.3 \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, script, want string }{
		{"signed in", signedInUntil(far), "signed_in"},
		{"expired", signedInUntil(past), "expired"},
		{"garbage", "head -c 4096 /dev/urandom", "unknown"},
		{"signed out", signedOut, "signed_out"},
		{"10 MB", signedInUntil(far) + "; head -c 10485760 /dev/zero | tr '\\0' ' '", "unknown"},
		{"an answer again", signedInUntil(far), "signed_in"},
		{"a hang", signedInUntil(far) + "; exec sleep 100", "unknown"},
		{"signed out again", signedOut, "signed_out"},
		{"a crash", signedInUntil(far) + "; kill -SEGV $$", "unknown"},
	} {
		if tc.name == "a hang" && os.Getenv("PATH") != "" {
			if _, err := exec.LookPath("timeout"); err != nil {
				continue
			}
		}
		x.guest.status(t, tc.script)
		began := time.Now()
		signs.askDue(t.Context()).Wait()
		if got := signs.state(testBootID, termStart(1)); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if took := time.Since(began); took > signInLimit {
			t.Errorf("%s took %v", tc.name, took)
		}
	}

	// A guest that does not end what it was asked is not waited for either.
	g, err := x.ops.nativeGuest(x.recordNow(t), signs.homes.path(nativeSandbox))
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := g.ask(t.Context(), "exec sleep 100", 200*time.Millisecond); err == nil || time.Since(began) > 5*time.Second {
		t.Errorf("a guest that hangs is answered %v after %v", err, time.Since(began))
	}

	// Nobody asks a program that ended, and nothing is said of it.
	x.guest.status(t, signedInUntil(far))
	signs.askDue(t.Context()).Wait()
	x.terms.end(testBootID)
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the program did not end")
	}
	before := x.asked()
	signs.askDue(t.Context()).Wait()
	if got := signs.state(testBootID, termStart(1)); got != "unknown" || x.asked() != before {
		t.Errorf("an ended program is %q, after %d more questions", got, x.asked()-before)
	}
}

func (x *nativeEnv) recordNow(t *testing.T) sandboxRecord {
	t.Helper()
	rec, _, err := newSandboxRecords(x.stateDir, managedConnector).read(nativeSandbox)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// One program is asked once in a minute, and never while a question to its boot
// is open, not for a later start either.
func TestTheProgramIsAskedOnceAMinuteAndOneAtATime(t *testing.T) {
	x := newNativeEnv(t)
	m, log, signs := x.running(t)
	if signs.every != time.Minute {
		t.Fatalf("a program is asked every %v", signs.every)
	}
	for range 5 {
		signs.askDue(t.Context()).Wait()
	}
	if n := x.asked(); n != 1 {
		t.Errorf("asked %d times in one minute, want once", n)
	}

	signs.every = 0
	open := x.guest.path("/open")
	signs.mu.Lock()
	signs.of[testBootID].due = time.Time{}
	signs.mu.Unlock()
	x.guest.status(t, `until [ -e '`+open+`' ]; do sleep 0.01; done; `+signedInUntil(far))
	first := signs.askDue(t.Context())
	if !waitFor(t, func() bool { return x.asked() == 2 }) {
		t.Fatal("the program was not asked again")
	}
	signs.askDue(t.Context()).Wait()
	x.terms.end(testBootID)
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the program did not end")
	}
	signs.askDue(t.Context()).Wait()
	checkConfirmed(t, "the next start", answerTo(t, m, log, x.nativeStart("s2", 2, 2)), 2)
	signs.askDue(t.Context()).Wait()
	if n := x.asked(); n != 2 {
		t.Errorf("asked %d times, want no question beside the open one", n)
	}
	if err := os.WriteFile(open, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	first.Wait()
	// The answer was of the program before.
	if got := signs.state(testBootID, termStart(2)); got != "unknown" {
		t.Errorf("the next program has the state %q of the last one", got)
	}
	signs.askDue(t.Context()).Wait()
	if got := signs.state(testBootID, termStart(2)); got != "signed_in" || x.asked() != 3 {
		t.Errorf("the next program is %q after %d questions, want signed_in after 3", got, x.asked())
	}
}

// A look that could not read the records asks nobody again, and takes no state
// back.
func TestALookThatCannotReadKeepsTheSignIns(t *testing.T) {
	x := newNativeEnv(t)
	x.guest.status(t, signedInUntil(far))
	_, _, signs := x.running(t)
	signs.askDue(t.Context()).Wait()
	read := signs.records
	signs.records.dir = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(signs.records.dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, unread := signs.running(); !unread {
		t.Fatal("the records could be read")
	}
	signs.askDue(t.Context()).Wait()
	signs.records = read
	signs.askDue(t.Context()).Wait()
	if got := signs.state(testBootID, termStart(1)); got != "signed_in" || x.asked() != 1 {
		t.Errorf("the state is %q after %d questions, want signed_in after 1", got, x.asked())
	}
}

// A state that is broken says nothing of a program, and one that was never
// written says that there is none.
func TestALookTakesNoStateForNoProgram(t *testing.T) {
	x := newNativeEnv(t)
	signs := newSignIns(x.ops.nativeGuest, newSandboxRecords(x.stateDir, managedConnector), newSandboxHomes(x.stateDir, managedConnector), x.terms, x.clock.now)
	dir := x.terms.path(strings.Repeat("2", 32))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, unread := signs.running(); unread {
		t.Error("a directory without a state counts as one that could not be read")
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, unread := signs.running(); !unread {
		t.Error("a broken state counts as one that was read")
	}
}

// The sign-in outlives its program, so no start without the settings of a
// sign-in follows one in the same boot.
func TestNoOrdinaryStartFollowsANativeOne(t *testing.T) {
	x := newNativeEnv(t)
	m, log, _ := x.running(t)
	x.terms.end(testBootID)
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the program did not end")
	}
	got := answerTo(t, m, log, x.nativeAs("s2", startArgs(2, 2)))
	checkRefused(t, "an ordinary start", got, failureAuthNotIsolated)
	if got.Detail != nativeEarlier || x.active(testBootID) {
		t.Errorf("answered %q, and a program runs: %v", got.Detail, x.active(testBootID))
	}
	// Nor one that failed, as far as the host knows.
	if err := os.RemoveAll(x.terms.path(testBootID)); err != nil {
		t.Fatal(err)
	}
	got = answerTo(t, m, log, x.nativeAs("s4", startArgs(2, 2)))
	checkRefused(t, "an ordinary start after a failed one", got, failureAuthNotIsolated)
	if got.Detail != nativeEarlier {
		t.Errorf("answered %q", got.Detail)
	}
	// It used nothing up.
	checkConfirmed(t, "a native start", answerTo(t, m, log, x.nativeStart("s3", 2, 2)), 2)
}

// A program that was started without a sign-in is not asked, and its report has
// no such key.
func TestAStartWithoutASignInIsNotAsked(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.nativeAs("s1", startArgs(1, 1))), 1)
	records := newSandboxRecords(x.stateDir, managedConnector)
	x.terms.signIns = newSignIns(x.ops.nativeGuest, records, newSandboxHomes(x.stateDir, managedConnector), x.terms, x.clock.now)
	x.terms.signIns.askDue(t.Context()).Wait()
	got, err := x.terms.report(records, nativeSandbox, x.recordNow(t).BootedAt)
	if err != nil || got.SignIn != "" || got.State != controlroom.TerminalRunning || x.asked() != 0 {
		t.Errorf("reported %+v (%v) after %d questions, want no sign-in and none", got, err, x.asked())
	}
}

// Through the whole agent: only the word leaves the guest. What the program says
// of the person is in no log line, report, answer or file of the agent, and the
// next agent asks for itself before its first report.
func TestOnlyTheWordOfTheSignInLeavesTheGuest(t *testing.T) {
	x := newNativeEnv(t)
	x.mr.room.sandboxTerminal = true
	x.cfg.ReportInterval = 50 * time.Millisecond
	x.guest.status(t, signedInUntil(far)+"; echo "+personMark+" >&2")
	last := func(sign string) func() bool {
		want := reportOf("running", 1, `,"sign_in":"`+sign+`"`)
		return func() bool { got := x.terminalsReported(t); return len(got) > 0 && got[len(got)-1] == want }
	}
	x.runDelivering(t, last("signed_in"), x.nativeStart("s1", 1, 1))

	// Another state, so that the next agent cannot have it from the last one.
	x.guest.status(t, signedInUntil(past))
	asked, before := x.asked(), len(x.terminalsReported(t))
	x.runUntil(t, last("expired"))
	fresh := slices.DeleteFunc(x.terminalsReported(t)[before:], func(s string) bool { return s == "" })
	if want := reportOf("running", 1, `,"sign_in":"expired"`); len(fresh) == 0 || fresh[0] != want {
		t.Errorf("the next agent reports %q, want %s first", fresh, want)
	}
	if x.asked() == asked {
		t.Error("the next agent did not ask")
	}

	x.guest.status(t, `echo '`+personMark+`'; exit 1`)
	x.runUntil(t, last("unknown"))

	leaks := func() []string {
		var found []string
		if strings.Contains(x.out.String(), personMark) {
			found = append(found, "the log")
		}
		for _, r := range x.results() {
			if strings.Contains(r.raw, personMark) {
				found = append(found, "an answer")
			}
		}
		x.mr.room.mu.Lock()
		defer x.mr.room.mu.Unlock()
		for _, r := range x.mr.room.reports {
			if strings.Contains(string(r), personMark) {
				found = append(found, "a report")
			}
		}
		return append(found, filesWith(t, x.stateDir, personMark)...)
	}
	if found := leaks(); len(found) != 0 {
		t.Errorf("what the program says of the person is in %q", found)
	}
	for _, call := range x.guest.execs(t) {
		if strings.Contains(call, personMark) {
			t.Error("it is on a command line")
		}
	}
	// The search finds it in each of the four when it is there.
	fmt.Fprintln(x.out, personMark)
	x.mr.room.mu.Lock()
	x.mr.room.reports = append(x.mr.room.reports, []byte(personMark))
	x.mr.room.results = append(x.mr.room.results, roomResult{raw: personMark})
	x.mr.room.mu.Unlock()
	planted := filepath.Join(x.stateDir, "planted")
	if err := os.WriteFile(planted, []byte(personMark), 0o600); err != nil {
		t.Fatal(err)
	}
	if found := leaks(); !slices.Equal(found, []string{"the log", "an answer", "a report", planted}) {
		t.Errorf("the search finds %q, want all four that were planted", found)
	}
}

// The first report waits for a program that hangs no longer than one question
// may take, and not at all when there is none to ask.
func TestTheFirstReportWaitsNoLongerThanOneQuestion(t *testing.T) {
	x := newNativeEnv(t)
	records, homes := newSandboxRecords(x.stateDir, managedConnector), newSandboxHomes(x.stateDir, managedConnector)
	began := time.Now()
	newSignIns(x.ops.nativeGuest, records, homes, x.terms, x.clock.now).first(t.Context())
	if took := time.Since(began); took > time.Second {
		t.Errorf("with no program it waits %v", took)
	}
	_, _, signs := x.running(t)
	if signs.limit != 10*time.Second {
		t.Errorf("a question may take %v, want 10 seconds", signs.limit)
	}
	signs.limit = 50 * time.Millisecond
	// A guest that heeds neither its limit nor the end of the agent.
	release, answered := make(chan struct{}), make(chan struct{})
	signs.guest = func(sandboxRecord, string) (nativeGuest, error) {
		return nativeGuest{ask: func(_ context.Context, _ string, limit time.Duration) (string, error) {
			defer close(answered)
			if limit != signs.limit {
				t.Errorf("the question may take %v, want %v", limit, signs.limit)
			}
			<-release
			return "", context.DeadlineExceeded
		}}, nil
	}
	returned := make(chan struct{})
	go func() { defer close(returned); signs.first(t.Context()) }()
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Error("the first report waits for a program that hangs")
	}
	if got := signs.state(testBootID, termStart(1)); got != "unknown" {
		t.Errorf("a program that hangs is %q", got)
	}
	close(release)
	<-answered
	<-returned
}

// A program that ended by itself is reported with no state of its sign-in, also
// before the agent looks again which programs run.
func TestAnEndedProgramIsReportedWithNoSignIn(t *testing.T) {
	x := newNativeEnv(t)
	_, _, signs := x.running(t)
	x.terms.signIns = signs
	x.guest.status(t, signedInUntil(far))
	signs.askDue(t.Context()).Wait()
	records := newSandboxRecords(x.stateDir, managedConnector)
	signIn := func() string {
		got, err := x.terms.report(records, nativeSandbox, x.recordNow(t).BootedAt)
		if err != nil || got == nil {
			t.Fatalf("reported %+v (%v)", got, err)
		}
		return got.State + " " + got.SignIn
	}
	if got := signIn(); got != "running signed_in" {
		t.Fatalf("the program that runs is reported %q", got)
	}
	x.terms.end(testBootID)
	if !waitFor(t, func() bool { return !x.active(testBootID) }) {
		t.Fatal("the program did not end")
	}
	if got := signIn(); got != "exited unknown" {
		t.Errorf("the program that ended is reported %q, want exited unknown", got)
	}
}

// The capability is announced beside terminal_v1 alone, by a host whose
// claude-code profile keeps the program's state in guest memory.
func TestOnlyAHostThatCanServeANativeSignInAnnouncesIt(t *testing.T) {
	x := newNativeEnv(t)
	m := x.nativeCommander(t, &termAnswers{})
	if got := m.capabilities(); !slices.Equal(got, []string{"sandbox_policy", "terminal_v1", "native_auth_v1"}) {
		t.Errorf("a host that serves it announces %q", got)
	}
	m.native = nil
	if got := m.capabilities(); !slices.Equal(got, []string{"sandbox_policy", "terminal_v1"}) {
		t.Errorf("a host that does not announces %q", got)
	}
	m.native, m.terminal = x.cfg.contain.native, nil
	if got := m.capabilities(); !slices.Equal(got, []string{"sandbox_policy"}) {
		t.Errorf("a host without a terminal announces %q", got)
	}

	if !nativeProfileReady() {
		t.Error("the shipped profile is not one that a sign-in can be served on")
	}
	body := "name: claude-code\nimage: img\nguestHome: /root\nbinary: claude\nmem: 1024\ncpus: 1\n"
	if err := os.WriteFile(filepath.Join(profile.Dir(), "claude-code.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	if nativeProfileReady() {
		t.Error("a profile that keeps the program's state in the home is taken for one")
	}
	// The tests after this one have the shipped profile again.
	if err := os.Remove(filepath.Join(profile.Dir(), "claude-code.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
}

// The agent on hull announces it by the profile it finds.
func TestTheAgentAnnouncesTheNativeSignInByItsProfile(t *testing.T) {
	for _, ready := range []bool{true, false} {
		m := newManagedCmdEnv(t)
		m.cfg.contain.nativeReady = func() bool { return ready }
		if ready {
			m.mr.room.pollWant = nativePollBody
		}
		m.runUntil(t, func() bool { return m.polls() >= 2 })
	}
}
