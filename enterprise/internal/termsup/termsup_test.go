// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"golang.org/x/sys/unix"
)

// The test binary is the supervisor, and the launcher that starts one, when its
// first argument names either.
const (
	superviseArg = "termsup-supervise"
	launchArg    = "termsup-launch"
)

// setup is what a test changes in the supervisor's process.
type setup struct {
	HangUp, Terminate, Kill, Exit time.Duration
	// Probe is where that process puts its command line, its environment, its
	// log and the error of Run.
	Probe string
	UID   int
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case superviseArg:
			os.Exit(superviseMain(os.Args[2], os.Args[3]))
		case launchArg:
			// dir, setup and script: start a supervisor, then wait to be killed.
			// It ignores SIGHUP, as an agent under nohup does.
			signal.Ignore(syscall.SIGHUP)
			var su setup
			_ = json.Unmarshal([]byte(os.Args[3]), &su)
			if _, err := Start(os.Args[2], shJob(startID(1), os.Args[4]), supervisorArgv(os.Args[2], su)); err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			fmt.Println("started")
			select {}
		}
	}
	os.Exit(m.Run())
}

func superviseMain(dir, blob string) int {
	var su setup
	if json.Unmarshal([]byte(blob), &su) != nil {
		return 2
	}
	hangUpGrace, terminateGrace, killGrace, exitGrace, allowedUID = su.HangUp, su.Terminate, su.Kill, su.Exit, su.UID
	probe, err := os.OpenFile(su.Probe, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 2
	}
	os.Stdout, os.Stderr = probe, probe
	log.SetOutput(probe)
	fmt.Fprintln(probe, strings.Join(append(os.Args, os.Environ()...), "\n"))
	program := func(ctx context.Context, job Job, slave *os.File, started func(*os.Process)) (Exit, error) {
		fmt.Fprintf(probe, "\ndumpable: %d\n", dumpable())
		return testProgram(ctx, job, slave, func(p *os.Process) {
			fmt.Fprintf(probe, "\nprogram: %d\n", p.Pid)
			started(p)
		})
	}
	if err := Run(context.Background(), dir, os.Stdin, program); err != nil {
		fmt.Fprintln(probe, "Run:", err)
		return 1
	}
	return 0
}

// testProgram is the fake runtime: the program runs on the host. A few names
// are not run but play a runtime that is slow or misbehaves.
func testProgram(ctx context.Context, job Job, slave *os.File, started func(*os.Process)) (Exit, error) {
	switch job.Argv[0] {
	case "never-returns":
		_, _ = slave.WriteString("ready")
		select {}
	case "slow-to-start":
		<-ctx.Done()
	case "started-late":
		// The program runs for a time before the supervisor is told of it.
		job.Argv = job.Argv[1:]
		tell := started
		started = func(p *os.Process) { time.Sleep(200 * time.Millisecond); tell(p) }
	case "loses-the-exit":
		_, _ = RunOn(ctx, slave, []string{"true"}, nil, started)
		return Exit{}, errors.New("lost")
	}
	env := []string{"PATH=" + os.Getenv("PATH")}
	for _, v := range job.Env {
		env = append(env, v.Name+"="+v.Value.Reveal())
	}
	return RunOn(ctx, slave, job.Argv, env, started)
}

func supervisorArgv(dir string, su setup) []string {
	exe, _ := os.Executable()
	blob, _ := json.Marshal(su)
	return []string{exe, superviseArg, dir, string(blob)}
}

type session struct {
	t   *testing.T
	dir string
	su  setup
}

// newSession has a short path, as a socket's is bounded and t.TempDir holds the
// name of the test.
func newSession(t *testing.T) *session {
	t.Helper()
	base, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	s := &session{t, filepath.Join(base, "s"), setup{
		HangUp: 5 * time.Second, Terminate: 5 * time.Second, Kill: 5 * time.Second, Exit: 5 * time.Second,
		Probe: filepath.Join(base, "probe"), UID: os.Getuid(),
	}}
	t.Cleanup(func() {
		if st, err := Inspect(s.dir); err == nil && runs(st.PID) {
			// The program first: one that ignores a hang up would live on.
			if st.active() {
				if pid := s.programPID(); pid > 1 {
					_ = syscall.Kill(-pid, syscall.SIGKILL)
				}
			}
			_ = syscall.Kill(st.PID, syscall.SIGKILL)
			s.waitGone(st)
		}
		if t.Failed() {
			// Only what Run said: the probe also holds the environment, and with
			// it whatever tokens the person or the CI job that runs this has.
			b, _ := os.ReadFile(s.su.Probe)
			for line := range strings.Lines(string(b)) {
				if strings.HasPrefix(line, "Run: ") {
					t.Log(line)
				}
			}
		}
		_ = os.RemoveAll(base)
	})
	return s
}

func (s *session) start(job Job) State {
	s.t.Helper()
	st, err := Start(s.dir, job, supervisorArgv(s.dir, s.su))
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

func mustInspect(t *testing.T, dir string) State {
	t.Helper()
	st, err := Inspect(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (s *session) waitGone(st State) {
	s.t.Helper()
	eventually(s.t, "the supervisor goes away", func() bool { return !runs(st.PID) })
}

// runs reports whether pid is a process, by a signal, as the lock of a
// supervisor is removed by the next start.
func runs(pid int) bool { return pid > 1 && syscall.Kill(pid, 0) == nil }

// programPID is the pid that the program of a started session was given.
func (s *session) programPID() (pid int) {
	b, _ := os.ReadFile(s.su.Probe)
	for line := range strings.Lines(string(b)) {
		_, _ = fmt.Sscanf(line, "program: %d", &pid)
	}
	return pid
}

// ended waits for the program to end and returns what is recorded.
func (s *session) ended() State {
	s.t.Helper()
	var st State
	eventually(s.t, "the program ends", func() bool {
		var err error
		if st, err = Inspect(s.dir); err != nil {
			s.t.Fatal(err)
		}
		return !st.active()
	})
	return st
}

func (s *session) dial() *Client {
	s.t.Helper()
	c, err := Dial(s.dir)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { c.Close() })
	return c
}

func (s *session) send(c *Client, m Message) {
	s.t.Helper()
	if err := c.Send(m); err != nil {
		s.t.Fatalf("send %T: %v", m, err)
	}
}

// watch reads what the supervisor sends to one subscriber.
type watch struct {
	s *session
	*Client
	out     []byte
	next    int64
	notHeld []int64
	reports []Status
	exit    *Exit
}

func (s *session) watch(offset int64) *watch {
	s.t.Helper()
	w := &watch{s: s, Client: s.dial(), next: offset}
	s.send(w.Client, Subscribe{offset})
	return w
}

// step takes one message, and checks that the output is continuous but for
// what a NotHeld says.
func (w *watch) step() error {
	w.s.t.Helper()
	timer := time.AfterFunc(30*time.Second, func() { w.Close() })
	defer timer.Stop()
	m, err := w.Next()
	if err != nil {
		return err
	}
	switch m := m.(type) {
	case Output:
		if m.Offset != w.next || len(m.Data) == 0 {
			w.s.t.Fatalf("%d bytes at offset %d, want them at %d", len(m.Data), m.Offset, w.next)
		}
		w.out = append(w.out, m.Data...)
		w.next += int64(len(m.Data))
	case NotHeld:
		if m.First <= w.next {
			w.s.t.Fatalf("offset %d is said not to be held, with %d the first", w.next, m.First)
		}
		w.notHeld = append(w.notHeld, m.First)
		w.next = m.First
	case Report:
		w.reports = append(w.reports, m.Status)
	case Exit:
		w.exit = &m
	default:
		w.s.t.Fatalf("the supervisor sent %#v", m)
	}
	return nil
}

func (w *watch) until(text string) {
	w.s.t.Helper()
	for !strings.Contains(string(w.out), text) {
		if err := w.step(); err != nil {
			w.s.t.Fatalf("waiting for %q after %.300q: %v", text, w.out, err)
		}
	}
}

func (w *watch) untilExit() Exit {
	w.s.t.Helper()
	for w.exit == nil {
		if err := w.step(); err != nil {
			w.s.t.Fatalf("waiting for the exit after %.300q: %v", w.out, err)
		}
	}
	return *w.exit
}

// loop is a script that waits for its traps to run.
const loop = `while :; do sleep 0.02; done`

func TestConcurrentStartsRunOneProgram(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	runs := filepath.Join(filepath.Dir(s.dir), "runs")
	job := shJob(startID(1), "echo ran >> "+runs+"; read x")
	type result struct {
		st  State
		err error
	}
	results := make(chan result)
	const n = 20
	for range n {
		go func() {
			st, err := Start(s.dir, job, supervisorArgv(s.dir, s.su))
			results <- result{st, err}
		}()
	}
	pids := map[int]bool{}
	for range n {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		pids[r.st.PID] = true
	}
	if len(pids) != 1 {
		t.Errorf("the starts name %d supervisors", len(pids))
	}
	w := s.watch(0)
	s.send(w.Client, Input{[]byte("\n")})
	w.untilExit()
	if b, _ := os.ReadFile(runs); string(b) != "ran\n" {
		t.Errorf("the program ran as %q, want once", b)
	}
}

// One start id starts one program for good. Another is refused while a program
// runs and takes the directory over afterwards, also from a supervisor that
// still waits for a client to read the end.
func TestStartIDs(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.su.Exit = 500 * time.Millisecond
	runs := filepath.Join(filepath.Dir(s.dir), "runs")
	job := shJob(startID(1), "echo one >> "+runs+"; read x; exit 4")
	first := s.start(job)
	if again := s.start(job); again.PID != first.PID || !again.active() {
		t.Errorf("a second start gave %+v, want %+v", again, first)
	}
	next := shJob(startID(2), "echo two >> "+runs+"; read x")
	next.Generation = 2
	if _, err := Start(s.dir, next, supervisorArgv(s.dir, s.su)); !errors.Is(err, ErrRunning) {
		t.Errorf("another start id while one runs: %v", err)
	}
	c := s.dial()
	s.send(c, Input{[]byte("\n")})
	s.ended()
	c.Close()
	if again := s.start(job); again.Status != Exited || again.ExitCode != 4 {
		t.Errorf("a start of a program that ended gave %+v", again)
	}
	reused := next
	reused.Generation = 1
	if _, err := Start(s.dir, reused, supervisorArgv(s.dir, s.su)); !errors.Is(err, ErrGeneration) {
		t.Errorf("another start id with the generation of the last: %v", err)
	}
	second := s.start(next)
	if second.PID == first.PID || second.Generation != 2 {
		t.Errorf("the next start gave %+v", second)
	}
	// The first supervisor goes, and leaves the socket of the second alone.
	s.waitGone(first)
	w := s.watch(0)
	s.send(w.Client, Input{[]byte("\n")})
	w.untilExit()
	if b, _ := os.ReadFile(runs); string(b) != "one\ntwo\n" {
		t.Errorf("the programs ran as %q", b)
	}
	// A late repeat of the first start runs nothing.
	if _, err := Start(s.dir, job, supervisorArgv(s.dir, s.su)); !errors.Is(err, ErrGeneration) {
		t.Errorf("the first start after the second: %v", err)
	}
	s.waitGone(second)
	if _, err := os.Lstat(filepath.Join(s.dir, socketName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the last supervisor left its socket: %v", err)
	}
}

// The program lives on when the process that started it is killed. A new client
// reads what it wrote before and types into it, and a hang up arrives although
// the killed process ignored SIGHUP.
func TestProgramOutlivesTheProcessThatStartedIt(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	exe, _ := os.Executable()
	blob, _ := json.Marshal(s.su)
	launcher := exec.Command(exe, launchArg, s.dir, string(blob),
		`echo before; read x; echo "typed $x"; trap 'echo hung up; exit 6' HUP; echo ready; `+loop)
	out, err := launcher.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := launcher.Start(); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 100)
	n, _ := out.Read(line)
	_ = launcher.Process.Kill()
	_ = launcher.Wait()
	if string(line[:n]) != "started\n" {
		t.Fatalf("the launcher said %q", line[:n])
	}
	if st, err := Inspect(s.dir); err != nil || !st.active() {
		t.Fatalf("after the launcher was killed: %+v, %v", st, err)
	}
	w := s.watch(0)
	w.until("before\r\n")
	s.send(w.Client, Input{[]byte("hello\n")})
	w.until("typed hello\r\n")
	w.until("ready\r\n")
	s.send(w.Client, HangUp)
	if e := w.untilExit(); e != (Exit{ByExit, 6}) || !strings.Contains(string(w.out), "hung up") {
		t.Errorf("exit %+v, output %q", e, w.out)
	}
}

// A client that drops in the middle of the output and subscribes from where it
// was gets every byte once.
func TestOutputIsContinuousAcrossConnections(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	const lines = 100000 // under 1 MiB, so all of it stays held
	// Newlines are sent as they are: the terminal of macOS can write the added
	// carriage return twice when its buffer is full.
	s.start(shJob(startID(1), fmt.Sprintf("stty -onlcr; seq 1 %d; echo end; read x", lines)))
	var all []byte
	drops := 0
	for !strings.HasSuffix(string(all), "end\n") {
		w := s.watch(int64(len(all)))
		for range 3 {
			if strings.HasSuffix(string(all)+string(w.out), "end\n") {
				break
			}
			if err := w.step(); err != nil {
				t.Fatal(err)
			}
		}
		if len(w.notHeld) != 0 {
			t.Fatalf("bytes from %d are not held", len(all))
		}
		all = append(all, w.out...)
		w.Close()
		drops++
	}
	var want strings.Builder
	for i := 1; i <= lines; i++ {
		fmt.Fprintf(&want, "%d\n", i)
	}
	if string(all) != want.String()+"end\n" || drops < 3 {
		t.Errorf("%d bytes over %d connections, want %d", len(all), drops, want.Len()+4)
	}
}

// A client that never reads holds up nobody: the program writes 100 MiB and
// goes on, and what the supervisor holds of it is the size of the ring.
func TestAStalledClientDoesNotBlockTheProgram(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	const zeros = 100 << 20
	const printed = int64(len("ready\r\n") + zeros)
	s.start(shJob(startID(1), fmt.Sprintf("stty -echo; echo ready; read x; head -c %d /dev/zero; read x; exit 5", zeros)))
	stalled := s.dial()
	s.send(stalled, Subscribe{0})
	live := s.watch(0)
	live.until("ready\r\n") // no echo from here on
	s.send(live.Client, Input{[]byte("\n")})
	// The second read of the script is reached once all is written, so a line
	// that is typed then ends it.
	s.send(live.Client, Input{[]byte("\n")})
	live.Close()
	st := s.ended()
	if st.Status != Exited || st.ExitCode != 5 {
		t.Fatalf("the program ended as %+v", st)
	}
	late := s.watch(0)
	if e := late.untilExit(); e.Code != 5 {
		t.Errorf("exit %+v", e)
	}
	if late.next != printed || len(late.out) != ringBytes || len(late.notHeld) != 1 || late.notHeld[0] != printed-ringBytes {
		t.Errorf("the output ends at %d, with %d bytes held from %v; want %d, %d and %d",
			late.next, len(late.out), late.notHeld, printed, ringBytes, printed-ringBytes)
	}
	// The stalled client reads at last. It gets what was already on its way, is
	// told what it missed, and then gets the rest.
	w := &watch{s: s, Client: stalled}
	if e := w.untilExit(); e.Code != 5 || len(w.notHeld) == 0 || w.next != printed {
		t.Errorf("the stalled client: exit %+v, not held %v, end %d", e, w.notHeld, w.next)
	}
}

// Generations count within a boot.
func TestANewBootCountsFromTheFirstGeneration(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.su.Exit = 0
	job := shJob(startID(1), "exit 1")
	job.Generation = 7
	s.waitGone(s.start(job))
	job = shJob(startID(2), "exit 2")
	job.BootID = strings.Repeat("0b", 16)
	s.start(job)
	if st := s.ended(); st.Generation != 1 || st.ExitCode != 2 {
		t.Errorf("the first start of the next boot ended as %+v", st)
	}
	s.waitGone(mustInspect(t, s.dir))
	// Nothing here tells an earlier boot from a later one. That is the caller's.
	job.StartID, job.BootID = startID(3), strings.Repeat("0a", 16)
	if st := s.start(job); st.BootID != job.BootID {
		t.Errorf("a start for the earlier boot gave %+v", st)
	}
	s.ended()
}

// A client that never subscribed does not hold the supervisor once a subscriber
// has read the exit, and is told of the end too.
func TestAClientThatNeverSubscribedHoldsNothingUp(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.su.Exit = time.Minute // longer than waitGone waits
	st := s.start(shJob(startID(1), "echo ready; read x"))
	idle := s.dial()
	w := s.watch(0)
	w.until("ready")
	s.send(w.Client, Input{[]byte("\n")})
	w.untilExit()
	s.waitGone(st)
	var last Status
	for {
		m, err := idle.Next()
		if err != nil {
			break
		}
		if r, ok := m.(Report); ok {
			last = r.Status
		}
	}
	if last != Exited {
		t.Errorf("the client that did not subscribe was last told %q", last)
	}
}

// Input that waits for room is given up when its client goes. What that client
// typed later is not queued either: it would follow a hole.
func TestWaitingInputEndsWithItsClient(t *testing.T) {
	t.Parallel()
	base, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(base, "sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	far, err := net.DialUnix("unix", nil, ln.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	// Unread bytes must not hide the end.
	if _, err := far.Write([]byte("unread")); err != nil {
		t.Fatal(err)
	}
	s := &supervisor{pending: make([]byte, maxPending)}
	s.cond = sync.NewCond(&s.mu)
	c := &client{conn: near}
	done := make(chan struct{})
	go func() { defer close(done); s.queueInput(c, []byte("first")) }()
	select {
	case <-done:
		t.Fatal("the input did not wait for room")
	case <-time.After(hungUpCheck + 500*time.Millisecond):
	}
	far.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the input still waits, and its client has gone")
	}
	s.pending = nil
	s.queueInput(c, []byte("second"))
	if len(s.pending) != 0 {
		t.Errorf("%q was queued for a client that has gone", s.pending)
	}
}

// While the program does not read, input waits, and a client that sends none is
// still served: it reads output and can end the program. Input of another client
// would wait too, as all share one queue.
func TestInputNobodyReadsHoldsUpOnlyItsSender(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(shJob(startID(1), "stty raw -echo; echo ready; exec sleep 100"))
	w := s.watch(0)
	w.until("ready")
	flood := s.dial()
	sent := make(chan error, 1)
	go func() {
		var err error
		for i := 0; i < 200 && err == nil; i++ {
			err = flood.Send(Input{make([]byte, MaxInput)})
		}
		sent <- err
	}()
	select {
	case err := <-sent:
		t.Fatalf("12 MiB of input was taken: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	s.send(w.Client, Terminate)
	if e := w.untilExit(); e != (Exit{BySignal, int(syscall.SIGTERM)}) {
		t.Errorf("exit %+v", e)
	}
	flood.Close()
	<-sent
}

func TestInputOfSeveralClientsArrives(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(shJob(startID(1), "stty -echo; echo ready; read a; read b; echo \"$a-$b\""))
	w, other := s.watch(0), s.watch(0)
	w.until("ready")
	s.send(w.Client, Input{[]byte("one\n")})
	// A message on one connection is not ordered with one on another until the
	// first has arrived.
	time.Sleep(200 * time.Millisecond)
	s.send(other.Client, Input{[]byte("two\n")})
	w.untilExit()
	other.untilExit()
	if !strings.Contains(string(w.out), "one-two") || string(w.out) != string(other.out) {
		t.Errorf("the clients read %q and %q", w.out, other.out)
	}
}

func TestResizeAndSignalsReachTheProgram(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	// The terminal's interrupt character is not ^C here. The signal goes to the
	// whole group, so the child sees SIGTERM as well.
	s.start(shJob(startID(1), `stty intr ^X; stty size
trap 'stty size' WINCH
trap 'echo got INT' INT
trap 'echo got HUP' HUP
trap 'echo got TERM' TERM
(trap '' INT HUP; trap 'echo child TERM; exit' TERM; echo child ready; `+loop+`) &
echo ready; `+loop))
	w := s.watch(0)
	w.until("24 80\r\n")
	w.until("child ready\r\n")
	w.until("\nready\r\n")
	s.send(w.Client, Resize{132, 50})
	w.until("50 132\r\n")
	s.send(w.Client, Interrupt)
	w.until("got INT\r\n")
	s.send(w.Client, HangUp)
	w.until("got HUP\r\n")
	s.send(w.Client, Terminate)
	w.until("got TERM\r\n")
	w.until("child TERM\r\n")
	if st, err := Inspect(s.dir); err != nil || !st.active() {
		t.Errorf("a program that handles the signals: %+v, %v", st, err)
	}
}

// How a program ends is recorded, told to a client that comes once it has
// ended, and the output is there up to its last byte.
func TestTheEndIsRecordedAndTold(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		argv []string
		want Exit
		out  string
	}{
		"an exit":        {[]string{"sh", "-c", "echo last words; exit 3"}, Exit{ByExit, 3}, "last words\r\n"},
		"a signal":       {[]string{"sh", "-c", "echo last words; kill -9 $$"}, Exit{BySignal, 9}, "last words\r\n"},
		"not started":    {[]string{"/nonexistent/program"}, Exit{NotStarted, -1}, ""},
		"a process left": {[]string{"sh", "-c", "trap '' HUP; sleep 3 & echo last words"}, Exit{ByExit, 0}, "last words\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSession(t)
			job := shJob(startID(1), "")
			job.Argv = tc.argv
			started := s.start(job)
			st := s.ended()
			if st.Status != Exited || st.ExitKind != tc.want.Kind || st.ExitCode != tc.want.Code ||
				st.Session != job.Session || st.BootID != job.BootID || st.Generation != 1 || st.StartID != job.StartID {
				t.Errorf("recorded %+v, want %+v", st, tc.want)
			}
			w := s.watch(0)
			if e := w.untilExit(); e != tc.want || string(w.out) != tc.out || w.reports[len(w.reports)-1] != Exited {
				t.Errorf("told %+v after %q and %v", e, w.out, w.reports)
			}
			w.Close()
			// The exit is read, so the supervisor does not wait for ExitGrace.
			s.waitGone(started)
			if _, err := Dial(s.dir); err == nil {
				t.Error("a supervisor that has gone still answers")
			}
		})
	}
}

// End asks with SIGHUP, then SIGTERM, then SIGKILL. A program that none of them
// is seen to end is lost, never exited.
func TestEnd(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		argv []string
		want State
	}{
		"hang up":        {[]string{"sh", "-c", "echo ready; exec sleep 100"}, State{Status: Exited, ExitKind: BySignal, ExitCode: 1}},
		"terminate":      {[]string{"sh", "-c", "trap '' HUP; echo ready; exec sleep 100"}, State{Status: Exited, ExitKind: BySignal, ExitCode: 15}},
		"kill":           {[]string{"sh", "-c", "trap '' HUP TERM; echo ready; exec sleep 100"}, State{Status: Exited, ExitKind: BySignal, ExitCode: 9}},
		"a last word":    {[]string{"sh", "-c", "trap 'exit 7' HUP; echo ready; " + loop}, State{Status: Exited, ExitKind: ByExit, ExitCode: 7}},
		"known late":     {[]string{"started-late", "sh", "-c", "trap 'exit 8' HUP; echo ready; " + loop}, State{Status: Exited, ExitKind: ByExit, ExitCode: 8}},
		"never returns":  {[]string{"never-returns", "ready"}, State{Status: Lost}},
		"before a start": {[]string{"slow-to-start"}, State{Status: Exited, ExitKind: NotStarted, ExitCode: -1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSession(t)
			s.su.HangUp, s.su.Terminate, s.su.Kill = 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
			if tc.want.ExitKind == ByExit {
				s.su.HangUp = 5 * time.Second
			}
			job := shJob(startID(1), "")
			job.Argv = tc.argv
			s.start(job)
			w := s.watch(0)
			if strings.Contains(strings.Join(tc.argv, " "), "ready") {
				w.until("ready")
			}
			s.send(w.Client, End{})
			s.send(w.Client, End{})
			st := s.ended()
			if st.Status != tc.want.Status || st.ExitKind != tc.want.ExitKind || st.ExitCode != tc.want.ExitCode {
				t.Errorf("recorded %+v, want %+v", st, tc.want)
			}
			for w.step() == nil {
			}
			if last := w.reports[len(w.reports)-1]; last != tc.want.Status || (w.exit != nil) != (last == Exited) {
				t.Errorf("told %v and the exit %+v", w.reports, w.exit)
			}
		})
	}
}

// A Program that fails after it started the program cannot say how that ended.
func TestAnUnknownEndIsLost(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	job := shJob(startID(1), "")
	job.Argv = []string{"loses-the-exit"}
	s.start(job)
	if st := s.ended(); st.Status != Lost || st.ExitKind != "" {
		t.Errorf("recorded %+v, want lost", st)
	}
}

func TestSigtermToTheSupervisorIsAnEnd(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	st := s.start(shJob(startID(1), "echo ready; exec sleep 100"))
	w := s.watch(0)
	w.until("ready")
	if err := syscall.Kill(st.PID, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if e := w.untilExit(); e != (Exit{BySignal, 1}) {
		t.Errorf("exit %+v", e)
	}
}

// A supervisor that is killed leaves a state that says running, which is
// answered as lost. The directory then takes a new start.
func TestAKilledSupervisorIsLost(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	job := shJob(startID(1), "echo ready; exec sleep 100")
	st := s.start(job)
	w := s.watch(0)
	w.until("ready")
	if err := syscall.Kill(st.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if got := s.ended(); got.Status != Lost || got.ExitKind != "" {
		t.Errorf("Inspect = %+v, want lost", got)
	}
	// Its client gets what was on its way, and then the end of the connection.
	for w.step() == nil {
	}
	if last := w.reports[len(w.reports)-1]; w.exit != nil || last == Lost || last == Exited {
		t.Errorf("a killed supervisor told %v and the exit %+v", w.reports, w.exit)
	}
	if again := s.start(job); again.Status != Lost {
		t.Errorf("the same start id gave %+v, want lost", again)
	}
	next := shJob(startID(2), "echo second; read x")
	next.Generation = 2
	s.start(next)
	s.watch(0).until("second")
}

// A program that outlives its supervisor does not hold the lock, and neither
// does what that program started: the supervisor reads as gone while they run.
// The program is a child of the runtime's client in the real thing, and of the
// supervisor here, which hands both the same descriptors.
func TestAProgramThatOutlivesItsSupervisorDoesNotHoldTheLock(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	st := s.start(shJob(startID(1), `trap '' HUP; sleep 100 & echo ready; `+loop))
	s.watch(0).until("ready")
	// Before the kill, as the supervisor writes the pid. Without one, the signal
	// below would go to the process group of this test.
	program := 0
	eventually(t, "the supervisor writes the pid of the program", func() bool { program = s.programPID(); return program > 1 })
	if err := syscall.Kill(st.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	s.waitGone(st)
	defer func() { _ = syscall.Kill(-program, syscall.SIGKILL) }()
	got := mustInspect(t, s.dir)
	if !runs(program) {
		t.Fatal("the program ended with its supervisor, so this shows nothing")
	}
	if got.Status != Lost {
		t.Errorf("Inspect = %+v, want lost", got)
	}
}

// Stop ends the program, also when it comes while the supervisor starts, and
// leaves an ended one as it is.
func TestStop(t *testing.T) {
	t.Parallel()
	for name, wait := range map[string]bool{"a program that runs": true, "a supervisor that starts": false} {
		s := newSession(t)
		if err := Stop(s.dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: with nothing started: %v", name, err)
		}
		ran := filepath.Join(filepath.Dir(s.dir), "ran")
		st := s.start(shJob(startID(1), "echo ready; exec sleep 100; echo x > "+ran))
		if wait {
			s.watch(0).until("ready")
		}
		if err := Stop(s.dir); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := s.ended()
		if wait && got.ExitKind != BySignal {
			t.Errorf("%s: %+v, want ended by a signal", name, got)
		}
		s.waitGone(st)
		if pid := s.programPID(); pid > 1 && runs(pid) {
			t.Errorf("%s: the program runs on", name)
		}
		if err := Stop(s.dir); err != nil {
			t.Errorf("%s: once it has ended: %v", name, err)
		}
		if again := mustInspect(t, s.dir); again != got {
			t.Errorf("%s: a stop of an ended program made it %+v", name, again)
		}
	}
}

// A late pid is never signalled: a free lock says that the supervisor is gone,
// whatever runs under its pid.
func TestStopLeavesAReusedPidAlone(t *testing.T) {
	other := exec.Command("sleep", "100")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = other.Wait(); close(ended) }()
	defer func() { _ = other.Process.Kill(); <-ended }()
	st := ownState(t, Running)
	st.PID = other.Process.Pid
	dir, lock := lockedDir(t, st)
	lock.Close()
	if err := Stop(dir); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
		t.Error("the process that has the pid now was signalled")
	case <-time.After(200 * time.Millisecond):
	}
}

// What a person types, what the program prints and the values of the job are in
// no file of the directory, no log line, no error, and neither on the command
// line nor in the environment of the supervisor.
func TestNothingOfTheTerminalOrTheValuesIsWritten(t *testing.T) {
	unique := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	secret, typed, printed := "secret-"+unique, "typed-"+unique, "printed-"+unique
	t.Setenv("AGENT_HELD", secret)
	s := newSession(t)
	job := shJob(startID(1), `echo "value $TOKEN"; ulimit -c; read x; echo "printed-${x#typed-}"; read x; exit 2`)
	job.Env = []execsup.Var{{Name: "TOKEN", Value: execsup.NewValue(secret)}}
	started := s.start(job)
	w := s.watch(0)
	w.until("value " + secret + "\r\n0\r\n")
	s.send(w.Client, Input{[]byte(typed + "\n")})
	w.until(printed)
	if !strings.Contains(string(w.out), typed) {
		t.Error("the terminal did not echo what was typed")
	}

	seen := map[string]string{}
	scan := func(when string) {
		files := 0
		err := filepath.WalkDir(filepath.Dir(s.dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(path)
			seen[when+" "+path] = string(b)
			files++
			return err
		})
		if err != nil || files < 2 {
			t.Fatalf("%s: read %d files, %v", when, files, err)
		}
	}
	// Every write of the state is done by then, so no temporary file comes and
	// goes under the walk.
	eventually(t, "the state says running", func() bool { st, err := Inspect(s.dir); return err == nil && st.Status == Running })
	scan("running")
	// A message that is refused holds what was typed.
	bad := s.dial()
	_, _ = bad.conn.Write(append([]byte{0, 0, 0, 100, 0x7f}, typed...))
	s.send(w.Client, Input{[]byte("\n")})
	w.untilExit()
	w.Close()
	bad.Close()
	s.waitGone(started)
	scan("ended")

	failed := newSession(t)
	failing := job
	failing.Argv = []string{"/nonexistent/" + secret}
	failed.start(failing)
	failed.ended()
	b, _ := os.ReadFile(filepath.Join(failed.dir, stateName))
	seen["not started"] = string(b)
	b, _ = os.ReadFile(failed.su.Probe)
	seen["not started, probe"] = string(b)

	note := func(name string, err error) {
		if err == nil {
			t.Errorf("%s gave no error", name)
			return
		}
		seen[name] = err.Error()
	}
	invalid := job
	invalid.Argv = []string{"x", secret + "\x00"}
	_, err := Start(s.dir, invalid, []string{"true"})
	note("Start", err)
	_, err = readJob(strings.NewReader(`{"env":[{"name":"T","value":"` + secret + `"}],"x":`))
	note("readJob", err)
	_, err = decode(append([]byte{0x7f}, secret...))
	note("decode", err)
	_, err = json.Marshal(job)
	note("Marshal", err)
	seen["printed"] = fmt.Sprintf("%v %+v %#v", job, job, job.Env)
	for where, text := range seen {
		for _, marker := range []string{secret, typed, printed} {
			if strings.Contains(text, marker) {
				t.Errorf("%s holds %s", where, marker)
			}
		}
	}
}

// Whatever is at the socket's name and is not a socket is refused, and so is a
// directory others can write in.
func TestStartAndDialRefuseWhatIsPlanted(t *testing.T) {
	t.Parallel()
	job := shJob(startID(1), "true")
	refused := func(name string, s *session) {
		t.Helper()
		if _, err := Start(s.dir, job, supervisorArgv(s.dir, s.su)); err == nil {
			t.Errorf("%s: Start succeeded", name)
		}
		if _, err := os.Stat(s.su.Probe); err == nil {
			t.Errorf("%s: a supervisor was launched", name)
		}
		if c, err := Dial(s.dir); err == nil {
			c.Close()
			t.Errorf("%s: Dial succeeded", name)
		}
	}
	mkdir := func() *session {
		s := newSession(t)
		if err := os.Mkdir(s.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return s
	}

	victim := newSession(t)
	victim.start(shJob(startID(9), "read x"))
	link := mkdir()
	if err := os.Symlink(filepath.Join(victim.dir, socketName), filepath.Join(link.dir, socketName)); err != nil {
		t.Fatal(err)
	}
	refused("a symlink to a socket", link)
	if c, err := Dial(victim.dir); err != nil {
		t.Errorf("the socket behind the symlink was touched: %v", err)
	} else {
		c.Close()
	}

	file := mkdir()
	if err := os.WriteFile(filepath.Join(file.dir, socketName), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("a file", file)
	if b, _ := os.ReadFile(filepath.Join(file.dir, socketName)); string(b) != "kept" {
		t.Errorf("the file now holds %q", b)
	}

	wide := mkdir()
	if err := os.Chmod(wide.dir, 0o770); err != nil {
		t.Fatal(err)
	}
	refused("a directory of mode 0770", wide)

	linked := newSession(t)
	if err := os.Symlink(mkdir().dir, linked.dir); err != nil {
		t.Fatal(err)
	}
	refused("a directory behind a symlink", linked)

	long := newSession(t)
	long.dir = filepath.Join(long.dir, strings.Repeat("x", 100))
	refused("a path that is too long", long)

	open := newSession(t)
	open.start(shJob(startID(1), "read x"))
	sock := filepath.Join(open.dir, socketName)
	if fi, err := os.Lstat(sock); err != nil || fi.Mode() != fs.ModeSocket|0o600 {
		t.Errorf("the socket has the mode %v, %v", fi.Mode(), err)
	}
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Dial(open.dir); err == nil {
		t.Error("a socket of mode 0666 was dialled")
	}
}

// A client that breaks the protocol is closed, before it can do anything, and
// the program and the other clients are not touched.
func TestABadMessageClosesItsClientAlone(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(shJob(startID(1), "echo ready; read x; echo \"got $x\""))
	w := s.watch(0)
	w.until("ready\r\n")
	for name, raw := range map[string][]byte{
		"oversized":               {0, 1, 0, 1, typeInput},
		"empty":                   {0, 0, 0, 0},
		"an unknown type":         {0, 0, 0, 1, 0x7f},
		"a supervisor's message":  {0, 0, 0, 9, typeNotHeld, 0, 0, 0, 0, 0, 0, 0, 1},
		"an offset past the end":  {0, 0, 0, 9, typeSubscribe, 1, 0, 0, 0, 0, 0, 0, 0},
		"an unknown signal":       {0, 0, 0, 2, typeSignal, 77},
		"a bad one and then good": {0, 0, 0, 1, 0x7f, 0, 0, 0, 4, typeInput, 'n', 'o', '\n'},
	} {
		c := s.dial()
		if _, err := c.conn.Write(raw); err != nil {
			t.Fatal(err)
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		var err error
		for err == nil {
			_, err = c.Next()
		}
		// The rest of what was sent can be unread when the connection closes.
		if err != io.EOF && !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("%s: %v, want the connection closed", name, err)
		}
	}
	s.send(w.Client, Input{[]byte("yes\n")})
	w.untilExit()
	if !strings.Contains(string(w.out), "got yes\r\n") {
		t.Errorf("output %q", w.out)
	}
}

// A process of another user is closed before it is told anything, whatever it
// sends.
func TestAnotherUserIsTurnedAway(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.su.UID = os.Getuid() + 1
	s.start(shJob(startID(1), "exec sleep 100"))
	c := s.dial()
	_ = c.Send(End{})
	if m, err := c.Next(); err == nil {
		t.Errorf("another user was sent %#v", m)
	}
	time.Sleep(200 * time.Millisecond)
	if st, err := Inspect(s.dir); err != nil || !st.active() {
		t.Errorf("another user ended the program: %+v, %v", st, err)
	}
}

// A program that starts while a client connects does not get the connection. With
// it, the client would never see the supervisor close its end.
func TestAProgramDoesNotInheritAConnection(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "ts")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	at := &net.UnixAddr{Name: filepath.Join(base, "sock"), Net: "unix"}
	bound, err := net.ListenUnix("unix", at)
	if err != nil {
		t.Fatal(err)
	}
	defer bound.Close()
	f, err := bound.File()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenOn(uintptr(fd))
	if err != nil {
		t.Fatal(err)
	}
	accepts := make(chan struct{})
	go func() {
		defer close(accepts)
		for {
			conn, err := ln.AcceptUnix()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				t.Errorf("accept: %v", err)
				return
			}
			conn.Close()
		}
	}()
	stop, starts := make(chan struct{}), sync.WaitGroup{}
	for range 2 {
		starts.Go(func() {
			for range 60 {
				// It outlives the wait below for the end of a connection.
				cmd := exec.Command("sleep", "100")
				if err := cmd.Start(); err != nil {
					t.Errorf("start: %v", err)
					return
				}
				starts.Go(func() {
					<-stop
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				})
			}
		})
	}
	for end := time.Now().Add(time.Second); time.Now().Before(end) && !t.Failed(); {
		conn, err := net.DialUnix("unix", nil, at)
		if err != nil {
			t.Errorf("dial: %v", err)
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("a closed connection is still open: a program has it")
		}
		conn.Close()
	}
	close(stop)
	starts.Wait()
	ln.Close()
	<-accepts
}

// A supervisor that the state does not name runs nothing and writes nothing.
func TestAStraySupervisorRunsNothing(t *testing.T) {
	job := shJob(startID(1), "true")
	blob, err := encodeJob(job)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ownLock = nil }()
	for name, change := range map[string]func(*State){
		"another pid":      func(s *State) { s.PID = os.Getppid() },
		"no lock":          func(s *State) { ownLock = nil },
		"another lock":     func(s *State) { ownLock = lockIn(t, t.TempDir(), s.StartID) },
		"another start id": func(s *State) { s.StartID = startID(2) },
		"one that ran":     func(s *State) { s.Status = Running },
	} {
		st := ownState(t, Starting)
		st.StartID = job.StartID
		dir, lock := lockedDir(t, st)
		defer lock.Close()
		ownLock = lock
		change(&st)
		if err := writeState(dir, st); err != nil {
			t.Fatal(err)
		}
		err := supervise(context.Background(), dir, strings.NewReader(string(blob)), nil,
			func(context.Context, Job, *os.File, func(*os.Process)) (Exit, error) {
				t.Errorf("%s: the program ran", name)
				return Exit{}, nil
			})
		if err == nil {
			t.Errorf("%s: no error", name)
		}
		if got, err := readState(dir); err != nil || got != st {
			t.Errorf("%s: the state is now %+v, %v", name, got, err)
		}
	}
}

// A supervisor that could not be launched leaves the directory free for the
// next start.
func TestAFailedLaunchLeavesNothing(t *testing.T) {
	s := newSession(t)
	if _, err := Start(s.dir, shJob(startID(1), "true"), []string{"/nonexistent"}); err == nil {
		t.Fatal("Start succeeded")
	}
	if entries, _ := os.ReadDir(s.dir); len(entries) != 0 {
		t.Errorf("a failed launch left %v", entries)
	}
	s.start(shJob(startID(2), "echo ok; read x"))
	s.watch(0).until("ok")
}

// What a client sent before it went arrives, also when it left output unread.
func TestInputSentJustBeforeAClientGoesArrives(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(shJob(startID(1), "stty -echo; echo ready; i=0; while read x; do i=$((i+1)); echo \"run $i;\"; seq 1 2000; done"))
	w := s.watch(0)
	w.until("ready")
	for i := 1; i <= 20; i++ {
		c := s.dial()
		s.send(c, Subscribe{0})
		s.send(c, Input{[]byte("\n")})
		c.Close()
		w.until(fmt.Sprintf("run %d;", i))
		w.out = nil
	}
}
