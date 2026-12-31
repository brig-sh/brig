// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/brig-sh/brig/enterprise/internal/ptyrelay"
)

const (
	// HangUpGrace is how long an End waits after SIGHUP before it sends SIGTERM.
	HangUpGrace = 5 * time.Second
	// TerminateGrace is how long it then waits before it sends SIGKILL.
	TerminateGrace = 5 * time.Second
	// KillGrace is how long it then waits before it records the program as Lost.
	KillGrace = 5 * time.Second
	// ExitGrace is the most a supervisor stays after the end of its program, for
	// the clients to read the rest of the output and the exit.
	ExitGrace = 10 * time.Second

	// drainIdle and drainMax bound the read of what the program wrote just
	// before it ended: until the terminal is quiet for drainIdle, and for
	// drainMax when a process the program left behind keeps writing to it.
	drainIdle = 50 * time.Millisecond
	drainMax  = 2 * time.Second

	// maxPending is the input queued for a program that does not read it.
	maxPending = 1 << 20
	// hungUpCheck is how often input that waits for room in the queue looks
	// whether its client is still there.
	hungUpCheck = time.Second
)

// Overridden by the tests, which cannot wait the real durations or be another
// user.
var (
	hangUpGrace    = HangUpGrace
	terminateGrace = TerminateGrace
	killGrace      = KillGrace
	exitGrace      = ExitGrace
	allowedUID     = os.Getuid()
)

// Program runs the program of job with slave, a terminal, as its standard
// streams, and returns how it ended.
//
// It starts the program as the leader of a process group of its own, with slave
// as the controlling terminal, and calls started with it at once: that group is
// what the supervisor signals. RunOn does both. An error means that the
// program was not started. The supervisor drops its text, which can quote the
// command and its environment.
//
// ctx is cancelled when the program is asked to end. From then on the program
// must not be started. One that runs is the supervisor's to signal.
type Program func(ctx context.Context, job Job, slave *os.File, started func(*os.Process)) (Exit, error)

// RunOn runs argv with env on slave in the way a Program must. A Program that
// goes through the runtime calls it from the Relay of its exec.
func RunOn(ctx context.Context, slave *os.File, argv, env []string, started func(*os.Process)) (Exit, error) {
	if err := ctx.Err(); err != nil {
		return Exit{}, err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		return Exit{}, err
	}
	started(cmd.Process)
	err := cmd.Wait()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return Exit{}, err
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return Exit{BySignal, int(ws.Signal())}, nil
	}
	return Exit{ByExit, cmd.ProcessState.ExitCode()}, nil
}

// supervisor is what a supervising process holds.
type supervisor struct {
	dir    string
	master *os.File
	mfd    int
	// cancel ends the context of the Program, and over is closed when the
	// Program has returned.
	cancel  context.CancelFunc
	over    chan struct{}
	gaveUp  chan struct{}
	endOnce sync.Once

	// diskMu orders the writes of state.json. It is taken before mu, and never
	// held by the pumps, so a slow disk does not hold up the terminal.
	diskMu sync.Mutex

	mu sync.Mutex
	// cond is signalled at every change of what follows.
	cond    *sync.Cond
	state   State
	ring    *ring
	pending []byte
	program *os.Process
	// unsent is the signals asked for before program was known.
	unsent []syscall.Signal
	// stopped is set once the program has ended: no more input is taken.
	stopped bool
	clients map[*client]struct{}
	// told is whether some client was sent the exit, expired whether ExitGrace
	// has passed, and closed whether new clients are turned away.
	told, expired, closed bool
}

// client is one connection as the supervisor sees it. The supervisor's mu
// guards it.
type client struct {
	conn       *net.UnixConn
	reported   Status
	subscribed bool
	// pos is the offset of the next output to send.
	pos int64
	// told is whether the exit was taken from next for this client, and writing
	// whether what was last taken is still being written.
	told, writing bool
	// deaf is set when a write failed, and gone when the reads have ended.
	deaf, gone bool
	// dropped is set when the client went while its input waited for room. That
	// input is not queued, and so nothing that it typed after it is.
	dropped bool
}

// Run is the supervisor: it reads the job Start sends on stdin, runs it through
// program on a terminal of its own, and serves the socket Start bound until the
// program has ended. It returns an error only when it could not do that; the
// program's own failure is in the state file. SIGTERM, SIGINT and SIGHUP to the
// supervisor, and the end of ctx, are an End.
func Run(ctx context.Context, dir string, stdin io.Reader, program Program) error {
	// The three are taken also for the program's sake: one that this process
	// inherited as ignored, as under nohup, would be ignored in the program too,
	// and a hang up would never arrive. A signal that is caught is back to its
	// default in a new program.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()
	// A core file would put the terminal on disk.
	noCoreFile()
	// Before anything is started: a program that inherited the lock would hold it
	// past the end of this process.
	unix.CloseOnExec(lockFD)
	ownLock = os.NewFile(lockFD, "lock")
	ln, err := listenOn(listenerFD)
	if err != nil {
		return errors.New("termsup: no Unix socket was handed to the supervisor")
	}
	defer ln.Close()
	return supervise(ctx, dir, stdin, ln, program)
}

// ownLock is the lock of this supervisor. Nothing closes it, so the kernel lets
// go of it when the process ends, however that comes. It is in a variable as an
// os.File that nothing refers to is closed when it is collected.
var ownLock *os.File

// listener is the socket that clients connect to. A connection it returns is
// closed at exec from the start: the program must never inherit one, as it could
// then read and answer for the supervisor, and the client would not see the
// supervisor close it.
type listener interface {
	// AcceptUnix returns net.ErrClosed once the listener is closed.
	AcceptUnix() (*net.UnixConn, error)
	Close() error
}

func supervise(ctx context.Context, dir string, stdin io.Reader, ln listener, program Program) error {
	root, err := openDir(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	job, err := readJob(stdin)
	if err != nil {
		return err
	}
	noDump()
	// Start records this process before it sends the job, so a stray supervisor
	// stops here and never writes over the state of another.
	st, err := readState(dir)
	if err != nil {
		return err
	}
	if st.StartID != job.StartID || st.Status != Starting || st.PID != os.Getpid() || !holdsLock(root, st.StartID) {
		return errors.New("termsup: the directory was not claimed for this supervisor")
	}
	master, slave, err := ptyrelay.OpenPty()
	if err != nil {
		return err
	}
	defer master.Close()
	defer slave.Close()
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer wakeR.Close()
	defer wakeW.Close()

	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &supervisor{
		dir: dir, master: master, mfd: int(master.Fd()), cancel: cancel,
		over: make(chan struct{}), gaveUp: make(chan struct{}),
		state: st, ring: newRing(ringBytes), clients: map[*client]struct{}{},
	}
	s.cond = sync.NewCond(&s.mu)
	if err := s.resize(Resize{job.Cols, job.Rows}); err != nil {
		return err
	}
	// Not to block: the input pump must be able to stop while the program does
	// not read.
	if err := unix.SetNonblock(s.mfd, true); err != nil {
		return err
	}

	drained := make(chan struct{})
	go func() { defer close(drained); s.pumpOutput(int(wakeR.Fd())) }()
	var others sync.WaitGroup
	others.Go(s.pumpInput)
	others.Go(func() { s.accept(ln, &others) })
	defer context.AfterFunc(ctx, s.end)()

	// Read only once over is closed: a program that is given up on can still
	// write them.
	var ranExit Exit
	var ranErr error
	go func() {
		defer close(s.over)
		if ranErr = pctx.Err(); ranErr == nil {
			ranExit, ranErr = program(pctx, job, slave, s.started)
		}
	}()
	final, exit := Exited, Exit{}
	select {
	case <-s.over:
		if exit = ranExit; ranErr != nil {
			exit = Exit{NotStarted, -1}
			s.mu.Lock()
			if s.program != nil {
				// It did start, so nobody can say how it ended.
				final, exit = Lost, Exit{}
			}
			s.mu.Unlock()
		}
	case <-s.gaveUp:
		final = Lost
	}

	// The slave was held open until here so that the master never reports an end
	// while the program lives, also when the program closes its own copies for a
	// time.
	slave.Close()
	_, _ = wakeW.Write([]byte{1})
	<-drained
	err = s.record(func(st *State) { st.Status, st.ExitKind, st.ExitCode = final, exit.Kind, exit.Code })
	if err == nil {
		s.linger()
	}

	ln.Close()
	s.mu.Lock()
	s.stopped, s.closed = true, true
	for c := range s.clients {
		c.conn.Close()
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	others.Wait()
	s.removeSocket(root)
	return err
}

// holdsLock reports whether the lock this process was handed is that of the
// start id. Start took it before it launched this process.
func holdsLock(root *os.Root, startID string) bool {
	if ownLock == nil {
		return false
	}
	mine, err := ownLock.Stat()
	if err != nil {
		return false
	}
	named, err := root.Lstat(lockName(startID))
	return err == nil && os.SameFile(mine, named)
}

// linger returns once a client has been sent the exit and none is still behind,
// or after ExitGrace.
func (s *supervisor) linger() {
	timer := time.AfterFunc(exitGrace, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.expired = true
		s.cond.Broadcast()
	})
	defer timer.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for !s.expired && (!s.told || s.behind()) {
		s.cond.Wait()
	}
}

// behind reports whether a client has something left to read: a subscriber the
// exit, and any other the last report.
func (s *supervisor) behind() bool {
	for c := range s.clients {
		done := c.told
		if !c.subscribed {
			done = c.reported == s.state.Status
		}
		if !c.deaf && (!done || c.writing) {
			return true
		}
	}
	return false
}

// removeSocket removes the socket, unless a later Start has already put its own
// there.
func (s *supervisor) removeSocket(root *os.Root) {
	unlock, err := lockDir(root)
	if err != nil {
		return
	}
	defer unlock()
	if st, err := readState(s.dir); err == nil && st.StartID == s.state.StartID {
		_ = root.Remove(socketName)
	}
}

// record changes the state, on disk first, so what a client is told is already
// there. Nothing is recorded after an end.
func (s *supervisor) record(change func(*State)) error {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	s.mu.Lock()
	st := s.state
	s.mu.Unlock()
	if !st.active() {
		return nil
	}
	change(&st)
	if err := writeState(s.dir, st); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = st
	s.stopped = !st.active()
	s.cond.Broadcast()
	return nil
}

func (s *supervisor) started(p *os.Process) {
	s.mu.Lock()
	s.program = p
	unsent := s.unsent
	s.mu.Unlock()
	for _, sig := range unsent {
		s.signal(sig)
	}
	// When this fails the state file stays at Starting, which Inspect answers as
	// it does Running. Ending the program for it would be worse.
	_ = s.record(func(st *State) { st.Status = Running })
}

// signal sends sig to the program's process group on the host, or once that is
// known: a client can answer the first output of a program before started has
// been called for it, and its hang up must not be lost.
func (s *supervisor) signal(sig syscall.Signal) {
	s.mu.Lock()
	p := s.program
	if p == nil && !slices.Contains(s.unsent, sig) {
		s.unsent = append(s.unsent, sig)
	}
	s.mu.Unlock()
	// The first call fails once the program has been waited for, when its pid
	// can be another's. That leaves a window of a few instructions, in which
	// the kernel would have to go through every other pid first.
	if p == nil || p.Signal(syscall.Signal(0)) != nil {
		return
	}
	_ = syscall.Kill(-p.Pid, sig)
}

// end asks the program to end, harder each time, and gives up after the last.
func (s *supervisor) end() {
	s.endOnce.Do(func() {
		s.cancel()
		go func() {
			for _, step := range []struct {
				sig   syscall.Signal
				grace time.Duration
			}{{syscall.SIGHUP, hangUpGrace}, {syscall.SIGTERM, terminateGrace}, {syscall.SIGKILL, killGrace}} {
				s.signal(step.sig)
				select {
				case <-s.over:
					return
				case <-time.After(step.grace):
				}
			}
			close(s.gaveUp)
		}()
	})
}

func (s *supervisor) resize(m Resize) error {
	return unix.IoctlSetWinsize(s.mfd, unix.TIOCSWINSZ, &unix.Winsize{Col: m.Cols, Row: m.Rows})
}

// interruptChar is the character the program's terminal takes for an interrupt.
// Where the program has turned that off, it is what ^C sends.
func (s *supervisor) interruptChar() byte {
	tm, err := unix.IoctlGetTermios(s.mfd, getTermios)
	if err != nil || tm.Cc[unix.VINTR] == vdisable {
		return 0x03
	}
	return tm.Cc[unix.VINTR]
}

// pumpOutput copies the terminal to the ring, whoever listens, until wake is
// readable and the rest is drained.
func (s *supervisor) pumpOutput(wake int) {
	buf := make([]byte, 32<<10)
	var deadline time.Time
	for {
		timeout := time.Duration(-1)
		if !deadline.IsZero() {
			timeout = min(drainIdle, time.Until(deadline))
			if timeout <= 0 {
				return
			}
		}
		ready, woke, err := waitReadable(s.mfd, wake, timeout)
		if err != nil {
			return
		}
		if woke {
			wake, deadline = -1, time.Now().Add(drainMax)
		}
		if !ready {
			if woke {
				continue
			}
			return
		}
		n, err := unix.Read(s.mfd, buf)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil || n == 0 { // EIO on linux, EOF on darwin: slave closed
			return
		}
		s.mu.Lock()
		s.ring.write(buf[:n])
		s.cond.Broadcast()
		s.mu.Unlock()
	}
}

// waitReadable blocks until fd or wake is readable, or for timeout when that is
// not negative. It uses select, as ptyrelay does: poll and kqueue do not
// serve a terminal on darwin.
func waitReadable(fd, wake int, timeout time.Duration) (fdReady, wakeReady bool, err error) {
	for {
		var set unix.FdSet
		set.Set(fd)
		if wake >= 0 {
			set.Set(wake)
		}
		var tv *unix.Timeval
		if timeout >= 0 {
			t := unix.NsecToTimeval(int64(timeout))
			tv = &t
		}
		n, err := unix.Select(max(fd, wake)+1, &set, nil, nil, tv)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return false, false, err
		}
		return set.IsSet(fd), wake >= 0 && set.IsSet(wake), nil
	}
}

// queueInput queues p for the program, in the order the calls come. The clients
// share the queue. While it is full the call waits, and with it every client
// that sends input or an interrupt. Their output goes on, and a resize, a
// terminate, a hang up and an end do not pass through the queue.
//
// An interrupt keeps its place behind the input before it. Ahead of that, it
// would let a line run that a person typed and then cancelled.
func (s *supervisor) queueInput(c *client, p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.pending)+len(p) > maxPending && !s.stopped && !c.dropped {
		// The goroutine that waits here is the one that would read the end of
		// the connection, so it has to ask for it.
		timer := time.AfterFunc(hungUpCheck, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.cond.Broadcast()
		})
		s.cond.Wait()
		timer.Stop()
		c.dropped = hungUp(c.conn)
	}
	if !s.stopped && !c.dropped {
		s.pending = append(s.pending, p...)
		s.cond.Broadcast()
	}
}

// hungUp reports whether the other end of conn has closed it, also while bytes
// it sent before are unread.
func hungUp(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return true
	}
	fds := []unix.PollFd{{Events: unix.POLLIN}}
	err = raw.Control(func(fd uintptr) {
		fds[0].Fd = int32(fd)
		_, _ = unix.Poll(fds, 0)
	})
	return err != nil || fds[0].Revents&unix.POLLHUP != 0
}

// noCoreFile sets the limit of a core file to zero.
func noCoreFile() {
	var core unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_CORE, &core) == nil {
		core.Cur = 0
		_ = unix.Setrlimit(unix.RLIMIT_CORE, &core)
	}
}

// pumpInput writes the queued input to the terminal until the program has
// ended.
func (s *supervisor) pumpInput() {
	for {
		s.mu.Lock()
		for len(s.pending) == 0 && !s.stopped {
			s.cond.Wait()
		}
		p, stopped := s.pending, s.stopped
		s.pending = nil
		s.cond.Broadcast()
		s.mu.Unlock()
		if stopped {
			return
		}
		s.writeMaster(p)
	}
}

func (s *supervisor) writeMaster(p []byte) {
	pause := time.Millisecond
	for len(p) > 0 {
		n, err := unix.Write(s.mfd, p)
		switch err {
		case nil:
			p, pause = p[n:], time.Millisecond
		case unix.EINTR:
		case unix.EAGAIN:
			// The program does not read. It can be so for days, so the wait
			// grows.
			s.mu.Lock()
			stopped := s.stopped
			s.mu.Unlock()
			if stopped {
				return
			}
			time.Sleep(pause)
			pause = min(2*pause, 100*time.Millisecond)
		default:
			return
		}
	}
}

func (s *supervisor) accept(ln listener, others *sync.WaitGroup) {
	for {
		conn, err := ln.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Out of descriptors, say. The program must not end for that.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		others.Go(func() { s.serve(conn) })
	}
}

// serve reads the messages of one connection until it ends or sends one that is
// not valid, which closes it.
func (s *supervisor) serve(conn *net.UnixConn) {
	defer conn.Close()
	if uid, err := peerUID(conn); err != nil || uid != allowedUID {
		return
	}
	c := &client{conn: conn}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.clients[c] = struct{}{}
	s.mu.Unlock()

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for {
			msgs := s.next(c)
			if msgs == nil {
				return
			}
			for _, m := range msgs {
				if writeMessage(conn, m) != nil {
					// The client has gone, and what it sent before that can
					// still be unread. So the reads go on to their own end.
					s.mu.Lock()
					c.deaf = true
					s.cond.Broadcast()
					s.mu.Unlock()
					return
				}
			}
		}
	}()
	for {
		m, err := readMessage(conn)
		if err != nil || !s.handle(c, m) {
			break
		}
	}
	conn.Close()
	s.mu.Lock()
	c.gone = true
	delete(s.clients, c)
	s.cond.Broadcast()
	s.mu.Unlock()
	<-sent
}

// handle does what one message asks. It returns false for one that a client
// does not send.
func (s *supervisor) handle(c *client, m Message) bool {
	switch m := m.(type) {
	case Subscribe:
		s.mu.Lock()
		defer s.mu.Unlock()
		if m.Offset > s.ring.end {
			return false
		}
		c.subscribed, c.pos, c.told = true, m.Offset, false
		s.cond.Broadcast()
	case Input:
		s.queueInput(c, m.Data)
	case Resize:
		_ = s.resize(m)
	case Signal:
		switch m {
		case Interrupt:
			s.queueInput(c, []byte{s.interruptChar()})
		case Terminate:
			s.signal(syscall.SIGTERM)
		case HangUp:
			s.signal(syscall.SIGHUP)
		}
	case End:
		s.end()
	default:
		return false
	}
	return true
}

// next waits for something to send to c and returns it, or nil when c has gone.
// A client is never waited for: one that is behind the ring is moved to the
// first offset held, and told so.
func (s *supervisor) next(c *client) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.writing {
		c.writing = false
		s.told = s.told || c.told
		s.cond.Broadcast()
	}
	var msgs []Message
	for !c.gone {
		ended := !s.state.active()
		report := Report{s.state.Status, s.state.Generation, s.state.StartID}
		// A subscriber is told of the end after the last of the output.
		if c.reported != report.Status && !(ended && c.subscribed) {
			c.reported = report.Status
			msgs = append(msgs, report)
		}
		if c.subscribed {
			if first := s.ring.first(); c.pos < first {
				c.pos = first
				msgs = append(msgs, NotHeld{first})
			}
			if n := min(s.ring.end-c.pos, maxOutput); n > 0 {
				data := make([]byte, n)
				s.ring.read(c.pos, data)
				msgs = append(msgs, Output{c.pos, data})
				c.pos += n
			} else if ended && !c.told {
				c.told = true
				if c.reported != report.Status {
					c.reported = report.Status
					msgs = append(msgs, report)
				}
				if report.Status == Exited {
					msgs = append(msgs, Exit{s.state.ExitKind, s.state.ExitCode})
				}
			}
		}
		if msgs != nil {
			c.writing = true
			return msgs
		}
		s.cond.Wait()
	}
	return nil
}
