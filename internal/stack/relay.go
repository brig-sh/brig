// Package stack runs the services of a compose stack beside a session.
//
// The services sit on a network of their own (see internal/runtime's
// stack.go), and nothing routes from the session to it. The relay here is the
// one way across. The session's gateway diverts a connection to a service's
// address, such as db:5432, to the relay's socket, and names the destination
// in a preamble line (see internal/divert). The relay takes the line off and
// copies the rest to the socket the stack's gateway forwards to that port.
//
// It can lead only to the ports it was started with. The preamble comes from
// the session's gateway and not from its guest, and a destination that is not
// on the list is refused all the same.
package stack

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/divert"
)

// Verb is the hidden argument that makes a brig binary run the relay. brig
// starts it for a stack, and nothing else is meant to.
const Verb = "__stack-relay"

const (
	// maxConns bounds the connections one relay carries at once, so a guest
	// that opens them without end takes the stack's own and not the host's.
	maxConns = 512
	// preambleTimeout bounds the wait for the preamble, which the gateway
	// writes as it connects.
	preambleTimeout = 5 * time.Second
	// dialTimeout bounds the connect to the stack's gateway.
	dialTimeout = 3 * time.Second
	// ownSocketEvery is how often the relay looks whether its socket is still
	// there.
	ownSocketEvery = time.Second
)

// logEvery is how often one destination's failures are logged. A guest that
// retries in a loop would otherwise fill the disk through the log.
const logEvery = time.Minute

// relay carries connections to the ports of a stack's services.
type relay struct {
	// to is the socket that reaches each destination.
	to  map[netip.AddrPort]string
	log *log.Logger
	// max is maxConns, and look ownSocketEvery. A test sets less.
	max  int
	look time.Duration

	mu     sync.Mutex
	logged map[string]time.Time
}

// Main runs the relay with the command line args and returns the exit status.
// It serves until its socket is gone, or until SIGTERM or SIGINT.
func Main(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet(Verb, flag.ContinueOnError)
	flags.SetOutput(stderr)
	socket := flags.String("socket", "", "the unix socket the session's gateway diverts to")
	r := &relay{to: map[netip.AddrPort]string{}, max: maxConns, look: ownSocketEvery,
		log: log.New(stderr, "", log.LstdFlags)}
	flags.Func("to", "a service's address and the socket that reaches it, ip:port=/abs/socket (repeatable)", r.add)
	if err := flags.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := r.run(ctx, *socket); err != nil {
		r.log.Printf("stack relay: %v", err)
		return 1
	}
	return 0
}

func (r *relay) add(v string) error {
	addr, socket, ok := strings.Cut(v, "=")
	at, err := netip.ParseAddrPort(addr)
	switch {
	case !ok || err != nil || at.Port() == 0 || !filepath.IsAbs(socket):
		return errors.New("not ip:port=/abs/socket")
	case r.to[at] != "":
		return fmt.Errorf("%s is given twice", at)
	}
	r.to[at] = socket
	return nil
}

func (r *relay) run(ctx context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("--socket %q is not an absolute path", path)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	// Closing a listener removes the file at its path, which by then may be
	// the socket of the relay that replaced this one.
	l.SetUnlinkOnClose(false)
	defer func() { _ = l.Close() }()
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	own, err := os.Lstat(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go watchOwn(ctx, path, own, r.look, cancel)
	r.log.Printf("stack relay on %s, %d ports", path, len(r.to))
	return r.serve(ctx, l)
}

// watchOwn calls gone once the file at path is not own any more.
//
// This is how a relay is stopped. Its socket is in the directory of the
// stack's gateway, which goes with the stack, so a relay cannot outlive the
// stack it leads to, even when the brig that stops the stack is not the one
// that started it. No pid is recorded, and none can come to name a process
// that is not a relay.
func watchOwn(ctx context.Context, path string, own os.FileInfo, every time.Duration, gone func()) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		// Any other error says nothing about the file.
		now, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) || err == nil && !os.SameFile(own, now) {
			gone()
			return
		}
	}
}

func (r *relay) serve(ctx context.Context, l *net.UnixListener) error {
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	slots := make(chan struct{}, r.max)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of descriptors, most likely, which passes as connections
			// close.
			r.logf("accept", "accept: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			r.logf("busy", "refused a connection: %d are open", r.max)
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			r.handle(c)
		}()
	}
}

// handle carries one connection. A refusal closes the socket with nothing
// written, which the session's gateway turns into a reset for the guest.
func (r *relay) handle(guest *net.UnixConn) {
	defer func() { _ = guest.Close() }()
	_ = guest.SetReadDeadline(time.Now().Add(preambleTimeout))
	dst, _, err := divert.ReadPreamble(guest)
	if errors.Is(err, io.EOF) {
		// Somebody asked whether the relay is up. See StartRelay.
		return
	}
	if err != nil {
		r.logf("preamble", "refused a connection: %v", err)
		return
	}
	_ = guest.SetReadDeadline(time.Time{})
	socket, ok := r.to[dst]
	if !ok {
		r.logf("unknown", "refused a connection to %s, which no service declares", dst)
		return
	}
	c, err := net.DialTimeout("unix", socket, dialTimeout)
	if err != nil {
		r.logf(dst.String(), "no connection to %s: %v", dst, err)
		return
	}
	service := c.(*net.UnixConn)
	defer func() { _ = service.Close() }()
	pipe(guest, service)
}

// pipe copies both ways until both directions end, and passes the end of one
// on. An error in either ends both.
func pipe(a, b *net.UnixConn) {
	var wg sync.WaitGroup
	one := func(dst, src *net.UnixConn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		_ = dst.CloseWrite()
	}
	wg.Add(2)
	go one(a, b)
	go one(b, a)
	wg.Wait()
}

// logf logs a line of one kind at most once in logEvery. A line names an
// address and never what was sent.
func (r *relay) logf(kind, format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, ok := r.logged[kind]; ok && time.Since(at) < logEvery {
		return
	}
	if r.logged == nil {
		r.logged = map[string]time.Time{}
	}
	r.logged[kind] = time.Now()
	r.log.Printf(format, args...)
}
