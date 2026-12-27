package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/divert"
	"github.com/brig-sh/brig/internal/runtime"
)

// StartRelay runs the current executable, which in a test is this one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == Verb {
		os.Exit(Main(os.Args[2:], os.Stderr))
	}
	os.Exit(m.Run())
}

var (
	db    = netip.MustParseAddrPort("198.18.2.2:5432")
	guest = netip.MustParseAddrPort("198.18.1.2:40000")
)

// scratch is a directory whose sockets fit macOS's 104 bytes.
func scratch(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// service listens on path in place of the stack's gateway, and runs serve on
// each connection.
func service(t *testing.T, path string, serve func(*net.UnixConn)) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); serve(c) }()
		}
	}()
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// startTest runs a relay to db in this process and returns its socket, its
// log and a channel that closes when it ends.
func startTest(t *testing.T, dir string, max int) (string, *syncBuffer, chan struct{}) {
	t.Helper()
	said := &syncBuffer{}
	r := &relay{to: map[netip.AddrPort]string{db: filepath.Join(dir, "db")}, max: max,
		look: 10 * time.Millisecond, log: log.New(said, "", 0)}
	path := filepath.Join(dir, "relay.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := r.run(ctx, path); err != nil {
			t.Errorf("the relay ended with %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	for range 500 {
		if answers(path) {
			return path, said, done
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the relay never answered")
	return "", nil, nil
}

// dial connects as the session's gateway does for a guest going to dst.
func dial(t *testing.T, path string, dst netip.AddrPort) *net.UnixConn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := divert.Preamble(dst, guest)
	if err != nil {
		t.Fatal(err)
	}
	// A full relay has closed the connection already, and the read says so.
	_, _ = c.Write(line)
	return c.(*net.UnixConn)
}

// The service gets the guest's bytes without the preamble, both directions
// carry on after the other ended, and nothing of what was sent is logged.
func TestTheRelayCarriesAConnection(t *testing.T) {
	dir := scratch(t)
	service(t, filepath.Join(dir, "db"), func(c *net.UnixConn) {
		all, _ := io.ReadAll(c)
		_, _ = fmt.Fprintf(c, "got %d bytes ending %q", len(all), all[max(0, len(all)-6):])
	})
	path, said, _ := startTest(t, dir, maxConns)
	c := dial(t, path, db)
	if _, err := c.Write(append(bytes.Repeat([]byte("x"), 1<<20), "s3cret"...)); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	got, err := io.ReadAll(c)
	if want := `got 1048582 bytes ending "s3cret"`; err != nil || string(got) != want {
		t.Errorf("read %q, %v, want %q", got, err, want)
	}
	if strings.Contains(said.String(), "s3cret") {
		t.Errorf("the log holds what was sent: %s", said)
	}
}

// A server that speaks first, as MySQL and SMTP do, is heard without the
// guest writing a byte.
func TestTheServiceMaySpeakFirst(t *testing.T) {
	dir := scratch(t)
	service(t, filepath.Join(dir, "db"), func(c *net.UnixConn) {
		_, _ = io.WriteString(c, "hello")
		_, _ = io.Copy(io.Discard, c)
	})
	path, _, _ := startTest(t, dir, maxConns)
	buf := make([]byte, 5)
	if _, err := io.ReadFull(dial(t, path, db), buf); err != nil || string(buf) != "hello" {
		t.Errorf("read %q, %v", buf, err)
	}
}

// Negative: the relay leads to the declared ports alone. Another port of the
// same service, another address, the host's own loopback and a line that is
// no preamble all end with nothing written, and the service is not dialled.
func TestTheRelayRefusesEveryOtherDestination(t *testing.T) {
	dir := scratch(t)
	dialled := make(chan struct{}, 10)
	service(t, filepath.Join(dir, "db"), func(*net.UnixConn) { dialled <- struct{}{} })
	path, said, _ := startTest(t, dir, maxConns)
	for _, dst := range []string{"198.18.2.2:5433", "198.18.2.3:5432", "127.0.0.1:5432", "169.254.169.254:80"} {
		c := dial(t, path, netip.MustParseAddrPort(dst))
		if got, _ := io.ReadAll(c); len(got) != 0 {
			t.Errorf("%s answered %q", dst, got)
		}
	}
	for _, line := range []string{"GET / HTTP/1.1\r\n", "BRIG-DIVERT/1 198.18.2.2 05432 198.18.1.2 4\n", strings.Repeat("x", 4096)} {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, line)
		if got, _ := io.ReadAll(c); len(got) != 0 {
			t.Errorf("%q was answered %q", line[:10], got)
		}
		_ = c.Close()
	}
	if len(dialled) != 0 {
		t.Errorf("the service was dialled %d times", len(dialled))
	}
	if !strings.Contains(said.String(), "198.18.2.2:5433") {
		t.Errorf("the refusal is not in the log: %s", said)
	}
}

// Negative: a guest that retries a dead service in a loop does not fill the
// disk through the log.
func TestAFailureIsLoggedOnce(t *testing.T) {
	path, said, _ := startTest(t, scratch(t), maxConns)
	for range 50 {
		if got, _ := io.ReadAll(dial(t, path, db)); len(got) != 0 {
			t.Fatalf("a service that is not there answered %q", got)
		}
	}
	if n := strings.Count(said.String(), "no connection to 198.18.2.2:5432"); n != 1 {
		t.Errorf("the failure is logged %d times: %s", n, said)
	}
}

// A relay that is full refuses the next connection and serves again once one
// ends.
func TestTheRelayIsBounded(t *testing.T) {
	dir := scratch(t)
	service(t, filepath.Join(dir, "db"), func(c *net.UnixConn) {
		_, _ = io.WriteString(c, "x")
		_, _ = io.Copy(io.Discard, c)
	})
	path, _, _ := startTest(t, dir, 1)
	served := func(c *net.UnixConn) bool {
		n, _ := c.Read(make([]byte, 1))
		return n == 1
	}
	// The question whether the relay is up holds the slot for a moment.
	try := func() *net.UnixConn {
		for range 200 {
			if c := dial(t, path, db); served(c) {
				return c
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("the relay serves nobody")
		return nil
	}
	first := try()
	// Refused, and not left to wait: a guest cannot tell a wait from a slow
	// service.
	if _, err := dial(t, path, db).Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a full relay answered one more with %v", err)
	}
	_ = first.Close()
	try()
}

// A relay ends with its socket, and leaves alone a socket that took its place.
func TestTheRelayEndsWithItsSocket(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		dir := scratch(t)
		path, _, done := startTest(t, dir, maxConns)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if replaced {
			service(t, path, func(*net.UnixConn) {})
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the relay outlived its socket")
		}
		if _, err := os.Lstat(path); replaced && err != nil {
			t.Errorf("the relay removed the socket of its successor: %v", err)
		}
	}
}

// The whole of it: a relay started as brig starts one, in a process of its
// own, that is reused, that only this user can reach, that has none of brig's
// environment, and that is gone once its directory is.
func TestStartRelay(t *testing.T) {
	t.Setenv("API_KEY", "s3cret")
	dir := scratch(t)
	service(t, filepath.Join(dir, "db"), func(c *net.UnixConn) { _, _ = io.WriteString(c, "hello") })
	services := []runtime.ServiceAddr{{Name: "db", Addr: db.Addr(), Sockets: map[int]string{5432: filepath.Join(dir, "db")}}}
	path, err := startRelay(dir, services)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the socket: %v, %v", fi, err)
	}
	before, _ := os.Lstat(path)
	if again, err := startRelay(dir, services); err != nil || again != path {
		t.Errorf("the second start: %q, %v", again, err)
	}
	if after, _ := os.Lstat(path); !os.SameFile(before, after) {
		t.Error("a relay that answers was replaced")
	}
	if got, _ := io.ReadAll(dial(t, path, db)); string(got) != "hello" {
		t.Errorf("read %q", got)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if answers(path) {
		t.Error("the relay answers after its directory went")
	}
}

// A socket left by a relay that was killed does not stop the next one.
func TestStartRelayClearsAStaleSocket(t *testing.T) {
	dir := scratch(t)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "relay.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()
	path, err := startRelay(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !answers(path) {
		t.Error("the relay does not answer")
	}
}

// Negative: a start that fails says why.
func TestStartRelayReportsAFailure(t *testing.T) {
	dir := scratch(t)
	bad := []runtime.ServiceAddr{{Name: "db", Addr: db.Addr(), Sockets: map[int]string{5432: "relative"}}}
	if _, err := startRelay(dir, bad); err == nil || !strings.Contains(err.Error(), "not ip:port=/abs/socket") {
		t.Errorf("startRelay = %v", err)
	}
	if _, err := startRelay(filepath.Join(dir, "gone"), nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a stack with no directory: %v", err)
	}
}
