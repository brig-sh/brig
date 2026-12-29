package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/ttytest"
	"github.com/brig-sh/brig/internal/wrap"
)

// stubRuntime points the daemon at a runtime with no existing instances.
// Commands other than inspect succeed without doing anything. An empty
// successful inspect would claim an existing instance with unreadable state,
// stopping cold-boot tests before they reach the behavior they exercise.
func stubRuntime(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(shortDir(t), "hull")
	if err := os.WriteFile(bin, []byte(hullstub.MacOS(`#!/bin/sh
if [ "$1" = inspect ]; then
  printf 'instance not found: %s\n' "$2" >&2
  exit 1
fi
exit 0
`)), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	return bin
}

// startDaemon runs a daemon in this process and returns once it answers.
//
// It stays up for the rest of the test binary's life: serve has no way to be
// asked to stop other than a signal, and every test gets a socket path of its
// own, so there is nothing to collide with.
func startDaemon(t *testing.T, socket string) {
	t.Helper()
	failed := make(chan error, 1)
	go func() { failed <- serve(socket) }()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-failed:
			t.Fatalf("the daemon exited instead of listening: %v", err)
		default:
		}
		conn, err := net.Dial("unix", socket)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the daemon never started listening")
}

// ask sends one request on a connection of its own and returns the response.
func ask(t *testing.T, socket, request string) Response {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, request+"\n"); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("no response to %s: %v", request, err)
	}
	return resp
}

// A second daemon must not take a socket path a live one is serving. Binding a
// unix socket takes no lock, so without one of its own both daemons stay up
// and the second answers requests the first believes it is handling.

// shortDir is a temporary directory whose path stays under the unix socket
// limit. t.TempDir puts the test's own name in the path, and on macOS that
// lands the socket past 104 bytes, where bind fails with "invalid argument"
// and the daemon looks broken for a reason that has nothing to do with it.
//
// chooseSocket now refuses such a path by name, but refusing it is not binding
// it: a test that wants a listener still needs one that fits.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "brigd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestASecondDaemonRefusesTheSocketOfARunningOne(t *testing.T) {
	stubRuntime(t)
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	// Bounded, because the failure this asserts against is a second daemon
	// that starts and serves forever rather than one that exits.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	second := exec.CommandContext(ctx, os.Args[0], "-test.run=TestServeInAHelperProcess")
	second.Env = append(os.Environ(), "BRIGD_HELPER_SOCKET="+socket)
	out, err := second.CombinedOutput()

	if err == nil {
		t.Fatalf("a second daemon started on a socket already being served: %s", out)
	}
	if !strings.Contains(string(out), strconv.Itoa(os.Getpid())) {
		t.Errorf("the refusal does not name the running daemon (pid %d): %s", os.Getpid(), out)
	}
	// The first one is the whole point: refusing is only right if the daemon
	// that was already there is still serving.
	if resp := ask(t, socket, `{"op":"version"}`); !resp.OK {
		t.Errorf("the running daemon stopped serving: %+v", resp)
	}
}

// The socket is unlinked by closing the listener, and net does that unlink
// before it closes the descriptor -- which is what makes the unlink ordered
// before Accept returns and therefore before serve releases the flock. That
// ordering is the entire argument that a daemon on its way out cannot unlink
// the socket of the one that replaces it, and it is a property of the standard
// library rather than of anything here, so it is asserted rather than assumed.
func TestClosingTheListenerUnlinksTheSocket(t *testing.T) {
	socket := filepath.Join(shortDir(t), "brigd.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socket); err != nil {
		t.Fatalf("the listener bound but left nothing at %s: %v", socket, err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("closing the listener left the socket at %s (%v), so shutdown "+
			"would need a removal of its own, outside the lock", socket, err)
	}
}

// A signalled daemon cleans up after itself and leaves the path free for the
// next one. This is the half of the removal's job that had to survive dropping
// it: the shutdown no longer names the path, so if closing the listener did not
// unlink it, a successor would find a stale socket in the way.
func TestASignalledDaemonLeavesThePathFreeForItsSuccessor(t *testing.T) {
	stubRuntime(t)
	socket := filepath.Join(shortDir(t), "brigd.sock")

	// In a process of its own, because a signal is process-wide: delivering
	// SIGTERM to this one would take the test binary with it.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first := exec.CommandContext(ctx, os.Args[0], "-test.run=TestServeInAHelperProcess")
	first.Env = append(os.Environ(), "BRIGD_HELPER_SOCKET="+socket)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Process.Kill() }()
	waitUntilServing(t, socket)

	if err := first.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(); err != nil {
		t.Fatalf("the daemon did not exit cleanly on SIGTERM: %v", err)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Errorf("a signalled daemon left its socket behind at %s (%v)", socket, err)
	}

	// The successor is what the removal was for. It has to bind the same path
	// and answer on it.
	startDaemon(t, socket)
	if resp := ask(t, socket, `{"op":"version"}`); !resp.OK {
		t.Errorf("the successor is not serving: %+v", resp)
	}
}

// waitUntilServing returns once something answers on socket.
func waitUntilServing(t *testing.T, socket string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("unix", socket)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("nothing ever started serving %s", socket)
}

// A request past the limit is answered rather than dropped. The scanner used
// to end the scan on one, which closed the connection with nothing written to
// the client and nothing written to the log: a client that sent too much saw
// exactly what a crashed daemon looks like.
func TestAnOverlongRequestIsAnswered(t *testing.T) {
	stubRuntime(t)
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	// A request of exactly the limit is still served. Without this the test
	// below would pass against a daemon that refused everything.
	atTheLimit := `{"op":"version"}`
	atTheLimit += strings.Repeat(" ", maxRequestBytes-len(atTheLimit))
	if resp := ask(t, socket, atTheLimit); !resp.OK {
		t.Errorf("a request of exactly the limit was refused: %+v", resp)
	}

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// One byte over, written from a goroutine: the daemon answers and closes
	// as soon as it knows the request is too long, so the tail of the write
	// may well have nowhere to go.
	go func() {
		_, _ = io.WriteString(conn, strings.Repeat("a", maxRequestBytes+1)+"\n")
	}()

	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("an over-length request got no response at all: %v", err)
	}
	if resp.OK {
		t.Errorf("an over-length request was reported as served: %+v", resp)
	}
	if !strings.Contains(resp.Error, strconv.Itoa(maxRequestBytes)) {
		t.Errorf("the error does not say what the limit is: %q", resp.Error)
	}
}

// A request that arrives in pieces is served. The deadline was set once per
// scan and a scan reads a whole line, so what it bounded was how long the
// request took to arrive: a client trickling one across the window was cut off
// however recently its last byte had landed, which is not what an idle timeout
// means and not what the daemon is protecting itself against.
//
// net.Pipe rather than a socket, because it is unbuffered: every byte written
// here is a read on the daemon's side, which is what makes the reset per read
// the thing under test.
func TestARequestThatArrivesInPiecesIsServed(t *testing.T) {
	d := newDaemon()
	d.idle = 100 * time.Millisecond
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go d.handle(server)

	// Longer than the timeout in total, with every gap well inside it.
	req := []byte(`{"op":"version"}` + "\n")
	for i := range req {
		if err := client.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(req[i : i+1]); err != nil {
			t.Fatalf("the daemon stopped reading after byte %d of %d: %v", i, len(req), err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := client.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.NewDecoder(client).Decode(&resp); err != nil {
		t.Fatalf("a request that arrived in pieces got no response: %v", err)
	}
	if !resp.OK {
		t.Errorf("a request that arrived in pieces was refused: %+v", resp)
	}
}

// The other side of the same timeout: a client that opens a connection and then
// says nothing must not hold a goroutine and a descriptor for as long as it
// likes. Dropping the timeout entirely would pass the test above.
func TestAConnectionThatSaysNothingIsClosed(t *testing.T) {
	d := newDaemon()
	d.idle = 100 * time.Millisecond
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan struct{})
	go func() {
		d.handle(server)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("a connection that sent nothing was held open past the idle timeout")
	}
}

// A client that asks and then stops reading must not park the handler in a
// write forever. Nothing bounded a write: the read deadline says nothing about
// one, so once the socket buffer filled, Encode blocked for as long as the
// client left the connection sitting there, holding a goroutine and a
// descriptor apiece.
//
// net.Pipe is unbuffered, so the fill is immediate and the test does not have
// to guess how much a socket takes before it blocks.
func TestAClientThatStopsReadingDoesNotPinTheHandler(t *testing.T) {
	d := newDaemon()
	// Generous next to the write deadline, so a handler that comes back does so
	// because the write gave up and not because the read did.
	d.idle = 30 * time.Second
	d.write = 100 * time.Millisecond
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan struct{})
	go func() {
		d.handle(server)
		close(done)
	}()

	if err := client.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, `{"op":"version"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	// Deliberately no read of the response.

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the handler is still blocked writing to a client that never read")
	}
}

// testProfile registers one profile of the test's own and returns its name.
// The registry is global and built from files, exactly as it is in main.
func testProfile(t *testing.T, name string, extra ...string) string {
	t.Helper()
	dir := shortDir(t)
	spec := "name: " + name + "\n" +
		"image: ghcr.io/brig-sh/claude-code:arm64\n" +
		"guestHome: /home/agent\n" +
		"binary: agent\n" +
		"mem: 1024\ncpus: 1\n" +
		strings.Join(extra, "\n")
	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(spec+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_PROFILE_DIR", dir)
	if err := profile.Load(dir); err != nil {
		t.Fatal(err)
	}
	return name
}

// A daemon never prompts. The image check is the one thing in a run that stops
// to ask, and asking on the daemon's own terminal puts the question where the
// client cannot see it, holds the sandbox's lock across the wait, and times
// the client out. The refusal comes back as a request's answer instead.
func TestARequestThatWouldPromptIsRefusedRatherThanAsked(t *testing.T) {
	stubRuntime(t)
	agent := testProfile(t, "promptcheck")
	t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
	// A real terminal on the daemon's stdin, the way starting brigd from a
	// shell leaves one, and nothing written to it. This is what makes the test
	// about the fix rather than about `go test` running without a terminal: a
	// daemon that still asks reads from here, blocks, and the request below
	// times out instead of being answered.
	ttytest.AsStdin(t)
	// An image under our own registry whose signature does not check out: the
	// one case that stops to ask.
	t.Setenv("BRIG_VERIFY", "warn")
	t.Setenv("BRIG_COSIGN_BIN", "false")

	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	resp := ask(t, socket, `{"op":"ensure","agent":"`+agent+`"}`)
	if resp.OK {
		t.Fatalf("an image that failed verification was booted: %+v", resp)
	}
	// Named, not merely refused: a client that gets "aborted" with no reason
	// has nothing to act on.
	//
	// Which check stopped it is not this test's business. A cosign that exits
	// non-zero fails the digest resolve before it reaches the signature, so on
	// a runtime that pins the digest this is "could not check" rather than
	// "failed", and the wording differs. What has to hold either way is that
	// the response says the image was not verified and names the way past it.
	if !strings.Contains(resp.Error, "verif") {
		t.Errorf("the error does not say what went wrong: %q", resp.Error)
	}
	if !strings.Contains(resp.Error, "BRIG_VERIFY=off") {
		t.Errorf("the error does not name the setting that overrides it: %q", resp.Error)
	}
	said := strings.Join(resp.Warnings, "\n")
	if !strings.Contains(said, "could not be checked") && !strings.Contains(said, "DID NOT VERIFY") {
		t.Errorf("the client was not told what the check concluded: %q", said)
	}
	if strings.Contains(said, "Boot it anyway?") || strings.Contains(resp.Error, "Boot it anyway?") {
		t.Errorf("the daemon asked a question: %q %q", said, resp.Error)
	}
}

// A boot that went well warns about nothing. The daemon collects what a run
// says and returns it to the client as warnings, and the line narrating that
// the boot has started went into the same buffer -- so a cold boot with nothing
// wrong with it answered {"ok":true} carrying a complaint about itself, and a
// client with any rule about a non-empty warnings list acted on it.
//
// The counterpart, that a real warning still travels, is
// TestARequestThatWouldPromptIsRefusedRatherThanAsked: the image check's verdict
// reaches the client in the same field.
func TestACleanColdBootWarnsAboutNothing(t *testing.T) {
	stubRuntime(t)
	agent := testProfile(t, "cleanboot")
	t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
	// The image check is the other thing that speaks on a cold boot, and with
	// no cosign on this machine it has something true to say. Off, so what is
	// left in the buffer is the narration this test is about -- and off says
	// so itself, which is a warning a client should get: it is a control the
	// user turned off, not something the run did along the way.
	t.Setenv("BRIG_VERIFY", "off")
	// vz, which starts no network gateway for the stub hull to answer.
	t.Setenv("BRIG_HYPERVISOR", "vz")

	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	resp := ask(t, socket, `{"op":"ensure","agent":"`+agent+`"}`)
	if !resp.OK {
		t.Fatalf("the sandbox did not come up: %+v", resp)
	}
	// What this test is about: narration is not a warning. A boot that went
	// perfectly used to come back reporting "starting sandbox ..." as a
	// warning about itself, which is the confusion Config.Progress exists to
	// end. Anything a client is told here has to be something to act on.
	for _, w := range resp.Warnings {
		if strings.Contains(w, "starting sandbox") || strings.Contains(w, "workspace ") {
			t.Errorf("progress narration came back as a warning: %q", w)
		}
		if !strings.Contains(w, "BRIG_VERIFY") {
			t.Errorf("a boot with nothing wrong with it warned anyway: %q", w)
		}
	}
}

// A profile's runtimeBin has to reach the same binary through the daemon as it
// does through the CLI. It did not: the daemon detected a runtime once at
// startup, with no profile in hand to take a preference from, so a profile
// pinning a build was honoured when you typed `brig run` and ignored when a
// client asked brigd for the same sandbox.
func TestAProfilesRuntimeBinReachesTheSameBinaryThroughTheDaemon(t *testing.T) {
	// Nothing in the environment: BRIG_RUNTIME_BIN beats the profile, which is
	// the usual order, and would answer this question for the wrong reason.
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", "")
	pinned := filepath.Join(shortDir(t), "hull-of-my-own")
	if err := os.WriteFile(pinned, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := testProfile(t, "pinnedruntime", "runtimeBin: "+pinned)

	cfg, _, err := newDaemon().config(Request{Agent: agent})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Runtime.Bin() != pinned {
		t.Errorf("the daemon drives %q, want the profile's %q", cfg.Runtime.Bin(), pinned)
	}

	// The CLI's own resolution, spelled as cmd/brig spells it. The two paths
	// agreeing is the property; either one being right on its own is not.
	p, ok := profile.Lookup(agent)
	if !ok {
		t.Fatalf("profile %q did not register", agent)
	}
	rt, err := runtime.DetectFor(runtime.Preference{Bin: p.RuntimeBin})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Bin() != cfg.Runtime.Bin() {
		t.Errorf("the CLI drives %q and the daemon %q", rt.Bin(), cfg.Runtime.Bin())
	}
}

// livenessRuntime answers the one question the inventory asks. Everything else
// panics through the embedded nil interface, which is louder than a stub that
// quietly answers something the status report never asked.
type livenessRuntime struct {
	runtime.Runtime
	running bool
	err     error
}

func (l livenessRuntime) Running(string) (bool, error) { return l.running, l.err }

// The inventory re-reads liveness from the runtime on every report, so a
// runtime that cannot be asked has to be reported as unanswered rather than as
// a stopped sandbox. Folded into running:false it reads as a sandbox that
// exited, and the operator goes looking for a sandbox that may well still be
// up.
func TestStatusSaysWhenTheRuntimeCouldNotBeAsked(t *testing.T) {
	d := newDaemon()
	d.sessions["brig-broken"] = entry{
		Session: Session{Agent: "claude-code", Sandbox: "brig-broken"},
		rt:      livenessRuntime{err: errors.New("cannot connect to the daemon")},
	}
	d.sessions["brig-up"] = entry{
		Session: Session{Agent: "claude-code", Sandbox: "brig-up"},
		rt:      livenessRuntime{running: true},
	}

	bySandbox := map[string]Session{}
	for _, s := range d.status() {
		bySandbox[s.Sandbox] = s
	}

	broken := bySandbox["brig-broken"]
	if broken.RunningError == "" {
		t.Error("a runtime that could not be asked was reported as a plain stopped sandbox")
	}
	if !strings.Contains(broken.RunningError, "cannot connect to the daemon") {
		t.Errorf("the runtime's explanation was dropped: %q", broken.RunningError)
	}
	if broken.Running {
		t.Error("a sandbox nothing could answer for was reported as running")
	}

	// The answers that were given are unchanged.
	if up := bySandbox["brig-up"]; !up.Running || up.RunningError != "" {
		t.Errorf("a running sandbox was misreported: %+v", up)
	}
}

// askJSON sends one request and decodes the response as a bare object, so a
// test can tell a field that is absent from one that is present and empty --
// which is the whole question for an echoed id.
func askJSON(t *testing.T, socket, request string) map[string]any {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, request+"\n"); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.NewDecoder(conn).Decode(&m); err != nil {
		t.Fatalf("no response to %s: %v", request, err)
	}
	return m
}

// Every op's response carries the protocol version, and echoes the request's id
// when it had one -- absent in, absent out -- so a client pipelining several
// requests on one connection can match each answer to its question and tell what
// it is talking to.
func TestEveryResponseCarriesVersionAndEchoesID(t *testing.T) {
	stubRuntime(t)
	agent := testProfile(t, "versioned")
	t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
	// Off, so a cold boot does not stop to check an image with no cosign here.
	t.Setenv("BRIG_VERIFY", "off")
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	// ensure first so status has something and stop has something to stop; every
	// op is exercised, each with an id of its own.
	for _, req := range []string{
		`{"op":"version","id":"one"}`,
		`{"op":"ensure","agent":"` + agent + `","id":"two"}`,
		`{"op":"status","id":"three"}`,
		`{"op":"stop","agent":"` + agent + `","id":"four"}`,
	} {
		m := askJSON(t, socket, req)
		if v, ok := m["v"].(float64); !ok || int(v) != protocolVersion {
			t.Errorf("%s: response does not carry v=%d: %v", req, protocolVersion, m["v"])
		}
		if _, ok := m["code"]; !ok {
			t.Errorf("%s: response carries no code", req)
		}
	}

	// The ids above, read back one by one.
	for _, tc := range []struct{ req, id string }{
		{`{"op":"version","id":"one"}`, "one"},
		{`{"op":"status","id":"three"}`, "three"},
	} {
		if m := askJSON(t, socket, tc.req); m["id"] != tc.id {
			t.Errorf("%s: id echoed as %v, want %q", tc.req, m["id"], tc.id)
		}
	}

	// Absent in, absent out: no id key at all, not an empty one.
	if m := askJSON(t, socket, `{"op":"version"}`); m["id"] != nil {
		t.Errorf("a request with no id got one back: %v", m["id"])
	}
}

// A request with no version is served as version 1: there is no client older
// than the first. A version brigd does not speak is refused with the usage code
// and an error naming what it does speak, rather than run against a shape it may
// not understand.
func TestProtocolVersionHandling(t *testing.T) {
	stubRuntime(t)
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	if resp := ask(t, socket, `{"op":"version"}`); !resp.OK || resp.V != protocolVersion {
		t.Errorf("a request with no version was not served as %d: %+v", protocolVersion, resp)
	}

	resp := ask(t, socket, `{"op":"version","v":99}`)
	if resp.OK {
		t.Errorf("an unknown protocol version was served: %+v", resp)
	}
	if resp.Code != 2 {
		t.Errorf("an unknown protocol version was not the usage code 2: %+v", resp)
	}
	if !strings.Contains(resp.Error, strconv.Itoa(protocolVersion)) {
		t.Errorf("the refusal does not name the versions brigd speaks: %q", resp.Error)
	}
	// The refusal still carries the daemon's own version, so the client learns
	// what it is talking to from the same answer.
	if resp.V != protocolVersion {
		t.Errorf("a version refusal carried no v of its own: %+v", resp)
	}
}

// Each failure shape carries the code cmd/brig would return for the same cause,
// so a script driving brigd branches the way one driving brig does. The runtime
// case gets a test of its own because it needs a different environment.
func TestErrorPathsCarryTheirCode(t *testing.T) {
	stubRuntime(t)
	agent := testProfile(t, "codes")
	t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	// An unknown op is a usage error.
	if resp := ask(t, socket, `{"op":"frobnicate"}`); resp.OK || resp.Code != 2 {
		t.Errorf("an unknown op was not the usage code 2: %+v", resp)
	}
	// An unknown profile resolves to nothing.
	if resp := ask(t, socket, `{"op":"ensure","agent":"no-such-profile"}`); resp.OK || resp.Code != 3 {
		t.Errorf("an unknown profile was not the not-found code 3: %+v", resp)
	}
	// A stop for a session the daemon never started and the runtime is not
	// running is "no such session".
	if resp := ask(t, socket, `{"op":"stop","agent":"`+agent+`"}`); resp.OK || resp.Code != 3 {
		t.Errorf("a stop for a session that is not there was not the not-found code 3: %+v", resp)
	}
}

// A runtime that is not there is the runtime code, through the fake: a profile
// pinning a binary that is not on disk fails that request with 4.
func TestAMissingRuntimeIsTheRuntimeCode(t *testing.T) {
	// BRIG_RUNTIME_BIN would beat the profile, so it is cleared: the profile's
	// own runtimeBin is what has to be resolved, and it points at nothing.
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", "")
	missing := filepath.Join(shortDir(t), "not-a-runtime")
	agent := testProfile(t, "noruntime", "runtimeBin: "+missing)
	t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	resp := ask(t, socket, `{"op":"ensure","agent":"`+agent+`"}`)
	if resp.OK {
		t.Fatalf("a profile pinning a missing runtime booted: %+v", resp)
	}
	if resp.Code != 4 {
		t.Errorf("a missing runtime was not the runtime code 4: %+v", resp)
	}
}

// A policy the backend cannot enforce is the capability code through the
// daemon, as it is through the CLI. ensure reaches the refusal through
// EnsureRunning, a path of its own, and a wrap there that flattens the error to
// its words turns the 7 into a 1.
func TestAPolicyVzCannotEnforceIsTheCapabilityCode(t *testing.T) {
	stubRuntime(t)
	agent := testProfile(t, "policyvz", "hypervisor: vz")
	t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
	t.Setenv("BRIG_VERIFY", "off")
	dir := shortDir(t)
	doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\nspec:\n  egress:\n    default: deny\n"
	if err := os.WriteFile(filepath.Join(dir, "no-net.yaml"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	bound := "profiles:\n  " + agent + ": [no-net]\n"
	if err := os.WriteFile(filepath.Join(dir, "attachments.yaml"), []byte(bound), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_POLICY_DIR", dir)
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	resp := ask(t, socket, `{"op":"ensure","agent":"`+agent+`"}`)
	if resp.OK {
		t.Fatalf("a policy vz cannot enforce was booted: %+v", resp)
	}
	if resp.Code != 7 {
		t.Errorf("a policy vz cannot enforce was not the capability code 7: %+v", resp)
	}
}

// The same refusal for a profile that sets network: isolated, as most shipped
// profiles do. vz and qemu refuse that network too, and the policy refusal is
// the one the response carries, with code 7.
func TestAPolicyOnAProfileThatSetsIsolatedIsTheCapabilityCode(t *testing.T) {
	for _, hv := range []string{"vz", "qemu"} {
		t.Run(hv, func(t *testing.T) {
			stubRuntime(t)
			agent := testProfile(t, "policyiso"+hv, "hypervisor: "+hv, "network: isolated")
			t.Setenv("BRIG_HYPERVISOR", hv)
			for _, key := range []string{"BRIG_NETWORK", "BRIG_POLICYISO" + strings.ToUpper(hv) + "_NETWORK"} {
				t.Setenv(key, "")
				if err := os.Unsetenv(key); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("BRIG_WORKSPACE", filepath.Join(shortDir(t), "ws"))
			t.Setenv("BRIG_VERIFY", "off")
			dir := shortDir(t)
			doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\nspec:\n  egress:\n    default: deny\n"
			if err := os.WriteFile(filepath.Join(dir, "no-net.yaml"), []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			bound := "profiles:\n  " + agent + ": [no-net]\n"
			if err := os.WriteFile(filepath.Join(dir, "attachments.yaml"), []byte(bound), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_POLICY_DIR", dir)
			socket := filepath.Join(shortDir(t), "brigd.sock")
			startDaemon(t, socket)

			resp := ask(t, socket, `{"op":"ensure","agent":"`+agent+`"}`)
			if resp.OK {
				t.Fatalf("a policy %s cannot enforce was booted: %+v", hv, resp)
			}
			if resp.Code != 7 {
				t.Errorf("a policy %s cannot enforce was not the capability code 7: %+v", hv, resp)
			}
		})
	}
}

// The peer decision, driven for both answers without a second user on the box:
// the daemon's own uid is served, another is refused, and the refusal is a
// well-formed response line rather than a dropped connection.
func TestThePeerDecision(t *testing.T) {
	own := os.Getuid()
	if !peerAllowed(own, own) {
		t.Error("the daemon's own uid was refused")
	}
	if peerAllowed(own+1, own) {
		t.Error("a uid other than the daemon's was served")
	}

	// The line a refused peer gets, stamped exactly as accept stamps it.
	refusal := stamp(Request{}, peerRefusal(own+1, own))
	if refusal.V != protocolVersion {
		t.Errorf("the refusal carries no protocol version: %+v", refusal)
	}
	if refusal.OK {
		t.Errorf("the refusal reports ok: %+v", refusal)
	}
	if refusal.Code != 1 {
		t.Errorf("the refusal is not the general-failure code 1: %+v", refusal)
	}
	if !strings.Contains(refusal.Error, strconv.Itoa(own+1)) {
		t.Errorf("the refusal does not name the uid it turned away: %q", refusal.Error)
	}
}

// TestServeInAHelperProcess is not a test. It is how the test above starts a
// second daemon in a second process, which is the only honest way to ask the
// question: a lock is held against other processes, and this one already holds
// it.
func TestServeInAHelperProcess(t *testing.T) {
	socket := os.Getenv("BRIGD_HELPER_SOCKET")
	if socket == "" {
		t.Skip("not the helper process; see TestASecondDaemonRefusesTheSocketOfARunningOne")
	}
	// main's own exit path, so the test above asserts on what a user would see.
	if err := serve(socket); err != nil {
		_, _ = os.Stderr.WriteString("brigd: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(0)
}

// fallbackPath puts a PATH of its own in place, holding a runtime binary that
// exists and does nothing under each name given, and pins the nerdctl runtime
// so darwin's default of hull does not decide the question.
func fallbackPath(t *testing.T, names ...string) {
	t.Helper()
	dir := shortDir(t)
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("BRIG_RUNTIME", "nerdctl")
	t.Setenv("BRIG_RUNTIME_BIN", "")
}

// The daemon resolves its runtime the way the CLI does, so with no nerdctl on
// PATH it drives docker too. The CLI says so on stderr (#30); the daemon's
// stderr is nobody's terminal, so the note has to reach the client that asked
// with the request's warnings, or a client is handed a docker-backed sandbox
// with {"ok":true} and nothing else.
func TestTheDaemonSaysWhenItFellBackToDocker(t *testing.T) {
	fallbackPath(t, "docker")
	agent := testProfile(t, "fellback")

	cfg, said, err := newDaemon().config(Request{Agent: agent})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(cfg.Runtime.Bin()) != "docker" {
		t.Fatalf("the daemon drives %q, want the docker on PATH", cfg.Runtime.Bin())
	}
	got := strings.Join(warnings(said), "\n")
	if !strings.Contains(got, "nerdctl is not on PATH") || !strings.Contains(got, cfg.Runtime.Bin()) {
		t.Errorf("the client is not told the daemon took docker: %q", got)
	}
}

// docker sits beside nerdctl here, so a note keyed off docker being installed
// rather than taken fails this.
func TestTheDaemonSaysNothingWhenNerdctlIsThere(t *testing.T) {
	fallbackPath(t, "nerdctl", "docker")
	agent := testProfile(t, "nofallback")

	_, said, err := newDaemon().config(Request{Agent: agent})
	if err != nil {
		t.Fatal(err)
	}
	if got := warnings(said); len(got) != 0 {
		t.Errorf("nerdctl was found, yet the client is warned: %q", got)
	}
}

// brigd boots no session of a Brigfile target. Its requests name a profile,
// and a sandbox name that is a target's is refused before the runtime is
// asked to start anything: only `brig run --target` starts one, after you
// approve what it runs. The guard inside EnsureRunning that holds for any
// path that skips the gate is tested in internal/wrap.
func TestBrigdStartsNoSessionOfABrigfileTarget(t *testing.T) {
	dir := shortDir(t)
	log := filepath.Join(dir, "argv.log")
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte(hullstub.MacOS(`#!/bin/sh
echo "$@" >> `+log+`
if [ "$1" = inspect ]; then
  printf 'instance not found: %s\n' "$2" >&2
  exit 1
fi
exit 0
`)), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	t.Setenv("BRIG_VERIFY", "off")
	t.Setenv("BRIG_STATE_DIR", filepath.Join(dir, "state"))
	agent := testProfile(t, "targetcheck")
	t.Setenv("BRIG_NAME", "brig--dev-0123456789abcdef0123")
	socket := filepath.Join(shortDir(t), "brigd.sock")
	startDaemon(t, socket)

	resp := ask(t, socket, `{"op":"ensure","agent":"`+agent+`"}`)
	if resp.OK {
		t.Fatalf("brigd started a target's sandbox: %+v", resp)
	}
	if !strings.Contains(resp.Error, "Brigfile target") {
		t.Errorf("the refusal does not say why: %q", resp.Error)
	}
	argv, _ := os.ReadFile(log)
	for _, line := range strings.Split(string(argv), "\n") {
		if strings.HasPrefix(line, "run") || strings.HasPrefix(line, "create") {
			t.Errorf("the runtime was asked to boot: %s", line)
		}
	}
}

// pausedStub is a hull that lists sandbox as paused.
func pausedStub(t *testing.T, sandbox string) {
	t.Helper()
	bin := stubRuntime(t)
	if err := os.WriteFile(bin, []byte(hullstub.MacOS("#!/bin/sh\n[ \"$1\" = ps ] && echo '"+sandbox+" paused'\nexit 0\n")), 0o755); err != nil {
		t.Fatal(err)
	}
}

// ensure refuses a paused sandbox ahead of BuildEnv, which writes to the guest
// home.
func TestEnsureRefusesAPausedSandboxBeforeItsHomeIsWritten(t *testing.T) {
	agent := testProfile(t, "pausedcheck")
	pausedStub(t, "brig-pausedcheck")
	ws := filepath.Join(shortDir(t), "ws")
	t.Setenv("BRIG_WORKSPACE", ws)
	t.Setenv("BRIG_STATE_DIR", shortDir(t))
	t.Setenv("BRIG_VERIFY", "off")

	resp := newDaemon().ensure(Request{Agent: agent})
	if resp.OK || resp.Error != wrap.ErrSandboxPaused.Error() {
		t.Errorf("ensure = %+v, want the paused refusal", resp)
	}
	if entries, _ := os.ReadDir(ws); len(entries) != 0 {
		t.Errorf("the guest home holds %v, want nothing", entries)
	}
}

// pauseRuntime is a livenessRuntime that can pause.
type pauseRuntime struct {
	livenessRuntime
	paused bool
	err    error
}

func (r pauseRuntime) Paused(string) (bool, error) { return r.paused, r.err }

// paused is set on a positive answer only, beside running.
func TestStatusSaysPaused(t *testing.T) {
	d := newDaemon()
	up := livenessRuntime{running: true}
	for name, rt := range map[string]pauseRuntime{
		"brig-paused":  {up, true, nil},
		"brig-up":      {up, false, nil},
		"brig-unknown": {up, true, errors.New("cannot connect")},
	} {
		d.sessions[name] = entry{Session: Session{Sandbox: name}, rt: rt}
	}
	for _, s := range d.status() {
		if !s.Running || s.Paused != (s.Sandbox == "brig-paused") {
			t.Errorf("%+v", s)
		}
	}
}
