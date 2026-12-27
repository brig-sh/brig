// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/execsup"
)

// fakeOutput is the output route of the fake deployment, which keeps what it
// took of each exec. The room's lock guards it.
type fakeOutput struct {
	stored  map[string][]byte
	appends []outputAppend
	// answer, when set, answers an append in place of the route when it
	// returns true. n counts the appends, from 1.
	answer func(w http.ResponseWriter, n int) bool
}

// outputAppend is one request to the output route, and the status it got.
type outputAppend struct {
	id     string
	offset int64
	body   string
	status int
}

func (o *fakeOutput) serve(t *testing.T, w http.ResponseWriter, r *http.Request, id string) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return // The agent gave up on it: see fakeRoom.handler.
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || r.Method != http.MethodPut || r.Header.Get("Content-Type") != "application/octet-stream" ||
		r.Header.Get("X-API-Key") != testHostKey || len(body) > 1<<20 {
		t.Errorf("a bad append: %s %s, %v, %d bytes", r.Method, r.URL, r.Header, len(body))
	}
	a := outputAppend{id: id, offset: offset, body: string(body), status: http.StatusOK}
	defer func() { o.appends = append(o.appends, a) }()
	if o.answer != nil {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		if o.answer(sw, len(o.appends)+1) {
			a.status = sw.status
			return
		}
	}
	if o.stored == nil {
		o.stored = map[string][]byte{}
	}
	if have := int64(len(o.stored[id])); offset != have {
		a.status = http.StatusConflict
		w.WriteHeader(a.status)
		fmt.Fprintf(w, `{"error":{"code":"offset_mismatch","message":"m"},"next_offset":%d}`, have)
		return
	}
	o.stored[id] = append(o.stored[id], body...)
	fmt.Fprintf(w, `{"next_offset":%d,"state":"open","cut_by":null,"redacted":false}`, len(o.stored[id]))
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

// commandOutputID returns the command id of an output route.
func commandOutputID(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, controlroom.Base+"/agent/commands/")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rest, "/output")
}

// streamed is what the deployment holds of the output of exec id, and the
// appends it got.
func (x *execEnv) streamed(id string) (string, []outputAppend) {
	x.mr.room.mu.Lock()
	defer x.mr.room.mu.Unlock()
	return string(x.mr.room.output.stored[id]), slices.Clone(x.mr.room.output.appends)
}

func (x *execEnv) hasStreamed(id, want string) func() bool {
	return func() bool { got, _ := x.streamed(id); return got == want }
}

// steps is an exec script that runs each command once the file step names for
// it is there, and the func that makes the nth of them.
func steps(t *testing.T, commands ...string) (script string, step func(n int)) {
	t.Helper()
	dir := t.TempDir()
	file := func(n int) string { return filepath.Join(dir, strconv.Itoa(n)) }
	var b strings.Builder
	for n, c := range commands {
		fmt.Fprintf(&b, "i=0; until [ -e '%s' ] || [ $i -ge 1000 ]; do sleep 0.02; i=$((i+1)); done; %s\n", file(n), c)
	}
	return b.String(), func(n int) {
		t.Helper()
		if err := os.WriteFile(file(n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// What an exec prints reaches the deployment while it runs, in order and
// masked, at the agent's own cadence, and all of it is there before the signed
// result is.
func TestManagedExecOutputIsSentWhileItRuns(t *testing.T) {
	x := newExecEnv(t)
	const secret = "s3cr3t-value"
	env := map[string]string{"API_TOKEN": secret}
	script, step := steps(t, `echo "one $API_TOKEN"`, "echo two >&2", "printf 'three\\nno line end'")
	id := cid("e1")
	cmd, stmt := x.execCommand(id, execArgsOf(60, env, "sh", "-c", script))
	x.deliverWith(t, cmd, env)
	done, cancel := x.start(t)
	want := ""
	for n, line := range []string{"one [masked]\n", "two\n"} {
		step(n)
		want += line
		if !waitFor(t, func() bool {
			b, _, _ := execsup.ReadOutput(x.dir(id), 0, 1<<20)
			return string(b) == want
		}) {
			t.Fatalf("the command did not print %q\n%s", line, x.out)
		}
		printed := time.Now()
		if !waitFor(t, x.hasStreamed(id, want)) {
			got, _ := x.streamed(id)
			t.Fatalf("the deployment holds %q, want %q\n%s", got, want, x.out)
		}
		// A look each second, and slack for a loaded machine.
		if d := time.Since(printed); d > 3*time.Second {
			t.Errorf("%q took %v to be sent", line, d)
		}
		if len(x.results()) != 0 {
			t.Fatal("the exec was answered while it ran")
		}
	}
	step(2)
	ok := waitFor(t, x.answered(id))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("not answered\n%s", x.out)
	}
	want += "three\nno line end"
	got, appends := x.streamed(id)
	if got != want {
		t.Errorf("the deployment holds %q, want %q", got, want)
	}
	next := int64(0)
	for _, a := range appends {
		if a.status != http.StatusOK || a.offset != next {
			t.Errorf("an append at %d was answered %d, want one at %d", a.offset, a.status, next)
		}
		next += int64(len(a.body))
	}
	r, _ := x.answer(id)
	if out := ranAs(t, r, stmt); out.Stdout != want || out.Truncated {
		t.Errorf("answered %+v", out)
	}
	paths, _, _ := x.mr.room.snapshot()
	base := controlroom.Base + "/agent/commands/" + id
	if last := len(paths) - 1 - slices.Index(reversed(paths), base+"/output"); last > slices.Index(paths, base+"/result") {
		t.Error("output was sent after the result")
	}
	if strings.Contains(x.out.String(), "three") || strings.Contains(x.out.String(), secret) {
		t.Errorf("the log holds output:\n%s", x.out)
	}
}

func reversed(s []string) []string {
	s = slices.Clone(s)
	slices.Reverse(s)
	return s
}

// quick shortens the cadence of the output.
func (x *execEnv) quick() {
	x.cfg.contain.outputPace = outputPace{flush: 5 * time.Millisecond}
}

// The next agent goes on with the stream of an exec that the one before it
// started: the deployment names the offset, and ends up with every byte once,
// what was printed while no agent ran included.
func TestManagedExecOutputResumesAfterAnAgentRestart(t *testing.T) {
	x := newExecEnv(t)
	x.quick()
	id := cid("e1")
	script, step := steps(t, "echo one", "echo two", "echo three")
	cmd, stmt := x.execCommand(id, execArgsOf(60, nil, "sh", "-c", script))
	x.deliver(cmd)
	step(0)
	x.runUntil(t, x.hasStreamed(id, "one\n"))
	_, before := x.streamed(id)
	step(1)
	if !waitFor(t, func() bool {
		b, _, _ := execsup.ReadOutput(x.dir(id), 0, 1<<20)
		return string(b) == "one\ntwo\n"
	}) {
		t.Fatal("the command did not go on without its agent")
	}

	x.redeliver(cmd)
	done, cancel := x.start(t)
	resumed := waitFor(t, x.hasStreamed(id, "one\ntwo\n"))
	step(2)
	ok := waitFor(t, x.answered(id))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	got, appends := x.streamed(id)
	if !resumed || !ok || got != "one\ntwo\nthree\n" {
		t.Fatalf("resumed %v, answered %v, the deployment holds %q\n%s", resumed, ok, got, x.out)
	}
	after := appends[len(before):]
	if len(after) < 2 || after[0].status != http.StatusConflict || after[0].body != "" || after[1].offset != 4 || after[1].status != http.StatusOK {
		t.Errorf("the next agent sent %+v, want an empty append refused and then one at 4", after)
	}
	r, _ := x.answer(id)
	if out := ranAs(t, r, stmt); out.Stdout != got {
		t.Errorf("answered %+v", out)
	}
}

// An exec that prints nothing keeps its stream open with empty appends, each
// a keepalive interval after the last, and goes on sending once it prints.
func TestManagedSilentExecSendsKeepalives(t *testing.T) {
	x := newExecEnv(t)
	x.quick()
	const every = 50 * time.Millisecond
	x.cfg.contain.outputPace.keepalive = every
	id := cid("e1")
	script, step := steps(t, "echo late")
	cmd, _ := x.execCommand(id, execArgsOf(60, nil, "sh", "-c", script))
	x.deliver(cmd)
	began := time.Now()
	done, cancel := x.start(t)
	kept := waitFor(t, func() bool { _, a := x.streamed(id); return len(a) >= 4 })
	_, appends := x.streamed(id)
	if most := int(time.Since(began)/every) + 1; len(appends) > most {
		t.Errorf("%d appends, want at most one each %v", len(appends), every)
	}
	step(0)
	ok := waitFor(t, x.answered(id))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !kept || !ok {
		t.Fatalf("%d appends, answered %v\n%s", len(appends), ok, x.out)
	}
	for _, a := range appends {
		if a.offset != 0 || a.body != "" || a.status != http.StatusOK {
			t.Errorf("a silent exec sent %+v", a)
		}
	}
	if got, _ := x.streamed(id); got != "late\n" {
		t.Errorf("the deployment holds %q", got)
	}
}

// Once the deployment says that a stream ended or was cut, or that it knows no
// such exec, nothing more of it is sent. The exec runs on and is answered.
func TestManagedExecOutputStopsWhenTheDeploymentSaysSo(t *testing.T) {
	for _, c := range []struct {
		name, body, log string
		status          int
	}{
		{"cut", `{"next_offset":4,"state":"cut","cut_by":"command_cap"}`, "(cut, command_cap)", 200},
		{"ended", `{"next_offset":4,"state":"ended"}`, "(ended)", 200},
		{"not found", `{"error":{"code":"not_found"}}`, "not_found", 404},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newExecEnv(t)
			x.quick()
			x.cfg.contain.outputPace.keepalive = 20 * time.Millisecond
			x.mr.room.output.answer = func(w http.ResponseWriter, _ int) bool {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.body)
				return true
			}
			id := cid("e1")
			script, step := steps(t, "echo one", "echo two; exit 3")
			cmd, stmt := x.execCommand(id, execArgsOf(60, nil, "sh", "-c", script))
			x.deliver(cmd)
			step(0)
			done, cancel := x.start(t)
			told := waitFor(t, func() bool { return strings.Contains(x.out.String(), c.log) })
			time.Sleep(100 * time.Millisecond) // some keepalives long
			step(1)
			ok := waitFor(t, x.answered(id))
			cancel()
			if err := ended(t, done); err != nil {
				t.Fatal(err)
			}
			if !told || !ok {
				t.Fatalf("told %v, answered %v\n%s", told, ok, x.out)
			}
			if _, appends := x.streamed(id); len(appends) != 1 {
				t.Errorf("%d appends, want the one that was answered: %+v", len(appends), appends)
			}
			if n := strings.Count(x.out.String(), c.log); n != 1 {
				t.Errorf("logged %d times\n%s", n, x.out)
			}
			r, _ := x.answer(id)
			if out := ranAs(t, r, stmt); out.ExitCode != 3 || out.Stdout != "one\ntwo\n" {
				t.Errorf("answered %+v", out)
			}
		})
	}
}

// An append refused for now is sent again, after the wait the deployment asks
// for, and nothing is lost. No log line holds a byte of the output, though the
// refusal repeats it.
func TestManagedExecOutputIsSentAgainAfterARefusal(t *testing.T) {
	x := newExecEnv(t)
	x.quick()
	const text = "text-the-command-printed"
	var refused, retried time.Time
	x.mr.room.output.answer = func(w http.ResponseWriter, n int) bool {
		switch n {
		case 1:
			refused = time.Now()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":"rate_limited","message":"`+text+`"}}`)
		case 2:
			retried = time.Now()
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":"unavailable","message":"`+text+`"}}`)
		case 3:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, text)
		default:
			return false
		}
		return true
	}
	id := cid("e1")
	script, step := steps(t, "echo "+text, "true")
	cmd, _ := x.execCommand(id, execArgsOf(60, nil, "sh", "-c", script))
	x.deliver(cmd)
	step(0)
	done, cancel := x.start(t)
	sent := waitFor(t, x.hasStreamed(id, text+"\n"))
	step(1)
	ok := waitFor(t, x.answered(id))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if !sent || !ok {
		got, _ := x.streamed(id)
		t.Fatalf("the deployment holds %q, answered %v\n%s", got, ok, x.out)
	}
	if d := retried.Sub(refused); d < 900*time.Millisecond {
		t.Errorf("sent again after %v, want the second Retry-After asked for", d)
	}
	if log := x.out.String(); strings.Contains(log, text) || !strings.Contains(log, "HTTP 503: unavailable") {
		t.Errorf("the log holds the output, or no reason:\n%s", log)
	}
}

// A deployment that takes no output does not hold back the result for longer
// than the final wait, and a request that hangs is cut off.
func TestManagedExecResultDoesNotWaitForItsOutput(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
	}{{"refused", http.StatusServiceUnavailable}, {"rate limited", http.StatusTooManyRequests}, {"hangs", 0}} {
		t.Run(c.name, func(t *testing.T) {
			x := newExecEnv(t)
			x.quick()
			x.cfg.contain.outputPace.final = 200 * time.Millisecond
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			x.mr.room.output.answer = func(w http.ResponseWriter, _ int) bool {
				if c.status == 0 {
					// Without the room's lock, or no other route would answer.
					x.mr.room.mu.Unlock()
					<-release
					x.mr.room.mu.Lock()
					return true
				}
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(c.status)
				return true
			}
			id := cid("e1")
			cmd, stmt := x.execCommand(id, execArgsOf(60, nil, "echo", "one"))
			x.deliver(cmd)
			began := time.Now()
			x.runUntil(t, x.answered(id))
			if d := time.Since(began); d > 10*time.Second {
				t.Errorf("answered after %v", d)
			}
			r, _ := x.answer(id)
			if out := ranAs(t, r, stmt); out.Stdout != "one\n" {
				t.Errorf("answered %+v", out)
			}
		})
	}
}

// Output that comes faster than it is sent goes in batches of at most 1 MiB,
// each but the last ending at a line end, before the result.
func TestManagedExecOutputGoesInBatches(t *testing.T) {
	x := newExecEnv(t)
	id := cid("e1")
	cmd, stmt := x.execCommand(id, execArgsOf(60, nil, "sh", "-c", "yes 0123456789 | head -c 2500000"))
	x.deliver(cmd)
	x.runUntil(t, x.answered(id))
	got, appends := x.streamed(id)
	if want := strings.Repeat("0123456789\n", 2500000/11+1)[:2500000]; got != want {
		t.Errorf("the deployment holds %d bytes, want the %d printed", len(got), len(want))
	}
	if len(appends) < 3 {
		t.Errorf("%d appends", len(appends))
	}
	for i, a := range appends[:len(appends)-1] {
		if !strings.HasSuffix(a.body, "\n") {
			t.Errorf("append %d of %d bytes ends inside a line", i, len(a.body))
		}
	}
	r, _ := x.answer(id)
	if out := ranAs(t, r, stmt); out.ExitCode != 0 || len(out.Stdout) != maxExecOutput {
		t.Errorf("answered exit code %d and %d bytes", out.ExitCode, len(out.Stdout))
	}
}

// appendClient is a managedClient that takes output alone.
type appendClient struct {
	managedClient
	take func(offset int64, batch []byte) (controlroom.OutputAnswer, error)
}

func (c appendClient) AppendCommandOutput(_ context.Context, _ string, offset int64, batch []byte) (controlroom.OutputAnswer, error) {
	return c.take(offset, batch)
}

// spoolDir is the directory of an exec that printed out, and the func that
// prints more.
func spoolDir(t *testing.T, out string) (dir string, more func(string)) {
	t.Helper()
	dir = t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	more = func(s string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, "out.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	more(out)
	return dir, more
}

// While the managed gate is closed nothing of a running exec's output leaves
// the host, no keepalive either. Once it opens the stream goes on where it
// was. An exec that ends with the gate closed sends nothing more, and its
// result waits for no longer than the final wait.
func TestManagedExecOutputIsHeldWhileTheGateIsClosed(t *testing.T) {
	dir, more := spoolDir(t, "one\n")
	synctest.Test(t, func(t *testing.T) {
		var (
			open atomic.Bool
			mu   sync.Mutex
			sent []outputAppend
		)
		open.Store(true)
		m := &managedCommander{logf: t.Logf, permitted: open.Load, client: appendClient{take: func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
			mu.Lock()
			defer mu.Unlock()
			if !open.Load() {
				t.Errorf("sent %q at %d with the gate closed", batch, offset)
			}
			sent = append(sent, outputAppend{offset: offset, body: string(batch)})
			return controlroom.OutputAnswer{NextOffset: offset + int64(len(batch)), State: controlroom.OutputOpen}, nil
		}}}
		// after lets d pass, and returns what was sent meanwhile.
		after := func(d time.Duration) []outputAppend {
			time.Sleep(d)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			got := sent
			sent = nil
			return got
		}
		s := m.sendOutput(t.Context(), "e1", dir, false)
		if got := after(outputFlushEvery / 2); !slices.Equal(got, []outputAppend{{body: "one\n"}}) {
			t.Fatalf("sent %+v with the gate open", got)
		}
		open.Store(false)
		after(3 * outputKeepalive)
		more("two\n")
		after(3 * outputKeepalive)
		open.Store(true)
		if got := after(outputFlushEvery); !slices.Equal(got, []outputAppend{{offset: 4, body: "two\n"}}) {
			t.Errorf("sent %+v once the gate opened, want the rest from 4", got)
		}
		open.Store(false)
		more("three\n")
		began := time.Now()
		s.finish()
		if d := time.Since(began); d != outputFinalWait {
			t.Errorf("the exec's end waited %v, want %v", d, outputFinalWait)
		}
	})
}

// Once the deployment refused the host no lease can open the gate again, so the
// sender of an exec with output left to send does not wait for one: it ends by
// itself while the exec runs, and does not hold back the answer of one that
// ended.
func TestManagedExecOutputDoesNotWaitOnARefusedHost(t *testing.T) {
	for _, ends := range []bool{false, true} {
		t.Run(fmt.Sprintf("the exec ended %v", ends), func(t *testing.T) {
			dir, more := spoolDir(t, "one\n")
			synctest.Test(t, func(t *testing.T) {
				var (
					open atomic.Bool
					sent atomic.Int32
				)
				open.Store(true)
				m := &managedCommander{logf: t.Logf, permitted: open.Load, client: appendClient{take: func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
					sent.Add(1)
					return controlroom.OutputAnswer{NextOffset: offset + int64(len(batch)), State: controlroom.OutputOpen}, nil
				}}}
				s := m.sendOutput(t.Context(), "e1", dir, false)
				synctest.Wait()
				// The gate closes first, as in managedLeaser.refused, and the
				// sender is waiting for it to open when the refusal is known.
				open.Store(false)
				more("two\n")
				time.Sleep(3 * outputFlushEvery / 2)
				synctest.Wait()
				select {
				case <-s.done:
					t.Fatal("the sender ended though the host was not refused")
				default:
				}
				m.endCreates()
				began := time.Now()
				if ends {
					s.finish()
				} else {
					<-s.done
					s.cancel()
				}
				if d := time.Since(began); d > outputFlushEvery {
					t.Errorf("the sender ended %v after the refusal, want at most %v", d, outputFlushEvery)
				}
				if n := sent.Load(); n != 1 {
					t.Errorf("%d appends, want the one from before the gate closed", n)
				}
			})
		})
	}
}

// endedSender is a sender of the output in dir, of an exec that has ended.
func endedSender(dir string, logf func(string, ...any), take func(int64, []byte) (controlroom.OutputAnswer, error)) *outputSender {
	s := &outputSender{client: appendClient{take: take}, logf: logf, id: "e1", dir: dir,
		pace:      outputPace{flush: outputFlushEvery, keepalive: outputKeepalive, final: outputFinalWait},
		permitted: func() bool { return true }, ending: make(chan struct{})}
	close(s.ending)
	return s
}

// A read of the spool that fails once after the exec ended does not lose the
// rest of the output: the sender looks again a flush later.
func TestManagedExecOutputIsReadAgainAfterAFailedLastLook(t *testing.T) {
	dir, _ := spoolDir(t, "the tail\n")
	synctest.Test(t, func(t *testing.T) {
		// A directory that others can read is refused. The sender logs the
		// refusal, and the next look finds the directory as it should be.
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		failed := 0
		logf := func(format string, args ...any) {
			failed++
			t.Logf(format, args...)
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Error(err)
			}
		}
		var sent string
		s := endedSender(dir, logf, func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
			sent += string(batch)
			return controlroom.OutputAnswer{NextOffset: offset + int64(len(batch)), State: controlroom.OutputOpen}, nil
		})
		began := time.Now()
		s.run(t.Context(), false)
		if failed != 1 || sent != "the tail\n" {
			t.Errorf("%d failed reads, sent %q", failed, sent)
		}
		if d := time.Since(began); d != outputFlushEvery {
			t.Errorf("looked again after %v, want %v", d, outputFlushEvery)
		}
	})
}

// Each append that fails halves the next batch, so that one that was too large
// or too slow gets through in the end, but none goes below outputMinBatch. An
// append that is taken doubles the next one again.
func TestManagedExecOutputGoesInSmallerBatchesAfterAFailure(t *testing.T) {
	const line = "0123456789abcde\n" // a power of two, so batches are full
	want := strings.Repeat(line, 3<<20/len(line))
	dir, _ := spoolDir(t, want)
	synctest.Test(t, func(t *testing.T) {
		var (
			sizes  []int
			stored strings.Builder
		)
		s := endedSender(dir, t.Logf, func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
			sizes = append(sizes, len(batch))
			if offset != int64(stored.Len()) {
				t.Errorf("append %d is at %d, want %d", len(sizes), offset, stored.Len())
			}
			if len(sizes) <= 6 {
				return controlroom.OutputAnswer{}, &controlroom.StatusError{Status: http.StatusServiceUnavailable}
			}
			stored.Write(batch)
			return controlroom.OutputAnswer{NextOffset: int64(stored.Len()), State: controlroom.OutputOpen}, nil
		})
		s.run(t.Context(), false)
		if stored.String() != want {
			t.Errorf("the deployment holds %d bytes, want the %d printed", stored.Len(), len(want))
		}
		first := []int{1 << 20, 512 << 10, 256 << 10, 128 << 10, outputMinBatch, outputMinBatch, outputMinBatch, 2 * outputMinBatch}
		if len(sizes) < len(first) || !slices.Equal(sizes[:len(first)], first) {
			t.Errorf("batches of %v bytes, want %v first", sizes, first)
		}
	})
}

// A refusal that can pass does not end the stream: the output is sent again and
// delivered. A 400 says that the request itself is bad, so it ends the stream
// for good.
func TestManagedExecOutputRetriesOnlyARefusalThatCanPass(t *testing.T) {
	const text = "one\n"
	dir, _ := spoolDir(t, text)
	for _, c := range []struct {
		name   string
		status int
		stops  bool
	}{
		{name: "unauthorized", status: http.StatusUnauthorized},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "request timeout", status: http.StatusRequestTimeout},
		{name: "conflict with no offset", status: http.StatusConflict},
		{name: "too large", status: http.StatusRequestEntityTooLarge},
		{name: "bad request", status: http.StatusBadRequest, stops: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					sent   int
					stored string
				)
				s := endedSender(dir, t.Logf, func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
					sent++
					if sent == 1 {
						return controlroom.OutputAnswer{}, &controlroom.StatusError{Status: c.status}
					}
					stored += string(batch)
					return controlroom.OutputAnswer{NextOffset: offset + int64(len(batch)), State: controlroom.OutputOpen}, nil
				})
				s.run(t.Context(), false)
				wantSent, want := 2, text
				if c.stops {
					wantSent, want = 1, ""
				}
				if sent != wantSent || stored != want {
					t.Errorf("%d appends, delivered %q, want %d and %q", sent, stored, wantSent, want)
				}
			})
		})
	}
}

// An append that the deployment stored, but whose answer was lost, is met with a
// mismatch when it is sent again. The sender goes on from the offset named at
// once and with no smaller batch, also when it had moved to another offset just
// before, as an agent that takes an exec up does.
func TestManagedExecOutputGoesOnAtOnceAfterALostAnswer(t *testing.T) {
	const line = "0123456789abcde\n" // a power of two, so batches are full
	const held = 1 << 20
	want := strings.Repeat(line, 4<<20/len(line))
	dir, _ := spoolDir(t, want)
	for _, c := range []struct {
		name string
		lost error
	}{
		{"no answer", controlroom.ErrUnreachable},
		{"unavailable", &controlroom.StatusError{Status: http.StatusServiceUnavailable}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				type sent struct {
					offset int64
					size   int
					at     time.Duration
				}
				var got []sent
				began, stored := time.Now(), want[:held]
				s := endedSender(dir, t.Logf, func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
					got = append(got, sent{offset, len(batch), time.Since(began)})
					if offset != int64(len(stored)) {
						return controlroom.OutputAnswer{}, &controlroom.OffsetMismatchError{NextOffset: int64(len(stored))}
					}
					stored += string(batch)
					if len(got) == 2 {
						return controlroom.OutputAnswer{}, c.lost
					}
					return controlroom.OutputAnswer{NextOffset: int64(len(stored)), State: controlroom.OutputOpen}, nil
				})
				s.run(t.Context(), true)
				if stored != want {
					t.Errorf("the deployment holds %d bytes, want the %d printed", len(stored), len(want))
				}
				first := []sent{
					{0, 0, 0},
					{held, 1 << 20, 0},
					// The lost answer alone halves the batch and is waited after.
					{held, 512 << 10, outputRetryMin},
					{2 * held, 512 << 10, outputRetryMin},
				}
				if len(got) < len(first) || !slices.Equal(got[:len(first)], first) {
					t.Errorf("sent %+v, want %+v first", got, first)
				}
			})
		})
	}
}

// An offset that the output does not reach is not taken: the sender of a running
// exec says so once and ends, and sends no keepalive after it. One at the end of
// the spool is good.
func TestManagedExecOutputStopsAtAnOffsetOutOfBounds(t *testing.T) {
	const text = "text-the-command-printed\n"
	dir, _ := spoolDir(t, text)
	taken := func(next int64) func([]byte) (controlroom.OutputAnswer, error) {
		return func([]byte) (controlroom.OutputAnswer, error) {
			return controlroom.OutputAnswer{NextOffset: next, State: controlroom.OutputOpen}, nil
		}
	}
	mismatch := func(next int64) func([]byte) (controlroom.OutputAnswer, error) {
		return func([]byte) (controlroom.OutputAnswer, error) {
			return controlroom.OutputAnswer{}, &controlroom.OffsetMismatchError{NextOffset: next}
		}
	}
	for _, c := range []struct {
		name  string
		first func([]byte) (controlroom.OutputAnswer, error)
		stops bool
	}{
		{"taken, past the batch", taken(int64(len(text)) + 1), true},
		{"taken, at the end of the batch", taken(int64(len(text))), false},
		{"mismatch, past the spool", mismatch(int64(len(text)) + 1), true},
		{"mismatch, below 0", mismatch(-1), true},
		{"mismatch, at the end of the spool", mismatch(int64(len(text))), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					mu   sync.Mutex
					log  []string
					sent []int64
				)
				logf := func(format string, args ...any) {
					mu.Lock()
					defer mu.Unlock()
					log = append(log, fmt.Sprintf(format, args...))
				}
				m := &managedCommander{logf: logf, permitted: func() bool { return true }, client: appendClient{take: func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
					mu.Lock()
					defer mu.Unlock()
					sent = append(sent, offset)
					if len(sent) == 1 {
						return c.first(batch)
					}
					return controlroom.OutputAnswer{NextOffset: offset + int64(len(batch)), State: controlroom.OutputOpen}, nil
				}}}
				s := m.sendOutput(t.Context(), "e1", dir, false)
				time.Sleep(3 * outputKeepalive)
				synctest.Wait()
				stopped := false
				select {
				case <-s.done:
					stopped = true
				default:
				}
				s.finish()
				if stopped != c.stops {
					t.Errorf("stopped %v, want %v", stopped, c.stops)
				}
				if !c.stops {
					if len(sent) < 3 || sent[1] != int64(len(text)) || len(log) != 0 {
						t.Errorf("sent at %v and logged %q, want it to go on from %d", sent, log, len(text))
					}
					return
				}
				if len(sent) != 1 {
					t.Errorf("sent at %v, want the one append", sent)
				}
				if len(log) != 1 || !strings.Contains(log[0], "not sending more of it") || strings.Contains(log[0], strings.TrimSpace(text)) {
					t.Errorf("logged %q, want one line with no output in it", log)
				}
			})
		})
	}
}

// An offset named while the spool cannot be read is not taken unchecked: the
// sender asks again at the old one.
func TestManagedExecOutputDoesNotTakeAnOffsetItCannotCheck(t *testing.T) {
	dir, _ := spoolDir(t, "one\ntwo\n")
	synctest.Test(t, func(t *testing.T) {
		mode := func(m os.FileMode) {
			if err := os.Chmod(dir, m); err != nil {
				t.Error(err)
			}
		}
		// A directory that others can read is refused, until the sender logs
		// that it could not read it.
		logf := func(format string, args ...any) {
			t.Logf(format, args...)
			mode(0o700)
		}
		var sent []outputAppend
		s := endedSender(dir, logf, func(offset int64, batch []byte) (controlroom.OutputAnswer, error) {
			sent = append(sent, outputAppend{offset: offset, body: string(batch)})
			if offset != 4 {
				if len(sent) == 1 {
					mode(0o755)
				}
				return controlroom.OutputAnswer{}, &controlroom.OffsetMismatchError{NextOffset: 4}
			}
			return controlroom.OutputAnswer{NextOffset: offset + int64(len(batch)), State: controlroom.OutputOpen}, nil
		})
		s.run(t.Context(), true)
		if want := []outputAppend{{}, {}, {offset: 4, body: "two\n"}}; !slices.Equal(sent, want) {
			t.Errorf("sent %+v, want %+v", sent, want)
		}
	})
}

func TestWholeLines(t *testing.T) {
	for _, c := range []struct {
		spooled           string
		full, held, final bool
		want              string
	}{
		{spooled: "", want: ""},
		{spooled: "a\nb\n", want: "a\nb\n"},
		{spooled: "a\nb", want: "a\n"},
		{spooled: "a\nb", held: true, want: "a\n"},
		{spooled: "a\nb", full: true, want: "a\n"},
		{spooled: "a\nb", final: true, want: "a\nb"},
		{spooled: "a\nb", full: true, final: true, want: "a\n"},
		{spooled: "b", want: ""},
		{spooled: "b", held: true, want: "b"},
		{spooled: "b", full: true, want: "b"},
		{spooled: "b", final: true, want: "b"},
	} {
		if got := string(wholeLines([]byte(c.spooled), c.full, c.held, c.final)); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}
