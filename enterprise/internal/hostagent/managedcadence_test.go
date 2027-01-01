// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// openRoom is a control plane that lists each open command on every poll, and
// answers the poll at once. A command is open until its result is taken. It
// keeps the time of each poll, and holds the post of a result for as long as
// the command is held, which keeps the command in its in-flight slot.
type openRoom struct {
	mu    sync.Mutex
	open  []controlroom.Command
	held  map[string]chan struct{}
	lost  map[string]bool // the commands whose result never arrives
	polls []time.Time
	posts int
}

func (r *openRoom) PollCommandsWith(context.Context, []string) ([]controlroom.Command, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.polls = append(r.polls, time.Now())
	return slices.Clone(r.open), nil
}

func (r *openRoom) PostCommandResult(ctx context.Context, id string, _ any) error {
	r.mu.Lock()
	r.posts++
	held, lost := r.held[id], r.lost[id]
	r.mu.Unlock()
	if held != nil {
		select {
		case <-held:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if lost {
		return errors.New("connection reset")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.open = slices.DeleteFunc(r.open, func(c controlroom.Command) bool { return c.ID == id })
	return nil
}

func (*openRoom) AppendCommandOutput(context.Context, string, int64, []byte) (controlroom.OutputAnswer, error) {
	return controlroom.OutputAnswer{State: controlroom.OutputEnded}, nil
}

// hold opens a command of each name that stays in flight until it is freed.
// The signature does not verify, so a command takes none of the commander's
// locks and goes straight to the post of its refusal. A goroutine that waits
// for a mutex would stop the fake clock.
func (r *openRoom) hold(typ, kind string, names ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range names {
		id := cid(name)
		r.held[id] = make(chan struct{})
		r.open = append(r.open, delivered(id, fmt.Appendf(nil, `{"type":%q,"kind":%q}`, typ, kind), []byte("none")))
	}
}

// stops holds managed commands, which share one in-flight bound.
func (r *openRoom) stops(names ...string) {
	r.hold(hoststmt.ManagedCommandType, hoststmt.ManagedStop, names...)
}

// free has the results of the commands taken, which frees their slots.
func (r *openRoom) free(names ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range names {
		close(r.held[cid(name)])
		delete(r.held, cid(name))
	}
}

// gaps are the times between the polls so far.
func (r *openRoom) gaps() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []time.Duration
	for i := 1; i < len(r.polls); i++ {
		out = append(out, r.polls[i].Sub(r.polls[i-1]))
	}
	return out
}

// named are n names that start with prefix.
func named(prefix string, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("%s%d", prefix, i))
	}
	return out
}

// pacedLoop is a command loop on the fake clock.
type pacedLoop struct {
	*managedCommander
	room     *openRoom
	sleeping atomic.Int32 // the waits in progress
	done     chan struct{}
	stop     context.CancelFunc
}

// onPacedLoop runs test in a bubble with a command loop that has not started.
func onPacedLoop(t *testing.T, test func(t *testing.T, l *pacedLoop)) {
	t.Helper()
	m := newManagedCmdEnv(t) // its server is outside the bubble
	synctest.Test(t, func(t *testing.T) {
		l := &pacedLoop{room: &openRoom{held: map[string]chan struct{}{}, lost: map[string]bool{}}, done: make(chan struct{})}
		l.managedCommander = m.bareCommander(t, l.room)
		l.host = &commander{stateDir: m.stateDir, scan: hostlease.ScanLines, deployment: m.deployment}
		ready := make(chan struct{})
		close(ready)
		l.ready = ready
		l.sleep = func(ctx context.Context, d time.Duration) bool {
			l.sleeping.Add(1)
			defer l.sleeping.Add(-1)
			return sleepCtx(ctx, d)
		}
		test(t, l)
	})
}

// start runs the loop, which polls at once, and stops it when the test ends.
func (l *pacedLoop) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	l.stop = cancel
	go func() {
		defer close(l.done)
		l.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-l.done
	})
	synctest.Wait()
}

// after lets d pass and everything that is due then happen.
func after(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func wantGaps(t *testing.T, got []time.Duration, want ...time.Duration) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("the polls were %v apart, want %v", got, want)
	}
}

const ms = time.Millisecond

// A poll that brought a new command is followed by the next one after 100 ms,
// and one that brought only commands known from before is not.
func TestManagedNewCommandShortensThePollGap(t *testing.T) {
	onPacedLoop(t, func(t *testing.T, l *pacedLoop) {
		l.room.stops("c1")
		l.start(t)
		after(100 * ms)
		// The second poll, just now, listed c1 alone.
		l.room.stops("c2")
		after(2 * time.Second)
		after(100 * ms)
		after(2 * time.Second)
		wantGaps(t, l.room.gaps(), 100*ms, 2*time.Second, 100*ms, 2*time.Second)
	})
}

// The control plane lists an open command on each poll and answers it at once,
// so such an answer never shortens the gap. That holds for a command that is
// still in flight, and for one that is taken again each time because its
// result never arrives.
func TestManagedKnownCommandsKeepThePollGap(t *testing.T) {
	onPacedLoop(t, func(t *testing.T, l *pacedLoop) {
		l.room.stops("running", "lost")
		l.room.lost[cid("lost")] = true
		l.room.free("lost")
		l.start(t)
		after(100 * ms)
		after(50 * 2 * time.Second)
		got := l.room.gaps()
		if len(got) != 51 {
			t.Fatalf("%d gaps, want the short one and 50 more", len(got))
		}
		wantGaps(t, got, append([]time.Duration{100 * ms}, slices.Repeat([]time.Duration{2 * time.Second}, 50)...)...)
		l.room.mu.Lock()
		defer l.room.mu.Unlock()
		if l.room.posts != 1+52 {
			t.Errorf("%d posts, want one for the command in flight and one a poll for the other", l.room.posts)
		}
	})
}

// A command that an earlier agent took is known too: a restarted agent finds
// it in a journal, and does not poll sooner for it.
func TestManagedCommandOfAnEarlierAgentKeepsThePollGap(t *testing.T) {
	onPacedLoop(t, func(t *testing.T, l *pacedLoop) {
		now := l.now()
		if err := l.journal.append(managedEntry{ID: cid("exec"), State: managedAccepted, Kind: hoststmt.ManagedExec,
			NotAfter: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := appendCommand(l.host.stateDir, CommandEntry{Time: now, Deployment: l.host.deployment, ID: cid("kill")}); err != nil {
			t.Fatal(err)
		}
		l.room.stops("exec", "kill")
		l.start(t)
		after(4 * time.Second)
		wantGaps(t, l.room.gaps(), 2*time.Second, 2*time.Second)
	})
}

// A poll that left a command because its bound was reached is followed by the
// next one once a slot of that bound frees. A slot of another bound does not
// bring it forward, and with no slot freed it comes after 2 s. Once nothing is
// left, a freed slot changes nothing.
func TestManagedFreedSlotWakesALoopThatLeftACommand(t *testing.T) {
	onPacedLoop(t, func(t *testing.T, l *pacedLoop) {
		l.room.hold(hoststmt.ManagedCommandV1Type, hoststmt.ManagedTerminalStart, "terminal")
		l.room.stops(named("c", maxManagedInFlight+1)...)
		l.start(t)
		after(100 * ms) // the second poll, which finds the last one left again
		after(2 * time.Second)
		after(500 * ms)
		l.room.free("terminal")
		after(200 * ms)
		l.room.free("c0")
		after(0)
		wantGaps(t, l.room.gaps(), 100*ms, 2*time.Second, 700*ms)

		// That poll took the one left, so the gap is the usual one again.
		after(500 * ms)
		l.room.free("c1", "c2")
		after(1500 * ms)
		wantGaps(t, l.room.gaps(), 100*ms, 2*time.Second, 700*ms, 2*time.Second)
	})
}

// Slots that free one after the other, faster than the loop may poll, or many
// at once, still leave 100 ms between two polls.
func TestManagedBurstOfFreedSlotsKeepsTheShortestGap(t *testing.T) {
	onPacedLoop(t, func(t *testing.T, l *pacedLoop) {
		names := named("c", 40)
		l.room.stops(names...)
		l.start(t)
		// One slot each 10 ms, then the rest eight at a time.
		for _, name := range names[:16] {
			after(10 * ms)
			l.room.free(name)
		}
		for i := 16; i < len(names); i += 8 {
			after(70 * ms)
			l.room.free(names[i : i+8]...)
		}
		after(time.Second)
		got := l.room.gaps()
		if len(got) < 4 {
			t.Fatalf("the polls were %v apart, want a poll for each batch", got)
		}
		for i, d := range got {
			if d < 100*ms || d > 200*ms {
				t.Errorf("gap %d is %v, want at least 100ms and no wait of 2 s", i, d)
			}
		}
	})
}

// The loop ends at once when its context does, whichever wait it is in. The
// commands in flight still hold their slots then, so nothing else woke it.
func TestManagedLoopEndsAtOnceInEachWait(t *testing.T) {
	for _, c := range []struct {
		name     string
		commands int
		closed   bool
		into     time.Duration // when the context ends, from the first poll
		polls    int
	}{
		{"after a new command", 1, false, 50 * ms, 1},
		{"before a freed slot may wake it", maxManagedInFlight + 1, false, 150 * ms, 2},
		{"while it waits for a slot", maxManagedInFlight + 1, false, time.Second, 2},
		{"after an empty answer", 0, false, time.Second, 1},
		{"while the gate is closed", 0, true, time.Second, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			onPacedLoop(t, func(t *testing.T, l *pacedLoop) {
				l.permitted = func() bool { return !c.closed }
				names := named("c", c.commands)
				l.room.stops(names...)
				l.start(t)
				after(c.into)
				if n := l.sleeping.Load(); n != 1 {
					t.Fatalf("%d waits in progress, want the loop's", n)
				}
				began := time.Now()
				l.stop()
				synctest.Wait()
				if n := l.sleeping.Load(); n != 0 {
					t.Error("the loop still waits")
				}
				l.room.free(names...)
				<-l.done
				if d := time.Since(began); d != 0 {
					t.Errorf("the loop ended %v after its context", d)
				}
				if n := len(l.room.polls); n != c.polls {
					t.Errorf("%d polls, want %d", n, c.polls)
				}
			})
		})
	}
}

// heldExec is a commander and a directory whose supervisor runs for the whole
// of the test. looks are the times from one look at it to the next.
func heldExec(t *testing.T, test func(t *testing.T, m *managedCommander, id string, looks *[]time.Duration)) {
	t.Helper()
	m, h := newManagedCmdEnv(t), newFakeHull(t)
	id := cid("runs")
	dir := newManagedJournal(m.stateDir, managedConnector).execDir(id)
	if err := execsup.Start(dir, execsup.Job{Argv: []string{"sleep", "60"}}, h.argv(t, dir, managedSandbox)); err != nil {
		t.Fatal(err)
	}
	st, err := execsup.Inspect(dir)
	if err != nil || st.Status != execsup.Running {
		t.Fatalf("the exec is %+v, %v, want it running", st, err)
	}
	t.Cleanup(func() {
		_ = execsup.Stop(dir)
		// It writes its outcome to dir as it ends, which would race the removal
		// of the test's directory.
		if !waitFor(t, func() bool { return syscall.Kill(st.PID, 0) != nil }) {
			t.Error("the supervisor did not end")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		mc := m.bareCommander(t, &answerLog{})
		var looks []time.Duration
		mc.sleep = func(ctx context.Context, d time.Duration) bool {
			looks = append(looks, d)
			return sleepCtx(ctx, d)
		}
		test(t, mc, id, &looks)
	})
}

// A new exec is looked at every 200 ms for its first 10 s and every second
// after that. One that an earlier agent started is looked at every second from
// the start. Either wait ends at once with the context.
func TestManagedExecIsLookedAtLessOftenAfterTenSeconds(t *testing.T) {
	for _, c := range []struct {
		takenUp bool
		want    []time.Duration
	}{
		{false, append(slices.Repeat([]time.Duration{200 * ms}, 50), time.Second, time.Second, time.Second)},
		{true, slices.Repeat([]time.Duration{time.Second}, 13)},
	} {
		t.Run(fmt.Sprintf("taken up %v", c.takenUp), func(t *testing.T) {
			heldExec(t, func(t *testing.T, m *managedCommander, id string, looks *[]time.Duration) {
				const ends = 12*time.Second + 500*ms
				ctx, cancel := context.WithTimeout(t.Context(), ends)
				defer cancel()
				began := time.Now()
				if _, answered := m.awaitExec(ctx, m.journal.execDir(id), managedRecord{}, c.takenUp); answered {
					t.Error("an exec that runs was answered")
				}
				if d := time.Since(began); d != ends {
					t.Errorf("the wait ended after %v, want %v, as its context did", d, ends)
				}
				if !slices.Equal(*looks, c.want) {
					t.Errorf("looked after %v, want %v", *looks, c.want)
				}
			})
		})
	}
}

// An exec that the journal holds as accepted is one taken up.
func TestManagedExecOfAnEarlierAgentIsLookedAtEverySecond(t *testing.T) {
	heldExec(t, func(t *testing.T, m *managedCommander, id string, looks *[]time.Duration) {
		ctx, cancel := context.WithTimeout(t.Context(), 2500*ms)
		defer cancel()
		cmd := hoststmt.ManagedCommand{Command: id, Kind: hoststmt.ManagedExec, Sandbox: managedSandbox}
		if _, answered := m.exec(ctx, cmd, true, nil, managedEntry{}, managedRecord{}, func() {}); answered {
			t.Error("an exec that runs was answered")
		}
		if want := slices.Repeat([]time.Duration{time.Second}, 3); !slices.Equal(*looks, want) {
			t.Errorf("looked after %v, want %v", *looks, want)
		}
	})
}

// Looks that come more often do not give up sooner on a state that cannot be
// read: the answer is for good, and the trouble can pass.
func TestManagedExecThatCannotBeReadIsGivenTheSameTime(t *testing.T) {
	heldExec(t, func(t *testing.T, m *managedCommander, id string, _ *[]time.Duration) {
		dir := m.journal.execDir(id)
		// A directory that others can read is refused.
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
		began := time.Now()
		res, answered := m.awaitExec(t.Context(), dir, managedRecord{}, false)
		if !answered || !strings.Contains(res.Detail, "could not be read") {
			t.Errorf("answered %v with %+v", answered, res)
		}
		if d := time.Since(began); d != 29*time.Second {
			t.Errorf("gave up after %v, want 29s", d)
		}
	})
}

// plainBatcher seals a batch as its plain payload. With a Batcher set, the
// client keeps the results the control plane took.
type plainBatcher struct{}

func (plainBatcher) Seal(_, _ string, payload []byte) ([]byte, string, error) {
	return payload, "application/json", nil
}
func (plainBatcher) Pending() (string, []byte, string, bool) { return "", nil, "", false }
func (plainBatcher) Accept([]byte) error                     { return nil }
func (plainBatcher) Resume(int64, string) error              { return nil }
func (plainBatcher) Discard() error                          { return nil }

// A poll can list a command that is answered before the poll's own answer
// arrives. The shorter gap makes that common. The command is then neither run
// nor answered a second time.
func TestManagedCommandAnsweredDuringAPollIsNotRunOrAnsweredTwice(t *testing.T) {
	m := newManagedCmdEnv(t)
	cmd := m.managedNamed(cid("c1"), hoststmt.ManagedStop, "build-1")
	synctest.Test(t, func(t *testing.T) {
		var polls, ran, posts atomic.Int32
		secondPoll, posted := make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client, err := controlroom.NewClient("https://room.example", "key", &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			answer := `{}`
			if strings.HasSuffix(r.URL.Path, "/poll") {
				switch polls.Add(1) {
				case 2:
					// Listed while the command was open, and read after its
					// result was taken.
					close(secondPoll)
					<-posted
					time.Sleep(10 * ms)
					fallthrough
				case 1:
					list, err := json.Marshal(map[string]any{"commands": []map[string]string{
						{"id": cmd.ID, "statement": cmd.Statement, "signature": cmd.Signature}}})
					if err != nil {
						return nil, err
					}
					answer = string(list)
				case 4:
					cancel()
				}
			} else if posts.Add(1) == 1 {
				close(posted)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
				Body: io.NopCloser(strings.NewReader(answer))}, nil
		})})
		if err != nil {
			t.Fatal(err)
		}
		client.UseBatcher(plainBatcher{})
		mc := m.bareCommander(t, client)
		ready := make(chan struct{})
		close(ready)
		mc.ready, mc.sleep = ready, sleepCtx
		mc.stop = func(string, func() string) readBack {
			ran.Add(1)
			<-secondPoll
			return readBack{State: stateAbsent, Confirmed: true}
		}
		mc.run(ctx)
		if polls.Load() != 4 || ran.Load() != 1 || posts.Load() != 1 {
			t.Errorf("%d polls, the stop ran %d times and was answered %d times; want 4, one and one", polls.Load(), ran.Load(), posts.Load())
		}
	})
}
