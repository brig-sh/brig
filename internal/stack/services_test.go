package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/internal/compose"
	"github.com/brig-sh/brig/internal/runtime"
)

// fakeHull is a runtime that keeps its sandboxes in a map.
type fakeHull struct {
	runtime.Runtime
	mu sync.Mutex
	// up says of each sandbox that exists whether it is running.
	up map[string]bool
	// did is each change, in order.
	did   []string
	runs  map[string][]runtime.RunSpec
	netUp bool

	refuse error
	// noNet is why the network does not start.
	noNet error
	// dies returns the log of a sandbox that stops at boot, or "".
	dies func(name string) string
	log  map[string]string
	// late is how many reads of a log find only its start.
	late   int
	health func(runtime.ExecSpec) (string, error)
	port   func(service string, port int) error
	// stuck is a sandbox that will not stop.
	stuck string
}

func newFakeHull(t *testing.T) *fakeHull {
	t.Helper()
	t.Setenv("BRIG_GATEWAY_DIR", scratch(t))
	settle, poll, wait, logs, relay := settleTime, pollEvery, portWait, logWait, relayTo
	t.Cleanup(func() {
		settleTime, pollEvery, portWait, logWait, relayTo = settle, poll, wait, logs, relay
	})
	settleTime, pollEvery, portWait = 0, time.Millisecond, 50*time.Millisecond
	logWait = 100 * time.Millisecond
	relayTo = func(*runtime.StackNet) (string, error) { return "/s/relay.sock", nil }
	return &fakeHull{up: map[string]bool{}, runs: map[string][]runtime.RunSpec{}, log: map[string]string{}}
}

func (f *fakeHull) note(format string, a ...any) { f.did = append(f.did, fmt.Sprintf(format, a...)) }

func (f *fakeHull) CanRunStack(runtime.StackSpec) error { return f.refuse }

func (f *fakeHull) StartStack(spec runtime.StackSpec) (*runtime.StackNet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noNet != nil {
		return nil, f.noNet
	}
	net := &runtime.StackNet{Fresh: !f.netUp}
	for _, s := range spec.Services {
		net.Services = append(net.Services, runtime.ServiceAddr{Name: s.Name, Sockets: map[int]string{1: "/s"}})
	}
	if !f.netUp {
		f.note("net up")
	}
	f.netUp = true
	return net, nil
}

func (f *fakeHull) RunService(_ *runtime.StackNet, _ string, run runtime.RunSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, there := f.up[run.Name]; there {
		return fmt.Errorf("%s exists", run.Name)
	}
	f.note("run %s", run.Name)
	f.runs[run.Name] = append(f.runs[run.Name], run)
	f.up[run.Name] = true
	if f.dies != nil {
		if log := f.dies(run.Name); log != "" {
			f.up[run.Name], f.log[run.Name] = false, log
		}
	}
	return nil
}

func (f *fakeHull) ProbeService(_ *runtime.StackNet, service string, port int) error {
	if f.port == nil {
		return nil
	}
	return f.port(service, port)
}

func (f *fakeHull) CheckService(spec runtime.ExecSpec) (string, error) {
	if f.health == nil {
		return "", nil
	}
	return f.health(spec)
}

func (f *fakeHull) StopStack(string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netUp = false
	f.note("net down")
	return nil
}

func (f *fakeHull) RemoveStack(name string) error {
	err := f.StopStack(name)
	f.note("net back")
	return err
}

func (f *fakeHull) Exists(name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, there := f.up[name]
	return there, nil
}

func (f *fakeHull) Running(name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.up[name], nil
}

func (f *fakeHull) Stop(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name == f.stuck {
		return errors.New("it will not stop")
	}
	f.note("stop %s", name)
	f.up[name] = false
	return nil
}

func (f *fakeHull) Remove(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.up[name] {
		return errors.New("it is running")
	}
	f.note("rm %s", name)
	delete(f.up, name)
	return nil
}

func (f *fakeHull) Logs(spec runtime.LogsSpec) error {
	log := f.log[spec.Name]
	if f.late > 0 {
		f.late--
		log = log[:len(log)/(f.late+2)]
	}
	_, err := io.WriteString(spec.Out, log)
	return err
}

// took returns what was done since the last call.
func (f *fakeHull) took() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	did := readable(strings.Join(f.did, ", "))
	f.did = nil
	return did
}

// webStack is web, which waits for db to be healthy, and cache.
func webStack(notice io.Writer) Stack {
	svc := func(name string) Service {
		return Service{Service: compose.Service{Name: name, Ports: []int{80}},
			Run: runtime.RunSpec{Image: name + ":1", Mem: 512, CPUs: 1}}
	}
	db, web, cache := svc("db"), svc("web"), svc("cache")
	db.Env = []compose.Var{{Name: "POSTGRES_PASSWORD", Value: "hunter2"}}
	db.MemMB = 1024
	db.Health = &compose.Health{Test: []string{"pg_isready"}, Shell: true, Interval: 5 * time.Millisecond,
		Timeout: time.Second, StartInterval: time.Millisecond, Retries: 4}
	web.DependsOn = []compose.Dependency{{Service: "db", Healthy: true}}
	return Stack{Name: "brig-s", Services: []Service{db, web, cache}, Notice: notice}
}

const (
	allUp   = "net up, run brig-s--db, run brig-s--web, run brig-s--cache"
	allDown = "stop brig-s--cache, rm brig-s--cache, stop brig-s--web, rm brig-s--web, stop brig-s--db, rm brig-s--db"
)

// box is the sandbox of a service of webStack.
func box(service string) string { return SandboxName("brig-s", service) }

// readable writes the sandbox of each service of webStack as brig-s--name.
func readable(s string) string {
	for _, service := range []string{"db", "web", "cache"} {
		s = strings.ReplaceAll(s, box(service), "brig-s--"+service)
	}
	return s
}

func mustStart(t *testing.T, f *fakeHull, s Stack) *runtime.StackRoutes {
	t.Helper()
	up, err := Start(t.Context(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	return up.Routes
}

func wantDid(t *testing.T, f *fakeHull, want string) {
	t.Helper()
	if got := f.took(); got != want {
		t.Errorf("did  %s\nwant %s", got, want)
	}
}

func recordOf(t *testing.T) string {
	t.Helper()
	path, err := runtime.StackRecord("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return readable(string(blob))
}

// A service that another one needs healthy is healthy before that one starts,
// and each gets what its file says.
func TestServicesStartInOrder(t *testing.T) {
	f := newFakeHull(t)
	checks := 0
	f.health = func(spec runtime.ExecSpec) (string, error) {
		if _, started := f.runs[box("web")]; started && checks < 3 {
			t.Error("web started before db was healthy")
		}
		if spec.Name != box("db") || !slices.Equal(spec.Cmd, []string{"/bin/sh", "-c", "pg_isready"}) ||
			len(spec.Env) != 1 || spec.Env[0].Value != "hunter2" || spec.Timeout != time.Second {
			t.Errorf("the check ran as %+v", spec)
		}
		if checks++; checks < 3 {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	routes := mustStart(t, f, webStack(nil))
	wantDid(t, f, allUp)
	if routes.Socket != "/s/relay.sock" || len(routes.Services) != 3 {
		t.Errorf("the routes are %+v", routes)
	}
	db, web := f.runs[box("db")][0], f.runs[box("web")][0]
	if db.Image != "db:1" || db.Hostname != "db" || db.Mem != 1024 || db.CPUs != 1 || len(db.Env) != 1 || web.Mem != 512 {
		t.Errorf("db ran as %+v, and web with %d MB", db, web.Mem)
	}
	rec := recordOf(t)
	if !strings.Contains(rec, "brig-s--db") || strings.Contains(rec, "hunter2") {
		t.Errorf("the record holds %s", rec)
	}
}

// Postgres answers its check while it sets up, and its port only later.
func TestAHealthyServiceIsReadyOnceItsPortAnswers(t *testing.T) {
	f := newFakeHull(t)
	tries := 0
	f.port = func(service string, _ int) error {
		if service != "db" {
			return nil
		}
		if _, started := f.runs[box("web")]; started && tries < 3 {
			t.Error("web started before db's port answered")
		}
		if tries++; tries < 3 {
			return errors.New("refused")
		}
		return nil
	}
	mustStart(t, f, webStack(nil))
	if tries < 3 {
		t.Errorf("db's port was asked %d times", tries)
	}
}

func TestARunningServiceIsKept(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	f.took()
	mustStart(t, f, webStack(nil))
	wantDid(t, f, "")
	f.up[box("web")] = false
	mustStart(t, f, webStack(nil))
	wantDid(t, f, "rm brig-s--web, run brig-s--web")
	// A check that changed is no reason to lose what a service holds.
	s := webStack(nil)
	s.Services[0].Health.Retries = 9
	mustStart(t, f, s)
	wantDid(t, f, "")
}

func TestAChangedStackStartsAfresh(t *testing.T) {
	for name, change := range map[string]func(*Stack){
		"a variable": func(s *Stack) { s.Services[0].Env[0].Value = "other" },
		"an image":   func(s *Stack) { s.Services[1].Run.Digest = "sha256:new" },
		"a command":  func(s *Stack) { s.Services[1].Command = []string{"x"} },
		"a mount":    func(s *Stack) { s.Services[1].Run.Shares = []runtime.Share{{Host: "/h", Guest: "/g", ReadOnly: true}} },
		"memory":     func(s *Stack) { s.Services[1].MemMB = 99 },
		"a port":     func(s *Stack) { s.Services[1].Ports = []int{81} },
		"the egress": func(s *Stack) { s.Egress.Default = "allow" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHull(t)
			mustStart(t, f, webStack(nil))
			f.took()
			s := webStack(nil)
			change(&s)
			mustStart(t, f, s)
			wantDid(t, f, allDown+", run brig-s--db, run brig-s--web, run brig-s--cache")
		})
	}
}

// A service that is no longer in the file is stopped too.
func TestAServiceTakenOutIsStopped(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	s := webStack(nil)
	s.Services = s.Services[:2]
	mustStart(t, f, s)
	if _, there := f.up[box("cache")]; there || strings.Contains(recordOf(t), "cache") {
		t.Errorf("cache is still there: %v, %s", f.up, recordOf(t))
	}
}

// Its gateway died, so the services that still run have no network.
func TestServicesOfADeadNetworkStartAgain(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	f.took()
	f.netUp = false
	mustStart(t, f, webStack(nil))
	wantDid(t, f, "net up, "+allDown+", run brig-s--db, run brig-s--web, run brig-s--cache")
}

const kvmLog = "booting /urunc-boot/kernel with 512 MiB ...\nhvi: Permission denied (os error 13)\n"

// hull reports success for it, so the error is all that names the device.
func TestAServiceRefusedKVMSaysSo(t *testing.T) {
	f := newFakeHull(t)
	f.dies = func(string) string { return kvmLog }
	_, err := Start(t.Context(), f, webStack(nil))
	if err == nil || !strings.Contains(err.Error(), "service db was refused /dev/kvm") || len(f.runs[box("db")]) != 1 {
		t.Errorf("a host with no /dev/kvm: %d boots, %v", len(f.runs[box("db")]), err)
	}
	if len(f.up) != 0 || f.netUp {
		t.Errorf("left behind: %v, network %v", f.up, f.netUp)
	}
}

// hull says that the VM stopped before the log says why.
func TestTheReasonAServiceStoppedMayComeLate(t *testing.T) {
	f := newFakeHull(t)
	f.late, f.dies = 5, func(string) string { return "booting ...\nstarting the server\nno such table\n" }
	if _, err := Start(t.Context(), f, webStack(nil)); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Errorf("the error is %v", err)
	}
	// One that never says anything is not waited for without end.
	f = newFakeHull(t)
	f.late, f.dies = 1000000, func(string) string { return "" }
	s := webStack(nil)
	f.health = func(runtime.ExecSpec) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.up[box("db")] = false
		return "", errors.New("exit status 1")
	}
	if _, err := Start(t.Context(), f, s); err == nil || !strings.Contains(err.Error(), "It printed nothing") {
		t.Errorf("a service that says nothing: %v", err)
	}
}

// A service that fails takes everything down again, and says why in words
// that cannot drive the terminal.
func TestAFailedStartLeavesNothing(t *testing.T) {
	f := newFakeHull(t)
	f.dies = func(name string) string {
		if name == box("web") {
			return "\x1b]0;owned\x07no such table\n"
		}
		return ""
	}
	_, err := Start(t.Context(), f, webStack(nil))
	if err == nil || !strings.Contains(err.Error(), "service web stopped") ||
		!strings.Contains(err.Error(), "no such table") || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Errorf("the error is %q", err)
	}
	wantDid(t, f, "net up, run brig-s--db, run brig-s--web, rm brig-s--web, stop brig-s--db, rm brig-s--db, net down, net back")
	if rec := recordOf(t); rec != "" {
		t.Errorf("the record still holds %s", rec)
	}

	// A session that ran before keeps its addresses, which its sandbox knows.
	f.dies = nil
	mustStart(t, f, webStack(nil))
	if err := Stop(f, "brig-s"); err != nil {
		t.Fatal(err)
	}
	f.took()
	f.dies = func(string) string { return "broken" }
	if _, err := Start(t.Context(), f, webStack(nil)); err == nil {
		t.Fatal("the start passed")
	}
	wantDid(t, f, "net up, run brig-s--db, rm brig-s--db, net down")
}

// A network that does not start is a failed start too. Its addresses are
// taken before it starts, and no rm finds a session that never ran.
func TestANetworkThatDoesNotStartLeavesNothing(t *testing.T) {
	f := newFakeHull(t)
	f.noNet = errors.New("the gateway did not come up")
	if _, err := Start(t.Context(), f, webStack(nil)); !errors.Is(err, f.noNet) {
		t.Errorf("the error is %v", err)
	}
	wantDid(t, f, "net down, net back")
	if rec := recordOf(t); rec != "" {
		t.Errorf("the record still holds %s", rec)
	}
	if recs, err := Records(); err != nil || len(recs) != 0 {
		t.Errorf("Records = %v, %v, want none", recs, err)
	}
}

// The services that were up before hold something, and a failure beside them
// does not take it away.
func TestAFailedStartKeepsWhatWasRunning(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	f.took()
	f.up[box("cache")] = false
	f.dies = func(string) string { return "broken" }
	if _, err := Start(t.Context(), f, webStack(nil)); err == nil {
		t.Fatal("the start passed")
	}
	wantDid(t, f, "rm brig-s--cache, run brig-s--cache, rm brig-s--cache")
	if !f.netUp || !f.up[box("db")] || !f.up[box("web")] {
		t.Errorf("what was running went: %v, network %v", f.up, f.netUp)
	}
	if rec := recordOf(t); !strings.Contains(rec, "db") || !strings.Contains(rec, "web") {
		t.Errorf("the record lost a running service: %s", rec)
	}
}

func TestASandboxBrigDidNotStartIsLeftAlone(t *testing.T) {
	f := newFakeHull(t)
	f.up[box("web")] = true
	_, err := Start(t.Context(), f, webStack(nil))
	if err == nil || !strings.Contains(readable(err.Error()), "brig-s--web exists") {
		t.Errorf("the start: %v", err)
	}
	if !f.up[box("web")] || strings.Contains(f.took(), "web") {
		t.Error("a sandbox that is not the stack's was touched")
	}
}

func TestAServiceThatIsNeverHealthy(t *testing.T) {
	f := newFakeHull(t)
	checks := 0
	f.health = func(runtime.ExecSpec) (string, error) {
		checks++
		return "\x1b[31mno response\n", errors.New("exit status 2")
	}
	var said bytes.Buffer
	begun := time.Now()
	_, err := Start(t.Context(), f, webStack(&said))
	if err == nil || !strings.Contains(err.Error(), "db is not healthy") || !strings.Contains(err.Error(), "no response") ||
		!strings.Contains(err.Error(), "exit status 2") || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("the error is %q", err)
	}
	// Four retries, 5ms apart.
	if took := time.Since(begun); took < 20*time.Millisecond || checks < 2 {
		t.Errorf("it gave up after %s and %d checks", took, checks)
	}
	if !strings.Contains(said.String(), "waiting for service db") || len(f.up) != 0 {
		t.Errorf("said %q, and left %v", said.String(), f.up)
	}
}

// Negative: a check with many retries keeps its pace to the end, also after a
// start period, whose own pace is another. Each check is a hull exec in a guest
// that is still starting.
func TestAHealthCheckIsNeverABusyLoop(t *testing.T) {
	for _, tt := range []struct {
		name   string
		health compose.Health
		most   int
	}{
		{"many retries", compose.Health{Interval: time.Second, Retries: 60}, 64},
		{"a long start period", compose.Health{Interval: 30 * time.Second, Retries: 3,
			StartPeriod: 5 * time.Minute, StartInterval: 5 * time.Second}, 72},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeHull(t)
			pollEvery = 250 * time.Millisecond
			checks := 0
			f.health = func(runtime.ExecSpec) (string, error) {
				if checks++; checks > 10*tt.most {
					return "", nil
				}
				return "", errors.New("exit status 1")
			}
			s := webStack(nil)
			tt.health.Test, tt.health.Timeout = []string{"check"}, time.Second
			s.Services[0].Health = &tt.health
			synctest.Test(t, func(t *testing.T) {
				if _, err := Start(t.Context(), f, s); err == nil || !strings.Contains(err.Error(), "not healthy") {
					t.Errorf("the start: %v", err)
				}
			})
			if checks < tt.most/2 || checks > tt.most {
				t.Errorf("%d checks, want at most %d", checks, tt.most)
			}
		})
	}
}

// A port has its whole wait after the check passed, however long the check took.
// A Postgres passes on the server it sets its database up with, before the port
// is open.
func TestAPortIsWaitedForFromWhenTheCheckPassed(t *testing.T) {
	f := newFakeHull(t)
	pollEvery, portWait = 250*time.Millisecond, time.Minute
	s := webStack(nil)
	s.Services[0].Health = &compose.Health{Test: []string{"check"}, Timeout: time.Second, Interval: time.Second, Retries: 120}
	var said bytes.Buffer
	s.Notice = &said
	synctest.Test(t, func(t *testing.T) {
		begun := time.Now()
		after := func(d time.Duration) error {
			if time.Since(begun) < d {
				return errors.New("not yet")
			}
			return nil
		}
		f.health = func(runtime.ExecSpec) (string, error) { return "", after(70 * time.Second) }
		f.port = func(service string, _ int) error {
			if service != "db" {
				return nil
			}
			return after(100 * time.Second)
		}
		mustStart(t, f, s)
		if took := time.Since(begun); took < 100*time.Second {
			t.Errorf("the start took %s, and the port of db opens after 100s", took)
		}
	})
	if strings.Contains(said.String(), "does not answer") || strings.Contains(recordOf(t), "silent") {
		t.Errorf("said %q, and recorded %s", said.String(), recordOf(t))
	}
}

// A service that was healthy is not checked again at the end of the start, when
// its time is over and one check that fails would undo everything. One that
// stopped since is still found.
func TestAServiceIsAwaitedOnce(t *testing.T) {
	f := newFakeHull(t)
	checks := 0
	f.health = func(runtime.ExecSpec) (string, error) {
		if checks++; checks > 1 {
			return "", errors.New("a busy moment")
		}
		return "", nil
	}
	mustStart(t, f, webStack(nil))
	if checks != 1 {
		t.Errorf("the check of db ran %d times", checks)
	}

	f = newFakeHull(t)
	f.dies = func(name string) string {
		if name == box("cache") {
			f.up[box("db")] = false
		}
		return ""
	}
	if _, err := Start(t.Context(), f, webStack(nil)); err == nil || !strings.Contains(err.Error(), "service db stopped") {
		t.Errorf("a service that stopped after it was healthy: %v", err)
	}
}

// The start period is on top of the retries.
func TestTheStartPeriodCounts(t *testing.T) {
	f := newFakeHull(t)
	s := webStack(nil)
	s.Services[0].Health.StartPeriod = 10 * time.Second
	begun := time.Now()
	f.health = func(runtime.ExecSpec) (string, error) {
		if time.Since(begun) < 60*time.Millisecond {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	mustStart(t, f, s)
}

func TestAServiceThatDiesBeforeItIsHealthy(t *testing.T) {
	f := newFakeHull(t)
	f.log[box("db")] = "initdb: error"
	f.health = func(runtime.ExecSpec) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.up[box("db")] = false
		return "", errors.New("exit status 1")
	}
	s := webStack(nil)
	s.Services[0].Health.Retries = 1000000
	if _, err := Start(t.Context(), f, s); err == nil || !strings.Contains(err.Error(), "initdb: error") {
		t.Errorf("the start: %v", err)
	}
}

func TestAPortThatNeverAnswersIsSaid(t *testing.T) {
	f := newFakeHull(t)
	f.port = func(service string, _ int) error {
		if service == "cache" {
			return errors.New("refused")
		}
		return nil
	}
	var said bytes.Buffer
	mustStart(t, f, webStack(&said))
	if !strings.Contains(said.String(), "service cache does not answer on port 80") || strings.Contains(said.String(), "web does not") {
		t.Errorf("said %q", said.String())
	}
}

// The wait for a port that never opens is for the first run. The next one asks
// once, until the service starts afresh.
func TestAPortThatNeverAnswersIsWaitedForOnce(t *testing.T) {
	f := newFakeHull(t)
	probes := 0
	f.port = func(service string, _ int) error {
		if service == "cache" {
			probes++
			return errors.New("refused")
		}
		return nil
	}
	mustStart(t, f, webStack(nil))
	if probes < 2 {
		t.Errorf("the first run asked %d times", probes)
	}
	probes, portWait = 0, time.Hour
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var said bytes.Buffer
	if _, err := Start(ctx, f, webStack(&said)); err != nil {
		t.Fatalf("the second run waited again: %v", err)
	}
	if probes != 1 || !strings.Contains(said.String(), "service cache does not answer on port 80") {
		t.Errorf("the second run asked %d times and said %q", probes, said.String())
	}
	probes, portWait = 0, 50*time.Millisecond
	changed := webStack(nil)
	changed.Services[2].Run.Image = "cache:2"
	mustStart(t, f, changed)
	if probes < 2 {
		t.Errorf("a service that started afresh was asked %d times", probes)
	}
}

// Negative: a service whose Recheck fails does not boot, and what the check
// guards is looked at after the wait for a dependency, not before it.
func TestAServiceIsRecheckedRightBeforeItBoots(t *testing.T) {
	f := newFakeHull(t)
	moved := false
	f.health = func(runtime.ExecSpec) (string, error) { moved = true; return "", nil }
	s := webStack(nil)
	s.Services[1].Recheck = func() error {
		if moved {
			return errors.New("the directory moved")
		}
		return nil
	}
	_, err := Start(t.Context(), f, s)
	if err == nil || !strings.Contains(err.Error(), "service web: the directory moved") {
		t.Errorf("the start: %v", err)
	}
	if len(f.runs[box("web")]) != 0 || len(f.up) != 0 {
		t.Errorf("web booted %d times, and %v is left", len(f.runs[box("web")]), f.up)
	}
}

func TestAStackThatIsRefusedChangesNothing(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	f.took()
	f.refuse = errors.New("this hull runs no stack")
	s := webStack(nil)
	s.Services[0].MemMB = 7
	if _, err := Start(t.Context(), f, s); !errors.Is(err, f.refuse) {
		t.Errorf("the start: %v", err)
	}
	wantDid(t, f, "")
}

func TestStopAndRemove(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	f.took()
	if err := Stop(f, "brig-s"); err != nil {
		t.Fatal(err)
	}
	wantDid(t, f, allDown+", net down")
	// Its addresses are still its own, so removing it has something to do.
	if err := Remove(f, "brig-s"); err != nil {
		t.Fatal(err)
	}
	wantDid(t, f, "net down, net back")
	if rec := recordOf(t); rec != "" {
		t.Errorf("the record is still there: %s", rec)
	}
	if err := errors.Join(Stop(f, "brig-s"), Remove(f, "brig-s")); err != nil {
		t.Error(err)
	}
	wantDid(t, f, "")
}

// Most sessions have no stack, and stopping one leaves no file.
func TestStoppingASessionWithNoStack(t *testing.T) {
	f := newFakeHull(t)
	if err := errors.Join(Stop(f, "brig-s"), Remove(f, "brig-s")); err != nil {
		t.Error(err)
	}
	left, _ := filepath.Glob(filepath.Join(os.Getenv("BRIG_GATEWAY_DIR"), "*"))
	if len(left) > 0 || f.took() != "" {
		t.Errorf("left %q", left)
	}
}

// The network is not taken from under a service that will not stop, and the
// record still names it for the next try.
func TestAServiceThatWillNotStopIsNotForgotten(t *testing.T) {
	f := newFakeHull(t)
	mustStart(t, f, webStack(nil))
	f.took()
	f.stuck = box("web")
	if err := Remove(f, "brig-s"); err == nil || !strings.Contains(readable(err.Error()), "brig-s--web") {
		t.Errorf("the removal: %v", err)
	}
	wantDid(t, f, "stop brig-s--cache, rm brig-s--cache, stop brig-s--db, rm brig-s--db")
	if rec := recordOf(t); !strings.Contains(rec, "--web") || strings.Contains(rec, "--db") || !f.netUp {
		t.Errorf("the record is %s, and the network is up: %v", rec, f.netUp)
	}
	f.stuck = ""
	if err := Remove(f, "brig-s"); err != nil || len(f.up) != 0 {
		t.Errorf("the second removal: %v, left %v", err, f.up)
	}
}

// Two runs of one session at once start each service once.
func TestOneStartAtATime(t *testing.T) {
	f := newFakeHull(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := Start(t.Context(), f, webStack(nil)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	wantDid(t, f, allUp)
}

func TestWaitingForTheLockCanBeCancelled(t *testing.T) {
	f := newFakeHull(t)
	path, err := runtime.StackRecord("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := runtime.LockBeside(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := Start(ctx, f, webStack(nil)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the start: %v", err)
	}
	// The abandoned wait gives the lock back.
	unlock()
	mustStart(t, f, webStack(nil))
}

func TestACancelledStartLeavesNothing(t *testing.T) {
	f := newFakeHull(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.health = func(runtime.ExecSpec) (string, error) {
		cancel()
		return "", errors.New("killed")
	}
	if _, err := Start(ctx, f, webStack(nil)); !errors.Is(err, context.Canceled) {
		t.Errorf("the start: %v", err)
	}
	if len(f.up) != 0 || f.netUp {
		t.Errorf("left %v, network %v", f.up, f.netUp)
	}
}

// Read as empty, it would leave its services running with nothing to stop
// them.
func TestARecordThatCannotBeReadIsAnError(t *testing.T) {
	f := newFakeHull(t)
	path, err := runtime.StackRecord("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(t.Context(), f, webStack(nil)); err == nil {
		t.Error("the stack started")
	}
	if err := Stop(f, "brig-s"); err == nil {
		t.Error("the stop passed")
	}
	wantDid(t, f, "")
}
