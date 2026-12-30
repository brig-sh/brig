package stack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/compose"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/termfilter"
)

// Stack is the compose stack of one session.
type Stack struct {
	// Name is the sandbox name of the session.
	Name string
	// Hypervisor is the backend the services boot on, as in runtime.RunSpec.
	Hypervisor string
	// Egress is what the services may reach outside the stack.
	Egress runtime.Egress
	// Services are in start order, as compose.Stack has them.
	Services []Service
	// Assets finds the boot assets, once and only when a service has to boot:
	// a run that finds them all up needs none. Nil leaves them to Run.
	Assets func() (runtime.BootAssets, error)
	// Notice takes a line for each step. Nil says nothing.
	Notice io.Writer
}

// Service is one service: what the file says of it, and how brig boots it.
type Service struct {
	compose.Service
	// Run is what the file does not decide: the image as it was verified, the
	// opened mounts, the boot assets, and the size of a service whose file
	// gives none. Start fills in the rest from the file.
	Run runtime.RunSpec
	// Recheck, if set, is asked right before the service boots, and an error
	// keeps it from booting. What was checked before Start may no longer hold:
	// a service can wait minutes for another to be healthy.
	Recheck func() error
}

// The waits, as variables so that a test need not sit through them.
var (
	pollEvery = 250 * time.Millisecond
	// settleTime is how long a new sandbox has to stay up before it counts as
	// started. hull reports success before the VM has booted.
	settleTime = time.Second
	// portWait is how long a declared port may take to answer.
	portWait = time.Minute
	// logWait is how long the log of a service that stopped may take.
	logWait = 3 * time.Second
	// relayTo is a variable for the tests, whose network has no directory.
	relayTo = StartRelay
)

// SetForTest puts relay in the place of StartRelay and takes the waits out,
// for the tests of a package that runs a stack on a runtime of its own. It
// returns what undoes that.
func SetForTest(relay func(*runtime.StackNet) (string, error)) (undo func()) {
	wasRelay, wasSettle, wasPoll, wasLog := relayTo, settleTime, pollEvery, logWait
	relayTo, settleTime, pollEvery, logWait = relay, 0, time.Millisecond, 10*time.Millisecond
	return func() { relayTo, settleTime, pollEvery, logWait = wasRelay, wasSettle, wasPoll, wasLog }
}

// servicePrefix starts the sandbox name of every service. The sandbox of a
// Brigfile target starts with its first two dashes and goes on with the
// target's name, which starts with a letter or digit, and no profile's sandbox
// has two dashes there. So no session has the name of a service. See
// wrap.ProjectIdentity.
const servicePrefix = "brig---"

// serviceLabelMax keeps the whole name at 47 bytes, as long as a target's own
// sandbox name may be, and for the same reason: macOS takes a socket path of
// at most 103 bytes, and hull puts one below a directory of this name.
const serviceLabelMax = 19

// SandboxName is the sandbox of a service of the session's stack. The hash
// makes it this session's; the service in front of it is for a person who
// reads `hull ps`.
func SandboxName(session, service string) string {
	sum := sha256.Sum256([]byte("brig-service-v1\x00" + session + "\x00" + service))
	return servicePrefix + service[:min(len(service), serviceLabelMax)] + "-" + hex.EncodeToString(sum[:])[:20]
}

// IsService reports whether name is the sandbox of a service of some stack.
func IsService(name string) bool { return strings.HasPrefix(name, servicePrefix) }

// Record is what brig runs for a stack. It is written before each thing it
// names is started, so a brig that is killed leaves nothing that the next one
// does not find.
type Record struct {
	// Session is the sandbox name of the session the stack belongs to.
	Session string `json:"session"`
	// Config stands for the stack the services were started from. It is a
	// digest, because the variables it covers can hold a password.
	Config string `json:"config,omitempty"`
	// Services are the services that were started, in that order.
	Services []Sandbox `json:"services"`
	// Silent are the declared ports, by service, that did not answer in the
	// whole of portWait. The next run asks each of them once, and does not
	// wait that long again.
	Silent map[string][]int `json:"silent,omitempty"`
}

// Sandbox is the sandbox of one service.
type Sandbox struct {
	Service string `json:"service"`
	Name    string `json:"sandbox"`
}

// Records returns what brig runs for every stack. A record that cannot be
// read is left out of the list and named in the error.
func Records() ([]Record, error) {
	paths, err := runtime.StackRecords()
	if err != nil {
		return nil, err
	}
	var out []Record
	var failed []error
	for _, path := range paths {
		rec, err := readRecord(path)
		if err != nil {
			failed = append(failed, err)
		} else if rec.Session != "" {
			out = append(out, rec)
		}
	}
	return out, errors.Join(failed...)
}

// Of returns the services brig started for the session called name, and none
// for a session with no stack.
func Of(name string) ([]Sandbox, error) {
	path, err := runtime.StackRecord(name)
	if errors.Is(err, runtime.ErrStackDir) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	rec, err := readRecord(path)
	return rec.Services, err
}

// Recorded reports whether the session called name has a record of a stack. One
// whose services are stopped has, and holds the addresses of its network.
func Recorded(name string) (bool, error) {
	path, err := runtime.StackRecord(name)
	if errors.Is(err, runtime.ErrStackDir) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	rec, err := readRecord(path)
	return rec.Session != "", err
}

// readRecord returns the record at path, and an empty one when there is none.
func readRecord(path string) (Record, error) {
	var rec Record
	blob, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err == nil {
		err = json.Unmarshal(blob, &rec)
	}
	if err != nil {
		return Record{}, fmt.Errorf("the record %s of a stack cannot be read: %w", path, err)
	}
	return rec, nil
}

// Support returns why rt cannot run s, or nil. It starts nothing.
func Support(rt runtime.Runtime, s Stack) error { return runtime.StackSupport(rt, s.spec()) }

// Up is a stack that is running.
type Up struct {
	// Routes is the session's way to the services.
	Routes *runtime.StackRoutes
	// Fresh says that this call started all of it: nothing was running
	// before, so nothing is lost when the caller stops it again.
	Fresh bool
}

// Start starts the services of s that are not running, waits until each one
// is ready, and returns the running stack.
//
// A stack that changed is stopped and started afresh. In one that did not, a
// running service keeps running, with what it holds. When a service fails,
// everything this call started is stopped again.
func Start(ctx context.Context, rt runtime.Runtime, s Stack) (*Up, error) {
	spec := s.spec()
	if err := Support(rt, s); err != nil {
		return nil, err
	}
	m, err := open(ctx, rt, s.Name, s.Notice)
	if err != nil {
		return nil, err
	}
	defer m.unlock()
	m.assets = s.Assets
	config, err := s.fingerprint()
	if err != nil {
		return nil, err
	}
	if m.rec.Config != config {
		if len(m.rec.Services) > 0 {
			m.say("the stack changed, so its services start afresh")
		}
		if err := m.takeDown(m.rec.Services); err != nil {
			return nil, err
		}
	}
	m.rec.Config = config
	// Before the network, whose addresses are given back only for a stack
	// that has a record.
	if err := m.save(); err != nil {
		return nil, err
	}
	up, err := m.start(ctx, spec, s.Services)
	if err != nil {
		return nil, errors.Join(err, m.undo())
	}
	return up, nil
}

// start is Start once the stack is recorded, so what it leaves behind when it
// fails is undo's to clear.
func (m *manager) start(ctx context.Context, spec runtime.StackSpec, services []Service) (*Up, error) {
	var err error
	if m.net, err = m.StartStack(spec); err != nil {
		return nil, err
	}
	if m.net.Fresh {
		if err := m.takeDown(m.rec.Services); err != nil {
			return nil, err
		}
	}
	fresh := len(m.rec.Services) == 0
	socket, err := m.startAll(ctx, services)
	if err != nil {
		return nil, err
	}
	return &Up{Routes: m.net.Routes(socket), Fresh: fresh}, nil
}

// Stop stops the stack of the session called name and removes its services.
// What they wrote goes with them. A session with no stack is left alone.
func Stop(rt runtime.Runtime, name string) error { return end(rt, name, false) }

// Remove is Stop for a session that is not coming back. It gives the stack's
// addresses back too.
func Remove(rt runtime.Runtime, name string) error { return end(rt, name, true) }

func end(rt runtime.Runtime, name string, forget bool) error {
	path, err := runtime.StackRecord(name)
	if errors.Is(err, runtime.ErrStackDir) {
		return nil
	} else if err != nil {
		return err
	}
	// Asked before the lock is taken, which leaves a file behind: most
	// sessions have no stack.
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	m, err := open(context.Background(), rt, name, nil)
	if err != nil {
		return err
	}
	defer m.unlock()
	if err := m.takeDown(m.rec.Services); err != nil {
		// The network stays: a service that would not stop is still on it.
		return err
	}
	if !forget {
		return m.StopStack(name)
	}
	return m.forget()
}

// forget removes the network of a stack with no services left, gives its
// addresses back and removes the record.
func (m *manager) forget() error {
	if err := m.RemoveStack(m.name); err != nil {
		return err
	}
	return os.Remove(m.path)
}

func (s Stack) spec() runtime.StackSpec {
	spec := runtime.StackSpec{Name: s.Name, Hypervisor: s.Hypervisor, Egress: s.Egress}
	for _, svc := range s.Services {
		spec.Services = append(spec.Services, runtime.StackService{Name: svc.Name, Ports: svc.Ports, Command: svc.Command})
	}
	return spec
}

// fingerprint changes when a service has to be started again to be what the
// file says. A health check and an order do not count, and neither do the
// boot assets, which a release of brig replaces under a running stack.
func (s Stack) fingerprint() (string, error) {
	type service struct {
		Name, Image, Digest string
		Command             []string
		Env                 []compose.Var
		Ports               []int
		Shares              []runtime.Share
		Mem, CPUs           int
	}
	all := struct {
		Hypervisor string
		Egress     runtime.Egress
		Services   []service
	}{Hypervisor: s.Hypervisor, Egress: s.Egress}
	for _, svc := range s.Services {
		run := svc.runSpec(s.Name)
		all.Services = append(all.Services, service{svc.Name, run.Image, run.Digest, svc.Command, svc.Env, svc.Ports,
			run.Shares, run.Mem, run.CPUs})
	}
	blob, err := json.Marshal(all)
	if err != nil {
		return "", fmt.Errorf("could not compare the stack with the running one: %w", err)
	}
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:]), nil
}

// runSpec is Run with what the file says.
func (svc Service) runSpec(session string) runtime.RunSpec {
	run := svc.Run
	run.Name = SandboxName(session, svc.Name)
	// The name the others reach it by. Compose allows a _ in one, and a host
	// name does not.
	if !strings.Contains(svc.Name, "_") {
		run.Hostname = svc.Name
	}
	if svc.MemMB > 0 {
		run.Mem = svc.MemMB
	}
	if svc.CPUs > 0 {
		run.CPUs = svc.CPUs
	}
	run.Env = svc.vars()
	return run
}

func (svc Service) vars() []runtime.Var {
	var vars []runtime.Var
	for _, v := range svc.Env {
		vars = append(vars, runtime.Var{Name: v.Name, Value: v.Value})
	}
	return vars
}

// manager holds a stack's lock while brig changes the stack.
type manager struct {
	runtime.StackRunner
	rt     runtime.Runtime
	name   string
	path   string
	rec    Record
	net    *runtime.StackNet
	unlock func()
	notice io.Writer
	// started are the sandboxes this call started, and since is when each
	// service was started or found running.
	started []Sandbox
	// first says that there was no record: the session never had a stack.
	first bool
	since map[string]time.Time
	// ready are the services this call has waited for. See await.
	ready map[string]bool
	// assets is Stack.Assets, and found what it returned.
	assets func() (runtime.BootAssets, error)
	found  *runtime.BootAssets
}

// open takes the stack's lock and reads its record. Two runs of one session
// would otherwise each start its services.
func open(ctx context.Context, rt runtime.Runtime, name string, notice io.Writer) (*manager, error) {
	runner, ok := rt.(runtime.StackRunner)
	if !ok {
		return nil, fmt.Errorf("%s runs no compose stack", rt.Kind())
	}
	path, err := runtime.StackRecord(name)
	if err != nil {
		return nil, err
	}
	m := &manager{StackRunner: runner, rt: rt, name: name, path: path, notice: notice, since: map[string]time.Time{},
		ready: map[string]bool{}}
	if m.unlock, err = m.lock(ctx); err != nil {
		return nil, fmt.Errorf("could not lock the stack of %s: %w", name, err)
	}
	if m.rec, err = readRecord(path); err != nil {
		m.unlock()
		// Not taken for an empty one: its services would run on with nothing
		// to stop them.
		return nil, err
	}
	m.first = m.rec.Session == ""
	m.rec.Session = name
	return m, nil
}

func (m *manager) lock(ctx context.Context) (func(), error) {
	type result struct {
		unlock func()
		err    error
	}
	got := make(chan result, 1)
	go func() {
		unlock, err := runtime.LockBeside(m.path)
		got <- result{unlock, err}
	}()
	slow := time.After(time.Second)
	for {
		select {
		case r := <-got:
			return r.unlock, r.err
		case <-slow:
			m.say("waiting for another brig that is starting or stopping this stack")
		case <-ctx.Done():
			// The wait cannot be called off, so what it gets is given back.
			go func() {
				if r := <-got; r.err == nil {
					r.unlock()
				}
			}()
			return nil, ctx.Err()
		}
	}
}

func (m *manager) save() error {
	blob, err := json.Marshal(m.rec)
	if err != nil {
		return err
	}
	// Renamed into place, so that a brig killed here leaves a whole record.
	tmp := m.path + ".new"
	if err := os.WriteFile(tmp, append(blob, '\n'), 0o600); err != nil {
		return fmt.Errorf("could not record the stack: %w", err)
	}
	if err := os.Rename(tmp, m.path); err != nil {
		return fmt.Errorf("could not record the stack: %w", err)
	}
	return nil
}

func (m *manager) say(format string, a ...any) {
	if m.notice != nil {
		_, _ = fmt.Fprintf(m.notice, "brig: "+format+"\n", a...)
	}
}

// startAll starts the services in order, waits for all of them, and returns
// the socket of the relay to them.
func (m *manager) startAll(ctx context.Context, services []Service) (string, error) {
	byName := map[string]Service{}
	for _, svc := range services {
		byName[svc.Name] = svc
		for _, d := range svc.DependsOn {
			// Any other dependency is up already: it comes first in the order.
			if d.Healthy {
				if err := m.await(ctx, byName[d.Service]); err != nil {
					return "", err
				}
			}
		}
		if err := m.ensure(ctx, svc); err != nil {
			return "", err
		}
	}
	for _, svc := range services {
		if err := m.await(ctx, svc); err != nil {
			return "", err
		}
	}
	return relayTo(m.net)
}

// ensure starts svc unless it is running.
func (m *manager) ensure(ctx context.Context, svc Service) error {
	name := SandboxName(m.name, svc.Name)
	box := Sandbox{Service: svc.Name, Name: name}
	if slices.Contains(m.rec.Services, box) {
		up, err := m.rt.Running(name)
		if err != nil {
			return err
		}
		if up {
			m.since[svc.Name] = time.Now()
			return nil
		}
		if err := m.takeDown([]Sandbox{box}); err != nil {
			return err
		}
	} else if there, err := m.Exists(name); err != nil {
		return err
	} else if there {
		return fmt.Errorf("a sandbox called %s exists, and brig did not start it for this stack. "+
			"Remove or rename it", name)
	}
	m.rec.Services = append(m.rec.Services, box)
	if err := m.save(); err != nil {
		return err
	}
	m.started = append(m.started, box)
	m.say("starting service %s (%s)", svc.Name, svc.Run.Image)
	return m.boot(ctx, svc)
}

// boot starts svc and waits until it stays up.
func (m *manager) boot(ctx context.Context, svc Service) error {
	run := svc.runSpec(m.name)
	if m.assets != nil {
		if m.found == nil {
			found, err := m.assets()
			if err != nil {
				return err
			}
			m.found = &found
		}
		run.BootAssets = *m.found
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if svc.Recheck != nil {
		if err := svc.Recheck(); err != nil {
			return fmt.Errorf("service %s: %w", svc.Name, err)
		}
	}
	if err := m.RunService(m.net, svc.Name, run); err != nil {
		return err
	}
	m.since[svc.Name] = time.Now()
	return m.settle(ctx, svc)
}

func (m *manager) settle(ctx context.Context, svc Service) error {
	for {
		if err := m.checkUp(svc); err != nil {
			return err
		}
		if time.Since(m.since[svc.Name]) >= settleTime {
			return nil
		}
		if err := sleep(ctx, min(pollEvery, settleTime)); err != nil {
			return err
		}
	}
}

// checkUp returns an error that says why when svc is not running.
func (m *manager) checkUp(svc Service) error {
	name := SandboxName(m.name, svc.Name)
	up, err := m.rt.Running(name)
	if err != nil || up {
		return err
	}
	said := m.lastWords(name)
	if runtime.RefusedKVM(said) {
		return fmt.Errorf("service %s was refused /dev/kvm. `brig doctor` says whether you may open it", svc.Name)
	}
	return fmt.Errorf("service %s stopped while the stack was starting. %s", svc.Name, quote("Its log ends with", said))
}

// lastWords is the end of the log of a sandbox that has stopped.
//
// hull lists a VM as stopped before the end of its log is written, and the
// end is the part that says why. So the log is read until it stops growing.
func (m *manager) lastWords(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), logWait)
	defer cancel()
	last := ""
	for {
		var log bytes.Buffer
		_ = m.rt.Logs(runtime.LogsSpec{Name: name, Tail: 15, Out: &log, Err: io.Discard, Ctx: ctx})
		if now := log.String(); now != "" && now == last {
			return now
		} else if now != "" {
			last = now
		}
		if sleep(ctx, pollEvery) != nil {
			return last
		}
	}
}

// quote sets what a service printed under intro. The image is somebody
// else's, so its terminal sequences go.
func quote(intro, said string) string {
	said = strings.TrimSpace(string(termfilter.Strip([]byte(said))))
	if said == "" {
		return "It printed nothing"
	}
	return intro + ":\n  " + strings.ReplaceAll(said, "\n", "\n  ")
}

// await waits until svc is ready: its health check passes, if it has one, and
// then each port it declares answers.
//
// The check alone is not enough. A Postgres that sets up its database runs a
// server on a unix socket first, which pg_isready takes for the real one, and
// the port is closed until that is done.
//
// A service that another one waits for is awaited again at the end of the
// start. Its check is not run a second time: the time it has is long over by
// then, and one check that fails would take the whole stack down.
func (m *manager) await(ctx context.Context, svc Service) error {
	if m.ready[svc.Name] {
		return m.checkUp(svc)
	}
	from := m.since[svc.Name]
	if svc.Health != nil {
		if err := m.awaitHealth(ctx, svc); err != nil {
			return err
		}
		// The check has a deadline of its own, which can be later than one
		// for the port that counts from the boot.
		from = time.Now()
	}
	deadline := from.Add(portWait)
	for _, port := range svc.Ports {
		for {
			err := m.ProbeService(m.net, svc.Name, port)
			if err == nil {
				break
			}
			if err := m.checkUp(svc); err != nil {
				return err
			}
			// Not a failure: a file may declare a port that its service opens
			// later, or only when it is configured to.
			silent := slices.Contains(m.rec.Silent[svc.Name], port)
			if silent || !time.Now().Before(deadline) {
				m.say("service %s does not answer on port %d; going on without it", svc.Name, port)
				if !silent {
					if m.rec.Silent == nil {
						m.rec.Silent = map[string][]int{}
					}
					m.rec.Silent[svc.Name] = append(m.rec.Silent[svc.Name], port)
					if err := m.save(); err != nil {
						return err
					}
				}
				break
			}
			if err := sleep(ctx, pollEvery); err != nil {
				return err
			}
		}
	}
	m.ready[svc.Name] = true
	return nil
}

// awaitHealth runs the check until it passes.
//
// It gives up when compose would, after the start period and one interval for
// each retry. It asks sooner than compose does, which waits a whole interval,
// 30 seconds by default, before the first check of a service that is up in
// one.
func (m *manager) awaitHealth(ctx context.Context, svc Service) error {
	h := svc.Health
	check := runtime.ExecSpec{Name: SandboxName(m.name, svc.Name), Cmd: h.Test, Env: svc.vars(), Timeout: h.Timeout, Ctx: ctx}
	if h.Shell {
		check.Cmd = append([]string{"/bin/sh", "-c"}, h.Test...)
	}
	begun := m.since[svc.Name]
	deadline := begun.Add(h.StartPeriod + time.Duration(h.Retries)*h.Interval)
	pause, said := pollEvery, false
	for {
		out, err := m.CheckService(check)
		if err == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.checkUp(svc); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("service %s is not healthy after %s: %w. %s", svc.Name,
				time.Since(begun).Round(time.Second), err, quote("Its check printed", out))
		}
		if !said {
			said = true
			m.say("waiting for service %s to be healthy", svc.Name)
		}
		every := h.Interval
		if time.Since(begun) < h.StartPeriod {
			every = h.StartInterval
		}
		if err := sleep(ctx, min(pause, every, time.Until(deadline))); err != nil {
			return err
		}
		// Never past every: a pause that only doubles overflows after some 35
		// of them, and the check then runs with no pause at all.
		pause = min(2*pause, every)
	}
}

// takeDown stops and removes sandboxes, the last started first, and takes
// each one that is gone off the record. It goes on past one that fails.
func (m *manager) takeDown(boxes []Sandbox) error {
	var failed []error
	boxes = slices.Clone(boxes)
	for _, box := range slices.Backward(boxes) {
		if err := m.discard(box.Name); err != nil {
			failed = append(failed, fmt.Errorf("could not stop service %s (%s): %w", box.Service, box.Name, err))
			continue
		}
		m.rec.Services = slices.DeleteFunc(m.rec.Services, func(b Sandbox) bool { return b == box })
		delete(m.rec.Silent, box.Service)
	}
	if len(boxes) > 0 {
		failed = append(failed, m.save())
	}
	return errors.Join(failed...)
}

// discard stops and removes one sandbox, if it is there.
func (m *manager) discard(name string) error {
	if there, err := m.Exists(name); err != nil || !there {
		return err
	}
	up, err := m.rt.Running(name)
	if err != nil {
		return err
	}
	if up {
		if err := m.rt.Stop(name); err != nil {
			return err
		}
	}
	return m.rt.Remove(name)
}

// undo takes down what this call started. A service that was running before
// is not this call's to stop, and neither is the network it is on.
//
// The first start of a session leaves nothing at all. The session is recorded
// only once its sandbox boots, so no rm would find what is left, and there is
// address space for few stacks.
func (m *manager) undo() error {
	if err := m.takeDown(m.started); err != nil {
		return err
	}
	switch {
	case len(m.rec.Services) > 0:
		return nil
	case m.first:
		return m.forget()
	}
	return m.StopStack(m.name)
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
