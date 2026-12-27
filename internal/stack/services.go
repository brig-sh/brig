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

// SandboxName is the sandbox of a service of the session's stack. A session's
// name has no two dashes in a row (see session.Slug), so no session and no
// other stack derives it.
func SandboxName(session, service string) string { return session + "--" + service }

// record is what brig runs for a stack. It is written before each thing it
// names is started, so a brig that is killed leaves nothing that the next one
// does not find.
type record struct {
	// Config stands for the stack the services were started from. It is a
	// digest, because the variables it covers can hold a password.
	Config string `json:"config,omitempty"`
	// Services are sandbox names.
	Services []string `json:"services"`
}

// Start starts the services of s that are not running, waits until each one
// is ready, and returns the session's way to them.
//
// A stack that changed is stopped and started afresh. In one that did not, a
// running service keeps running, with what it holds. When a service fails,
// everything this call started is stopped again.
func Start(ctx context.Context, rt runtime.Runtime, s Stack) (*runtime.StackRoutes, error) {
	spec := s.spec()
	if err := runtime.StackSupport(rt, spec); err != nil {
		return nil, err
	}
	m, err := open(ctx, rt, s.Name, s.Notice)
	if err != nil {
		return nil, err
	}
	defer m.unlock()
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
	m.net, err = m.StartStack(spec)
	if err != nil {
		return nil, err
	}
	if m.net.Fresh {
		if err := m.takeDown(m.rec.Services); err != nil {
			return nil, err
		}
	}
	socket, err := m.startAll(ctx, s.Services)
	if err != nil {
		return nil, errors.Join(err, m.undo())
	}
	return m.net.Routes(socket), nil
}

// Stop stops the stack of the session called name and removes its services.
// What they wrote goes with them. A session with no stack is left alone.
func Stop(rt runtime.Runtime, name string) error { return end(rt, name, false) }

// Remove is Stop for a session that is not coming back. It gives the stack's
// addresses back too.
func Remove(rt runtime.Runtime, name string) error { return end(rt, name, true) }

func end(rt runtime.Runtime, name string, forget bool) error {
	path, err := runtime.StackRecord(name)
	if err != nil {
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
	if err := m.RemoveStack(name); err != nil {
		return err
	}
	return os.Remove(path)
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
	rec    record
	net    *runtime.StackNet
	unlock func()
	notice io.Writer
	// started are the sandboxes this call started, and since is when each
	// service was started or found running.
	started []string
	since   map[string]time.Time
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
	m := &manager{StackRunner: runner, rt: rt, name: name, path: path, notice: notice, since: map[string]time.Time{}}
	if m.unlock, err = m.lock(ctx); err != nil {
		return nil, fmt.Errorf("could not lock the stack of %s: %w", name, err)
	}
	blob, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(blob, &m.rec)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.unlock()
		// Not read as empty: its services would run on with nothing to stop
		// them.
		return nil, fmt.Errorf("the record of the stack of %s cannot be read: %w", name, err)
	}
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
		_, _ = fmt.Fprintf(m.notice, format+"\n", a...)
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
	if slices.Contains(m.rec.Services, name) {
		up, err := m.rt.Running(name)
		if err != nil {
			return err
		}
		if up {
			m.since[svc.Name] = time.Now()
			return nil
		}
		if err := m.takeDown([]string{name}); err != nil {
			return err
		}
	} else if there, err := m.Exists(name); err != nil {
		return err
	} else if there {
		return fmt.Errorf("a sandbox called %s exists, and brig did not start it for this stack. "+
			"Remove or rename it", name)
	}
	m.rec.Services = append(m.rec.Services, name)
	if err := m.save(); err != nil {
		return err
	}
	m.started = append(m.started, name)
	m.say("starting service %s (%s)", svc.Name, svc.Run.Image)
	return m.boot(ctx, svc)
}

// boot starts svc and waits until it stays up.
func (m *manager) boot(ctx context.Context, svc Service) error {
	run := svc.runSpec(m.name)
	if err := ctx.Err(); err != nil {
		return err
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
func (m *manager) await(ctx context.Context, svc Service) error {
	if svc.Health != nil {
		if err := m.awaitHealth(ctx, svc); err != nil {
			return err
		}
	}
	deadline := m.since[svc.Name].Add(portWait)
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
			if !time.Now().Before(deadline) {
				m.say("service %s does not answer on port %d; going on without it", svc.Name, port)
				break
			}
			if err := sleep(ctx, pollEvery); err != nil {
				return err
			}
		}
	}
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
		pause *= 2
	}
}

// takeDown stops and removes sandboxes, the last started first, and takes
// each one that is gone off the record. It goes on past one that fails.
func (m *manager) takeDown(names []string) error {
	var failed []error
	names = slices.Clone(names)
	for _, name := range slices.Backward(names) {
		if err := m.discard(name); err != nil {
			failed = append(failed, fmt.Errorf("could not stop %s: %w", name, err))
			continue
		}
		m.rec.Services = slices.DeleteFunc(m.rec.Services, func(s string) bool { return s == name })
	}
	if len(names) > 0 {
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
func (m *manager) undo() error {
	if err := m.takeDown(m.started); err != nil {
		return err
	}
	if len(m.rec.Services) == 0 {
		return m.StopStack(m.name)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
