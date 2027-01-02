// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// The agent's cadence. A batch is sent each reportInterval; an empty events
// batch keeps the chain warm each heartbeat while a sandbox is live; the gate
// is re-checked each gateEvery; and the agent exits once no sandbox has been
// live and nothing has been sent for idleStop.
const (
	reportInterval = 10 * time.Second
	heartbeat      = 30 * time.Second
	gateEvery      = time.Minute
	idleStop       = 60 * time.Second
	requestTimeout = 30 * time.Second
)

// Config is what the agent reads from the host. A zero field takes the default
// of the real host, set once by resolved; the tests set the seams and shorten
// the cadence.
type Config struct {
	Deployment string
	StateDir   func() (string, error)
	GatewayDir func() (string, error)
	OpenStore  func(ctx context.Context) (hostlease.Store, error)
	MachineID  func() (string, error)
	Getenv     func(string) string
	Now        func() time.Time
	HTTPClient *http.Client
	// Token reads the sign-in for a lease renewal; the default reads it as a run
	// does, through recordings.LeaseToken.
	Token func(deployment string) hostlease.TokenResult
	// LeaseDeps is what a lease renewal needs from the host; a zero field takes
	// the default a run uses.
	LeaseDeps hostlease.Deps
	// ReportInterval, Heartbeat, GateEvery and IdleStop override the cadence; a
	// zero field takes the constant above.
	ReportInterval, Heartbeat, GateEvery, IdleStop time.Duration

	// contain holds the seams of the containment ops; a nil field takes the
	// real host's.
	contain containSeams
	// runtime finds the runtime the sandboxes run under; the default is the one
	// brig ls drives. The agent calls it once, when it starts: the runtime does
	// not change under a running agent, and finding it runs its binary.
	runtime func() (sandboxRuntime, error)
	// boots reads brig's boot records, keyed by sandbox name; the default is
	// bootRecords. The view and the command loop's check before an op both
	// read through it.
	boots func() map[string]bootInfo
	// facts reads the facts of the host; the default is hostFactReaders.
	facts func() factReaders
	// newScreen makes the model of a terminal for the terminal connections of
	// brig host serve. While it is nil, which is the default, the agent opens
	// none and announces none.
	newScreen func(cols, rows uint16) screen
	// terminalPace is the cadence of those connections.
	terminalPace terminalPace
	// endRoute ends a relaxed route of a sandbox; the default asks the
	// credential broker of this host.
	endRoute func(sandbox, route string) error

	// tpm opens a host key kept in a TPM; the default is this machine's.
	tpm hostlease.TPM

	// serve says the agent is brig host serve, which serves a managed host's
	// record under systemd: run returns why it ended, for the exit status,
	// where brig host report ends quietly. out, when set, gets each log line
	// too, for the journal.
	serve bool
	out   io.Writer
	// stopper keeps the stop times of brig host serve's sandboxes. run sets
	// it.
	stopper *stopper
	// terminals are the interactive programs of brig host serve's sandboxes.
	// run sets it too.
	terminals *terminals
}

// containSeams are the parts of the command loop the tests replace.
type containSeams struct {
	kill   func(sandbox string) readBack
	revoke func(sandbox, issuedBy string) readBack
	// stop and remove are a managed host's stop and remove. last, when it is
	// not nil, is asked just before either acts: see sandboxOps.stop.
	stop   func(sandbox string, last func() string) readBack
	remove func(sandbox string, last func() string) readBack
	// load, list and elsewhere are a managed host's create: the sandbox
	// resolved and not started, the runtime's list it is checked against, and
	// why the session index says the name is another runtime's or place's.
	load      func(createRequest) (*loadedSandbox, error)
	list      func() ([]brigruntime.Instance, error)
	elsewhere func(sandbox string) string
	// exists is the runtime's word on one sandbox, stopped ones included, and
	// nil for a runtime that has none.
	exists func(sandbox string) (bool, error)
	// supervisor is the command line of the supervisor of a managed host's
	// exec.
	supervisor func(dir, sandbox string) ([]string, error)
	// terminal is what a managed host's terminal_start runs: see
	// managedCommander.terminal.
	terminal func(rec sandboxRecord, home, dir string) (terminalExec, error)
	// native is the guest that a native sign-in is made in: see
	// managedCommander.native.
	native func(rec sandboxRecord, home string) (nativeGuest, error)
	// workspace is the guest that a workspace is prepared in: see
	// managedCommander.workspace.
	workspace func(rec sandboxRecord, home string) (workspaceGuest, error)
	// nativeReady says whether the claude-code profile of this host is one for
	// a native sign-in: see nativeProfileReady.
	nativeReady func() bool
	// outputPace is the cadence of the output of a managed host's exec.
	outputPace outputPace
	boot       func(sandbox string) bootInfo
	sleep      func(ctx context.Context, d time.Duration) bool
	// stopEvery and stopHold are the cadence of the stopper, and how long an
	// agent that ends for a restart stays for it.
	stopEvery, stopHold time.Duration
}

// Run is brig host report <deployment URL>, the hidden agent command. It never
// fails a run that starts it: every error is one line in the agent log and the
// process exits 0, so a run that started the agent is never delayed or stopped
// by it.
func Run(out io.Writer, args []string) error {
	if len(args) >= 1 && args[0] == "--detach" {
		// The middle hop: fork the agent into a session of its own and exit, so
		// the agent is twice removed from the run and no handover orphans it.
		detach(args[1:])
		return nil
	}
	if len(args) < 1 || args[0] == "" {
		// A person has no reason to type this; a run always passes the URL.
		return nil
	}
	cfg := Config{Deployment: args[0]}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	// A run's process group may be sent SIGINT or SIGHUP; the agent runs in a
	// session of its own and must outlive them, so it ignores both rather than
	// take the default, which would end it.
	signal.Ignore(syscall.SIGINT, syscall.SIGHUP)
	cfg.run(ctx)
	return nil
}

// detach starts the agent, brig host report <url>, in a session of its own with
// its stdio pointed away from the run, and does not wait for it. It then
// returns, so the middle process exits at once and the agent is reparented
// clear of the run. Every error is swallowed: a run that cannot start the agent
// is never delayed or failed by it.
func detach(args []string) {
	if len(args) < 1 || args[0] == "" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "host", "report", args[0])
	cmd.Dir = "/"
	// A session of its own, so a signal to the run's process group does not reach
	// it: SIGINT or SIGHUP to the run leaves the agent alive.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// The environment is already the allow-list the run built for the middle; the
	// agent inherits it unchanged.
	cmd.Env = os.Environ()
	// Point stdio away from the run: stdin at the null device, stdout and stderr
	// at the agent log so a panic lands there. The files are closed in this
	// middle process once the agent has dup'd them.
	in, out := agentStdio(args[0])
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
	closeFile(in)
	if out != in {
		closeFile(out)
	}
}

// agentStdio opens the null device for stdin and the agent log for stdout and
// stderr. A log that cannot be opened falls back to the null device, so the
// agent's streams never point at the run.
func agentStdio(deployment string) (in, out *os.File) {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, nil
	}
	stateDir, err := wrap.StateDir()
	if err != nil {
		return devNull, devNull
	}
	logPath := hostlease.ReportFilesFor(stateDir, deployment).Log
	logDir, logName := filepath.Split(logPath)
	logFile, err := hoststmt.OpenAppend(logDir, logName)
	if err != nil {
		return devNull, devNull
	}
	return devNull, logFile
}

func closeFile(f *os.File) {
	if f != nil {
		f.Close()
	}
}

// resolved is c with each field it leaves zero set to the real host's
// default. run and Baseline begin with it, and everything they build is given
// the resolved values, so no part of the agent checks for a nil func of its
// own: the gate once called a nil Getenv on every real start, since a run
// builds the Config from the deployment alone while every test passed one in.
func (c Config) resolved() Config {
	if c.StateDir == nil {
		c.StateDir = wrap.StateDir
	}
	if c.Getenv == nil {
		c.Getenv = os.Getenv
	}
	if c.GatewayDir == nil {
		getenv := c.Getenv
		c.GatewayDir = func() (string, error) { return gatewayDir(getenv) }
	}
	if c.OpenStore == nil {
		c.OpenStore = hostlease.OpenStoreContext
	}
	if c.MachineID == nil {
		c.MachineID = hostlease.MachineID
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: requestTimeout}
	}
	if c.Token == nil {
		c.Token = leaseToken
	}
	if c.tpm == nil {
		c.tpm = hostlease.SystemTPM()
	}
	if c.runtime == nil {
		c.runtime = detectRuntime
	}
	if c.boots == nil {
		c.boots = bootRecords
	}
	if c.facts == nil {
		c.facts = hostFactReaders
	}
	if c.endRoute == nil {
		c.endRoute = func(sandbox, route string) error {
			return hostlease.EndRelaxedRoute(sandbox, route, "brig host report")
		}
	}
	if c.contain.boot == nil {
		boots := c.boots
		c.contain.boot = func(sandbox string) bootInfo { return boots()[sandbox] }
	}
	if c.contain.revoke == nil {
		c.contain.revoke = func(sandbox, issuedBy string) readBack { return revokeCredentials(hostBroker{}, sandbox, issuedBy) }
	}
	if c.contain.sleep == nil {
		c.contain.sleep = sleepCtx
	}
	c.ReportInterval = orDefault(c.ReportInterval, reportInterval)
	c.Heartbeat = orDefault(c.Heartbeat, heartbeat)
	c.GateEvery = orDefault(c.GateEvery, gateEvery)
	c.IdleStop = orDefault(c.IdleStop, idleStop)
	return c
}

// gatewayDir finds the directory brig's gateways write their logs in, the same
// way the runtime does: BRIG_GATEWAY_DIR, else the directory of
// BRIG_GATEWAY_SOCK, else ~/.brig.
func gatewayDir(getenv func(string) string) (string, error) {
	if d := getenv("BRIG_GATEWAY_DIR"); d != "" {
		return d, nil
	}
	if s := getenv("BRIG_GATEWAY_SOCK"); s != "" {
		return filepath.Dir(s), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".brig"), nil
}

// run is the agent: it takes the lock, opens the log, checks the gate, and
// reports until a gate fails, a refusal stands, or nothing is left to do.
// brig host report's agent always returns nil; brig host serve's returns why
// it ended, nil for a signal, and an error that matches ErrNoRestart for an
// end that a restart cannot fix.
func (c Config) run(ctx context.Context) error {
	c = c.resolved()
	stateDir, err := c.StateDir()
	if err != nil {
		return c.end(fmt.Errorf("brig's state directory: %w", err))
	}
	gatewayDir, err := c.GatewayDir()
	if err != nil {
		return c.end(fmt.Errorf("the gateway directory: %w", err))
	}
	unlock, ok, err := hostlease.TryLock(stateDir, c.Deployment)
	if err != nil || !ok {
		// Another agent holds the lock, or the lock could not be taken: either
		// way this one does nothing. A run started it only as a safety net.
		if err == nil {
			err = fmt.Errorf("another agent, brig host report or brig host serve, already runs for %s", c.Deployment)
		}
		return c.end(err)
	}
	defer unlock()

	files := hostlease.ReportFilesFor(stateDir, c.Deployment)
	logf, closeLog := openLog(files.Log)
	defer closeLog()
	if c.out != nil {
		logf = teeLog(logf, c.out)
	}
	if !c.serve {
		return c.report(ctx, stateDir, gatewayDir, files, logf)
	}
	// Before the gate is judged, and until the last command is done: see
	// stopper.
	c.terminals = newTerminals(stateDir, logf)
	c.terminals.links = c.newTerminalLinks(c.terminals)
	s := c.newStopper(stateDir, logf)
	c.stopper = s
	sctx, stopStopper := context.WithCancel(context.WithoutCancel(ctx))
	stopped := make(chan struct{})
	go func() { defer close(stopped); s.run(sctx) }()
	defer func() {
		stopStopper()
		<-stopped
		s.drain()
	}()
	err = c.report(ctx, stateDir, gatewayDir, files, logf)
	return s.stay(ctx, err, func() (string, bool) { return hostlease.ReadStopMarker(stateDir, c.Deployment) })
}

// report is the part of run that the gate decides on. run has taken the lock
// and opened the log.
func (c Config) report(ctx context.Context, stateDir, gatewayDir string, files hostlease.ReportFiles, logf func(string, ...any)) error {
	g := c.gate(stateDir)
	p, ok, reason, transient := g.examine(nil)
	if !ok {
		logf("not reporting: %s", reason)
		return c.end(gateError(reason, transient))
	}

	rt, rtErr := c.runtime()
	if p.rec.Managed {
		// A managed host runs other people's sandboxes. Before the gate can
		// open, the agent holds it to the runtimes it is built against.
		if err := managedRuntimeError(rt, rtErr); err != nil {
			logf("not serving: %v", err)
			return c.end(err)
		}
	}
	if rtErr != nil {
		rt = nil
		logf("no runtime to list or stop sandboxes with: %s", cleanReason(rtErr))
	}
	view := newSandboxView(stateDir, c.Deployment, rt, c.boots)
	if c.contain.kill == nil {
		c.contain.kill = killer{rt: rt, rtErr: rtErr}.kill
	}
	if c.contain.stop == nil {
		c.contain.stop = sandboxOps{rt: rt, rtErr: rtErr, logf: logf}.stop
	}
	if c.contain.remove == nil {
		c.contain.remove = sandboxOps{rt: rt, rtErr: rtErr, logf: logf, homes: newSandboxHomes(stateDir, p.rec.ConnectorID)}.remove
	}
	if c.contain.load == nil {
		c.contain.load = sandboxOps{rt: rt, rtErr: rtErr, logf: logf}.load
	}
	if c.contain.elsewhere == nil {
		c.contain.elsewhere = sandboxOps{rt: rt, rtErr: rtErr, logf: logf}.recordedElsewhere
	}
	if ex, ok := rt.(brigruntime.Exister); ok && c.contain.exists == nil {
		c.contain.exists = ex.Exists
	}
	if c.contain.supervisor == nil {
		c.contain.supervisor = sandboxOps{rt: rt, rtErr: rtErr}.supervisorArgv
	}
	if c.contain.nativeReady == nil {
		c.contain.nativeReady = nativeProfileReady
	}
	// Only hull is served: see supervisorArgv.
	if k, ok := rt.(interface{ Kind() string }); ok && k.Kind() == "hull" && c.contain.terminal == nil {
		c.contain.terminal = sandboxOps{rt: rt, rtErr: rtErr, logf: logf}.terminalExec
		// An old hull stalls on more input than a few KiB, so it gets no bundle.
		if l, ok := rt.(brigruntime.FeedLimiter); !ok || l.MaxFeed() == 0 {
			c.contain.workspace = sandboxOps{rt: rt, rtErr: rtErr, logf: logf}.workspaceGuest
		}
		if c.contain.nativeReady() {
			c.contain.native = sandboxOps{rt: rt, rtErr: rtErr, logf: logf}.nativeGuest
		}
	}
	if p.rec.Managed && c.terminals != nil {
		records := newSandboxRecords(stateDir, p.rec.ConnectorID)
		view.terminal = func(sandbox string, boot time.Time) (*controlroom.SandboxTerminal, error) {
			return c.terminals.report(records, sandbox, boot)
		}
		wctx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		if c.contain.terminal != nil && c.contain.native != nil {
			signs := newSignIns(c.contain.native, records, newSandboxHomes(stateDir, p.rec.ConnectorID), c.terminals, c.Now)
			c.terminals.signIns = signs
			// Before the first report, which would say unknown of a person who
			// is signed in. The stop times are kept meanwhile.
			signs.first(ctx)
			go signs.watch(wctx)
		}
		go c.terminals.watch(wctx)
	}
	if c.contain.list == nil {
		c.contain.list = func() ([]brigruntime.Instance, error) {
			if rt == nil {
				return nil, errors.New(noRuntime(rtErr).Detail)
			}
			return rt.List()
		}
	}

	rs, filter, err := c.build(stateDir, gatewayDir, files, p, view, logf)
	if err != nil {
		logf("could not start reporting: %v", err)
		return c.end(fmt.Errorf("could not start reporting: %w", err))
	}
	// Not waited for on the way out: a probe can outlast the few seconds
	// brig logout gives the agent.
	facts := &hostFacts{readers: c.facts(), rt: rt, first: make(chan struct{})}
	fctx, stopFacts := context.WithCancel(ctx)
	defer stopFacts()
	go facts.watch(fctx, c.ReportInterval)
	rs.r.HostFacts = facts.read
	rs.r.Load()
	logf("reporting this host's sandboxes to %s", c.Deployment)

	cctx, stopCommands := context.WithCancel(ctx)
	commandsDone := make(chan struct{})
	var ml *managedLeaser
	if p.rec.Managed {
		ml = c.managedLeaser(g.Leases, logf)
	}
	// A managed host's command loop polls only while its gate is open, and
	// waits while it is closed: the managed leaser may open it again.
	if ml != nil {
		if mc := c.managedCommander(ctx, stateDir, p, rs, g.Leases, ml, logf); mc != nil {
			mc.terminalServed = func() (bool, bool) { return facts.servesTerminal(cctx) }
			go func() { defer close(commandsDone); mc.run(cctx) }()
		} else {
			close(commandsDone)
		}
	} else if cmd := c.commander(stateDir, p, rs, g.Leases, logf); cmd != nil {
		go func() { defer close(commandsDone); cmd.run(cctx) }()
	} else {
		close(commandsDone)
	}
	// The loop decides when the agent ends; a command in flight is let finish so
	// its journal line and result are not cut off half written.
	defer func() {
		if c.terminals != nil {
			c.terminals.links.endAll()
			defer c.terminals.links.wait()
		}
		stopCommands()
		<-commandsDone
	}()
	rx := &relaxer{leases: g.Leases, rt: rt, journal: files.Relaxations, logf: logf, journaled: view.RunningRelaxations,
		routes: &routeEnder{leases: g.Leases, booted: view.RelaxedBoots, up: view.Up, end: c.endRoute, logf: logf}}
	return c.end(c.loop(ctx, stateDir, g, p, rs, filter, c.renewer(stateDir, g.Leases, logf), ml, rx, logf))
}

// end is what run returns: err for brig host serve, nil for brig host report,
// which never fails the run that started it.
func (c Config) end(err error) error {
	if !c.serve {
		return nil
	}
	return err
}

// commander builds the command loop, or returns nil when this host takes no
// commands: the person declined or was never asked, or the kept lease does not
// grant contain. Nothing is sent to the command routes then, not even a poll.
func (c Config) commander(stateDir string, p pass, rs *reporterState, leases *hostlease.LeaseStore, logf func(string, ...any)) *commander {
	permitted := func() bool { return containPermitted(*rs.rec.Load(), leases, nil, c.Now()) }
	if !permitted() {
		return nil
	}
	cmd := c.newCommander(stateDir, p, rs, permitted, logf)
	logf("taking containment commands from %s", c.Deployment)
	return cmd
}

// managedCommander builds a managed host's command loop, or returns nil when
// the record's connector id cannot name the directory of its journal. ctx is
// the agent's own, which only a signal ends.
func (c Config) managedCommander(ctx context.Context, stateDir string, p pass, rs *reporterState, leases *hostlease.LeaseStore, ml *managedLeaser, logf func(string, ...any)) *managedCommander {
	if !pathSafeID(p.rec.ConnectorID) {
		logf("not taking commands: the connector id of the host record cannot name a journal directory")
		return nil
	}
	permitted := func() bool { return containPermitted(*rs.rec.Load(), leases, ml, c.Now()) }
	logf("taking managed host commands from %s whenever the managed lease allows", c.Deployment)
	mc := &managedCommander{
		client:    rs.r.Client,
		host:      c.newCommander(stateDir, p, rs, permitted, logf),
		journal:   newManagedJournal(stateDir, p.rec.ConnectorID),
		pub:       p.pub,
		expect:    hoststmt.ManagedExpect{Connector: p.rec.ConnectorID},
		now:       c.Now,
		logf:      logf,
		permitted: permitted,
		signalled: func() bool { return ctx.Err() != nil },
		ready:     rs.scanned,
		askLease:  ml.askNow,
		stop:      c.contain.stop,
		remove:    c.contain.remove,
		sleep:     c.contain.sleep,
		lease:     ml.current,
		newLease: func(ctx context.Context) (hostlease.ManagedLease, error) {
			return ml.fetchNow(ctx, c.Now(), *rs.rec.Load())
		},
		load:       c.contain.load,
		list:       c.contain.list,
		elsewhere:  c.contain.elsewhere,
		exists:     c.contain.exists,
		records:    newSandboxRecords(stateDir, p.rec.ConnectorID),
		homes:      newSandboxHomes(stateDir, p.rec.ConnectorID),
		supervisor: c.contain.supervisor,
		outputPace: c.contain.outputPace,
		recordBoot: func(l hostlease.ManagedLease, e hostlease.ManagedPolicy, b wrap.BootedRun) error {
			return hostlease.RecordManagedBoot(stateDir, c.Now(), c.Deployment, l, e, b)
		},
		boot: c.contain.boot,
	}
	if c.stopper != nil {
		mc.arm = c.stopper.arm
	}
	if c.terminals != nil {
		mc.terminals, mc.terminal, mc.native = c.terminals, c.contain.terminal, c.contain.native
		mc.workspace, mc.bundle, mc.bundles = c.contain.workspace, rs.r.Client.CommandBundle, bundleDir(stateDir, p.rec.ConnectorID)
		// What an agent left that died as it made one.
		if err := os.RemoveAll(mc.bundles); err != nil {
			logf("could not delete the bundles an earlier agent left: %s", cleanReason(err))
		}
		// The commander of a laptop has no terminal to end, so its ops are
		// given one here.
		kill, revoke := mc.host.kill, mc.host.revoke
		mc.host.kill = func(sandbox string) readBack {
			mc.endTerminalOf(sandbox)
			return kill(sandbox)
		}
		mc.host.revoke = func(sandbox, issuedBy string) readBack {
			mc.endTerminalOf(sandbox)
			defer mc.noteTerminalClosed(sandbox)
			return revoke(sandbox, issuedBy)
		}
		c.serveTerminals(p, mc, logf)
	}
	mc.host.created = mc.runsUnrecorded
	ml.onRefused = func() {
		// The creates first: that marks the host refused, which an exec that
		// starts meanwhile looks for.
		mc.endCreates()
		mc.stopExecs("")
		if mc.terminals != nil {
			mc.terminals.endAll(stateDir, p.rec.ConnectorID)
		}
	}
	return mc
}

// serveTerminals lets the agent open terminal connections, when it has a screen
// model for them and a way to the relay.
func (c Config) serveTerminals(p pass, mc *managedCommander, logf func(string, ...any)) {
	if c.terminals.links == nil || mc.terminal == nil {
		return
	}
	relay, err := newTerminalRelay(c.Deployment, p.rec.HostKey, c.HTTPClient)
	if err != nil {
		logf("no terminal connections: %s", cleanReason(err))
		return
	}
	c.terminals.links.serve(terminalHost{connector: p.rec.ConnectorID, pub: p.pub, signer: p.signer, relay: relay,
		records: mc.records, change: mc.changeTerminal, permitted: mc.permitted, diff: mc.workspaceDiff})
}

// newCommander builds the commander of brig.host-command/v0 statements, for a
// laptop's command loop or for a managed host's to hand them to.
func (c Config) newCommander(stateDir string, p pass, rs *reporterState, permitted func() bool, logf func(string, ...any)) *commander {
	nonces := hoststmt.NewFileNonceStore(filepath.Join(stateDir, hostlease.HostDirName), c.Deployment)
	// The store forgets a nonce by the same clock Check judges expiry by: on two
	// clocks a nonce could be dropped while its command still verifies, and the
	// command would run again.
	nonces.Clock = c.Now
	cmd := &commander{
		client:     rs.r.Client,
		stateDir:   stateDir,
		scan:       hostlease.ScanLines,
		deployment: c.Deployment,
		pub:        p.pub,
		expect:     hoststmt.CommandExpect{Connector: p.rec.ConnectorID, MachineID: p.rec.MachineID},
		nonces:     nonces,
		now:        c.Now,
		logf:       logf,
		permitted:  permitted,
		ready:      rs.scanned,
		live:       rs.view.Live,
		boot:       c.contain.boot,
		bound:      rs.view.Bound,
		kill:       c.contain.kill,
		revoke:     c.contain.revoke,
		sleep:      c.contain.sleep,
	}
	return cmd
}

// renewer builds the lease renewer from the config.
func (c Config) renewer(stateDir string, leases *hostlease.LeaseStore, logf func(string, ...any)) *renewer {
	return &renewer{
		deployment: c.Deployment,
		stateDir:   stateDir,
		leases:     leases,
		deps:       c.LeaseDeps,
		token:      func() hostlease.TokenResult { return c.Token(c.Deployment) },
		logf:       logf,
	}
}

// gate builds the gate from the config.
func (c Config) gate(stateDir string) gate {
	return gate{
		StateDir:   stateDir,
		Deployment: c.Deployment,
		OpenStore:  c.OpenStore,
		Leases:     hostlease.NewLeaseStore(stateDir),
		MachineID:  c.MachineID,
		Getenv:     c.Getenv,
		Now:        c.Now,
		TPM:        c.tpm,
		Serve:      c.serve,
	}
}

// build assembles the reporter, its client with the signing hook, and the
// deployment filter the loop refreshes.
func (c Config) build(stateDir, gatewayDir string, files hostlease.ReportFiles, p pass, view *sandboxView, logf func(string, ...any)) (*reporterState, *deploymentFilter, error) {
	if err := os.MkdirAll(files.Chain, 0o700); err != nil {
		return nil, nil, err
	}
	chain, err := hoststmt.NewChain(files.Chain, p.rec.ConnectorID, p.rec.MachineID, p.signer)
	if err != nil {
		return nil, nil, err
	}
	client, err := controlroom.NewClient(c.Deployment, p.rec.HostKey, c.HTTPClient)
	if err != nil {
		return nil, nil, err
	}
	// The receipt keeper verifies the deployment's receipts with the same key the
	// host pinned at enrollment, which the gate parsed.
	client.UseBatcher(newBatcher(chain, c.Now, p.rec.ConnectorID, p.rec.SigningKeyID, p.rec.ReportingKeyID, p.pub, files.Receipts, logf))

	filter := &deploymentFilter{view: view}
	var sources []controlroom.Source
	for _, src := range agentSources(p.rec, stateDir, gatewayDir) {
		sources = append(sources, filter.wrap(src, c.Deployment))
	}
	// The command journal names its deployment on each line, so it needs no
	// filter, and a refused command for a sandbox no run journal owns is still
	// heard.
	sources = append(sources, commandSource(stateDir, c.Deployment))
	// The relaxation journal is this deployment's own file.
	sources = append(sources, relaxationSource(stateDir, c.Deployment))
	r := &controlroom.Reporter{
		Client:    client,
		Dir:       stateDir, // no capture sources here; host sources name their own directories
		Registry:  view,
		Snapshots: view,
		Sources:   sources,
		Runtime:   view.runtime,
		State:     files.State,
		Log:       log.New(logWriter(logf), "", 0),
		Notices:   filter.allows,
	}
	rs := &reporterState{r: r, view: view, scanned: make(chan struct{})}
	rs.rec.Store(&p.rec)
	return rs, filter, nil
}

// reporterState pairs the reporter with the sandbox view it reports from, so
// the loop and the command loop read the same sandboxes, and holds the record
// of the last gate that passed, for the command loop to read.
type reporterState struct {
	r    *controlroom.Reporter
	view *sandboxView
	rec  atomic.Pointer[hostlease.HostRecord]
	// scanned is closed after the first report. On a host that has never
	// reported, that report starts each log at its end, so a refused command
	// journaled before it would never go out as an event; the command loop
	// waits for it.
	scanned     chan struct{}
	scannedOnce sync.Once
}

// loop reports until a gate fails, a refusal stands, or the host has been idle
// for idleStop. When it ends because the host is logged out, failed its gate,
// or was refused or revoked, it first takes the relaxations it put in force off
// the sandboxes, as no agent is left to end them early. When it ends for
// another agent to follow, as on a signal or after a new enrollment, it does so
// only for the sandboxes that passed to another deployment: see releaseMoved.
//
// ml is nil for a laptop. For a managed host it keeps the managed lease, in
// place of rn, and the managed rules apply: the agent never ends for being
// idle, it sends a heartbeat whether or not a sandbox is live, and while it
// holds no unexpired managed lease it reports nothing and asks for one on the
// back-off. Its error says why it ended; a laptop's is ignored.
func (c Config) loop(ctx context.Context, stateDir string, g gate, p pass, rs *reporterState, filter *deploymentFilter, rn *renewer, ml *managedLeaser, rx *relaxer, logf func(string, ...any)) error {
	hb, ge, idle := c.Heartbeat, c.GateEvery, c.IdleStop
	managed := ml != nil
	t := time.NewTicker(c.ReportInterval)
	defer t.Stop()
	start := c.Now()
	lastActive, lastHeartbeat, lastGate := start, start, start
	// beatRefused is whether the last heartbeat the deployment answered for
	// good was refused. One it could not take, as in an outage, leaves it.
	beatRefused := false
	for {
		now := c.Now()
		// The stop marker is checked every tick, not only with the full gate, so
		// brig logout, which writes it, frees the lock without waiting a minute.
		if reason, stopped := hostlease.ReadStopMarker(stateDir, c.Deployment); stopped {
			logf("a stop marker was written; exiting")
			c.releaseOnStop(ctx, reason, rs, rx)
			return stopMarkerError(reason)
		}
		if now.Sub(lastGate) >= ge {
			lastGate = now
			held := p.rec
			np, ok, reason, transient := g.examine(&held)
			if !ok {
				logf("stopping: %s", reason)
				if transient {
					// Nothing says the relaxation is over, and an ended route
					// does not come back: the broker holds the end against a
					// registration with the same not_after. The next agent
					// ends the routes its lease no longer holds, and the
					// broker ends them at not_after. The egress is put back
					// all the same, since that agent can swap it in again.
					//
					// The routes of a sandbox that passed to another
					// deployment end here: see routeEnder.keepOurs. The view
					// is read again, or one that passed since the last tick
					// would be taken for this deployment's.
					rs.view.refresh()
					rx.routes.keepOurs()
				}
				c.releaseAndSend(ctx, rs, rx)
				return gateError(reason, transient)
			}
			if np.unread != nil {
				logf("the host record could not be read from brig's secret store (%s); going on with the record this agent holds",
					cleanReason(np.unread))
			}
			if managed && np.rec.HostKey != p.rec.HostKey {
				// brig host enroll ran again. The client and the chain signer
				// hold the key and the identity the agent started with, and
				// only a fresh agent builds them anew: this one would renew
				// the lease with the new key and report with the old one.
				// That agent goes on with this deployment's relaxations.
				logf("%s; exiting", errReenrolled)
				c.releaseMoved(rs, rx)
				return errReenrolled
			}
			p = np
			rs.rec.Store(&np.rec)
		}
		// One read of the journal and the boot records and one listing of the
		// runtime a tick; the filter, the liveness, the report and the snapshot
		// all use it.
		looked := time.Now()
		rs.view.refresh()
		filter.refresh(rs.view.Mine())
		if managed && c.terminals != nil {
			c.terminals.links.sync(rs.view, looked, c.terminals.starting)
		}
		live := len(rs.view.Running()) > 0
		open := true
		if managed {
			if err := ml.step(ctx, now, p.rec); err != nil {
				again, unread := c.reenrolled(p.rec)
				if again {
					// The refusal, whatever it says, is of the key this agent
					// holds, not of the one stored now. Marking the record
					// would clear a key whose one-time token is already
					// spent, and an end that no restart fixes would leave
					// the new record with no agent. The next agent goes on
					// with this deployment's relaxations.
					logf("%s; exiting", errReenrolled)
					c.releaseMoved(rs, rx)
					return errReenrolled
				}
				if errors.Is(err, hostlease.ErrRevoked) {
					if unread != nil {
						// Whether the stored key is the refused one is not
						// known, so nothing is marked. A fresh agent asks
						// again with the key that is stored.
						logf("the deployment revoked the host key this agent holds; the host record could not be read from brig's secret store (%s), so it is not marked revoked",
							cleanReason(unread))
						c.releaseAndSend(ctx, rs, rx)
						return fmt.Errorf("the deployment revoked the host key, and the host record could not be read: %w", unread)
					}
					c.markRevoked(p.rec.Deployment, logf)
				}
				c.releaseAndSend(ctx, rs, rx)
				return err
			}
			open = ml.usable(now)
		} else if rn.step(ctx, now, p.rec, live) {
			c.markRevoked(p.rec.Deployment, logf)
			c.releaseAndSend(ctx, rs, rx)
			return nil
		}
		// A managed host with no unexpired managed lease reports nothing,
		// as a laptop's agent with no lease does not start.
		var before, after int
		if open {
			// After the renewal, so a relaxation the fresh lease gained or
			// lost is applied in the same tick, and before the report, so its
			// lines go in it.
			rx.step(now, p.rec, rs.view.RunningScopes())
			rx.routes.step(now, p.rec)
			before = rs.r.Stats().Sent
			rs.r.Tick(ctx, now)
			rs.scannedOnce.Do(func() { close(rs.scanned) })
			after = rs.r.Stats().Sent
		}
		if live || after > before {
			lastActive = now
		}
		if open && (live || managed) && now.Sub(lastHeartbeat) >= hb {
			lastHeartbeat = now
			accepted, refused, reason := c.beat(ctx, rs.r)
			if accepted {
				beatRefused = false
			}
			if refused && managed {
				// The managed lease route says why, and whether it is for good:
				// it is asked at once rather than at the next half-life. Only
				// the first refusal in a row does so: a deployment that goes on
				// refusing would otherwise be asked for a lease, and the log
				// given a line, at each heartbeat whatever the back-off.
				if !beatRefused {
					beatRefused = true
					logf("the deployment refused a heartbeat: %s; asking it for a lease", reason)
					ml.askNow()
				}
			} else if refused {
				again, unread := c.reenrolled(p.rec)
				if again {
					// brig login enrolled the host again and the deployment
					// renewed its key: the refusal is of the key this agent
					// started with, not of the host. It exits without the stop
					// marker, so the next run starts an agent with the new key,
					// which goes on with this deployment's relaxations.
					logf("the host was enrolled again since this agent started; exiting")
					c.releaseMoved(rs, rx)
					return nil
				}
				if unread != nil {
					// Whether the host was enrolled again is not known, so
					// the refusal may be of a key a login replaced. The marker
					// would then keep the host silent until the next login;
					// without it, the next run starts an agent that asks again.
					logf("the deployment refused this host: %s; the host record could not be read from brig's secret store (%s), so the agent exits without the stop marker",
						reason, cleanReason(unread))
					c.releaseAndSend(ctx, rs, rx)
					return nil
				}
				c.markStopped(stateDir, reason, logf)
				c.releaseAndSend(ctx, rs, rx)
				return nil
			}
		}
		// A revert still asked again inside its bound keeps the agent: it is
		// the only one that knows to put that sandbox's base back. A managed
		// host's agent runs under systemd and never ends for being idle.
		if !managed && !live && now.Sub(lastActive) >= idle && !rx.pending(now) && !rx.routes.pending(now) {
			logf("no sandbox live and nothing unsent for %s; exiting", idle)
			return nil
		}
		if !c.waitTick(ctx, t, stateDir) {
			if ctx.Err() != nil {
				// A signal: systemd stops a managed host's agent with SIGTERM,
				// and a laptop's can be sent one too. The sandboxes are the
				// host's, not the agent's: they are left running as they are,
				// but for what a relaxation gave one that passed to another
				// deployment. ctx is over by now, so releaseMoved takes none.
				logf("asked to stop; exiting and leaving the sandboxes running")
				c.releaseMoved(rs, rx)
				return nil
			}
			logf("a stop marker was written; exiting")
			reason, _ := hostlease.ReadStopMarker(stateDir, c.Deployment)
			c.releaseOnStop(ctx, reason, rs, rx)
			return stopMarkerError(reason)
		}
	}
}

// finalSendBudget bounds the one report an exiting agent sends after
// release, so a deployment that does not answer cannot hold the exit. With
// releaseBudget it stays under the five seconds brig logout waits for the
// agent's lock; past that, logout prints that the agent is still stopping.
// A variable so the tests can shorten it.
var finalSendBudget = 2 * time.Second

// releaseAndSend takes the relaxations this agent put in force off the
// sandboxes and ends the routes a relaxation let them start with, then sends
// the reverted lines it wrote. The loop's only send is the report of each
// tick, and an agent that exits sends nothing more: after brig logout the host
// record is gone, so no later agent would send them either, and the deployment
// would show the sandboxes relaxed until not_after. The send is best effort;
// what it could not send stays in the journal for the next agent.
func (c Config) releaseAndSend(ctx context.Context, rs *reporterState, rx *relaxer) {
	now := c.Now()
	// Beside the reverts, under the one budget.
	budget := time.NewTimer(releaseBudget)
	defer budget.Stop()
	wait := rx.routes.release(now)
	reverted := rx.release(now)
	wait(budget.C)
	if reverted == 0 {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, finalSendBudget)
	defer cancel()
	rs.r.Tick(sctx, c.Now())
}

// releaseOnStop is releaseAndSend for an agent that saw the stop marker,
// except for a marker written only to restart it (see hostlease.RestartOnly).
// A restart would otherwise revert every relaxation still granted and send
// reverted lines for them, and the next agent would swap them back in. That
// agent's first step reconciles instead: it reverts a sandbox its lease holds
// no relaxation for, and swaps in the one it holds. See releaseMoved for what
// ends here.
func (c Config) releaseOnStop(ctx context.Context, reason string, rs *reporterState, rx *relaxer) {
	if hostlease.RestartOnly(reason) {
		c.releaseMoved(rs, rx)
		return
	}
	c.releaseAndSend(ctx, rs, rx)
}

// releaseMoved ends the routes and the relaxed egress of the sandboxes that
// passed to another deployment, and leaves those of this deployment's, for an
// agent that exits with another one to follow it: see routeEnder.keepOurs. The
// view is read again, or a sandbox that passed since the last tick would be
// taken for this deployment's. The next agent sends the reverted lines, which
// stay in the journal.
//
// It takes no context, as the one of an agent stopped by a signal is over
// already and would end the release before it began. releaseBudget bounds the
// wait for the ends and the reverts instead. It does not cover the refresh,
// which is the same listing of the runtime that each tick makes and has no
// bound of its own.
func (c Config) releaseMoved(rs *reporterState, rx *relaxer) {
	rs.view.refresh()
	rx.routes.keepOurs()
	rx.keepOurs(rs.view.RunningScopes())
	now := c.Now()
	// Beside the reverts, under the one budget, as in releaseAndSend.
	budget := time.NewTimer(releaseBudget)
	defer budget.Stop()
	wait := rx.routes.release(now)
	rx.release(now)
	wait(budget.C)
}

// stopCheck is how often the agent looks for the stop marker between ticks.
// brig login waits a few seconds for a running agent to see the marker before
// it clears it; checked only each tick, an agent still running with the key
// the login replaced outlived the login about half the time.
const stopCheck = time.Second

// waitTick waits for the next tick, or for a change of a terminal, looking for
// the stop marker meanwhile. It reports false when the marker was written or ctx
// ended.
func (c Config) waitTick(ctx context.Context, t *time.Ticker, stateDir string) bool {
	check := time.NewTicker(min(stopCheck, c.ReportInterval))
	defer check.Stop()
	var changed <-chan struct{}
	if c.terminals != nil {
		changed = c.terminals.wake
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case <-changed:
			return true
		case <-t.C:
			return true
		case <-check.C:
			if _, stopped := hostlease.ReadStopMarker(stateDir, c.Deployment); stopped {
				return false
			}
		}
	}
}

// beat sends a signed empty events batch. A deployment that refuses the key or
// the signature, or says reporting is not granted, answers 401 or 403; the
// laptop's agent treats that as a refusal and stops, and a managed host's asks
// for a lease. Any other error is transient, neither accepted nor refused, and
// the next heartbeat tries again.
func (c Config) beat(ctx context.Context, r *controlroom.Reporter) (accepted, refused bool, reason string) {
	_, err := r.Client.IngestEvents(ctx, nil)
	var se *controlroom.StatusError
	if errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden) {
		return false, true, se.Error()
	}
	return err == nil, false, ""
}

// errReenrolled ends brig host serve when the stored record holds another host
// key than the agent's. It does not match ErrNoRestart: the agent systemd
// starts next serves the new record.
var errReenrolled = errors.New("the host was enrolled again since this agent started")

// reenrolled reports whether the host record now holds another host key than
// rec, the record this agent started with: brig login, or brig host enroll for
// a managed host, enrolled the host again.
// A store that failed to answer is returned as unread: then it is not known.
// A record that is gone or damaged was not enrolled again.
func (c Config) reenrolled(rec hostlease.HostRecord) (again bool, unread error) {
	now, err := hostlease.LoadRecord(context.Background(), c.OpenStore, c.Deployment)
	if unanswered(err, c.serve) {
		return false, err
	}
	return err == nil && now.HostKey != rec.HostKey, nil
}

// markStopped writes the stop marker so no run starts an agent for this
// deployment until brig login removes it.
func (c Config) markStopped(stateDir, reason string, logf func(string, ...any)) {
	logf("the deployment refused this host: %s", reason)
	if err := hostlease.WriteStopMarker(stateDir, c.Deployment, reason, c.Now()); err != nil {
		logf("could not write the stop marker: %v", err)
	}
}

// markRevoked keeps the revoked marker after a renewal was answered
// host_revoked, as a run does, so the gate, brig host status and the next run
// know without asking again.
func (c Config) markRevoked(deployment string, logf func(string, ...any)) {
	logf("the deployment revoked this host's enrollment; exiting")
	if err := hostlease.KeepRevoked(context.Background(), c.OpenStore, deployment, c.Now()); err != nil {
		logf("could not keep the revoked marker: %s", cleanReason(err))
	}
}

// runtimeName is the runtime the sandboxes are reported under: the kind of rt,
// the runtime the agent lists and stops them with, which is the one brig ls
// drives. With no runtime, or one that names no kind, it is hull, the one
// runtime brig drives on every platform.
func runtimeName(rt sandboxRuntime) string {
	if k, ok := rt.(interface{ Kind() string }); ok {
		if kind := k.Kind(); kind != "" {
			return kind
		}
	}
	return "hull"
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// openLog opens the agent log for append, 0600, and returns a line writer and a
// close. A log that cannot be opened falls back to discarding, so a reporting
// failure never becomes a run failure. Each message is cleaned as server text
// is before it is printed: the deployment's error messages and refusal
// reasons reach this log, and a control character or a line break in one
// could forge a line of it or rewrite a terminal that shows it.
func openLog(path string) (func(string, ...any), func()) {
	dir, name := filepath.Split(path)
	f, err := hoststmt.OpenAppend(dir, name)
	if err != nil {
		return func(string, ...any) {}, func() {}
	}
	l := log.New(f, "", log.LstdFlags|log.LUTC)
	return func(format string, a ...any) {
		l.Print(nofireauth.CleanMessage(fmt.Sprintf(format, a...)))
	}, func() { f.Close() }
}

// logWriter adapts the agent log to the io.Writer the reporter's logger wants.
func logWriter(logf func(string, ...any)) io.Writer { return writerFunc(logf) }

type writerFunc func(string, ...any)

func (w writerFunc) Write(p []byte) (int, error) {
	w("%s", string(trimNewline(p)))
	return len(p), nil
}

func trimNewline(p []byte) []byte {
	for len(p) > 0 && (p[len(p)-1] == '\n' || p[len(p)-1] == '\r') {
		p = p[:len(p)-1]
	}
	return p
}

// Baseline records where this host's logs end now, for a deployment whose
// agent has never reported from this host. A run calls it before it starts
// the agent: the agent's first scan can come after the run wrote its journal
// line, and an agent with no State file skips what it finds as history. It
// does nothing when the State file exists.
func Baseline(deployment string) error {
	return Config{Deployment: deployment}.baseline()
}

func (c Config) baseline() error {
	c = c.resolved()
	stateDir, err := c.StateDir()
	if err != nil {
		return err
	}
	gatewayDir, err := c.GatewayDir()
	if err != nil {
		return err
	}
	files := hostlease.ReportFilesFor(stateDir, c.Deployment)
	if err := os.MkdirAll(filepath.Dir(files.State), 0o700); err != nil {
		return err
	}
	r := &controlroom.Reporter{Sources: controlroom.HostSources(stateDir, gatewayDir), State: files.State,
		Log: log.New(io.Discard, "", 0)}
	return r.Baseline()
}
