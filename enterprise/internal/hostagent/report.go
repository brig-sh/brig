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
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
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
// of the real host; the tests set the seams and shorten the cadence.
type Config struct {
	Deployment string
	StateDir   func() (string, error)
	GatewayDir func() (string, error)
	OpenStore  func(ctx context.Context) (hostlease.Store, error)
	MachineID  func() (string, error)
	Getenv     func(string) string
	Now        func() time.Time
	HTTPClient *http.Client
	// BrigSandboxes lists the sandboxes brig knows now; the default reads brig's
	// boot records.
	BrigSandboxes func() map[string]bool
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
}

// containSeams are the parts of the command loop the tests replace.
type containSeams struct {
	kill   func(sandbox string) readBack
	revoke func(sandbox, issuedBy string) readBack
	boot   func(sandbox string) bootInfo
	sleep  func(ctx context.Context, d time.Duration) bool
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
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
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

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Config) dirs() (stateDir, gatewayDir string, err error) {
	sd := c.StateDir
	if sd == nil {
		sd = wrap.StateDir
	}
	stateDir, err = sd()
	if err != nil {
		return "", "", err
	}
	gd := c.GatewayDir
	if gd == nil {
		gd = c.gatewayDir
	}
	gatewayDir, err = gd()
	return stateDir, gatewayDir, err
}

// gatewayDir finds the directory brig's gateways write their logs in, the same
// way the runtime does: BRIG_GATEWAY_DIR, else the directory of
// BRIG_GATEWAY_SOCK, else ~/.brig.
func (c Config) gatewayDir() (string, error) {
	getenv := c.getenv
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

func (c Config) getenv(k string) string {
	if c.Getenv != nil {
		return c.Getenv(k)
	}
	return os.Getenv(k)
}

// run is the agent: it takes the lock, opens the log, checks the gate, and
// reports until a gate fails, a refusal stands, or nothing is left to do.
func (c Config) run(ctx context.Context) {
	stateDir, gatewayDir, err := c.dirs()
	if err != nil {
		return
	}
	unlock, ok, err := hostlease.TryLock(stateDir, c.Deployment)
	if err != nil || !ok {
		// Another agent holds the lock, or the lock could not be taken: either
		// way this one does nothing. A run started it only as a safety net.
		return
	}
	defer unlock()

	files := hostlease.ReportFilesFor(stateDir, c.Deployment)
	logf, closeLog := openLog(files.Log)
	defer closeLog()

	g := c.gate(stateDir)
	p, ok, reason := g.check()
	if !ok {
		logf("not reporting: %s", reason)
		return
	}

	rs, filter, err := c.build(stateDir, gatewayDir, files, p, logf)
	if err != nil {
		logf("could not start reporting: %v", err)
		return
	}
	rs.r.Load()
	logf("reporting this host's sandboxes to %s", c.Deployment)

	cctx, stopCommands := context.WithCancel(ctx)
	commandsDone := make(chan struct{})
	if cmd := c.commander(stateDir, p, rs, g.Leases, logf); cmd != nil {
		go func() { defer close(commandsDone); cmd.run(cctx) }()
	} else {
		close(commandsDone)
	}
	// The loop decides when the agent ends; a command in flight is let finish so
	// its journal line and result are not cut off half written.
	defer func() { stopCommands(); <-commandsDone }()
	c.loop(ctx, stateDir, g, p, rs, filter, c.renewer(g.Leases, logf), logf)
}

// commander builds the command loop, or returns nil when this host takes no
// commands: the person declined or was never asked, the kept lease does not
// grant contain, or the record holds no key to verify commands with. Nothing is
// sent to the command routes then, not even a poll.
func (c Config) commander(stateDir string, p pass, rs *reporterState, leases *hostlease.LeaseStore, logf func(string, ...any)) *commander {
	permitted := func() bool { return containPermitted(*rs.rec.Load(), leases, c.now()) }
	if !permitted() {
		return nil
	}
	pub, err := compsig.ParsePublicKey(p.rec.SigningPublicKey)
	if err != nil {
		logf("not taking containment commands: the record's signing key does not parse: %s", cleanReason(err))
		return nil
	}
	nonces := hoststmt.NewFileNonceStore(filepath.Join(stateDir, hostlease.HostDirName), c.Deployment)
	// The store forgets a nonce by the same clock Check judges expiry by: on two
	// clocks a nonce could be dropped while its command still verifies, and the
	// command would run again.
	nonces.Clock = c.now
	cmd := &commander{
		client:     rs.r.Client,
		stateDir:   stateDir,
		deployment: c.Deployment,
		pub:        pub,
		expect:     hoststmt.CommandExpect{Connector: p.rec.ConnectorID, MachineID: p.rec.MachineID},
		nonces:     nonces,
		now:        c.now,
		logf:       logf,
		permitted:  permitted,
		ready:      rs.scanned,
		sandboxes:  rs.reg.Running,
		boot:       c.contain.boot,
		kill:       c.contain.kill,
		revoke:     c.contain.revoke,
		sleep:      c.contain.sleep,
	}
	if cmd.boot == nil {
		cmd.boot = currentBoot
	}
	if cmd.kill == nil {
		cmd.kill = killer{}.kill
	}
	if cmd.revoke == nil {
		cmd.revoke = func(sandbox, issuedBy string) readBack { return revokeCredentials(hostBroker{}, sandbox, issuedBy) }
	}
	if cmd.sleep == nil {
		cmd.sleep = sleepCtx
	}
	logf("taking containment commands from %s", c.Deployment)
	return cmd
}

// renewer builds the lease renewer from the config.
func (c Config) renewer(leases *hostlease.LeaseStore, logf func(string, ...any)) *renewer {
	token := c.Token
	if token == nil {
		token = leaseToken
	}
	return &renewer{
		deployment: c.Deployment,
		leases:     leases,
		deps:       c.LeaseDeps,
		token:      func() hostlease.TokenResult { return token(c.Deployment) },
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
	}
}

// build assembles the reporter, its client with the signing hook, and the
// deployment filter the loop refreshes.
func (c Config) build(stateDir, gatewayDir string, files hostlease.ReportFiles, p pass, logf func(string, ...any)) (*reporterState, *deploymentFilter, error) {
	if err := os.MkdirAll(files.Chain, 0o700); err != nil {
		return nil, nil, err
	}
	chain, err := hoststmt.NewChain(files.Chain, p.rec.ConnectorID, p.rec.MachineID, hoststmt.NewMemorySigner(p.signKey))
	if err != nil {
		return nil, nil, err
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: requestTimeout}
	}
	client, err := controlroom.NewClient(c.Deployment, p.rec.HostKey, hc)
	if err != nil {
		return nil, nil, err
	}
	client.UseBatcher(newBatcher(chain, c.now))

	filter := &deploymentFilter{}
	var sources []controlroom.Source
	for _, src := range controlroom.HostSources(stateDir, gatewayDir) {
		sources = append(sources, filter.wrap(src, c.Deployment))
	}
	// The command journal names its deployment on each line, so it needs no
	// filter, and a refused command for a sandbox no run journal owns is still
	// heard.
	sources = append(sources, commandSource(stateDir, c.Deployment))
	reg := registry{stateDir: stateDir, deployment: c.Deployment, brigSandboxes: c.BrigSandboxes}
	r := &controlroom.Reporter{
		Client:   client,
		Dir:      stateDir, // no capture sources here; host sources name their own directories
		Registry: reg,
		Sources:  sources,
		Runtime:  runtimeName(),
		State:    files.State,
		Log:      log.New(logWriter(logf), "", 0),
		Notices:  filter.allows,
	}
	rs := &reporterState{r: r, reg: reg, scanned: make(chan struct{})}
	rs.rec.Store(&p.rec)
	return rs, filter, nil
}

// reporterState pairs the reporter with its registry, so the loop can ask
// whether a sandbox is live without rebuilding it, and holds the record of the
// last gate that passed, for the command loop to read.
type reporterState struct {
	r   *controlroom.Reporter
	reg registry
	rec atomic.Pointer[hostlease.HostRecord]
	// scanned is closed after the first report. On a host that has never
	// reported, that report starts each log at its end, so a refused command
	// journaled before it would never go out as an event; the command loop
	// waits for it.
	scanned     chan struct{}
	scannedOnce sync.Once
}

// loop reports until a gate fails, a refusal stands, or the host has been idle
// for idleStop.
func (c Config) loop(ctx context.Context, stateDir string, g gate, p pass, rs *reporterState, filter *deploymentFilter, rn *renewer, logf func(string, ...any)) {
	interval := orDefault(c.ReportInterval, reportInterval)
	hb := orDefault(c.Heartbeat, heartbeat)
	ge := orDefault(c.GateEvery, gateEvery)
	idle := orDefault(c.IdleStop, idleStop)

	t := time.NewTicker(interval)
	defer t.Stop()
	start := c.now()
	lastActive, lastHeartbeat, lastGate := start, start, start
	for {
		now := c.now()
		// The stop marker is checked every tick, not only with the full gate, so
		// brig logout, which writes it, frees the lock without waiting a minute.
		if _, stopped := hostlease.ReadStopMarker(stateDir, c.Deployment); stopped {
			logf("a stop marker was written; exiting")
			return
		}
		if now.Sub(lastGate) >= ge {
			lastGate = now
			np, ok, reason := g.check()
			if !ok {
				logf("stopping: %s", reason)
				return
			}
			p = np
			rs.rec.Store(&np.rec)
		}
		filter.refresh(journalSandboxes(stateDir, c.Deployment))
		live := len(rs.reg.Running()) > 0
		if rn.step(ctx, now, p.rec, live) {
			c.markRevoked(p.rec.Deployment, logf)
			return
		}
		before := rs.r.Stats().Sent
		rs.r.Tick(ctx, now)
		rs.scannedOnce.Do(func() { close(rs.scanned) })
		after := rs.r.Stats().Sent
		if live || after > before {
			lastActive = now
		}
		if live && now.Sub(lastHeartbeat) >= hb {
			lastHeartbeat = now
			if refused, reason := c.beat(ctx, rs.r); refused {
				c.markStopped(stateDir, reason, logf)
				return
			}
		}
		if !live && now.Sub(lastActive) >= idle {
			logf("no sandbox live and nothing unsent for %s; exiting", idle)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// beat sends a signed empty events batch. A deployment that refuses the key or
// the signature, or says reporting is not granted, answers 401 or 403; the
// agent treats that as a refusal and stops. Any other error is transient and
// the next heartbeat tries again.
func (c Config) beat(ctx context.Context, r *controlroom.Reporter) (refused bool, reason string) {
	_, err := r.Client.IngestEvents(ctx, nil)
	var se *controlroom.StatusError
	if errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden) {
		return true, se.Error()
	}
	return false, ""
}

// markStopped writes the stop marker so no run starts an agent for this
// deployment until brig login removes it.
func (c Config) markStopped(stateDir, reason string, logf func(string, ...any)) {
	logf("the deployment refused this host: %s", reason)
	if err := hostlease.WriteStopMarker(stateDir, c.Deployment, reason, c.now()); err != nil {
		logf("could not write the stop marker: %v", err)
	}
}

// markRevoked keeps the revoked marker after a renewal was answered
// host_revoked, as a run does, so the gate, brig host status and the next run
// know without asking again.
func (c Config) markRevoked(deployment string, logf func(string, ...any)) {
	logf("the deployment revoked this host's enrollment; exiting")
	open := c.OpenStore
	if open == nil {
		open = hostlease.OpenStoreContext
	}
	if err := hostlease.KeepRevoked(context.Background(), open, deployment, c.now()); err != nil {
		logf("could not keep the revoked marker: %s", cleanReason(err))
	}
}

// runtimeName is the runtime the sandboxes are reported under: the kind of
// the runtime brig ls drives on this host. The platform alone does not say: a
// Linux host that carries hull runs its sandboxes on hull, and BRIG_RUNTIME
// names either runtime anywhere. With no runtime to find, it is the platform's
// default.
func runtimeName() string {
	if rt, err := brigruntime.Detect(); err == nil {
		return rt.Kind()
	}
	if runtime.GOOS == "darwin" {
		return "hull"
	}
	return "nerdctl"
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
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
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
	stateDir, gatewayDir, err := c.dirs()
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
