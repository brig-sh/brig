// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/termscreen"
)

// ErrNoRestart matches an end of brig host serve that a restart cannot fix:
// the host was revoked or is no managed host any more, its record is missing,
// damaged or a laptop's, a stop marker stands, or the runtime is not one a
// managed host serves. The command exits 78,
// EX_CONFIG, for it, so that systemd's RestartPreventExitStatus=78 stops
// restarting it. Any other error exits 1, and systemd restarts the agent.
var ErrNoRestart = errors.New("a restart cannot fix this")

// noRestart is an error that matches ErrNoRestart and the error it wraps.
type noRestart struct{ err error }

func (e noRestart) Error() string { return e.err.Error() }
func (e noRestart) Unwrap() error { return e.err }
func (e noRestart) Is(target error) bool {
	return target == ErrNoRestart
}

// gateError is the error of a gate that did not open.
func gateError(reason string, transient bool) error {
	err := errors.New(reason)
	if transient {
		return err
	}
	return noRestart{err}
}

// stopMarkerError is the error of an agent that saw the stop marker. A marker
// written only to restart the agent asks for the restart; any other stands
// until the host enrolls again, so a restart would only find it again.
func stopMarkerError(reason string) error {
	if hostlease.RestartOnly(reason) {
		return errors.New("a restart was asked for")
	}
	return noRestart{errors.New("a stop marker stands for this deployment: " + nofireauth.CleanLine(reason))}
}

// Serve is brig host serve <deployment>: the agent of a managed host, run in
// the foreground under systemd. It takes the lock brig host report takes, so
// the two never run together for one deployment. It runs until SIGTERM or
// SIGINT, when it returns nil and leaves every sandbox running, or until it
// cannot go on, when its error says why.
func Serve(out io.Writer, deployment string) error {
	return serveConfig(deployment).serveUntilSignal(out)
}

// serveConfig is the config of brig host serve, which alone opens terminal
// connections.
func serveConfig(deployment string) Config {
	return Config{Deployment: deployment, newScreen: func(cols, rows uint16) screen { return termscreen.New(cols, rows) }}
}

func (c Config) serveUntilSignal(out io.Writer) error {
	c.serve, c.out = true, out
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return c.run(ctx)
}

// teeLog writes each line to the agent log and to out, the journal under
// systemd, cleaned as the log's lines are.
func teeLog(logf func(string, ...any), out io.Writer) func(string, ...any) {
	return func(format string, a ...any) {
		logf(format, a...)
		fmt.Fprintln(out, nofireauth.CleanMessage(fmt.Sprintf(format, a...)))
	}
}

// managedLeaser builds the managed lease keeper from the config.
func (c Config) managedLeaser(leases *hostlease.LeaseStore, logf func(string, ...any)) *managedLeaser {
	deps := c.LeaseDeps
	if deps.Now == nil {
		deps.Now = c.Now
	}
	return &managedLeaser{leases: leases, deps: deps, logf: logf}
}

// managedLeaser keeps a managed host's lease fresh with the host key, which
// needs no person signed in. It renews at half the lease's lifetime whether
// or not a sandbox is live: a managed host is a server that is meant to be
// ready, and its lease is its permission to run anything. A failed request is
// asked again on the renewal back-off, which a create's request shares. The
// gate is open while it holds an unexpired lease that grants report, contain
// and manage. A newer lease that grants less replaces the one held and closes
// the gate: the deployment took a capability away, and the older lease no
// longer says what it allows.
type managedLeaser struct {
	leases *hostlease.LeaseStore
	deps   hostlease.Deps
	logf   func(string, ...any)

	// mu guards what step reads and writes: a create asks for the held
	// lease, and for a new one, from the command loop's goroutines. No
	// request is made under it: a kill, the poll loop and a create ask
	// whether the gate is open, and would each wait behind a slow one. An
	// answer is applied whole under it, so none reads a lease half replaced.
	mu     sync.Mutex
	loaded bool
	have   bool
	kept   hostlease.ManagedLease
	// receivedAt is the host's clock when kept was taken from an answer, or
	// zero for a lease an earlier agent kept, which does not say when it came.
	receivedAt time.Time
	backoff    time.Duration
	nextTry    time.Time
	// answers counts the leases keep was given, so that step can tell that a
	// create's request was answered while its own was out.
	answers int
	// ended is set once step or fetchNow met a refusal that ends the agent,
	// and step ends the agent if a lease is granted after it. No lease is
	// held or taken after it: the commands in flight are waited for, and one
	// of them must not find the gate open, nor open it again with an answer
	// the deployment gave before the refusal.
	ended bool
	// onRefused, when set, is called once a refusal that ends the agent has
	// closed the gate, with mu free. It is set before the leaser is used.
	onRefused func()
	// now is set from asked: the next step asks whatever the lease's age. It
	// stands until a request succeeds, so one that fails is asked again on the
	// back-off rather than at the lease's half life.
	now bool
	// asked is set by askNow, which the command loop calls from its own
	// goroutine when a poll is refused for want of a grant; step reads it.
	asked atomic.Bool
	// failing is why the last request failed, or "" once one succeeded, and
	// logged is the state last written to the log. A server that is down for
	// an hour is one line, not one each retry.
	failing string
	logged  string
}

// grantsAll reports whether l grants everything a managed host's gate needs.
func grantsAll(l hostlease.ManagedLease) bool {
	return l.Grants(hostlease.CapabilityReport) && l.Grants(hostlease.CapabilityContain) &&
		l.Grants(hostlease.CapabilityManage)
}

// halfLife is when the held lease is renewed: midway between its receipt and
// its expiry, both read on the host's clock. It does not count from the
// server's IssuedAt: with the host's clock ahead by more than half the
// lifetime, each fresh lease was already past its half life, and the agent
// asked for another on every tick. Nor does it add half the lifetime to the
// receipt: with that same clock the lease expires here first, and the gate was
// closed while the renewal was out. A lease loaded from disk has no time of
// receipt, so IssuedAt stands in until the next fetch.
func (m *managedLeaser) halfLife() time.Time {
	from := m.receivedAt
	if from.IsZero() {
		from = m.kept.IssuedAt
	}
	return from.Add(m.kept.ExpiresAt.Sub(from) / 2)
}

// usable reports whether the gate is open at now, for reports and commands
// alike. It is safe to call from any goroutine.
func (m *managedLeaser) usable(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usableLocked(now)
}

// usableLocked is usable with m.mu held.
func (m *managedLeaser) usableLocked(now time.Time) bool {
	return m.held(now) && grantsAll(m.kept)
}

// held reports whether an unexpired lease is held, whatever it grants. The
// caller holds m.mu.
func (m *managedLeaser) held(now time.Time) bool {
	return m.have && !m.kept.Expired(now)
}

// hold replaces the lease held with l. The caller holds m.mu.
func (m *managedLeaser) hold(l hostlease.ManagedLease) {
	m.kept, m.have = l, true
}

// refused closes the gate for good after a refusal that ends the agent, and
// tells onRefused. The agent waits for the commands in flight before it ends,
// and a create among them must not boot, nor hand its guest secrets, under the
// lease from before the refusal: no agent would be left to take a kill for its
// sandbox. The gate alone does not stop one that has begun its start. The
// caller does not hold m.mu.
func (m *managedLeaser) refused() {
	m.mu.Lock()
	m.kept, m.have, m.ended = hostlease.ManagedLease{}, false, true
	m.mu.Unlock()
	if m.onRefused != nil {
		m.onRefused()
	}
}

// drop closes the gate and deletes the kept lease, after a refusal that ends
// the agent: a command still queued then must not run under a lease from
// before the refusal, and neither must the next agent. The caller holds m.mu.
func (m *managedLeaser) drop(deployment string) {
	m.have = false
	if err := m.leases.ForgetManaged(deployment); err != nil {
		m.logf("could not delete the kept managed lease: %v", err)
	}
}

// current returns the lease held now, and false when none is held. It is
// safe to call from any goroutine.
func (m *managedLeaser) current() (hostlease.ManagedLease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.kept, m.have
}

// keep makes l the lease held, in memory and on disk, whatever it grants: one
// that grants less closes the gate, as the older lease no longer says what
// the deployment allows. It returns the lease held afterwards. A renewal and
// a create's request can be out at once, and the answer issued later is the
// deployment's current word: an answer issued earlier that arrives last is
// not kept, and the lease held stays. Of two issued in the same second, the
// one that grants less is kept. A held lease that has expired allows nothing,
// so any unexpired lease replaces it: after the deployment's clock stepped
// back, every lease it signs is issued earlier, and an order that still held
// would drop each one until a restart. A lease that is not kept leaves the
// back-off as it was, since the lease held is no fresher for it. Once a refusal
// ended the agent, no lease is kept, and the one returned is empty. The caller
// holds m.mu.
func (m *managedLeaser) keep(now time.Time, deployment string, l hostlease.ManagedLease) hostlease.ManagedLease {
	if m.ended {
		return hostlease.ManagedLease{}
	}
	// A request succeeded, so one an askNow wanted is done.
	m.now, m.failing = false, ""
	m.answers++
	if m.held(now) && (l.IssuedAt.Before(m.kept.IssuedAt) ||
		l.IssuedAt.Equal(m.kept.IssuedAt) && grantsAll(l) && !grantsAll(m.kept)) {
		m.note(now)
		return m.kept
	}
	m.backoff, m.nextTry = 0, time.Time{}
	// Half life counts from here, on the host's clock: see halfLife. Round
	// strips the monotonic reading, which stands still while the host sleeps:
	// compared by it, a renewal that came due in a suspend waited until the
	// lease expired by the wall clock.
	m.kept, m.have, m.receivedAt = l, true, m.deps.Now().Round(0)
	if err := m.leases.AcceptManaged(deployment, l); err != nil {
		m.logf("could not keep the managed lease: %v", err)
	}
	m.note(now)
	return l
}

// errGrantedAfterRefusal ends brig host serve when the deployment granted a
// lease after a refusal that closed this agent's gate for good. It does not
// match ErrNoRestart: the agent systemd starts next takes the lease.
var errGrantedAfterRefusal = errors.New("the deployment granted a lease after it refused this host")

// endsAgent reports whether a refused lease request must end the agent: the
// deployment revoked or contained the host, turned its key off, or no longer
// leases it as a managed host.
func endsAgent(err error) bool {
	return errors.Is(err, hostlease.ErrRevoked) || errors.Is(err, hostlease.ErrContained) ||
		errors.Is(err, hostlease.ErrKeyOff) || errors.Is(err, hostlease.ErrNotManagedHost)
}

// errLeaseGrantsLess is fetchNow's error for a lease it was given that does
// not grant what the gate needs. That is the deployment's answer, while any
// other error of fetchNow is a request that got none a create can use.
var errLeaseGrantsLess = errors.New("the lease held does not grant report, contain and manage")

// fetchNow asks the deployment for a lease at once, whatever the age of the
// one held, unless the back-off after a request that failed, or that brought
// step only an older lease, says to wait: an unanswered create is delivered
// again every few seconds, and a lease route that fails must not get a request
// for each. It then fails at once, and a
// request of its own that fails sets the back-off too. It keeps any that is
// unexpired, as step does, and returns it when it grants what the gate needs.
// One that grants less is kept, which closes the gate, and is
// errLeaseGrantsLess to the caller. A create calls fetchNow once when the
// lease held does not let it boot under the policy it names: the deployment
// may have granted that since. A refusal that must end the agent closes the
// gate here, in memory and on disk, and marks the leaser ended, so no create
// boots under the lease from before it. It also makes the next step ask at
// once, so the main loop meets the refusal and ends the agent; if that request
// is granted instead, step ends the agent for a fresh one. It is safe to call
// from any goroutine.
func (m *managedLeaser) fetchNow(ctx context.Context, now time.Time, rec hostlease.HostRecord) (hostlease.ManagedLease, error) {
	m.mu.Lock()
	wait, next := now.Before(m.nextTry), m.nextTry
	m.mu.Unlock()
	if wait {
		return hostlease.ManagedLease{}, fmt.Errorf("the last lease request brought no new lease, and the agent does not ask again before %s", next.UTC().Format(time.RFC3339))
	}
	l, err := hostlease.FetchManagedLease(ctx, m.deps, rec)
	if err == nil && l.Expired(now) {
		err = errors.New("the lease has already expired")
	}
	if err != nil {
		if endsAgent(err) {
			// A create met the refusal before the main loop did. The gate
			// closes now, in memory and on disk, as step closes it. The main
			// loop then meets the refusal and ends the agent.
			m.refused()
			if ferr := m.leases.ForgetManaged(rec.Deployment); ferr != nil {
				m.logf("could not delete the kept managed lease: %v", ferr)
			}
			m.askNow()
		} else if ctx.Err() == nil {
			// One that a kill or the agent's stop cut off did not fail.
			m.mu.Lock()
			m.backOff(now)
			m.mu.Unlock()
		}
		return hostlease.ManagedLease{}, err
	}
	m.mu.Lock()
	held, ended := m.keep(now, rec.Deployment, l), m.ended
	m.mu.Unlock()
	if ended {
		return hostlease.ManagedLease{}, errors.New("the deployment has since refused this host, so the lease was not kept")
	}
	m.logf("took a new managed lease until %s", l.ExpiresAt.UTC().Format(time.RFC3339))
	if !grantsAll(held) || held.Expired(now) {
		return hostlease.ManagedLease{}, errLeaseGrantsLess
	}
	return held, nil
}

// backOff sets when a lease may be asked for again after a request at now
// failed, or brought step a lease that was not kept: renewRetryMin later, and
// twice as long after each such request in a row, never more than
// renewRetryMax. A second request that was out when the first one failed is
// the same failure and does not double it. The caller holds m.mu.
func (m *managedLeaser) backOff(now time.Time) {
	if now.Before(m.nextTry) {
		return
	}
	if m.backoff == 0 {
		m.backoff = renewRetryMin
	} else {
		m.backoff = min(2*m.backoff, renewRetryMax)
	}
	m.nextTry = now.Add(m.backoff)
}

// askNow makes the next step ask for a lease, as after the first refused
// heartbeat in a row or the first command poll in a row refused for want of a
// grant. It is safe to call from any goroutine.
func (m *managedLeaser) askNow() { m.asked.Store(true) }

// due reports whether step must ask for a lease now, and how many leases keep
// had been given by then. It takes up what askNow asked for, and the lease an
// earlier agent kept.
func (m *managedLeaser) due(now time.Time, rec hostlease.HostRecord) (due bool, answers int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.asked.Swap(false) {
		m.now, m.nextTry = true, time.Time{}
	}
	if !m.loaded {
		// A lease kept by an earlier agent serves a restart while it is
		// unexpired, so a restart during an outage does not close the gate.
		// One that does not open the gate is not worth waiting on: a restart
		// asks at once.
		m.loaded = true
		if l, err := m.leases.VerifiedManaged(rec, now); err == nil && grantsAll(l) {
			m.hold(l)
		}
	}
	due = !m.held(now) || m.now || !now.Before(m.halfLife())
	if !due || now.Before(m.nextTry) {
		m.note(now)
		return false, m.answers
	}
	return true, m.answers
}

// step asks for a lease when no unexpired one is held, or half the held one's
// lifetime has passed, unless the back-off says to wait. It returns an error
// only when the agent must stop: one that matches hostlease.ErrRevoked when
// the deployment revoked the host, which the caller marks on the record. The
// main loop alone calls it, so there is one renewal at a time.
func (m *managedLeaser) step(ctx context.Context, now time.Time, rec hostlease.HostRecord) error {
	due, answers := m.due(now, rec)
	if !due {
		return nil
	}
	l, err := hostlease.FetchManagedLease(ctx, m.deps, rec)
	if err == nil && l.Expired(now) {
		err = errors.New("the lease has already expired")
	}
	if err != nil && ctx.Err() != nil {
		// The agent is stopping, and that ended the request: it says nothing
		// of the gate, and a line that says the gate closed would mislead.
		return nil
	}
	if endsAgent(err) {
		m.refused()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case err == nil && m.ended:
		// A create's request met a refusal that ends the agent, and this one
		// was granted: an administrator released the host, or turned its key
		// back on, before the main loop asked. This agent takes no lease after
		// such a refusal, so it ends for one that starts afresh, rather than
		// run on with its gate closed for good.
		m.logf("%s; exiting", errGrantedAfterRefusal)
		return errGrantedAfterRefusal
	case err == nil:
		alone := m.answers == answers
		held := m.keep(now, rec.Deployment, l)
		if alone && !bytes.Equal(held.Statement, l.Statement) {
			// The lease held stays, and when it is past its half life the next
			// tick would ask again, and each one after it, until that lease
			// expires. When a create's
			// request brought the lease held meanwhile, it is a new one, and a
			// back-off would only hold up the next create that needs another.
			m.backOff(now)
		}
		if bytes.Equal(held.Statement, l.Statement) {
			m.logf("renewed the managed lease until %s", held.ExpiresAt.UTC().Format(time.RFC3339))
		} else {
			m.logf("kept the managed lease held, until %s: the one granted is not newer", held.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return nil
	case errors.Is(err, hostlease.ErrRevoked):
		// The kept lease names the connector and the machine, not the
		// enrollment, so it would still verify once the host is restored and
		// enrolled again, or after a restart if the record could not be
		// marked. It goes, so that the next agent asks before it reports.
		m.drop(rec.Deployment)
		return noRestart{fmt.Errorf("the deployment revoked this host: %w", err)}
	case errors.Is(err, hostlease.ErrContained), errors.Is(err, hostlease.ErrKeyOff):
		// An administrator can release a contained host, and a 403 with the
		// reason key_off says that the host is not revoked, so the record is
		// not marked; a restart that asks again before anything changed
		// would be refused the same way. The kept lease goes, so
		// that the restart does ask, and does not report under a lease from
		// before the refusal.
		m.drop(rec.Deployment)
		m.logf("the deployment refused this host: %s; exiting", cleanReason(err))
		return noRestart{fmt.Errorf("the deployment refused this host: %w", err)}
	case errors.Is(err, hostlease.ErrNotManagedHost):
		// The kept lease goes for the same reason as above: a host the
		// deployment no longer leases must not report under an old lease
		// after a reboot.
		m.drop(rec.Deployment)
		m.logf("%s; exiting", cleanReason(err))
		return noRestart{err}
	}
	if m.answers != answers {
		// A create's request was answered with a lease while this one failed.
		// The failure says nothing of the lease held now, and a back-off or a
		// log line for it would stand until that lease's half-life.
		m.note(now)
		return nil
	}
	// Anything else, host_not_leasable included, an administrator or time
	// can fix; the agent keeps asking.
	m.backOff(now)
	m.failing = cleanReason(err)
	m.note(now)
	return nil
}

// note logs the state of the gate when it changed since the last line.
func (m *managedLeaser) note(now time.Time) {
	closed := "no unexpired managed lease"
	if m.held(now) {
		closed = "the managed lease does not grant report, contain and manage"
	}
	var state string
	switch {
	case m.usableLocked(now) && m.failing == "":
		state = "the gate is open: the managed lease grants report, contain and manage"
	case m.usableLocked(now):
		state = fmt.Sprintf("the managed lease could not be renewed: %s; it holds until %s, and the agent asks again on a back-off of up to %s",
			m.failing, m.kept.ExpiresAt.UTC().Format(time.RFC3339), renewRetryMax)
	case m.failing != "":
		state = fmt.Sprintf("the gate is closed: %s, and asking for one failed: %s; nothing new runs, and the agent asks again on a back-off of up to %s",
			closed, m.failing, renewRetryMax)
	default:
		state = "the gate is closed: " + closed + "; nothing new runs"
	}
	if state != m.logged {
		m.logged = state
		m.logf("%s", state)
	}
}
