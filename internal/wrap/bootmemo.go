package wrap

import (
	"sync"
	"time"

	"github.com/brig-sh/brig/internal/verify"
)

// A process that starts many sandboxes ran cosign and read the registry for
// the same boot bundle on every start, 0.35 to 0.4 seconds each time. This
// file remembers a check that verified, in the memory of the process and
// nowhere else, so a one-shot brig run has nothing to find here.
//
// What is remembered is the registry's half of the check: the signature on the
// bundle's manifest, and the digests the manifest lists. The files on disk are
// hashed on every start. See checkBootDigests.

// bootCheckWindow is how long a check that verified stands in for a new one. A
// tag that moves, or a signature that is withdrawn, is noticed at most this
// late. docs/security.md states it.
const bootCheckWindow = 5 * time.Minute

// bootCheckNow is the clock the window is measured with, as a variable so a
// test can move it.
var bootCheckNow = time.Now

// bootCheckKey is everything a check's answer depends on. A start that differs
// in any of it makes a check of its own.
type bootCheckKey struct {
	ref string
	// digest is the one whose signature verified. Empty in a question about
	// the reference, before the digest is known.
	digest string
	mode   verify.Mode
	policy verify.Policy
}

// bootCheck is one check of a boot bundle: what cosign said of its signature
// and, when that verified, what the registry manifest lists.
type bootCheck struct {
	res      verify.Result
	files    verify.BootDigests
	filesErr error
	// at is when the check began. The tag was resolved after that, so the
	// window counted from here never runs longer than from the answer.
	at time.Time
}

// checkBootBundle makes a whole check, with cosign and the registry. Either
// can take seconds.
func checkBootBundle(policy verify.Policy, ref string) bootCheck {
	check := bootCheck{at: bootCheckNow()}
	check.res = checkDigest(policy, ref, "")
	// It leads back to the run that asked, which a remembered check outlives.
	check.res.Policy.Waiting = nil
	if check.res.Outcome == verify.Verified {
		check.files, check.filesErr = registryDigests(ref, check.res.Digest)
	}
	return check
}

// holds reports whether the check may be remembered: a signature that
// verified, with the digests of the manifest it covers. Every other outcome is
// a question to ask again.
func (b bootCheck) holds() bool {
	return b.res.Outcome == verify.Verified && !b.res.TimedOut && b.res.Digest != "" && b.filesErr == nil
}

// current reports whether the check is still inside the window. Read from the
// wall clock as well as the monotonic one: the monotonic clock can stand still
// while the machine sleeps, and the wall clock can be set back.
func (b bootCheck) current(now time.Time) bool {
	inside := func(age time.Duration) bool { return age >= 0 && age < bootCheckWindow }
	return inside(now.Sub(b.at)) && inside(now.Round(0).Sub(b.at.Round(0)))
}

// bootFlight is a check under way. check is set before done is closed.
type bootFlight struct {
	done  chan struct{}
	check bootCheck
}

// bootMemo holds the checks that verified and the ones under way.
type bootMemo struct {
	mu      sync.Mutex
	entries map[bootCheckKey]bootCheck
	// latest is the digest the last check of a key without one verified.
	latest  map[bootCheckKey]string
	flights map[bootCheckKey]*bootFlight
}

// bootChecks are the checks of this process.
var bootChecks = newBootMemo()

func newBootMemo() *bootMemo {
	return &bootMemo{entries: map[bootCheckKey]bootCheck{}, latest: map[bootCheckKey]string{},
		flights: map[bootCheckKey]*bootFlight{}}
}

// check answers key, which names no digest. It returns a remembered check, or
// the result of one that is under way, or runs run, in that order. With fresh
// it passes over what is remembered. remembered says the answer came from
// before this call.
//
// Starts that miss at the same moment share one run, and each gets its result
// whatever it is. Only one that holds stays for the next start.
func (m *bootMemo) check(key bootCheckKey, fresh bool, run func() bootCheck) (check bootCheck, remembered bool) {
	m.mu.Lock()
	if !fresh {
		if check, ok := m.find(key); ok {
			m.mu.Unlock()
			return check, true
		}
	}
	if flight, ok := m.flights[key]; ok {
		m.mu.Unlock()
		<-flight.done
		return flight.check, false
	}
	// Failed until run has answered: the zero Outcome is Verified, and a run
	// that panics must not hand that to the starts waiting for it.
	flight := &bootFlight{done: make(chan struct{}), check: bootCheck{
		res: verify.Result{Policy: key.policy, Image: key.ref, Outcome: verify.Failed, Detail: "the check did not finish"}}}
	m.flights[key] = flight
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.flights, key)
		if flight.check.holds() {
			m.keep(key, flight.check)
		}
		m.mu.Unlock()
		close(flight.done)
	}()
	flight.check = run()
	return flight.check, false
}

// lookup returns the remembered check of key, digest included.
func (m *bootMemo) lookup(key bootCheckKey) (bootCheck, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.find(key)
}

// drop forgets the check of key, digest included.
func (m *bootMemo) drop(key bootCheckKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
}

// find is lookup, and for a key with no digest the last one that verified. The
// caller holds mu.
func (m *bootMemo) find(key bootCheckKey) (bootCheck, bool) {
	if key.digest == "" {
		key.digest = m.latest[key]
	}
	check, ok := m.entries[key]
	if ok && !check.current(bootCheckNow()) {
		delete(m.entries, key)
		return bootCheck{}, false
	}
	return check, ok
}

// keep stores check under key and the digest it verified, in place of the
// digest an earlier check of the same key found. The caller holds mu.
func (m *bootMemo) keep(key bootCheckKey, check bootCheck) {
	older := key
	older.digest = m.latest[key]
	delete(m.entries, older)
	m.latest[key] = check.res.Digest
	key.digest = check.res.Digest
	m.entries[key] = check
}
