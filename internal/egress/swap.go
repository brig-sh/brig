package egress

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// A swap replaces the egress policy of a running sandbox until a deadline,
// and the resolver puts the base policy back at that deadline by itself.
//
// The resolver holds the deadline and the base, so the revert needs no other
// process, no network and no lease fetch. A host that went offline, or a host
// agent that crashed after asking for the swap, still reverts. The control
// socket is only how a swap is asked for, and nothing has to answer on it for
// the revert to happen.
//
// A swap is one nft transaction: the table of the new policy, the pins the
// new policy still allows, and the heartbeat. nftables applies a transaction
// whole or not at all, so no packet meets a moment with no table, or with the
// rules of both policies.
//
// Each swap also gives the table a new connection mark, one no table of this
// resolver has carried since it started. A tracked connection
// skips the rules only while it carries the mark of the table in force (see
// Ruleset), so after a swap every connection is judged again on its next
// packet from the guest. One the new policy refuses is reset or dropped
// there. That is how a flow opened under a relaxation does not outlive it:
// the revert judges it again under the base.
//
// The kernel holds the deadline as well, for a resolver that dies during a
// relaxation. A relaxed table refuses every packet from the guest from the
// deadline on (see RelaxedRuleset), with no process alive. A host whose nft
// or kernel lacks that match refuses the swap with
// ErrNoKernelDeadline, rather than relax with no such backstop.

// Swap is a whole egress policy, in the spelling Parse takes, and the
// deadline it holds until. A second swap before the deadline replaces the
// first, deadline and all. hull's gateway takes the same JSON on its API.
type Swap struct {
	Default string    `json:"default"`
	Allow   []string  `json:"allow,omitempty"`
	Deny    []string  `json:"deny,omitempty"`
	Until   time.Time `json:"until"`
}

// Control is one request on the resolver's control socket: a swap, or a
// revert to the base policy now. The socket takes one JSON request per
// connection and answers one Reply. It is not HTTP: this package is linked
// by the Brigfile loader, which links no net/http (see
// internal/brigfile/arch_test.go).
type Control struct {
	Swap   *Swap `json:"swap,omitempty"`
	Revert bool  `json:"revert,omitempty"`
}

// Reply is the resolver's answer to a Control. An empty Error is success.
// Code names a refusal a caller can tell apart, and is empty for the rest.
type Reply struct {
	Error string `json:"error,omitempty"`
	Code  string `json:"code,omitempty"`
}

// codeNoKernelDeadline is the Code of ErrNoKernelDeadline.
const codeNoKernelDeadline = "no-kernel-deadline"

// ErrNoKernelDeadline is the refusal of a swap on a host whose nft or kernel
// cannot hold the deadline in the table: nft before 0.9.4, or Linux before
// 5.4. Without it a flow opened under the relaxation would outlive the
// deadline if the resolver died, so the base stays in force.
var ErrNoKernelDeadline = errors.New("this host's nftables cannot hold a swap's deadline in the kernel (the meta time match needs nft 0.9.4 and Linux 5.4)")

// swapWorst is the longest the resolver can take to answer a swap: a revert
// at the deadline that holds s.mu first, which is one nft run, then the
// lookup of the swap's literal hosts, the probe of the meta time match and
// the transaction that installs the table, each bounded by its own timeout.
const swapWorst = nftTimeout + upstreamTimeout + nftTimeout + nftTimeout

// controlTimeout bounds one request on the control socket, either side. It
// is above swapWorst, so a caller does not give up and report a failure
// while the swap it asked for still goes in.
const controlTimeout = swapWorst + 5*time.Second

// SwapOn asks the resolver whose control socket is sock to put sw in force.
func SwapOn(sock string, sw Swap) error { return ask(sock, Control{Swap: &sw}) }

// RevertOn asks the resolver whose control socket is sock to put its base
// policy back now.
func RevertOn(sock string) error { return ask(sock, Control{Revert: true}) }

func ask(sock string, c Control) error {
	conn, err := net.DialTimeout("unix", sock, controlTimeout)
	if err != nil {
		return fmt.Errorf("the egress resolver at %s did not answer: %w", sock, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(controlTimeout))
	if err := json.NewEncoder(conn).Encode(c); err != nil {
		return fmt.Errorf("the egress resolver at %s: %w", sock, err)
	}
	var r Reply
	if err := json.NewDecoder(io.LimitReader(conn, maxSwapBody)).Decode(&r); err != nil {
		return fmt.Errorf("the egress resolver at %s did not answer: %w", sock, err)
	}
	if r.Code == codeNoKernelDeadline {
		return fmt.Errorf("the egress resolver refused: %w: %s", ErrNoKernelDeadline, r.Error)
	}
	if r.Error != "" {
		return errors.New("the egress resolver refused: " + r.Error)
	}
	return nil
}

// swapTick is how often the resolver compares the clock with the deadline.
// The comparison reads the wall clock, so a host that slept past the
// deadline reverts on its first tick awake. A variable so a test can shorten
// it.
var swapTick = time.Second

// defaultRevertLead is how long before the kernel's deadline the resolver
// reverts. Two ticks, so the revert lands before the relaxed table starts to
// refuse, and a flow the base allows is not cut by the kernel's deadline on
// a host whose resolver runs.
const defaultRevertLead = 2 * time.Second

// MaxSwapSpan bounds how far away a swap's deadline may be. The runtime
// refuses a swap past it before it reaches either enforcer, so hull's gateway
// is held to it too; the resolver's own check is the backstop.
const MaxSwapSpan = 24 * time.Hour

// maxSwapBody bounds a request or a reply on the control socket.
const maxSwapBody = 1 << 20

// swapper swaps the policy of one sandbox's table and reverts it.
type swapper struct {
	k *tableKeeper
	r *Resolver
	n Network
	// refresh is the resolver's refresh interval, which sets the lifetime of
	// the host pins a swap carries.
	refresh time.Duration
	// path is the control socket.
	path string
	log  *log.Logger

	// mu orders the swaps, the reverts and the deadline check.
	mu sync.Mutex
	// mark is the connection mark of the table in force.
	mark uint16
	// used is every mark a table of this resolver has carried, the boot's
	// included. A tracked connection keeps the mark it was admitted under,
	// so a table that drew a mark an earlier one had would let the flows
	// that earlier table admitted skip its rules.
	used map[uint16]bool
	// random fills b with random bytes. Nil is crypto/rand. A test sets it.
	random func(b []byte)
	// until is the deadline of the swap in force, zero under the base.
	until time.Time
	// timeOK is set once the host has taken the meta time match.
	timeOK bool
	// lead is how long before the kernel's deadline the resolver reverts.
	// Zero is defaultRevertLead. A field, not a read of swapTick, so a test
	// can shorten it with no race against a watch that outlives the test.
	lead time.Duration
}

func (s *swapper) revertLead() time.Duration {
	if s.lead > 0 {
		return s.lead
	}
	return defaultRevertLead
}

// listen binds the control socket. Only its owner can connect, and the
// directory it is in is brig's own.
func (s *swapper) listen() (net.Listener, error) {
	if fi, err := os.Lstat(s.path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(s.path)
	}
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		return nil, fmt.Errorf("the control socket: %w", err)
	}
	if err := os.Chmod(s.path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("the control socket: %w", err)
	}
	return ln, nil
}

// serve answers swaps on ln, and reverts at the deadline, until ctx is done.
// One request at a time: each holds s.mu while it applies anyway.
//
// Only a closed listener or a done ctx ends it. Any other Accept error, such
// as EMFILE, can pass, and returning on it would leave every later swap and
// revert to time out until the resolver restarted. So it waits and accepts
// again, backing off as net/http's Server does.
func (s *swapper) serve(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go s.watch(ctx)
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if delay == 0 {
				delay = acceptRetryFirst
			} else {
				delay = min(2*delay, acceptRetryMax)
			}
			s.log.Printf("egress: the control socket: %v; accepting again in %s", err, delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		s.handle(ctx, conn)
	}
}

// The wait before serve accepts again after an Accept error: the first, and
// the most it doubles to.
const (
	acceptRetryFirst = 5 * time.Millisecond
	acceptRetryMax   = time.Second
)

func (s *swapper) handle(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(controlTimeout))
	var c Control
	dec := json.NewDecoder(io.LimitReader(conn, maxSwapBody))
	// A field this resolver does not know could be a rule it would drop.
	dec.DisallowUnknownFields()
	var reply Reply
	if err := dec.Decode(&c); err != nil {
		reply.Error = "the request is not readable: " + err.Error()
	} else if err := s.do(ctx, c); err != nil {
		reply.Error = err.Error()
		if errors.Is(err, ErrNoKernelDeadline) {
			reply.Code = codeNoKernelDeadline
		}
	}
	_ = json.NewEncoder(conn).Encode(reply)
}

// do carries out one request.
func (s *swapper) do(ctx context.Context, c Control) error {
	switch {
	case c.Revert && c.Swap == nil:
		s.mu.Lock()
		defer s.mu.Unlock()
		// With no swap in force the base already is. Applying it again would
		// draw a new mark and judge every connection again, and one whose
		// answer's pin has expired would be cut though the base allows it.
		if s.until.IsZero() {
			return nil
		}
		if err := s.apply(ctx, s.r.Policy, time.Time{}); err != nil {
			return err
		}
		s.log.Printf("egress: reverted to the base policy on request")
		return nil
	case c.Swap != nil && !c.Revert:
	default:
		return errors.New("a request is a swap or a revert")
	}
	sw := c.Swap
	allow := sw.Allow
	if sw.Default == "deny" {
		allow = s.allowDiverted(allow)
	}
	p, err := Parse(sw.Default, allow, sw.Deny)
	if err != nil {
		return err
	}
	if !sw.Until.After(time.Now()) {
		return fmt.Errorf("the deadline %s has passed", sw.Until.Format(time.RFC3339))
	}
	// A deadline far out would render a table that never refuses. The lease
	// layer caps a relaxation well below this; this is the backstop.
	if sw.Until.After(time.Now().Add(MaxSwapSpan)) {
		return fmt.Errorf("the deadline %s is more than %s away", sw.Until.Format(time.RFC3339), MaxSwapSpan)
	}
	// The resolver reverts revertLead before the kernel's deadline. A swap
	// that ends sooner would be reverted at once, or refuse every flow until
	// it was.
	if !KernelDeadline(sw.Until).Add(-s.revertLead()).After(time.Now()) {
		return fmt.Errorf("the deadline %s is too near to swap to", sw.Until.Format(time.RFC3339))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.apply(ctx, p, sw.Until); err != nil {
		return err
	}
	s.log.Printf("egress: swapped to default %s (%d allow, %d deny) until %s",
		p.Default, len(sw.Allow), len(sw.Deny), sw.Until.Format(time.RFC3339))
	return nil
}

// allowDiverted returns allow with the rule DivertAllow gives the host of
// each route this resolver diverts, where allow lacks it. The sandbox booted
// with these rules under a deny default (see allowDiverted in internal/wrap),
// and a swap carries no divert, so without them a relaxation would refuse
// the diverted hosts, the broker's credentialed routes among them, until it
// reverted. A deny rule in the swap that names a host still wins, as deny
// beats allow. The base is left as it was, so the revert is to the rules the
// sandbox booted with.
//
// The divert of brig.internal, to the bridge's own address, gets none: wrap
// adds none for it at boot either, and the table handles that address itself.
func (s *swapper) allowDiverted(allow []string) []string {
	out := slices.Clone(allow)
	for _, r := range s.n.Divert.Routes {
		if a, err := netip.ParseAddr(r.Host); err == nil && a == s.n.Gateway {
			continue
		}
		name, cidr, ok := DivertAllow(r.Host)
		if !ok {
			continue
		}
		rule := "host=" + name
		if cidr.IsValid() {
			rule = "cidr=" + cidr.String()
		}
		if !slices.Contains(out, rule) {
			out = append(out, rule)
		}
	}
	return out
}

// watch reverts at the deadline, until ctx is done.
func (s *swapper) watch(ctx context.Context) {
	ticker := time.NewTicker(swapTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.expire(ctx)
		}
	}
}

// expire reverts a swap revertLead before its deadline in the kernel, so the
// base is back before the relaxed table starts to refuse every flow. A
// revert that fails is tried again on the next tick, and until one works the
// heartbeat stops, so the table refuses every new connection once the bridge
// lapses. Past the deadline the relaxed table refuses every packet anyway.
// A swap past its deadline must not keep admitting what the base refuses.
func (s *swapper) expire(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until.IsZero() || time.Now().Before(KernelDeadline(s.until).Add(-s.revertLead())) {
		return
	}
	if err := s.apply(ctx, s.r.Policy, time.Time{}); err != nil {
		if !s.k.overdue.Swap(true) {
			s.log.Printf("egress: could not revert at the deadline, refusing new connections until it does: %v", err)
		}
		return
	}
	s.log.Printf("egress: the swap reached its deadline, reverted to the base policy")
}

// apply puts p in force until until, or for good when until is zero. The
// caller holds s.mu.
func (s *swapper) apply(ctx context.Context, p *Policy, until time.Time) error {
	if s.used == nil {
		s.used = map[uint16]bool{s.mark: true}
	}
	mark, err := nextMark(s.used, s.random)
	if err != nil {
		return err
	}
	var table string
	if until.IsZero() {
		table, err = Ruleset(s.k.table, s.n, p, mark)
	} else {
		if err := s.probeTime(ctx); err != nil {
			return err
		}
		table, err = RelaxedRuleset(s.k.table, s.n, p, mark, until)
	}
	if err != nil {
		return err
	}
	// The literal hosts of a swap's policy are resolved before its table goes
	// in, and carried into it in the same transaction as the heartbeat, as
	// install pins them before its first heartbeat. A deny rule the swap
	// brings would otherwise have no address in deny_host while the table
	// admits: a connection to that host would take the new mark and skip the
	// deny sets for its whole life. The pins go in the same transaction rather
	// than between the table and the heartbeat, because a table with no
	// heartbeat refuses every packet that does not carry its mark, and every
	// established connection would be reset in between. The revert does not
	// wait on the network: the base's hosts are kept fresh during a swap (see
	// RefreshHosts). A host that does not resolve in time keeps what it had,
	// as at install.
	if !until.IsZero() && s.refresh > 0 {
		s.r.lookupHosts(ctx, p)
	}
	// k.mu before pinMu, as nowhere takes them the other way round.
	s.k.mu.Lock()
	defer s.k.mu.Unlock()
	s.r.pinMu.Lock()
	defer s.r.pinMu.Unlock()
	extra := s.r.carried(s.k.table, p, s.refresh, time.Now()) +
		HeartbeatScript(s.k.table, s.k.bridge, HeartbeatLapse)
	if err := s.k.replace(ctx, table, extra); err != nil {
		return fmt.Errorf("could not swap the table %s: %w", s.k.table, err)
	}
	s.r.live.Store(p)
	s.k.overdue.Store(false)
	s.mark, s.until = mark, until
	s.used[mark] = true
	// The literal hosts of p get fresh addresses. What the swap carried is
	// enough until then, so the revert does not wait on the network.
	go s.r.RefreshHosts(ctx, s.refresh)
	return nil
}

// probeTime returns ErrNoKernelDeadline when nft or the kernel refuses the
// meta time match. The probe adds a chain to the table and deletes it in the
// same transaction, so it changes nothing. The caller holds s.mu.
//
// Any other failure, such as the table flushed a moment before or nft not
// there to run, is returned as it is, and the next swap probes again. Only a
// refusal of the match itself is a property of the host a caller may treat
// as lasting.
func (s *swapper) probeTime(ctx context.Context) error {
	if s.timeOK {
		return nil
	}
	s.k.mu.Lock()
	err := RunNFT(ctx, s.k.nft, ProbeTimeScript(s.k.table))
	s.k.mu.Unlock()
	if err != nil {
		if timeUnsupported(err) {
			return fmt.Errorf("%w: %v", ErrNoKernelDeadline, err)
		}
		return fmt.Errorf("could not probe for the meta time match: %w", err)
	}
	s.timeOK = true
	return nil
}

// timeUnsupported reports whether err, from the probe, is nft or the kernel
// refusing the meta time match: nft before 0.9.4 fails to parse it ("syntax
// error, unexpected time"), and a kernel before 5.4 refuses the meta key
// ("Operation not supported"). nft echoes the failing line, which names the
// match, after any error, so the kind of error is what tells them apart: a
// missing table is "No such file or directory".
func timeUnsupported(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "time") &&
		(strings.Contains(msg, "syntax error") || strings.Contains(msg, "not supported"))
}

// nextMark returns a random connection mark that is not zero and not in
// used. random fills its argument with random bytes; nil is crypto/rand.
// Once every mark has been used it refuses, as a table that reused one would
// let the flows an earlier table admitted skip its rules.
func nextMark(used map[uint16]bool, random func(b []byte)) (uint16, error) {
	n := len(used)
	if used[0] {
		n--
	}
	if n >= 0xffff {
		return 0, errors.New("every connection mark has been used since the resolver started; restart the sandbox to swap again")
	}
	if random == nil {
		random = func(b []byte) { _, _ = rand.Read(b) }
	}
	for {
		var b [2]byte
		random(b[:])
		if m := binary.BigEndian.Uint16(b[:]); m != 0 && !used[m] {
			return m, nil
		}
	}
}

// maxSeen bounds the names the guest's queries make the resolver remember. A
// name past it is not remembered, and a swap does not carry its pins: its
// next query pins it again. The literal hosts of a policy are not held to
// it: a guest that filled the map with answers would otherwise keep a swap's
// new deny host out of deny_host, and a connection to its address would skip
// the deny sets for its whole life.
const maxSeen = 4096

// seenName is what the resolver last learned of one name.
type seenName struct {
	// answer is the addresses of the last answer, which the guest may hold
	// until until.
	answer []netip.Addr
	until  time.Time
	// host is the addresses the last refresh of a literal host rule found.
	host []netip.Addr
	// literal is set once a lookup of a policy's literal host recorded the
	// name. Such an entry is never evicted to make room for an answer.
	literal bool
}

// remember records the addresses an answer, or a lookup of a policy's
// literal host when host is set, gave name. Only an answer is held to
// maxSeen: host is set by the lookups of the hosts a policy names, never by
// a guest's query, so a guest cannot grow the map past maxSeen through it.
func (r *Resolver) remember(name string, addrs []netip.Addr, host bool) {
	name = normalizeName(name)
	now := time.Now()
	r.memMu.Lock()
	defer r.memMu.Unlock()
	if r.seen == nil {
		r.seen = map[string]seenName{}
	}
	e, ok := r.seen[name]
	if !ok && !host && len(r.seen) >= maxSeen {
		for n, old := range r.seen {
			if !old.literal && !now.Before(old.until) {
				delete(r.seen, n)
			}
		}
		if len(r.seen) >= maxSeen {
			return
		}
	}
	if host {
		e.host, e.literal = slices.Clone(addrs), true
	} else {
		e.answer, e.until = slices.Clone(addrs), now.Add(PinTTL+PinGrace)
	}
	r.seen[name] = e
}

// carried returns the nft script that puts into a new table the pins p
// allows: the addresses of each answer the guest may still hold, in the set
// p puts that name in, and the last addresses of p's literal host rules. A
// pin p does not allow is not carried, so a host a swap allowed is refused
// once the base is back. The caller holds pinMu.
//
// A connection to an address the base allows only through an answer that
// has expired is cut too: the table cannot tell it from one the swap
// opened. The guest asks again and reconnects.
func (r *Resolver) carried(table string, p *Policy, refresh time.Duration, now time.Time) string {
	r.memMu.Lock()
	defer r.memMu.Unlock()
	pins := map[string]map[netip.Addr]int{}
	add := func(set string, addrs []netip.Addr, secs int) {
		for _, a := range addrs {
			if !a.Is4() {
				continue
			}
			if pins[set] == nil {
				pins[set] = map[netip.Addr]int{}
			}
			pins[set][a] = max(pins[set][a], secs)
		}
	}
	for name, e := range r.seen {
		left := e.until.Sub(now)
		if left <= 0 || !p.AllowsQuery(name) {
			continue
		}
		if set, ok := pinSet(p, name); ok {
			add(set, e.answer, int((left+time.Second-1)/time.Second))
		}
	}
	if refresh > 0 {
		lifetime := int(refreshRetention * refresh / time.Second)
		for _, h := range p.allow.literalHosts() {
			add(SetAllowHost, r.seen[h].host, lifetime)
		}
		for _, h := range p.deny.literalHosts() {
			add(SetDenyHost, r.seen[h].host, lifetime)
		}
	}
	var b strings.Builder
	sets := make([]string, 0, len(pins))
	for set := range pins {
		sets = append(sets, set)
	}
	sort.Strings(sets)
	for _, set := range sets {
		addrs := make([]netip.Addr, 0, len(pins[set]))
		for a := range pins[set] {
			addrs = append(addrs, a)
		}
		slices.SortFunc(addrs, netip.Addr.Compare)
		elems := make([]string, len(addrs))
		for i, a := range addrs {
			elems[i] = fmt.Sprintf("%s timeout %ds", a, pins[set][a])
		}
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", table, set, strings.Join(elems, ", "))
	}
	return b.String()
}

// namesHost reports whether p has a literal host rule for host on the side
// of set.
func namesHost(p *Policy, set, host string) bool {
	switch set {
	case SetAllowHost:
		return slices.Contains(p.allow.literalHosts(), host)
	case SetDenyHost:
		return slices.Contains(p.deny.literalHosts(), host)
	}
	return false
}

// errOverdue is the heartbeat's refusal while a swap is past its deadline
// and could not be reverted.
var errOverdue = errors.New("a swap is past its deadline and could not be reverted")
