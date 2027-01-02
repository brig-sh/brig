package controlroom

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Limits of R21 and of the lines worth sending.
const (
	maxBatchEvents = 200
	maxBatchBytes  = 1 << 20
	maxLineBytes   = 64 << 10
)

// Waits after a failure. A wrong key does not heal on its own, and a refused
// kind is tried again in case the deployment learned it.
const (
	minBackoff   = 2 * time.Second
	maxBackoff   = 60 * time.Second
	authBackoff  = 10 * time.Minute
	reprobeAfter = time.Hour
)

// Waits before a host_facts block the control plane refused is sent again,
// doubled with each refusal that follows. The reports go on without it
// meanwhile, so it is apart from the wait after a failure, which any report
// that succeeds ends.
const (
	minFactsBackoff = 5 * time.Minute
	maxFactsBackoff = time.Hour
)

// A Registry names the sandboxes a node runs.
type Registry interface {
	// Running returns the containers running now, each with the name of the
	// sandbox it runs: the name a recording of it carries.
	Running() map[string]string
}

// A Snapshotter lists every sandbox a host runs for the deployment, each with
// the state its runtime reads back, for a full snapshot. ok is false when the
// runtime could not be read: a snapshot that left a sandbox out would count
// toward the Control Room marking it gone.
type Snapshotter interface {
	Snapshot() (sb []Sandbox, ok bool)
}

// snapshotEvery is the longest a Reporter with Snapshots goes without
// sending a full snapshot. One is sent at once when a sandbox or its state
// changes; the repeat tells the Control Room the host still sees the same
// sandboxes, so a row it changed, such as one it marked killed, is corrected
// by what the host sees.
const snapshotEvery = 30 * time.Second

// Reporter reports a node's sandboxes and the records its Sources pick from
// the capture directory and from the host's own logs.
type Reporter struct {
	Client   *Client
	Dir      string // the capture directory
	Registry Registry
	// Snapshots, when set, replaces the reports of sandboxes that started or
	// stopped with full snapshots, each sandbox with its state. A host agent
	// sets it: the Control Room learns a sandbox stopped, or runs again after
	// a kill, only from a state it is sent.
	Snapshots Snapshotter
	// SkipSandboxes, when set, sends no sandbox report at all: the reporter
	// reports for a host whose own agent owns its sandboxes, as the
	// introspection warden does under its brig_warden connector, which a
	// deployment admits on R21 alone. Registry still names the sandboxes the
	// records are sent for.
	SkipSandboxes bool
	// HostFacts, when set, reads the facts of the host. They go with a
	// snapshot once the control plane has announced CapabilityHostFacts: the
	// first time, and again when a value changes. After a refusal they are
	// held back, from minFactsBackoff up to maxFactsBackoff.
	HostFacts func() HostFacts
	Sources   []Source
	// Runtime is reported with each sandbox, e.g. "hull" or "kubernetes".
	Runtime string
	// State is a file that keeps, across restarts, how far each file was sent
	// and which sandboxes were last reported running. Without one, a restart
	// sends what the Control Room already has, and it drops the duplicates.
	State string
	Log   *log.Logger
	// Notices, when set, says whether a lines_skipped notice about a log of
	// sandbox may go out, "" for a log of no sandbox. A notice names the
	// sandbox, the file and how much of it was skipped, so a host that
	// reports to more than one deployment sends each the notices of its own
	// sandboxes alone, as it does their lines. The lines are skipped all the
	// same. A notice is asked about when it is queued and again before it is
	// sent, since one queued by Baseline or before a restart was queued with
	// no one to ask.
	Notices func(sandbox string) bool

	mu      sync.Mutex
	offsets map[string]int64     // Source.stateKey, or Source.tag and a host log's name -> offset of the first unsent byte
	seen    map[string]string    // container id -> sandbox name, last reported running
	names   map[string]string    // container id -> sandbox name, ever seen, for the records it still has
	scanned map[string]bool      // source kind -> scanned once in this process
	refused map[string]time.Time // kind -> when the deployment refused it
	probed  map[string]bool      // kind -> its first event of this run went alone
	ids     map[string]fileID    // host file key -> the file its offset is in
	found   bool                 // Load read a State file
	skipped []Event              // lines_skipped notices not yet answered for
	warned  map[string]string    // host source -> the refusal last logged for it
	long    map[string]int64     // host file key -> end of the last long line logged
	stats   Stats
	backoff time.Duration
	next    time.Time

	lastSnapshot   string        // the last full snapshot sent, as compared
	lastSnapshotAt time.Time     // when it was sent
	takesHostFacts bool          // the last snapshot's answer announced them
	lastHostFacts  string        // the last host facts sent, encoded; not kept in State
	takesTerminal  bool          // the last snapshot's answer announced CapabilitySandboxTerminal
	factsBackoff   time.Duration // the wait after the last refusal, 0 once one is accepted
	factsNext      time.Time     // when a refused block may go again
}

// Stats is what the reporter did.
type Stats struct {
	URL        string    `json:"url"`
	Sandboxes  int       `json:"sandboxes_reported"`
	Sent       int       `json:"events_sent"`
	Accepted   int       `json:"events_accepted"`
	Duplicates int       `json:"events_duplicate"`
	Rejected   int       `json:"events_rejected"`
	Unnamed    int       `json:"events_unnamed"`
	Refused    []string  `json:"kinds_refused,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	LastOK     time.Time `json:"last_ok,omitempty"`
}

// Stats returns a copy of the reporter's counters.
func (r *Reporter) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	s.URL = r.Client.URL()
	s.Refused = nil
	for k := range r.refused {
		s.Refused = append(s.Refused, k)
	}
	sort.Strings(s.Refused)
	return s
}

func (r *Reporter) logf(format string, a ...any) {
	if r.Log != nil {
		r.Log.Printf(format, a...)
	} else {
		log.Printf(format, a...)
	}
}

func (r *Reporter) init() {
	if r.offsets == nil {
		r.offsets = map[string]int64{}
	}
	if r.seen == nil {
		r.seen = map[string]string{}
	}
	if r.names == nil {
		r.names = map[string]string{}
	}
	if r.scanned == nil {
		r.scanned = map[string]bool{}
	}
	if r.refused == nil {
		r.refused = map[string]time.Time{}
	}
	if r.probed == nil {
		r.probed = map[string]bool{}
	}
	if r.ids == nil {
		r.ids = map[string]fileID{}
	}
	if r.warned == nil {
		r.warned = map[string]string{}
	}
	if r.long == nil {
		r.long = map[string]int64{}
	}
}

// Run loads State and reports every interval until ctx ends.
func (r *Reporter) Run(ctx context.Context, interval time.Duration) {
	r.Load()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		r.Tick(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick reports once, unless a failure is still being backed off.
func (r *Reporter) Tick(ctx context.Context, now time.Time) {
	r.mu.Lock()
	r.init()
	wait := now.Before(r.next)
	r.mu.Unlock()
	if wait {
		return
	}
	err := r.report(ctx, now)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.backoff, r.next = 0, time.Time{}
		r.stats.LastError, r.stats.LastOK = "", now
		return
	}
	r.stats.LastError = err.Error()
	var se *StatusError
	switch {
	case errors.As(err, &se) && se.RetryAfter > 0 && (se.Status == 429 || se.Status == 503):
		r.backoff = min(se.RetryAfter, authBackoff)
	case errors.As(err, &se) && (se.Status == 401 || se.Status == 403):
		r.backoff = authBackoff
	case r.backoff == 0:
		r.backoff = minBackoff
	default:
		r.backoff = min(r.backoff*2, maxBackoff)
	}
	r.next = now.Add(r.backoff)
	r.logf("controlroom: %v; next try in %s", err, r.backoff)
}

// report sends the registry, then each source. A sandbox has to be in the
// node's registry before its events can name it.
func (r *Reporter) report(ctx context.Context, now time.Time) error {
	report := r.reportSandboxes
	if r.Snapshots != nil {
		report = func(ctx context.Context) error { return r.reportSnapshot(ctx, now) }
	}
	if r.SkipSandboxes {
		report = func(context.Context) error { return nil }
	}
	if err := report(ctx); err != nil {
		return err
	}
	for _, src := range r.Sources {
		r.mu.Lock()
		at, refused := r.refused[src.Kind]
		if refused && now.Sub(at) >= reprobeAfter {
			delete(r.refused, src.Kind)
			r.probed[src.Kind] = false
			refused = false
		}
		r.mu.Unlock()
		if refused {
			continue
		}
		report := r.reportSource
		if src.host() {
			report = r.reportHost
		}
		if err := report(ctx, src, now); err != nil {
			return err
		}
	}
	return r.sendSkipped(ctx)
}

// reportSandboxes sends the sandboxes that started or stopped since the last
// report. It sends no snapshot, so it leaves the node's other reporters'
// sandboxes alone.
func (r *Reporter) reportSandboxes(ctx context.Context) error {
	running := map[string]string{}
	for id, name := range r.Registry.Running() {
		if ValidName(name) {
			running[id] = name
		}
	}
	names := map[string]bool{}
	for _, name := range running {
		names[name] = true
	}
	r.mu.Lock()
	var sb []Sandbox
	for id, name := range running {
		if r.seen[id] != name {
			sb = append(sb, Sandbox{Sandbox: name, State: "running", Runtime: r.Runtime})
		}
	}
	for id, name := range r.seen {
		// A new container under the same name is the sandbox running, so
		// the old container's end does not stop it.
		if _, ok := running[id]; !ok && !names[name] {
			sb = append(sb, Sandbox{Sandbox: name, State: "stopped", Runtime: r.Runtime})
		}
	}
	r.mu.Unlock()
	if len(sb) > 0 {
		sort.Slice(sb, func(i, j int) bool { return sb[i].Sandbox < sb[j].Sandbox })
		if err := r.Client.ReportSandboxes(ctx, sb); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.stats.Sandboxes += len(sb)
	r.seen = running
	for id, name := range running {
		r.names[id] = name
	}
	r.mu.Unlock()
	if len(sb) > 0 {
		r.Save()
	}
	return nil
}

// reportSnapshot sends a full snapshot when it differs from the last one
// sent, or snapshotEvery after it.
func (r *Reporter) reportSnapshot(ctx context.Context, now time.Time) error {
	sb, ok := r.Snapshots.Snapshot()
	if !ok {
		return nil
	}
	r.mu.Lock()
	takesTerminal := r.takesTerminal
	r.mu.Unlock()
	var kept []Sandbox
	var terminals bool
	for _, s := range sb {
		if ValidName(s.Sandbox) {
			if s.Runtime == "" {
				s.Runtime = r.Runtime
			}
			if !takesTerminal {
				s.Terminal = nil
			}
			terminals = terminals || s.Terminal != nil
			kept = append(kept, s)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Sandbox < kept[j].Sandbox })
	// Encoded, as a terminal is compared by what it says and not by where it is.
	compared, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	key := string(compared)
	r.mu.Lock()
	// An answer goes on announcing the capability while the block is
	// refused, so the wait is asked about apart from it. A change of the
	// facts does not shorten it.
	takes := r.takesHostFacts && r.HostFacts != nil && !now.Before(r.factsNext)
	// Facts never sent do not wait for the next repeat.
	due := key != r.lastSnapshot || now.Sub(r.lastSnapshotAt) >= snapshotEvery ||
		takes && r.lastHostFacts == ""
	sent := r.lastHostFacts
	r.mu.Unlock()
	// Between repeats a changed fact waits for the next snapshot.
	if !due {
		return nil
	}
	var host *HostFacts
	var encoded string
	if takes {
		f := r.HostFacts()
		b, err := json.Marshal(f)
		if err != nil {
			return err
		}
		if encoded = string(b); encoded != sent {
			host = &f
		}
	}
	answer, err := r.Client.reportHostSnapshot(ctx, kept, host)
	if err != nil {
		if host != nil {
			// The control plane may have gone back to a version that refuses
			// the block. The next report goes without it, and its answer
			// says again whether to send it.
			// A batch left pending still delivers this block later, so
			// what the control plane holds is not known: the next block
			// goes even if it equals the last one accepted.
			r.mu.Lock()
			r.takesHostFacts = false
			r.lastHostFacts = ""
			// A report that got no answer or a failing one says nothing
			// against the block, so only a refusal holds it back.
			var wait time.Duration
			if isRefusal(err) {
				wait = min(max(2*r.factsBackoff, minFactsBackoff), maxFactsBackoff)
				r.factsBackoff, r.factsNext = wait, now.Add(wait)
			}
			r.mu.Unlock()
			if wait > 0 {
				r.logf("controlroom: the report with the host facts was refused; they are not sent again for %s", wait)
			}
		}
		if terminals && refusesReport(err) {
			// One that went back to a version without the key refuses the report
			// with a 4xx. After any other failure the key stays: without it, the
			// next report would leave out programs that still run. The next
			// report does not wait for a repeat, so a control plane that still
			// takes the key gets it soon.
			r.mu.Lock()
			r.takesTerminal, r.lastSnapshot = false, ""
			r.mu.Unlock()
		}
		return err
	}
	r.mu.Lock()
	r.takesHostFacts, r.takesTerminal = answer.hostFacts, answer.terminal
	switch {
	case !answer.hostFacts:
		// One that asks again, as after a rollback, may hold none.
		r.lastHostFacts = ""
	case host != nil:
		r.lastHostFacts = encoded
	}
	if host != nil {
		r.factsBackoff, r.factsNext = 0, time.Time{}
	}
	r.lastSnapshot, r.lastSnapshotAt = key, now
	r.stats.Sandboxes += len(kept)
	r.mu.Unlock()
	return nil
}

// refusesReport reports whether err is the control plane's refusal of a report as
// it is. A 429 asks for the same report later. A 5xx, and no answer at all, say
// nothing of it.
func refusesReport(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status >= 400 && se.Status <= 499 && se.Status != http.StatusTooManyRequests
}

// isRefusal reports whether err is the deployment refusing what a report
// holds: a 4xx it writes nothing for (see discards), other than a 401 or a
// 403, which are about the key.
func isRefusal(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && discards(se.Status) &&
		se.Status != http.StatusUnauthorized && se.Status != http.StatusForbidden
}

// pending is one event with where its line ends in its file.
type pending struct {
	ev  Event
	end int64
}

// reportSource sends what the source's files gained since the last report, a
// batch at a time, and moves a file's offset only past what the Control Room
// answered for.
func (r *Reporter) reportSource(ctx context.Context, src Source, now time.Time) error {
	ents, err := os.ReadDir(r.Dir)
	if err != nil {
		r.logf("controlroom: %v", err)
		return nil
	}
	var files []string
	present := map[string]bool{}
	for _, e := range ents {
		if _, ok := src.match(e.Name()); ok && e.Type().IsRegular() {
			files = append(files, e.Name())
			present[e.Name()] = true
		}
	}
	sort.Strings(files)
	r.mu.Lock()
	first := !r.scanned[src.Kind]
	r.scanned[src.Kind] = true
	// A file the node removed has nothing more to send.
	for key := range r.offsets {
		if name, ok := src.fileOf(key); ok && !present[name] {
			delete(r.offsets, key)
		}
	}
	r.mu.Unlock()
	for _, name := range files {
		if first && src.FromEnd {
			r.startAtEnd(src, name)
		}
		budget := src.MaxScan
		for {
			batch, scanned, err := r.read(src, name, budget)
			if err != nil || len(batch) == 0 {
				break
			}
			if src.MaxScan > 0 {
				budget -= scanned
			}
			batch, err = r.send(ctx, src, batch, now)
			if err != nil || batch == nil {
				return err
			}
			r.mu.Lock()
			r.offsets[src.stateKey(name)] = batch[len(batch)-1].end
			r.mu.Unlock()
			r.Save()
			if src.MaxScan > 0 && budget <= 0 {
				break
			}
		}
	}
	return nil
}

// send posts a batch and returns the part of it the Control Room answered
// for, which is all of it unless it went as a probe. It returns nil when the
// deployment refused the kind, so the caller's offset stays.
func (r *Reporter) send(ctx context.Context, src Source, batch []pending, now time.Time) ([]pending, error) {
	r.mu.Lock()
	probe := !r.probed[src.Kind]
	if probe {
		// A kind's first event of a run goes with only the events of
		// its own line: if the deployment does not know the kind, a
		// handful are stored as unparsed, not 200.
		n := 1
		for n < len(batch) && batch[n].end == batch[0].end {
			n++
		}
		batch = batch[:n]
	}
	r.mu.Unlock()
	evs := make([]Event, len(batch))
	for i, p := range batch {
		evs[i] = p.ev
	}
	res, err := r.Client.IngestEvents(ctx, evs)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probed[src.Kind] = true
	r.stats.Sent += len(evs)
	r.stats.Accepted += res.Accepted
	r.stats.Duplicates += res.Duplicates
	r.stats.Rejected += res.Rejected
	if probe && res.Rejected == len(evs) && res.Accepted == 0 && res.Duplicates == 0 && allNewForm(evs) {
		// A deployment older than the form: the next line probes again.
		r.probed[src.Kind] = false
		return batch, nil
	}
	if probe && res.Rejected == len(evs) && res.Accepted == 0 && res.Duplicates == 0 {
		// The probe was not stored as its kind, so this deployment
		// does not take the kind. The offset stays, so nothing is
		// lost when it does. Later rejections are counted only: a
		// batch of malformed lines does not stop a kind.
		r.refused[src.Kind] = now
		r.logf("controlroom: %s does not take %q events yet; they are kept and not sent", r.Client.URL(), src.Kind)
		return nil, nil
	}
	return batch, nil
}

// allNewForm reports whether every event is of a form a deployment that
// takes its kind can still reject: Event.NewForm.
func allNewForm(evs []Event) bool {
	for _, e := range evs {
		if !e.NewForm {
			return false
		}
	}
	return len(evs) > 0
}

// startAtEnd sets a file with no offset yet to its current end.
func (r *Reporter) startAtEnd(src Source, name string) {
	fi, err := os.Stat(filepath.Join(r.Dir, name))
	if err != nil {
		return
	}
	key := src.stateKey(name)
	r.mu.Lock()
	if _, ok := r.offsets[key]; !ok {
		r.offsets[key] = fi.Size()
	}
	r.mu.Unlock()
}

// registered returns the sandbox names the Registry gives now or has given
// before: the sandboxes a line that names its own may be sent for. The
// Registry is asked as well, since a reporter with Snapshots does not keep
// the names it reports.
func (r *Reporter) registered() map[string]bool {
	out := map[string]bool{}
	if r.Registry != nil {
		for _, name := range r.Registry.Running() {
			out[name] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range r.names {
		out[name] = true
	}
	for _, name := range r.seen {
		out[name] = true
	}
	return out
}

// read returns up to one batch of events from a file past its offset, and how
// many bytes it scanned. A file shorter than its offset starts over; a line
// still being written waits.
func (r *Reporter) read(src Source, name string, budget int64) ([]pending, int64, error) {
	f, err := os.Open(filepath.Join(r.Dir, name))
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	id, _ := src.match(name)
	key := src.stateKey(name)
	r.mu.Lock()
	off := r.offsets[key]
	if off > fi.Size() {
		off = 0
		r.offsets[key] = 0
	}
	sandbox := r.names[id]
	r.mu.Unlock()
	if off == fi.Size() {
		return nil, 0, nil
	}
	if sandbox == "" {
		sandbox = r.Registry.Running()[id]
	}
	return r.scan(f, src, off, budget, tailed{key: key, file: name, id: id, sandbox: sandbox})
}

// tailed is one file being scanned, and what its events carry.
type tailed struct {
	key     string // its offset's key
	file    string // the name sent
	id      string // the container id of a capture
	sandbox string // the sandbox the file belongs to, or ""
	// capped skips a raw line over maxLineBytes without holding it. A
	// capture's line is not capped: its source may send a shorter one.
	capped bool
	// registered, when set, holds the only sandboxes a line may be sent
	// for: a host log whose lines name their own sandbox can hold the lines
	// of sandboxes the Registry never named (see Source.Registered).
	registered map[string]bool
}

// scan returns up to one batch of events from f past off, and how many bytes
// it scanned. A line still being written waits.
func (r *Reporter) scan(f *os.File, src Source, off, budget int64, t tailed) ([]pending, int64, error) {
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, 0, err
	}
	limit := 0
	if t.capped {
		limit = maxLineBytes
	}
	br := bufio.NewReaderSize(f, 64<<10)
	var out []pending
	size, pos := 0, off
	for len(out) < maxBatchEvents {
		if src.MaxScan > 0 && pos-off >= budget {
			break
		}
		line, took, ok := readLine(br, limit)
		if !ok {
			// No newline yet: the writer is still writing this line.
			break
		}
		start := pos
		pos += took
		text := strings.TrimSuffix(line, "\n")
		text = strings.TrimSuffix(text, "\r")
		// The line sent is the source's, which may be shorter than the one
		// read (a tool call's arguments are capped), so the size that counts
		// is the event's.
		var evs []Event
		switch {
		case limit > 0 && len(text) > limit:
			r.tooLong(t, pos)
		case text != "":
			ev, ok := src.Parse(text, t.id, t.sandbox)
			switch {
			case !ok || len(ev.Line) > maxLineBytes:
			case ev.Sandbox == "" || (t.registered != nil && !t.registered[ev.Sandbox]):
				// The Control Room files an event under a sandbox, and
				// nothing names this container's. A broker serves every
				// sandbox of its user, and a line of one the Registry
				// never named is not this node's to report.
				r.mu.Lock()
				r.stats.Unnamed++
				r.mu.Unlock()
			default:
				if ev.Kind == "" {
					ev.Kind = src.Kind
				}
				ev.File, ev.Offset = t.file, start
				evs = append(evs, ev)
			}
		}
		if len(evs) == 0 {
			// Nothing to send from this line: carry the offset past it with
			// the next event sent, or now when none is pending.
			if len(out) > 0 {
				out[len(out)-1].end = pos
			} else {
				r.mu.Lock()
				r.offsets[t.key] = pos
				r.mu.Unlock()
			}
			continue
		}
		n := 0
		for _, ev := range evs {
			n += len(ev.Line) + 256
		}
		if size+n > maxBatchBytes && len(out) > 0 {
			pos = start
			break
		}
		size += n
		for _, ev := range evs {
			out = append(out, pending{ev: ev, end: pos})
		}
	}
	return out, pos - off, nil
}

// readLine reads one line and its newline, and how many bytes it took. A line
// with no newline yet is not one. With limit above 0, a line longer than
// limit is read past and not kept: what comes back is cut, and only its
// length past limit says it was long.
func readLine(br *bufio.Reader, limit int) (string, int64, bool) {
	if limit <= 0 {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", 0, false
		}
		return line, int64(len(line)), true
	}
	var buf []byte
	var n int64
	for {
		chunk, err := br.ReadSlice('\n')
		n += int64(len(chunk))
		// Keep a little past the limit, so a "\r\n" ending is not taken for
		// a long line, and the length still shows one that is.
		if room := limit + 3 - len(buf); room > 0 {
			buf = append(buf, chunk[:min(room, len(chunk))]...)
		}
		switch err {
		case nil:
			return string(buf), n, true
		case bufio.ErrBufferFull:
		default:
			return "", 0, false
		}
	}
}

// tooLong logs a line over maxLineBytes once, by where it ends. The line
// itself is not logged: it may hold anything.
func (r *Reporter) tooLong(t tailed, end int64) {
	r.mu.Lock()
	logged := r.long[t.key] >= end
	if !logged {
		r.long[t.key] = end
	}
	r.mu.Unlock()
	if !logged {
		r.logf("controlroom: %s: the line that ends at offset %d is over %d bytes and is not sent", t.file, end, maxLineBytes)
	}
}

// ValidName reports whether s is a name the Control Room's registry takes for
// a sandbox.
func ValidName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if i > 0 {
			ok = ok || c == '.' || c == '_' || c == '-'
		}
		if !ok {
			return false
		}
	}
	return true
}

// ValidRef reports whether s is a ref the Control Room's registry takes for a
// sandbox: a letter or a digit, then up to 127 letters, digits, dots,
// underscores, at signs and dashes. The Control Room drops a whole sandbox
// from a report when its ref is set and is not in this shape, so a reporter
// sends an empty ref in place of one that is not. The bytes of a ref that
// matches are all ASCII, so the byte length bounds the rune count.
func ValidRef(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i, c := range s {
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if i > 0 {
			ok = ok || c == '.' || c == '_' || c == '@' || c == '-'
		}
		if !ok {
			return false
		}
	}
	return true
}

// state is what State keeps.
type state struct {
	Offsets map[string]int64  `json:"offsets"`
	Running map[string]string `json:"running"`
	Names   map[string]string `json:"names"`
	// Files names the file each host offset is in, so a rotation is not
	// taken for the same file grown.
	Files   map[string]fileID `json:"files,omitempty"`
	Skipped []Event           `json:"skipped,omitempty"`
}

// Load reads State. Run calls it; a caller that drives Tick itself calls it
// first.
func (r *Reporter) Load() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.init()
	if r.State == "" {
		return
	}
	b, err := os.ReadFile(r.State)
	if err != nil {
		return
	}
	// A State file means this node reported before, so a host log it does
	// not hold is new since then and is read from its start.
	r.found = true
	var st state
	if json.Unmarshal(b, &st) != nil {
		return
	}
	for k, v := range st.Offsets {
		if v >= 0 {
			r.offsets[k] = v
		}
	}
	for id, name := range st.Running {
		if ValidName(name) {
			r.seen[id] = name
			r.names[id] = name
		}
	}
	for id, name := range st.Names {
		if ValidName(name) {
			r.names[id] = name
		}
	}
	for k, id := range st.Files {
		r.ids[k] = id
	}
	r.skipped = st.Skipped
}

// Save writes State whole: a crash leaves the old file or the new one, not
// half of either.
func (r *Reporter) Save() {
	if r.State == "" {
		return
	}
	r.mu.Lock()
	// A name is kept while its container still has a file here.
	names := map[string]string{}
	for id, name := range r.names {
		for key := range r.offsets {
			file := fileName(key)
			if len(file) > len(id) && file[:len(id)] == id && file[len(id)] == '.' {
				names[id] = name
				break
			}
		}
	}
	b, err := json.Marshal(state{Offsets: r.offsets, Running: r.seen, Names: names, Files: r.ids, Skipped: r.skipped})
	r.mu.Unlock()
	if err != nil {
		return
	}
	tmp := r.State + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		r.logf("controlroom: %s: %v", tmp, err)
		return
	}
	if err := os.Rename(tmp, r.State); err != nil {
		r.logf("controlroom: %s: %v", r.State, err)
	}
}
