package controlroom

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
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

// A Registry names the sandboxes a node runs.
type Registry interface {
	// Running returns the containers running now, each with the name of the
	// sandbox it runs: the name a recording of it carries.
	Running() map[string]string
}

// Reporter reports a node's sandboxes and the records its Sources pick from
// the capture directory, and from the files a Source names by its Path.
type Reporter struct {
	Client   *Client
	Dir      string // the capture directory
	Registry Registry
	Sources  []Source
	// Runtime is reported with each sandbox, e.g. "hull" or "kubernetes".
	Runtime string
	// State is a file that keeps, across restarts, how far each file was sent
	// and which sandboxes were last reported running. Without one, a restart
	// sends what the Control Room already has, and it drops the duplicates.
	State string
	Log   *log.Logger

	mu      sync.Mutex
	offsets map[string]int64     // Source.stateKey -> offset of the first unsent byte
	seen    map[string]string    // container id -> sandbox name, last reported running
	names   map[string]string    // container id -> sandbox name, ever seen, for the records it still has
	scanned map[string]bool      // source kind -> scanned once in this process
	refused map[string]time.Time // kind -> when the deployment refused it
	probed  map[string]bool      // kind -> its first event of this run went alone
	stats   Stats
	backoff time.Duration
	next    time.Time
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
	if err := r.reportSandboxes(ctx); err != nil {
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
		if err := r.reportSource(ctx, src, now); err != nil {
			return err
		}
	}
	return nil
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

// pending is one event with where its line ends in its file.
type pending struct {
	ev  Event
	end int64
}

// files returns the files a source reads now: its Path, or the files of the
// capture directory it matches. A missing Path is a broker that has not
// started yet, and no error.
func (r *Reporter) files(src Source) ([]string, error) {
	if src.Path != "" {
		// The audit log sits in a directory another user owns. A link put
		// there would point the reporter at a file only the reporter's own
		// user can read, so only a regular file is read.
		fi, err := os.Lstat(src.Path)
		if err != nil || !fi.Mode().IsRegular() {
			return nil, nil
		}
		return []string{src.Path}, nil
	}
	ents, err := os.ReadDir(r.Dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range ents {
		if _, ok := src.match(e.Name()); ok && e.Type().IsRegular() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	return files, nil
}

// path is where a file a source reads is.
func (r *Reporter) path(src Source, name string) string {
	if src.Path != "" {
		return name
	}
	return filepath.Join(r.Dir, name)
}

// reportSource sends what the source's files gained since the last report, a
// batch at a time, and moves a file's offset only past what the Control Room
// answered for.
func (r *Reporter) reportSource(ctx context.Context, src Source, now time.Time) error {
	files, err := r.files(src)
	if err != nil {
		r.logf("controlroom: %v", err)
		return nil
	}
	present := map[string]bool{}
	for _, name := range files {
		present[name] = true
	}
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
				return err
			}
			r.mu.Lock()
			r.probed[src.Kind] = true
			r.stats.Sent += len(evs)
			r.stats.Accepted += res.Accepted
			r.stats.Duplicates += res.Duplicates
			r.stats.Rejected += res.Rejected
			if probe && res.Rejected == len(evs) && res.Accepted == 0 && res.Duplicates == 0 {
				// The probe was not stored as its kind, so this deployment
				// does not take the kind. The offset stays, so nothing is
				// lost when it does. Later rejections are counted only: a
				// batch of malformed lines does not stop a kind.
				r.refused[src.Kind] = now
				r.mu.Unlock()
				r.logf("controlroom: %s does not take %q events yet; they are kept and not sent", r.Client.URL(), src.Kind)
				return nil
			}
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

// startAtEnd sets a file with no offset yet to its current end.
func (r *Reporter) startAtEnd(src Source, name string) {
	fi, err := os.Stat(r.path(src, name))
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

// registered returns the sandbox names the Registry has given, now or
// before: the sandboxes a line that names its own may be sent for.
func (r *Reporter) registered() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]bool{}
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
	path := r.path(src, name)
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	// A capture names its sandbox by its file, and a line of a Path names
	// its own.
	var id, sandbox string
	var registered map[string]bool
	if src.Path != "" {
		// What was opened is the regular file files saw, and not a link
		// put in its place since.
		lfi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, lfi) {
			return nil, 0, errors.New("controlroom: " + path + " is not a regular file")
		}
		registered = r.registered()
	} else {
		id, _ = src.match(name)
	}
	key := src.stateKey(name)
	r.mu.Lock()
	off := r.offsets[key]
	if off > fi.Size() {
		// The broker rotates audit.log to audit.log.1 and starts an empty
		// one, which is read from its start.
		off = 0
		r.offsets[key] = 0
	}
	if src.Path == "" {
		sandbox = r.names[id]
	}
	r.mu.Unlock()
	if off == fi.Size() {
		return nil, 0, nil
	}
	if sandbox == "" && src.Path == "" {
		sandbox = r.Registry.Running()[id]
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, 0, err
	}
	br := bufio.NewReaderSize(f, 64<<10)
	var out []pending
	size, pos := 0, off
	for len(out) < maxBatchEvents {
		if src.MaxScan > 0 && pos-off >= budget {
			break
		}
		line, err := br.ReadString('\n')
		if err != nil {
			// No newline yet: the writer is still writing this line.
			break
		}
		start := pos
		pos += int64(len(line))
		text := line[:len(line)-1]
		if n := len(text); n > 0 && text[n-1] == '\r' {
			text = text[:n-1]
		}
		// The line sent is the source's, which may be shorter than the one
		// read (a tool call's arguments are capped), so the size that counts
		// is the event's.
		var evs []Event
		if text != "" {
			ev, ok := src.Parse(text, id, sandbox)
			switch {
			case !ok || len(ev.Line) > maxLineBytes:
			case ev.Sandbox == "" || (registered != nil && !registered[ev.Sandbox]):
				// The Control Room files an event under a sandbox, and
				// nothing names this container's. A broker serves every
				// sandbox of its user, and a line of one the Registry
				// never named is not this node's to report.
				r.mu.Lock()
				r.stats.Unnamed++
				r.mu.Unlock()
			default:
				ev.Kind, ev.File, ev.Offset = src.Kind, name, start
				if src.Path != "" {
					// The path holds the user's home directory, and the
					// file's name is enough to tell its offsets apart.
					ev.File = filepath.Base(name)
				}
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
				r.offsets[key] = pos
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

// state is what State keeps.
type state struct {
	Offsets map[string]int64  `json:"offsets"`
	Running map[string]string `json:"running"`
	Names   map[string]string `json:"names"`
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
	b, err := json.Marshal(state{Offsets: r.offsets, Running: r.seen, Names: names})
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
