package controlroom

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

// KindLinesSkipped says that lines of a host log were not sent: those
// already there when this node first reported, or those of a rotated file
// that was gone before it was finished. It is not probed: a deployment that
// does not take it rejects a notice, not a source.
const KindLinesSkipped = "lines_skipped"

// fileID names a file across a rename: a log rotated to <name>.1 keeps it.
type fileID struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

func (id fileID) known() bool { return id != fileID{} }

// errRefused is a host log, or a directory on the way to one, that is not
// what its name says: a link, or not a regular file or a directory.
var errRefused = errors.New("a link, or not a regular file or directory: refused")

// openHostDir opens dir, a slash-separated path under root, one element at a
// time. root is the caller's, and trusted as it is. Below it, the host logs
// sit in directories that a process running as the user can replace, and an
// os.Root alone follows a link that stays inside it: a link planted in place
// of host/ would point the Reporter at another directory's audit.log, whose
// lines then go out filed under this host. So each element must be a
// directory itself, and the directory opened must be the one looked at.
func openHostDir(root, dir string) (*os.Root, error) {
	d, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	if dir == "" {
		return d, nil
	}
	for _, name := range strings.Split(dir, "/") {
		sub, err := openSubdir(d, name)
		d.Close()
		if err != nil {
			return nil, err
		}
		d = sub
	}
	return d, nil
}

func openSubdir(d *os.Root, name string) (*os.Root, error) {
	lfi, err := d.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !lfi.IsDir() {
		return nil, fmt.Errorf("%s: %w", name, errRefused)
	}
	sub, err := d.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	fi, err := sub.Stat(".")
	if err != nil || !os.SameFile(lfi, fi) {
		// Replaced by a link between the look and the open.
		sub.Close()
		return nil, fmt.Errorf("%s: %w", name, errRefused)
	}
	return sub, nil
}

// openLog opens a log in d for reading. It must be a regular file under its
// own name: a link is refused before it is opened, and a file swapped in
// between the look and the open is closed before a byte of it is read.
// O_NONBLOCK keeps a FIFO swapped in from holding the Reporter at the open.
func openLog(d *os.Root, name string) (*os.File, os.FileInfo, error) {
	lfi, err := d.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s: %w", name, errRefused)
	}
	f, err := d.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		f.Close()
		return nil, nil, fmt.Errorf("%s: %w", name, errRefused)
	}
	return f, fi, nil
}

// reportHost sends what a host source's files gained since the last report.
// A host log is read to its end on each report, so a rotation is finished in
// one; MaxScan is a capture source's.
func (r *Reporter) reportHost(ctx context.Context, src Source, now time.Time) error {
	tag := src.tag()
	// The first scan is the first even when it finds no directory: a log
	// that appears later is new, and is read from its start.
	r.mu.Lock()
	first := !r.scanned[tag]
	r.scanned[tag] = true
	r.mu.Unlock()
	d, err := openHostDir(src.Root, src.Dir)
	if err != nil {
		// A log not written yet, such as a gateway's before its first
		// sandbox, is not one to warn of.
		if !errors.Is(err, fs.ErrNotExist) {
			r.warn(tag, fmt.Errorf("%s: %w", src.Root, err))
		}
		return nil
	}
	defer d.Close()
	names, err := r.listLogs(d, src, tag)
	if err != nil {
		r.warn(tag, err)
		return nil
	}
	r.mu.Lock()
	present := map[string]bool{}
	for _, name := range names {
		present[tag+name] = true
	}
	// A file the host removed has nothing more to send.
	for key := range r.offsets {
		if rest, ok := strings.CutPrefix(key, tag); ok && !strings.Contains(rest, "/") && !present[key] {
			if _, mine := src.Match(rest); mine {
				delete(r.offsets, key)
				delete(r.ids, key)
				delete(r.long, key)
			}
		}
	}
	r.mu.Unlock()
	src.MaxScan = 0
	var registered map[string]bool
	if src.Registered {
		registered = r.registered()
	}
	for _, name := range names {
		sandbox, _ := src.Match(name)
		t := tailed{key: tag + name, file: src.Prefix + name, sandbox: sandbox, capped: true, registered: registered}
		if ok, err := r.reportHostFile(ctx, src, d, name, t, first, now); err != nil || !ok {
			return err
		}
	}
	return nil
}

// listLogs returns the names in d's own entries that src reads. Nothing below
// d is looked at: a sandbox's home under the gateway directory may hold a
// file named like a log, and its lines are the guest's, not the host's.
func (r *Reporter) listLogs(d *os.Root, src Source, tag string) ([]string, error) {
	f, err := d.Open(".")
	if err != nil {
		return nil, err
	}
	ents, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if _, ok := src.Match(e.Name()); !ok {
			continue
		}
		if !e.Type().IsRegular() {
			r.warn(tag+e.Name(), fmt.Errorf("%s: %w", e.Name(), errRefused))
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

// reportHostFile sends what one host log gained. It reports false when the
// deployment refused the source's kind.
func (r *Reporter) reportHostFile(ctx context.Context, src Source, d *os.Root, name string, t tailed, first bool, now time.Time) (bool, error) {
	f, fi, err := openLog(d, name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.warn(t.key, err)
		}
		return true, nil
	}
	defer f.Close()
	id := idOf(fi)
	r.mu.Lock()
	off, held := r.offsets[t.key]
	was := r.ids[t.key]
	found := r.found
	r.mu.Unlock()
	switch {
	case !held && first && (!found || src.FromEnd):
		// With no State file this node has not reported before, and a log
		// it finds may hold months: it starts at the end and says so, as a
		// baseline does. A source with FromEnd does the same with a State
		// file, which may predate the source.
		off = fi.Size()
		r.skipToEnd(t, fi)
	case !held:
		// With a State file, a log it does not hold is new since then and is
		// read whole.
		off = 0
		r.moveTo(t.key, 0, id)
	case was.known() && id.known() && was != id:
		// The file under this name is not the one the offset is in.
		if src.Rotated != "" {
			ok, err := r.finishRotated(ctx, src, d, name+src.Rotated, was, t, now)
			if err != nil || !ok {
				return ok, err
			}
		}
		off = 0
		r.moveTo(t.key, 0, id)
	case !was.known():
		r.mu.Lock()
		r.ids[t.key] = id
		r.mu.Unlock()
	}
	if off > fi.Size() {
		// Cut short in place: it starts over.
		r.moveTo(t.key, 0, id)
	}
	// A notice goes before the lines that follow the gap it reports.
	if err := r.sendSkipped(ctx); err != nil {
		return false, err
	}
	return r.tail(ctx, src, f, t, now)
}

// skipToEnd sets t's offset to the end of its file, fi, and queues a notice
// for what the file holds: the first start of a node that has not reported
// before, whether a scan or a baseline finds it so.
func (r *Reporter) skipToEnd(t tailed, fi os.FileInfo) {
	if fi.Size() > 0 {
		r.skip(t, 0, fi.Size(), skipFirstStart)
	}
	r.moveTo(t.key, fi.Size(), idOf(fi))
}

// finishRotated sends the rest of the file an offset is in from its rotated
// name, rotated, when that is still the file. When it is not, the rest is
// gone, and a notice says from where. It reports false when the deployment
// refused the source's kind or the file is not finished.
func (r *Reporter) finishRotated(ctx context.Context, src Source, d *os.Root, rotated string, was fileID, t tailed, now time.Time) (bool, error) {
	f, fi, err := openLog(d, rotated)
	if err != nil || idOf(fi) != was {
		if f != nil {
			f.Close()
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.warn(t.key+src.Rotated, err)
		}
		r.mu.Lock()
		off := r.offsets[t.key]
		r.mu.Unlock()
		r.skip(t, off, -1, skipRotated)
		return true, nil
	}
	defer f.Close()
	return r.tail(ctx, src, f, t, now)
}

// tail sends f's complete lines past the offset of t, a batch at a time, and
// moves the offset only past a batch the Control Room answered for. It
// reports false when the deployment refused the source's kind.
func (r *Reporter) tail(ctx context.Context, src Source, f *os.File, t tailed, now time.Time) (bool, error) {
	for {
		r.mu.Lock()
		off := r.offsets[t.key]
		r.mu.Unlock()
		batch, _, err := r.scan(f, src, off, 0, t)
		if err != nil {
			r.warn(t.key, err)
			return true, nil
		}
		if len(batch) == 0 {
			r.mu.Lock()
			moved := r.offsets[t.key] != off
			r.mu.Unlock()
			if moved {
				// Past lines that send nothing, such as a broker's 200s:
				// a restart need not read them again.
				r.Save()
			}
			return true, nil
		}
		batch, err = r.send(ctx, src, batch, now)
		if err != nil || batch == nil {
			return false, err
		}
		r.mu.Lock()
		r.offsets[t.key] = batch[len(batch)-1].end
		r.mu.Unlock()
		r.Save()
	}
}

// moveTo sets where a host log's offset is and which file it is in.
func (r *Reporter) moveTo(key string, off int64, id fileID) {
	r.mu.Lock()
	r.offsets[key], r.ids[key] = off, id
	delete(r.long, key)
	r.mu.Unlock()
	r.Save()
}

// The reason words of a lines_skipped notice, as the Control Room's ingest
// takes them. Any other word, or a notice with a line, is stored as unparsed
// at high severity, so the notice would read as an attack, not a gap.
const (
	skipFirstStart = "skipped_at_first_start"
	skipRotated    = "rotated_file_not_found"
)

// skip queues a notice that the lines of t from offset from up to to (-1 when
// that is not known) were not sent. It is kept in State until the Control
// Room answers for it. The notice has no line: the offset and the parsed
// reason and skipped_to are the whole of it, the shape the ingest reads.
func (r *Reporter) skip(t tailed, from, to int64, reason string) {
	parsed := map[string]any{"reason": reason}
	if to >= 0 {
		parsed["skipped_to"] = to
	}
	if r.Notices != nil && !r.Notices(t.sandbox) {
		r.logf("controlroom: %s: lines from offset %d were not sent (%s); the notice is not this deployment's",
			t.file, from, reason)
		return
	}
	r.mu.Lock()
	r.skipped = append(r.skipped, Event{Kind: KindLinesSkipped, Sandbox: t.sandbox, File: t.file,
		Offset: from, Parsed: parsed})
	r.mu.Unlock()
	r.logf("controlroom: %s: lines from offset %d were not sent (%s)", t.file, from, reason)
}

// sendSkipped sends the queued notices. One the Control Room rejects is
// counted and dropped, as any rejected event is. One that Notices does not
// let go out is dropped unsent.
func (r *Reporter) sendSkipped(ctx context.Context) error {
	r.mu.Lock()
	if r.Notices != nil {
		kept := r.skipped[:0]
		for _, ev := range r.skipped {
			if r.Notices(ev.Sandbox) {
				kept = append(kept, ev)
			}
		}
		clear(r.skipped[len(kept):])
		r.skipped = kept
	}
	evs := r.skipped[:min(len(r.skipped), maxBatchEvents)]
	r.mu.Unlock()
	if len(evs) == 0 {
		return nil
	}
	res, err := r.Client.IngestEvents(ctx, evs)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.stats.Sent += len(evs)
	r.stats.Accepted += res.Accepted
	r.stats.Duplicates += res.Duplicates
	r.stats.Rejected += res.Rejected
	r.skipped = r.skipped[len(evs):]
	r.mu.Unlock()
	r.Save()
	return nil
}

// warn logs a refusal or a failure to read a host log once, not on every
// report, until it changes.
func (r *Reporter) warn(key string, err error) {
	r.mu.Lock()
	same := r.warned[key] == err.Error()
	r.warned[key] = err.Error()
	r.mu.Unlock()
	if !same {
		r.logf("controlroom: %v", err)
	}
}

// Baseline records where each host log ends now, when this node has no State
// file yet. A run calls it before it starts
// the agent and before it boots: the agent's first scan can come after the
// run wrote its journal line and its first broker and gateway lines, and with
// no State file the agent would skip those as history. With the file written
// here, the agent finds it and reads everything after this point.
//
// The file is created only when absent, so a second run or a live agent keeps
// the offsets it has.
func (r *Reporter) Baseline() error {
	if r.State == "" {
		return nil
	}
	if _, err := os.Lstat(r.State); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	r.mu.Lock()
	r.init()
	r.mu.Unlock()
	final := r.State
	base := final + ".base"
	r.State = base
	defer func() { r.State = final }()
	for _, src := range r.Sources {
		if src.host() {
			r.baselineHost(src)
		}
	}
	r.Save()
	defer os.Remove(base)
	// Link fails when the name exists, so a State file another process wrote
	// meanwhile is kept.
	if err := os.Link(base, final); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// baselineHost sets each log of src to its current end and queues a notice
// for what it holds.
func (r *Reporter) baselineHost(src Source) {
	tag := src.tag()
	d, err := openHostDir(src.Root, src.Dir)
	if err != nil {
		return
	}
	defer d.Close()
	names, err := r.listLogs(d, src, tag)
	if err != nil {
		return
	}
	for _, name := range names {
		f, fi, err := openLog(d, name)
		if err != nil {
			continue
		}
		f.Close()
		sandbox, _ := src.Match(name)
		r.skipToEnd(tailed{key: tag + name, file: src.Prefix + name, sandbox: sandbox, capped: true}, fi)
	}
}
