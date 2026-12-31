package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/broker"
	"github.com/brig-sh/brig/internal/injector"
)

// maxRevokeText bounds the by and reason of a revocation, and of the end of a
// route. They are written to the audit log and to revoked.json or
// routeends.json, and a refusal of a revoked sandbox names them.
const maxRevokeText = 256

// loadRevoked reads the revocations recorded in dir. A missing file is none.
// A file that does not parse stops the broker: reading it as empty would
// serve every sandbox it revokes.
func loadRevoked(dir string) (map[string]injector.Revocation, error) {
	path := filepath.Join(dir, injector.RevokedName)
	f, err := openExisting(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]injector.Revocation{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var list []injector.Revocation
	if err := json.NewDecoder(f).Decode(&list); err != nil {
		return nil, fmt.Errorf("the revocations in %s do not parse, so the broker does not start: %w. "+
			"Fix the file, or stop the broker and remove the file to reinstate every sandbox it names", path, err)
	}
	out := make(map[string]injector.Revocation, len(list))
	for _, r := range list {
		if err := broker.ValidID(r.ID); err != nil {
			return nil, fmt.Errorf("the revocations in %s name a sandbox that is not valid: %w", path, err)
		}
		out[r.ID] = r
	}
	return out, nil
}

// openExisting opens a file of the broker's own for reading, refusing a link
// and a file someone else can read.
func openExisting(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := checkPrivate(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// saveRevoked writes the revocations whole. s.mu is held.
func (s *server) saveRevoked() error {
	list := s.revocations()
	blob, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeReplace(filepath.Join(s.cfg.dir, injector.RevokedName), append(blob, '\n'))
}

// revocations lists the revocations by id. s.mu is held.
func (s *server) revocations() []injector.Revocation {
	list := make([]injector.Revocation, 0, len(s.revoked))
	for _, r := range s.revoked {
		list = append(list, r)
	}
	slices.SortFunc(list, func(a, b injector.Revocation) int { return strings.Compare(a.ID, b.ID) })
	return list
}

// revokedRefusal is the refusal of a registration of a revoked sandbox. It
// names the revocation and how to lift it.
func revokedRefusal(r injector.Revocation) string {
	msg := fmt.Sprintf("sandbox %s: its broker access was revoked at %s", r.ID, r.At.UTC().Format(time.RFC3339))
	if r.By != "" {
		msg += " by " + r.By
	}
	if r.Reason != "" {
		msg += " (" + r.Reason + ")"
	}
	if r.Scope == injector.ScopeBoot {
		return msg + fmt.Sprintf(" for this boot of it, and stays revoked until `brig stop` ends that boot "+
			"and it runs again, or `brig broker reinstate %s`", r.ID)
	}
	return msg + fmt.Sprintf(", and stays revoked until `brig broker reinstate %s`", r.ID)
}

// cleanText is the by or the reason of a request, on one line and bounded.
func cleanText(s string) (string, error) {
	if len(s) > maxRevokeText {
		return "", fmt.Errorf("by and reason are at most %d bytes", maxRevokeText)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", errors.New("by and reason are one line of text")
	}
	return s, nil
}

// revokeSandbox removes a sandbox as removeSandbox does, drops it from every
// guest service, and records that its broker access is revoked, so every
// registration of it is refused until it is reinstated. The record is
// written to disk before the answer. A new revocation the broker could not
// record is answered 500 and is not held, with the sandbox removed all the
// same; a sandbox already revoked keeps its earlier record.
//
// A revocation scoped to a boot is also lifted by the next fresh boot of the
// sandbox, the first run after brig stopped or removed it because a person
// asked. An unscoped revoke of a sandbox revoked for its boot replaces that
// record with a lasting one, and is not answered as already revoked: the
// boot lift would otherwise end what this revoke asked to hold. A revoke
// scoped to a boot never narrows a lasting one. A revoke scoped to a boot, of
// a sandbox revoked for its boot, is answered as already revoked and records
// its own time, by and reason.
func (s *server) revokeSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := broker.ValidID(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req injector.RevokeRequest
	if !decode(w, r, &req) {
		return
	}
	by, err := cleanText(req.By)
	if err == nil {
		req.Reason, err = cleanText(req.Reason)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Scope != "" && req.Scope != injector.ScopeBoot {
		http.Error(w, fmt.Sprintf("a revoke's scope is empty or %q, not %q", injector.ScopeBoot, req.Scope),
			http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	removed, _ := s.forget(id)
	// forget keeps the guest services, which brig rm drops in a call of
	// their own. A revoke drops them here, so their tokens fail from the
	// next request on and a broker that serves nothing else is idle.
	for _, kind := range slices.Sorted(maps.Keys(s.services)) {
		if s.unregisterServiceLocked(kind, id) {
			removed = true
		}
	}
	remaining := s.registered()
	old, held := s.revoked[id]
	widened := held && old.Scope == injector.ScopeBoot && req.Scope == ""
	// A boot revoke of a sandbox revoked for its boot is the same kind of
	// record, but its time is not. The boot lift compares the time with the
	// end of a boot, so a record that kept the first time could be lifted by
	// the end of a boot older than the one this revoke was sent for.
	renewed := held && old.Scope == injector.ScopeBoot && req.Scope == injector.ScopeBoot
	already := held && !widened
	rev := old
	if !already || renewed {
		rev = injector.Revocation{ID: id, At: s.clock().UTC(), By: by, Reason: req.Reason, Scope: req.Scope}
		s.revoked[id] = rev
	}
	err = s.saveRevoked()
	if err != nil && (!already || renewed) {
		// The file does not name it, or names it for its boot alone, or with
		// its earlier time, so the next broker would not hold this record:
		// keep this one in step with the file, as a failed reinstatement does,
		// so the 500 below is true of what this broker enforces.
		if held {
			s.revoked[id] = old
		} else {
			delete(s.revoked, id)
		}
	}
	s.mu.Unlock()
	if err != nil {
		s.logger.Printf("could not record the revocation of %s: %v", id, err)
		msg := "its revocation could not be recorded, so nothing was revoked"
		switch {
		case widened:
			msg = "its revocation for this boot still stands, and could not be made lasting"
		case already:
			msg = "it was already revoked, that revocation still stands, and this one was not saved"
		}
		http.Error(w, fmt.Sprintf("sandbox %s was removed, and %s: %v", id, msg, err),
			http.StatusInternalServerError)
		return
	}
	s.auditLog.Info("revoke", "sandbox", id, "by", rev.By, "reason", rev.Reason, "scope", rev.Scope,
		"removed", removed, "already", already, "widened", widened, "renewed", renewed)
	reply(w, injector.RevokeResponse{Removed: removed, Remaining: remaining, Already: already, Revocation: rev})
}

// reinstateSandbox lifts a sandbox's revocation. The next run of the
// sandbox registers it again, with a new key.
func (s *server) reinstateSandbox(w http.ResponseWriter, r *http.Request) {
	s.reinstate(w, r, nil)
}

// reinstateBoot lifts a sandbox's revocation only when it is scoped to a
// boot, and leaves a lasting one. A fresh boot of the sandbox sends it, with
// the time the boot before it ended, and only a revocation recorded at or
// before that time is lifted. The name is all the broker knows of a boot: a
// run that saw the old boot end, and lifts after another run booted the name
// again and that boot was revoked, would otherwise lift the revocation of
// the newer boot. A lift without the time lifts nothing and is a 400.
func (s *server) reinstateBoot(w http.ResponseWriter, r *http.Request) {
	before, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get(injector.BootLiftBefore))
	if err != nil {
		http.Error(w, fmt.Sprintf("a boot lift names when the old boot ended, as %s=<RFC 3339 time>: %v",
			injector.BootLiftBefore, err), http.StatusBadRequest)
		return
	}
	s.reinstate(w, r, &before)
}

// reinstate lifts the revocation of the sandbox the path names. With
// bootBefore, it lifts only one scoped to a boot and recorded at or before
// that time.
func (s *server) reinstate(w http.ResponseWriter, r *http.Request, bootBefore *time.Time) {
	id := r.PathValue("id")
	if err := broker.ValidID(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	old, ok := s.revoked[id]
	if bootBefore != nil && (old.Scope != injector.ScopeBoot || old.At.After(*bootBefore)) {
		ok = false
	}
	var err error
	if ok {
		delete(s.revoked, id)
		if err = s.saveRevoked(); err != nil {
			// The file still names it, so the next broker would revoke it
			// again: keep this one in step with the file.
			s.revoked[id] = old
		}
	}
	s.mu.Unlock()
	if err != nil {
		http.Error(w, fmt.Sprintf("sandbox %s: the reinstatement could not be recorded: %v", id, err),
			http.StatusInternalServerError)
		return
	}
	if ok {
		s.auditLog.Info("reinstate", "sandbox", id, "scope", old.Scope)
	}
	reply(w, injector.ReinstateResponse{Reinstated: ok})
}

// clock is cfg.now, or time.Now.
func (s *server) clock() time.Time {
	if s.cfg.now != nil {
		return s.cfg.now()
	}
	return time.Now()
}
