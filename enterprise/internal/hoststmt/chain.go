// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

// Head is where a chain stands: the sequence number of the last statement sent
// and the digest of that statement. A fresh chain has seq 0 and an empty
// digest, so its first batch is seq 1 with an empty prev.
type Head struct {
	Seq    int64  `json:"seq"`
	Digest string `json:"digest"`
}

// Chain keeps one connector's ordered run of batch statements across both
// routes. It holds the head on disk so a restart continues the same chain, and
// it advances only when the caller confirms a batch was sent: Next builds and
// signs the next batch but does not move the head, and Accept moves it.
//
// Once Next has signed a statement for a seq, no other statement for that seq
// is signed until the server settles it. A send that got no answer may still
// have reached the server, which then holds that statement as its head; a
// second, different statement for the same seq is a fork by the server's rules,
// and the server turns the host's key off for it. So the signed batch is kept
// whole, on disk beside the head, and is what the caller resends until Accept,
// Resume or Discard settles it.
type Chain struct {
	dir         string
	file        string
	pendingFile string
	connector   string
	machineID   string
	signer      Signer

	head    Head
	pending *PendingBatch
}

// ErrBatchPending is Next refusing to sign while a batch it signed is not yet
// settled. The caller resends the pending batch and settles it first.
var ErrBatchPending = errors.New("a signed batch is pending; it must be settled before another is signed")

// PendingBatch is a batch Next signed that the server has not settled: what it
// was sent to, and the exact bytes, so a resend is the same statement.
type PendingBatch struct {
	Route       Route
	Path        string
	Body        []byte
	ContentType string
	Seq         int64
	Prev        string
	Digest      string
	SentAt      time.Time
}

// pendingState is the pending batch as kept on disk, beside the head.
type pendingState struct {
	V           int       `json:"v"`
	Connector   string    `json:"connector"`
	Route       Route     `json:"route"`
	Path        string    `json:"path"`
	Body        string    `json:"body"`
	ContentType string    `json:"content_type"`
	Seq         int64     `json:"seq"`
	Prev        string    `json:"prev"`
	Digest      string    `json:"digest"`
	SentAt      time.Time `json:"sent_at"`
}

// maxPendingFile bounds the pending batch file. It holds a whole request body,
// and a batch payload may be up to 1 MiB, base64 in the envelope; the head's
// bound would refuse a batch the reporter is allowed to build.
const maxPendingFile = 4 << 20

// chainState is the head as kept on disk, one file per connector.
type chainState struct {
	V         int    `json:"v"`
	Connector string `json:"connector"`
	Seq       int64  `json:"seq"`
	Digest    string `json:"digest"`
}

// NewChain opens the chain of one connector under dir, loading its head if a
// state file is there. dir is the directory the head file lives in; a file that
// is missing is a fresh chain, and one that does not parse or names another
// connector is treated as fresh rather than an error, the same as a lease on
// disk that no longer verifies. A pending batch kept beside the head is loaded
// too, so the first post after a restart resends it (see loadPending).
func NewChain(dir, connector, machineID string, signer Signer) (*Chain, error) {
	if connector == "" || machineID == "" {
		return nil, errors.New("the connector and machine id are required")
	}
	if signer == nil {
		return nil, errors.New("a signer is required")
	}
	c := &Chain{
		dir:         dir,
		file:        "chain-" + ShortHash(connector) + ".json",
		pendingFile: "chain-" + ShortHash(connector) + ".pending.json",
		connector:   connector,
		machineID:   machineID,
		signer:      signer,
	}
	if err := c.load(); err != nil {
		return nil, err
	}
	if err := c.loadPending(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Chain) load() error {
	blob, err := ReadFile(c.dir, c.file, maxStateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		// A symlink at the path, or an I/O error, is a real failure: a chain
		// that silently restarted at seq 1 would be rejected by the server for
		// the rest of its life.
		return err
	}
	var st chainState
	if json.Unmarshal(blob, &st) != nil || st.V != 1 || st.Connector != c.connector {
		return nil
	}
	if !validHead(st.Seq, st.Digest) {
		return nil
	}
	c.head = Head{Seq: st.Seq, Digest: st.Digest}
	return nil
}

func (c *Chain) loadPending() error {
	blob, err := ReadFile(c.dir, c.pendingFile, maxPendingFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// A pending file that does not parse is an error, as an unreadable head is,
	// and not a fresh start as a head that does not parse is. The batch in it
	// may already be the server's head; dropping it would let Next sign a
	// second statement for its seq, the fork this file exists to prevent. The
	// agent stops and says so instead of reporting into a key that is turned
	// off. The path and the content type are checked as Next wrote them: the
	// resend carries the host key, so a file edited to name another path
	// would send the signed batch, with that key, to another route.
	var st pendingState
	if json.Unmarshal(blob, &st) != nil || st.V != 1 || st.Connector != c.connector ||
		!st.Route.valid() || !validBatchPath(st.Route, st.Path) || st.Body == "" || st.ContentType != ContentType ||
		st.Seq < 1 || !validHead(st.Seq-1, st.Prev) || !validDigest(st.Digest) {
		return errors.New("the pending batch file does not parse")
	}
	// A batch that does not follow the head was settled: Accept and Resume
	// write the head before they remove this file, so a stop between the two
	// leaves it behind the head. The next Next writes over it.
	if st.Seq != c.head.Seq+1 || st.Prev != c.head.Digest {
		return nil
	}
	c.pending = &PendingBatch{
		Route:       st.Route,
		Path:        st.Path,
		Body:        []byte(st.Body),
		ContentType: st.ContentType,
		Seq:         st.Seq,
		Prev:        st.Prev,
		Digest:      st.Digest,
		SentAt:      st.SentAt,
	}
	return nil
}

// Pending is the seq and digest of the batch Next last built and the server has
// not yet settled, if one stands.
func (c *Chain) Pending() (Head, bool) {
	if c.pending == nil {
		return Head{}, false
	}
	return Head{Seq: c.pending.Seq, Digest: c.pending.Digest}, true
}

// PendingBatch is the whole batch Next last built and the server has not yet
// settled, if one stands: the caller resends its bytes to its path, and
// matches the deployment's receipt to it.
func (c *Chain) PendingBatch() (PendingBatch, bool) {
	if c.pending == nil {
		return PendingBatch{}, false
	}
	p := *c.pending
	p.Body = append([]byte(nil), p.Body...)
	return p, true
}

// Next builds and signs the next batch on route over payload, for a post to
// path, and returns the request body and its content type. It does not move
// the head: the caller calls Accept once the server took the batch. It writes
// the batch to disk before it returns it, so a restart resends the same bytes,
// and while that batch stands it refuses with ErrBatchPending and signs
// nothing: a second statement for one seq is a fork.
func (c *Chain) Next(route Route, path string, payload []byte, now time.Time) (body []byte, contentType string, err error) {
	if c.pending != nil {
		return nil, "", ErrBatchPending
	}
	if !validBatchPath(route, path) {
		return nil, "", errors.New("the request path is not the route's")
	}
	seq := c.head.Seq + 1
	statement, err := Build(c.connector, c.machineID, route, seq, c.head.Digest, payload, c.signer.Custody(), c.signer.KeyID(), now)
	if err != nil {
		return nil, "", err
	}
	signature, err := c.signer.Sign(statement)
	if err != nil {
		return nil, "", err
	}
	body, contentType, err = Envelope(statement, signature, payload)
	if err != nil {
		return nil, "", err
	}
	p := PendingBatch{
		Route:       route,
		Path:        path,
		Body:        body,
		ContentType: contentType,
		Seq:         seq,
		Prev:        c.head.Digest,
		Digest:      Digest(statement),
		SentAt:      now,
	}
	blob, err := json.Marshal(pendingState{
		V: 1, Connector: c.connector, Route: p.Route, Path: p.Path, Body: string(p.Body),
		ContentType: p.ContentType, Seq: p.Seq, Prev: p.Prev, Digest: p.Digest, SentAt: p.SentAt,
	})
	if err != nil {
		return nil, "", err
	}
	// A batch that could not be read back after a restart is not sent, so it
	// is never a statement the server holds and this host cannot resend.
	if len(blob) > maxPendingFile {
		return nil, "", errors.New("the batch is larger than the pending file bound")
	}
	if err := WriteFile(c.dir, c.pendingFile, blob); err != nil {
		return nil, "", err
	}
	c.pending = &p
	return body, contentType, nil
}

// Accept moves the head to the batch Next last built and writes it to disk. It
// is an error to call Accept when no batch is pending.
func (c *Chain) Accept() error {
	if c.pending == nil {
		return errors.New("no batch is pending to accept")
	}
	next := Head{Seq: c.pending.Seq, Digest: c.pending.Digest}
	if err := c.persist(next); err != nil {
		return err
	}
	c.head = next
	return c.dropPending()
}

// Resume adopts the head the server named in a 409 batch_head_mismatch, so the
// next batch follows the server's record rather than this host's. It writes the
// head to disk and drops any pending batch, which was built on the old head and
// which the server has refused.
func (c *Chain) Resume(head Head) error {
	if !validHead(head.Seq, head.Digest) {
		return errors.New("the head to resume from is not valid")
	}
	if err := c.persist(head); err != nil {
		return err
	}
	c.head = head
	return c.dropPending()
}

// Discard drops the pending batch without moving the head, after the server
// refused it with a 4xx other than 408, 409 and 429. The server writes nothing
// for such a refusal, so a new statement for the same seq is not a fork. It is
// an error to call Discard when no batch is pending.
func (c *Chain) Discard() error {
	if c.pending == nil {
		return errors.New("no batch is pending to discard")
	}
	return c.dropPending()
}

// dropPending removes the pending batch file, then forgets the batch. The file
// goes first, so a batch is never forgotten here while the disk still holds it
// as pending: if the remove fails, the batch stands and the next post resends
// it, which the server answers as it did the first time.
func (c *Chain) dropPending() error {
	root, err := os.OpenRoot(c.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// Remove takes away the name and never follows a link planted there.
	if err := root.Remove(c.pendingFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c.pending = nil
	return nil
}

func (c *Chain) persist(h Head) error {
	blob, err := json.Marshal(chainState{V: 1, Connector: c.connector, Seq: h.Seq, Digest: h.Digest})
	if err != nil {
		return err
	}
	return WriteFile(c.dir, c.file, blob)
}

// validHead reports whether a seq and digest are a coherent head: seq 0 with an
// empty digest, or a positive seq with a sha256 digest.
func validHead(seq int64, digest string) bool {
	switch {
	case seq < 0:
		return false
	case seq == 0:
		return digest == ""
	default:
		return validDigest(digest)
	}
}

// ShortHash is the first 16 hex digits of the SHA-256 of s, a filesystem-safe
// stand-in for a connector id or a deployment URL in a file name. The host
// files of a deployment are all named by it.
func ShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// validBatchPath reports whether path is the one route is posted to:
// /agent/sandboxes, /agent/events, or /agent/commands/<id>/result for an id
// of letters, digits, '-', '_' and '.', at most 128 of them, and not a dot
// segment. It is the same set controlroom.ValidCommandID allows, kept here
// because a pending batch is resent with the host key to the path it names.
func validBatchPath(route Route, path string) bool {
	switch route {
	case RouteSandboxes:
		return path == "/agent/sandboxes"
	case RouteEvents:
		return path == "/agent/events"
	case RouteResult:
		id, ok := strings.CutPrefix(path, "/agent/commands/")
		if !ok {
			return false
		}
		id, ok = strings.CutSuffix(id, "/result")
		if !ok || id == "" || len(id) > 128 || id == "." || id == ".." {
			return false
		}
		for _, r := range id {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			default:
				return false
			}
		}
		return true
	}
	return false
}
