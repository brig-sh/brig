// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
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
// signs the next batch but does not move the head, and Accept moves it. A batch
// that was built but whose send failed is thus never counted, so the next batch
// does not leave a gap the server would reject.
type Chain struct {
	dir       string
	file      string
	connector string
	machineID string
	signer    Signer

	head    Head
	pending *Head
}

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
// disk that no longer verifies.
func NewChain(dir, connector, machineID string, signer Signer) (*Chain, error) {
	if connector == "" || machineID == "" {
		return nil, errors.New("the connector and machine id are required")
	}
	if signer == nil {
		return nil, errors.New("a signer is required")
	}
	c := &Chain{
		dir:       dir,
		file:      "chain-" + shortHash(connector) + ".json",
		connector: connector,
		machineID: machineID,
		signer:    signer,
	}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Chain) load() error {
	blob, err := readState(c.dir, c.file)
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

// Head is the current head of the chain.
func (c *Chain) Head() Head { return c.head }

// Pending is the batch Next last built but Accept has not yet made the head, if
// one stands. The reporting agent reads it to learn the sequence and digest of
// the batch it just sent, so it can match the deployment's receipt to it.
func (c *Chain) Pending() (Head, bool) {
	if c.pending == nil {
		return Head{}, false
	}
	return *c.pending, true
}

// Next builds and signs the next batch on route over payload and returns the
// request body and its content type. It does not move the head: the caller
// calls Accept once the batch is sent. Calling Next again before Accept builds
// the same sequence number afresh.
func (c *Chain) Next(route Route, payload []byte, now time.Time) (body []byte, contentType string, err error) {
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
	c.pending = &Head{Seq: seq, Digest: digestOf(statement)}
	return body, contentType, nil
}

// Accept moves the head to the batch Next last built and writes it to disk. It
// is an error to call Accept when no batch is pending.
func (c *Chain) Accept() error {
	if c.pending == nil {
		return errors.New("no batch is pending to accept")
	}
	next := *c.pending
	if err := c.persist(next); err != nil {
		return err
	}
	c.head = next
	c.pending = nil
	return nil
}

// Resume adopts the head the server named in a 409 batch_head_mismatch, so the
// next batch follows the server's record rather than this host's. It writes the
// head to disk and drops any pending batch, which was built on the old head.
func (c *Chain) Resume(head Head) error {
	if !validHead(head.Seq, head.Digest) {
		return errors.New("the head to resume from is not valid")
	}
	if err := c.persist(head); err != nil {
		return err
	}
	c.head = head
	c.pending = nil
	return nil
}

func (c *Chain) persist(h Head) error {
	blob, err := json.Marshal(chainState{V: 1, Connector: c.connector, Seq: h.Seq, Digest: h.Digest})
	if err != nil {
		return err
	}
	return writeState(c.dir, c.file, blob)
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

// shortHash is the first 16 hex digits of the SHA-256 of s, a filesystem-safe
// stand-in for a connector id in a file name.
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}
