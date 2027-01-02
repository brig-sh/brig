// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package batchsign signs a Control Room reporter's batches as one chain, for
// a reporter that is not brig itself: the introspection warden reports under a
// brig_warden connector whose key brig host introspection enable made, and a
// deployment refuses an unsigned batch from a keyed connector.
//
// controlroom keeps to the standard library so the warden can link it without
// linking brig; signing cannot, since the composite signature needs circl. So
// the signer is this package, beside controlroom: a reporter that signs links
// it, and controlroom itself stays as it is. It links the standard library,
// enterprise/internal/compsig and enterprise/internal/hoststmt, and nothing
// else from brig (arch_test.go).
package batchsign

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// KeyFileVersion is the version of the key file this build reads and writes.
const KeyFileVersion = 1

// maxKeyFile bounds the key file: a composite private key in base64 and three
// short names.
const maxKeyFile = 16 << 10

// KeyFile is the warden's signing key file: the connector and machine its
// batches name, the key's id and the composite private key. brig host
// introspection enable writes it 0600 in the warden's state directory; it is
// never put in an argument or an environment.
type KeyFile struct {
	V          int    `json:"v"`
	Connector  string `json:"connector"`
	MachineID  string `json:"machine_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"`
}

// ErrKeyFile is a key file that cannot be used: a link in its place, a mode
// that lets others read it, a version this build does not know, or a key that
// does not parse or is not the one the file names.
var ErrKeyFile = errors.New("batchsign: the signing key file cannot be used")

// Marshal is the key file's bytes, as Open reads them.
func (k KeyFile) Marshal() ([]byte, error) {
	k.V = KeyFileVersion
	b, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Read reads and checks the key file at path. The file is opened through an
// os.Root of its directory, so a link in its place is refused, and a mode
// with any group or other bit is refused, as brig-warden-start refuses one for
// the agent key.
func Read(path string) (KeyFile, *compsig.PrivateKey, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return KeyFile{}, nil, fmt.Errorf("%w: %v", ErrKeyFile, err)
	}
	defer root.Close()
	name := filepath.Base(path)
	fi, err := root.Lstat(name)
	if err != nil {
		return KeyFile{}, nil, fmt.Errorf("%w: %v", ErrKeyFile, err)
	}
	if !fi.Mode().IsRegular() {
		return KeyFile{}, nil, fmt.Errorf("%w: %s is not a regular file", ErrKeyFile, path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return KeyFile{}, nil, fmt.Errorf("%w: %s is mode %o, open to others", ErrKeyFile, path, fi.Mode().Perm())
	}
	f, err := root.Open(name)
	if err != nil {
		return KeyFile{}, nil, fmt.Errorf("%w: %v", ErrKeyFile, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(raw) > maxKeyFile {
		return KeyFile{}, nil, fmt.Errorf("%w: %s cannot be read", ErrKeyFile, path)
	}
	var k KeyFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil || k.V != KeyFileVersion || k.Connector == "" || k.MachineID == "" {
		return KeyFile{}, nil, fmt.Errorf("%w: %s is not a version %d key file", ErrKeyFile, path, KeyFileVersion)
	}
	key, err := compsig.ParsePrivateKeyString(k.PrivateKey)
	if err != nil || key.KeyID() != k.KeyID {
		return KeyFile{}, nil, fmt.Errorf("%w: the key in %s is not key %s", ErrKeyFile, path, k.KeyID)
	}
	return k, key, nil
}

// Batcher signs each post as the next statement of the connector's chain. It
// implements controlroom.Batcher. The chain head is kept beside the key file,
// so a restart continues the chain instead of forking it.
type Batcher struct {
	mu    sync.Mutex
	chain *hoststmt.Chain
	now   func() time.Time
}

// Open reads the key file at path and opens its chain in the same directory.
func Open(path string) (*Batcher, error) {
	k, key, err := Read(path)
	if err != nil {
		return nil, err
	}
	chain, err := hoststmt.NewChain(filepath.Dir(path), k.Connector, k.MachineID, hoststmt.NewMemorySigner(key))
	if err != nil {
		return nil, err
	}
	return &Batcher{chain: chain, now: time.Now}, nil
}

// Seal builds and signs the next batch on route over payload, for a post to
// path. The head moves only on Accept, and the batch stays pending, on disk,
// until it is settled.
func (b *Batcher) Seal(route, path string, payload []byte) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Next(hoststmt.Route(route), path, payload, b.now())
}

// Pending is the batch Seal signed that is not yet settled, to resend as it is.
func (b *Batcher) Pending() (string, []byte, string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.chain.PendingBatch()
	return p.Path, p.Body, p.ContentType, ok
}

// Accept advances the chain after the deployment took the sealed batch.
func (b *Batcher) Accept([]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Accept()
}

// Resume adopts the head the deployment named in a 409: see
// controlroom.Batcher.
func (b *Batcher) Resume(seq int64, digest string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Resume(hoststmt.Head{Seq: seq, Digest: digest})
}

// Discard drops the pending batch after a refusal the deployment wrote nothing
// for.
func (b *Batcher) Discard() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Discard()
}
