// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"encoding/json"
	"errors"
	"time"
)

// NonceStore remembers the nonces of commands already acted on, so a command
// replayed inside its lifetime is refused. Check reads it and, on success,
// records the command's nonce until the command expires.
type NonceStore interface {
	// Seen reports whether the nonce was recorded and has not yet expired.
	Seen(nonce string) bool
	// Remember records the nonce until the time until, after which it may be
	// forgotten. It is called only after a command has otherwise verified.
	Remember(nonce string, until time.Time) error
}

// FileNonceStore keeps the nonces in a JSON file, so a command replayed after a
// restart is still refused. It keeps each nonce until the command's expires_at
// and drops expired ones when it next reads the file, so the file stays small.
// The file is written with the same rules as the chain head: atomically, 0600,
// through an os.Root that follows no symlink.
type FileNonceStore struct {
	dir  string
	file string
	// Clock is the clock used to drop expired nonces; nil means time.Now.
	Clock func() time.Time
}

// NewFileNonceStore is a store under dir, in one file named for the deployment
// so two deployments do not share a nonce set.
func NewFileNonceStore(dir, deployment string) *FileNonceStore {
	return &FileNonceStore{dir: dir, file: "nonces-" + shortHash(deployment) + ".json"}
}

type nonceState struct {
	V      int              `json:"v"`
	Nonces map[string]int64 `json:"nonces"`
}

func (s *FileNonceStore) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// load reads the file and drops nonces that have expired by now. A missing or
// unparsable file is an empty set, never an error: the worst a lost file does
// is let one already-verified command be acted on twice, and the command's own
// short lifetime bounds that.
func (s *FileNonceStore) load() map[string]int64 {
	out := map[string]int64{}
	blob, err := readState(s.dir, s.file)
	if err != nil {
		return out
	}
	var st nonceState
	if json.Unmarshal(blob, &st) != nil || st.V != 1 {
		return out
	}
	now := s.now().Unix()
	for n, exp := range st.Nonces {
		if exp > now {
			out[n] = exp
		}
	}
	return out
}

// Seen reports whether the nonce is recorded and unexpired.
func (s *FileNonceStore) Seen(nonce string) bool {
	_, ok := s.load()[nonce]
	return ok
}

// Remember records the nonce until until and writes the pruned set back.
func (s *FileNonceStore) Remember(nonce string, until time.Time) error {
	if nonce == "" {
		return errors.New("the nonce is empty")
	}
	nonces := s.load()
	nonces[nonce] = until.Unix()
	blob, err := json.Marshal(nonceState{V: 1, Nonces: nonces})
	if err != nil {
		return err
	}
	return writeState(s.dir, s.file, blob)
}

// MemoryNonceStore keeps nonces in memory, for a caller that does not persist
// across a restart. It drops expired nonces as it reads them.
type MemoryNonceStore struct {
	nonces map[string]time.Time
}

// NewMemoryNonceStore is an empty in-memory store.
func NewMemoryNonceStore() *MemoryNonceStore {
	return &MemoryNonceStore{nonces: map[string]time.Time{}}
}

// Seen reports whether the nonce is recorded and unexpired.
func (s *MemoryNonceStore) Seen(nonce string) bool {
	until, ok := s.nonces[nonce]
	return ok && time.Now().Before(until)
}

// Remember records the nonce until until.
func (s *MemoryNonceStore) Remember(nonce string, until time.Time) error {
	s.nonces[nonce] = until
	return nil
}

var _ NonceStore = (*FileNonceStore)(nil)
var _ NonceStore = (*MemoryNonceStore)(nil)
