// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"sync"

	"github.com/brig-sh/brig/internal/secret/hostrecord"
)

// NewMemoryStore is a Store that keeps its records in memory. Tests of other
// packages use it, so that none of them touches the keychain.
func NewMemoryStore() Store { return NewStore(&memBlobs{items: map[string][]byte{}}) }

type memBlobs struct {
	mu    sync.Mutex
	items map[string][]byte
}

func (m *memBlobs) Save(url string, v []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[url] = append([]byte(nil), v...)
	return nil
}

func (m *memBlobs) Load(url string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[url]
	if !ok {
		return nil, hostrecord.ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (m *memBlobs) Delete(url string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[url]; !ok {
		return hostrecord.ErrNotFound
	}
	delete(m.items, url)
	return nil
}
