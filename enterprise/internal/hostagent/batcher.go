// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// batcher signs each agent request as one statement of a connector's chain. It
// is the controlroom.Batcher the agent gives its Client: controlroom seals the
// two agent routes through it and reports each answer back, and the signing
// lives here, so controlroom keeps to the standard library.
//
// It is used from one goroutine at a time, but the lock is cheap and guards
// against a stray heartbeat racing a report, so the chain's pending head is
// never built twice at once.
type batcher struct {
	mu    sync.Mutex
	chain *hoststmt.Chain
	now   func() time.Time
}

// newBatcher wraps a chain as a controlroom.Batcher with the clock now.
func newBatcher(chain *hoststmt.Chain, now func() time.Time) *batcher {
	return &batcher{chain: chain, now: now}
}

// Seal builds and signs the next batch on route over payload.
func (b *batcher) Seal(route string, payload []byte) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Next(hoststmt.Route(route), payload, b.now())
}

// Accept advances the chain after the deployment took the sealed batch.
func (b *batcher) Accept() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Accept()
}

// Resume adopts the head the deployment named in a 409 batch_head_mismatch.
func (b *batcher) Resume(seq int64, digest string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Resume(hoststmt.Head{Seq: seq, Digest: digest})
}
