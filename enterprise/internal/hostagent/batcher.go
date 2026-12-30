// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// batcher signs each agent request as one statement of a connector's chain and
// keeps the deployment's receipt for it. It is the controlroom.Batcher the agent
// gives its Client: controlroom seals the two agent routes and the command result
// through it and reports each answer back, and the signing and the receipt
// journal live here, so controlroom keeps to the standard library.
//
// It is used from one goroutine at a time, but the lock is cheap and guards
// against a stray heartbeat racing a report, so the chain's pending head is
// never built twice at once.
type batcher struct {
	mu    sync.Mutex
	chain *hoststmt.Chain
	now   func() time.Time
	// connector and pub verify a receipt; journal is where verified and unverified
	// receipts are kept. A nil pub or journal turns receipt keeping off: the
	// chain still advances, nothing is written.
	connector string
	keyID     string // the pinned deployment key's id, recorded on each line
	// reportingKey is the id of the host's own signing key, recorded on each
	// line, since each login starts the batch sequence again.
	reportingKey string
	pub          *compsig.PublicKey
	journal      *receiptJournal
	logf         func(string, ...any)
	// last is the batch Accept settled, so keepReceipt can match the
	// deployment's receipt to it. Accept reads it from the chain's pending batch,
	// which may be one resent after a restart and not one this run sealed.
	last sealed
}

// sealed is what Accept remembers of the batch it settled, for the journal.
type sealed struct {
	route  string
	seq    int64
	digest string
	sentAt time.Time
}

// newBatcher wraps a chain as a controlroom.Batcher. connector, pub and journal
// are what the receipt keeper needs; a nil pub or empty journal keeps no receipt.
func newBatcher(chain *hoststmt.Chain, now func() time.Time, connector, keyID, reportingKey string, pub *compsig.PublicKey, journal string, logf func(string, ...any)) *batcher {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	b := &batcher{chain: chain, now: now, connector: connector, keyID: keyID, reportingKey: reportingKey, pub: pub, logf: logf}
	if journal != "" {
		b.journal = &receiptJournal{path: journal}
	}
	return b
}

// Seal builds and signs the next batch on route over payload, for a post to
// path. The chain keeps it pending, on disk, until it is settled.
func (b *batcher) Seal(route, path string, payload []byte) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Next(hoststmt.Route(route), path, payload, b.now())
}

// Pending is the batch Seal signed that is not yet settled, to resend as it is.
func (b *batcher) Pending() (string, []byte, string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.chain.PendingBatch()
	return p.Path, p.Body, p.ContentType, ok
}

// Accept advances the chain after the deployment took the pending batch, then
// keeps the receipt the answer carried, checked against that batch. A receipt
// that does not verify is kept with its reason and does not fail the report:
// the chain has already advanced, so the only effect of a bad receipt is a
// journal line that says so.
func (b *batcher) Accept(response []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.chain.PendingBatch()
	if err := b.chain.Accept(); err != nil {
		return err
	}
	if ok {
		b.last = sealed{route: string(p.Route), seq: p.Seq, digest: p.Digest, sentAt: p.SentAt}
	}
	b.keepReceipt(response)
	return nil
}

// Discard drops the pending batch after a refusal the deployment wrote nothing
// for.
func (b *batcher) Discard() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Discard()
}

// Resume adopts the head the deployment named in a 409: see
// controlroom.Batcher.
func (b *batcher) Resume(seq int64, digest string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chain.Resume(hoststmt.Head{Seq: seq, Digest: digest})
}

// keepReceipt verifies the receipt in response against the batch Accept settled
// and writes one journal line for it. An error only reaches the log: receipt
// keeping never fails a report.
func (b *batcher) keepReceipt(response []byte) {
	if b.pub == nil || b.journal == nil {
		return
	}
	line := ReceiptLine{
		BatchDigest:  b.last.digest,
		BatchSeq:     b.last.seq,
		Route:        b.last.route,
		SentAt:       b.last.sentAt.UTC().Format(time.RFC3339),
		Connector:    b.connector,
		KeyID:        b.keyID,
		ReportingKey: b.reportingKey,
	}
	if r, ok := receiptFromResponse(response); ok {
		line.Receipt = r
		if _, line.Reason = VerifyLine(line, b.connector, b.pub); line.Reason != "" {
			// Logged as well as kept, so the refusal is visible without reading
			// the journal.
			b.logf("kept a batch receipt for batch %d that does not verify: %s", b.last.seq, line.Reason)
		}
	} else {
		line.Reason = ReasonNone
	}
	if err := b.journal.append(line, b.now()); err != nil {
		b.logf("could not keep the batch receipt for batch %d: %s", b.last.seq, cleanReason(err))
	}
}

// receiptFromResponse reads the receipt from a batch answer, as the wire contract
// names it. ok is false when the answer carries none, as an older deployment
// sends.
func receiptFromResponse(response []byte) (*ReceiptBytes, bool) {
	var env struct {
		Receipt *ReceiptBytes `json:"receipt"`
	}
	if json.Unmarshal(response, &env) != nil || env.Receipt == nil {
		return nil, false
	}
	return env.Receipt, true
}
