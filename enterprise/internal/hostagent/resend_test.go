// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// forkRoom is a deployment that applies the server's rule for a batch's seq:
// the next seq on its head is taken, a resend of its head or of a recent batch
// is answered with the first answer and stores nothing again, and any other
// statement for a seq it already has is a fork, which turns the key off. A
// batch that does not follow the head is a 409 batch_head_mismatch.
type forkRoom struct {
	t      *testing.T
	pub    *compsig.PublicKey
	expect batchExpect
	key    compsigtest.Key // signs the receipt of each batch taken

	mu     sync.Mutex
	head   hoststmt.Head
	taken  map[int64]takenBatch
	bodies [][]byte // every batch request body, in arrival order
	events []controlroom.Event
	forked bool
	// drop is how many batches to take and then answer by closing the
	// connection, as a deployment whose answer is lost does.
	drop int
	// fail is a list of statuses to answer the next batches with before they
	// are looked at, so nothing is stored for them.
	fail []int
}

type takenBatch struct {
	digest string
	answer []byte
}

func newForkRoom(t *testing.T, e *env) *forkRoom {
	pub, err := compsig.ParsePublicKey(e.reportPub)
	if err != nil {
		t.Fatal(err)
	}
	return &forkRoom{
		t:      t,
		pub:    pub,
		expect: batchExpect{Connector: testConnector, MachineID: testMachine, KeyID: e.rec.ReportingKeyID},
		key:    e.signer,
		taken:  map[int64]takenBatch{},
	}
}

func (f *forkRoom) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	f.bodies = append(f.bodies, body)
	if f.forked {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if len(f.fail) > 0 {
		status := f.fail[0]
		f.fail = f.fail[1:]
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":{"code":"refused","message":"not taken"}}`)
		return
	}
	stmt, _, payload, err := openBatch(body, f.pub, f.expect)
	if err != nil {
		f.t.Errorf("a request is not a signed batch: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var st struct {
		Seq  int64  `json:"seq"`
		Prev string `json:"prev"`
	}
	if err := json.Unmarshal(stmt, &st); err != nil {
		f.t.Fatal(err)
	}
	digest := hoststmt.Digest(stmt)
	if st.Seq <= f.head.Seq {
		if prior, ok := f.taken[st.Seq]; ok && prior.digest == digest {
			_, _ = w.Write(prior.answer)
			return
		}
		f.forked = true
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"code":"connector.forked"}`)
		return
	}
	if st.Seq != f.head.Seq+1 || st.Prev != f.head.Digest {
		w.WriteHeader(http.StatusConflict)
		b, _ := json.Marshal(map[string]any{"code": "batch_head_mismatch", "head": f.head})
		_, _ = w.Write(b)
		return
	}
	var in struct {
		Events []controlroom.Event `json:"events"`
	}
	_ = json.Unmarshal(payload, &in)
	f.events = append(f.events, in.Events...)
	answer := receiptResponse(f.key, "acct-1", testConnector, st.Seq, digest, 0, 0, testNow)
	f.taken[st.Seq] = takenBatch{digest: digest, answer: answer}
	f.head = hoststmt.Head{Seq: st.Seq, Digest: digest}
	if f.drop > 0 {
		f.drop--
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			f.t.Fatal(err)
		}
		conn.Close()
		return
	}
	_, _ = w.Write(answer)
}

// stmtSeq is the seq of a signed batch body.
func stmtSeq(t *testing.T, body []byte, pub *compsig.PublicKey, want batchExpect) int64 {
	t.Helper()
	stmt, _, _, err := openBatch(body, pub, want)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Seq int64 `json:"seq"`
	}
	if err := json.Unmarshal(stmt, &st); err != nil {
		t.Fatal(err)
	}
	return st.Seq
}

// agentClient is the client and batcher an agent builds at start, over the
// chain kept in dir, posting to srv.
func agentClient(t *testing.T, e *env, srv *httptest.Server, dir, journal string) *controlroom.Client {
	t.Helper()
	rk, err := compsig.ParsePrivateKeyString(e.rec.ReportingKey)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := hoststmt.NewChain(dir, testConnector, testMachine, hoststmt.NewMemorySigner(rk))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := compsig.ParsePublicKey(e.signer.Public)
	if err != nil {
		t.Fatal(err)
	}
	c, err := controlroom.NewClient(srv.URL, testHostKey, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.UseBatcher(newBatcher(chain, func() time.Time { return testNow }, testConnector, e.rec.SigningKeyID, e.rec.ReportingKeyID, pub, journal, func(string, ...any) {}))
	return c
}

func ingest(c *controlroom.Client, sandbox string) error {
	_, err := c.IngestEvents(context.Background(), []controlroom.Event{{Kind: controlroom.KindRunStarted, Sandbox: sandbox}})
	return err
}

// The deployment takes seq 1 and its answer is lost. The next report resends
// seq 1 byte for byte, gets the first answer, and then sends its own payload as
// seq 2. No second statement for seq 1 is signed, so nothing reads as a fork.
func TestALostAnswerIsResentNotSignedAgain(t *testing.T) {
	e := newEnv(t)
	room := newForkRoom(t, e)
	room.drop = 1
	srv := httptest.NewServer(room)
	defer srv.Close()
	c := agentClient(t, e, srv, t.TempDir(), filepath.Join(t.TempDir(), "r.receipts.jsonl"))

	if err := ingest(c, "brig-a"); !errors.Is(err, controlroom.ErrUnreachable) {
		t.Fatalf("the first report: err = %v, want the lost answer", err)
	}
	if err := ingest(c, "brig-b"); err != nil {
		t.Fatalf("the report after a lost answer: %v", err)
	}

	room.mu.Lock()
	defer room.mu.Unlock()
	if room.forked {
		t.Fatal("the deployment saw a fork")
	}
	if len(room.bodies) != 3 {
		t.Fatalf("the deployment saw %d batches, want the first, its resend and the next", len(room.bodies))
	}
	if string(room.bodies[1]) != string(room.bodies[0]) {
		t.Fatal("the resend is not the first batch byte for byte")
	}
	if got := stmtSeq(t, room.bodies[2], room.pub, room.expect); got != 2 {
		t.Fatalf("the next payload went as seq %d, want 2", got)
	}
	if len(room.events) != 2 || room.events[0].Sandbox != "brig-a" || room.events[1].Sandbox != "brig-b" {
		t.Fatalf("events stored = %+v, want brig-a then brig-b once each", room.events)
	}
}

// A 5xx keeps the batch pending and the next call resends it; a 400 discards
// it, since the deployment wrote nothing, and the next call signs a new batch
// at the same seq.
func TestA5xxKeepsTheBatchAndA400DiscardsIt(t *testing.T) {
	e := newEnv(t)
	room := newForkRoom(t, e)
	srv := httptest.NewServer(room)
	defer srv.Close()
	c := agentClient(t, e, srv, t.TempDir(), "")

	room.mu.Lock()
	room.fail = []int{http.StatusServiceUnavailable}
	room.mu.Unlock()
	var se *controlroom.StatusError
	if err := ingest(c, "brig-a"); !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable {
		t.Fatalf("the first report: err = %v, want the 503", err)
	}
	if err := ingest(c, "brig-b"); err != nil {
		t.Fatalf("the report after a 503: %v", err)
	}
	room.mu.Lock()
	if len(room.bodies) != 3 || string(room.bodies[1]) != string(room.bodies[0]) {
		room.mu.Unlock()
		t.Fatalf("after a 503 the next call did not resend the batch first (%d batches)", len(room.bodies))
	}
	if got := stmtSeq(t, room.bodies[2], room.pub, room.expect); got != 2 {
		room.mu.Unlock()
		t.Fatalf("the payload after the resend went as seq %d, want 2", got)
	}
	room.fail = []int{http.StatusBadRequest}
	room.mu.Unlock()

	if err := ingest(c, "brig-c"); !errors.As(err, &se) || se.Status != http.StatusBadRequest {
		t.Fatalf("the third report: err = %v, want the 400", err)
	}
	if err := ingest(c, "brig-d"); err != nil {
		t.Fatalf("the report after a 400: %v", err)
	}
	room.mu.Lock()
	defer room.mu.Unlock()
	if room.forked {
		t.Fatal("the deployment saw a fork")
	}
	if len(room.bodies) != 5 {
		t.Fatalf("the deployment saw %d batches, want no resend after the 400", len(room.bodies))
	}
	refused, next := room.bodies[3], room.bodies[4]
	if string(refused) == string(next) {
		t.Fatal("the batch the 400 refused was sent again")
	}
	if a, b := stmtSeq(t, refused, room.pub, room.expect), stmtSeq(t, next, room.pub, room.expect); a != 3 || b != 3 {
		t.Fatalf("seqs = %d, %d; want a new batch at the refused seq 3", a, b)
	}
	if len(room.events) != 3 || room.events[2].Sandbox != "brig-d" {
		t.Fatalf("events stored = %+v", room.events)
	}
}

// An agent that exits with a batch pending resends that batch first when it
// starts again, from the chain kept on disk, and the receipt it keeps for the
// resent batch is checked against that batch.
func TestARestartResendsThePendingBatchFirst(t *testing.T) {
	e := newEnv(t)
	room := newForkRoom(t, e)
	room.drop = 1
	srv := httptest.NewServer(room)
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "chain")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(t.TempDir(), "r.receipts.jsonl")

	first := agentClient(t, e, srv, dir, journal)
	if err := ingest(first, "brig-a"); !errors.Is(err, controlroom.ErrUnreachable) {
		t.Fatalf("the first report: err = %v, want the lost answer", err)
	}

	// The agent exits here; a new start builds a new chain from the same files.
	again := agentClient(t, e, srv, dir, journal)
	if err := ingest(again, "brig-b"); err != nil {
		t.Fatalf("the first report after a restart: %v", err)
	}

	room.mu.Lock()
	if room.forked {
		room.mu.Unlock()
		t.Fatal("the deployment saw a fork")
	}
	if len(room.bodies) != 3 || string(room.bodies[1]) != string(room.bodies[0]) {
		room.mu.Unlock()
		t.Fatalf("the restarted agent did not resend the pending batch first (%d batches)", len(room.bodies))
	}
	resent := room.taken[1]
	room.mu.Unlock()

	lines, err := ReadReceiptJournal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("receipt lines = %d, want one for the resent batch and one for the next", len(lines))
	}
	if l := lines[0]; l.BatchSeq != 1 || l.BatchDigest != resent.digest || l.Reason != "" {
		t.Fatalf("the receipt line for the resent batch = %+v", l)
	}
}
