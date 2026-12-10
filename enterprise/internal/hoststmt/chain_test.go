// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

func newChain(t *testing.T, dir string, sk signerKey) *hoststmt.Chain {
	t.Helper()
	c, err := hoststmt.NewChain(dir, "conn-1", "MACHINE-1", sk.signer)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// openBatch is the parsed statement of a chain's next batch, with the envelope
// decoded and the signature verified.
func openBatch(t *testing.T, sk signerKey, body []byte, payload []byte) hoststmt.Batch {
	t.Helper()
	st, sig, pl, err := hoststmt.OpenEnvelope(body)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hoststmt.Verify(st, sig, pl, sk.pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func chainFile(t *testing.T, dir string) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "chain-*.json"))
	if err != nil || len(m) != 1 {
		t.Fatalf("glob chain file: %v, %v", m, err)
	}
	return m[0]
}

func TestChainAdvancesOverBothRoutes(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)

	payload := []byte(`{"sandboxes":[]}`)
	body, _, err := c.Next(hoststmt.RouteSandboxes, "/agent/sandboxes", payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if c.Head().Seq != 0 {
		t.Fatalf("head advanced before Accept: %+v", c.Head())
	}
	first := openBatch(t, sk, body, payload)
	if first.Seq != 1 || first.Prev != "" {
		t.Errorf("first batch = %+v", first)
	}
	if err := c.Accept(); err != nil {
		t.Fatal(err)
	}
	head := c.Head()
	if head.Seq != 1 {
		t.Errorf("head = %+v", head)
	}

	// The next batch is on the other route, and it follows the first by digest:
	// one chain carries both routes.
	eventPayload := []byte(`{"events":[]}`)
	body, _, err = c.Next(hoststmt.RouteEvents, "/agent/events", eventPayload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	second := openBatch(t, sk, body, eventPayload)
	if second.Seq != 2 || second.Prev != head.Digest || second.Route != hoststmt.RouteEvents {
		t.Errorf("second batch = %+v, head %+v", second, head)
	}
}

// Next twice with no settle refuses the second and signs nothing: a second
// statement for one seq is a fork once the first reached the server.
func TestNextWithoutAcceptDoesNotAdvance(t *testing.T) {
	sk := newSignerKey(t)
	c := newChain(t, t.TempDir(), sk)
	payload := []byte(`{}`)
	bodyA, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	bodyB, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{"events":[]}`), testNow.Add(time.Minute))
	if !errors.Is(err, hoststmt.ErrBatchPending) || bodyB != nil {
		t.Fatalf("a second Next with the first pending: body %q, err %v", bodyB, err)
	}
	if a := openBatch(t, sk, bodyA, payload); a.Seq != 1 {
		t.Errorf("seq = %d, want 1", a.Seq)
	}
	if p, ok := c.PendingBatch(); !ok || string(p.Body) != string(bodyA) {
		t.Errorf("the pending batch is not the first one signed")
	}
	if c.Head().Seq != 0 {
		t.Errorf("head advanced without Accept: %+v", c.Head())
	}
}

func TestResumeContinuesFromNamedHead(t *testing.T) {
	sk := newSignerKey(t)
	c := newChain(t, t.TempDir(), sk)
	payload := []byte(`{}`)
	// Build a pending batch, then resume from a head the server named: the
	// pending batch is dropped and the next one follows the server's head.
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", payload, testNow); err != nil {
		t.Fatal(err)
	}
	named := hoststmt.Head{Seq: 5, Digest: "sha256:" + makeHex(t, 64)}
	if err := c.Resume(named); err != nil {
		t.Fatal(err)
	}
	if c.Head() != named {
		t.Fatalf("head = %+v, want %+v", c.Head(), named)
	}
	body, _, err := c.Next(hoststmt.RouteSandboxes, "/agent/sandboxes", payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	b := openBatch(t, sk, body, payload)
	if b.Seq != 6 || b.Prev != named.Digest {
		t.Errorf("batch = %+v, want seq 6 prev %s", b, named.Digest)
	}
}

func pendingFile(dir string) string {
	m, _ := filepath.Glob(filepath.Join(dir, "chain-*.pending.json"))
	if len(m) != 1 {
		return ""
	}
	return m[0]
}

// The pending batch is written to disk before Next returns it, and a new Chain
// over the same directory loads the identical bytes, path and content type, and
// refuses to sign another statement for its seq.
func TestThePendingBatchSurvivesAReopen(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(); err != nil {
		t.Fatal(err)
	}
	body, ct, err := c.Next(hoststmt.RouteResult, "/agent/commands/c1/result", []byte(`{"ok":true}`), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if pendingFile(dir) == "" {
		t.Fatal("no pending batch file after Next")
	}
	want, _ := c.PendingBatch()

	reopened := newChain(t, dir, sk)
	got, ok := reopened.PendingBatch()
	if !ok {
		t.Fatal("the reopened chain has no pending batch")
	}
	if string(got.Body) != string(body) || got.ContentType != ct || got.Path != "/agent/commands/c1/result" ||
		got.Route != hoststmt.RouteResult || got.Seq != 2 || got.Digest != want.Digest || !got.SentAt.Equal(want.SentAt) {
		t.Fatalf("reopened pending batch = %+v, want %+v", got, want)
	}
	if _, _, err := reopened.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); !errors.Is(err, hoststmt.ErrBatchPending) {
		t.Fatalf("Next on a reopened chain with a batch pending: err = %v", err)
	}
}

// Accept, Resume and Discard each settle the pending batch, on disk as well as
// in memory, so a reopen finds nothing to resend.
func TestEachSettleClearsThePendingBatchOnDisk(t *testing.T) {
	named := hoststmt.Head{Seq: 5, Digest: "sha256:" + makeHex(t, 64)}
	for name, settle := range map[string]func(*hoststmt.Chain) error{
		"Accept":  (*hoststmt.Chain).Accept,
		"Resume":  func(c *hoststmt.Chain) error { return c.Resume(named) },
		"Discard": (*hoststmt.Chain).Discard,
	} {
		t.Run(name, func(t *testing.T) {
			sk := newSignerKey(t)
			dir := t.TempDir()
			c := newChain(t, dir, sk)
			if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
				t.Fatal(err)
			}
			if err := settle(c); err != nil {
				t.Fatal(err)
			}
			if f := pendingFile(dir); f != "" {
				t.Fatalf("%s left the pending batch file %s", name, f)
			}
			if _, ok := newChain(t, dir, sk).PendingBatch(); ok {
				t.Fatalf("a reopen after %s found a pending batch", name)
			}
			if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
				t.Fatalf("Next after %s: %v", name, err)
			}
		})
	}
}

// Discard leaves the head where it was, so the next batch is a new statement
// at the same seq: the server wrote nothing for the refused one.
func TestDiscardSignsTheSameSeqAgain(t *testing.T) {
	sk := newSignerKey(t)
	c := newChain(t, t.TempDir(), sk)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Discard(); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"events":[]}`)
	body, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if b := openBatch(t, sk, body, payload); b.Seq != 1 || b.Prev != "" {
		t.Fatalf("batch after a discard = %+v, want seq 1 again", b)
	}
	if err := c.Discard(); err != nil {
		t.Fatal(err)
	}
	if err := c.Discard(); err == nil {
		t.Fatal("Discard with no batch pending did not fail")
	}
}

// A pending batch file that does not parse fails the open, as an unreadable
// head does: dropping it could sign a second statement for a seq the server
// already holds.
func TestAPendingFileThatDoesNotParseFailsTheOpen(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingFile(dir), []byte(`{"v":1,"connector":"conn-1"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := hoststmt.NewChain(dir, "conn-1", "MACHINE-1", sk.signer); err == nil {
		t.Fatal("a pending file that does not parse opened as a chain")
	}
}

// A pending batch is resent with the host key to the path its file names, so a
// file edited to name another path, or another content type, fails the open
// rather than sending the signed batch to another route under that key.
func TestAPendingFileNamingAnotherPathFailsTheOpen(t *testing.T) {
	for _, tc := range []struct {
		name, key, value string
	}{
		{"another route's path", "path", "/agent/sandboxes"},
		{"a path outside the agent routes", "path", "/admin/keys"},
		{"a dot segment", "path", "/agent/commands/../keys/result"},
		{"an escaped slash", "path", "/agent/commands/a%2Fb/result"},
		{"another content type", "content_type", "application/json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sk := newSignerKey(t)
			dir := t.TempDir()
			c := newChain(t, dir, sk)
			if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
				t.Fatal(err)
			}
			blob, err := os.ReadFile(pendingFile(dir))
			if err != nil {
				t.Fatal(err)
			}
			var st map[string]any
			if err := json.Unmarshal(blob, &st); err != nil {
				t.Fatal(err)
			}
			st[tc.key] = tc.value
			if blob, err = json.Marshal(st); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pendingFile(dir), blob, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := hoststmt.NewChain(dir, "conn-1", "MACHINE-1", sk.signer); err == nil {
				t.Fatalf("a pending file with %s %q opened as a chain", tc.key, tc.value)
			}
		})
	}
}

// Next signs nothing for a path that is not its route's, so no such path is
// ever written to the pending file.
func TestNextRefusesAPathThatIsNotTheRoutes(t *testing.T) {
	for _, tc := range []struct {
		route hoststmt.Route
		path  string
	}{
		{hoststmt.RouteEvents, "/agent/sandboxes"},
		{hoststmt.RouteSandboxes, ""},
		{hoststmt.RouteResult, "/agent/commands//result"},
		{hoststmt.RouteResult, "/agent/commands/a/b/result"},
	} {
		sk := newSignerKey(t)
		dir := t.TempDir()
		c := newChain(t, dir, sk)
		if _, _, err := c.Next(tc.route, tc.path, []byte(`{}`), testNow); err == nil {
			t.Errorf("Next signed %s for path %q", tc.route, tc.path)
		}
		if pendingFile(dir) != "" {
			t.Errorf("a refused Next for path %q left a pending file", tc.path)
		}
	}
}

// A symlink planted where the chain keeps its pending batch is refused on the
// write, so Next sends nothing, and the file it points at is left untouched.
func TestSymlinkAtPendingFileRefused(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	path := pendingFile(dir)
	if err := c.Discard(); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if body, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); !errors.Is(err, hoststmt.ErrPlantedSymlink) || body != nil {
		t.Fatalf("Next over a symlink: body %q, err %v", body, err)
	}
	if _, err := hoststmt.NewChain(dir, "conn-1", "MACHINE-1", sk.signer); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Errorf("NewChain over a symlink: err = %v", err)
	}
	b, err := os.ReadFile(outside)
	if err != nil || string(b) != "do not touch" {
		t.Errorf("outside file = %q, %v", b, err)
	}
}

func TestChainPersistsAcrossReopen(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	payload := []byte(`{}`)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", payload, testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(); err != nil {
		t.Fatal(err)
	}
	want := c.Head()

	reopened := newChain(t, dir, sk)
	if reopened.Head() != want {
		t.Errorf("reopened head = %+v, want %+v", reopened.Head(), want)
	}
}

func TestStateFileIs0600(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(chainFile(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", fi.Mode().Perm())
	}
}

// A symlink planted where the chain keeps its head is refused, on the read that
// loads it and on the write that would follow it, and the file it points at is
// left untouched.
func TestSymlinkAtStateFileRefused(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(); err != nil {
		t.Fatal(err)
	}
	path := chainFile(t, dir)

	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}

	// The write refuses rather than follow the link.
	if _, _, err := c.Next(hoststmt.RouteEvents, "/agent/events", []byte(`{}`), testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Errorf("Accept over a symlink: err = %v", err)
	}
	// The load refuses too.
	if _, err := hoststmt.NewChain(dir, "conn-1", "MACHINE-1", sk.signer); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Errorf("NewChain over a symlink: err = %v", err)
	}
	// The outside file is untouched.
	b, err := os.ReadFile(outside)
	if err != nil || string(b) != "do not touch" {
		t.Errorf("outside file = %q, %v", b, err)
	}
}

// makeHex returns n lower-case hex characters, for a digest-shaped string.
func makeHex(t *testing.T, n int) string {
	t.Helper()
	const hexdigits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = hexdigits[i%len(hexdigits)]
	}
	return string(b)
}
