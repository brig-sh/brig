// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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
	body, _, err := c.Next(hoststmt.RouteSandboxes, payload, testNow)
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
	body, _, err = c.Next(hoststmt.RouteEvents, eventPayload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	second := openBatch(t, sk, body, eventPayload)
	if second.Seq != 2 || second.Prev != head.Digest || second.Route != hoststmt.RouteEvents {
		t.Errorf("second batch = %+v, head %+v", second, head)
	}
}

func TestNextWithoutAcceptDoesNotAdvance(t *testing.T) {
	sk := newSignerKey(t)
	c := newChain(t, t.TempDir(), sk)
	payload := []byte(`{}`)
	bodyA, _, err := c.Next(hoststmt.RouteEvents, payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	bodyB, _, err := c.Next(hoststmt.RouteEvents, payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	a := openBatch(t, sk, bodyA, payload)
	b := openBatch(t, sk, bodyB, payload)
	if a.Seq != 1 || b.Seq != 1 {
		t.Errorf("seqs = %d, %d; want both 1", a.Seq, b.Seq)
	}
	if c.Head().Seq != 0 {
		t.Errorf("head advanced without Accept: %+v", c.Head())
	}
}

func TestResumeContinuesFromNamedHead(t *testing.T) {
	sk := newSignerKey(t)
	c := newChain(t, t.TempDir(), sk)
	payload := []byte(`{}`)
	if _, _, err := c.Next(hoststmt.RouteEvents, payload, testNow); err != nil {
		t.Fatal(err)
	}
	// Build a pending batch, then resume from a head the server named: the
	// pending batch is dropped and the next one follows the server's head.
	named := hoststmt.Head{Seq: 5, Digest: "sha256:" + makeHex(t, 64)}
	if _, _, err := c.Next(hoststmt.RouteEvents, payload, testNow); err != nil {
		t.Fatal(err)
	}
	if err := c.Resume(named); err != nil {
		t.Fatal(err)
	}
	if c.Head() != named {
		t.Fatalf("head = %+v, want %+v", c.Head(), named)
	}
	body, _, err := c.Next(hoststmt.RouteSandboxes, payload, testNow)
	if err != nil {
		t.Fatal(err)
	}
	b := openBatch(t, sk, body, payload)
	if b.Seq != 6 || b.Prev != named.Digest {
		t.Errorf("batch = %+v, want seq 6 prev %s", b, named.Digest)
	}
}

func TestChainPersistsAcrossReopen(t *testing.T) {
	sk := newSignerKey(t)
	dir := t.TempDir()
	c := newChain(t, dir, sk)
	payload := []byte(`{}`)
	if _, _, err := c.Next(hoststmt.RouteEvents, payload, testNow); err != nil {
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
	if _, _, err := c.Next(hoststmt.RouteEvents, []byte(`{}`), testNow); err != nil {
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
	if _, _, err := c.Next(hoststmt.RouteEvents, []byte(`{}`), testNow); err != nil {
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
	if _, _, err := c.Next(hoststmt.RouteEvents, []byte(`{}`), testNow); err != nil {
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
