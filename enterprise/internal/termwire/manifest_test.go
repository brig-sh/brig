// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/termwire"
	"github.com/brig-sh/brig/enterprise/internal/termwire/termwiretest"
)

// manifest is testdata/v1/manifest.json. What input, context and expect hold
// depends on the kind of the case.
type manifest struct {
	Version int    `json:"version"`
	Note    string `json:"note"`
	Keys    map[string]struct {
		Algorithm string  `json:"algorithm"`
		KeyID     string  `json:"key_id"`
		Public    content `json:"public"`
	} `json:"keys"`
	Cases []testCase `json:"cases"`
}

type testCase struct {
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Input   json.RawMessage `json:"input"`
	Context json.RawMessage `json:"context"`
	Expect  json.RawMessage `json:"expect"`
	Refused string          `json:"refused"`
}

// content is bytes of the manifest: a file beside it, or base64 in it.
type content struct {
	File   string `json:"file"`
	Base64 []byte `json:"base64"`
}

func (c content) read(tb testing.TB) []byte {
	tb.Helper()
	b := c.Base64
	if c.File != "" {
		var err error
		if b, err = os.ReadFile(filepath.Join("testdata", "v1", filepath.FromSlash(c.File))); err != nil {
			tb.Fatal(err)
		}
	}
	if len(b) == 0 {
		tb.Fatal("the manifest names no bytes here")
	}
	return b
}

// strict decodes raw into v and refuses a field that v does not have: a field
// the tests do not know is one they do not check.
func strict(tb testing.TB, raw []byte, v any) {
	tb.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		tb.Fatal(err)
	}
}

func readManifest(tb testing.TB) manifest {
	tb.Helper()
	var m manifest
	strict(tb, content{File: "manifest.json"}.read(tb), &m)
	if m.Version != 1 {
		tb.Fatalf("manifest version %d, want 1", m.Version)
	}
	return m
}

func (m manifest) find(tb testing.TB, name string) testCase {
	tb.Helper()
	for _, c := range m.Cases {
		if c.Name == name {
			return c
		}
	}
	tb.Fatalf("the manifest has no case %q", name)
	return testCase{}
}

// frameContext is the context of a frame and of a frame_sequence.
type frameContext struct {
	Attachment  string `json:"attachment"`
	Exchange    string `json:"exchange"`
	From        string `json:"from"`
	NextCounter uint64 `json:"next_counter"`
}

func (c frameContext) side(tb testing.TB) termwire.Side {
	tb.Helper()
	switch c.From {
	case "browser":
		return termwire.Browser
	case "host":
		return termwire.Host
	}
	tb.Fatalf("this test does not know the side %q", c.From)
	return 0
}

type keyParts struct {
	Key content `json:"key"`
	IV  content `json:"iv"`
}

func (k keyParts) direction(tb testing.TB) termwiretest.Direction {
	return termwiretest.Direction{Key: k.Key.read(tb), IV: k.IV.read(tb)}
}

// exchangeExpect is the expect of a key_exchange.
type exchangeExpect struct {
	Browser      keyParts `json:"browser"`
	Host         keyParts `json:"host"`
	ClientShare  content  `json:"client_share"`
	HostShare    content  `json:"host_share"`
	Ciphertext   content  `json:"mlkem_ciphertext"`
	SharedSecret content  `json:"mlkem_shared_secret"`
	ECDHX        content  `json:"ecdh_x"`
	Transcript   content  `json:"transcript"`
	Secret       content  `json:"secret"`
	PRK          content  `json:"prk"`
}

// The attachment and the epoch of the exchange the frames are sealed under.
const vectorEpoch = 3

func vectorAttachment(tb testing.TB) termwire.AttachmentID {
	tb.Helper()
	a, err := termwire.ParseAttachmentID("5b0f9d7e-1c2a-4e3b-8f6d-7a8b9c0d1e2f")
	if err != nil {
		tb.Fatal(err)
	}
	return a
}

// vectorKey is the key of one side in the exchange of the vectors, twice: for
// termwire, and for the hand that seals what termwire must refuse.
func (m manifest) vectorKey(tb testing.TB, from termwire.Side) (termwire.Key, termwiretest.Direction) {
	tb.Helper()
	var e exchangeExpect
	strict(tb, m.find(tb, "exchange_write").Expect, &e)
	d := e.Browser.direction(tb)
	if from == termwire.Host {
		d = e.Host.direction(tb)
	}
	return termwire.NewKey(from, vectorAttachment(tb), vectorEpoch, d.Key, d.IV), d
}

// frames are the frames of every frame case that says who sent them.
func (m manifest) frames(tb testing.TB, use func(from termwire.Side, counter uint64, frame []byte)) {
	tb.Helper()
	n := 0
	for _, c := range m.Cases {
		if c.Kind != "frame" {
			continue
		}
		var in struct {
			Frame content `json:"frame"`
		}
		var ctx frameContext
		strict(tb, c.Input, &in)
		strict(tb, c.Context, &ctx)
		use(ctx.side(tb), ctx.NextCounter, in.Frame.read(tb))
		n++
	}
	if n == 0 {
		tb.Fatal("the manifest has no frame")
	}
}
