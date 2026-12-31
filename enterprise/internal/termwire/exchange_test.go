// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
	"github.com/brig-sh/brig/enterprise/internal/termwire/termwiretest"
)

var grantIssued = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)

// parties are the three that take part in an attachment, each with new keys.
type parties struct {
	deployment    compsigtest.Key
	deploymentPub *compsig.PublicKey
	host          *hoststmt.MemorySigner
	hostPub       *compsig.PublicKey
	client        *termwiretest.Client
}

func newParties(t *testing.T) parties {
	t.Helper()
	p := parties{deployment: compsigtest.GenerateKey(t), host: newSigner(t), client: termwiretest.NewClient(t)}
	var err error
	if p.deploymentPub, err = compsig.ParsePublicKey(p.deployment.Public); err != nil {
		t.Fatal(err)
	}
	if p.hostPub, err = compsig.ParsePublicKey(p.host.Public()); err != nil {
		t.Fatal(err)
	}
	return p
}

// fields are the values of a statement. A map encodes with its keys sorted.
type fields map[string]any

func (f fields) with(key string, v any) fields {
	c := maps.Clone(f)
	c[key] = v
	return c
}

func (f fields) bytes(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// grant is a first write grant for the client.
func (p parties) grant() fields {
	return fields{
		"type": "brig.terminal-attach-grant/v1", "connector": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
		"sandbox": "brig-ubuntu-demo", "session": "0f6c2f1e-6c1b-4c55-9d43-3c1f3f0f9a11",
		"boot_id": "5f0c1d2e3a4b5c6d7e8f901a2b3c4d5e", "attachment": "5b0f9d7e-1c2a-4e3b-8f6d-7a8b9c0d1e2f",
		"role": "write", "epoch": 3, "serial": 1, "client_share": p.client.Share(),
		"issued_at": grantIssued.Format(time.RFC3339), "not_after": grantIssued.Add(time.Minute).Format(time.RFC3339),
	}
}

// answer signs the grant as the deployment does and answers it as a host does.
func (p parties) answer(t *testing.T, grant []byte) (hoststmt.TerminalGrant, termwire.Answer) {
	t.Helper()
	g, err := hoststmt.CheckTerminalGrant(grant, p.deployment.Sign(grant), p.deploymentPub)
	if err != nil {
		t.Fatal(err)
	}
	s := termwire.Session{Connector: g.Connector, Sandbox: g.Sandbox, Session: g.Session, BootID: g.BootID, LastEpoch: 2, LastWriter: "another"}
	if err := termwire.CheckFirstGrant(g, s, grantIssued.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	a, err := termwire.AnswerGrant(grant, g, 1, p.host)
	if err != nil {
		t.Fatal(err)
	}
	return g, a
}

// header is the header of the client's frame n.
func header(t *testing.T, g hoststmt.TerminalGrant, typ termwire.Type, n, position uint64) termwire.Header {
	t.Helper()
	a, err := termwire.ParseAttachmentID(g.Attachment)
	if err != nil {
		t.Fatal(err)
	}
	return termwire.Header{Type: typ, Attachment: a, Generation: 1, Epoch: g.Epoch, Counter: n, Position: position}
}

// A whole attachment, from the grant to frames in both directions.
func TestAttachment(t *testing.T) {
	p := newParties(t)
	for _, tc := range []struct {
		role  string
		epoch int
		input error // what the rules say to typed text
	}{{"write", 3, nil}, {"read", 0, termwire.ErrNotWriter}} {
		t.Run(tc.role, func(t *testing.T) {
			grant := p.grant().with("role", tc.role).with("epoch", tc.epoch).bytes(t)
			g, a := p.answer(t, grant)
			s, err := p.client.Accept(grant, a.Hello, a.Signature, p.hostPub, answerOf(g))
			if err != nil {
				t.Fatal(err)
			}
			opener, err := termwire.NewOpener(a.Keys.Browser)
			if err != nil {
				t.Fatal(err)
			}
			rules := termwire.NewRules(g)
			for i, m := range []struct {
				typ       termwire.Type
				position  uint64
				plaintext string
				want      termwire.Payload
				rules     error
			}{
				{termwire.TypeResume, 0, "\x00\x00\x00\x00", termwire.Resume{}, nil},
				{termwire.TypeInput, 1, "ls\r", termwire.Input{Data: termwire.Text("ls\r")}, tc.input},
			} {
				f, err := opener.Open(s.Browser.Seal(header(t, g, m.typ, uint64(i), m.position), []byte(m.plaintext)))
				if err != nil || !reflect.DeepEqual(f.Payload, m.want) {
					t.Fatalf("frame %d: %+v, %v", i, f, err)
				}
				if err := rules.Check(f); !errors.Is(err, m.rules) {
					t.Errorf("frame %d: the rules say %v, want %v", i, err, m.rules)
				}
			}
			sealer, err := termwire.NewSealer(a.Keys.Host)
			if err != nil {
				t.Fatal(err)
			}
			frame, err := sealer.Seal(1, 0, termwire.Output{Data: termwire.Text("$ ")})
			if err != nil {
				t.Fatal(err)
			}
			if b, err := s.Host.Open(frame); err != nil || string(b) != "$ " {
				t.Errorf("the client opens %q, %v", b, err)
			}
			// One direction's frame is nothing in the other.
			if _, err := s.Browser.Open(frame); err == nil {
				t.Error("the host's frame opens with the browser's key")
			}
			back, err := termwire.NewOpener(a.Keys.Browser)
			if err != nil {
				t.Fatal(err)
			}
			refuses(t, "the host's own frame sent back", back, frame, termwire.ErrBadPayload)
		})
	}
}

// Each direction and each answer has keys of its own.
func TestKeysDiffer(t *testing.T) {
	p := newParties(t)
	grant := p.grant().bytes(t)
	_, a := p.answer(t, grant)
	_, b := p.answer(t, grant)
	var keys, ivs [][]byte
	for _, k := range []termwire.Key{a.Keys.Browser, a.Keys.Host, b.Keys.Browser, b.Keys.Host} {
		key, iv := k.Parts()
		for i := range keys {
			if bytes.Equal(keys[i], key) || bytes.Equal(ivs[i], iv) {
				t.Error("two directions or two answers share a key or an iv")
			}
		}
		keys, ivs = append(keys, key), append(ivs, iv)
	}
	if bytes.Equal(a.Hello, b.Hello) {
		t.Error("two answers to one grant hold the same share")
	}
}

// A server in the middle changes what the browser or the host sees of the
// exchange. Without a signing key the signature stops it. With one, which no
// relay has, the browser refuses the hello. A browser that looked at neither
// would still not share a key with the host, so the first frame does not open.
func TestServerInTheMiddle(t *testing.T) {
	p := newParties(t)
	middle := termwiretest.NewClient(t)
	honest := p.grant()
	honestBytes := honest.bytes(t)
	g := grantOf(t, honestBytes)

	firstFrameFails := func(t *testing.T, a termwire.Answer, s termwiretest.Schedule) {
		t.Helper()
		opener, err := termwire.NewOpener(a.Keys.Browser)
		if err != nil {
			t.Fatal(err)
		}
		// The header is the one this host expects, so only the key is wrong.
		refuses(t, "the browser's first frame", opener,
			s.Browser.Seal(header(t, g, termwire.TypeResume, 0, 0), make([]byte, 4)), termwire.ErrBadPayload)
		sealer, err := termwire.NewSealer(a.Keys.Host)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := sealer.Seal(1, 0, termwire.Alive{HostTime: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Host.Open(frame); err == nil {
			t.Error("the host's first frame opens in the browser")
		}
	}

	for name, changed := range map[string]fields{
		"client share": honest.with("client_share", middle.Share()),
		"role":         honest.with("role", "read").with("epoch", 0),
		"epoch":        honest.with("epoch", 4),
	} {
		t.Run("grant "+name, func(t *testing.T) {
			grant := changed.bytes(t)
			if _, err := hoststmt.CheckTerminalGrant(grant, p.deployment.Sign(honestBytes), p.deploymentPub); !errors.Is(err, hoststmt.ErrTerminalBadSignature) {
				t.Errorf("the host: err = %v, want bad_signature", err)
			}
			_, a := p.answer(t, grant) // as if the middle could sign it
			for shown, st := range map[string][]byte{"honest": honestBytes, "changed": grant} {
				if _, err := p.client.Accept(st, a.Hello, a.Signature, p.hostPub, answerOf(g)); !errors.Is(err, termwiretest.ErrBadHello) {
					t.Errorf("the browser, shown the %s grant: err = %v, want bad_hello", shown, err)
				}
			}
			var h struct {
				HostShare []byte `json:"host_share"`
			}
			if err := json.Unmarshal(a.Hello, &h); err != nil {
				t.Fatal(err)
			}
			s, err := p.client.Derive(honestBytes, a.Hello, h.HostShare)
			if err != nil {
				t.Fatal(err)
			}
			firstFrameFails(t, a, s)
		})
	}

	_, a := p.answer(t, honestBytes)
	var hello fields
	if err := json.Unmarshal(a.Hello, &hello); err != nil {
		t.Fatal(err)
	}
	point, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := hoststmt.CheckTerminalHostHello(a.Hello, a.Signature, p.hostPub)
	if err != nil {
		t.Fatal(err)
	}
	middleShare := append(bytes.Clone(ours.HostShare[:1568]), point.PublicKey().Bytes()...)
	for name, tc := range map[string]struct {
		hello fields
		share []byte
	}{
		"host share": {hello.with("host_share", middleShare), middleShare},
		"role":       {hello.with("role", "read").with("epoch", 0), ours.HostShare},
		"epoch":      {hello.with("epoch", 4), ours.HostShare},
	} {
		t.Run("hello "+name, func(t *testing.T) {
			_, a := p.answer(t, honestBytes)
			changed := tc.hello.bytes(t)
			if _, err := p.client.Accept(honestBytes, changed, a.Signature, p.hostPub, answerOf(g)); !errors.Is(err, hoststmt.ErrTerminalBadSignature) {
				t.Errorf("the browser: err = %v, want bad_signature", err)
			}
			s, err := p.client.Derive(honestBytes, changed, tc.share)
			if err != nil {
				t.Fatal(err)
			}
			firstFrameFails(t, a, s)
		})
	}
}

// failingSigner is a key that cannot be used, such as a TPM that is gone.
type failingSigner struct{ hoststmt.Signer }

var errSigner = errors.New("the TPM is gone")

func (failingSigner) Sign([]byte) ([]byte, error) { return nil, errSigner }

func TestAnswerGrantRefuses(t *testing.T) {
	p := newParties(t)
	grant := p.grant().bytes(t)
	good := grantOf(t, grant)
	share := func(change func(b []byte) []byte) hoststmt.TerminalGrant {
		g := good
		g.ClientShare = change(bytes.Clone(good.ClientShare))
		return g
	}
	renewal := good
	renewal.Serial = 2
	renewalWithBadShare := renewal
	renewalWithBadShare.ClientShare = nil
	noSerial := good
	noSerial.Serial = 0
	for name, tc := range map[string]struct {
		g    hoststmt.TerminalGrant
		want error
	}{
		"renewal":                     {renewal, termwire.ErrBadRenewal},
		"serial before the share":     {renewalWithBadShare, termwire.ErrBadRenewal},
		"serial 0":                    {noSerial, termwire.ErrBadRenewal},
		"no share":                    {share(func([]byte) []byte { return nil }), termwire.ErrMalformed},
		"a byte short":                {share(func(b []byte) []byte { return b[:1664] }), termwire.ErrMalformed},
		"a byte long":                 {share(func(b []byte) []byte { return append(b, 0) }), termwire.ErrMalformed},
		"point off the curve":         {share(func(b []byte) []byte { b[1664] ^= 1; return b }), termwire.ErrMalformed},
		"compressed point":            {share(func(b []byte) []byte { b[1568] = 2; return b }), termwire.ErrMalformed},
		"point of zeros":              {share(func(b []byte) []byte { clear(b[1568:]); return b }), termwire.ErrMalformed},
		"coefficient over the modulo": {share(func(b []byte) []byte { b[0], b[1] = 0xff, 0xff; return b }), termwire.ErrMalformed},
	} {
		if a, err := termwire.AnswerGrant(grant, tc.g, 1, p.host); !errors.Is(err, tc.want) || !reflect.DeepEqual(a, termwire.Answer{}) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	if a, err := termwire.AnswerGrant(grant, good, 0, p.host); reason(err) != "malformed" || !reflect.DeepEqual(a, termwire.Answer{}) {
		t.Errorf("generation 0: err = %v, want malformed", err)
	}
	if a, err := termwire.AnswerGrant(grant, good, 1, failingSigner{p.host}); !errors.Is(err, errSigner) || !reflect.DeepEqual(a, termwire.Answer{}) {
		t.Errorf("no signature: err = %v, want the signer's", err)
	}
}
