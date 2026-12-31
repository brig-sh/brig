// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/base64"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
	"github.com/brig-sh/brig/enterprise/internal/termwire/termwiretest"
)

// vectors runs the cases of a manifest.
type vectors struct {
	manifest
	keys   map[string]*compsig.PublicKey
	signer hoststmt.Signer
}

// Every case of the manifest has the answer the manifest holds: the decoded
// value, or the refusal word.
//
//	statement_connect  the signature, then the decode
//	statement_grant    the same, then the grant against the context: what the
//	                   host knows, its clock, and the grant that is renewed
//	statement_hello    the same, then the hello against the grant it answers
//	key_exchange       both sides from fixed private values, each step
//	                   compared. A refused case names the side that refuses.
//	frame              one frame from one side, at the counter of the context
//	frame_sequence     frames in order. Of a refused case all but the last open.
func TestVectors(t *testing.T) {
	v := vectors{manifest: readManifest(t), keys: map[string]*compsig.PublicKey{}, signer: newSigner(t)}
	for name, k := range v.Keys {
		raw := k.Public.read(t)
		pub, err := compsig.ParsePublicKey(raw)
		if err != nil {
			t.Fatalf("key %s: %v", name, err)
		}
		if k.Algorithm != compsig.Algorithm || k.KeyID != compsig.KeyID(raw) {
			t.Errorf("key %s is %s %s, the manifest says %s %s", name, compsig.Algorithm, compsig.KeyID(raw), k.Algorithm, k.KeyID)
		}
		v.keys[name] = pub
	}
	type count struct{ accepted, refused int }
	got := map[string]count{}
	for _, c := range v.Cases {
		n := got[c.Kind]
		if c.Refused == "" {
			n.accepted++
		} else {
			n.refused++
		}
		got[c.Kind] = n
		t.Run(c.Name, func(t *testing.T) {
			if (c.Expect == nil) == (c.Refused == "") {
				t.Fatal("a case has either expect or refused")
			}
			var err error
			switch c.Kind {
			case "statement_connect", "statement_grant", "statement_hello":
				err = v.statement(t, c)
			case "key_exchange":
				err = v.exchange(t, c)
			case "frame", "frame_sequence":
				err = v.frameCase(t, c)
			default:
				t.Fatalf("this test does not know the case kind %q", c.Kind)
			}
			if word := reason(err); word != c.Refused {
				t.Errorf("refused as %q (%v), want %q", word, err, c.Refused)
			}
		})
	}
	// Pinned, so a manifest that lost its cases does not pass.
	want := map[string]count{
		"statement_connect": {1, 3}, "statement_grant": {4, 18}, "statement_hello": {1, 6},
		"key_exchange": {1, 4}, "frame": {16, 15}, "frame_sequence": {2, 2},
	}
	if !maps.Equal(got, want) || len(v.Cases) != 73 {
		t.Errorf("%d cases, %v; want 73, %v", len(v.Cases), got, want)
	}
}

// reason is the word of a refusal, "" for no error.
func reason(err error) string {
	var r *hoststmt.RefusalError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &r):
		return r.Reason
	}
	return "an error that is no refusal"
}

func newSigner(tb testing.TB) *hoststmt.MemorySigner {
	tb.Helper()
	key, err := compsig.GenerateKey()
	if err != nil {
		tb.Fatal(err)
	}
	return hoststmt.NewMemorySigner(key)
}

func (v vectors) key(t *testing.T, name string) *compsig.PublicKey {
	t.Helper()
	if v.keys[name] == nil {
		t.Fatalf("the manifest has no key %q", name)
	}
	return v.keys[name]
}

// expects compares fields, spelled as the manifest spells a decoded value, with
// the expect of the case. A field only one side has fails it.
func (c testCase) expects(t *testing.T, fields map[string]any) {
	t.Helper()
	if c.Expect == nil {
		return // the caller reports a case that should have been refused
	}
	var want map[string]any
	strict(t, c.Expect, &want)
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("got  %v\nwant %v", fields, want)
	}
}

// grantOf reads a grant that a case holds without its signature.
func grantOf(t *testing.T, statement []byte) hoststmt.TerminalGrant {
	t.Helper()
	var s struct {
		Type, Connector, Sandbox, Session, Attachment, Role string

		BootID      string    `json:"boot_id"`
		Epoch       uint64    `json:"epoch"`
		Serial      uint64    `json:"serial"`
		ClientShare []byte    `json:"client_share"`
		IssuedAt    time.Time `json:"issued_at"`
		NotAfter    time.Time `json:"not_after"`
	}
	strict(t, statement, &s)
	return hoststmt.TerminalGrant{
		TerminalAttachment: hoststmt.TerminalAttachment{
			Connector: s.Connector, Sandbox: s.Sandbox, Session: s.Session, BootID: s.BootID,
			Attachment: s.Attachment, Role: s.Role, Epoch: s.Epoch,
		},
		Serial: s.Serial, ClientShare: s.ClientShare, IssuedAt: s.IssuedAt, NotAfter: s.NotAfter,
	}
}

// answerOf is what the deployment tells the browser of the grant it signed.
func answerOf(g hoststmt.TerminalGrant) termwiretest.AttachAnswer {
	return termwiretest.AttachAnswer{
		Session: g.Session, BootID: g.BootID, Attachment: g.Attachment, Role: g.Role, Epoch: g.Epoch,
	}
}

func attachmentFields(a hoststmt.TerminalAttachment, typ string) map[string]any {
	return map[string]any{
		"type": typ, "connector": a.Connector, "sandbox": a.Sandbox, "session": a.Session, "boot_id": a.BootID,
		"attachment": a.Attachment, "role": a.Role, "epoch": float64(a.Epoch),
	}
}

func (v vectors) statement(t *testing.T, c testCase) error {
	var in struct {
		Signature  content `json:"signature"`
		Statement  content `json:"statement"`
		VerifyWith string  `json:"verify_with"`
	}
	strict(t, c.Input, &in)
	st, sig, pub := in.Statement.read(t), in.Signature.read(t), v.key(t, in.VerifyWith)
	switch c.Kind {
	case "statement_connect":
		s, err := hoststmt.CheckTerminalHostConnect(st, sig, pub)
		if err != nil {
			return err
		}
		c.expects(t, map[string]any{
			"type": hoststmt.TerminalHostConnectType, "connector": s.Connector, "session": s.Session,
			"boot_id": s.BootID, "audience": s.Audience, "nonce": s.Nonce, "issued_at": s.IssuedAt.Format(time.RFC3339Nano),
		})
		// The host signs the very bytes that the vector holds.
		if again, _, err := hoststmt.SignTerminalHostConnect(s, v.signer); err != nil || !bytes.Equal(again, st) {
			t.Errorf("signed again: %s, %v", again, err)
		}
		return nil
	case "statement_hello":
		var ctx struct {
			Grant content `json:"grant"`
		}
		strict(t, c.Context, &ctx)
		grant := ctx.Grant.read(t)
		h, err := termwiretest.CheckHello(grant, st, sig, pub, answerOf(grantOf(t, grant)))
		if err != nil {
			return err
		}
		fields := attachmentFields(h.TerminalAttachment, hoststmt.TerminalHostHelloType)
		fields["generation"], fields["grant_sha256"] = float64(h.Generation), h.GrantSHA256
		fields["host_share"] = base64.StdEncoding.EncodeToString(h.HostShare)
		c.expects(t, fields)
		return nil
	}
	g, err := hoststmt.CheckTerminalGrant(st, sig, pub)
	if err != nil {
		return err
	}
	if c.Context == nil {
		t.Fatal("the statement verifies, and the case has no context to go on with")
	}
	var ctx struct {
		Connector  string    `json:"connector"`
		Session    string    `json:"session"`
		Sandbox    string    `json:"sandbox"`
		BootID     string    `json:"boot_id"`
		LastEpoch  uint64    `json:"last_epoch"`
		LastWriter string    `json:"last_writer"`
		Now        time.Time `json:"now"`
		Previous   *content  `json:"previous"`
	}
	strict(t, c.Context, &ctx)
	s := termwire.Session{
		Connector: ctx.Connector, Sandbox: ctx.Sandbox, Session: ctx.Session, BootID: ctx.BootID,
		LastEpoch: ctx.LastEpoch, LastWriter: ctx.LastWriter,
	}
	if ctx.Previous != nil {
		err = termwire.CheckRenewal(g, grantOf(t, ctx.Previous.read(t)), s, ctx.Now)
	} else {
		err = termwire.CheckFirstGrant(g, s, ctx.Now)
	}
	if err != nil {
		return err
	}
	fields := attachmentFields(g.TerminalAttachment, hoststmt.TerminalGrantType)
	fields["serial"], fields["client_share"] = float64(g.Serial), base64.StdEncoding.EncodeToString(g.ClientShare)
	fields["issued_at"], fields["not_after"] = g.IssuedAt.Format(time.RFC3339Nano), g.NotAfter.Format(time.RFC3339Nano)
	c.expects(t, fields)
	return nil
}

// exchangeInput is the input of a key_exchange. A refused case has only what
// the side that refuses needs.
type exchangeInput struct {
	Grant          content  `json:"grant"`
	Generation     uint32   `json:"generation"`
	HostMessage    *content `json:"host_mlkem_message"`
	HostScalar     *content `json:"host_p384_scalar"`
	ClientSeed     *content `json:"client_mlkem_seed"`
	ClientScalar   *content `json:"client_p384_scalar"`
	Hello          *content `json:"hello"`
	HelloSignature *content `json:"hello_signature"`
	VerifyWith     string   `json:"verify_with"`
}

// host is the host's fixed private values.
func (in exchangeInput) host(t *testing.T) (*ecdh.PrivateKey, func(*mlkem.EncapsulationKey1024) (shared, ciphertext []byte)) {
	t.Helper()
	point, err := ecdh.P384().NewPrivateKey(in.HostScalar.read(t))
	if err != nil {
		t.Fatal(err)
	}
	message := in.HostMessage.read(t)
	return point, func(k *mlkem.EncapsulationKey1024) ([]byte, []byte) {
		shared, ciphertext, err := mlkemtest.Encapsulate1024(k, message)
		if err != nil {
			t.Fatal(err)
		}
		return shared, ciphertext
	}
}

// answer runs the host's side.
func (in exchangeInput) answer(t *testing.T, signer hoststmt.Signer) (termwire.Answer, error) {
	t.Helper()
	point, encapsulate := in.host(t)
	grant := in.Grant.read(t)
	return termwire.AnswerGrantWith(grant, grantOf(t, grant), in.Generation, signer, point, encapsulate)
}

func (v vectors) exchange(t *testing.T, c testCase) error {
	var in exchangeInput
	strict(t, c.Input, &in)
	var ctx struct {
		Side string `json:"side"`
	}
	if c.Context != nil {
		strict(t, c.Context, &ctx)
	}
	grant := in.Grant.read(t)
	browser := func() (*termwiretest.Client, termwiretest.Schedule, error) {
		client, err := termwiretest.ParseClient(in.ClientSeed.read(t), in.ClientScalar.read(t))
		if err != nil {
			t.Fatal(err)
		}
		s, err := client.Accept(grant, in.Hello.read(t), in.HelloSignature.read(t), v.key(t, in.VerifyWith), answerOf(grantOf(t, grant)))
		return client, s, err
	}
	switch ctx.Side {
	case "host":
		a, err := in.answer(t, v.signer)
		if err != nil && !reflect.DeepEqual(a, termwire.Answer{}) {
			t.Error("refused, but returned an answer")
		}
		return err
	case "browser":
		_, _, err := browser()
		return err
	case "":
	default:
		t.Fatalf("this test does not know the side %q", ctx.Side)
	}

	var want exchangeExpect
	strict(t, c.Expect, &want)
	same := func(name string, got []byte, w content) {
		t.Helper()
		if !bytes.Equal(got, w.read(t)) {
			t.Errorf("%s: got %x", name, got)
		}
	}
	// The host, step by step, and then in one call.
	point, encapsulate := in.host(t)
	hello := in.Hello.read(t)
	share, secret, err := termwire.AnswerShare(want.ClientShare.read(t), point, encapsulate)
	if err != nil {
		return err
	}
	same("host_share", share, want.HostShare)
	same("mlkem_ciphertext", share[:1568], want.Ciphertext)
	same("mlkem_shared_secret", secret[:32], want.SharedSecret)
	same("ecdh_x", secret[32:], want.ECDHX)
	same("secret", secret, want.Secret)
	transcript := termwire.Transcript(grant, hello)
	same("transcript", transcript, want.Transcript)
	prk, err := termwire.Extract(secret, transcript)
	if err != nil {
		return err
	}
	same("prk", prk, want.PRK)
	a, err := in.answer(t, v.signer)
	if err != nil {
		return err
	}
	if !bytes.Equal(a.Hello, hello) {
		t.Errorf("hello: got %s", a.Hello)
	}
	key, iv := a.Keys.Browser.Parts()
	same("browser key", key, want.Browser.Key)
	same("browser iv", iv, want.Browser.IV)
	key, iv = a.Keys.Host.Parts()
	same("host key", key, want.Host.Key)
	same("host iv", iv, want.Host.IV)

	// The browser.
	client, s, err := browser()
	if err != nil {
		return err
	}
	same("client_share", client.Share(), want.ClientShare)
	same("browser's transcript", s.Transcript, want.Transcript)
	same("browser's secret", s.Secret, want.Secret)
	same("browser's prk", s.PRK, want.PRK)
	same("browser's browser key", s.Browser.Key, want.Browser.Key)
	same("browser's browser iv", s.Browser.IV, want.Browser.IV)
	same("browser's host key", s.Host.Key, want.Host.Key)
	same("browser's host iv", s.Host.IV, want.Host.IV)
	return nil
}

// frameFields spells a frame as the manifest does.
func frameFields(t *testing.T, f termwire.Frame) map[string]any {
	t.Helper()
	payload := map[string]any{}
	data := func(b termwire.Text) string { return base64.StdEncoding.EncodeToString(b) }
	switch p := f.Payload.(type) {
	case termwire.Resume:
		payload["generation"] = float64(p.Generation)
	case termwire.Input:
		payload["data"] = data(p.Data)
	case termwire.Resize:
		payload["cols"], payload["rows"] = float64(p.Cols), float64(p.Rows)
	case termwire.Signal:
		payload["signal"] = float64(p.Signal)
	case termwire.Ack, termwire.DiffRequest, termwire.InputAck:
	case termwire.Output:
		payload["data"] = data(p.Data)
	case termwire.Snapshot:
		payload["index"], payload["count"], payload["data"] = float64(p.Index), float64(p.Count), data(p.Data)
	case termwire.Gap:
		payload["next"] = float64(p.Next)
	case termwire.Exit:
		payload["kind"], payload["code"] = float64(p.Kind), float64(p.Code)
	case termwire.Alive:
		payload["host_time"] = float64(p.HostTime)
	case termwire.Started:
		payload["generation"] = float64(p.Generation)
	case termwire.Diff:
		payload["index"], payload["count"], payload["data"] = float64(p.Index), float64(p.Count), data(p.Data)
	case termwire.DiffFailed:
		payload["reason"] = float64(p.Reason)
	default:
		t.Fatalf("this test does not know the payload %T", p)
	}
	h := f.Header
	return map[string]any{
		"header": map[string]any{
			"attachment": h.Attachment.String(), "counter": float64(h.Counter), "epoch": float64(h.Epoch),
			"generation": float64(h.Generation), "length": float64(h.Length), "position": float64(h.Position),
			"type": float64(h.Type), "type_name": h.Type.String(),
		},
		"payload": payload,
	}
}

func (v vectors) frameCase(t *testing.T, c testCase) error {
	var ctx frameContext
	strict(t, c.Context, &ctx)
	var frames []content
	if c.Kind == "frame" {
		var in struct {
			Frame content `json:"frame"`
		}
		strict(t, c.Input, &in)
		frames = append(frames, in.Frame)
	} else {
		var in struct {
			Frames []content `json:"frames"`
		}
		strict(t, c.Input, &in)
		frames = in.Frames
	}

	// The keys are those the host derives in the exchange the case names.
	var in exchangeInput
	strict(t, v.find(t, ctx.Exchange).Input, &in)
	a, err := in.answer(t, v.signer)
	if err != nil {
		t.Fatal(err)
	}
	grant := grantOf(t, in.Grant.read(t))
	if grant.Attachment != ctx.Attachment {
		t.Fatalf("the exchange is of attachment %s, the frame of %s", grant.Attachment, ctx.Attachment)
	}
	key := a.Keys.Host
	if ctx.side(t) == termwire.Browser {
		key = a.Keys.Browser
	}

	opener, sealer := openerAt(t, key, ctx.NextCounter), sealerAt(t, key, ctx.NextCounter)
	rules := termwire.NewRules(grant)
	var opened []any
	for i, f := range frames {
		frame := f.read(t)
		got, err := opener.Open(frame)
		if err != nil {
			if i != len(frames)-1 {
				t.Errorf("frame %d of %d is refused, not the last one", i, len(frames))
			}
			refuses(t, "after the refusal", opener, frame, err)
			return err
		}
		opened = append(opened, frameFields(t, got))
		// The sealer makes the very bytes that the vector holds.
		if again, err := sealer.Seal(got.Header.Generation, got.Header.Position, got.Payload); err != nil || !bytes.Equal(again, frame) {
			t.Errorf("frame %d sealed again: %x, %v", i, again, err)
		}
		if c.Kind == "frame_sequence" && ctx.side(t) == termwire.Browser {
			if err := rules.Check(got); err != nil {
				t.Errorf("frame %d: the rules refuse it: %v", i, err)
			}
		}
	}
	if c.Kind == "frame" {
		c.expects(t, opened[0].(map[string]any))
	} else {
		c.expects(t, map[string]any{"frames": opened})
	}
	return nil
}
