// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/tpmkey"
	"github.com/brig-sh/brig/internal/cli"
)

// fakeTPM stands in for this machine's TPM. clear forgets every key it made,
// as a TPM clear does; createErr and signErr fail Create and each signature;
// a non-nil hang holds Open until it is closed.
type fakeTPM struct {
	mu                 sync.Mutex
	createErr, signErr error
	openErr            error
	hang               chan struct{}
	keys               map[string]*ecdsa.PrivateKey
	creates, opens     int
}

func (f *fakeTPM) Create() (hostlease.TPMKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	if f.createErr != nil {
		return nil, f.createErr
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	unique := make([]byte, 32)
	rand.Read(unique)
	point, _ := ec.PublicKey.Bytes()
	ref, err := tpmkey.ParseRef("tpm-p384-v1:" + base64.RawURLEncoding.EncodeToString(append(unique, point...)))
	if err != nil {
		return nil, err
	}
	if f.keys == nil {
		f.keys = map[string]*ecdsa.PrivateKey{}
	}
	f.keys[ref.String()] = ec
	return fakeKey{f, ref, ec}, nil
}

func (f *fakeTPM) Open(ref tpmkey.Ref) (hostlease.TPMKey, error) {
	if f.hang != nil {
		<-f.hang
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	if f.openErr != nil {
		return nil, f.openErr
	}
	ec, ok := f.keys[ref.String()]
	if !ok {
		return nil, tpmkey.ErrKeyGone
	}
	return fakeKey{f, ref, ec}, nil
}

func (f *fakeTPM) clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = nil
}

type fakeKey struct {
	f   *fakeTPM
	ref tpmkey.Ref
	ec  *ecdsa.PrivateKey
}

func (k fakeKey) Ref() tpmkey.Ref { return k.ref }

func (k fakeKey) Signer(seed []byte) (hostlease.HostSigner, error) {
	key, err := compsig.NewPrivateKey(seed, fakeEC(k))
	if err != nil {
		return nil, err
	}
	return hwSigner{key}, nil
}

type fakeEC fakeKey

func (e fakeEC) Public() crypto.PublicKey { return &e.ec.PublicKey }

func (e fakeEC) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	if e.f.signErr != nil {
		return nil, e.f.signErr
	}
	if _, ok := e.f.keys[e.ref.String()]; !ok {
		return nil, tpmkey.ErrKeyGone
	}
	return e.ec.Sign(r, digest, opts)
}

type hwSigner struct{ key *compsig.PrivateKey }

func (s hwSigner) Sign(m []byte) ([]byte, error) { return s.key.Sign(m) }
func (s hwSigner) KeyID() string                 { return s.key.KeyID() }
func (s hwSigner) Public() []byte                { return s.key.Public() }
func (s hwSigner) Custody() string               { return hoststmt.CustodyHardware }

// unavailable are the ErrUnavailable errors tpmkey returns, as it words them.
var unavailable = map[string]error{
	"no device": fmt.Errorf("%w: %w", tpmkey.ErrUnavailable,
		&fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: syscall.ENOENT}),
	"no permission": fmt.Errorf("%w: %w", tpmkey.ErrUnavailable,
		&fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: syscall.EACCES}),
	"no P-384": fmt.Errorf("%w: the TPM has no ECC P-384", tpmkey.ErrUnavailable),
	"owner password": fmt.Errorf("%w: its owner hierarchy has a password or is disabled: %w", tpmkey.ErrUnavailable,
		errors.New("TPM_RC_BAD_AUTH")),
}

// noKeyPart fails when s holds the record's key or any part of it: the seed,
// the reference, or the base64 of either.
func noKeyPart(t *testing.T, what, s string, rec hostlease.HostRecord) {
	t.Helper()
	noSecret(t, what, s, rec)
	body := strings.TrimPrefix(rec.ReportingKey, "tpm-v1:")
	seed, ref, _ := strings.Cut(body, ".")
	for _, part := range []string{seed, ref, strings.TrimPrefix(ref, "tpm-p384-v1:")} {
		if len(part) >= 16 && strings.Contains(s, part[:16]) {
			t.Errorf("%s holds a part of the host's key: %q", what, s)
		}
	}
}

// With a usable TPM, brig host enroll makes the key there and says so.
func TestEnrollMakesTheKeyInTheTPM(t *testing.T) {
	e := newEnroll(t, nil)
	f := &fakeTPM{}
	hostTPM = f
	out, err := e.run(e.url, "--token-file", e.tokenFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, _ := e.store.Load(e.url)
	if !got.KeyInTPM() || got.ReportingCustody != hoststmt.CustodyHardware || f.creates != 1 {
		t.Fatalf("record in TPM %v, custody %q, %d creates", got.KeyInTPM(), got.ReportingCustody, f.creates)
	}
	for _, w := range []string{"Key location:  TPM (the ECDSA half", "Key custody:   hardware"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "in software") {
		t.Errorf("output says software:\n%s", out)
	}
	noKeyPart(t, "output", out, got)
	s, err := got.Signer(f)
	if err != nil || s.KeyID() != got.ReportingKeyID {
		t.Fatalf("the kept record does not sign: %v", err)
	}
}

// With no usable TPM, the key is made in software and the output says so and
// why; for a permission problem, it says what access is needed.
func TestEnrollWithNoTPMSaysTheKeyIsSoftware(t *testing.T) {
	for reason, cause := range unavailable {
		e := newEnroll(t, nil)
		hostTPM = &fakeTPM{createErr: cause}
		out, err := e.run(e.url, "--token-file", e.tokenFile)
		if err != nil {
			t.Fatalf("%s: %v\n%s", reason, err, out)
		}
		got, _ := e.store.Load(e.url)
		if got.KeyInTPM() || got.ReportingCustody != hoststmt.CustodyUserReadable {
			t.Errorf("%s: in TPM %v, custody %q", reason, got.KeyInTPM(), got.ReportingCustody)
		}
		for _, w := range []string{"Key location:  software, in the host record", "Key custody:   user-readable",
			"is in software", cause.Error(), "A copy of the record can sign as this host"} {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output lacks %q:\n%s", reason, w, out)
			}
		}
		access := strings.Contains(out, "read and write access to /dev/tpmrm0") && strings.Contains(out, "tss group")
		if access != (reason == "no permission") {
			t.Errorf("%s: names the device access = %v:\n%s", reason, access, out)
		}
		noKeyPart(t, "output", out, got)
	}
}

// --require-tpm refuses when no TPM is usable, before the token is spent.
func TestEnrollRequireTPMRefusesBeforeTheRequest(t *testing.T) {
	for reason, cause := range unavailable {
		e := newEnroll(t, nil)
		hostTPM = &fakeTPM{createErr: cause}
		out, err := e.run(e.url, "--token-file", e.tokenFile, "--require-tpm")
		if err == nil || e.hits.Load() != 0 {
			t.Fatalf("%s: err = %v, %d requests\n%s", reason, err, e.hits.Load(), out)
		}
		for _, w := range []string{"--require-tpm", cause.Error(), "token is not spent"} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error lacks %q: %v", reason, w, err)
			}
		}
		if got := strings.Contains(err.Error(), "tss group"); got != (reason == "no permission") {
			t.Errorf("%s: names the tss group = %v: %v", reason, got, err)
		}
		if _, lerr := e.store.Load(e.url); !errors.Is(lerr, hostlease.ErrNotFound) {
			t.Errorf("%s: a record was kept", reason)
		}
	}
	// Off Linux there is no TPM at all.
	e := newEnroll(t, nil)
	if _, err := e.run(e.url, "--token-file", e.tokenFile, "--require-tpm"); err == nil || e.hits.Load() != 0 {
		t.Fatalf("no TPM: err = %v, %d requests", err, e.hits.Load())
	}
}

// A TPM that is there and fails refuses before the token is spent and names
// --software-key, which then enrolls without opening the TPM.
func TestEnrollRefusesAFailingTPMAndNamesSoftwareKey(t *testing.T) {
	for name, f := range map[string]*fakeTPM{
		"at create":         {createErr: errors.New("TPM_RC_FAILURE")},
		"at test signature": {signErr: errors.New("TPM_RC_LOCKOUT")},
	} {
		e := newEnroll(t, nil)
		hostTPM = f
		for _, args := range [][]string{nil, {"--require-tpm"}} {
			out, err := e.run(append([]string{e.url, "--token-file", e.tokenFile}, args...)...)
			if err == nil || e.hits.Load() != 0 {
				t.Fatalf("%s %v: err = %v, %d requests\n%s", name, args, err, e.hits.Load(), out)
			}
			for _, w := range []string{"TPM failed", "token is not spent", "--software-key"} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%s %v: error lacks %q: %v", name, args, w, err)
				}
			}
		}
		creates := f.creates
		out, err := e.run(e.url, "--token-file", e.tokenFile, "--software-key")
		if err != nil || f.creates != creates || f.opens != 0 {
			t.Fatalf("%s, --software-key: err %v, the TPM was used\n%s", name, err, out)
		}
		if got, _ := e.store.Load(e.url); got.KeyInTPM() || strings.Contains(out, "is in software, in the host record, because") {
			t.Errorf("%s, --software-key: in TPM %v, or a reason was given:\n%s", name, got.KeyInTPM(), out)
		}
	}
}

func TestEnrollTPMFlagsTogetherAreAUsageError(t *testing.T) {
	e := newEnroll(t, nil)
	f := &fakeTPM{}
	hostTPM = f
	_, err := e.run(e.url, "--token-file", e.tokenFile, "--require-tpm", "--software-key")
	if cli.ExitCode(err) != 2 || e.hits.Load() != 0 || f.creates != 0 {
		t.Fatalf("err = %v, %d requests, %d creates", err, e.hits.Load(), f.creates)
	}
}

// Enrolling again over a record whose TPM no longer holds its key makes a new
// key, and brig host leave needs no TPM at all.
func TestEnrollAgainAndLeaveWithTheTPMKeyGone(t *testing.T) {
	e := newEnroll(t, nil)
	f := &fakeTPM{}
	hostTPM = f
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	first, _ := e.store.Load(e.url)
	f.clear()
	if _, err := first.Signer(f); !errors.Is(err, hostlease.ErrKeyGone) {
		t.Fatalf("the cleared TPM still signs: %v", err)
	}
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("enroll again: %v\n%s", err, out)
	}
	second, _ := e.store.Load(e.url)
	if !second.KeyInTPM() || second.ReportingKeyID == first.ReportingKeyID {
		t.Fatal("enrolling again kept the gone key")
	}
	if _, err := second.Signer(f); err != nil {
		t.Fatalf("the new key does not sign: %v", err)
	}

	f.clear()
	g := &fakeTPM{openErr: errors.New("the TPM is not to be opened"), createErr: errors.New("the TPM is not to be used")}
	hostTPM = g
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"leave", e.url}); err != nil {
		t.Fatalf("leave: %v\n%s", err, out.String())
	}
	if _, err := e.store.Load(e.url); !errors.Is(err, hostlease.ErrNotFound) || g.opens+g.creates != 0 {
		t.Fatalf("leave: record still kept (%v), or the TPM was used", err)
	}
	noKeyPart(t, "leave output", out.String(), second)
}

func TestCompletionOffersTheTPMFlags(t *testing.T) {
	got := completeHost([]string{"enroll"}, "--")
	for _, w := range []string{"--require-tpm", "--software-key"} {
		if !slices.Contains(got, w) {
			t.Errorf("completion of brig host enroll lacks %s: %v", w, got)
		}
	}
}

// enrolledInTPM enrolls through f and returns the env and the kept record.
func enrolledInTPM(t *testing.T, f *fakeTPM) (*enrollEnv, hostlease.HostRecord) {
	t.Helper()
	e := newEnroll(t, nil)
	hostTPM = f
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	rec, _ := e.store.Load(e.url)
	return e, rec
}

func hostStatus(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := hostCmd(&out, append([]string{"status"}, args...)); err != nil {
		t.Fatalf("status: %v\n%s", err, out.String())
	}
	return out.String()
}

// Status says where a managed host's key is, and when the TPM no longer
// holds it, in text and in JSON, and prints everything else as well.
func TestStatusSaysWhereTheKeyIs(t *testing.T) {
	f := &fakeTPM{}
	e, rec := enrolledInTPM(t, f)
	out := hostStatus(t, e.url)
	if !strings.Contains(out, "Key location:     TPM (the ECDSA half") || strings.Contains(out, "not checked") {
		t.Errorf("status:\n%s", out)
	}
	if js := hostStatus(t, e.url, "--json"); !strings.Contains(js, `"key_location": "tpm"`) || strings.Contains(js, "key_gone") {
		t.Errorf("status --json:\n%s", js)
	}

	f.clear()
	out = hostStatus(t, e.url)
	for _, w := range []string{"Key location:     TPM, but the TPM no longer holds", "brig host leave", "brig host enroll", "Agent:", "Lease"} {
		if !strings.Contains(out, w) {
			t.Errorf("status of a gone key lacks %q:\n%s", w, out)
		}
	}
	js := hostStatus(t, e.url, "--json")
	if !strings.Contains(js, `"key_gone": true`) {
		t.Errorf("status --json of a gone key:\n%s", js)
	}
	noKeyPart(t, "status", out+js, rec)
}

// A TPM that hangs or fails leaves the key unchecked, says why, and holds
// back nothing else status prints.
func TestStatusWithATPMThatHangsOrFails(t *testing.T) {
	f := &fakeTPM{}
	e, rec := enrolledInTPM(t, f)
	ow := keyWait
	t.Cleanup(func() { keyWait = ow })
	keyWait = 50 * time.Millisecond

	f.hang = make(chan struct{})
	t.Cleanup(func() { close(f.hang) })
	start := time.Now()
	out := hostStatus(t, e.url)
	if time.Since(start) > 5*time.Second {
		t.Fatal("status waited on the hanging TPM")
	}
	for _, w := range []string{"not checked: the TPM did not answer within 50ms", "Agent:", "Lease"} {
		if !strings.Contains(out, w) {
			t.Errorf("status with a hanging TPM lacks %q:\n%s", w, out)
		}
	}
	noKeyPart(t, "status", out, rec)

	g := &fakeTPM{openErr: errors.New("TPM_RC_RETRY")}
	hostTPM = g
	out = hostStatus(t, e.url)
	if !strings.Contains(out, "not checked: TPM_RC_RETRY") || strings.Contains(out, "no longer holds") {
		t.Errorf("status with a failing TPM:\n%s", out)
	}
}

// Status opens the TPM only for a record whose key is there.
func TestStatusOpensTheTPMOnlyForATPMRecord(t *testing.T) {
	e := newEnroll(t, nil)
	if _, err := e.run(e.url, "--token-file", e.tokenFile, "--software-key"); err != nil {
		t.Fatal(err)
	}
	f := &fakeTPM{openErr: errors.New("opened")}
	hostTPM = f
	out := hostStatus(t, e.url)
	if !strings.Contains(out, "Key location:     software, in the host record") {
		t.Errorf("status of a software key:\n%s", out)
	}
	if js := hostStatus(t, e.url, "--json"); !strings.Contains(js, `"key_location": "software"`) {
		t.Errorf("status --json of a software key:\n%s", js)
	}
	setup(t, false, rec(canon(t, signedIn), true, "sre"))
	hostTPM = f
	if out := hostStatus(t); strings.Contains(out, "Key location") {
		t.Errorf("status of a laptop's record shows a key location:\n%s", out)
	}
	if f.opens+f.creates != 0 {
		t.Fatalf("status used the TPM: %d opens, %d creates", f.opens, f.creates)
	}
}
