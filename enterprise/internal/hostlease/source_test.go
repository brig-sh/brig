// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/wrap"
)

type sourceEnv struct {
	r      *Runner
	out    *bytes.Buffer
	srv    *httptest.Server
	hits   atomic.Int32
	state  string
	leases *LeaseStore
	signer signer
	rec    HostRecord
	token  *TokenResult
	// answer is what the server does next.
	answer func(w http.ResponseWriter)
}

// newSourceEnv is a Runner over a fake deployment, an in-memory host record
// store, a lease store in a temporary directory and a fixed clock.
func newSourceEnv(t *testing.T, enrolled bool) *sourceEnv {
	t.Helper()
	e := &sourceEnv{out: &bytes.Buffer{}, state: t.TempDir(), signer: newSigner(t), token: &TokenResult{Token: testToken}}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			return
		}
		e.answer(w)
	}))
	t.Cleanup(e.srv.Close)
	e.rec = e.signer.record()
	e.rec.Deployment = e.srv.URL
	hosts := NewMemoryStore()
	if enrolled {
		if err := hosts.Save(e.rec); err != nil {
			t.Fatal(err)
		}
	}
	e.leases = NewLeaseStore(e.state)
	e.r = &Runner{
		Deployment: func() (nofireauth.Deployment, error) { return nofireauth.ParseDeployment(e.srv.URL) },
		OpenStore:  func(context.Context) (Store, error) { return hosts, nil },
		Token:      func(nofireauth.Deployment) TokenResult { return *e.token },
		Leases:     func() (*LeaseStore, error) { return e.leases, nil },
		StateDir:   func() (string, error) { return e.state, nil },
		MachineID:  func() (string, error) { return testMachine, nil },
		BootDigest: func(string) string { return "sha256:img" },
		Now:        func() time.Time { return testNow },
		Out:        e.out,
	}
	return e
}

func (e *sourceEnv) serve(t *testing.T, m map[string]any) {
	sg := e.signer.signMap(t, m)
	e.answer = func(w http.ResponseWriter) { w.Write([]byte(responseJSON(sg))) }
}

func (e *sourceEnv) status(code int, body string) {
	e.answer = func(w http.ResponseWriter) { w.WriteHeader(code); w.Write([]byte(body)) }
}

func (e *sourceEnv) ask(v wrap.Verbosity) (*wrap.PolicySet, error) {
	return e.r.PolicySource(context.Background(), wrap.PolicyRun{Profile: "claude-code", Sandbox: "brig-x", Verbosity: v})
}

func TestPolicySourceReturnsTheLeasesPolicy(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	set, err := e.ask(wrap.Normal)
	if err != nil {
		t.Fatal(err)
	}
	if set == nil || len(set.Docs) != 1 || len(set.Origins) != 1 {
		t.Fatalf("set = %+v", set)
	}
	if set.Docs[0].Metadata.Name != "team-egress" || set.Docs[0].Spec.Egress == nil || set.Docs[0].Spec.Egress.Default != "deny" {
		t.Errorf("doc = %+v", set.Docs[0])
	}
	if set.Origins[0] != "lease:team@12" {
		t.Errorf("origin = %q", set.Origins[0])
	}
	if d := e.r.Decision(); d == nil || d.Outcome != Current || d.Deployment != e.srv.URL || d.Host != "laptop" {
		t.Errorf("decision = %+v, want current for the record's deployment and host", d)
	}
	if e.out.Len() != 0 {
		t.Errorf("a current lease printed %q", e.out.String())
	}
	// The lease and the floor were kept.
	if _, ok := e.leases.Load(e.srv.URL); !ok || e.leases.Floors(e.srv.URL)["team"] != 5 {
		t.Error("the lease was not kept")
	}
}

func TestPolicySourceNullPolicyIsNoOpinion(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(nil))
	set, err := e.ask(wrap.Normal)
	if set != nil || err != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if d := e.r.Decision(); d.Outcome != Current {
		t.Errorf("outcome = %s", d.Outcome)
	}
	if e.out.Len() != 0 {
		t.Errorf("printed %q", e.out.String())
	}
}

func TestPolicySourceRefusals(t *testing.T) {
	for _, tc := range []struct {
		name         string
		code         int
		body         string
		contains     string
		wantNotSaved bool
	}{
		{"host revoked", 403, `{"error":{"code":"host_revoked"}}`, "revoked this host", true},
		{"host contained", 403, `{"error":{"code":"host_revoked","message":"This host is contained. An admin can release it.","reason":"contained"}}`, "contained this host", true},
		{"host key off", 403, `{"error":{"code":"host_revoked","message":"This host's key is turned off. An owner or an admin can reinstate it.","reason":"key_off"}}`, "turned this host's key off", true},
		{"host revoked, unknown reason", 403, `{"error":{"code":"host_revoked","reason":"paused"}}`, "revoked this host", true},
		{"sign-in invalid", 401, ``, "brig login", true},
		{"policy revoked", 409, `{"error":{"code":"policy_revoked"}}`, "was revoked", true},
		{"unknown host", 404, `{"error":{"code":"unknown_host"}}`, "brig login", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			// A good lease from an earlier run is held, and must not rescue
			// the refusal.
			e.serve(t, statementMap(policyMap("team", 5, docYAML)))
			if _, err := e.ask(wrap.Normal); err != nil {
				t.Fatal(err)
			}
			e.status(tc.code, tc.body)
			set, err := e.ask(wrap.Normal)
			var refusal *wrap.PolicyRefusal
			if !errors.As(err, &refusal) || set != nil {
				t.Fatalf("set = %+v, err = %v", set, err)
			}
			if !strings.Contains(refusal.Message, tc.contains) || strings.Contains(refusal.Message, testToken) {
				t.Errorf("message = %q", refusal.Message)
			}
			if d := e.r.Decision(); d.Outcome != Refused {
				t.Errorf("outcome = %s", d.Outcome)
			}
			// A refused run writes no journal line.
			e.r.RecordRun(RunInfo{Sandbox: "brig-x"})
			if _, err := os.Stat(filepath.Join(e.state, "host", "runs.jsonl")); err == nil {
				t.Error("a refused run was journaled")
			}
		})
	}
}

func TestPolicySourceNotEnrolledHasNoOpinion(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(e *sourceEnv)
	}{
		{"no host record", func(*sourceEnv) {}},
		{"not signed in", func(e *sourceEnv) { *e.token = TokenResult{} }},
		// A run started by hand on a managed host goes as on a host with no
		// record: nothing serves a managed host yet.
		{"a managed host record", func(e *sourceEnv) {
			rec := e.rec
			rec.Managed = true
			st, _ := e.r.OpenStore(context.Background())
			// A managed record does not replace a laptop's, so it replaces
			// none here.
			if err := st.Delete(rec.Deployment); err != nil {
				panic(err)
			}
			if err := st.Save(rec); err != nil {
				panic(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSourceEnv(t, tc.name != "no host record")
			e.status(403, `{"error":{"code":"host_revoked"}}`)
			tc.setup(e)
			set, err := e.ask(wrap.Verbose)
			if set != nil || err != nil {
				t.Fatalf("set = %+v, err = %v", set, err)
			}
			if e.out.Len() != 0 {
				t.Errorf("printed %q", e.out.String())
			}
			if e.hits.Load() != 0 {
				t.Error("the server was asked")
			}
			if d := e.r.Decision(); d.Outcome != NotEnrolled {
				t.Errorf("outcome = %s", d.Outcome)
			}
			e.r.RecordRun(RunInfo{Sandbox: "brig-x"})
			if _, err := os.Stat(filepath.Join(e.state, "host")); err == nil {
				t.Error("a host that is not enrolled wrote files")
			}
		})
	}
}

// keepLeaseOf enrolls the host with deployment, as brig login does: a host
// record, changed by edit when it is not nil, and the first lease.
func (e *sourceEnv) keepLeaseOf(t *testing.T, deployment string, edit func(*HostRecord)) {
	t.Helper()
	rec := e.rec
	rec.Deployment = deployment
	if edit != nil {
		edit(&rec)
	}
	st, err := e.r.OpenStore(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(rec); err != nil {
		t.Fatal(err)
	}
	e.keepLeaseOnly(t, deployment)
}

func (e *sourceEnv) keepLeaseOnly(t *testing.T, deployment string) {
	t.Helper()
	if err := e.leases.Accept(deployment, Lease{Signed: Signed{Statement: []byte("s"), Signature: []byte("g"), KeyID: "k"}}); err != nil {
		t.Fatal(err)
	}
}

// A run asks the deployment BRIG_NOFIRE_URL names, else the default. On a host
// enrolled only with another one it says so once, and still asks nobody.
func TestPolicySourceSaysTheHostIsEnrolledElsewhere(t *testing.T) {
	const one = "brig: this host is not enrolled with https://my.nofire.ai, but it is enrolled with https://one.example. This run asks for no lease and uses your local policies. BRIG_NOFIRE_URL selects the deployment\n"
	const two = "brig: this host is not enrolled with https://my.nofire.ai, but it is enrolled with https://one.example, https://two.example. This run asks for no lease and uses your local policies. BRIG_NOFIRE_URL selects the deployment\n"
	enrollOne := func(t *testing.T, e *sourceEnv) { e.keepLeaseOf(t, "https://one.example", nil) }
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, e *sourceEnv)
		v     wrap.Verbosity
		want  string
	}{
		{"another deployment", enrollOne, wrap.Normal, one},
		{"two other deployments", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOf(t, "https://two.example", nil)
			enrollOne(t, e)
		}, wrap.Normal, two},
		{"not signed in", func(t *testing.T, e *sourceEnv) {
			enrollOne(t, e)
			*e.token = TokenResult{}
		}, wrap.Normal, one},
		{"quiet", enrollOne, wrap.Quiet, ""},
		{"no records at all", func(*testing.T, *sourceEnv) {}, wrap.Normal, ""},
		{"a lease file with no host record", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOnly(t, "https://one.example")
		}, wrap.Normal, ""},
		{"a revoked record", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOf(t, "https://one.example", func(r *HostRecord) { r.Revoked = true })
		}, wrap.Normal, ""},
		{"a managed host's record", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOf(t, "https://one.example", func(r *HostRecord) { r.Managed = true })
		}, wrap.Normal, ""},
		{"a record pinned to ed25519", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOf(t, "https://one.example", func(r *HostRecord) { r.SigningAlgorithm = "" })
		}, wrap.Normal, ""},
		{"a record made on another machine", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOf(t, "https://one.example", func(r *HostRecord) { r.MachineID = "OTHER-MACHINE" })
		}, wrap.Normal, ""},
		{"the machine id cannot be read", func(t *testing.T, e *sourceEnv) {
			e.keepLeaseOf(t, "https://one.example", func(r *HostRecord) { r.MachineID = "OTHER-MACHINE" })
			e.r.MachineID = func() (string, error) { return "", errors.New("no machine id") }
		}, wrap.Normal, one},
		{"the other record cannot be read", func(t *testing.T, e *sourceEnv) {
			enrollOne(t, e)
			// The second open is the one for the other deployment.
			open, opens := e.r.OpenStore, 0
			e.r.OpenStore = func(ctx context.Context) (Store, error) {
				if opens++; opens == 2 {
					return nil, errors.New("the keychain is locked")
				}
				return open(ctx)
			}
		}, wrap.Normal, ""},
		{"the lease store cannot be opened", func(t *testing.T, e *sourceEnv) {
			enrollOne(t, e)
			e.r.Leases = func() (*LeaseStore, error) { return nil, errors.New("no home") }
		}, wrap.Normal, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("BRIG_NOFIRE_URL", "")
			e := newSourceEnv(t, false)
			e.r.Deployment = nil
			e.status(500, "")
			tc.setup(t, e)
			// A second question in the same run prints nothing more.
			for range 2 {
				if set, err := e.ask(tc.v); set != nil || err != nil {
					t.Fatalf("set = %+v, err = %v", set, err)
				}
			}
			if e.out.String() != tc.want {
				t.Errorf("printed %q, want %q", e.out.String(), tc.want)
			}
			if d := e.r.Decision(); d.Outcome != NotEnrolled {
				t.Errorf("outcome = %s", d.Outcome)
			}
		})
	}
}

// A quiet run would drop the line, so it must not wait on the keychain for it:
// it reads the record of its own deployment and looks no further.
func TestPolicySourceQuietDoesNotLookForOtherEnrollments(t *testing.T) {
	t.Setenv("BRIG_NOFIRE_URL", "")
	e := newSourceEnv(t, false)
	e.r.Deployment = nil
	e.keepLeaseOf(t, "https://one.example", nil)
	open, opens := e.r.OpenStore, 0
	e.r.OpenStore = func(ctx context.Context) (Store, error) {
		opens++
		return open(ctx)
	}
	e.r.Leases = func() (*LeaseStore, error) {
		t.Error("a quiet run listed the kept leases")
		return e.leases, nil
	}
	if set, err := e.ask(wrap.Quiet); set != nil || err != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if opens != 1 {
		t.Errorf("the host record store was opened %d times, want once", opens)
	}
}

// The deployment that was signed in to with a URL argument is never asked by a
// run that resolves another: the line is all it gets.
func TestPolicySourceNeverAsksTheOtherDeployment(t *testing.T) {
	t.Setenv("BRIG_NOFIRE_URL", "")
	e := newSourceEnv(t, false)
	e.r.Deployment = nil
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	e.keepLeaseOf(t, e.srv.URL, nil)
	set, err := e.ask(wrap.Normal)
	if set != nil || err != nil || e.hits.Load() != 0 {
		t.Fatalf("set = %+v, err = %v, hits = %d", set, err, e.hits.Load())
	}
	want := "brig: this host is not enrolled with https://my.nofire.ai, but it is enrolled with " + e.srv.URL + ". This run asks for no lease and uses your local policies. BRIG_NOFIRE_URL selects the deployment\n"
	if e.out.String() != want {
		t.Errorf("printed %q, want %q", e.out.String(), want)
	}
}

func TestPolicySourceWithNoTokenSourceHasNoOpinion(t *testing.T) {
	e := newSourceEnv(t, true)
	e.r.Token = nil
	e.status(500, "")
	if set, err := e.ask(wrap.Normal); set != nil || err != nil || e.hits.Load() != 0 {
		t.Fatalf("set = %+v, err = %v, hits = %d", set, err, e.hits.Load())
	}
}

func TestPolicySourceOutage(t *testing.T) {
	// An expired lease held through an outage is refused, not bound: see
	// TestPolicySourceExpiredLeaseUnreachableDoesNotRun.
	good := statementMap(policyMap("team", 5, docYAML))
	for _, tc := range []struct {
		name    string
		held    map[string]any
		v       wrap.Verbosity
		wantSet bool
		wantOut []string
		state   string
		down    int
	}{
		{"a current lease is held, normal level: quiet", good, wrap.Normal, true, nil, "current", 503},
		{"a bare 404 is an outage, not a refusal", good, wrap.Normal, true, nil, "current", 404},
		{"a current lease is held, verbose level: one line", good, wrap.Verbose, true, []string{"uses the lease held until"}, "current", 503},
		{"no lease is held: local policies, one line", nil, wrap.Normal, false, []string{"no lease is held"}, "none", 503},
		{"quiet prints nothing", good, wrap.Quiet, true, nil, "current", 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			if tc.held != nil {
				// An earlier run held this lease. Build it at the time it was issued.
				sg := e.signer.signMap(t, tc.held)
				l, err := VerifyLease(e.rec, sg.Statement, sg.Signature, sg.KeyID, testNow, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := e.leases.Accept(e.srv.URL, l); err != nil {
					t.Fatal(err)
				}
			}
			e.status(tc.down, `{"error":"down"}`)
			set, err := e.ask(tc.v)
			if err != nil {
				t.Fatalf("an outage stopped the run: %v", err)
			}
			if (set != nil) != tc.wantSet {
				t.Fatalf("set = %+v", set)
			}
			if set != nil && set.Origins[0] != "lease:team@12" {
				t.Errorf("origin = %q", set.Origins[0])
			}
			if len(tc.wantOut) == 0 && e.out.Len() != 0 {
				t.Errorf("printed %q", e.out.String())
			}
			for _, sub := range tc.wantOut {
				if !strings.Contains(e.out.String(), sub) {
					t.Errorf("output %q lacks %q", e.out.String(), sub)
				}
			}
			if n := strings.Count(e.out.String(), "\n"); n > 1 {
				t.Errorf("%d lines: %q", n, e.out.String())
			}
			e.r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code"})
			if got := readJournal(t, e.state); len(got) != 1 || got[0]["lease_state"] != tc.state {
				t.Errorf("journal = %v", got)
			}
		})
	}
}

// A sign-in that cannot be used is an outage here: there is no token to ask
// with, and a run is never stopped by one.
func TestPolicySourceExpiredSignInIsAnOutage(t *testing.T) {
	for name, res := range map[string]TokenResult{
		"expired":    {Expired: true},
		"timed out":  {TimedOut: true},
		"unaccepted": {Unaccepted: "SSL_CERT_FILE"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			*e.token = res
			e.status(500, "")
			set, err := e.ask(wrap.Normal)
			if set != nil || err != nil {
				t.Fatalf("set = %+v, err = %v", set, err)
			}
			if e.hits.Load() != 0 {
				t.Error("a request was sent with no token")
			}
			if d := e.r.Decision(); d.Outcome != NoLease || !strings.Contains(e.out.String(), "no lease is held") ||
				!strings.Contains(e.out.String(), "sign-in could not be used") || strings.Contains(e.out.String(), "reached") {
				t.Errorf("outcome = %s, out = %q", d.Outcome, e.out.String())
			}
		})
	}
}

// A login store that fails, such as a remote one that answered 403, is not a
// sign-out: with no lease held the run goes on under the local policies, and
// says once that the sign-in could not be read, naming the store's failure.
// Nothing is asked of the deployment.
func TestPolicySourceFailingLoginStoreSaysSoAndUsesTheLocalPolicies(t *testing.T) {
	e := newSourceEnv(t, true)
	*e.token = TokenResult{Err: errors.New("Secret Manager answered 403 PERMISSION_DENIED")}
	e.status(500, "")
	set, err := e.ask(wrap.Normal)
	if set != nil || err != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if e.hits.Load() != 0 {
		t.Error("a request was sent with no token")
	}
	out := e.out.String()
	if strings.Count(out, "secret store") != 1 || !strings.Contains(out, "403") ||
		!strings.Contains(out, "local policies") {
		t.Errorf("out = %q, want one line that names the store's failure, and the local policies", out)
	}
}

// A login store that answers fast with an error and one that does not answer
// in time decide the run alike: both go through Decide, so the revoked marker,
// the machine check and the refusal of an expired lease apply to both, and a
// held lease that is current binds both. The store's error is told once
// besides.
func TestPolicySourceAFailingAndATimedOutLoginStoreDecideAlike(t *testing.T) {
	type result struct {
		outcome Outcome
		message string
		bound   bool
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, e *sourceEnv)
		want  Outcome
	}{
		{"no lease held", func(*testing.T, *sourceEnv) {}, NoLease},
		{"the revoked marker", func(t *testing.T, e *sourceEnv) {
			hosts := NewMemoryStore()
			rec := e.rec
			rec.Revoked, rec.RevokedAt = true, testNow
			if err := hosts.Save(rec); err != nil {
				t.Fatal(err)
			}
			e.r.OpenStore = func(context.Context) (Store, error) { return hosts, nil }
		}, Refused},
		{"another machine", func(t *testing.T, e *sourceEnv) {
			e.r.MachineID = func() (string, error) { return "MACHINE-2", nil }
		}, Refused},
		{"a held lease that expired", func(t *testing.T, e *sourceEnv) {
			holdLease(t, e)
			e.r.Now = func() time.Time { return testNow.Add(time.Hour) }
		}, Refused},
		{"a held lease that is current", holdLease, Cached},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := map[string]result{}
			for name, tok := range map[string]TokenResult{
				"timed out": {TimedOut: true},
				"failing":   {Err: errors.New("Secret Manager answered 403 PERMISSION_DENIED")},
			} {
				e := newSourceEnv(t, true)
				tc.setup(t, e)
				*e.token = tok
				hits := e.hits.Load()
				set, err := e.ask(wrap.Normal)
				var refusal *wrap.PolicyRefusal
				errors.As(err, &refusal)
				if err != nil && refusal == nil {
					t.Fatalf("%s: err = %v", name, err)
				}
				if e.hits.Load() != hits {
					t.Errorf("%s: a request was sent with no token", name)
				}
				d := e.r.Decision()
				r := result{outcome: d.Outcome, message: d.Refusal + d.Notice + d.Verbose, bound: set != nil}
				if refusal != nil {
					r.message = refusal.Message
				}
				// Each env has a server of its own, so the deployment is named
				// out of the message before the two are compared.
				r.message = strings.ReplaceAll(r.message, e.srv.URL, "DEPLOYMENT")
				got[name] = r
				if says := strings.Count(e.out.String(), "brig's secret store"); (name == "failing") != (says == 1) {
					t.Errorf("%s: out = %q, want the store's failure told once, and only for it", name, e.out.String())
				}
			}
			if got["timed out"] != got["failing"] {
				t.Fatalf("a timed-out read decided %+v and a failing one %+v; want the same", got["timed out"], got["failing"])
			}
			if got["failing"].outcome != tc.want {
				t.Errorf("outcome = %s, want %s", got["failing"].outcome, tc.want)
			}
		})
	}
}

// holdLease has the run of e fetch and keep a lease, which expires 15
// minutes after testNow.
func holdLease(t *testing.T, e *sourceEnv) {
	t.Helper()
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	e.out.Reset()
}

func TestPolicySourceBadFreshLeaseDoesNotFallBack(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	// The next lease is signed by another key.
	bad := statementMap(policyMap("team", 6, docYAML))
	sg := newSigner(t).signMap(t, bad)
	e.answer = func(w http.ResponseWriter) { w.Write([]byte(responseJSON(sg))) }
	set, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || set != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if !strings.Contains(refusal.Message, "did not verify") {
		t.Errorf("message = %q", refusal.Message)
	}
	// Nothing about the bad lease was kept.
	if f := e.leases.Floors(e.srv.URL)["team"]; f != 5 {
		t.Errorf("floor = %d", f)
	}
}

func TestPolicySourceRefusesAnOlderLeaseAndRaisesTheFloor(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 7, docYAML)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	e.serve(t, statementMap(policyMap("team", 6, docYAML)))
	_, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "older") {
		t.Fatalf("err = %v", err)
	}
	e.serve(t, statementMap(policyMap("team", 9, docYAML)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if f := e.leases.Floors(e.srv.URL)["team"]; f != 9 {
		t.Errorf("floor = %d", f)
	}
}

func TestPolicySourceRefusesARecordOfAnotherMachine(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(nil))
	e.r.MachineID = func() (string, error) { return "MACHINE-2", nil }
	_, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "another machine") {
		t.Fatalf("err = %v", err)
	}
	// A machine id that cannot be read leaves the lease's own check, and says
	// so once.
	e.out.Reset()
	e.r.MachineID = func() (string, error) { return "", errors.New("no ioreg") }
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if out := e.out.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "machine's id could not be read") || !strings.Contains(out, "no ioreg") {
		t.Errorf("output = %q", out)
	}
	e.out.Reset()
	if _, err := e.ask(wrap.Quiet); err != nil || e.out.Len() != 0 {
		t.Errorf("-q: err = %v, output = %q", err, e.out.String())
	}
}

func TestPolicySourceNamesUnenforcedRules(t *testing.T) {
	e := newSourceEnv(t, true)
	doc := map[string]any{
		"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
		"spec": map[string]any{"egress": map[string]any{"default": "deny"}, "filesystem": map[string]any{}, "commands": []any{}},
	}
	e.serve(t, statementMap(policyMap("team", 1, doc)))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	out := e.out.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, "commands, filesystem") || !strings.Contains(out, "lease:team@12") {
		t.Errorf("output = %q", out)
	}
}

// Nothing the runner prints holds the token or the host key.
func TestPolicySourceOutputHoldsNoSecret(t *testing.T) {
	e := newSourceEnv(t, true)
	e.status(500, testToken+" HOST-KEY-SECRET")
	_, _ = e.ask(wrap.Verbose)
	e.status(403, `{"error":{"code":"host_revoked"}}`)
	_, err := e.ask(wrap.Verbose)
	all := e.out.String() + err.Error()
	for _, secret := range []string{testToken, "HOST-KEY-SECRET", e.rec.HostKey} {
		if strings.Contains(all, secret) {
			t.Errorf("output holds %q", secret)
		}
	}
}

// A revoked marker refuses the run with no request, and the journal stays
// empty. Without it a revocation would read as "not enrolled".
func TestPolicySourceRefusesWhileARevokedMarkerStands(t *testing.T) {
	e := newSourceEnv(t, true)
	hosts := NewMemoryStore()
	if err := MarkRevoked(hosts, e.srv.URL, testNow); err != nil {
		t.Fatal(err)
	}
	e.r.OpenStore = func(context.Context) (Store, error) { return hosts, nil }
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	set, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || set != nil || !strings.Contains(refusal.Message, "revoked this host") {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if e.hits.Load() != 0 {
		t.Errorf("%d requests were sent for a revoked host", e.hits.Load())
	}
	if d := e.r.Decision(); d.Outcome != Refused {
		t.Errorf("outcome = %s", d.Outcome)
	}
}

// A 403 host_revoked on the lease route leaves the revoked marker behind, and
// the next run is refused from the marker with no request.
func TestPolicySourceKeepsTheMarkerWhenTheLeaseRouteRevokes(t *testing.T) {
	e := newSourceEnv(t, true)
	hosts := NewMemoryStore()
	if err := hosts.Save(e.rec); err != nil {
		t.Fatal(err)
	}
	e.r.OpenStore = func(context.Context) (Store, error) { return hosts, nil }
	e.status(403, `{"error":{"code":"host_revoked"}}`)
	if _, err := e.ask(wrap.Normal); err == nil {
		t.Fatal("the run was not refused")
	}
	rec, err := hosts.Load(e.srv.URL)
	if err != nil || !rec.Revoked || rec.RevokedAt.IsZero() {
		t.Fatalf("record = %+v, err = %v", rec, err)
	}
	if rec.SigningKeyID != e.rec.SigningKeyID {
		t.Error("the pinned signing key was lost")
	}
	hits := e.hits.Load()
	if _, err := e.ask(wrap.Normal); err == nil || e.hits.Load() != hits {
		t.Errorf("the next run was not refused from the marker: err = %v, requests %d -> %d", err, hits, e.hits.Load())
	}
}

// A 403 host_revoked whose reason is contained refuses the run but leaves no
// revoked marker, so the next run asks the server again and starts once an
// administrator released the host.
func TestPolicySourceKeepsNoMarkerWhenTheHostIsContained(t *testing.T) {
	e := newSourceEnv(t, true)
	hosts := NewMemoryStore()
	if err := hosts.Save(e.rec); err != nil {
		t.Fatal(err)
	}
	e.r.OpenStore = func(context.Context) (Store, error) { return hosts, nil }
	e.status(403, `{"error":{"code":"host_revoked","message":"This host is contained. An admin can release it.","reason":"contained"}}`)
	_, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "contained this host") || strings.Contains(refusal.Message, "revoked") {
		t.Fatalf("err = %v, want the contained refusal", err)
	}
	rec, err := hosts.Load(e.srv.URL)
	if err != nil || rec.Revoked || !rec.RevokedAt.IsZero() || rec.HostKey != e.rec.HostKey {
		t.Fatalf("record = %+v, err = %v; want it as it was", rec, err)
	}
	hits := e.hits.Load()
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	if _, err := e.ask(wrap.Normal); err != nil || e.hits.Load() == hits {
		t.Fatalf("the run after a release: err = %v, requests %d -> %d", err, hits, e.hits.Load())
	}
	if d := e.r.Decision(); d.Outcome != Current {
		t.Errorf("outcome = %s", d.Outcome)
	}
}

// A 403 host_revoked whose reason is key_off refuses the run but leaves no
// revoked marker, so the run after an administrator revoked the host and the
// person logged in again asks the server again.
func TestPolicySourceKeepsNoMarkerWhenTheKeyIsOff(t *testing.T) {
	e := newSourceEnv(t, true)
	hosts := NewMemoryStore()
	if err := hosts.Save(e.rec); err != nil {
		t.Fatal(err)
	}
	e.r.OpenStore = func(context.Context) (Store, error) { return hosts, nil }
	e.status(403, `{"error":{"code":"host_revoked","message":"This host's key is turned off. An owner or an admin can reinstate it.","reason":"key_off"}}`)
	_, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "turned this host's key off") || strings.Contains(refusal.Message, "revoked this host") {
		t.Fatalf("err = %v, want the key-off refusal", err)
	}
	rec, err := hosts.Load(e.srv.URL)
	if err != nil || rec.Revoked || !rec.RevokedAt.IsZero() || rec.HostKey != e.rec.HostKey {
		t.Fatalf("record = %+v, err = %v; want it as it was", rec, err)
	}
}

// A host_revoked with a reason this build does not know is a revocation: the
// run is refused with the revoked text and the marker is kept.
func TestPolicySourceTakesAnUnknownReasonAsRevoked(t *testing.T) {
	e := newSourceEnv(t, true)
	hosts := NewMemoryStore()
	if err := hosts.Save(e.rec); err != nil {
		t.Fatal(err)
	}
	e.r.OpenStore = func(context.Context) (Store, error) { return hosts, nil }
	e.status(403, `{"error":{"code":"host_revoked","reason":"paused"}}`)
	_, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, "revoked this host") || strings.Contains(refusal.Message, "contained") {
		t.Fatalf("err = %v, want the revoked refusal", err)
	}
	if rec, err := hosts.Load(e.srv.URL); err != nil || !rec.Revoked {
		t.Fatalf("record = %+v, err = %v; want the revoked marker", rec, err)
	}
}

type failingStore struct{ openErr, loadErr error }

func (f failingStore) Save(HostRecord) error { return errors.New("not used") }
func (f failingStore) Load(string) (HostRecord, error) {
	return HostRecord{}, f.loadErr
}
func (f failingStore) Delete(string) error { return errors.New("not used") }
func (f failingStore) Probe() error        { return errors.New("not used") }

// Only a record that is not there means not enrolled. A record that cannot be
// read starts the run under the local policies, with one line, and sends no
// request: with no readable record there is no pinned key to verify with.
func TestPolicySourceUnreadableRecordSaysSoOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		open     error
		load     error
		wantLine bool
	}{
		{"keychain denied", nil, errors.New("keychain access denied"), true},
		{"record unreadable", nil, errors.New("the stored host record for x is unreadable"), true},
		{"store cannot be opened", errors.New("keychain is locked"), nil, true},
		{"no record", nil, ErrNotFound, false},
		{"no keychain on this host", ErrNoKeychain, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSourceEnv(t, true)
			// A lease is held, and cannot be verified without the record.
			e.serve(t, statementMap(policyMap("team", 5, docYAML)))
			if _, err := e.ask(wrap.Normal); err != nil {
				t.Fatal(err)
			}
			e.out.Reset()
			hits := e.hits.Load()
			e.r.OpenStore = func(context.Context) (Store, error) {
				if tc.open != nil {
					return nil, tc.open
				}
				return failingStore{loadErr: tc.load}, nil
			}
			set, err := e.ask(wrap.Normal)
			if set != nil || err != nil {
				t.Fatalf("set = %+v, err = %v; the run must go on under local policies", set, err)
			}
			if e.hits.Load() != hits {
				t.Error("a request was sent with no readable record")
			}
			out := e.out.String()
			if tc.wantLine {
				if strings.Count(out, "\n") != 1 || !strings.Contains(out, "host record for "+e.srv.URL+" could not be read") {
					t.Errorf("output = %q", out)
				}
			} else if out != "" {
				t.Errorf("output = %q, want none", out)
			}
			// -q prints nothing, and neither does a person who is not signed in.
			e.out.Reset()
			if _, err := e.ask(wrap.Quiet); err != nil || e.out.Len() != 0 {
				t.Errorf("-q: err = %v, output = %q", err, e.out.String())
			}
			*e.token = TokenResult{}
			if _, err := e.ask(wrap.Normal); err != nil || e.out.Len() != 0 {
				t.Errorf("not signed in: err = %v, output = %q", err, e.out.String())
			}
			if d := e.r.Decision(); d.Outcome != NotEnrolled {
				t.Errorf("outcome = %s", d.Outcome)
			}
		})
	}
}

// The line about a lease that could not be kept follows the verbosity of the
// run, and no line carries a control character from the server.
func TestPolicySourceKeepFailureFollowsVerbosity(t *testing.T) {
	for _, tc := range []struct {
		v    wrap.Verbosity
		want bool
	}{{wrap.Quiet, false}, {wrap.Normal, true}} {
		e := newSourceEnv(t, true)
		// A state directory that is a file cannot hold the host directory.
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		e.leases = NewLeaseStore(file)
		e.serve(t, statementMap(policyMap("team", 5, docYAML)))
		if _, err := e.ask(tc.v); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(e.out.String(), "could not keep the lease"); got != tc.want {
			t.Errorf("verbosity %v: output = %q", tc.v, e.out.String())
		}
	}
}

func TestPolicySourceCleansServerText(t *testing.T) {
	e := newSourceEnv(t, true)
	doc := map[string]any{
		"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
		"spec": map[string]any{"egress": map[string]any{"default": "deny"}, "files\x1b[31m": map[string]any{}},
	}
	e.serve(t, statementMap(policyMap("team\x1b[2J", 1, doc)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if out := e.out.String(); strings.ContainsRune(out, '\x1b') || !strings.Contains(out, "not enforce") {
		t.Errorf("output = %q", out)
	}
}

// A fresh lease that is already expired once bound its policy and was
// journaled out_of_lease. No run starts past a lease any more: it is refused,
// nothing is journaled, and the lease is not kept. The name is the one the test
// had when the run went ahead.
func TestPolicySourceFreshExpiredLeaseIsOutOfLease(t *testing.T) {
	e := newSourceEnv(t, true)
	m := statementMap(policyMap("team", 5, docYAML))
	m["issued_at"] = testNow.Add(-3 * time.Hour).Format(time.RFC3339)
	m["expires_at"] = testNow.Add(-2 * time.Hour).Format(time.RFC3339)
	e.serve(t, m)
	set, err := e.ask(wrap.Normal)
	var refusal *wrap.PolicyRefusal
	if !errors.As(err, &refusal) || set != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if !strings.Contains(refusal.Message, "before it arrived") {
		t.Errorf("message = %q", refusal.Message)
	}
	if d := e.r.Decision(); d.Outcome != Refused {
		t.Errorf("outcome = %s", d.Outcome)
	}
	e.r.RecordRun(RunInfo{Sandbox: "brig-x", Ref: "claude-code"})
	if _, err := os.Stat(filepath.Join(e.state, HostDirName, JournalName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused run was journaled: %v", err)
	}
	if _, ok := e.leases.Load(e.srv.URL); ok {
		t.Error("an expired lease was kept")
	}
}

// The line the person sees names routes when a lease policy carries them.
func TestPolicySourceNamesRoutesAsUnenforced(t *testing.T) {
	e := newSourceEnv(t, true)
	doc := map[string]any{
		"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
		"spec": map[string]any{"egress": map[string]any{"default": "deny"},
			"routes": []any{map[string]any{"preset": "anthropic"}}},
	}
	e.serve(t, statementMap(policyMap("team", 1, doc)))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil || len(set.Docs) != 1 || len(set.Docs[0].Spec.Routes) != 0 {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	want := "brig: the policy lease:team@12 has rules this build does not enforce on a host: routes\n"
	if got := e.out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

// A lease policy of routes only is not refused. It binds no policy, so the
// local policies stay, and the person sees the line that names routes.
func TestPolicySourceRoutesOnlyBindsNothing(t *testing.T) {
	e := newSourceEnv(t, true)
	doc := map[string]any{
		"apiVersion": "brig.sh/v1alpha1", "kind": "Policy", "metadata": map[string]any{"name": "p"},
		"spec": map[string]any{"routes": []any{map[string]any{"preset": "anthropic"}}},
	}
	e.serve(t, statementMap(policyMap("team", 1, doc)))
	set, err := e.ask(wrap.Normal)
	if err != nil || set != nil {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	want := "brig: the policy lease:team@12 has rules this build does not enforce on a host: routes\n"
	if got := e.out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

// A host with a run journal records a run it is not enrolled for too, with no
// deployment of its own, so a reporting agent no longer attributes a sandbox of
// the same name to the deployment an earlier run was for.
func TestAnUnenrolledRunIsJournaledWhereAJournalExists(t *testing.T) {
	e := newSourceEnv(t, false)
	if err := AppendJournal(e.state, JournalEntry{V: 1, Sandbox: "brig-x", Deployment: "https://a.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if d := e.r.Decision(); d.Outcome != NotEnrolled {
		t.Fatalf("outcome = %s", d.Outcome)
	}
	e.r.RecordRun(RunInfo{Sandbox: "brig-x"})
	b, err := os.ReadFile(filepath.Join(e.state, "host", "runs.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || strings.Contains(lines[1], "a.example.com") || !strings.Contains(lines[1], `"brig-x"`) {
		t.Fatalf("journal = %q, want a second line for brig-x with no deployment", lines)
	}
}
