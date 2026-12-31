// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
)

const (
	testToken   = "tok-SECRET-access-token"
	testHostKey = "hk-SECRET-host-key"
)

func testDeps() Deps {
	return Deps{
		Hostname:       func() (string, error) { return "Dev-Laptop", nil },
		MachineID:      func() (string, error) { return "MACHINE-1", nil },
		HardwareSerial: func() string { return "SER123" },
		Version:        "1.2.3",
		Now:            func() time.Time { return time.Unix(1000, 0) },
	}
}

// testPub is a new composite public key, as base64.
func testPub(t *testing.T) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(compsigtest.GenerateKey(t).Public)
}

// keyIDOf is the key id the deployment sends for pub, a base64 public key.
// pub that does not decode gets a placeholder: its answer is refused anyway.
func keyIDOf(pub string) string {
	raw, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		return "k1"
	}
	return compsig.KeyID(raw)
}

// answer is a 200 body; a field of m can be replaced to break it.
func answer(pub string, mod func(m map[string]any)) string {
	m := map[string]any{
		"connector": map[string]any{"id": "c1", "host": "dev-laptop", "team": "sre", "report_only": true},
		"host_key":  testHostKey,
		"signing":   map[string]any{"key_id": keyIDOf(pub), "algorithm": compsig.Algorithm, "public_key": pub},
	}
	if mod != nil {
		mod(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func deployment(t *testing.T, raw string) nofireauth.Deployment {
	t.Helper()
	d, err := nofireauth.ParseDeployment(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func serve(t *testing.T, h http.HandlerFunc) nofireauth.Deployment {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return deployment(t, s.URL)
}

func reply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func TestEnrollSendsTheRequestAndReturnsTheRecord(t *testing.T) {
	pub := testPub(t)
	var method, path, auth, ctype string
	var got map[string]string
	d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		method, path, auth, ctype = r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&got)
		reply(200, answer(pub, nil))(w, r)
	})
	rec, err := Enroll(context.Background(), testDeps(), d, testToken)
	if err != nil {
		t.Fatal(err)
	}
	if method != "POST" || path != EnrollPath || auth != "Bearer "+testToken || ctype != "application/json" {
		t.Errorf("request = %s %s auth %q type %q", method, path, auth, ctype)
	}
	want := map[string]string{"host": "dev-laptop", "machine_id": "MACHINE-1", "hardware_serial": "SER123", "brig_version": "1.2.3"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("body[%s] = %q, want %q", k, got[k], v)
		}
	}
	rawPub, _ := base64.StdEncoding.DecodeString(pub)
	if rec.Deployment != d.String() || rec.ConnectorID != "c1" || rec.Host != "dev-laptop" || rec.MachineID != "MACHINE-1" ||
		rec.Team != "sre" || !rec.ReportOnly || rec.HostKey != testHostKey || rec.SigningKeyID != keyIDOf(pub) ||
		string(rec.SigningPublicKey) != string(rawPub) || rec.SigningAlgorithm != compsig.Algorithm ||
		!rec.EnrolledAt.Equal(time.Unix(1000, 0)) {
		t.Errorf("record = %+v", rec)
	}
}

// The answer names every team of the person. An older server sends only
// team, which is then the one team the record keeps; with neither, none. A
// server that sends the list with an empty team still leaves Team set, so
// status --json keeps its team field.
func TestEnrollKeepsTheTeams(t *testing.T) {
	tests := []struct {
		name string
		mod  func(m map[string]any)
		team string
		want []string
	}{
		{"teams", func(m map[string]any) {
			m["connector"].(map[string]any)["teams"] = []string{"sre", "payments"}
		}, "sre", []string{"sre", "payments"}},
		{"teams with an empty team", func(m map[string]any) {
			c := m["connector"].(map[string]any)
			c["team"] = ""
			c["teams"] = []string{"payments", "sre"}
		}, "payments", []string{"payments", "sre"}},
		{"only team, from an older server", nil, "sre", []string{"sre"}},
		{"neither", func(m map[string]any) { delete(m["connector"].(map[string]any), "team") }, "", nil},
		{"an empty list", func(m map[string]any) {
			c := m["connector"].(map[string]any)
			delete(c, "team")
			c["teams"] = []string{}
		}, "", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pub := testPub(t)
			d := serve(t, reply(200, answer(pub, tc.mod)))
			rec, err := Enroll(context.Background(), testDeps(), d, testToken)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Team != tc.team || len(rec.Teams) != len(tc.want) || strings.Join(rec.Teams, ",") != strings.Join(tc.want, ",") {
				t.Errorf("team %q teams %q, want %q %q", rec.Team, rec.Teams, tc.team, tc.want)
			}
			// The record survives the keychain's JSON with the list intact.
			b, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			var back HostRecord
			if err := json.Unmarshal(b, &back); err != nil {
				t.Fatal(err)
			}
			if strings.Join(back.TeamList(), ",") != strings.Join(tc.want, ",") {
				t.Errorf("after a round trip TeamList = %q, want %q", back.TeamList(), tc.want)
			}
		})
	}
}

// A record written before Brig kept the list has only Team.
func TestTeamListOfAnOldRecord(t *testing.T) {
	for _, tc := range []struct {
		rec  HostRecord
		want string
	}{
		{HostRecord{Team: "sre"}, "sre"},
		{HostRecord{}, ""},
		{HostRecord{Team: "sre", Teams: []string{"ops", "sre"}}, "ops,sre"},
	} {
		if got := strings.Join(tc.rec.TeamList(), ","); got != tc.want {
			t.Errorf("TeamList of %+v = %q, want %q", tc.rec, got, tc.want)
		}
	}
}

func TestEnrollSendsAndKeepsTheHostSigningKey(t *testing.T) {
	pub := testPub(t)
	var sent struct {
		SigningKey struct {
			Algorithm string `json:"algorithm"`
			PublicKey string `json:"public_key"`
			Custody   string `json:"custody"`
		} `json:"signing_key"`
	}
	d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&sent)
		reply(200, answer(pub, nil))(w, r)
	})
	rec, err := Enroll(context.Background(), testDeps(), d, testToken)
	if err != nil {
		t.Fatal(err)
	}
	// The request names the key by its public half, at user-readable custody.
	if sent.SigningKey.Algorithm != compsig.Algorithm || sent.SigningKey.Custody != "user-readable" {
		t.Fatalf("signing_key = %+v", sent.SigningKey)
	}
	rawPub, err := base64.StdEncoding.DecodeString(sent.SigningKey.PublicKey)
	if err != nil || len(rawPub) != compsig.PublicKeySize {
		t.Fatalf("signing_key.public_key is not a composite public key: %v", err)
	}
	// The record keeps the id and custody, and the private half as a parseable
	// key whose public half is the one that was sent.
	if rec.ReportingKeyID != compsig.KeyID(rawPub) || rec.ReportingCustody != "user-readable" {
		t.Fatalf("record reporting fields = %q %q", rec.ReportingKeyID, rec.ReportingCustody)
	}
	key, err := compsig.ParsePrivateKeyString(rec.ReportingKey)
	if err != nil {
		t.Fatalf("stored reporting key does not parse: %v", err)
	}
	if string(key.Public()) != string(rawPub) {
		t.Fatal("the stored private key's public half is not the one sent to the deployment")
	}
	// The stored private key is not the host key, and neither leaks into the
	// public fields the status command shows.
	if rec.ReportingKey == "" || rec.ReportingKey == rec.HostKey {
		t.Fatal("the reporting private key is empty or is the host key")
	}
}

// A request that fails writes no key: the generated private half is only kept
// on a 200.
func TestEnrollFailureKeepsNoKey(t *testing.T) {
	d := serve(t, reply(401, `{}`))
	rec, err := Enroll(context.Background(), testDeps(), d, testToken)
	if !errors.Is(err, ErrSignInInvalid) {
		t.Fatalf("err = %v", err)
	}
	if rec.ReportingKey != "" || rec.ReportingKeyID != "" {
		t.Fatalf("a failed enrollment returned a key: %+v", rec)
	}
}

func TestEnrollOmitsAnEmptySerial(t *testing.T) {
	var got map[string]any
	d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		reply(200, answer(testPub(t), nil))(w, r)
	})
	deps := testDeps()
	deps.HardwareSerial = func() string { return "" }
	if _, err := Enroll(context.Background(), deps, d, testToken); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["hardware_serial"]; ok {
		t.Errorf("body has hardware_serial: %v", got)
	}
}

func TestEnrollAnswers(t *testing.T) {
	pub := testPub(t)
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	ed25519Pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	bent, _ := base64.StdEncoding.DecodeString(pub)
	bent[len(bent)-1] ^= 0x01
	offCurve := base64.StdEncoding.EncodeToString(bent)
	cases := []struct {
		name    string
		h       http.HandlerFunc
		is      error
		wantErr string
	}{
		{"revoked", reply(403, `{"error":{"code":"host_revoked","message":"x"}}`), ErrRevoked, ""},
		{"revoked flat code", reply(403, `{"code":"host_revoked"}`), ErrRevoked, ""},
		{"contained", reply(403, `{"error":{"code":"host_revoked","message":"This host is contained. An admin can release it.","reason":"contained"}}`), ErrContained, ""},
		{"contained flat code", reply(403, `{"code":"host_revoked","reason":"contained"}`), ErrContained, ""},
		{"key off", reply(403, `{"error":{"code":"host_revoked","message":"This host's key is turned off. An owner or an admin can reinstate it.","reason":"key_off"}}`), ErrKeyOff, ""},
		{"revoked, unknown reason", reply(403, `{"error":{"code":"host_revoked","reason":"paused"}}`), ErrRevoked, ""},
		{"other 403", reply(403, `{"error":{"code":"nope"}}`), nil, "HTTP 403"},
		{"401", reply(401, `{}`), ErrSignInInvalid, ""},
		{"404", reply(404, "404 page not found"), nil, "HTTP 404"},
		{"other 409", reply(409, `{"error":{"code":"conflict","message":"`+testToken+`"}}`), nil, "HTTP 409"},
		{"409 not json", reply(409, "host_connector_taken "+testToken), nil, "HTTP 409"},
		{"500", reply(500, "boom "+testToken+" "+testHostKey), nil, "HTTP 500"},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:1/x", http.StatusFound)
		}, nil, "HTTP 302"},
		{"missing host key", reply(200, answer(pub, func(m map[string]any) { delete(m, "host_key") })), nil, "host key is empty"},
		{"missing connector id", reply(200, answer(pub, func(m map[string]any) { m["connector"] = map[string]any{} })), nil, "connector id"},
		{"missing key id", reply(200, answer(pub, func(m map[string]any) {
			m["signing"] = map[string]any{"algorithm": compsig.Algorithm, "public_key": pub}
		})), nil, "key id"},
		{"wrong algorithm", reply(200, answer(pub, func(m map[string]any) {
			m["signing"] = map[string]any{"key_id": keyIDOf(pub), "algorithm": "rsa", "public_key": pub}
		})), nil, "algorithm"},
		{"ed25519", reply(200, answer(pub, func(m map[string]any) {
			m["signing"] = map[string]any{"key_id": keyIDOf(ed25519Pub), "algorithm": "ed25519", "public_key": ed25519Pub}
		})), nil, "algorithm"},
		{"ed25519 key named composite", reply(200, answer(ed25519Pub, nil)), nil, "public key"},
		{"key id of another key", reply(200, answer(pub, func(m map[string]any) {
			m["signing"] = map[string]any{"key_id": keyIDOf(testPub(t)), "algorithm": compsig.Algorithm, "public_key": pub}
		})), nil, "key id does not match"},
		{"point off the curve", reply(200, answer(offCurve, nil)), nil, "not a valid"},
		{"short public key", reply(200, answer(short, nil)), nil, "public key"},
		{"public key not base64", reply(200, answer("***", nil)), nil, "public key"},
		{"not json", reply(200, "<html>"+testHostKey), nil, "not valid JSON"},
		{"oversized", reply(200, answer(pub, func(m map[string]any) { m["pad"] = strings.Repeat("x", maxBody) })), nil, "larger than"},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(600 * time.Millisecond):
			}
		}, nil, "cannot reach"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := serve(t, c.h)
			deps := testDeps()
			deps.Timeout = 200 * time.Millisecond
			_, err := Enroll(context.Background(), deps, d, testToken)
			if err == nil {
				t.Fatal("no error")
			}
			if c.is != nil && !errors.Is(err, c.is) {
				t.Errorf("err = %v, want %v", err, c.is)
			}
			if c.wantErr != "" && !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("err = %q, want it to contain %q", err, c.wantErr)
			}
			for _, secret := range []string{testToken, testHostKey} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error %q holds a secret", err)
				}
			}
		})
	}
}

// A 409 host_connector_taken names the host name Brig sent and, when the
// server sends it as a UUID, the connector that holds it. Of the server's
// answer nothing else reaches the text.
func TestEnrollHostConnectorTaken(t *testing.T) {
	const id = "3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b"
	cases := []struct {
		name   string
		body   string
		wantID bool
	}{
		{"with holder", `{"error":{"code":"host_connector_taken","message":"` + testToken + `"},"holder":{"connector_id":"` + id + `","report_only":false,"managed":true}}`, true},
		{"flat code with holder", `{"code":"host_connector_taken","holder":{"connector_id":"` + id + `"}}`, true},
		{"no holder", `{"error":{"code":"host_connector_taken","message":"taken"}}`, false},
		{"holder id not a uuid", `{"error":{"code":"host_connector_taken"},"holder":{"connector_id":"evil\n\u001b[2J` + testToken + `"}}`, false},
		{"holder id uuid with a newline", `{"error":{"code":"host_connector_taken"},"holder":{"connector_id":"` + id[:35] + `\n"}}`, false},
		{"holder id empty", `{"error":{"code":"host_connector_taken"},"holder":{"connector_id":""}}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := serve(t, reply(409, c.body))
			_, err := Enroll(context.Background(), testDeps(), d, testToken)
			if err == nil {
				t.Fatal("no error")
			}
			msg := err.Error()
			want := "another connector of " + d.String() + " already holds the host name dev-laptop"
			if !strings.Contains(msg, want) || !strings.Contains(msg, "an administrator of "+d.String()+" must revoke it") {
				t.Errorf("err = %q, want it to contain %q and the revoke advice", msg, want)
			}
			if strings.Contains(msg, "HTTP 409") {
				t.Errorf("err = %q, want the specific text, not the generic one", msg)
			}
			if got := strings.Contains(msg, "(connector "+id+")"); got != c.wantID {
				t.Errorf("err = %q, names the holder = %v, want %v", msg, got, c.wantID)
			}
			if !c.wantID && strings.Contains(msg, "(connector") {
				t.Errorf("err = %q names a connector", msg)
			}
			for _, bad := range []string{testToken, "evil", "taken\"", "\n", "\x1b"} {
				if strings.Contains(msg, bad) {
					t.Errorf("err = %q holds %q from the server", msg, bad)
				}
			}
		})
	}
}

func TestEnrollHostAndMachineFailures(t *testing.T) {
	d := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("a request was sent") })
	for name, mod := range map[string]func(*Deps){
		"no host name": func(x *Deps) { x.Hostname = func() (string, error) { return " ", nil } },
		"no machine id": func(x *Deps) {
			x.MachineID = func() (string, error) { return "", errors.New("no id") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			deps := testDeps()
			mod(&deps)
			if _, err := Enroll(context.Background(), deps, d, testToken); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestEnrollConnectionFailureNamesNoToken(t *testing.T) {
	d := deployment(t, "http://127.0.0.1:1")
	_, err := Enroll(context.Background(), testDeps(), d, testToken)
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("err = %v", err)
	}
}

// A run gets a lease only with a record it accepts: not revoked, not a managed
// host's, pinned to the accepted algorithm and made on this machine. An id that
// could not be read skips the machine check, as Decide does.
func TestHostRecordRunnable(t *testing.T) {
	ok := HostRecord{SigningAlgorithm: compsig.Algorithm, MachineID: "M1"}
	for _, tc := range []struct {
		name    string
		edit    func(*HostRecord)
		machine string
		want    bool
	}{
		{"accepted", nil, "M1", true},
		{"machine id not read", nil, "", true},
		{"revoked", func(r *HostRecord) { r.Revoked = true }, "M1", false},
		{"managed", func(r *HostRecord) { r.Managed = true }, "M1", false},
		{"ed25519, empty field", func(r *HostRecord) { r.SigningAlgorithm = "" }, "M1", false},
		{"another algorithm", func(r *HostRecord) { r.SigningAlgorithm = "ed25519" }, "M1", false},
		{"another machine", nil, "M2", false},
		{"a record with no machine id", func(r *HostRecord) { r.MachineID = "" }, "M1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ok
			if tc.edit != nil {
				tc.edit(&r)
			}
			if got := r.Runnable(tc.machine); got != tc.want {
				t.Errorf("Runnable(%q) = %v, want %v", tc.machine, got, tc.want)
			}
		})
	}
}
