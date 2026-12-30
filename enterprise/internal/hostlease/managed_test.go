// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var testEnrollToken = "crenr_" + strings.Repeat("A", 41) + "-_"

// testEnvironment is a connector's environment as the server sends it.
var testEnvironment = map[string]any{"id": "5d0c1a52-3f0e-4b1b-9a55-0c6f1f7f2b11", "name": "prod", "production": false}

func managedAnswer(pub string) string { return managedAnswerIn(pub, testEnvironment) }

// managedAnswerIn is managedAnswer with env as the connector's environment.
func managedAnswerIn(pub string, env any) string {
	return answer(pub, func(m map[string]any) {
		m["connector"] = map[string]any{"id": "c1", "host": "web-1", "team": "sre", "environment": env, "labels": []string{"x"}}
	})
}

// The request carries the token as the bearer and exactly the body a laptop
// enrollment sends; a 201 is the record, managed, with containment accepted.
func TestEnrollManagedSendsTheRequestAndReturnsTheRecord(t *testing.T) {
	pub := testPub(t)
	var method, path, auth, ctype string
	var body map[string]json.RawMessage
	d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		method, path, auth, ctype = r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&body)
		reply(201, managedAnswer(pub))(w, r)
	})
	rec, err := EnrollManaged(context.Background(), testDeps(), d, testEnrollToken)
	if err != nil {
		t.Fatal(err)
	}
	if method != "POST" || path != EnrollManagedPath || auth != "Bearer "+testEnrollToken || ctype != "application/json" {
		t.Errorf("request = %s %s auth %q type %q", method, path, auth, ctype)
	}
	var keys []string
	for k := range body {
		keys = append(keys, k)
	}
	if len(body) != 5 || string(body["host"]) != `"dev-laptop"` || string(body["machine_id"]) != `"MACHINE-1"` ||
		string(body["hardware_serial"]) != `"SER123"` || string(body["brig_version"]) != `"1.2.3"` {
		t.Errorf("body = %v", keys)
	}
	var sk map[string]string
	_ = json.Unmarshal(body["signing_key"], &sk)
	if len(sk) != 3 || sk["algorithm"] != "mldsa87-ecdsa-p384" || sk["custody"] != "user-readable" || sk["public_key"] == "" {
		t.Errorf("signing_key = %v", sk)
	}
	if !rec.Managed || rec.Environment != "prod" || rec.Team != "sre" || rec.Host != "web-1" || rec.ConnectorID != "c1" ||
		rec.Contain != ContainAccepted || rec.HostKey != testHostKey || rec.ReportingCustody != "user-readable" || rec.ReportingKey == "" {
		t.Errorf("record = %+v", rec)
	}
}

// A managed host has no owner, so its record keeps the one team of the answer
// and no list, even when the answer carries one.
func TestEnrollManagedKeepsOneTeam(t *testing.T) {
	body := answer(testPub(t), func(m map[string]any) {
		m["connector"] = map[string]any{"id": "c1", "host": "web-1", "team": "sre", "teams": []string{"payments", "sre"}, "environment": testEnvironment}
	})
	rec, err := EnrollManaged(context.Background(), testDeps(), serve(t, reply(201, body)), testEnrollToken)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Team != "sre" || rec.Teams != nil || !slices.Equal(rec.TeamList(), []string{"sre"}) {
		t.Errorf("team = %q, teams = %q, list = %q", rec.Team, rec.Teams, rec.TeamList())
	}
}

// The server sends the environment as an object, and the record keeps its name.
func TestEnrollManagedKeepsTheEnvironmentName(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  any
	}{
		{"object", map[string]any{"id": "5d0c1a52-3f0e-4b1b-9a55-0c6f1f7f2b11", "name": "fleet-review", "production": false}},
		{"plain string", "fleet-review"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := serve(t, reply(201, managedAnswerIn(testPub(t), tc.env)))
			rec, err := EnrollManaged(context.Background(), testDeps(), d, testEnrollToken)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Environment != "fleet-review" {
				t.Errorf("environment = %q", rec.Environment)
			}
		})
	}
}

// An answer Brig cannot use says what is wrong with it: only a syntax error is
// called invalid JSON, and a wrong type names the field and shows no value.
func TestEnrollManagedRefusesABadAnswer(t *testing.T) {
	pub := testPub(t)
	noEnvironment := answer(pub, func(m map[string]any) {
		m["connector"] = map[string]any{"id": "c1", "host": "web-1", "team": "sre"}
	})
	const shape = "is not the expected shape"
	for _, tc := range []struct {
		name, body, want string
	}{
		{"null environment", managedAnswerIn(pub, nil), "names no environment"},
		{"absent environment", noEnvironment, "names no environment"},
		{"empty environment", managedAnswerIn(pub, ""), "names no environment"},
		{"environment with no name", managedAnswerIn(pub, map[string]any{"id": "e1"}), "names no environment"},
		{"number", managedAnswerIn(pub, 90210), shape + ": the field connector.environment has"},
		{"array", managedAnswerIn(pub, []string{"90210"}), shape + ": the field connector.environment has"},
		{"name is a number", managedAnswerIn(pub, map[string]any{"name": 90210}), shape + ": the field connector.environment has"},
		{"another field", answer(pub, func(m map[string]any) { m["host_key"] = 90210 }), shape + ": the field host_key has"},
		{"not an object", `[90210]`, shape},
		{"syntax error", `{"connector":90210,`, "is not valid JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EnrollManaged(context.Background(), testDeps(), serve(t, reply(201, tc.body)), testEnrollToken)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "token spent") {
				t.Errorf("err = %q, want %q and that the token may be spent", err, tc.want)
			}
			if tc.want != "is not valid JSON" && strings.Contains(err.Error(), "not valid JSON") {
				t.Errorf("err = %q calls valid JSON invalid", err)
			}
			for _, value := range []string{"90210", testHostKey} {
				if strings.Contains(err.Error(), value) {
					t.Errorf("err = %q shows a value of the answer", err)
				}
			}
		})
	}
}

func TestEnrollManagedRefusals(t *testing.T) {
	pub := testPub(t)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		is     error
		want   []string
	}{
		{"token invalid", 403, `{"error":{"code":"enrollment_token_invalid"}}`, ErrEnrollmentTokenInvalid, nil},
		{"revoked", 403, `{"error":{"code":"host_revoked"}}`, ErrRevoked, nil},
		{"contained", 403, `{"error":{"code":"host_revoked","reason":"contained"}}`, ErrContained, nil},
		{"key off", 403, `{"error":{"code":"host_revoked","reason":"key_off"}}`, ErrKeyOff, nil},
		{"other 403", 403, `{"error":{"code":"nope"}}`, nil, []string{"refused the enrollment (HTTP 403)"}},
		{"connector taken", 409, `{"error":{"code":"host_connector_taken"},"holder":{"connector_id":"0b6f4f2e-6a43-4c47-8f43-1d2b8e1c9a11"}}`, nil,
			[]string{"already holds the host name dev-laptop (connector 0b6f4f2e-6a43-4c47-8f43-1d2b8e1c9a11)", "must revoke it"}},
		{"rate limited", 429, `{}`, nil, []string{"HTTP 429", "try again"}},
		{"signing unavailable", 503, `{"error":{"code":"signing_unavailable"}}`, nil, []string{"signing_unavailable", "Try again later"}},
		{"other", 500, `{}`, nil, []string{"HTTP 500", "token spent"}},
		{"bad gateway", 502, `<html>bad gateway</html>`, nil, []string{"HTTP 502", "token spent"}},
		{"gateway timeout", 504, ``, nil, []string{"HTTP 504", "token spent"}},
		{"200, not 201", 200, managedAnswer(pub), nil, []string{"HTTP 200, not 201", "kept nothing", "token spent"}},
		{"bad signing", 201, answer(pub, func(m map[string]any) { m["signing"].(map[string]any)["algorithm"] = "ed25519" }), nil,
			[]string{"signing algorithm", "token spent"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := serve(t, reply(tc.status, tc.body))
			_, err := EnrollManaged(context.Background(), testDeps(), d, testEnrollToken)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %q, want %q in it", err, w)
				}
			}
			// A refusal the server made before it committed spends nothing.
			if !slices.Contains(tc.want, "token spent") && strings.Contains(err.Error(), "token spent") {
				t.Errorf("err = %q says the token may be spent", err)
			}
		})
	}
}

// The token reaches no error: not from a server that echoes the request, not
// from a transport error that quotes it, and a malformed one is never sent.
func TestEnrollManagedNeverShowsTheToken(t *testing.T) {
	echo := serve(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(400)
		fmt.Fprintf(w, `{"error":{"code":"bad","message":"%v %s"}}`, r.Header, b)
	})
	_, err := EnrollManaged(context.Background(), testDeps(), echo, testEnrollToken)
	if err == nil || strings.Contains(err.Error(), testEnrollToken) || strings.Contains(err.Error(), "crenr_") {
		t.Errorf("echo: err = %v", err)
	}

	deps := testDeps()
	deps.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("refused " + r.Header.Get("Authorization"))
	})}
	_, err = EnrollManaged(context.Background(), deps, echo, testEnrollToken)
	if err == nil || strings.Contains(err.Error(), testEnrollToken) || !strings.Contains(err.Error(), "[token]") || !strings.Contains(err.Error(), "token spent") {
		t.Errorf("transport: err = %v", err)
	}

	hits := 0
	d := serve(t, func(http.ResponseWriter, *http.Request) { hits++ })
	for _, bad := range []string{"", "crenr_short", testEnrollToken + "A", "crenr_" + strings.Repeat("A", 42) + "=", "xxxxx_" + strings.Repeat("A", 43)} {
		if _, err := EnrollManaged(context.Background(), testDeps(), d, bad); err == nil || (bad != "" && strings.Contains(err.Error(), bad)) {
			t.Errorf("token %q: err = %v", bad, err)
		}
	}
	if hits != 0 {
		t.Errorf("a malformed token was sent %d times", hits)
	}
}

// A redirect is not followed, so the token goes to no other host.
func TestEnrollManagedFollowsNoRedirect(t *testing.T) {
	hits := 0
	other := serve(t, func(http.ResponseWriter, *http.Request) { hits++ })
	d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.String()+EnrollManagedPath, http.StatusTemporaryRedirect)
	})
	if _, err := EnrollManaged(context.Background(), testDeps(), d, testEnrollToken); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Errorf("err = %v", err)
	}
	if hits != 0 {
		t.Error("the redirect was followed")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
