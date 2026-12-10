// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package login

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
)

// containRoutes is a deployment's enrollment and lease routes. The answer
// names answerCaps and the first lease grants leaseCaps; a nil leaseCaps has
// no lease route.
func containRoutes(t *testing.T, answerCaps, leaseCaps []string) map[string]http.HandlerFunc {
	t.Helper()
	k := compsigtest.GenerateKey(t)
	answer, _ := json.Marshal(map[string]any{
		"connector":    map[string]any{"id": "c1", "host": "test-host", "team": "sre"},
		"host_key":     enrollHostKey,
		"capabilities": answerCaps,
		"signing":      map[string]any{"key_id": k.KeyID(), "algorithm": compsig.Algorithm, "public_key": base64.StdEncoding.EncodeToString(k.Public)},
	})
	routes := enrollRoute(200, string(answer), nil)
	if leaseCaps == nil {
		return routes
	}
	routes[fmt.Sprintf(hostlease.LeasePath, "c1")] = func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		stmt, _ := json.Marshal(map[string]any{
			"type": hostlease.LeaseType, "account": "a", "connector": "c1", "host": "test-host",
			"machine_id": "TEST-MACHINE-ID", "user": "u",
			"issued_at":    now.Add(-time.Minute).UTC().Format(time.RFC3339),
			"expires_at":   now.Add(time.Hour).UTC().Format(time.RFC3339),
			"policy":       nil,
			"capabilities": leaseCaps,
		})
		_ = json.NewEncoder(w).Encode(map[string]string{
			"statement": base64.StdEncoding.EncodeToString(stmt),
			"signature": base64.StdEncoding.EncodeToString(k.Sign(stmt)),
			"key_id":    k.KeyID(),
		})
	}
	return routes
}

// answer makes containAnswer give line, or no terminal when tty is false, and
// counts the questions. It fails the test if a record is already kept when
// the question is asked.
func answer(t *testing.T, deployment *string, line string, tty bool) *int {
	t.Helper()
	asked := new(int)
	old := containAnswer
	containAnswer = func() (string, bool) {
		*asked++
		if _, err := testHosts.Load(*deployment); !errors.Is(err, hostlease.ErrNotFound) {
			t.Errorf("a host record was kept before the person answered (%v)", err)
		}
		return line, tty
	}
	t.Cleanup(func() { containAnswer = old })
	return asked
}

func loginContain(t *testing.T, routes map[string]http.HandlerFunc, line string, tty bool) (hostlease.HostRecord, string, int) {
	t.Helper()
	loginHost(t)
	var url string
	asked := answer(t, &url, line, tty)
	s := fakeDeployment(t, fakeas.Options{Extra: routes})
	url = s.URL
	var out bytes.Buffer
	if err := loginCmd(&out, []string{s.URL, "--device"}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	rec, err := testHosts.Load(s.URL)
	if err != nil {
		t.Fatalf("no record kept: %v\n%s", err, out.String())
	}
	return rec, out.String(), *asked
}

// A decline, an empty answer, any answer but yes, and no terminal to answer on
// all keep the record declined, so the agent never polls for commands. The
// question defaults to no: Enter alone does not give consent.
func TestLoginKeepsContainDeclined(t *testing.T) {
	for name, c := range map[string]struct {
		line string
		tty  bool
		want string
	}{
		"no":          {"n", true, "Declined:"},
		"empty":       {"", true, "Declined:"},
		"other":       {"maybe", true, "Declined:"},
		"no terminal": {"", false, "no terminal to answer on"},
	} {
		t.Run(name, func(t *testing.T) {
			rec, out, asked := loginContain(t, containRoutes(t, []string{hostlease.CapabilityReport, hostlease.CapabilityContain}, nil), c.line, c.tty)
			if asked != 1 || !strings.Contains(out, containQuestion) {
				t.Errorf("asked %d times; out = %q", asked, out)
			}
			if rec.Contain != hostlease.ContainDeclined || !strings.Contains(out, c.want) {
				t.Errorf("contain = %q, out = %q; want declined with %q", rec.Contain, out, c.want)
			}
		})
	}
}

// A deployment that grants no contain is not asked about, and the record
// says nothing was asked.
func TestLoginDoesNotAskWithoutContain(t *testing.T) {
	rec, out, asked := loginContain(t, containRoutes(t, []string{hostlease.CapabilityReport}, []string{hostlease.CapabilityReport}), "", true)
	if asked != 0 || strings.Contains(out, containQuestion) || rec.Contain != "" {
		t.Errorf("asked %d, contain %q, out %q", asked, rec.Contain, out)
	}
}

// Yes accepts, whether the enrollment answer or the first lease grants
// contain. The first lease is kept.
func TestLoginKeepsContainAccepted(t *testing.T) {
	for name, c := range map[string]struct {
		answerCaps, leaseCaps []string
		line                  string
	}{
		"granted in the answer":      {[]string{hostlease.CapabilityContain}, nil, "y"},
		"granted in the first lease": {nil, []string{hostlease.CapabilityReport, hostlease.CapabilityContain}, "yes"},
	} {
		t.Run(name, func(t *testing.T) {
			rec, out, asked := loginContain(t, containRoutes(t, c.answerCaps, c.leaseCaps), c.line, true)
			if asked != 1 || rec.Contain != hostlease.ContainAccepted {
				t.Errorf("asked %d, contain %q, out %q", asked, rec.Contain, out)
			}
			if c.leaseCaps == nil {
				return
			}
			dir, _ := hostStateDir()
			if _, ok := hostlease.NewLeaseStore(dir).Load(rec.Deployment); !ok {
				t.Error("the first lease was not kept")
			}
		})
	}
}

// Each login asks again, so a declined answer can be changed.
func TestLoginAsksAboutContainAgain(t *testing.T) {
	loginHost(t)
	routes := containRoutes(t, []string{hostlease.CapabilityContain}, nil)
	s := fakeDeployment(t, fakeas.Options{Extra: routes})
	for i, line := range []string{"n", "y"} {
		old := containAnswer
		containAnswer = func() (string, bool) { return line, true }
		var out bytes.Buffer
		err := loginCmd(&out, []string{s.URL, "--device"})
		containAnswer = old
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), containQuestion) {
			t.Errorf("login %d did not ask: %q", i+1, out.String())
		}
	}
	if rec, err := testHosts.Load(s.URL); err != nil || rec.Contain != hostlease.ContainAccepted {
		t.Errorf("contain = %q (%v), want the second answer", rec.Contain, err)
	}
}

// Introspection installs a warden that can hold and kill sandboxes, so a
// deployment that offers introspect without contain asks the same question,
// once, and the answer is kept as the contain answer.
func TestLoginAsksTheContainQuestionForIntrospect(t *testing.T) {
	rec, out, asked := loginContain(t, containRoutes(t, []string{hostlease.CapabilityReport, hostlease.CapabilityIntrospect}, nil), "y", true)
	if asked != 1 || !strings.Contains(out, containQuestion) || rec.Contain != hostlease.ContainAccepted {
		t.Errorf("asked %d, contain %q, out %q", asked, rec.Contain, out)
	}
}
