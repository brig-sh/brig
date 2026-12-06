// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// Status shows the answer at login and that nothing is installed or granted,
// asks no server and prints no key.
func TestIntrospectionStatus(t *testing.T) {
	r := rec(canon(t, signedIn), true, "sre")
	r.Contain = hostlease.ContainAccepted
	setup(t, true, r)
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"introspection", "status"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"consent:    accepted", "granted:    false", "installed:  none", "reports:    none"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, secretKey) || strings.Contains(got, secretReportKey) {
		t.Fatalf("status printed a key:\n%s", got)
	}

	out.Reset()
	if err := hostCmd(&out, []string{"introspection", "status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var env struct {
		Kind string              `json:"kind"`
		Data IntrospectionFields `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Kind != "HostIntrospection" || env.Data.Consent != "accepted" {
		t.Fatalf("json %q: %v", out.String(), err)
	}
}

func TestIntrospectionUsage(t *testing.T) {
	setup(t, true)
	if err := hostCmd(&bytes.Buffer{}, []string{"introspection"}); err == nil {
		t.Fatal("no subcommand was accepted")
	}
	if got := strings.Join(completeHost([]string{"introspection"}, ""), " "); got != "status enable disable" {
		t.Fatalf("completion %q", got)
	}
}
