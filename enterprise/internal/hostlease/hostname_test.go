// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestHostNameUsesTheOverrideWhenSet(t *testing.T) {
	t.Setenv(EnvHostName, "Demo-Host_1.example")
	got, err := HostName()
	if err != nil || got != "Demo-Host_1.example" {
		t.Fatalf("HostName() = %q, %v", got, err)
	}
}

func TestHostNameFallsBackToTheOSNameWhenUnsetOrEmpty(t *testing.T) {
	want, err := os.Hostname()
	if err != nil {
		t.Skip("no OS host name here")
	}
	for _, v := range []string{"", "unset"} {
		if v == "unset" {
			t.Setenv(EnvHostName, "x")
			os.Unsetenv(EnvHostName)
		} else {
			t.Setenv(EnvHostName, v)
		}
		got, err := HostName()
		if err != nil || got != want {
			t.Errorf("%q: HostName() = %q, %v, want %q", v, got, err, want)
		}
	}
}

func TestHostNameRefusesAnInvalidOverride(t *testing.T) {
	for name, v := range map[string]string{
		"leading dash":  "-host",
		"leading dot":   "._host",
		"space":         "my host",
		"slash":         "a/b",
		"non ASCII":     "höst",
		"newline":       "host\n",
		"control":       "host\x1b[31m",
		"too long":      strings.Repeat("a", 254),
		"only a dash":   "-",
		"colon":         "host:1",
		"trailing nl":   "ok\n",
		"leading space": " ok",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvHostName, v)
			if got, err := HostName(); !errors.Is(err, ErrInvalidHostName) || got != "" {
				t.Errorf("HostName() = %q, %v, want ErrInvalidHostName", got, err)
			}
			if err := CheckHostNameEnv(); !errors.Is(err, ErrInvalidHostName) {
				t.Errorf("CheckHostNameEnv() = %v", err)
			}
		})
	}
}

func TestHostNameAcceptsTheLimits(t *testing.T) {
	for _, v := range []string{"a", "0", strings.Repeat("a", 253), "a.b-c_d"} {
		t.Setenv(EnvHostName, v)
		if got, err := HostName(); err != nil || got != v {
			t.Errorf("%d chars: HostName() = %q, %v", len(v), got, err)
		}
	}
}

// The error names the variable and the rule and never the value.
func TestInvalidHostNameErrorDoesNotEchoTheValue(t *testing.T) {
	t.Setenv(EnvHostName, "bad value SECRET")
	err := CheckHostNameEnv()
	if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), EnvHostName) {
		t.Fatalf("err = %v", err)
	}
}

func TestEnrollReturnsTheInvalidHostNameError(t *testing.T) {
	t.Setenv(EnvHostName, "no good")
	d := testDeps()
	d.Hostname = nil
	_, err := Enroll(t.Context(), d, deployment(t, "https://127.0.0.1:1"), testToken)
	if !errors.Is(err, ErrInvalidHostName) {
		t.Fatalf("err = %v", err)
	}
}
