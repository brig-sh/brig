package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/secret"
)

func TestVersionDoesNotStartBroker(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "broker")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"version alone", []string{"--version"}},
		{"version with directory", []string{"--version", "--dir", dir}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cfg := serverConfig{openStore: func() (secret.Store, error) {
				t.Fatal("version tried to open the secret store")
				return nil, nil
			}}
			if code := run(tc.args, &stdout, &stderr, cfg); code != 0 {
				t.Fatalf("run returned %d; stderr: %s", code, &stderr)
			}
			if want := fmt.Sprintf("brig-broker %s\n", buildinfo.Read()); stdout.String() != want {
				t.Errorf("version stdout = %q, want %q", stdout.String(), want)
			}
			if stderr.Len() != 0 {
				t.Errorf("unexpected stderr: %s", &stderr)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("version should leave the broker directory absent; stat error = %v", err)
			}
		})
	}
}
