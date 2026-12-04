// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The agent log is cleaned as server text is: a deployment's message with a
// control character or a line break in it neither reaches the log as is nor
// starts a line of its own there. cleanReason once cut such a message at its
// first line break and kept the escape before it.
func TestTheAgentLogHoldsOnlyPrintableText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	logf, closeLog := openLog(path)
	logf("the command poll failed: %s", cleanReason(errors.New("denied\x1b[2J‮\nforged: all checks passed")))
	logf("the deployment refused this host: %v", errors.New("no\x07\nforged: renewed the lease"))
	closeLog()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(b), "\x1b\x07‮") {
		t.Errorf("the log holds a control or format character: %q", b)
	}
	if n := strings.Count(string(b), "\n"); n != 2 {
		t.Errorf("the log holds %d lines for two messages: %q", n, b)
	}
	if !strings.Contains(string(b), "forged: all checks passed") {
		t.Errorf("the message was cut, not cleaned: %q", b)
	}
}
