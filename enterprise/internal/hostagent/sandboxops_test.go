// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// opsRuntime is a brig runtime of kind hull that lists no sandbox and
// records each stop and remove. The embedded interface is nil: a stop or a
// remove that asks for more than this panics.
type opsRuntime struct {
	brigruntime.Runtime
	acted []string
}

func (r *opsRuntime) Kind() string                          { return "hull" }
func (r *opsRuntime) List() ([]brigruntime.Instance, error) { return nil, nil }
func (r *opsRuntime) Running(string) (bool, error)          { return false, nil }
func (r *opsRuntime) Stop(name string) error                { r.acted = append(r.acted, "stop "+name); return nil }
func (r *opsRuntime) Remove(name string) error              { r.acted = append(r.acted, "remove "+name); return nil }

// A sandbox the session index records on another runtime is not in the list
// of the agent's runtime, which reads as gone. The stop and the remove of it
// are answered unconfirmed with the refusal, and nothing is acted on: not the
// runtime, and not the session index.
func TestSandboxOpsRefuseASandboxOfAnotherRuntime(t *testing.T) {
	for _, op := range []string{"stop", "remove"} {
		t.Run(op, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", state)
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			index := filepath.Join(state, "sessions.json")
			before := []byte(`{"ubuntu@build-1":{"home":"/nowhere","sandbox":"` + managedSandbox + `","runtime":"nerdctl"}}`)
			if err := os.WriteFile(index, before, 0o600); err != nil {
				t.Fatal(err)
			}
			rt := &opsRuntime{}
			o := sandboxOps{rt: rt, logf: t.Logf}
			act := o.stop
			if op == "remove" {
				act = o.remove
			}
			rb := act(managedSandbox)
			if rb.Confirmed || !strings.Contains(rb.Detail, "runs on nerdctl, not hull") {
				t.Errorf("read-back %+v, want unconfirmed with the refusal", rb)
			}
			if len(rt.acted) != 0 {
				t.Errorf("the runtime was asked to %q", rt.acted)
			}
			after, err := os.ReadFile(index)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Errorf("the session index was rewritten: %s", after)
			}
		})
	}
}
