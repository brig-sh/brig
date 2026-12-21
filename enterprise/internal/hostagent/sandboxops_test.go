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

// opsRuntime is a brig runtime of the given kind that lists no sandbox and
// records each stop and remove. The embedded interface is nil: a stop or a
// remove that asks for more than this panics.
type opsRuntime struct {
	brigruntime.Runtime
	kind  string
	acted []string
}

func (r *opsRuntime) Kind() string                          { return r.kind }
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
			rt := &opsRuntime{kind: "hull"}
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

// A sandbox recorded on the agent's runtime kind in another containerd
// namespace, or at another address, is not in the agent's list either. Its
// stop and remove are answered unconfirmed and nothing is acted on. One
// recorded in the agent's own place is acted on.
func TestSandboxOpsRefuseASandboxOfAnotherPlace(t *testing.T) {
	for _, c := range []struct {
		name, place string
		acts        bool
	}{
		{"another namespace", "brig", false},
		{"another address", "default at /run/other/containerd.sock", false},
		{"the agent's place", "default", true},
	} {
		for _, op := range []string{"stop", "remove"} {
			t.Run(c.name+"/"+op, func(t *testing.T) {
				state := t.TempDir()
				t.Setenv("BRIG_STATE_DIR", state)
				t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
				t.Setenv("CONTAINERD_NAMESPACE", "")
				t.Setenv("CONTAINERD_ADDRESS", "")
				index := filepath.Join(state, "sessions.json")
				before := []byte(`{"ubuntu@build-1":{"home":"/nowhere","sandbox":"` + managedSandbox +
					`","runtime":"nerdctl","place":"` + c.place + `"}}`)
				if err := os.WriteFile(index, before, 0o600); err != nil {
					t.Fatal(err)
				}
				rt := &opsRuntime{kind: "nerdctl"}
				o := sandboxOps{rt: rt, logf: t.Logf}
				act := o.stop
				if op == "remove" {
					act = o.remove
				}
				rb := act(managedSandbox)
				if c.acts {
					if !rb.Confirmed || len(rt.acted) == 0 {
						t.Errorf("read-back %+v after %q, want the %s run and confirmed", rb, rt.acted, op)
					}
					return
				}
				if rb.Confirmed || !strings.Contains(rb.Detail, "another containerd namespace or address") {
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
}
