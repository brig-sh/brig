package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// The exec that AgentExec gives a caller that keeps the terminal itself is the
// one a run hands its own terminal to: same command, user, directory, terminal
// and environment. With NoHostCredentials it is also what a run of a sandbox
// that holds no credential of the host starts, and carries none.
func TestAgentExecIsWhatARunHandsOver(t *testing.T) {
	const ambient = "ambient-secret-value"
	for _, name := range []string{"faker", "ubuntu", "claude-code"} {
		for _, without := range []bool{false, true} {
			rt := &relayRuntime{kind: "hull"}
			attachHost(t, rt, nil)
			t.Setenv("ANTHROPIC_API_KEY", ambient)
			p, ok := profile.Lookup(name)
			if !ok {
				t.Fatalf("no profile %s", name)
			}
			load := func() *wrap.Config {
				cfg, err := wrap.Load(p, wrap.Options{Name: "work", NoProject: true,
					NoHostCredentials: without}, rt)
				if err != nil {
					t.Fatal(err)
				}
				cfg.TTY = wrap.TTYAlways
				return cfg
			}
			ran := load()
			set, err := ran.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := handOver(ran, set, p, nil, false, false); err != nil {
				t.Fatal(err)
			}
			asked := load()
			if set, err = asked.BuildEnv(); err != nil {
				t.Fatal(err)
			}
			got, err := asked.AgentExec(set)
			if err != nil {
				t.Fatal(err)
			}
			if len(rt.specs) != 1 || !reflect.DeepEqual(got, rt.specs[0]) {
				t.Errorf("%s: AgentExec = %+v, and a run hands over %+v", name, got, rt.specs)
			}
			if !got.TTY || len(got.Cmd) == 0 {
				t.Errorf("%s: %+v names no program on a terminal", name, got)
			}
			if without && slices.ContainsFunc(got.Env, func(v runtime.Var) bool { return strings.Contains(v.Value, ambient) }) {
				t.Errorf("%s: a credential of the host is in the environment", name)
			}
		}
	}
	gui := wrap.Config{Profile: profile.Profile{Name: "win", Kind: profile.KindGUI}}
	if spec, err := gui.AgentExec(creds.Set{}); err == nil {
		t.Errorf("a profile with a window gave %+v", spec)
	}
}
