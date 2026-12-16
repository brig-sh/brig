package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/brigfile"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// A build's PolicySource is asked once by each verb that starts a run, with a
// profile or with --target, before anything boots, and a refusal ends the run
// with its message and nothing else. The verbs that only report (plan) never
// ask: they would fetch a policy to show a preview.
func TestPolicySourceIsAskedByEachVerbThatStartsARun(t *testing.T) {
	refusal := &wrap.PolicyRefusal{Message: "this run is not allowed: ask your admin"}
	for _, tc := range []struct {
		name string
		args []string
		asks int
	}{
		{"run a profile", []string{"run", "faker"}, 1},
		{"sh a profile", []string{"sh", "faker"}, 1},
		{"exec a profile", []string{"exec", "faker", "--", "ls"}, 1},
		{"plan a profile", []string{"plan", "faker"}, 0},
		{"info a profile", []string{"info", "faker"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingRuntime{}
			jsonRunHost(t, &rt.jsonRuntime)
			t.Setenv("BRIG_POLICY_DIR", t.TempDir())
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			if tc.asks == 0 {
				// A report carries on without a runtime, which this runtime
				// stub cannot answer for.
				swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) {
					return nil, runtime.ErrNoRuntime
				})
			}
			var runs []wrap.PolicyRun
			registerForTest(t, Options{PolicySource: func(_ context.Context, r wrap.PolicyRun) (*wrap.PolicySet, error) {
				runs = append(runs, r)
				return nil, refusal
			}})
			_, err := captureStdout(t, func() error { return run(tc.args) })
			if len(runs) != tc.asks {
				t.Fatalf("brig %s asked the source %d times, want %d", strings.Join(tc.args, " "), len(runs), tc.asks)
			}
			if tc.asks == 1 {
				if !errors.Is(err, error(refusal)) && (err == nil || err.Error() != refusal.Message) {
					t.Errorf("err = %v, want the refusal as written", err)
				}
				if runs[0].Profile != "faker" {
					t.Errorf("asked about %+v, want the faker profile", runs[0])
				}
				if len(rt.runs) != 0 || rt.replaced != 0 {
					t.Errorf("a refused run reached the runtime: %d boots, %d execs", len(rt.runs), rt.replaced)
				}
			}
		})
	}
}

// The Brigfile path reads the same hook: run --target asks, and the egress of
// the set it returns stands in place of the egress the Brigfile's policy
// names. plan --target does not ask.
func TestPolicySourceIsAskedOnTheTargetPath(t *testing.T) {
	_, pol := targetHost(t, map[string]string{
		brigfile.FileName: `apiVersion: brig.sh/v1alpha1
profiles:
  shipped: {from: builtin:claude-code}
policies:
  claude-api: {file: .brig/claude-api.yaml}
targets:
  dev: {profile: shipped, policies: [claude-api]}
`,
		".brig/claude-api.yaml": "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: claude-api}\n" +
			"spec:\n  egress:\n    default: deny\n    allow: [{host: api.anthropic.com}]\n",
	})
	_ = pol
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return nil, nil })
	var doc policy.Policy
	doc.APIVersion, doc.Kind = policy.APIVersion, "Policy"
	doc.Metadata.Name = "supplied"
	doc.Spec.Egress = &policy.Egress{Default: "deny", Allow: []policy.Rule{{Host: "supplied.example"}}}
	supplied := &wrap.PolicySet{Docs: []policy.Policy{doc}, Origins: []string{"the build"}}
	for _, tc := range []struct {
		verb      string
		asks      int
		wantNames []string
		wantHost  string
	}{
		{"run", 1, []string{"supplied"}, "supplied.example"},
		{"plan", 0, []string{"claude-api"}, "api.anthropic.com"},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			var runs []wrap.PolicyRun
			registerForTest(t, Options{PolicySource: func(_ context.Context, r wrap.PolicyRun) (*wrap.PolicySet, error) {
				runs = append(runs, r)
				return supplied, nil
			}})
			tr, err := loadTarget(tc.verb, options{target: "dev"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) != tc.asks {
				t.Fatalf("%s --target asked %d times, want %d", tc.verb, len(runs), tc.asks)
			}
			if tc.asks == 1 && runs[0].Target != "dev" {
				t.Errorf("asked about %+v, want target dev", runs[0])
			}
			got := tr.cfg.Policies
			if len(got) != len(tc.wantNames) || (len(got) == 1 && got[0] != tc.wantNames[0]) {
				t.Errorf("%s --target binds %v, want %v", tc.verb, got, tc.wantNames)
			}
			if allow := tr.cfg.Egress.Allow; len(allow) != 1 || allow[0].Host != tc.wantHost {
				t.Errorf("%s --target allows %+v, want %s alone", tc.verb, allow, tc.wantHost)
			}
		})
	}
}
