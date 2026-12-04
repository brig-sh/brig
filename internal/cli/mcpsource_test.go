package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/brigfile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// nofirePolicy binds a preset MCP server with no credential, which only a
// build with an MCPCredential hook serves.
const nofirePolicy = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: nofire}\n" +
	"spec:\n  mcp:\n    - name: nofire\n      preset: nofire\n      tools: {allow: [search]}\n"

// A build's MCPCredential is asked once by each verb that loads a run of a
// profile bound to a preset server. The verbs that only report say so with
// Preview. A hook error stops the run before anything boots.
func TestMCPCredentialIsAskedByEachVerb(t *testing.T) {
	failed := errors.New("no credential")
	for _, tc := range []struct {
		name string
		args []string
		plan bool
	}{
		{"run a profile", []string{"run", "faker"}, false},
		{"sh a profile", []string{"sh", "faker"}, false},
		{"exec a profile", []string{"exec", "faker", "--", "ls"}, false},
		{"plan a profile", []string{"plan", "faker"}, true},
		{"info a profile", []string{"info", "faker"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingRuntime{}
			jsonRunHost(t, &rt.jsonRuntime)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "nofire.yaml"), []byte(nofirePolicy), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "attachments.yaml"), []byte("profiles:\n  faker: [nofire]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			if tc.plan {
				swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) {
					return nil, runtime.ErrNoRuntime
				})
			}
			var runs []wrap.MCPCredentialRun
			registerForTest(t, Options{MCPCredential: func(_ context.Context, r wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
				runs = append(runs, r)
				if r.Preview {
					return wrap.MCPCredentials{}, nil
				}
				return wrap.MCPCredentials{}, failed
			}})
			_, err := captureStdout(t, func() error { return run(tc.args) })
			if len(runs) != 1 {
				t.Fatalf("brig %s asked the hook %d times, want once", strings.Join(tc.args, " "), len(runs))
			}
			if runs[0].Preview != tc.plan || runs[0].Profile != "faker" {
				t.Errorf("asked about %+v, want faker with Preview %v", runs[0], tc.plan)
			}
			if !tc.plan {
				if !errors.Is(err, failed) {
					t.Errorf("err = %v, want the hook's error", err)
				}
				if len(rt.runs) != 0 || rt.replaced != 0 {
					t.Errorf("a failed run reached the runtime: %d boots, %d execs", len(rt.runs), rt.replaced)
				}
			}
		})
	}
}

// The Brigfile path reads the same hook: run --target asks it for the run,
// and plan --target asks for a preview.
func TestMCPCredentialIsAskedOnTheTargetPath(t *testing.T) {
	targetHost(t, map[string]string{
		brigfile.FileName: `apiVersion: brig.sh/v1alpha1
profiles:
  shipped: {from: builtin:claude-code}
policies:
  nofire: {file: .brig/nofire.yaml}
targets:
  dev: {profile: shipped, policies: [nofire]}
`,
		".brig/nofire.yaml": nofirePolicy,
	})
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return nil, nil })
	src := wrap.MCPCredentialSource{Label: "the build's credential (https://my.example.com)",
		URL: "https://mcp.my.example.com/mcp", Args: []string{"https://my.example.com"}}
	for _, tc := range []struct {
		verb string
		plan bool
	}{
		{"run", false},
		{"plan", true},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			var runs []wrap.MCPCredentialRun
			registerForTest(t, Options{MCPCredential: func(_ context.Context, r wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
				runs = append(runs, r)
				return wrap.MCPCredentials{Sources: map[string]wrap.MCPCredentialSource{"nofire": src}}, nil
			}})
			tr, err := loadTarget(tc.verb, options{target: "dev"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) != 1 || runs[0].Preview != tc.plan {
				t.Fatalf("%s --target asked %+v, want once with Preview %v", tc.verb, runs, tc.plan)
			}
			if d := tr.cfg.Plan(); len(d.MCP) != 1 || d.MCP[0].Source != src.Label {
				t.Errorf("%s --target plans %+v, want the preset server on the source", tc.verb, d.MCP)
			}
		})
	}
}
