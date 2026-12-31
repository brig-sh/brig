package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// heldRuntime is a jsonRuntime that holds each sandbox it is asked about, and
// counts the boots.
type heldRuntime struct {
	*jsonRuntime
	boots int
}

func (r *heldRuntime) Exists(string) (bool, error)           { return true, nil }
func (r *heldRuntime) Run(runtime.RunSpec) error             { r.boots++; return nil }
func (r *heldRuntime) SandboxNetwork(string) (string, error) { return "isolated", nil }
func (r *heldRuntime) List() ([]runtime.Instance, error) {
	return []runtime.Instance{{Name: "brig-faker", State: "running"}}, nil
}

// Each verb that hands an existing sandbox what the profile names is refused
// while brig cannot read whether that sandbox was made to hold nothing of this
// host. The verbs that end a sandbox still work, since one of them is the way
// out.
func TestEveryVerbThatPassesCredentialsIsRefusedWithoutTheBootRecords(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		refused bool
	}{
		{[]string{"run", "faker"}, true},
		{[]string{"run", "faker", "-d"}, true},
		{[]string{"sh", "faker"}, true},
		{[]string{"exec", "faker", "--", "ls"}, true},
		{[]string{"sh", "faker", "--pass-env", "HOST_VALUE"}, true},
		{[]string{"--json", "run", "faker"}, true},
		{[]string{"--json", "sh", "faker"}, true},
		{[]string{"stop", "faker"}, false},
		{[]string{"rm", "faker"}, false},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			rt := &heldRuntime{jsonRuntime: &jsonRuntime{}}
			jsonRunHost(t, rt)
			t.Setenv("HOST_VALUE", "a-value-of-the-host")
			path := filepath.Join(os.Getenv("BRIG_STATE_DIR"), "boots.json")
			const cut = `{"brig-faker": {"bootedAt": "2026-01-02T03:04:05Z", "noHost`
			if err := os.WriteFile(path, []byte(cut), 0o600); err != nil {
				t.Fatal(err)
			}
			out, stderr, err := runQuiet(t, tc.args...)
			if refused := err != nil && strings.Contains(err.Error()+out+stderr, path); refused != tc.refused {
				t.Errorf("err = %v, want refused %v\n%s%s", err, tc.refused, out, stderr)
			}
			if rt.boots+rt.replaced+rt.attached != 0 {
				t.Errorf("%d boots and %d commands in the sandbox, want none", rt.boots, rt.replaced+rt.attached)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != cut {
				t.Errorf("the file is now %q (%v)", b, err)
			}
		})
	}
}
