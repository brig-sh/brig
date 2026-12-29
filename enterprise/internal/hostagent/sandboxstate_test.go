package hostagent

import (
	"testing"

	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// TestSandboxStateReadsEveryRowWithTheName: a runtime can list one name
// twice, and a stopped row listed first must not hide a live one.
func TestSandboxStateReadsEveryRowWithTheName(t *testing.T) {
	for _, c := range []struct {
		name    string
		rows    []string
		present bool
		want    string
	}{
		{"no row", nil, false, stateAbsent},
		{"one stopped row", []string{stateStopped}, true, stateStopped},
		{"stopped then running", []string{stateStopped, stateRunning}, true, stateRunning},
		{"running then stopped", []string{stateRunning, stateStopped}, true, stateRunning},
		{"stopped then paused", []string{stateStopped, statePaused}, true, statePaused},
		{"running then paused", []string{stateRunning, statePaused}, true, statePaused},
		{"paused then running", []string{statePaused, stateRunning}, true, statePaused},
		{"stopped then pausing", []string{stateStopped, "pausing"}, true, "pausing"},
		{"two other states keep the first", []string{stateCreated, stateStopped}, true, stateCreated},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &managedCommander{list: func() ([]brigruntime.Instance, error) {
				out := []brigruntime.Instance{{Name: "another", State: stateRunning}}
				for _, s := range c.rows {
					out = append(out, brigruntime.Instance{Name: "box", State: s})
				}
				return out, nil
			}}
			present, state, err := m.sandboxState("box")
			if err != nil {
				t.Fatal(err)
			}
			if present != c.present || state != c.want {
				t.Fatalf("got present=%v state=%q, want present=%v state=%q", present, state, c.present, c.want)
			}
		})
	}
}
