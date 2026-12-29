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
		{"created then stopped", []string{stateCreated, stateStopped}, true, stateCreated},
		{"stopped then created", []string{stateStopped, stateCreated}, true, stateCreated},
		{"stopped then starting", []string{stateStopped, "starting"}, true, runtimeState("starting")},
		{"starting then stopped", []string{"starting", stateStopped}, true, runtimeState("starting")},
		{"two stopped rows", []string{stateStopped, stateStopped}, true, stateStopped},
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

// TestReadBackStoppedReadsEveryRowWithTheName: a stopped row must not confirm
// a stop while another row with the name still boots, in either order.
func TestReadBackStoppedReadsEveryRowWithTheName(t *testing.T) {
	for _, c := range []struct {
		name      string
		rows      []string
		confirmed bool
	}{
		{"no row", nil, true},
		{"one stopped row", []string{"box exited"}, true},
		{"two stopped rows", []string{"box exited", "box exited"}, true},
		{"starting then stopped", []string{"box starting", "box exited"}, false},
		{"stopped then starting", []string{"box exited", "box starting"}, false},
		{"created then stopped", []string{"box created", "box exited"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := readBackStopped(&fakeRuntime{list: c.rows}, "box", nil)
			if got.Confirmed != c.confirmed {
				t.Fatalf("got confirmed=%v state=%q detail=%q, want confirmed=%v", got.Confirmed, got.State, got.Detail, c.confirmed)
			}
		})
	}
}
