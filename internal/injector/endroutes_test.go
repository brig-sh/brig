package injector

import (
	"errors"
	"os"
	"testing"
)

// With no broker running there is no route to end, and the call starts none:
// a broker started for it would not know the sandbox.
func TestEndRoutesStartsNoBroker(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BinEnv, "/nonexistent/brig-broker")
	err := EndRoutes(dir, "brig-claude", EndRoutesRequest{Routes: []string{"forge"}})
	if !errors.Is(err, ErrNotRunning) {
		t.Errorf("EndRoutes = %v, want ErrNotRunning", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the call left %v behind", left)
	}
}
