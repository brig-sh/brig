package report

import "testing"

// Nothing is asked of the guest of a paused sandbox, even one that reads as
// running.
func TestAPausedSandboxsGuestIsNotAsked(t *testing.T) {
	in := Input{Running: true, Paused: "sandbox is paused: resume it first"}
	if in.mayRun() {
		t.Error("the guest of a paused sandbox would be probed")
	}
}
