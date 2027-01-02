package wrap

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// slowGuest answers its answers-th probe, or none when that is 0, and notes
// when it was probed.
type slowGuest struct {
	*livenessRuntime
	answers int
	began   time.Time
	probed  []time.Duration
}

func (g *slowGuest) Probe(runtime.ExecSpec) bool {
	g.probed = append(g.probed, time.Since(g.began))
	return len(g.probed) == g.answers
}

// waitFor is waitReady on a guest, and how long it took, in the time of a
// synctest bubble, where only the pauses take any.
func waitFor(t *testing.T, answers int, limit time.Duration) (g *slowGuest, answered bool, took time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		g = &slowGuest{livenessRuntime: &livenessRuntime{}, answers: answers, began: time.Now()}
		c := livenessConfig(t, g.livenessRuntime)
		c.Runtime, c.ReadyTimeout = g, limit
		answered = c.waitReady()
		took = time.Since(g.began)
	})
	return g, answered, took
}

// A guest that answers the third probe is taken for ready after 75 ms of
// pauses, where it used to be after 600.
func TestAGuestThatAnswersTheThirdProbeIsReadyAfter75Milliseconds(t *testing.T) {
	g, answered, took := waitFor(t, 3, 30*time.Second)
	if !answered || len(g.probed) != 3 || took != 75*time.Millisecond {
		t.Errorf("answered %v after %d probes and %v, want the third probe after 75ms", answered, len(g.probed), took)
	}
}

// The pauses grow to the 300 ms they always were, and stay there.
func TestTheProbesOfASlowGuestSettleAt300Milliseconds(t *testing.T) {
	g, _, _ := waitFor(t, 8, 30*time.Second)
	want := []time.Duration{0, 25, 75, 175, 375, 675, 975, 1275}
	for i := range want {
		want[i] *= time.Millisecond
	}
	if !slices.Equal(g.probed, want) {
		t.Errorf("probed at %v, want %v", g.probed, want)
	}
}

// A guest that never answers gets the whole of ReadyTimeout, as it did when
// every pause was 300 ms: the wait gives up at the first probe past it.
func TestAGuestThatNeverAnswersGetsTheWholeTimeout(t *testing.T) {
	for _, limit := range []time.Duration{0, 100 * time.Millisecond, 30 * time.Second} {
		g, answered, took := waitFor(t, 0, limit)
		if answered {
			t.Fatalf("limit %v: a guest that never answered is ready", limit)
		}
		if took <= limit || took > limit+300*time.Millisecond {
			t.Errorf("limit %v: gave up after %v, want the first probe past the limit", limit, took)
		}
		if last := g.probed[len(g.probed)-1]; last != took {
			t.Errorf("limit %v: the last pause, to %v, was not followed by a probe", limit, took)
		}
	}
}
