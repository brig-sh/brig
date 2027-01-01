package wrap

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// slowGuest answers a probe once it has been up for boot, and keeps the time
// of each probe.
type slowGuest struct {
	*livenessRuntime
	began  time.Time
	boot   time.Duration
	probes []time.Duration
}

func (g *slowGuest) Probe(runtime.ExecSpec) bool {
	at := time.Since(g.began)
	g.probes = append(g.probes, at)
	return at >= g.boot
}

// A booted guest is probed every 100 ms, so a run goes on within that of the
// guest's first answer. One that never answers is given up on at ReadyTimeout.
func TestWaitReadyProbesEveryTenthOfASecond(t *testing.T) {
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		boot  time.Duration
		ready bool
		want  []time.Duration
	}{
		"answers": {250 * ms, true, []time.Duration{0, 100 * ms, 200 * ms, 300 * ms}},
		"does not answer": {time.Hour, false,
			[]time.Duration{0, 100 * ms, 200 * ms, 300 * ms, 400 * ms, 500 * ms}},
	} {
		t.Run(name, func(t *testing.T) {
			g := &slowGuest{livenessRuntime: &livenessRuntime{}, boot: c.boot}
			cfg := livenessConfig(t, g.livenessRuntime)
			cfg.Runtime, cfg.ReadyTimeout = g, 450*ms
			synctest.Test(t, func(t *testing.T) {
				g.began = time.Now()
				if got := cfg.waitReady(); got != c.ready {
					t.Errorf("ready = %v, want %v", got, c.ready)
				}
			})
			if !slices.Equal(g.probes, c.want) {
				t.Errorf("probed at %v, want %v", g.probes, c.want)
			}
		})
	}
}
