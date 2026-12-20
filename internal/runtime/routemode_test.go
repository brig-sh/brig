package runtime

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// The endpoint mode is served over brig.internal on the run paths that give
// the guest a gateway brig owns: hull on hvi and hull on Linux. Every other
// path is refused with its reason and serves no mode: hull on vz and qemu
// take their network from vmnet, and a runtime or backend the table does not
// know has no answer.
func TestEndpointIsServedOverBrigInternalAndRefusedElsewhere(t *testing.T) {
	for _, p := range []RunPath{{"hull", "hvi"}, linuxHullPath} {
		r := ModeAnswer(v1alpha1.ModeEndpoint, p)
		if r.State != Enforced || r.Transport != transportBrigInternal ||
			!strings.Contains(r.Line(), "transport: brig.internal") {
			t.Errorf("%s: %+v, want enforced over brig.internal", p, r)
		}
		if err := RequireRouteMode(v1alpha1.ModeEndpoint, p); err != nil {
			t.Errorf("%s: RequireRouteMode(endpoint) = %v", p, err)
		}
		if got := ServedModes(p); len(got) == 0 || got[0] != v1alpha1.ModeEndpoint {
			t.Errorf("%s serves %v", p, got)
		}
	}
	for p, want := range map[RunPath]string{
		{"hull", "vz"}:        "vz takes its network from vmnet",
		{"hull", "qemu"}:      "qemu takes its network from vmnet",
		{"hull", "unknown1"}:  "brig holds no answer for this run path",
		{"other", anyBackend}: "brig holds no answer for this run path",
	} {
		err := RequireRouteMode(v1alpha1.ModeEndpoint, p)
		var ce *CapabilityError
		if !errors.As(err, &ce) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: RequireRouteMode(endpoint) = %v, want a refusal naming %q", p, err, want)
		}
		if got := ServedModes(p); len(got) != 0 {
			t.Errorf("%s serves %v", p, got)
		}
		if strings.Contains(ModeAnswer(v1alpha1.ModeEndpoint, p).Line(), "transport") {
			t.Errorf("%s: a refused row names a transport", p)
		}
	}
}

// CheckBrigInternal holds where the table answers enforced only for a run
// with a network, on a runtime that reports the brig.internal address, and
// whose probe passes.
func TestCheckBrigInternal(t *testing.T) {
	hvi := RunPath{"hull", "hvi"}
	if err := CheckBrigInternal(kindOnly{kind: "hull"}, RunPath{"hull", "vz"}, "isolated"); err == nil {
		t.Error("vz was checked past the table")
	}
	err := CheckBrigInternal(kindOnly{kind: "hull"}, hvi, "none")
	var ce *CapabilityError
	if !errors.As(err, &ce) || ce.State != CannotEnforce || !strings.Contains(err.Error(), "BRIG_NETWORK=offline") {
		t.Errorf("an offline run: %v", err)
	}
	if err := CheckBrigInternal(kindOnly{kind: "hull"}, hvi, "isolated"); !errors.As(err, &ce) || ce.State != Unknown {
		t.Errorf("a runtime that reports no address: %v", err)
	}
	probe := errors.New("no --divert")
	if err := CheckBrigInternal(routerOnly{kindOnly{kind: "hull"}, probe}, hvi, "isolated"); !errors.Is(err, probe) {
		t.Errorf("the probe's answer was not the check's: %v", err)
	}
	if err := CheckBrigInternal(routerOnly{kindOnly{kind: "hull"}, nil}, hvi, "isolated"); err != nil {
		t.Errorf("a runtime that routes it: %v", err)
	}
	// hull takes a gateway of the sandbox's own on any posture, on macOS and
	// on Linux alike.
	for _, p := range []RunPath{hvi, linuxHullPath} {
		if err := CheckBrigInternal(routerOnly{kindOnly{kind: "hull"}, nil}, p, "shared"); err != nil {
			t.Errorf("%s on the shared posture: %v", p, err)
		}
	}
}

// routerOnly is a runtime that reports a brig.internal address, and probes
// with err.
type routerOnly struct {
	kindOnly
	err error
}

func (routerOnly) BrigInternalAddr(string) (netip.Addr, error) {
	return netip.MustParseAddr("198.18.1.1"), nil
}

func (r routerOnly) ProbeBrigInternal() error { return r.err }

func TestRoutePathNamesTheBackend(t *testing.T) {
	for _, c := range []struct {
		rt   Runtime
		hv   string
		want RunPath
	}{
		{kindOnly{kind: "hull"}, "", RunPath{"hull", "hvi"}},
		{kindOnly{kind: "hull"}, "vz", RunPath{"hull", "vz"}},
		{kindOnly{kind: "hull"}, "hvi", RunPath{"hull", "hvi"}},
		{&hull{bin: "hull", linux: true}, "", linuxHullPath},
		{&hull{bin: "hull", linux: true}, "vz", linuxHullPath},
		{kindOnly{kind: "other"}, "", RunPath{"other", anyBackend}},
	} {
		if got := RoutePath(c.rt, c.hv); got != c.want {
			t.Errorf("RoutePath(%s, %q) = %v, want %v", c.rt.Kind(), c.hv, got, c.want)
		}
	}
}

// kindOnly is a runtime that answers its kind. Any other call reaches the nil
// Runtime inside it and panics.
type kindOnly struct {
	Runtime
	kind string
}

func (k kindOnly) Kind() string { return k.kind }

// Host is served wherever endpoint is: both are reached at brig.internal.
func TestHostModeIsServedWhereEndpointIs(t *testing.T) {
	n := 0
	for _, r := range ModeRecords(v1alpha1.ModeEndpoint) {
		n++
		if got := ModeAnswer(v1alpha1.ModeHost, r.Path).State; got != r.State {
			t.Errorf("%v: host is %v, endpoint is %v", r.Path, got, r.State)
		}
	}
	if n == 0 {
		t.Fatal("the table has no endpoint row")
	}
}
