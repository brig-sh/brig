package runtime

import (
	"strings"
	"testing"
)

// The adapter answers the same question through an interface of its own, so
// the check can run on the path that boots nothing. A backend that gained a
// refusal inside Run alone would be a backend where an already-running sandbox
// is waved through.
func TestBothAdaptersAnswerCanRun(t *testing.T) {
	var _ RunChecker = &hull{}

	policied := RunSpec{Name: "brig-s", Image: "img", Net: "shared",
		Egress: Egress{Default: "deny"}}
	for _, tt := range []struct {
		name string
		rt   RunChecker
		hv   string
	}{
		{"hull on vz", &hull{bin: "hull"}, "vz"},
		{"hull on qemu", &hull{bin: "hull"}, "qemu"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := policied
			spec.Hypervisor = tt.hv
			if err := tt.rt.CanRun(spec); err == nil {
				t.Error("a policy this backend cannot enforce was accepted")
			}
		})
	}
	// hull on hvi can, and must not refuse it.
	policied.Hypervisor = "hvi"
	if err := (&hull{bin: "hull"}).CanRun(policied); err != nil {
		t.Errorf("hvi refused a policy it can enforce: %v", err)
	}
}

// --network isolated was accepted and did nothing on the backends where brig
// owns no network, while the envelope reported a network of the sandbox's own.
// The same silent gap the isolated posture closes on hvi, left open on the
// backend most runs use.
func TestIsolatedIsRefusedWhereBrigOwnsNoNetwork(t *testing.T) {
	spec := RunSpec{Name: "brig-s", Image: "img", Net: "isolated"}

	for _, hv := range []string{"vz", "qemu"} {
		err := supports(spec, hv)
		if err == nil {
			t.Fatalf("--network isolated was accepted on %s, which cannot give one", hv)
		}
		if !strings.Contains(err.Error(), "hvi") {
			t.Errorf("the error does not name the backend that can: %v", err)
		}
		// The other way out has to be one that keeps sandboxes apart. The
		// error once sent the user to the shared network, and on hvi two
		// sandboxes there reach each other.
		if !strings.Contains(err.Error(), "separate hosts") {
			t.Errorf("the error does not name separate hosts as the other way out: %v", err)
		}
	}
	if err := supports(spec, "hvi"); err != nil {
		t.Errorf("isolated was refused on the backend that implements it: %v", err)
	}
	// The shared and offline postures are unaffected everywhere.
	for _, net := range []string{"", "shared", "none"} {
		for _, hv := range []string{"vz", "hvi", "qemu"} {
			if err := supports(RunSpec{Name: "brig-s", Image: "img", Net: net}, hv); err != nil {
				t.Errorf("posture %q was refused on %s: %v", net, hv, err)
			}
		}
	}
}
