package cli

import (
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// The doctor row says whether a nested sandbox runs here, and never fails the
// report: most runs never ask for one.
func TestNestedCheck(t *testing.T) {
	saved := nestedSupport
	t.Cleanup(func() { nestedSupport = saved })
	for _, tc := range []struct {
		host  runtime.NestedHost
		state checkState
		says  string
	}{
		{runtime.NestedHost{OK: true, Known: true, Detail: "macOS 26.1 on Apple M4"}, statePass, "can run here"},
		{runtime.NestedHost{Known: true, Detail: "needs an Apple M3 or later"}, stateInfo, "Apple M3"},
		{runtime.NestedHost{Detail: "no KVM nested parameter to read"}, stateInfo, "cannot tell"},
	} {
		nestedSupport = func() runtime.NestedHost { return tc.host }
		c := nestedCheck(nil)
		if c.Name != "nested" || c.State != tc.state || !strings.Contains(c.Finding, tc.says) || c.err != nil {
			t.Errorf("%+v: %+v", tc.host, c)
		}
	}
}

// On a Mac that nests, the row names the backend a nested run boots on: hvi
// when its hvi says it can nest, else vz with the reason.
func TestNestedCheckNamesTheMacBackend(t *testing.T) {
	savedHost, savedHvi := nestedSupport, nestedHvi
	t.Cleanup(func() { nestedSupport, nestedHvi = savedHost, savedHvi })
	nestedSupport = func() runtime.NestedHost {
		return runtime.NestedHost{OK: true, Known: true, Detail: "macOS 26.1 on Apple M4"}
	}
	rt := &relayRuntime{kind: "hull"}
	for _, tc := range []struct {
		hvi  runtime.NestedHost
		says string
	}{
		{runtime.NestedHost{OK: true, Known: true}, "Apple M4; on hvi"},
		{runtime.NestedHost{Known: true, Detail: "no caps"}, "Apple M4; on vz: this hvi cannot nest (no caps)"},
	} {
		nestedHvi = func(runtime.Runtime) runtime.NestedHost { return tc.hvi }
		c := nestedCheck(rt)
		if goruntime.GOOS != "darwin" {
			// Off macOS the row does not ask hvi.
			if strings.Contains(c.Finding, "; on ") {
				t.Errorf("Linux row asked hvi: %q", c.Finding)
			}
			continue
		}
		if c.State != statePass || !strings.HasSuffix(c.Finding, tc.says) {
			t.Errorf("%+v: %+v", tc.hvi, c)
		}
	}
}
