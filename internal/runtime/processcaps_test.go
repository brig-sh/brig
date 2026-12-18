package runtime

import (
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/hullstub"
)

// hull says what its process sandbox does under capabilities.run, and brig
// reads each key as hull printed it: the init and --idle, which hull reports
// together, a user namespace on Linux and the proxy on macOS.
func TestRunReportReadsTheProcessCapabilities(t *testing.T) {
	for _, c := range []struct {
		report                    string
		init, idle, userns, proxy bool
	}{
		{processInitReport, true, true, false, true},
		{linuxInitReport, true, true, true, false},
	} {
		d := newProcessDouble(t)
		d.set(t, "report", c.report+"\n")
		forgetReport(t, d.bin)
		r, ok := runReportOf(d.bin)
		if !ok {
			t.Fatalf("%s: no run report", c.report)
		}
		if r.ProcessInit != c.init || r.ProcessIdle != c.idle || r.ProcessUserns != c.userns ||
			r.ProcessProxy != c.proxy {
			t.Errorf("%s read as %+v", c.report, *r)
		}
	}
}

// A hull that prints none of the keys, or no report at all, or cannot be
// asked, says nothing about its process sandbox, on either host: brig then
// passes today's command line.
func TestProcessCapsAreFalseOnAHullWithoutTheKeys(t *testing.T) {
	d := newProcessDouble(t)
	forgetReport(t, d.bin)
	for _, linux := range []bool{false, true} {
		if got := (&hull{bin: d.bin, linux: linux}).ProcessCaps(); got != (ProcessCaps{}) {
			t.Errorf("a hull without the keys (linux %v) reports %+v", linux, got)
		}
	}
	old := newProcessDouble(t)
	old.set(t, "report", `{"version":"v0.3.0"}`+"\n")
	forgetReport(t, old.bin)
	if got := (&hull{bin: old.bin}).ProcessCaps(); got != (ProcessCaps{}) {
		t.Errorf("a hull with no capabilities reports %+v", got)
	}
	broken := brokenBin(t)
	forgetReport(t, broken)
	if got := (&hull{bin: broken, linux: true}).ProcessCaps(); got != (ProcessCaps{}) {
		t.Errorf("a hull that could not be asked reports %+v", got)
	}
}

// hull reports processInit and processIdle together, and brig takes the
// init only with both: a hull that says one without the other gets the
// keepalive, as a hull older than both does, and no proxy, which needs the
// init. brig would otherwise pass --idle to a hull whose --init none cannot
// honour it, or keep a sleep under an init brig cannot tell from none.
func TestProcessIdleNeedsTheInit(t *testing.T) {
	d := newProcessDouble(t)
	for _, keys := range []string{
		`"processIdle":true,"processProxy":true,"processUserns":true`,
		`"processInit":true,"processProxy":true,"processUserns":true`,
	} {
		d.set(t, "report", strings.Replace(processReport, `"processShares":true`,
			`"processShares":true,`+keys, 1)+"\n")
		forgetReport(t, d.bin)
		for _, linux := range []bool{false, true} {
			got := (&hull{bin: d.bin, linux: linux}).ProcessCaps()
			if got.Init || got.Proxy {
				t.Errorf("a hull with %s (linux %v) reports %+v", keys, linux, got)
			}
		}
	}
	d.set(t, "report", processInitReport+"\n")
	forgetReport(t, d.bin)
	if got := (&hull{bin: d.bin}).ProcessCaps(); !got.Init {
		t.Errorf("a hull with the init and --idle reports %+v", got)
	}
}

// The proxy is a macOS hull's, and holds only under the init: on Linux a
// process sandbox already joins its gateway through a tap, and --init none
// cannot hold a gateway.
func TestProcessProxyNeedsInitAndMacOS(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "report", processInitReport+"\n")
	forgetReport(t, d.bin)
	if got := (&hull{bin: d.bin}).ProcessCaps(); !got.Proxy || !got.Init || got.Userns {
		t.Errorf("a macOS hull with the init and the proxy reports %+v", got)
	}
	if got := (&hull{bin: d.bin, linux: true}).ProcessCaps(); got.Proxy {
		t.Errorf("a Linux hull reports the proxy: %+v", got)
	}
	d.set(t, "report", strings.Replace(processReport, `"processShares":true`,
		`"processShares":true,"processProxy":true`, 1)+"\n")
	forgetReport(t, d.bin)
	if got := (&hull{bin: d.bin}).ProcessCaps(); got.Proxy {
		t.Errorf("a macOS hull with the proxy and no init reports it: %+v", got)
	}
}

// processUserns is a key of hull on Linux. A macOS hull that printed it
// would still run no user namespace, so it reads false there.
func TestUsernsIsReadOnLinuxOnly(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "report", linuxInitReport+"\n")
	forgetReport(t, d.bin)
	if got := (&hull{bin: d.bin, linux: true}).ProcessCaps(); !got.Userns || !got.Init || got.Proxy {
		t.Errorf("a Linux hull with the init and a user namespace reports %+v", got)
	}
	if got := (&hull{bin: d.bin}).ProcessCaps(); got.Userns {
		t.Errorf("a macOS hull reports a user namespace: %+v", got)
	}
}

// What one run got is in its inspect record: the init it runs under, its
// user namespace or why it has none, and its proxy. Each is read as hull
// printed it, and a record without them reads empty.
func TestProcessRecordReadsInitUsernsAndProxy(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "inspect.extra", `"init":"hull","userns":"off","usernsFallback":"no subuid range for ananos",`+
		`"proxyAddr":"127.0.0.1:5000","loopbackAddr":"127.0.0.1"`)
	got, err := (&hull{bin: d.bin}).ProcessRecord("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	want := ProcessRecord{Init: "hull", Userns: "off", UsernsFallback: "no subuid range for ananos",
		ProxyAddr: "127.0.0.1:5000", LoopbackAddr: "127.0.0.1"}
	if got != want {
		t.Errorf("record %+v, want %+v", got, want)
	}

	d.set(t, "inspect.extra", "")
	got, err = (&hull{bin: d.bin}).ProcessRecord("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	if got != (ProcessRecord{}) {
		t.Errorf("a record from a hull older than the fields reads %+v", got)
	}

	// The macOS stub other packages use splices the same members in.
	bin := stubBin(t, hullstub.MacOSProcessWith("#!/bin/sh\nexit 0\n",
		hullstub.Caps{Init: true, Proxy: true, Inspect: `"init":"hull","proxyAddr":"127.0.0.1:5000"`}))
	forgetReport(t, bin)
	h := &hull{bin: bin}
	got, err = h.ProcessRecord("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	if got.Init != "hull" || got.ProxyAddr != "127.0.0.1:5000" {
		t.Errorf("the stub's record reads %+v", got)
	}
	if caps := h.ProcessCaps(); !caps.Init || !caps.Proxy || caps.Userns {
		t.Errorf("the stub's report reads %+v", caps)
	}
}

// A record of another instance is the wrong answer, not a missing one, and
// so is output that is not a record or a hull that could not be asked.
func TestProcessRecordRefusesAnotherInstancesRecord(t *testing.T) {
	bin := stubBin(t, "#!/bin/sh\n[ \"$1\" = inspect ] || exit 1\n"+
		"echo '{\"id\":\"brig-other\",\"isolation\":\"process\",\"init\":\"hull\",\"userns\":\"on\"}'\n")
	if got, err := (&hull{bin: bin}).ProcessRecord("brig-s"); err == nil {
		t.Errorf("another instance's record was read as brig-s's: %+v", got)
	}
	bin = stubBin(t, "#!/bin/sh\necho 'instance brig-s'\n")
	if got, err := (&hull{bin: bin}).ProcessRecord("brig-s"); err == nil {
		t.Errorf("output that is no record was read: %+v", got)
	}
	if got, err := (&hull{bin: brokenBin(t)}).ProcessRecord("brig-s"); err == nil {
		t.Errorf("a hull that could not be asked gave %+v", got)
	}
}

// A runtime that is not hull runs no process sandbox, and reports none of
// hull's capabilities: ProcessCapabilities asks only a runtime that says.
func TestProcessCapabilitiesOfANonHullRuntimeAreNone(t *testing.T) {
	if got := ProcessCapabilities(&nerdctl{bin: "/nonexistent/nerdctl"}); got != (ProcessCaps{}) {
		t.Errorf("nerdctl reports %+v", got)
	}
	var none Runtime
	if got := ProcessCapabilities(none); got != (ProcessCaps{}) {
		t.Errorf("no runtime reports %+v", got)
	}
	d := newProcessDouble(t)
	d.set(t, "report", processInitReport+"\n")
	forgetReport(t, d.bin)
	if got := ProcessCapabilities(&hull{bin: d.bin}); !got.Init || !got.Proxy {
		t.Errorf("a hull with the init, --idle and the proxy reports %+v through the runtime", got)
	}
}
