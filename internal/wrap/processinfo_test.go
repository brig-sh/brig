package wrap

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// inspectedRuntime is a processRuntime that counts the records read off it,
// and fails the read when err is set.
type inspectedRuntime struct {
	*processRuntime
	inspects int
	err      error
}

func (r *inspectedRuntime) ProcessRecord(name string) (runtime.ProcessRecord, error) {
	r.inspects++
	if r.err != nil {
		return runtime.ProcessRecord{}, r.err
	}
	return r.processRuntime.ProcessRecord(name)
}

// linuxInfo is a process sandbox on hull on Linux whose hull reports caps
// and whose inspect record is rec, loaded and running when running is set.
func linuxInfo(t *testing.T, caps runtime.ProcessCaps, rec runtime.ProcessRecord, running bool) (*Config,
	*inspectedRuntime) {
	t.Helper()
	isolateHome(t)
	rt := &inspectedRuntime{processRuntime: newProcessRuntime(t)}
	rt.caps, rt.rec, rt.running = caps, rec, running
	onLinux(t, rt)
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, rt)
	rt.workspace = c.Workspace
	if !c.linuxProcess() {
		t.Fatal("the case is not a Linux process run")
	}
	return c, rt
}

// infoIsolation is the ISOLATION row of `brig info` and the isolation of
// `info --json`, which must agree.
func infoIsolation(t *testing.T, c *Config) string {
	t.Helper()
	out := c.Out.(*bytes.Buffer)
	out.Reset()
	c.Info(creds.Set{})
	var row string
	for _, line := range strings.Split(out.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, "ISOLATION"); ok {
			row = strings.TrimSpace(rest)
			break
		}
	}
	if row == "" {
		t.Fatalf("brig info printed no ISOLATION row:\n%s", out.String())
	}
	if got := c.InfoData(creds.Set{}).Isolation; got != row {
		t.Errorf("info --json says %q, info says %q", got, row)
	}
	return row
}

// `brig info` for a running process sandbox on Linux says whether this run
// of it got a user namespace, as hull's inspect record has it, after what
// the capabilities say. A sandbox that is not up has no record, and its row
// is the capability one.
func TestInfoOfARunningProcessSandboxNamesItsUserNamespace(t *testing.T) {
	caps := runtime.ProcessCaps{Init: true, Userns: true}
	c, rt := linuxInfo(t, caps, runtime.ProcessRecord{Init: "hull", Userns: "on"}, true)
	row := infoIsolation(t, c)
	if want := c.isolationLine(); !strings.HasPrefix(row, strings.TrimSuffix(want, ")")) {
		t.Errorf("the info row %q does not start with the capability row %q", row, want)
	}
	if !strings.HasSuffix(row, "; user namespace on)") {
		t.Errorf("the info row %q does not name the user namespace", row)
	}
	if rt.inspects == 0 {
		t.Error("info read no record")
	}

	rt.running = false
	if row := infoIsolation(t, c); row != c.isolationLine() || strings.Contains(row, "user namespace on") {
		t.Errorf("a sandbox that is not up reads %q, want %q", row, c.isolationLine())
	}

	// On macOS there is no user namespace to name. The NETWORK row reads
	// the record for the proxy, and the ISOLATION row takes nothing from it.
	isolateHome(t)
	mac := &inspectedRuntime{processRuntime: newProcessRuntime(t)}
	mac.caps, mac.rec, mac.running = runtime.ProcessCaps{Init: true, Proxy: true},
		runtime.ProcessRecord{Init: "hull", Userns: "on"}, true
	m := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, mac)
	if row := infoIsolation(t, m); row != m.isolationLine() {
		t.Errorf("macOS reads %q, want %q", row, m.isolationLine())
	}
}

// A run that went without a user namespace says so with hull's reason, on
// one line. A record that cannot be read, or that does not say, leaves the
// row as the runtime computed it.
func TestInfoNamesAUsernsFallback(t *testing.T) {
	caps := runtime.ProcessCaps{Init: true, Userns: true}
	c, rt := linuxInfo(t, caps, runtime.ProcessRecord{Init: "hull", Userns: "off",
		UsernsFallback: "the share /w sits on a file system\nthat takes no id-mapped mount"}, true)
	row := infoIsolation(t, c)
	want := "; no user namespace: the share /w sits on a file system that takes no id-mapped mount)"
	if !strings.HasSuffix(row, want) {
		t.Errorf("the info row %q does not end %q", row, want)
	}

	rt.rec = runtime.ProcessRecord{Init: "hull", Userns: "off"}
	if row := infoIsolation(t, c); !strings.HasSuffix(row, "; no user namespace)") {
		t.Errorf("a fallback with no reason reads %q", row)
	}
	for name, set := range map[string]func(){
		"a read that fails":       func() { rt.err = errors.New("hull inspect brig-x: exit status 1") },
		"a record with no userns": func() { rt.err, rt.rec = nil, runtime.ProcessRecord{Init: "hull"} },
	} {
		set()
		if row := infoIsolation(t, c); row != c.isolationLine() {
			t.Errorf("%s reads %q, want the runtime's %q", name, row, c.isolationLine())
		}
	}
}

// hull's reason is quoted with each rune that does not print escaped, on the
// info row and in the notice at the boot, so an escape sequence in a path
// hull quoted never reaches the terminal as brig's.
func TestAUsernsFallbackReasonIsQuotedPrintable(t *testing.T) {
	const reason = "the share /w/\x1b[2J\x1b]0;owned\x07x takes no id-mapped mount"
	const quoted = "the share /w/\\u001b[2J\\u001b]0;owned\\u0007x takes no id-mapped mount"
	caps := runtime.ProcessCaps{Init: true, Userns: true}
	c, rt := linuxInfo(t, caps, runtime.ProcessRecord{Init: "hull", Userns: "off", UsernsFallback: reason}, false)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	rt.running = true
	row := infoIsolation(t, c)
	for where, got := range map[string]string{"the info row": row, "the notice": c.Err.(*bytes.Buffer).String()} {
		if strings.ContainsAny(got, "\x1b\x07") {
			t.Errorf("%s carries a control character: %q", where, got)
		}
		if !strings.Contains(got, quoted) {
			t.Errorf("%s does not quote the reason as %q: %q", where, quoted, got)
		}
	}
}

// The record carries the proxy's and the loopback's addresses, and nothing
// of them reaches the ISOLATION row: not in info, info --json, the block
// before a run, or the plan.
func TestTheIsolationRowCarriesNoAddress(t *testing.T) {
	rec := runtime.ProcessRecord{Init: "hull", Userns: "off", UsernsFallback: "no subuid range",
		ProxyAddr: "127.0.0.1:50123", LoopbackAddr: "127.0.0.1:50124"}
	caps := runtime.ProcessCaps{Init: true, Userns: true, Proxy: true}
	linux, _ := linuxInfo(t, caps, rec, true)

	isolateHome(t)
	mrt := &inspectedRuntime{processRuntime: newProcessRuntime(t)}
	mrt.caps, mrt.rec, mrt.running = caps, rec, true
	mac := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, mrt)

	for name, c := range map[string]*Config{"linux": linux, "macOS": mac} {
		rows := map[string]string{
			"info":     infoIsolation(t, c),
			"json":     c.InfoData(creds.Set{}).Isolation,
			"envelope": rowsOf(c.envelope(creds.Set{}))["ISOLATION"],
			"plan":     c.Plan().Isolation,
		}
		for where, row := range rows {
			for _, addr := range []string{"127.0.0.1", "50123", "50124", rec.ProxyAddr, rec.LoopbackAddr} {
				if strings.Contains(row, addr) {
					t.Errorf("%s %s's ISOLATION row carries %q: %q", name, where, addr, row)
				}
			}
		}
	}
}

// The plan describes a sandbox before it boots and stays what the
// capabilities say: it reads no record, so a running sandbox's fallback
// neither shows in it nor moves it.
func TestPlanDoesNotInspectTheSandbox(t *testing.T) {
	caps := runtime.ProcessCaps{Init: true, Userns: true}
	c, rt := linuxInfo(t, caps, runtime.ProcessRecord{Init: "hull", Userns: "off", UsernsFallback: "no subuid range"},
		true)
	up := c.Plan()
	block := rowsOf(c.envelope(creds.Set{}))["ISOLATION"]
	if rt.inspects != 0 {
		t.Fatalf("the plan and the pre-run block read %d records", rt.inspects)
	}
	rt.running = false
	down := c.Plan()
	if up.Isolation != down.Isolation || up.Isolation != c.isolationLine() || block != up.Isolation {
		t.Errorf("the plan reads %q up and %q down, the block %q, want %q", up.Isolation, down.Isolation, block,
			c.isolationLine())
	}
	if strings.Contains(up.Isolation, "no subuid range") {
		t.Errorf("the plan names the run's fallback: %q", up.Isolation)
	}
	if rt.inspects != 0 {
		t.Errorf("the plan read %d records", rt.inspects)
	}
}

// A process boot on Linux whose hull reports user namespaces here, and whose
// record says this run went without one, warns once, at the boot, with
// hull's reason. A run that joins the sandbox does not say it again, and a
// hull that does not report the namespace, or a run that got one, is quiet.
func TestAFallbackWithoutAUserNamespaceIsNoticedOnce(t *testing.T) {
	const heading = "the sandbox runs without a user namespace: no subuid range for agent"
	caps := runtime.ProcessCaps{Init: true, Userns: true}
	c, rt := linuxInfo(t, caps, runtime.ProcessRecord{Init: "hull", Userns: "off",
		UsernsFallback: "no subuid range for agent"}, false)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 1 {
		t.Fatalf("%d boots", rt.boots)
	}
	rt.running = true
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 1 {
		t.Fatalf("the join booted again: %d boots", rt.boots)
	}
	if n := strings.Count(c.Err.(*bytes.Buffer).String(), heading); n != 1 {
		t.Errorf("the fallback was said %d times:\n%s", n, c.Err.(*bytes.Buffer).String())
	}

	for name, tc := range map[string]struct {
		caps runtime.ProcessCaps
		rec  runtime.ProcessRecord
	}{
		"a hull without user namespaces here": {runtime.ProcessCaps{Init: true},
			runtime.ProcessRecord{Userns: "off", UsernsFallback: "no subuid range for agent"}},
		"a run that got one":        {caps, runtime.ProcessRecord{Userns: "on"}},
		"a fallback with no reason": {caps, runtime.ProcessRecord{Userns: "off"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, rt := linuxInfo(t, tc.caps, tc.rec, false)
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if rt.boots != 1 {
				t.Fatalf("%d boots", rt.boots)
			}
			if s := c.Err.(*bytes.Buffer).String(); strings.Contains(s, "user namespace") {
				t.Errorf("the boot said %q", s)
			}
		})
	}
}

// brig gives what it writes in the workspace of a Linux process run under
// sudo to SUDO_UID, whether or not the run got a user namespace: hull's
// id-mapped share maps only that uid to the image's user, so a file of
// root's would read as unmapped and the agent could not write it. Dropping
// the chown under a namespace would leave the agent a HOME it cannot write.
// The owner is the sudo user's under both, and asks the runtime nothing.
func TestTheSudoUserStillOwnsBrigsWritesUnderAUserNamespace(t *testing.T) {
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1001")
	for name, tc := range map[string]struct {
		caps runtime.ProcessCaps
		rec  runtime.ProcessRecord
	}{
		"user namespace on":  {runtime.ProcessCaps{Init: true, Userns: true}, runtime.ProcessRecord{Userns: "on"}},
		"user namespace off": {runtime.ProcessCaps{Init: true, Userns: true}, runtime.ProcessRecord{Userns: "off", UsernsFallback: "x"}},
		"no user namespaces": {runtime.ProcessCaps{Init: true}, runtime.ProcessRecord{Userns: "off", UsernsFallback: "x"}},
	} {
		for _, running := range []bool{true, false} {
			c, rt := linuxInfo(t, tc.caps, tc.rec, running)
			got := c.workspaceOwner()
			switch {
			case os.Geteuid() == 0 && (got == nil || *got != (fileOwner{uid: 1000, gid: 1001})):
				t.Errorf("%s (running %v): root under sudo gives brig's writes to %+v, want uid 1000", name,
					running, got)
			case os.Geteuid() != 0 && got != nil:
				t.Errorf("%s (running %v): not root, and the owner is %+v", name, running, got)
			}
			if rt.inspects != 0 {
				t.Errorf("%s: the owner read %d records", name, rt.inspects)
			}
		}
	}
}
