package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	cutReportTrue  = `{"version": "v9.0.0", "capabilities": {"gateway": {"cut": true}}}`
	cutReportFalse = `{"version": "v9.0.0", "capabilities": {"gateway": {"cut": false}}}`
)

const cutName = "brig-a"

// cutAPI is the /cut route of a gateway's API, and the egress swap beside it.
type cutAPI struct {
	mu    sync.Mutex
	cut   bool
	calls []string
	// A non-zero status is what the method answers, after doing its work
	// when applies is set.
	status  map[string]int
	applies bool
	// inert answers PUT and DELETE with success and changes nothing.
	inert bool
	// body, when set, is what GET answers.
	body string
	// missing is a gateway from before /cut.
	missing bool
	// hang is closed to release a request that is being held.
	hang chan struct{}
	// seen is run on each request, before it is answered.
	seen func(method string)
}

func (a *cutAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	hang, seen := a.hang, a.seen
	a.calls = append(a.calls, strings.TrimSuffix(r.Method+" "+r.URL.Path, " "+gatewayCutPath))
	a.mu.Unlock()
	if seen != nil {
		seen(r.Method)
	}
	if hang != nil {
		<-hang
	}
	if r.URL.Path == gatewaySwapPath {
		_, _ = io.Copy(io.Discard, r.Body)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.missing || r.URL.Path != gatewayCutPath {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	status := a.status[r.Method]
	if (status == 0 || a.applies) && !a.inert {
		switch r.Method {
		case http.MethodPut:
			a.cut = true
		case http.MethodDelete:
			a.cut = false
		}
	}
	if status != 0 {
		http.Error(w, "the gateway failed", status)
		return
	}
	if r.Method == http.MethodGet && a.body != "" {
		_, _ = io.WriteString(w, a.body)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"cut": a.cut})
}

func (a *cutAPI) isCut() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cut
}

// took returns the calls made since the last took.
func (a *cutAPI) took() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	calls := a.calls
	a.calls = nil
	return calls
}

func (a *cutAPI) set(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f()
}

// cutRig is a hull on Linux whose answers are files a test writes, with brig's
// gateway and state directories in scratch space.
type cutRig struct {
	t    *testing.T
	h    *hull
	dir  string
	sock string
}

// newCutRig is a hull that can cut, holding no instance.
func newCutRig(t *testing.T) *cutRig {
	t.Helper()
	overlayHost(t)
	scratchHome(t)
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &cutRig{t: t, dir: dir, sock: mustSocket(t, cutName)}
	bin := filepath.Join(dir, "hull")
	script := "#!/bin/sh\n" +
		"d='" + dir + "'\n" +
		"echo \"$*\" >> \"$d/calls\"\n" +
		"case \"$1\" in\n" +
		"version) [ -f \"$d/version.sh\" ] && . \"$d/version.sh\"\n" +
		"  cat \"$d/report\" ;;\n" +
		"inspect) [ -f \"$d/inspect.sh\" ] && . \"$d/inspect.sh\"\n" +
		"  [ -f \"$d/inspect\" ] && exec cat \"$d/inspect\"\n" +
		"  echo \"error: instance not found: $2\" >&2; exit 1 ;;\n" +
		"ps) [ -f \"$d/ps.sh\" ] && . \"$d/ps.sh\"\n" +
		"  exec cat \"$d/ps\" ;;\n" +
		"run) [ -f \"$d/run.sh\" ] && . \"$d/run.sh\" ;;\n" +
		"network-gateway) [ -f \"$d/gateway.sh\" ] && . \"$d/gateway.sh\"\n" +
		"  BRIG_TEST_CUT_GATEWAY=1 exec '" + self + "' -test.run='^TestCutGatewayHelperProcess$' -- \"$@\" ;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r.h = &hull{bin: bin, linux: true}
	r.write("report", cutReportTrue)
	r.write("ps", "NAME STATE\n")
	t.Cleanup(func() { killGatewaysOn(r.sock) })
	return r
}

func (r *cutRig) write(file, body string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, file), []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// instance makes hull hold the sandbox, in state, on network.
func (r *cutRig) instance(state, network, sock string) {
	r.t.Helper()
	r.write("inspect", inspectRecord(cutName, network, sock))
	r.write("ps", "NAME STATE\n"+cutName+" "+state+"\n")
}

func (r *cutRig) calls() []string {
	blob, _ := os.ReadFile(filepath.Join(r.dir, "calls"))
	return strings.Split(strings.TrimSpace(string(blob)), "\n")
}

// ran is the `hull run` line, or "" when hull was not asked to boot.
func (r *cutRig) ran() string {
	for _, line := range r.calls() {
		if strings.HasPrefix(line, "run ") {
			return line
		}
	}
	return ""
}

// gateway puts a gateway up for the sandbox, recorded as one a boot with no
// policy reuses, with api behind its API socket.
func (r *cutRig) gateway(api *cutAPI) *cutAPI {
	r.t.Helper()
	index, err := sandboxNet(cutName)
	if err != nil {
		r.t.Fatal(err)
	}
	listenAt(r.t, r.sock)
	writeGatewayRecord(r.sock, fakeGateway(r.t, r.sock), gatewaySpec(index, Egress{}))
	l, err := net.Listen("unix", gatewayAPISocket(r.sock))
	if err != nil {
		r.t.Fatal(err)
	}
	srv := &http.Server{Handler: api, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	r.t.Cleanup(func() { _ = srv.Close() })
	return api
}

// running is an isolated sandbox that is up behind its gateway.
func (r *cutRig) running() *cutAPI {
	r.t.Helper()
	r.instance("running", "gateway", r.sock)
	return r.gateway(&cutAPI{})
}

func (r *cutRig) cut() error     { return r.h.CutNetwork(context.Background(), cutName) }
func (r *cutRig) restore() error { return r.h.RestoreNetwork(context.Background(), cutName) }
func (r *cutRig) state() (bool, error) {
	return r.h.NetworkCut(context.Background(), cutName)
}

func (r *cutRig) boot(net string) error {
	spec := linuxBootSpec()
	spec.Name, spec.Net = cutName, net
	return r.h.Run(spec)
}

func (r *cutRig) recordPath() string {
	r.t.Helper()
	path, err := cutRecordPath(cutName)
	if err != nil {
		r.t.Fatal(err)
	}
	return path
}

func (r *cutRig) recorded() bool {
	_, err := os.Lstat(r.recordPath())
	return err == nil
}

func (r *cutRig) record() {
	r.t.Helper()
	if err := writeCutRecord(cutName); err != nil {
		r.t.Fatal(err)
	}
}

// unreadableRecord plants a record that does not read as one.
func (r *cutRig) unreadableRecord() {
	r.t.Helper()
	if err := os.MkdirAll(r.recordPath(), 0o700); err != nil {
		r.t.Fatal(err)
	}
}

func wantCutCalls(t *testing.T, api *cutAPI, want ...string) {
	t.Helper()
	if got := api.took(); !slices.Equal(got, want) {
		t.Errorf("gateway calls = %q, want %q", got, want)
	}
}

func wantUnsupported(t *testing.T, err error, reason string) {
	t.Helper()
	var unsupported *UnsupportedError
	if !errors.As(err, &unsupported) || unsupported.Reason != reason {
		t.Errorf("err = %v, want unsupported %s", err, reason)
	}
}

func shortCutBound(t *testing.T, d time.Duration) {
	t.Helper()
	old := netCutTimeout
	netCutTimeout = d
	t.Cleanup(func() { netCutTimeout = old })
}

func TestCutRecordsThenPutsThenReads(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	api.seen = func(method string) {
		if !r.recorded() {
			t.Errorf("%s reached the gateway before the cut was recorded", method)
		}
	}
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	wantCutCalls(t, api, "PUT", "GET")
	if !api.isCut() {
		t.Error("the gateway is not cut")
	}
	info, err := os.Stat(r.recordPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("record mode = %o, want 600", info.Mode().Perm())
	}
	if gw, _ := gatewayDir(); filepath.Dir(r.recordPath()) == gw {
		t.Error("the record is in the gateway directory")
	}
	if cut, err := r.state(); err != nil || !cut {
		t.Errorf("NetworkCut = %v, %v; want true", cut, err)
	}
}

func TestOnlyTheReadDecidesACutWhosePutFailed(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	api.status, api.applies = map[string]int{http.MethodPut: 500}, true
	if err := r.cut(); err != nil {
		t.Errorf("a PUT answered 500 by a gateway that did cut: %v", err)
	}
}

func TestACutThatIsNotReadBackIsNotConfirmed(t *testing.T) {
	for name, break_ := range map[string]func(*cutAPI){
		"PUT and GET fail": func(a *cutAPI) {
			a.status = map[string]int{http.MethodPut: 500, http.MethodGet: 500}
		},
		"GET fails":       func(a *cutAPI) { a.status = map[string]int{http.MethodGet: 500} },
		"says not cut":    func(a *cutAPI) { a.inert = true },
		"PUT fails":       func(a *cutAPI) { a.status = map[string]int{http.MethodPut: 500} },
		"no cut field":    func(a *cutAPI) { a.body = `{}` },
		"not an object":   func(a *cutAPI) { a.body = `true` },
		"cut not boolean": func(a *cutAPI) { a.body = `{"cut": "true"}` },
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			api := r.running()
			break_(api)
			err := r.cut()
			if err == nil || !strings.Contains(err.Error(), "cut not confirmed") {
				t.Errorf("CutNetwork = %v, want not confirmed", err)
			}
			if !r.recorded() {
				t.Error("the record did not stay")
			}
			if cut, err := r.state(); err == nil {
				t.Errorf("NetworkCut = %v with no error, want unknown", cut)
			}
		})
	}
}

func TestAGatewayFromBeforeCutIsUnsupported(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	api.missing = true

	wantUnsupported(t, r.cut(), cutRuntimeTooOld)
	if r.recorded() {
		t.Error("the record this call made was left behind")
	}

	r.record()
	wantUnsupported(t, r.cut(), cutRuntimeTooOld)
	if !r.recorded() {
		t.Error("a record from before this call was removed")
	}
	_, err := r.state()
	wantUnsupported(t, err, cutRuntimeTooOld)
	wantUnsupported(t, r.restore(), cutRuntimeTooOld)
	if !r.recorded() {
		t.Error("a restore the gateway could not do dropped the record")
	}
}

func TestAHullThatCannotCutRecordsNothing(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	r.write("report", cutReportFalse)

	wantUnsupported(t, r.cut(), cutRuntimeTooOld)
	wantUnsupported(t, r.restore(), cutRuntimeTooOld)
	_, err := r.state()
	wantUnsupported(t, err, cutRuntimeTooOld)
	if r.recorded() {
		t.Error("a record was made")
	}
	wantCutCalls(t, api)
}

// wantUnasked is an error that leaves the hull free to answer the next time.
func wantUnasked(t *testing.T, what string, err error) {
	t.Helper()
	var unsupported *UnsupportedError
	if err == nil || errors.As(err, &unsupported) || !strings.Contains(err.Error(), "did not say what it can do") {
		t.Errorf("%s = %v, want a hull that could not be asked", what, err)
	}
}

// unaskable are the ways `hull version --json` gives no answer while the
// caller's context is live. The slow one outlasts the report timeout, which is
// shortened for it.
var unaskable = map[string]struct {
	script string
	report time.Duration
}{
	"version --json fails":   {script: "exit 1\n"},
	"version --json is slow": {script: "exec sleep 30\n", report: 500 * time.Millisecond},
}

func (r *cutRig) unanswering(script string, report time.Duration) {
	r.t.Helper()
	if report > 0 {
		old := runReportTimeout
		runReportTimeout = report
		r.t.Cleanup(func() { runReportTimeout = old })
	}
	r.write("version.sh", script)
}

// Negative: a hull that could not be asked is not one that cannot cut. A cut
// still records and cuts what it can, a restore and a boot change nothing.
func TestAHullThatCannotBeAskedIsNotCalledTooOld(t *testing.T) {
	for name, c := range unaskable {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			api := r.running()
			r.unanswering(c.script, c.report)

			cut, err := r.state()
			wantUnasked(t, "NetworkCut", err)
			if cut {
				t.Error("NetworkCut said true with an error")
			}

			err = r.cut()
			wantUnasked(t, "CutNetwork", err)
			if err != nil && !strings.Contains(err.Error(), "cut not confirmed") {
				t.Errorf("CutNetwork = %v, want not confirmed", err)
			}
			if !r.recorded() || !api.isCut() {
				t.Errorf("recorded %v, cut %v; want both", r.recorded(), api.isCut())
			}

			api.took()
			err = r.restore()
			wantUnasked(t, "RestoreNetwork", err)
			if err != nil && !strings.Contains(err.Error(), "restore not confirmed") {
				t.Errorf("RestoreNetwork = %v, want not confirmed", err)
			}
			wantCutCalls(t, api)
			if !r.recorded() || !api.isCut() {
				t.Errorf("recorded %v, cut %v after a restore; want both", r.recorded(), api.isCut())
			}

			if err := r.boot("isolated"); err == nil || r.ran() != "" {
				t.Errorf("boot = %v, ran %q; want a refusal", err, r.ran())
			}

			// The failure was not kept, so a retry gets the answer.
			if err := os.Remove(filepath.Join(r.dir, "version.sh")); err != nil {
				t.Fatal(err)
			}
			if err := r.restore(); err != nil || r.recorded() || api.isCut() {
				t.Errorf("retried restore = %v, recorded %v, cut %v", err, r.recorded(), api.isCut())
			}
		})
	}
}

// The network is read from inspect, not from the report, so one that cannot be
// cut alone is still refused and not recorded.
func TestAHullThatCannotBeAskedRecordsNoSharedSandbox(t *testing.T) {
	r := newCutRig(t)
	sock, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	r.instance("running", "gateway", sock)
	r.unanswering("exit 1\n", 0)

	wantUnsupported(t, r.cut(), cutSharedNetwork)
	if r.recorded() {
		t.Error("a shared sandbox was recorded as cut")
	}
}

func TestANetworkThatCannotBeCutAloneIsUnsupported(t *testing.T) {
	for name, c := range map[string]struct {
		network, sock, reason string
	}{
		"shared gateway": {"gateway", "shared", cutSharedNetwork},
		"CNI bridge":     {"shared", "", cutNoGateway},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			sock := c.sock
			if sock == "shared" {
				var err error
				if sock, err = gatewaySocket(); err != nil {
					t.Fatal(err)
				}
			}
			for _, state := range []string{"running", "stopped"} {
				r.instance(state, c.network, sock)
				wantUnsupported(t, r.cut(), c.reason)
				wantUnsupported(t, r.restore(), c.reason)
				_, err := r.state()
				wantUnsupported(t, err, c.reason)
				if r.recorded() {
					t.Fatalf("a %s sandbox was recorded as cut", state)
				}
			}
			// A record left from another posture does not outlive a
			// restore, or it would refuse the next boot for good.
			r.record()
			if err := r.restore(); err != nil || r.recorded() {
				t.Errorf("restore = %v, recorded %v; want the record dropped", err, r.recorded())
			}
		})
	}
}

func TestCutReadsTheNetworkFromTheMacOSCommandLine(t *testing.T) {
	r := newCutRig(t)
	r.h.linux = false
	shared, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		argv []string
		want cutPosture
	}{
		"own gateway":    {[]string{"hvi", "boot", "--kernel", "I", "--net-gateway", qemuGatewaySocket(r.sock)}, cutOwnGateway},
		"shared gateway": {[]string{"hvi", "boot", "--kernel", "I", "--net-gateway", qemuGatewaySocket(shared)}, cutSharedGateway},
		"hvi built in":   {[]string{"hvi", "boot", "--kernel", "I", "--net"}, cutForeignNetwork},
		"hvi offline":    {[]string{"hvi", "boot", "--kernel", "I"}, cutOffline},
		"vz":             {[]string{"vz-runner", "--kernel", "I"}, cutForeignNetwork},
		"qemu vmnet":     {[]string{"qemu-system-aarch64", "-kernel", "I", "-netdev", "vmnet-shared,id=net0"}, cutForeignNetwork},
	} {
		fixture, err := json.Marshal(map[string]any{"id": cutName, "cmdLine": c.argv})
		if err != nil {
			t.Fatal(err)
		}
		r.write("inspect", string(fixture))
		at, err := r.h.cutTarget(context.Background(), cutName)
		if err != nil || at.posture != c.want {
			t.Errorf("%s: posture = %v, %v; want %v", name, at.posture, err, c.want)
		}
	}
}

func TestAnOfflineSandboxIsConfirmedCut(t *testing.T) {
	r := newCutRig(t)
	r.instance("running", "none", "")
	if cut, err := r.state(); err != nil || cut {
		t.Errorf("NetworkCut before = %v, %v; want false", cut, err)
	}
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	if !r.recorded() {
		t.Error("no record")
	}
	if cut, err := r.state(); err != nil || !cut {
		t.Errorf("NetworkCut = %v, %v; want true", cut, err)
	}
	if err := r.restore(); err != nil || r.recorded() {
		t.Errorf("restore = %v, recorded %v", err, r.recorded())
	}
}

func TestAStoppedSandboxIsRecordedAndConfirmed(t *testing.T) {
	for name, setup := range map[string]func(*cutRig){
		"stopped instance": func(r *cutRig) { r.instance("stopped", "gateway", r.sock) },
		"no instance":      func(*cutRig) {},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			setup(r)
			if cut, err := r.state(); err != nil || cut {
				t.Errorf("NetworkCut before = %v, %v; want false", cut, err)
			}
			if err := r.cut(); err != nil {
				t.Fatal(err)
			}
			if cut, err := r.state(); !r.recorded() || err != nil || !cut {
				t.Errorf("recorded %v, NetworkCut = %v, %v", r.recorded(), cut, err)
			}
			if err := r.restore(); err != nil || r.recorded() {
				t.Errorf("restore = %v, recorded %v", err, r.recorded())
			}
		})
	}
}

// Negative: hull says "instance not found" of a sandbox it cannot read too, and
// leaves it out of ps. With anything held for the name, that is not a stopped
// sandbox: no cut and no reading is confirmed. A restore is, unless a store
// cannot be read, since no gateway of the sandbox's own holds a cut.
func TestAnInstanceHullDoesNotReportIsNotTakenForStopped(t *testing.T) {
	hold := func(r *cutRig, take func(string) error) {
		r.t.Helper()
		if err := take(cutName); err != nil {
			r.t.Fatal(err)
		}
	}
	address := func(name string) error { _, err := gatewayCIDR(name); return err }
	network := func(name string) error { _, err := sandboxNet(name); return err }
	booted := func(net string) func(string) error {
		return func(name string) error { return RecordBootedNet(name, net) }
	}
	garbage := func(file string) func(*cutRig) {
		return func(r *cutRig) {
			dir, err := gatewayDir()
			if err != nil {
				r.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), []byte("{"), 0o600); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	both := func(setups ...func(*cutRig)) func(*cutRig) {
		return func(r *cutRig) {
			for _, setup := range setups {
				setup(r)
			}
		}
	}
	holding := func(takes ...func(string) error) func(*cutRig) {
		return func(r *cutRig) {
			for _, take := range takes {
				hold(r, take)
			}
		}
	}
	const (
		byBoot   = "A successful boot clears this"
		byRecord = "`brig ls`, `brig rm <ref>` of its session or a successful boot clears this"
	)
	for name, tc := range map[string]struct {
		setup func(*cutRig)
		// held and remedy are what the error of a cut names. Both are empty
		// for a store that cannot be read, and only then is a restore not
		// confirmed.
		held, remedy string
	}{
		// Running on the shared network, with metadata hull cannot read.
		"running on the shared network": {both(func(r *cutRig) {
			sock, err := gatewaySocket()
			if err != nil {
				r.t.Fatal(err)
			}
			listenAt(r.t, sock)
		}, holding(address, booted("shared"))), "an address on the shared network", byBoot},
		"a shared address":     {holding(address), "an address on the shared network", byBoot},
		"a network of its own": {holding(network), "a network of its own", byBoot},
		// The record does not outrank a hold that `brig ls` leaves behind.
		"a network of its own and a boot record": {holding(network, booted("isolated")),
			"a network of its own", byBoot},
		"a boot record":                    {holding(booted("shared")), "the record of its boot", byRecord},
		"shared addresses it cannot read":  {setup: garbage("gateway-ips.json")},
		"isolated networks it cannot read": {setup: garbage("sandbox-nets.json")},
		"boot records it cannot read":      {setup: garbage("networks.json")},
		"a shared address beside isolated networks it cannot read": {
			setup: both(holding(address), garbage("sandbox-nets.json"))},
		"a shared address beside boot records it cannot read": {
			setup: both(holding(address), garbage("networks.json"))},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			tc.setup(r)
			if cut, err := r.state(); err == nil {
				t.Errorf("NetworkCut = %v with no error", cut)
			}
			if err := r.cut(); err == nil || !strings.Contains(err.Error(), "cut not confirmed") {
				t.Errorf("CutNetwork = %v, want not confirmed", err)
			}
			if !r.recorded() {
				t.Error("the record did not stay")
			}
			cut, err := r.state()
			if err == nil {
				t.Errorf("NetworkCut = %v with no error after the cut", cut)
			}
			if tc.held == "" {
				if err := r.restore(); err == nil || !strings.Contains(err.Error(), "restore not confirmed") ||
					!r.recorded() {
					t.Errorf("restore = %v, recorded %v; want not confirmed and recorded", err, r.recorded())
				}
				return
			}
			if err != nil {
				wantHeld(t, err, tc.held, tc.remedy)
			}
			wantHeld(t, r.cut(), tc.held, tc.remedy)
			if err := r.restore(); err != nil || r.recorded() {
				t.Errorf("restore = %v, recorded %v; want confirmed and dropped", err, r.recorded())
			}
		})
	}
}

// wantHeld is an error that names what is held for the sandbox and what clears
// it, and no other remedy.
func wantHeld(t *testing.T, err error, held, remedy string) {
	t.Helper()
	want := "brig still holds " + held + " for it. " + remedy
	if err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Errorf("error = %v, want one ending %q", err, want)
	}
}

// An isolated sandbox is stopped and cut. The next run removes the instance and
// fails before a guest is up, so the record of the earlier boot stays. A cut is
// still not confirmed, and a restore is not held by that record.
func TestAFailedBootDoesNotHoldARestore(t *testing.T) {
	r := newCutRig(t)
	r.instance("stopped", "gateway", r.sock)
	if err := RecordBootedNet(cutName, "isolated"); err != nil {
		t.Fatal(err)
	}
	if err := r.cut(); err != nil {
		t.Fatalf("CutNetwork of a stopped sandbox = %v", err)
	}
	if err := os.Remove(filepath.Join(r.dir, "inspect")); err != nil {
		t.Fatal(err)
	}
	r.write("ps", "NAME STATE\n")
	if err := r.boot("shared"); err == nil || r.ran() != "" {
		t.Fatalf("boot = %v, ran %q; want refused", err, r.ran())
	}

	err := r.cut()
	if err == nil || !strings.Contains(err.Error(), "cut not confirmed") {
		t.Errorf("CutNetwork = %v, want not confirmed", err)
	}
	wantHeld(t, err, "the record of its boot",
		"`brig ls`, `brig rm <ref>` of its session or a successful boot clears this")
	if !r.recorded() {
		t.Error("the record did not stay")
	}
	if err := r.restore(); err != nil {
		t.Errorf("RestoreNetwork = %v", err)
	}
	if r.recorded() {
		t.Error("the record of the cut stayed")
	}
}

// A gateway that does not start gives back the /30 the boot assigned, which
// would otherwise count as something held for the name.
func TestAGatewayThatDoesNotStartGivesBackItsNetwork(t *testing.T) {
	r := newCutRig(t)
	r.write("gateway.sh", "exit 1\n")
	err := r.boot("isolated")
	if err == nil || !strings.Contains(err.Error(), "did not come up") || r.ran() != "" {
		t.Fatalf("boot = %v, ran %q; want a gateway that did not come up", err, r.ran())
	}
	if index, ok := lookupSandboxNet(cutName); ok {
		t.Errorf("network %d is still held", index)
	}
	if err := r.cut(); err != nil {
		t.Errorf("CutNetwork = %v", err)
	}
}

// Negative: an old gateway that could not be stopped may still serve the /30
// held before the boot, so the failed boot keeps it.
func TestAGatewayThatCannotBeStoppedKeepsItsNetwork(t *testing.T) {
	r := newCutRig(t)
	if _, err := sandboxNet(cutName); err != nil {
		t.Fatal(err)
	}
	// Answering, with no record of its process: nothing brig can signal.
	listenAt(r.t, r.sock)
	err := r.boot("isolated")
	if err == nil || !strings.Contains(err.Error(), "could not be stopped") || r.ran() != "" {
		t.Fatalf("boot = %v, ran %q; want a gateway that could not be stopped", err, r.ran())
	}
	if _, ok := lookupSandboxNet(cutName); !ok {
		t.Error("the network of a gateway still up was given back")
	}
}

// Negative: the same when the Remove before the boot gave the /30 back, and the
// boot was assigned one again.
func TestAGatewayThatOutlivedARemoveKeepsTheNetworkOfTheBoot(t *testing.T) {
	r := newCutRig(t)
	listenAt(r.t, r.sock)
	err := r.boot("isolated")
	if err == nil || !strings.Contains(err.Error(), "could not be stopped") || r.ran() != "" {
		t.Fatalf("boot = %v, ran %q; want a gateway that could not be stopped", err, r.ran())
	}
	if _, ok := lookupSandboxNet(cutName); !ok {
		t.Error("the network of a gateway still up was given back")
	}
}

// A gateway that is only slow does not come up later on a /30 given back.
func TestAGatewayThatIsTooSlowDoesNotComeUpLater(t *testing.T) {
	r := newCutRig(t)
	old := gatewayReadyTimeout
	gatewayReadyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { gatewayReadyTimeout = old })
	t.Setenv("BRIG_TEST_CUT_GATEWAY_DELAY", "2s")
	if err := r.boot("isolated"); err == nil || !strings.Contains(err.Error(), "did not come up") {
		t.Fatalf("boot = %v, want a gateway that did not come up", err)
	}
	if index, ok := lookupSandboxNet(cutName); ok {
		t.Errorf("network %d is still held", index)
	}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if gatewayReachable(r.sock) {
			t.Fatal("the gateway came up after the boot had failed")
		}
	}
}

// Negative: a gateway of the sandbox's own says nothing of a guest that may be
// on the shared network.
func TestASharedAddressOutweighsALiveGatewayOfItsOwn(t *testing.T) {
	r := newCutRig(t)
	api := r.gateway(&cutAPI{})
	if _, err := gatewayCIDR(cutName); err != nil {
		t.Fatal(err)
	}
	if err := r.cut(); err == nil || !strings.Contains(err.Error(), "cut not confirmed") {
		t.Errorf("CutNetwork = %v, want not confirmed", err)
	}
	if !r.recorded() || !api.isCut() {
		t.Errorf("recorded %v, cut %v; want both", r.recorded(), api.isCut())
	}
	if cut, err := r.state(); err == nil {
		t.Errorf("NetworkCut = %v with no error", cut)
	}
	// With a gateway of its own up, the address holds a restore too.
	if err := r.restore(); err == nil || !strings.Contains(err.Error(), "restore not confirmed") {
		t.Errorf("RestoreNetwork = %v, want not confirmed", err)
	}
	if !r.recorded() || !api.isCut() {
		t.Errorf("after restore: recorded %v, cut %v; want both", r.recorded(), api.isCut())
	}
}

// With no sign of the name, or only a gateway of its own that confirms the
// cut, a sandbox hull does not report is cut and confirmed.
func TestAnUnreportedSandboxWithNoOtherSignIsConfirmed(t *testing.T) {
	t.Run("nothing held but for another name", func(t *testing.T) {
		r := newCutRig(t)
		const other = "brig-b"
		if _, err := gatewayCIDR(other); err != nil {
			t.Fatal(err)
		}
		if _, err := sandboxNet(other); err != nil {
			t.Fatal(err)
		}
		if err := RecordBootedNet(other, "shared"); err != nil {
			t.Fatal(err)
		}
		if err := r.cut(); err != nil || !r.recorded() {
			t.Errorf("CutNetwork = %v, recorded %v", err, r.recorded())
		}
		if cut, err := r.state(); err != nil || !cut {
			t.Errorf("NetworkCut = %v, %v; want true", cut, err)
		}
	})
	t.Run("a live gateway of its own", func(t *testing.T) {
		r := newCutRig(t)
		api := r.gateway(&cutAPI{})
		if err := RecordBootedNet(cutName, "isolated"); err != nil {
			t.Fatal(err)
		}
		if err := r.cut(); err != nil || !api.isCut() {
			t.Errorf("CutNetwork = %v, cut %v", err, api.isCut())
		}
		if cut, err := r.state(); err != nil || !cut {
			t.Errorf("NetworkCut = %v, %v; want true", cut, err)
		}
	})
}

// Negative: a sandbox that is up with no gateway to ask is never confirmed
// either way. A paused one is up.
func TestARunningSandboxWithNoGatewayIsNotConfirmed(t *testing.T) {
	for _, state := range []string{"running", "paused", "pausing"} {
		t.Run(state, func(t *testing.T) {
			r := newCutRig(t)
			r.instance(state, "gateway", r.sock)
			if err := r.cut(); err == nil || !strings.Contains(err.Error(), "cut not confirmed") {
				t.Errorf("CutNetwork = %v", err)
			}
			if !r.recorded() {
				t.Error("no record")
			}
			if _, err := r.state(); err == nil {
				t.Error("NetworkCut read a gateway that is not there")
			}
			if err := r.restore(); err == nil || !r.recorded() {
				t.Errorf("restore = %v, recorded %v", err, r.recorded())
			}
		})
	}
}

// Negative: a hull that cannot say what the sandbox is on confirms nothing.
// The record is written, and a gateway of the sandbox's own is cut.
func TestAnUnreadablePostureIsNotConfirmed(t *testing.T) {
	r := newCutRig(t)
	api := r.gateway(&cutAPI{})
	r.write("inspect.sh", "echo 'cannot read the store' >&2; exit 1\n")

	if err := r.cut(); err == nil || !strings.Contains(err.Error(), "cut not confirmed") {
		t.Errorf("CutNetwork = %v", err)
	}
	if !r.recorded() || !api.isCut() {
		t.Errorf("recorded %v, cut %v; want both", r.recorded(), api.isCut())
	}
	if _, err := r.state(); err == nil {
		t.Error("NetworkCut answered")
	}
	if err := r.restore(); err == nil || !r.recorded() || !api.isCut() {
		t.Errorf("restore = %v, recorded %v, cut %v", err, r.recorded(), api.isCut())
	}
}

func TestCuttingTwiceOnlyReads(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	api.took()
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	wantCutCalls(t, api, "GET")
}

func TestRestoreDeletesThenReadsThenDropsTheRecord(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	api.took()
	api.seen = func(method string) {
		if !r.recorded() {
			t.Errorf("the record was dropped before the %s was answered", method)
		}
	}
	if err := r.restore(); err != nil {
		t.Fatal(err)
	}
	wantCutCalls(t, api, "DELETE", "GET")
	if r.recorded() || api.isCut() {
		t.Errorf("recorded %v, cut %v; want neither", r.recorded(), api.isCut())
	}
	api.seen = nil
	if cut, err := r.state(); err != nil || cut {
		t.Errorf("NetworkCut = %v, %v; want false", cut, err)
	}
}

func TestARestoreThatIsNotConfirmedKeepsTheRecord(t *testing.T) {
	for name, break_ := range map[string]func(*cutAPI){
		"DELETE fails": func(a *cutAPI) { a.status = map[string]int{http.MethodDelete: 500} },
		"DELETE fails after restoring": func(a *cutAPI) {
			a.status, a.applies = map[string]int{http.MethodDelete: 500}, true
		},
		"GET fails":      func(a *cutAPI) { a.status = map[string]int{http.MethodGet: 500} },
		"still cut":      func(a *cutAPI) { a.inert = true },
		"GET says trash": func(a *cutAPI) { a.body = `{}` },
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			api := r.running()
			if err := r.cut(); err != nil {
				t.Fatal(err)
			}
			api.set(func() { break_(api) })
			if err := r.restore(); err == nil || !strings.Contains(err.Error(), "restore not confirmed") {
				t.Errorf("RestoreNetwork = %v", err)
			}
			if !r.recorded() {
				t.Error("the record was dropped")
			}
		})
	}
}

func TestARecordThatCannotBeDroppedLeavesTheNextBootCut(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	unlinkCutRecord = func(string) error { return errors.New("read-only file system") }
	t.Cleanup(func() { unlinkCutRecord = os.Remove })

	if err := r.restore(); err == nil || !strings.Contains(err.Error(), "restore not confirmed") {
		t.Fatalf("RestoreNetwork = %v", err)
	}
	api.took()
	r.write("ps", "NAME STATE\n")
	if err := r.boot("isolated"); err != nil {
		t.Fatal(err)
	}
	if !api.isCut() {
		t.Error("the next boot is not cut")
	}
}

func TestRestoringWhatIsNotCutChangesNothing(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	if err := r.restore(); err != nil {
		t.Fatal(err)
	}
	wantCutCalls(t, api, "GET")

	// With no record, a gateway that is cut all the same is still restored.
	api.set(func() { api.cut = true })
	if err := r.restore(); err != nil || api.isCut() {
		t.Errorf("restore = %v, cut %v", err, api.isCut())
	}
}

func TestARecordedCutSurvivesStopRemoveAndBoot(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	// What brig does to restart a sandbox, on a hull whose stop and rm
	// succeed. Stop takes the gateway and the cut in its memory with it.
	if err := r.h.Stop(cutName); err != nil {
		t.Fatal(err)
	}
	if err := r.h.Remove(cutName); err != nil {
		t.Fatal(err)
	}
	if !r.recorded() {
		t.Fatal("the record did not survive stop and the removal before a boot")
	}
	_ = os.Remove(gatewayAPISocket(r.sock))
	_ = os.Remove(qemuGatewaySocket(r.sock))
	_ = os.Remove(filepath.Join(r.dir, "inspect"))
	r.write("ps", "NAME STATE\n")
	api.set(func() { api.cut = false })

	if err := r.boot("isolated"); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.calls(), func(line string) bool {
		return strings.HasPrefix(line, "network-gateway ") && strings.HasSuffix(line, " --cut")
	}) {
		t.Errorf("the new gateway was not started cut: %q", r.calls())
	}
	if cut, err := gatewayCutState(context.Background(), r.sock); err != nil || !cut {
		t.Errorf("the new gateway says %v, %v", cut, err)
	}
	if !r.recorded() {
		t.Error("the boot dropped the record")
	}
}

func TestABootWithNoRecordStartsAnOpenGateway(t *testing.T) {
	r := newCutRig(t)
	if err := r.boot("isolated"); err != nil {
		t.Fatal(err)
	}
	for _, line := range r.calls() {
		if strings.Contains(line, "--cut") {
			t.Errorf("a gateway was started cut: %s", line)
		}
	}
	if cut, err := gatewayCutState(context.Background(), r.sock); err != nil || cut {
		t.Errorf("the gateway says %v, %v", cut, err)
	}
}

func TestABootCutsAReusedGatewayBeforeTheGuest(t *testing.T) {
	r := newCutRig(t)
	api := r.gateway(&cutAPI{})
	r.record()
	api.seen = func(method string) {
		if r.ran() != "" {
			t.Errorf("%s reached the gateway after the guest booted", method)
		}
	}
	if err := r.boot("isolated"); err != nil {
		t.Fatal(err)
	}
	// The boot reads the published ports after it.
	wantCutCalls(t, api, "PUT", "GET", "GET /forwards")
	if r.ran() == "" || !api.isCut() {
		t.Errorf("ran %q, cut %v", r.ran(), api.isCut())
	}
}

// Negative: a guest is never booted behind a gateway that did not confirm the
// recorded cut.
func TestABootIsRefusedWhenTheCutIsNotConfirmed(t *testing.T) {
	for name, api := range map[string]*cutAPI{
		"says not cut":          {inert: true},
		"GET fails":             {status: map[string]int{http.MethodGet: 500}},
		"gateway from before":   {missing: true},
		"answers no cut at all": {body: `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			shortCutBound(t, 500*time.Millisecond)
			r := newCutRig(t)
			r.gateway(api)
			r.record()
			err := r.boot("isolated")
			if err == nil || !strings.Contains(err.Error(), "did not confirm the cut") {
				t.Errorf("boot = %v", err)
			}
			if r.ran() != "" {
				t.Errorf("the guest was booted: %s", r.ran())
			}
			if !r.recorded() {
				t.Error("the record was dropped")
			}
		})
	}
}

func TestABootThatCannotCarryARecordedCutIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		report, net, hv, want string
		mac                   bool
	}{
		"hull cannot cut":     {report: cutReportFalse, net: "isolated", want: "Upgrade hull"},
		"cannot cut, offline": {report: cutReportFalse, net: "none", want: "Upgrade hull"},
		"shared posture":      {report: cutReportTrue, net: "shared", want: "shared network"},
		"default posture":     {report: cutReportTrue, want: "shared network"},
		"vz backend":          {report: cutReportTrue, net: "shared", hv: "vz", mac: true, want: "no gateway brig can cut"},
		"macOS shared":        {report: cutReportTrue, net: "shared", hv: "hvi", mac: true, want: "shared network"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			r.h.linux = !c.mac
			r.write("report", c.report)
			r.record()
			spec := linuxBootSpec()
			if c.mac {
				spec = RunSpec{Image: "img", Hypervisor: c.hv}
			}
			spec.Name, spec.Net = cutName, c.net
			err := r.h.Run(spec)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Run = %v, want %q", err, c.want)
			}
			for _, line := range r.calls() {
				if strings.HasPrefix(line, "run ") || strings.HasPrefix(line, "network-gateway ") {
					t.Errorf("hull was asked to %s", line)
				}
			}
		})
	}
}

func TestAnOfflineBootWithARecordedCutBoots(t *testing.T) {
	r := newCutRig(t)
	r.record()
	if err := r.boot("none"); err != nil {
		t.Fatal(err)
	}
	if r.ran() == "" || !r.recorded() {
		t.Errorf("ran %q, recorded %v", r.ran(), r.recorded())
	}
}

func TestAnUnreadableRecordCountsAsCut(t *testing.T) {
	for name, plant := range map[string]func(*cutRig){
		"a directory": (*cutRig).unreadableRecord,
		"other content": func(r *cutRig) {
			r.record()
			if err := os.WriteFile(r.recordPath(), []byte("cu"), 0o600); err != nil {
				r.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			plant(r)
			if cut, err := r.state(); err == nil {
				t.Errorf("NetworkCut = %v with no error", cut)
			}
			if err := r.boot("isolated"); err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(r.calls(), func(line string) bool { return strings.HasSuffix(line, " --cut") }) {
				t.Errorf("the gateway was not started cut: %q", r.calls())
			}
		})
	}
}

// Brig leaves a swap to the gateway, which keeps the cut through it.
func TestAnEgressSwapWhileCutLeavesTheCut(t *testing.T) {
	r := newCutRig(t)
	api := r.running()
	if err := r.cut(); err != nil {
		t.Fatal(err)
	}
	if err := r.h.SwapEgress(cutName, Egress{Default: "allow"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("a swap while cut: %v", err)
	}
	if cut, err := r.state(); err != nil || !cut || !api.isCut() {
		t.Errorf("NetworkCut = %v, %v", cut, err)
	}
}

func TestForgetNetworkCutDropsTheRecordOfARemovedSandbox(t *testing.T) {
	r := newCutRig(t)
	ForgetNetworkCut(cutName)
	if _, err := os.Stat(filepath.Dir(r.recordPath())); !os.IsNotExist(err) {
		t.Errorf("forgetting a sandbox that was never cut wrote something: %v", err)
	}
	r.record()
	ForgetNetworkCut(cutName)
	if r.recorded() {
		t.Error("the record stayed")
	}
}

func TestCutRefusesANameThatIsAPath(t *testing.T) {
	r := newCutRig(t)
	for _, name := range []string{"", "..", "a/b", "../escape"} {
		if err := r.h.CutNetwork(context.Background(), name); err == nil {
			t.Errorf("CutNetwork(%q) succeeded", name)
		}
	}
}

// A caller that has given up is told nothing was confirmed, and not that the
// hull is too old.
func TestACutWithAnEndedContextIsNotConfirmed(t *testing.T) {
	r := newCutRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := r.h.CutNetwork(ctx, cutName)
	var unsupported *UnsupportedError
	if !errors.Is(err, context.Canceled) || errors.As(err, &unsupported) {
		t.Errorf("CutNetwork = %v, want not confirmed", err)
	}
}

// Every step of a call shares one bound.
func TestACutIsBounded(t *testing.T) {
	const bound = 300 * time.Millisecond
	calls := map[string]func(*cutRig) error{
		"cut":     (*cutRig).cut,
		"restore": (*cutRig).restore,
		"read": func(r *cutRig) error {
			_, err := r.state()
			return err
		},
	}
	for name, c := range map[string]struct {
		stall func(*testing.T, *cutRig)
		// kept says the cut was recorded before the stall was met.
		kept bool
	}{
		"hull inspect hangs": {stall: func(_ *testing.T, r *cutRig) {
			r.running()
			r.write("inspect.sh", "exec sleep 30\n")
		}, kept: true},
		"the gateway hangs": {stall: func(t *testing.T, r *cutRig) {
			api := r.running()
			release := make(chan struct{})
			api.hang = release
			t.Cleanup(func() { close(release) })
		}, kept: true},
		"hull ps hangs": {stall: func(_ *testing.T, r *cutRig) {
			r.instance("running", "gateway", r.sock)
			r.write("ps.sh", "exec sleep 30\n")
		}, kept: true},
		"the lock is held": {stall: func(t *testing.T, r *cutRig) {
			r.running()
			unlock, err := lockCut(context.Background(), cutName)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(unlock)
		}},
	} {
		for verb, call := range calls {
			// NetworkCut takes no lock.
			if verb == "read" && name == "the lock is held" {
				continue
			}
			t.Run(verb+", "+name, func(t *testing.T) {
				shortCutBound(t, bound)
				r := newCutRig(t)
				// Asked once and kept, outside the bound under test.
				r.h.supportsNetworkCut()
				c.stall(t, r)
				start := time.Now()
				err := call(r)
				if took := time.Since(start); took > 10*bound {
					t.Errorf("took %s with a bound of %s", took, bound)
				}
				switch {
				case verb == "read":
					if err == nil {
						t.Error("NetworkCut answered")
					}
				case err == nil || !strings.Contains(err.Error(), verb+" not confirmed"):
					t.Errorf("err = %v, want not confirmed", err)
				}
				if verb == "cut" && r.recorded() != c.kept {
					t.Errorf("recorded = %v, want %v", r.recorded(), c.kept)
				}
			})
		}
	}
}

// A cut that lands while a boot is starting the sandbox's gateway. Without the
// lock the cut finds no gateway and no instance, is confirmed, and the guest
// joins a gateway that was started open.
func TestACutDuringABootReachesTheGatewayTheGuestJoins(t *testing.T) {
	r := newCutRig(t)
	// The gateway is slow to open its sockets, which holds the boot between
	// reading the record and having a gateway.
	t.Setenv("BRIG_TEST_CUT_GATEWAY_DELAY", "500ms")

	booted := make(chan error, 1)
	go func() { booted <- r.boot("isolated") }()
	waitFor(t, "the gateway to be started", func() bool {
		return slices.ContainsFunc(r.calls(), func(line string) bool {
			return strings.HasPrefix(line, "network-gateway ")
		})
	})
	cutErr := r.cut()
	if err := <-booted; err != nil {
		t.Fatal(err)
	}
	if cutErr != nil {
		t.Fatalf("CutNetwork during a boot: %v", cutErr)
	}
	if cut, err := gatewayCutState(context.Background(), r.sock); err != nil || !cut {
		t.Errorf("a confirmed cut, and the gateway the guest joined says %v, %v", cut, err)
	}
}

// A boot onto the shared network holds the lock until the instance is there.
// A cut that ran sooner would take the sandbox for a stopped one and confirm.
func TestACutDuringASharedBootIsNotTakenForAStoppedSandbox(t *testing.T) {
	r := newCutRig(t)
	sharedSock, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	listenAt(t, sharedSock)
	started, release := filepath.Join(r.dir, "started"), filepath.Join(r.dir, "release")
	r.write("booted", inspectRecord(cutName, "gateway", sharedSock))
	r.write("run.sh", ": > '"+started+"'\n"+
		"while [ ! -f '"+release+"' ]; do sleep 0.02; done\n"+
		"cp \"$d/booted\" \"$d/inspect\"\n")

	booted := make(chan error, 1)
	go func() { booted <- r.boot("shared") }()
	waitFor(t, "hull run", func() bool { _, err := os.Stat(started); return err == nil })
	cut := make(chan error, 1)
	go func() { cut <- r.cut() }()
	select {
	case err := <-cut:
		t.Errorf("CutNetwork answered %v while the sandbox was booting", err)
		cut <- err
	case <-time.After(300 * time.Millisecond):
	}
	r.write("release", "")
	if err := <-booted; err != nil {
		t.Fatal(err)
	}
	wantUnsupported(t, <-cut, cutSharedNetwork)
	if r.recorded() {
		t.Error("a shared sandbox was recorded as cut")
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestCutGatewayHelperProcess is not a test. It is the gateway a cutRig's hull
// starts: it is cut from the start when its argv carries --cut.
func TestCutGatewayHelperProcess(t *testing.T) {
	if os.Getenv("BRIG_TEST_CUT_GATEWAY") != "1" {
		return
	}
	flag := func(name string) string {
		for i := 0; i+1 < len(os.Args); i++ {
			if os.Args[i] == name {
				return os.Args[i+1]
			}
		}
		return ""
	}
	if d, err := time.ParseDuration(os.Getenv("BRIG_TEST_CUT_GATEWAY_DELAY")); err == nil {
		time.Sleep(d)
	}
	api := flag("--api")
	_ = os.Remove(api)
	l, err := net.Listen("unix", api)
	if err != nil {
		os.Exit(2)
	}
	srv := &http.Server{Handler: &cutAPI{cut: slices.Contains(os.Args, "--cut")}, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	qsock := flag("--qemu-socket")
	_ = os.Remove(qsock)
	q, err := net.Listen("unix", qsock)
	if err != nil {
		os.Exit(2)
	}
	go func() {
		for {
			c, err := q.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	time.Sleep(60 * time.Second)
	os.Exit(0)
}
