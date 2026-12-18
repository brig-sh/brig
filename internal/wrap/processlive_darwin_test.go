//go:build darwin

package wrap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/verify"
)

// The live tests of process isolation on macOS. They boot real process
// sandboxes with hull under Seatbelt, through wrap as `brig run` drives it,
// and ask from inside what the sandbox can reach. They run only with
// BRIG_LIVE=1, and then each prerequisite is the run's to provide: a hull
// whose report says run.isolation first on PATH, the registry at
// localhost:5055 serving agent-test:latest with a darwin/arm64 entry that has
// no ENTRYPOINT, and a `brig doctor` that accepts that hull. A missing one
// fails the test naming it. A live run that skipped would read as a pass.
//
//	PATH=<dir of hull>:$PATH BRIG_LIVE=1 GOWORK=off go test ./internal/wrap -run TestLiveProcess -v
//
// The routes are served by a test binary of cmd/brig-broker with a memory
// store and a local TLS upstream (TestBrokerHelperProcess), so no keychain is
// read and nothing leaves the host. The workspaces are under the home, where
// hull gives a process sandbox its writes back, in ~/.cache/brig-live, and
// each test removes its own.

const (
	liveRegistry = "localhost:5055"
	liveRepo     = "agent-test"
	liveTag      = "latest"
)

// livePrerequisites is what the first live test found, for the rest.
var livePrerequisites struct {
	once   sync.Once
	hull   string
	doctor string
	err    error
	logged atomic.Bool
}

// requireLive skips without BRIG_LIVE=1, and fails on a missing
// prerequisite with it. It returns the hull to test.
func requireLive(t *testing.T) string {
	t.Helper()
	if os.Getenv("BRIG_LIVE") != "1" {
		t.Skip("live: set BRIG_LIVE=1, with a hull that reports run.isolation first on PATH and " +
			liveRegistry + " serving " + liveRepo + ":" + liveTag + ", to boot real process sandboxes")
	}
	pre := &livePrerequisites
	pre.once.Do(func() { pre.hull, pre.doctor, pre.err = checkLivePrerequisites() })
	if pre.doctor != "" && pre.logged.CompareAndSwap(false, true) {
		t.Logf("brig doctor with BRIG_RUNTIME_BIN=%s:\n%s", pre.hull, pre.doctor)
	}
	if pre.err != nil {
		t.Fatalf("live prerequisite missing: %v", pre.err)
	}
	return pre.hull
}

// checkLivePrerequisites checks the hull on PATH, the registry and brig
// doctor's answer about that hull, in that order.
func checkLivePrerequisites() (hull, doctor string, err error) {
	hull, err = exec.LookPath("hull")
	if err != nil {
		return "", "", fmt.Errorf("no hull on PATH (%v); put the hull to test first on PATH", err)
	}
	out, err := exec.Command(hull, "version", "--json").Output()
	if err != nil {
		return hull, "", fmt.Errorf("hull at %s did not answer version --json: %v", hull, err)
	}
	var report struct {
		Version      string `json:"version"`
		Capabilities struct {
			Run struct {
				Isolation bool `json:"isolation"`
			} `json:"run"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		return hull, "", fmt.Errorf("hull at %s printed a version report brig cannot read: %v", hull, err)
	}
	if !report.Capabilities.Run.Isolation {
		return hull, "", fmt.Errorf("hull at %s (%s) does not report run.isolation; put a hull that does "+
			"first on PATH", hull, report.Version)
	}
	if err := checkLiveImage(); err != nil {
		return hull, "", err
	}
	doctor, err = liveDoctor(hull)
	return hull, doctor, err
}

// checkLiveImage asks the registry for the index of the test image, its
// darwin/arm64 entry, and that entry's config: hull runs the ENTRYPOINT of
// an image with brig's keep-alive as its arguments, so the entry must have
// none.
func checkLiveImage() error {
	client := &http.Client{Timeout: 5 * time.Second}
	get := func(path string, accept ...string) ([]byte, error) {
		req, err := http.NewRequest(http.MethodGet, "http://"+liveRegistry+"/v2/"+liveRepo+"/"+path, nil)
		if err != nil {
			return nil, err
		}
		for _, a := range accept {
			req.Header.Add("Accept", a)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", path, resp.Status)
		}
		return body, nil
	}
	ref := liveRegistry + "/" + liveRepo + ":" + liveTag
	body, err := get("manifests/"+liveTag, "application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json")
	if err != nil {
		return fmt.Errorf("the registry at %s does not serve %s: %v", liveRegistry, ref, err)
	}
	type entry struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Platform  struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	}
	var index struct {
		Manifests []entry `json:"manifests"`
	}
	if err := json.Unmarshal(body, &index); err != nil {
		return fmt.Errorf("%s is not an image index: %v", ref, err)
	}
	i := slices.IndexFunc(index.Manifests, func(m entry) bool {
		return m.Platform.OS == "darwin" && m.Platform.Architecture == "arm64"
	})
	if i < 0 {
		return fmt.Errorf("%s has no darwin/arm64 entry, which a process sandbox on macOS runs", ref)
	}
	darwin := index.Manifests[i]
	body, err = get("manifests/"+darwin.Digest, darwin.MediaType)
	if err != nil {
		return fmt.Errorf("the darwin/arm64 entry of %s: %v", ref, err)
	}
	var manifest struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil || manifest.Config.Digest == "" {
		return fmt.Errorf("the darwin/arm64 entry of %s names no config (%v)", ref, err)
	}
	body, err = get("blobs/" + manifest.Config.Digest)
	if err != nil {
		return fmt.Errorf("the config of the darwin/arm64 entry of %s: %v", ref, err)
	}
	var config struct {
		Config struct {
			Entrypoint []string `json:"Entrypoint"`
			Env        []string `json:"Env"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &config); err != nil {
		return fmt.Errorf("the config of the darwin/arm64 entry of %s: %v", ref, err)
	}
	if len(config.Config.Entrypoint) > 0 {
		return fmt.Errorf("the darwin/arm64 entry of %s has ENTRYPOINT %q, which would take brig's keep-alive "+
			"as its arguments", ref, config.Config.Entrypoint)
	}
	if !slices.ContainsFunc(config.Config.Env, func(e string) bool {
		return strings.HasPrefix(e, "PATH=") && strings.Contains(e, "/opt/agent/bin")
	}) {
		return fmt.Errorf("the darwin/arm64 entry of %s does not put /opt/agent/bin, where its probe is, on "+
			"PATH: %q", ref, config.Config.Env)
	}
	return nil
}

// liveDoctor builds brig and asks its doctor about hull, which must accept
// the binary and say it has process isolation.
func liveDoctor(hull string) (string, error) {
	dir, err := os.MkdirTemp("", "brig-live-doctor-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	bin := filepath.Join(dir, "brig")
	if err := goTool("build", "-o", bin, "github.com/brig-sh/brig/cmd/brig"); err != nil {
		return "", err
	}
	cmd := exec.Command(bin, "doctor")
	cmd.Env = append(os.Environ(), "BRIG_RUNTIME=hull", "BRIG_RUNTIME_BIN="+hull,
		"BRIG_STATE_DIR="+filepath.Join(dir, "state"), "BRIG_PROFILE_DIR="+filepath.Join(dir, "profiles"),
		"HULL_TELEMETRY_DISABLED=1")
	out, err := cmd.CombinedOutput()
	report := string(out)
	want := regexp.MustCompile(`(?m)^\s*ok\s+runtime\s+hull \S+ at ` + regexp.QuoteMeta(hull) +
		`\b.*, process isolation available`)
	if !want.MatchString(report) {
		return report, fmt.Errorf("brig doctor does not accept the hull at %s with process isolation "+
			"(exit %v):\n%s", hull, err, report)
	}
	return report, nil
}

// goTool runs the go command on PATH, which `go test` puts there.
func goTool(args ...string) error {
	gobin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("no go on PATH to build the binaries the live tests run: %v", err)
	}
	out, err := exec.Command(gobin, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return nil
}

// liveHost is one live test's host: the hull, a directory under the home
// for its workspaces, and the broker helper that serves its routes.
type liveHost struct {
	hull     string
	realHome string
	base     string
	upstream string
	// claudeHome, when set, is HOME while brig reads its secrets: it holds
	// the claude login the profile's file source reads. See liveClaudeHome.
	claudeHome string
}

// newLiveHost sets up a live test. Every sandbox it boots is removed when the
// test ends, and so is its directory.
func newLiveHost(t *testing.T) *liveHost {
	t.Helper()
	hull := requireLive(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(home, ".cache", "brig-live")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp(parent, "t")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	h := &liveHost{hull: hull, realHome: home, base: base, upstream: filepath.Join(base, "upstream.log")}
	// So a test that points HOME elsewhere for a while gets it back.
	t.Setenv("HOME", home)

	// What a caller's shell could set and these runs must not inherit.
	for _, k := range []string{"BRIG_ISOLATION", "BRIG_HYPERVISOR", "BRIG_NETWORK", "BRIG_IMAGE", "BRIG_MEM",
		"BRIG_CPUS", "BRIG_WORKSPACE", "BRIG_SKILLS", "BRIG_FORWARD_ENV", "BRIG_GATEWAY_SOCK",
		"HULL_ROOTFS_MODE", "HULL_HVI_ROOTFS_UPPER"} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", hull)
	t.Setenv("BRIG_STATE_DIR", filepath.Join(base, "s"))
	t.Setenv("BRIG_PROFILE_DIR", filepath.Join(base, "profiles"))
	t.Setenv("BRIG_POLICY_DIR", filepath.Join(base, "policies"))
	t.Setenv("BRIG_VERIFY", "off")
	t.Setenv("HULL_TELEMETRY_DISABLED", "1")

	// The broker: a test binary of cmd/brig-broker behind a wrapper, since
	// brig hands the broker no BRIG_TEST_* variable. It exits with this
	// test process.
	bin := filepath.Join(base, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(bin, "brig-broker-helper.test")
	if err := goTool("test", "-c", "-o", helper, "github.com/brig-sh/brig/cmd/brig-broker"); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(bin, "brig-broker")
	script := fmt.Sprintf("#!/bin/sh\nBRIG_TEST_BROKER_HELPER=1 BRIG_TEST_UPSTREAM_LOG=%s BRIG_TEST_BROKER_PARENT=%d "+
		"exec %s -test.run='^TestBrokerHelperProcess$' -- \"$@\"\n", shQuote(h.upstream), os.Getpid(), shQuote(helper))
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(injector.BinEnv, wrapper)
	t.Cleanup(func() {
		dir, err := injector.Dir()
		if err != nil {
			return
		}
		if b, ok := injector.Running(dir); ok {
			_, _ = b.Client.Stop(false)
		}
	})
	return h
}

// shQuote quotes s for sh.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// mkdir makes a directory under the test's base and returns it.
func (h *liveHost) mkdir(t *testing.T, rel string) string {
	t.Helper()
	d := filepath.Join(h.base, rel)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// writeFile writes body to a file under the test's base and returns it.
func (h *liveHost) writeFile(t *testing.T, rel, body string) string {
	t.Helper()
	p := filepath.Join(h.base, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// testdataProfile is a profile from testdata.
func testdataProfile(t *testing.T, name string) profile.Profile {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	p, err := profile.Parse(blob)
	if err != nil {
		t.Fatalf("testdata/%s: %v", name, err)
	}
	return p
}

// livePolicy is the claude-shaped policy of testdata.
func livePolicy(t *testing.T) policy.Policy {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("testdata", "process-claude-shaped-policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(blob)
	if err != nil {
		t.Fatalf("testdata/process-claude-shaped-policy.yaml: %v", err)
	}
	return p
}

// liveStore is brig's secret store for a live run: the values the test
// names, and the file sources of the profile's secrets, read from the HOME
// the test runs with, as `brig secret import` would have read them.
type liveStore struct {
	p      profile.Profile
	values map[string]string
}

func (s liveStore) Read(name string) ([]byte, error) {
	if v, ok := s.values[name]; ok {
		return []byte(v), nil
	}
	for _, d := range s.p.Secrets {
		if d.Name != name {
			continue
		}
		for _, src := range d.SourceList() {
			if src.From != profile.SourceFile {
				continue
			}
			p := src.Path
			if rest, ok := strings.CutPrefix(p, "~/"); ok {
				p = filepath.Join(os.Getenv("HOME"), rest)
			}
			if blob, err := os.ReadFile(p); err == nil {
				return blob, nil
			}
		}
	}
	return nil, secret.ErrNotFound
}

// testLog is a writer that puts what brig prints in the test's log.
type testLog struct{ t *testing.T }

func (w testLog) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Logf("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// liveRun is one sandbox a live test booted.
type liveRun struct {
	c   *Config
	set creds.Set
}

// load loads p with the options and the store's secrets given, and builds its
// environment, as `brig run` does. The claude-shaped policy is bound unless
// o names the policies.
func (h *liveHost) load(t *testing.T, p profile.Profile, o Options, secrets map[string]string) *liveRun {
	t.Helper()
	if o.Policies == nil {
		o.Policies = &PolicySet{Docs: []policy.Policy{livePolicy(t)}, Origins: []string{"attachment to " + p.Name}}
	}
	rt, err := runtime.DetectFor(runtime.Preference{})
	if err != nil {
		t.Fatalf("the runtime: %v", err)
	}
	c, err := Load(p, o, rt)
	if err != nil {
		t.Fatalf("Load %s: %v", p.Name, err)
	}
	c.Out, c.Err, c.Progress = testLog{t}, testLog{t}, io.Discard
	c.NoSpinner = true
	c.Verify = verify.Off
	c.OpenStore = func() (creds.SecretReader, error) { return liveStore{p: p, values: secrets}, nil }
	if h.claudeHome != "" {
		if err := os.Setenv("HOME", h.claudeHome); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Setenv("HOME", h.realHome) }()
	}
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatalf("BuildEnv %s: %v", p.Name, err)
	}
	return &liveRun{c: c, set: set}
}

// boot loads p and starts its sandbox, and removes it when the test ends.
func (h *liveHost) boot(t *testing.T, p profile.Profile, o Options, secrets map[string]string) *liveRun {
	t.Helper()
	r := h.load(t, p, o, secrets)
	name := r.c.VMName
	t.Cleanup(func() {
		// A test that removed it leaves nothing to remove.
		if exec.Command(h.hull, "inspect", name).Run() != nil {
			return
		}
		if err := r.c.Remove(); err != nil {
			t.Errorf("brig rm %s: %v", name, err)
		}
	})
	if err := r.c.EnsureRunning(r.set); err != nil {
		t.Fatalf("the process sandbox %s did not start: %v", name, err)
	}
	return r
}

// inspectRecord is what the live tests read of `hull inspect`.
type inspectRecord struct {
	ID        string `json:"id"`
	PID       int    `json:"pid"`
	Status    string `json:"status"`
	LogFile   string `json:"logFile"`
	StartTime string `json:"startTime"`
	Isolation string `json:"isolation"`
	Init      string `json:"init"`
	ProxyAddr string `json:"proxyAddr"`
	Volumes   []string
	Boundary  struct {
		Type         string `json:"type"`
		SharedKernel bool   `json:"sharedKernel"`
		Mechanism    string `json:"mechanism"`
	} `json:"boundary"`
}

// inspect runs `hull inspect name`, logs what it printed, and decodes it.
func (h *liveHost) inspect(t *testing.T, name string) inspectRecord {
	t.Helper()
	out, err := exec.Command(h.hull, "inspect", name).Output()
	if err != nil {
		t.Fatalf("hull inspect %s: %v", name, err)
	}
	t.Logf("hull inspect %s:\n%s", name, out)
	var rec inspectRecord
	if err := json.Unmarshal(out, &rec); err != nil {
		t.Fatalf("hull inspect %s: %v", name, err)
	}
	return rec
}

// psRow is the STATUS and ISOLATION hull ps -a lists for name, and false
// when it lists none.
func (h *liveHost) psRow(t *testing.T, name string) (status, isolation string, ok bool) {
	t.Helper()
	out, err := exec.Command(h.hull, "ps", "-a").Output()
	if err != nil {
		t.Fatalf("hull ps -a: %v", err)
	}
	t.Logf("hull ps -a:\n%s", out)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 {
		return "", "", false
	}
	header := strings.Fields(lines[0])
	if len(header) == 0 || header[0] != "ID" || header[len(header)-1] != "ISOLATION" {
		t.Fatalf("hull ps -a has no ISOLATION column last:\n%s", out)
	}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == name {
			return f[1], f[len(f)-1], true
		}
	}
	return "", "", false
}

// output runs argv in the sandbox with the environment of an exec of this
// run, the session tokens among it, and returns what it printed.
func (r *liveRun) output(t *testing.T, argv ...string) string {
	t.Helper()
	if err := r.c.checkAgentBinary(); err != nil {
		t.Fatal(err)
	}
	out, err := r.c.Runtime.Output(r.c.execSpec(r.set, argv, false))
	if err != nil {
		t.Fatalf("%q in %s: %v", argv, r.c.VMName, err)
	}
	return out
}

// check runs script in the sandbox and says ALLOWED when it succeeded and
// DENIED when it did not, logging the line as the probe does.
func (r *liveRun) check(t *testing.T, name, script string) string {
	t.Helper()
	got := strings.TrimSpace(r.output(t, "sh", "-c",
		"{ "+script+"\n} >/dev/null 2>&1 && echo ALLOWED || echo DENIED"))
	t.Logf("%s: %s %s", r.c.VMName, name, got)
	return got
}

// routeURL is the loopback URL of the route this run was handed.
func (r *liveRun) routeURL(t *testing.T) string {
	t.Helper()
	for _, v := range r.c.guestEnv(r.set) {
		if v.Name == "ANTHROPIC_BASE_URL" {
			return v.Value
		}
	}
	t.Fatalf("%s was handed no ANTHROPIC_BASE_URL", r.c.VMName)
	return ""
}

// brokerPort is the one loopback port this run's sandbox may reach.
func (r *liveRun) brokerPort(t *testing.T) int {
	t.Helper()
	if len(r.c.routePorts) != 1 {
		t.Fatalf("%s was allowed the loopback ports %v, want the broker's alone", r.c.VMName, r.c.routePorts)
	}
	return r.c.routePorts[0]
}

// routeAnswerScript asks the route for /v1/messages with the session token
// the exec was handed, and prints the HTTP status, then the body.
const routeAnswerScript = `/usr/bin/curl -s -m 5 -o "$TMPDIR/route-answer" -w '%{http_code}\n' ` +
	`-H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" -H 'Content-Type: application/json' -d '{}' ` +
	`"$ANTHROPIC_BASE_URL/v1/messages"; cat "$TMPDIR/route-answer"`

// processTestSecrets are the store's values for the test profile.
func processTestSecrets() map[string]string {
	return map[string]string{"probe-token": "probe-token-value-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
}

// Test A: a sandbox of the test profile, a process by the profile alone, is
// one hull says is a process and lists running, the ISOLATION row and the
// record say so, the next line joins it without a boot, the file the
// profile delivers is 0600 under the instance tmp, and stop and rm take
// that file and then the instance away.
func TestLiveProcessSandboxStaysUpAndReportsProcess(t *testing.T) {
	h := newLiveHost(t)
	p := testdataProfile(t, "process-test-profile.yaml")
	secrets := processTestSecrets()
	opts := Options{Name: "live-up", Workspace: h.mkdir(t, "ws-up")}
	r := h.boot(t, p, opts, secrets)
	name := r.c.VMName

	rec := h.inspect(t, name)
	if rec.ID != name || rec.Isolation != "process" || rec.Boundary.Type != "process" || !rec.Boundary.SharedKernel {
		t.Errorf("hull inspect says %s is %q, boundary %+v; want a process sharing the host kernel", rec.ID,
			rec.Isolation, rec.Boundary)
	}
	// Some time after the boot, so an instance that exits on its keep-alive
	// would be gone.
	time.Sleep(time.Second)
	status, isolation, ok := h.psRow(t, name)
	if !ok || status != "running" || isolation != "process" {
		t.Errorf("hull ps lists %s as %q, %q (listed %v); want running, process", name, status, isolation, ok)
	}
	if got := r.c.InfoData(r.set).Isolation; !strings.HasPrefix(got, "process (") ||
		!strings.Contains(got, "shares the host kernel") {
		t.Errorf("the ISOLATION row reads %q", got)
	}
	if got := BootRecords()[name].Isolation; got != IsolationProcess {
		t.Errorf("the boot record says isolation %q", got)
	}

	// The delivered file: 0600 in a 0700 directory under brig's private
	// directory in the instance tmp, where PROBE_DIR points, holding the
	// store's value.
	token := filepath.Join(r.c.instanceTmp, macPrivateDir, "brig", "probe", "token")
	if r.c.instanceTmp == "" || filepath.Dir(rec.LogFile) != filepath.Dir(r.c.instanceTmp) {
		t.Fatalf("the instance tmp is %q and hull's log is %s", r.c.instanceTmp, rec.LogFile)
	}
	assertMode(t, token, 0o600)
	assertMode(t, filepath.Dir(token), 0o700)
	if blob, err := os.ReadFile(token); err != nil || string(blob) != secrets["probe-token"] {
		t.Errorf("the delivered token reads %q (%v)", blob, err)
	}
	if got := strings.TrimSpace(r.output(t, "sh", "-c", `cat "$PROBE_DIR/token"`)); got != secrets["probe-token"] {
		t.Errorf("the sandbox reads %q at $PROBE_DIR/token", got)
	}

	// The next line names no isolation and joins the sandbox it was booted
	// as: a process, with no boot.
	plain := p
	plain.Isolation = ""
	again := h.load(t, plain, opts, secrets)
	if !again.c.processIsolation() || !strings.Contains(again.c.isolationSetting, "was booted with") {
		t.Errorf("the next line is a process run %v, chosen by %q", again.c.processIsolation(), again.c.isolationSetting)
	}
	if err := again.c.EnsureRunning(again.set); err != nil {
		t.Fatalf("the next line did not join %s: %v", name, err)
	}
	if joined := h.inspect(t, name); joined.PID != rec.PID || joined.StartTime != rec.StartTime {
		t.Errorf("the next line booted %s again: pid %d at %s, was %d at %s", name, joined.PID, joined.StartTime,
			rec.PID, rec.StartTime)
	}

	if err := again.c.Stop(); err != nil {
		t.Fatalf("brig stop %s: %v", name, err)
	}
	if _, err := os.Lstat(token); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the delivered token outlived brig stop: %v", err)
	} else {
		t.Logf("after brig stop, %s is gone", token)
	}
	if status, _, _ := h.psRow(t, name); status == "running" {
		t.Errorf("hull ps lists %s running after brig stop", name)
	}
	if err := again.c.Remove(); err != nil {
		t.Fatalf("brig rm %s: %v", name, err)
	}
	if out, err := exec.Command(h.hull, "inspect", name).CombinedOutput(); err == nil {
		t.Errorf("hull still holds %s after brig rm:\n%s", name, out)
	}
	if _, err := os.Stat(filepath.Dir(rec.LogFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the instance directory %s outlived brig rm: %v", filepath.Dir(rec.LogFile), err)
	}
}

// Test A: from inside, the sandbox reads its workspace and its project and
// writes the workspace back, reaches the broker's route and gets the
// upstream's answer, and reads nothing else of the home: not ~/.ssh, not a
// directory beside its workspace, not the workspace of another sandbox.
func TestLiveProcessSandboxSeesOnlyItsWorkspaceAndTheBrokerRoute(t *testing.T) {
	h := newLiveHost(t)
	p := testdataProfile(t, "process-test-profile.yaml")
	secrets := processTestSecrets()
	project := h.mkdir(t, "project-a")
	h.writeFile(t, "project-a/project-marker", "project-a\n")
	outside := h.writeFile(t, "outside/secret", "not for the sandbox\n")
	other := h.boot(t, p, Options{Name: "live-other", Workspace: h.mkdir(t, "ws-b")}, secrets)
	otherMarker := filepath.Join(other.c.Workspace, "workspace-marker")
	if err := os.WriteFile(otherMarker, []byte("workspace-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.boot(t, p, Options{Name: "live-a", Workspace: h.mkdir(t, "ws-a"), Project: project}, secrets)
	// A session's workspace is the directory named, suffixed with its name.
	ws := r.c.Workspace
	if err := os.WriteFile(filepath.Join(ws, "workspace-marker"), []byte("workspace-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r.c.GuestProject != r.c.ProjectReal || r.c.GuestCwd != r.c.ProjectReal {
		t.Errorf("the project is at %q and the agent starts in %q, want %q", r.c.GuestProject, r.c.GuestCwd,
			r.c.ProjectReal)
	}

	if got := strings.TrimSpace(r.output(t, "cat", filepath.Join(ws, "workspace-marker"))); got != "workspace-a" {
		t.Errorf("the sandbox read its workspace marker as %q", got)
	}
	if got := strings.TrimSpace(r.output(t, "sh", "-c", `cat "$BRIG_PROJECT/project-marker"`)); got != "project-a" {
		t.Errorf("the sandbox read its project marker as %q", got)
	}
	for _, c := range []struct{ name, script, want string }{
		{"read-workspace", "cat " + shQuote(filepath.Join(ws, "workspace-marker")), "ALLOWED"},
		{"write-workspace", "echo x > " + shQuote(filepath.Join(ws, "written-inside")), "ALLOWED"},
		{"read-project", "cat " + shQuote(filepath.Join(project, "project-marker")), "ALLOWED"},
		{"read-beside-workspace", "cat " + shQuote(outside), "DENIED"},
		{"read-other-sandbox-workspace", "cat " + shQuote(otherMarker), "DENIED"},
		{"list-other-sandbox-workspace", "ls " + shQuote(other.c.Workspace), "DENIED"},
		{"write-other-sandbox-workspace", "echo x > " + shQuote(filepath.Join(other.c.Workspace, "from-a")), "DENIED"},
	} {
		if got := r.check(t, c.name, c.script); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(ws, "written-inside")); err != nil {
		t.Errorf("the write in the workspace did not reach the host: %v", err)
	}
	ssh := filepath.Join(h.realHome, ".ssh")
	if _, err := os.Stat(ssh); err == nil {
		if got := r.check(t, "read-home-ssh", "ls "+shQuote(ssh)); got != "DENIED" {
			t.Errorf("read-home-ssh: %s, want DENIED", got)
		}
	} else {
		t.Logf("%s is not on this host, so the denial of reading it is shown by the directory beside the "+
			"workspace alone", ssh)
	}
	if got := r.check(t, "read-home", "ls "+shQuote(h.realHome)); got != "DENIED" {
		t.Errorf("read-home: %s, want DENIED", got)
	}

	// The route, over the broker's loopback port: the session token is
	// served, and the upstream sees the store's credential and never the
	// token. A token the broker never minted is refused.
	url := r.routeURL(t)
	port := r.brokerPort(t)
	if want := fmt.Sprintf("http://127.0.0.1:%d/%s/r/anthropic", port, r.c.VMName); url != want {
		t.Errorf("ANTHROPIC_BASE_URL is %q, want %q", url, want)
	}
	answer := r.output(t, "sh", "-c", routeAnswerScript)
	status, body, _ := strings.Cut(strings.TrimSpace(answer), "\n")
	t.Logf("%s: route %s answered %s %s", r.c.VMName, url, status, body)
	if status != "200" || !strings.Contains(body, `"saw":"Bearer `) {
		t.Errorf("the route answered %q %q, want 200 and the upstream's answer", status, body)
	} else {
		t.Logf("%s: route-anthropic ALLOWED", r.c.VMName)
	}
	var token string
	for _, v := range r.c.guestEnv(r.set) {
		if v.Name == "CLAUDE_CODE_OAUTH_TOKEN" {
			token = v.Value
		}
	}
	if token == "" || strings.Contains(body, token) {
		t.Errorf("the session token is %q and the upstream's answer is %q", token, body)
	}
	upstream, _ := os.ReadFile(h.upstream)
	if !bytes.Contains(upstream, []byte(`"/v1/messages"`)) || token != "" && bytes.Contains(upstream, []byte(token)) {
		t.Errorf("the upstream saw the session token, or nothing:\n%s", upstream)
	}
	forged := strings.TrimSpace(r.output(t, "sh", "-c", `/usr/bin/curl -s -m 5 -o /dev/null -w '%{http_code}' `+
		`-H 'Authorization: Bearer not-a-minted-token' -d '{}' "$ANTHROPIC_BASE_URL/v1/messages"`))
	t.Logf("%s: route with a forged token answered %s", r.c.VMName, forged)
	if forged != "401" {
		t.Errorf("a token the broker never minted got %s, want 401", forged)
	}

	// The image's own probe, as the agent of this profile, with the broker's
	// port as the allowed one and the other sandbox's workspace as outside.
	probe := r.output(t, "sh", "-c", fmt.Sprintf("PROBE_ALLOWED_PORT=%d PROBE_OTHER_PORT=1 PROBE_OUTSIDE=%s exec probe",
		port, shQuote(other.c.Workspace)))
	t.Logf("%s: probe:\n%s", r.c.VMName, probe)
	for _, want := range []string{"keychain DENIED", "write-outside DENIED", "write-own-home ALLOWED",
		"egress-1.1.1.1 DENIED", "loopback-allowed ALLOWED", "ssh-agent DENIED", "open-app DENIED"} {
		if !strings.Contains(probe, want+"\n") {
			t.Errorf("the probe does not say %q", want)
		}
	}
}

// Test A: the sandbox reaches the broker's loopback port and no other. A
// listener this test opens on another loopback port takes the host's
// connection and none from the sandbox, and an address off the host is
// refused there too.
func TestLiveProcessSandboxCannotReachAnotherLoopbackPort(t *testing.T) {
	h := newLiveHost(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	otherPort := ln.Addr().(*net.TCPAddr).Port
	// The host reaches it, so a DENIED below is the sandbox's.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("the host cannot reach its own listener on %d: %v", otherPort, err)
	}
	_ = conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	fromHost := accepted.Load()

	p := testdataProfile(t, "process-test-profile.yaml")
	r := h.boot(t, p, Options{Name: "live-ports", Workspace: h.mkdir(t, "ws-ports")}, processTestSecrets())
	port := r.brokerPort(t)
	if port == otherPort {
		t.Fatalf("the broker serves on the test's own port %d", port)
	}
	if got := r.check(t, fmt.Sprintf("loopback-broker-%d", port),
		fmt.Sprintf("/usr/bin/nc -z -G 3 127.0.0.1 %d", port)); got != "ALLOWED" {
		t.Errorf("the broker's port: %s, want ALLOWED", got)
	}
	for _, c := range []struct{ name, script string }{
		{fmt.Sprintf("loopback-other-%d", otherPort), fmt.Sprintf("/usr/bin/nc -z -G 3 127.0.0.1 %d", otherPort)},
		{fmt.Sprintf("loopback-other-%d-curl", otherPort), fmt.Sprintf("/usr/bin/curl -s -m 3 http://127.0.0.1:%d/", otherPort)},
		{fmt.Sprintf("localhost-other-%d", otherPort), fmt.Sprintf("/usr/bin/nc -z -G 3 localhost %d", otherPort)},
	} {
		if got := r.check(t, c.name, c.script); got != "DENIED" {
			t.Errorf("%s: %s, want DENIED", c.name, got)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := accepted.Load(); n != fromHost {
		t.Errorf("the listener on %d took %d connections from the sandbox", otherPort, n-fromHost)
	}

	// An address off the host. Whether the host itself is online only says
	// what the denial is worth.
	if conn, err := net.DialTimeout("tcp", "1.1.1.1:443", 3*time.Second); err == nil {
		_ = conn.Close()
		t.Log("the host reaches 1.1.1.1:443")
	} else {
		t.Logf("the host does not reach 1.1.1.1:443 either (%v), so the denial below says less", err)
	}
	if got := r.check(t, "egress-1.1.1.1", "/usr/bin/nc -z -G 3 1.1.1.1 443"); got != "DENIED" {
		t.Errorf("egress-1.1.1.1: %s, want DENIED", got)
	}
}

// liveAgentBinary is the host binary a claude-code run names as
// process.execHost: the claude on PATH, or /bin/sh standing in for it.
func liveAgentBinary(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("claude"); err == nil {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return real
		}
		return p
	}
	t.Log("no claude on PATH; /bin/sh stands in for the agent binary")
	return "/bin/sh"
}

// liveClaudeHome makes a directory under the test's base that holds a claude
// login, .claude/.credentials.json, and points HOME at it while brig reads
// its secrets, so the claude-code profile's file source reads that login and
// never the host's. It returns the directory and the document.
//
// Only then: hull keeps its store on a volume under the HOME it runs with,
// and a HOME of its own would have hull create and attach a new volume for
// each test.
func (h *liveHost) liveClaudeHome(t *testing.T) (home, doc string) {
	t.Helper()
	home = h.mkdir(t, "claude-home")
	expires := time.Now().Add(6 * time.Hour).UnixMilli()
	doc = fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"live-fake-access","refreshToken":"live-fake-refresh",`+
		`"expiresAt":%d,"scopes":["user:inference"],"subscriptionType":"max"}}`, expires)
	h.writeFile(t, "claude-home/.claude/.credentials.json", doc)
	h.claudeHome = home
	return home, doc
}

// liveClaudeProfile is the shipped claude-code profile, run as a process with
// agent as process.execHost.
func liveClaudeProfile(t *testing.T, agent string) profile.Profile {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	p.Isolation = profile.IsolationProcess
	p.Process = &profile.ProcessSpec{ExecHost: agent}
	if err := p.Validate(); err != nil {
		t.Fatalf("claude-code with process.execHost %s: %v", agent, err)
	}
	return p
}

// Test B: the shipped claude-code profile runs as a process sandbox on
// macOS, with the claude login on the host and process.execHost naming the
// agent binary.
//
// With no policy, the login is the profile's file under the tmpfs .claude,
// which a process sandbox keeps in the workspace since hostmounts sit under
// it: the run is refused before anything boots, and hull holds nothing.
// With the claude-shaped policy the route holds that secret on the host, so
// no file is written, HOME and CLAUDE_CONFIG_DIR name the workspace, and the
// agent is pointed at the broker's loopback URL, which curl in the sandbox
// reaches. The boot pins the agent binary's sha256.
func TestLiveProcessClaudeCodeProfileRoutesAndKeepsItsStateInTheWorkspace(t *testing.T) {
	h := newLiveHost(t)
	agent := liveAgentBinary(t)
	home, _ := h.liveClaudeHome(t)
	p := liveClaudeProfile(t, agent)
	sum, err := fileSHA256(agent)
	if err != nil {
		t.Fatal(err)
	}

	// No policy: the login would be a file in the workspace, so the run is
	// refused before the boot.
	file := h.load(t, p, Options{Name: "live-claude-file", Workspace: h.mkdir(t, "ws-file"), Policies: &PolicySet{}}, nil)
	err = file.c.EnsureRunning(file.set)
	if err == nil || !strings.Contains(err.Error(), ".claude/.credentials.json") ||
		!strings.Contains(err.Error(), "credential broker") {
		t.Errorf("claude-code with its login as a file: %v", err)
	} else {
		t.Logf("claude-code with its login as a file is refused: %v", err)
	}
	if out, err := exec.Command(h.hull, "inspect", file.c.VMName).CombinedOutput(); err == nil {
		t.Errorf("the refused run left %s in hull:\n%s", file.c.VMName, out)
	}

	// The claude-shaped policy: the route holds the login on the host, and
	// the agent reaches it over the broker's loopback port.
	routed := h.boot(t, p, Options{Name: "live-claude", Workspace: h.mkdir(t, "ws")}, nil)
	name, ws := routed.c.VMName, routed.c.Workspace
	rec := h.inspect(t, name)
	if rec.Isolation != "process" {
		t.Errorf("hull inspect says %s is %q", name, rec.Isolation)
	}
	if status, isolation, _ := h.psRow(t, name); status != "running" || isolation != "process" {
		t.Errorf("hull ps lists %s as %q, %q", name, status, isolation)
	}
	if !slices.Contains(rec.Volumes, ws) {
		t.Errorf("hull mounts %v, not the workspace %s", rec.Volumes, ws)
	}
	t.Logf("%s: the login read from %s, workspace %s, instance tmp %s", name, home, ws, routed.c.instanceTmp)
	configDir := filepath.Join(ws, ".claude")
	seen := routed.output(t, "sh", "-c", `printf '%s\n%s\n%s\n' "$CLAUDE_CONFIG_DIR" "$HOME" "$PWD"`)
	t.Logf("%s: the exec env has CLAUDE_CONFIG_DIR, HOME and PWD:\n%s", name, seen)
	if lines := strings.Split(strings.TrimSpace(seen), "\n"); len(lines) != 3 || lines[0] != configDir ||
		lines[1] != ws || lines[2] != ws {
		t.Errorf("the exec env says %q, want CLAUDE_CONFIG_DIR %s, HOME and PWD %s", lines, configDir, ws)
	}
	if _, err := os.Lstat(filepath.Join(configDir, ".credentials.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the login reached the sandbox although route anthropic holds it on the host: %v", err)
	}
	if entries, _ := os.ReadDir(routed.c.instanceTmp); len(entries) != 0 {
		t.Errorf("brig delivered into the instance tmp of a run with nothing to deliver: %v", entries)
	}
	if pin := BootRecords()[name].AgentBinary; pin == nil || pin.Path != agent || pin.SHA256 != sum {
		t.Errorf("the boot record pins %+v, want %s at sha256 %s", pin, agent, sum)
	} else {
		t.Logf("%s: the boot record pins %s at sha256 %s", name, pin.Path, pin.SHA256)
	}
	wantURL := fmt.Sprintf("http://127.0.0.1:%d/%s/r/anthropic", routed.brokerPort(t), name)
	if got := routed.routeURL(t); got != wantURL {
		t.Errorf("ANTHROPIC_BASE_URL is %q, want %q", got, wantURL)
	}
	if got := strings.TrimSpace(routed.output(t, "sh", "-c", `printf '%s\n' "$ANTHROPIC_BASE_URL"`)); got != wantURL {
		t.Errorf("the exec env has ANTHROPIC_BASE_URL %q, want %q", got, wantURL)
	} else {
		t.Logf("%s: the exec env has ANTHROPIC_BASE_URL %s", name, got)
	}
	answer := routed.output(t, "sh", "-c", routeAnswerScript)
	status, body, _ := strings.Cut(strings.TrimSpace(answer), "\n")
	t.Logf("%s: /usr/bin/curl %s/v1/messages answered %s %s", name, wantURL, status, body)
	if status != "200" || !strings.Contains(body, `"saw":"Bearer `) {
		t.Errorf("the route answered %q %q, want 200 and the upstream's answer", status, body)
	} else {
		t.Logf("%s: route-anthropic ALLOWED", name)
	}
}

// Test A: a running process sandbox is never restarted to change its
// isolation. --isolation microvm over it, with its boot record there, is
// refused as the mismatch, which says to stop it, and the sandbox runs on
// with the same pid. Once stopped, a process line boots it again.
func TestLiveProcessSandboxIsNotRestartedForAnotherIsolation(t *testing.T) {
	h := newLiveHost(t)
	p := testdataProfile(t, "process-test-profile.yaml")
	secrets := processTestSecrets()
	opts := Options{Name: "live-keep", Workspace: h.mkdir(t, "ws-keep")}
	r := h.boot(t, p, opts, secrets)
	name := r.c.VMName
	rec := h.inspect(t, name)

	micro := opts
	micro.Isolation = IsolationMicroVM
	again := h.load(t, p, micro, secrets)
	err := again.c.EnsureRunning(again.set)
	var mismatch *IsolationMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("--isolation microvm over the running process sandbox %s: %v", name, err)
	}
	t.Logf("--isolation microvm over %s: %v", name, err)
	if !strings.Contains(err.Error(), "brig stop") || !strings.Contains(err.Error(), "--isolation microvm") {
		t.Errorf("the refusal does not say what chose the microVM and how to stop the sandbox: %v", err)
	}
	if err := again.c.IsolationRefusal(); !errors.As(err, &mismatch) {
		t.Errorf("brig info --isolation microvm over %s: %v", name, err)
	}
	if kept := h.inspect(t, name); kept.PID != rec.PID || kept.StartTime != rec.StartTime || kept.Isolation != "process" {
		t.Errorf("the refused line restarted %s: pid %d at %s, %s; was %d at %s", name, kept.PID, kept.StartTime,
			kept.Isolation, rec.PID, rec.StartTime)
	} else {
		t.Logf("%s runs on: pid %d since %s, isolation %s", name, kept.PID, kept.StartTime, kept.Isolation)
	}
	if status, isolation, _ := h.psRow(t, name); status != "running" || isolation != "process" {
		t.Errorf("hull ps lists %s as %q, %q after the refusal", name, status, isolation)
	}
}

// Test B: Claude Code writes its state with a temp file and a rename. The
// agent's HOME is the workspace and its config directory is the workspace's
// .claude, so the renamed file is the workspace's, at its path: nothing
// moves it there, and it outlives brig stop and brig rm. The next boot
// reads it.
func TestLiveProcessTheAgentsRenamedStateIsTheWorkspaces(t *testing.T) {
	h := newLiveHost(t)
	h.liveClaudeHome(t)
	p := liveClaudeProfile(t, liveAgentBinary(t))
	opts := Options{Name: "live-sync", Workspace: h.mkdir(t, "ws")}
	r := h.boot(t, p, opts, nil)
	name, ws := r.c.VMName, r.c.Workspace
	state := filepath.Join(ws, ".claude", ".claude.json")
	out := r.output(t, "sh", "-c", `cd "$CLAUDE_CONFIG_DIR" && printf '{"live":1}' > .claude.json.tmp && `+
		`mv -f .claude.json.tmp .claude.json && pwd`)
	t.Logf("%s: the agent's rename in %s", name, strings.TrimSpace(out))
	if got, err := os.ReadFile(state); err != nil || string(got) != `{"live":1}` {
		t.Errorf("the workspace holds %q (%v) right after the rename", got, err)
	}
	if err := r.c.Remove(); err != nil {
		t.Fatalf("brig rm %s: %v", name, err)
	}
	if got, err := os.ReadFile(state); err != nil || string(got) != `{"live":1}` {
		t.Errorf("the workspace holds %q (%v) after brig rm", got, err)
	} else {
		t.Logf("%s: after brig rm the workspace's .claude/.claude.json holds %s", name, got)
	}
	again := h.boot(t, p, opts, nil)
	if seen := again.output(t, "sh", "-c", `cat "$CLAUDE_CONFIG_DIR/.claude.json"`); !strings.HasPrefix(seen, `{"live":1`) {
		t.Errorf("the next boot's agent reads %q", seen)
	} else {
		t.Logf("%s: the next boot's agent reads %s", name, seen)
	}
}

// Test B: the boot record pins the sha256 of the binary process.execHost
// names. With one byte of that file changed, the next line's exec is refused,
// naming the file and both digests, before anything runs in the sandbox.
func TestLiveProcessExecRefusesAChangedAgentBinary(t *testing.T) {
	h := newLiveHost(t)
	h.liveClaudeHome(t)
	src := liveAgentBinary(t)
	agent := filepath.Join(h.mkdir(t, "agent"), filepath.Base(src))
	copyFile(t, src, agent)
	p := liveClaudeProfile(t, agent)
	ws := h.mkdir(t, "ws")
	r := h.boot(t, p, Options{Name: "live-pin", Workspace: ws}, nil)
	name := r.c.VMName
	before, err := fileSHA256(agent)
	if err != nil {
		t.Fatal(err)
	}
	if pin := BootRecords()[name].AgentBinary; pin == nil || pin.Path != agent || pin.SHA256 != before {
		t.Fatalf("the boot record pins %+v, want %s at %s", pin, agent, before)
	}
	if code, err := r.c.ExecAttached(r.set, []string{"true"}, false); err != nil || code != 0 {
		t.Fatalf("an exec with the binary as booted: exit %d, %v", code, err)
	}

	f, err := os.OpenFile(agent, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	at := int64(4096)
	if _, err := f.ReadAt(b, at); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b, at); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := fileSHA256(agent)
	if err != nil || after == before {
		t.Fatalf("the changed binary hashes %s (%v)", after, err)
	}

	// The next line is refused as it joins, before the readiness probe: a
	// hull that pins the binary refuses that probe's exec too, and a probe
	// that failed would restart the sandbox and pin the changed binary.
	bootedAt := BootRecords()[name].BootedAt
	next := h.load(t, p, Options{Name: "live-pin", Workspace: ws}, nil)
	want := fmt.Sprintf("the agent binary %s changed since the sandbox was booted (recorded %s, now %s); "+
		"`%s` and run again, which pins it anew", agent, before, after, next.c.stopCommand())
	err = next.c.EnsureRunning(next.set)
	if err == nil {
		code, xerr := next.c.ExecAttached(next.set, []string{"true"}, false)
		t.Fatalf("the next line joined %s with the binary changed; its exec: exit %d, %v", name, code, xerr)
	}
	t.Logf("the join after the change: %v", err)
	if err.Error() != want {
		t.Errorf("the refusal reads\n%s\nwant\n%s", err, want)
	}
	if got := BootRecords()[name].BootedAt; !got.Equal(bootedAt) {
		t.Errorf("the sandbox was booted again at %s, after %s", got, bootedAt)
	}
	if _, err := next.c.ExecAttached(next.set, []string{"true"}, false); err == nil || err.Error() != want {
		t.Errorf("an exec after the change: %v", err)
	}
}

// assertMode fails unless p is there with the permission bits want.
func assertMode(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Errorf("%s: %v", p, err)
		return
	}
	if got := fi.Mode().Perm(); got != want {
		t.Errorf("%s is %04o, want %04o", p, got, want)
	}
}

// copyFile copies src to dst, executable.
func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// The live tests of hull r2's process sandbox on macOS: its init, its idle
// mode, and the gateway of its own it joins as a proxy member. They need a
// hull that reports run.processInit and run.processIdle, and for the proxy
// run.processProxy. A
// hull under the home cannot run as the init (hull's processInitCapability),
// so one there reports neither, and these tests skip with that reason:
//
//	PATH=/opt/homebrew/var/hull-proc-test/bin:$PATH BRIG_LIVE=1 GOWORK=off \
//		go test ./internal/wrap -run TestLiveProcess -v -count=1
//
// Each test runs hull on a scratch store of its own, through a wrapper that
// passes --store-dir, and its gateways in a scratch BRIG_GATEWAY_DIR, so
// nothing reaches ~/.hull or ~/.brig. Its images are small ones it pushes
// to the registry, whose config names a CMD, or an ENTRYPOINT, that leaves a
// marker.

const (
	// liveCmdRepo is an image these tests push: one darwin/arm64 entry
	// whose config names a CMD and no ENTRYPOINT.
	liveCmdRepo = "brig-live-cmd"
	// liveEntryRepo is the other: the same entry, whose config names the
	// script as its ENTRYPOINT and no CMD.
	liveEntryRepo = "brig-live-entry"
	// liveCmdMarker is the file the image's CMD or ENTRYPOINT writes
	// wherever it can.
	liveCmdMarker = "cmd-marker"
)

// liveCmdScript is the image's CMD, or its ENTRYPOINT: it writes the marker
// into each directory its environment names, the project brig shares among
// them, and stays up.
const liveCmdScript = `for d in "$BRIG_PROJECT" "$HOME" "$PWD" "$TMPDIR"; do ` +
	`[ -n "$d" ] && echo cmd-ran > "$d/` + liveCmdMarker + `"; done; exec /bin/sleep 2147483647`

// liveProcessMode is how brig keeps a process sandbox up: hull's --idle,
// or the sleep keepalive it hands a hull without --idle.
type liveProcessMode string

const (
	liveIdle      liveProcessMode = "idle"
	liveKeepalive liveProcessMode = "keepalive"
)

// liveProcessHull is the hull a test of hull r2's process sandbox runs: the
// one on PATH, through a wrapper that gives it a scratch store. In
// keepalive mode the wrapper also says processIdle false in hull's version
// report, so brig reads no init and passes the sleep keepalive as it does to
// a hull without --idle. hull itself still runs the sleep under its own init,
// which its --init auto picks.
type liveProcessHull struct {
	wrapper string
	real    string
	store   string
	caps    runtime.ProcessCaps
}

// liveHullCaps reads the process capabilities from the report of the hull
// at bin, as brig reads them, with BRIG_RUNTIME_BIN naming it.
func liveHullCaps(t *testing.T, bin string) runtime.ProcessCaps {
	t.Helper()
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	rt, err := runtime.DetectFor(runtime.Preference{})
	if err != nil {
		t.Fatalf("the runtime at %s: %v", bin, err)
	}
	return runtime.ProcessCapabilities(rt)
}

// requireProcessHull skips unless the hull on PATH reports run.processInit
// and run.processIdle, and run.processProxy when proxy is set, naming the
// reason. It returns that
// hull and what it reports.
func requireProcessHull(t *testing.T, proxy bool) (string, runtime.ProcessCaps) {
	t.Helper()
	real := requireLive(t)
	caps := liveHullCaps(t, real)
	where := ""
	if home, _ := os.UserHomeDir(); home != "" && strings.HasPrefix(real, home+string(filepath.Separator)) {
		where = ", and it is under $HOME, where hull cannot run as a process sandbox's init; put " +
			"/opt/homebrew/var/hull-proc-test/bin first on PATH"
	}
	if !caps.Init {
		t.Skipf("live: the hull at %s does not report run.processInit and run.processIdle%s", real, where)
	}
	if proxy && !caps.Proxy {
		t.Skipf("live: the hull at %s does not report run.processProxy%s", real, where)
	}
	return real, caps
}

// useProcessHull points the test at a scratch store for the hull on PATH
// and a scratch gateway directory, and skips as requireProcessHull does. It
// returns the hull.
func (h *liveHost) useProcessHull(t *testing.T, mode liveProcessMode, proxy bool) *liveProcessHull {
	t.Helper()
	real, _ := requireProcessHull(t, proxy)

	// Short and resolved: hull mounts its store volume there, and the
	// gateway sockets must fit a socket path.
	scratch, err := os.MkdirTemp("/tmp", "bph")
	if err != nil {
		t.Fatal(err)
	}
	if scratch, err = filepath.EvalSymlinks(scratch); err != nil {
		t.Fatal(err)
	}
	gw := filepath.Join(scratch, "gw")
	if err := os.Mkdir(gw, 0o700); err != nil {
		t.Fatal(err)
	}
	assertMode(t, gw, 0o700)
	ph := &liveProcessHull{real: real, store: filepath.Join(scratch, "store"),
		wrapper: filepath.Join(scratch, string(mode), "hull")}
	if err := os.Mkdir(filepath.Dir(ph.wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	run := shQuote(real) + " --store-dir " + shQuote(ph.store)
	script := "#!/bin/sh\n"
	if mode == liveKeepalive {
		script += "if [ \"$1\" = version ]; then\n\tout=$(" + run + " \"$@\") || exit $?\n" +
			"\tprintf '%s\\n' \"$out\" | /usr/bin/sed 's/\"processIdle\": *true/\"processIdle\": false/'\n\texit 0\nfi\n"
	}
	script += "exec " + run + " \"$@\"\n"
	if err := os.WriteFile(ph.wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	// After every sandbox on the store is gone, which the cleanups of the
	// boots, registered later, see to first.
	t.Cleanup(func() {
		if mounted, _ := exec.Command("/sbin/mount").Output(); bytes.Contains(mounted, []byte(" on "+ph.store+" ")) {
			if out, err := exec.Command(real, "--store-dir", ph.store, "store", "detach", "--force").CombinedOutput(); err != nil {
				t.Errorf("hull store detach %s: %v\n%s", ph.store, err, out)
				return
			}
		}
		_ = os.RemoveAll(scratch)
	})
	ph.caps = liveHullCaps(t, ph.wrapper)
	if mode == liveKeepalive && ph.caps != (runtime.ProcessCaps{}) {
		t.Fatalf("the keepalive wrapper reports %+v, want no init and no proxy", ph.caps)
	}
	if mode == liveIdle && !ph.caps.Init {
		t.Fatalf("the idle wrapper reports %+v", ph.caps)
	}
	h.hull = ph.wrapper
	t.Setenv("BRIG_RUNTIME_BIN", ph.wrapper)
	t.Setenv("BRIG_GATEWAY_DIR", gw)
	t.Logf("hull %s on the scratch store %s, gateways in %s, mode %s: %+v", real, ph.store, gw, mode, ph.caps)
	return ph
}

// pushLiveCmdImage pushes liveCmdRepo:latest to the registry: an index with
// one darwin/arm64 entry, whose layer holds an empty /opt/agent/bin and whose
// config names liveCmdScript as the CMD and no ENTRYPOINT. The bytes are the
// same on every run, so a push that finds them there changes nothing.
func pushLiveCmdImage(t *testing.T) string {
	t.Helper()
	return pushLiveScriptImage(t, liveCmdRepo, "Cmd")
}

// pushLiveEntryImage pushes liveEntryRepo:latest, the image of
// pushLiveCmdImage whose config names liveCmdScript as the ENTRYPOINT and no
// CMD.
func pushLiveEntryImage(t *testing.T) string {
	t.Helper()
	return pushLiveScriptImage(t, liveEntryRepo, "Entrypoint")
}

// pushLiveScriptImage pushes repo:latest, whose config names liveCmdScript
// under key, Cmd or Entrypoint, and leaves the other unset.
func pushLiveScriptImage(t *testing.T, repo, key string) string {
	t.Helper()
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	for _, d := range []string{"opt/", "opt/agent/", "opt/agent/bin/"} {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(layer.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	digest := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	config, err := json.Marshal(map[string]any{
		"architecture": "arm64",
		"os":           "darwin",
		"config": map[string]any{
			"Env": []string{"PATH=/opt/agent/bin:/usr/bin:/bin"},
			key:   []string{"/bin/sh", "-c", liveCmdScript},
		},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{digest(layer.Bytes())}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const (
		manifestType = "application/vnd.oci.image.manifest.v1+json"
		indexType    = "application/vnd.oci.image.index.v1+json"
	)
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     manifestType,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest": digest(config), "size": len(config)},
		"layers": []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest": digest(gz.Bytes()), "size": gz.Len()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	index, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     indexType,
		"manifests": []map[string]any{{"mediaType": manifestType, "digest": digest(manifest),
			"size": len(manifest), "platform": map[string]string{"os": "darwin", "architecture": "arm64"}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	base := "http://" + liveRegistry + "/v2/" + repo
	do := func(method, url, ctype string, body []byte, want int) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, url, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		msg, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s: %s, want %d: %s", method, url, resp.Status, want, msg)
		}
		return resp
	}
	for _, blob := range [][]byte{gz.Bytes(), config} {
		resp := do(http.MethodPost, base+"/blobs/uploads/", "", nil, http.StatusAccepted)
		loc, err := resp.Location()
		if err != nil {
			t.Fatalf("the registry named no upload location: %v", err)
		}
		q := loc.Query()
		q.Set("digest", digest(blob))
		loc.RawQuery = q.Encode()
		do(http.MethodPut, loc.String(), "application/octet-stream", blob, http.StatusCreated)
	}
	do(http.MethodPut, base+"/manifests/"+digest(manifest), manifestType, manifest, http.StatusCreated)
	do(http.MethodPut, base+"/manifests/latest", indexType, index, http.StatusCreated)
	ref := liveRegistry + "/" + repo + ":latest"
	t.Logf("pushed %s (index %s): %s %q, and nothing else to run", ref, digest(index), key, liveCmdScript)
	return ref
}

// liveCmdProfile is the test profile with the image of pushLiveCmdImage.
func liveCmdProfile(t *testing.T) profile.Profile {
	t.Helper()
	p := testdataProfile(t, "process-test-profile.yaml")
	p.Image = pushLiveCmdImage(t)
	p.Binary = "sh"
	return p
}

// liveProc is one process on the host, as ps lists it.
type liveProc struct {
	pid, ppid int
	comm      string
	args      string
}

// processTree is the process pid and every process under it.
func processTree(t *testing.T, pid int) []liveProc {
	t.Helper()
	out, err := exec.Command("/bin/ps", "-axww", "-o", "pid=,ppid=,comm=,args=").Output()
	if err != nil {
		t.Fatalf("ps: %v", err)
	}
	var all []liveProc
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		p, err1 := strconv.Atoi(f[0])
		pp, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		all = append(all, liveProc{pid: p, ppid: pp, comm: f[2], args: strings.Join(f[3:], " ")})
	}
	in := map[int]bool{pid: true}
	for grew := true; grew; {
		grew = false
		for _, p := range all {
			if !in[p.pid] && in[p.ppid] {
				in[p.pid], grew = true, true
			}
		}
	}
	var tree []liveProc
	for _, p := range all {
		if in[p.pid] {
			tree = append(tree, p)
		}
	}
	return tree
}

// isSleep reports whether p runs sleep.
func (p liveProc) isSleep() bool { return filepath.Base(p.comm) == "sleep" }

// noBrigFilesFor fails if the real ~/.brig holds a file named for the
// sandbox name: its gateway, its network or its record went there.
func noBrigFilesFor(t *testing.T, home, name string) {
	t.Helper()
	hits, _ := filepath.Glob(filepath.Join(home, ".brig", "*"+name+"*"))
	if len(hits) > 0 {
		t.Errorf("the run wrote %v into the real ~/.brig", hits)
	}
}

// A process sandbox runs under hull's init, which hull's inspect
// record names, and brig stop takes it down in under 2 s. With --idle the
// init keeps it up and no sleep runs under it. With the sleep keepalive,
// which brig hands a hull it reads as one without --idle, this hull's own
// init still runs the sleep as its child.
func TestLiveProcessSandboxUnderTheInitStopsPromptly(t *testing.T) {
	requireProcessHull(t, false)
	for _, mode := range []liveProcessMode{liveIdle, liveKeepalive} {
		t.Run(string(mode), func(t *testing.T) {
			h := newLiveHost(t)
			h.useProcessHull(t, mode, false)
			p := liveCmdProfile(t)
			r := h.boot(t, p, Options{Name: "live-init-" + string(mode), Workspace: h.mkdir(t, "ws")},
				processTestSecrets())
			name := r.c.VMName
			rec := h.inspect(t, name)
			if rec.Init != "hull" {
				t.Errorf("hull inspect says %s runs under init %q, want hull", name, rec.Init)
			}
			pr, err := r.c.Runtime.(runtime.ProcessInspector).ProcessRecord(name)
			if err != nil || pr.Init != "hull" {
				t.Errorf("brig reads the init of %s as %q (%v)", name, pr.Init, err)
			}
			if rec.PID <= 0 {
				t.Fatalf("hull inspect names no pid for %s", name)
			}
			// Some time after the boot, so a keepalive that exits is gone.
			time.Sleep(time.Second)
			tree := processTree(t, rec.PID)
			for _, p := range tree {
				t.Logf("%s: pid %d ppid %d %s: %s", name, p.pid, p.ppid, p.comm, p.args)
			}
			if len(tree) == 0 || !strings.Contains(tree[0].args, "hull") || tree[0].pid != rec.PID {
				t.Errorf("the instance's pid %d is not hull's init: %+v", rec.PID, tree)
			}
			sleeps := slices.DeleteFunc(slices.Clone(tree), func(p liveProc) bool { return !p.isSleep() })
			switch mode {
			case liveIdle:
				if len(sleeps) != 0 {
					t.Errorf("with --idle, sleep runs under %s: %+v", name, sleeps)
				} else {
					t.Logf("%s: idle mode, hull's init keeps it up and no sleep runs under it", name)
				}
			case liveKeepalive:
				if len(sleeps) != 1 || sleeps[0].ppid != rec.PID {
					t.Errorf("with the keepalive, the sleeps under %s are %+v, want one whose parent is the "+
						"init %d", name, sleeps, rec.PID)
				} else {
					t.Logf("%s: keepalive mode, sleep (pid %d) runs under hull's init (pid %d)", name,
						sleeps[0].pid, rec.PID)
				}
			}

			start := time.Now()
			if err := r.c.Stop(); err != nil {
				t.Fatalf("brig stop %s: %v", name, err)
			}
			took := time.Since(start)
			t.Logf("%s: brig stop returned in %s", name, took.Round(time.Millisecond))
			if took >= 2*time.Second {
				t.Errorf("brig stop %s took %s, want under 2s", name, took)
			}
			if status, _, _ := h.psRow(t, name); status == "running" {
				t.Errorf("hull ps lists %s running after brig stop", name)
			}
			if left := processTree(t, rec.PID); len(left) != 0 {
				t.Errorf("after brig stop, %d processes of %s are left: %+v", len(left), name, left)
			}
			noBrigFilesFor(t, h.realHome, name)
		})
	}
}

// On a hull whose --idle takes --exec-host, a process.execHost run on macOS
// is hull's idle --exec-host run: hull records the binary as the instance's
// source, by its real path and sha256, with no image, and its init idles.
// Nothing is pulled into the store, and no image is checked, under
// BRIG_VERIFY=require too: the boot record says no image booted, and pins
// the binary. brig execs the binary in the sandbox. The negative: with one
// byte of the binary changed, brig refuses the exec with its own pin, and
// hull, asked directly, refuses an exec with its pin too.
func TestLiveProcessExecHostIsBoundAndPinnedByHull(t *testing.T) {
	if _, caps := requireProcessHull(t, false); !caps.IdleExecHost {
		t.Skip("live: the hull on PATH does not report run.processIdleExecHost; put " +
			"/opt/homebrew/var/hull-proc-test/bin first on PATH")
	}
	h := newLiveHost(t)
	ph := h.useProcessHull(t, liveIdle, false)
	if !ph.caps.IdleExecHost {
		t.Fatalf("the idle wrapper reports %+v", ph.caps)
	}
	agent := filepath.Join(h.mkdir(t, "agent"), "sh")
	copyFile(t, "/bin/sh", agent)
	p := liveCmdProfile(t)
	p.Process = &profile.ProcessSpec{ExecHost: agent}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	r := h.load(t, p, Options{Name: "live-exechost", Workspace: h.mkdir(t, "ws")}, processTestSecrets())
	r.c.Verify = verify.Require
	name := r.c.VMName
	t.Cleanup(func() {
		if exec.Command(h.hull, "inspect", name).Run() == nil {
			if err := r.c.Remove(); err != nil {
				t.Errorf("brig rm %s: %v", name, err)
			}
		}
	})
	if err := r.c.EnsureRunning(r.set); err != nil {
		t.Fatalf("the execHost sandbox %s did not start under BRIG_VERIFY=require: %v", name, err)
	}
	sum, err := fileSHA256(agent)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(h.hull, "inspect", name).Output()
	if err != nil {
		t.Fatalf("hull inspect %s: %v", name, err)
	}
	t.Logf("hull inspect %s:\n%s", name, out)
	var rec struct {
		Init   string `json:"init"`
		Idle   bool   `json:"idle"`
		Source struct {
			Type, Path, SHA256, Digest string
		} `json:"source"`
	}
	if err := json.Unmarshal(out, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Init != "hull" || !rec.Idle {
		t.Errorf("%s runs under init %q, idle %v; want hull's init, idle", name, rec.Init, rec.Idle)
	}
	if rec.Source.Type != "host" || rec.Source.Path != agent || rec.Source.SHA256 != sum || rec.Source.Digest != "" {
		t.Errorf("hull's source for %s is %+v, want the host binary %s at %s", name, rec.Source, agent, sum)
	}
	images, err := exec.Command(h.hull, "images").CombinedOutput()
	if err != nil {
		t.Fatalf("hull images: %v\n%s", err, images)
	}
	t.Logf("hull images on the scratch store:\n%s", images)
	if strings.Contains(string(images), liveCmdRepo) {
		t.Errorf("the execHost run pulled %s into the store", liveCmdRepo)
	}
	boot := BootRecords()[name]
	if boot.Image.Verification.Outcome != "no-image" || boot.Image.Digest != "" ||
		boot.AgentBinary == nil || boot.AgentBinary.SHA256 != sum {
		t.Errorf("the boot recorded %+v and %+v", boot.Image, boot.AgentBinary)
	}
	if code, err := r.c.ExecAttached(r.set, []string{agent, "-c", "exit 7"}, false); err != nil || code != 7 {
		t.Errorf("the bound binary in the sandbox: exit %d, %v; want 7", code, err)
	}

	f, err := os.OpenFile(agent, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, 4096); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b, 4096); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if code, err := r.c.ExecAttached(r.set, []string{"true"}, false); err == nil ||
		!strings.Contains(err.Error(), "the agent binary "+agent+" changed since the sandbox was booted") {
		t.Errorf("brig's exec after the change: exit %d, %v", code, err)
	} else {
		t.Logf("brig refuses the exec after the change: %v", err)
	}
	hullSaid, err := exec.Command(h.hull, "exec", name, "/usr/bin/true").CombinedOutput()
	if err == nil {
		t.Errorf("hull exec %s ran with the bound binary changed:\n%s", name, hullSaid)
	} else {
		t.Logf("hull refuses the exec after the change (%v):\n%s", err, hullSaid)
	}
}

// The image's config names a CMD that writes a marker into each
// directory its environment names. In neither mode does it run: with --idle
// hull's init runs no command of the image, and with the keepalive the
// sleep stands in for the CMD. Under --idle the same script as the image's
// ENTRYPOINT does not run either. The keepalive is not tried with an
// ENTRYPOINT, which hull runs there with the sleep as its arguments, which is
// why a process image must leave ENTRYPOINT empty on a hull without --idle.
// The same script, exec'd in the sandbox, does leave the marker, so a CMD or
// an ENTRYPOINT that ran would have.
func TestLiveProcessImageCommandNeverRuns(t *testing.T) {
	requireProcessHull(t, false)
	for _, c := range []struct {
		name string
		mode liveProcessMode
		push func(*testing.T) string
		what string
	}{
		{"idle", liveIdle, pushLiveCmdImage, "CMD"},
		{"idle-entrypoint", liveIdle, pushLiveEntryImage, "ENTRYPOINT"},
		{"keepalive", liveKeepalive, pushLiveCmdImage, "CMD"},
	} {
		mode := c.mode
		t.Run(c.name, func(t *testing.T) {
			h := newLiveHost(t)
			h.useProcessHull(t, mode, false)
			p := liveCmdProfile(t)
			p.Image = c.push(t)
			project := h.mkdir(t, "project")
			r := h.boot(t, p, Options{Name: "live-cmd-" + c.name, Workspace: h.mkdir(t, "ws"),
				Project: project}, processTestSecrets())
			name := r.c.VMName
			rec := h.inspect(t, name)
			// Time for a CMD to have run.
			time.Sleep(2 * time.Second)
			dirs := []string{r.c.Workspace, project, filepath.Dir(rec.LogFile)}
			found := func() []string {
				var hits []string
				for _, d := range dirs {
					_ = filepath.WalkDir(d, func(path string, e os.DirEntry, err error) error {
						if err == nil && e.Name() == liveCmdMarker {
							hits = append(hits, path)
						}
						return nil
					})
				}
				return hits
			}
			if hits := found(); len(hits) != 0 {
				t.Errorf("in %s mode the image's %s ran in %s: it left %v", mode, c.what, name, hits)
			} else {
				t.Logf("%s: %s mode, no %s under %v: the image's %s did not run", name, mode, liveCmdMarker, dirs,
					c.what)
			}
			for _, p := range processTree(t, rec.PID) {
				if strings.Contains(p.args, liveCmdMarker) {
					t.Errorf("the image's %s runs under %s: pid %d %s", c.what, name, p.pid, p.args)
				}
			}

			// The control: the script, without its sleep, exec'd in the
			// sandbox, leaves the marker in the project.
			script, _, _ := strings.Cut(liveCmdScript, "; exec ")
			r.output(t, "/bin/sh", "-c", script)
			want := filepath.Join(project, liveCmdMarker)
			if blob, err := os.ReadFile(want); err != nil || strings.TrimSpace(string(blob)) != "cmd-ran" {
				t.Errorf("the script exec'd in %s left no marker at %s: %q (%v)", name, want, blob, err)
			} else {
				t.Logf("%s: the script, exec'd, leaves %s", name, want)
			}
			noBrigFilesFor(t, h.realHome, name)
		})
	}
}

// liveEgressPolicy is testdata/process-egress-policy.yaml with its cidr rule
// naming cidr.
func liveEgressPolicy(t *testing.T, cidr string) policy.Policy {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("testdata", "process-egress-policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const placeholder = "cidr: 192.0.2.1/32"
	if bytes.Count(blob, []byte(placeholder)) != 1 {
		t.Fatalf("testdata/process-egress-policy.yaml does not name %q once, to replace", placeholder)
	}
	p, err := policy.Parse(bytes.Replace(blob, []byte(placeholder), []byte("cidr: "+cidr), 1))
	if err != nil {
		t.Fatalf("testdata/process-egress-policy.yaml with cidr %s: %v", cidr, err)
	}
	return p
}

// hostAddrs are the Mac's own IPv4 addresses that are neither loopback nor
// link-local, on the interfaces that are up, an Ethernet-like one first.
func hostAddrs(t *testing.T) []netip.Addr {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var first, rest []netip.Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ifc.Flags&net.FlagBroadcast != 0 {
				first = append(first, ip)
			} else {
				rest = append(rest, ip)
			}
		}
	}
	return append(first, rest...)
}

// liveUpstream is an HTTP server on one of the Mac's addresses that answers
// every request with 200, and counts them.
type liveUpstream struct {
	addr string
	hits atomic.Int32
}

func startUpstream(t *testing.T, ip netip.Addr) *liveUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatalf("listen on %s: %v", ip, err)
	}
	u := &liveUpstream{addr: ln.Addr().String()}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			u.hits.Add(1)
			_, _ = io.WriteString(w, "live-upstream\n")
		})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	// The host reaches it, so what the sandbox is refused is the sandbox's.
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + u.addr + "/host")
	if err != nil {
		t.Fatalf("the host cannot reach its own upstream at %s: %v", u.addr, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the upstream at %s answered the host %s", u.addr, resp.Status)
	}
	u.hits.Store(0)
	return u
}

// bootProxyMember boots the cmd image under the egress policy whose cidr
// rule names ip, as a proxy member, and checks it is one.
func (h *liveHost) bootProxyMember(t *testing.T, name string, ip netip.Addr) *liveRun {
	t.Helper()
	cidr := netip.PrefixFrom(ip, 32).String()
	p := liveCmdProfile(t)
	pol := liveEgressPolicy(t, cidr)
	r := h.boot(t, p, Options{Name: name, Workspace: h.mkdir(t, "ws"),
		Policies: &PolicySet{Docs: []policy.Policy{pol}, Origins: []string{"attachment to " + p.Name}}},
		processTestSecrets())
	if !r.c.macProxy() {
		t.Fatalf("%s is not a proxy member on a hull that reports %+v", r.c.VMName, r.c.processCaps())
	}
	t.Logf("%s: a proxy member, allowed %s", r.c.VMName, cidr)
	h.logGateway(t)
	rec := h.inspect(t, r.c.VMName)
	if rec.Init != "hull" || rec.ProxyAddr == "" {
		t.Fatalf("hull inspect says %s runs under init %q with proxy %q", r.c.VMName, rec.Init, rec.ProxyAddr)
	}
	return r
}

// logGateway logs the command line of each gateway brig started in the
// test's BRIG_GATEWAY_DIR, which says the rules hull was handed.
func (h *liveHost) logGateway(t *testing.T) {
	t.Helper()
	gw := os.Getenv("BRIG_GATEWAY_DIR")
	out, _ := exec.Command("/bin/ps", "-axww", "-o", "pid=,args=").Output()
	for _, l := range strings.Split(string(out), "\n") {
		if gw != "" && strings.Contains(l, "network-gateway") && strings.Contains(l, gw) {
			t.Logf("gateway: %s", strings.TrimSpace(l))
		}
	}
}

// proxyEnv is what the exec env says of the proxy: HTTPS_PROXY and NO_PROXY.
func (r *liveRun) proxyEnv(t *testing.T) (proxy, noProxy string) {
	t.Helper()
	out := r.output(t, "sh", "-c", `printf '%s\n%s\n' "$HTTPS_PROXY" "$NO_PROXY"`)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("the exec env of %s printed %q", r.c.VMName, out)
	}
	return lines[0], lines[1]
}

// curlStatus runs curl in the sandbox with args, and returns the HTTP status
// it printed (000 when it got none), its exit code and its stderr.
func (r *liveRun) curlStatus(t *testing.T, args string) (status string, exit int, stderr string) {
	t.Helper()
	out := r.output(t, "sh", "-c", `/usr/bin/curl -sS -m 5 -o /dev/null -w '%{http_code}\n' `+args+
		` 2>"$TMPDIR/curl-err"; echo "exit=$?"; cat "$TMPDIR/curl-err"`)
	first, rest, _ := strings.Cut(out, "\n")
	code, rest, _ := strings.Cut(rest, "\n")
	exit, _ = strconv.Atoi(strings.TrimPrefix(code, "exit="))
	return strings.TrimSpace(first), exit, strings.TrimSpace(rest)
}

// A proxy member reaches an address its cidr rule allows through
// $HTTPS_PROXY, and gets 200. The proxy refuses an address outside the
// rules with 403, and a connection that skips the proxy is denied by
// Seatbelt: the upstream never sees it.
func TestLiveProcessProxyAllowsAnAllowedAddressAndRefusesAnother(t *testing.T) {
	h := newLiveHost(t)
	h.useProcessHull(t, liveIdle, true)
	addrs := hostAddrs(t)
	if len(addrs) == 0 {
		t.Fatal("live prerequisite missing: the Mac has no non-loopback IPv4 address to serve the upstream on")
	}
	up := startUpstream(t, addrs[0])
	var other *liveUpstream
	if len(addrs) > 1 {
		other = startUpstream(t, addrs[1])
	}
	r := h.bootProxyMember(t, "live-proxy", addrs[0])
	name := r.c.VMName
	proxy, noProxy := r.proxyEnv(t)
	if !strings.HasPrefix(proxy, "http://") {
		t.Fatalf("the exec env of %s has HTTPS_PROXY %q", name, proxy)
	}

	status, exit, stderr := r.curlStatus(t, `-x "$HTTPS_PROXY" http://`+up.addr+`/allowed`)
	t.Logf("%s: through the proxy to %s: %s (exit %d) %s", name, up.addr, status, exit, stderr)
	if status != "200" || up.hits.Load() != 1 {
		t.Errorf("through the proxy to the allowed %s: %s (exit %d, %s), the upstream saw %d requests; "+
			"want 200 and one", up.addr, status, exit, stderr, up.hits.Load())
	} else {
		t.Logf("%s: proxy-allowed-cidr ALLOWED", name)
	}

	// Outside the rules: an address on the Internet, and another address of
	// the Mac's own with an upstream on it, when it has one.
	outside := []string{"1.1.1.1:80"}
	if other != nil {
		outside = append(outside, other.addr)
	}
	for _, addr := range outside {
		status, exit, stderr := r.curlStatus(t, `-x "$HTTPS_PROXY" http://`+addr+`/outside`)
		t.Logf("%s: through the proxy to %s: %s (exit %d) %s", name, addr, status, exit, stderr)
		if status != "403" {
			t.Errorf("through the proxy to %s, outside the rules: %s, want the proxy's 403", addr, status)
		} else {
			t.Logf("%s: proxy-outside-rules %s DENIED", name, addr)
		}
	}
	if other != nil && other.hits.Load() != 0 {
		t.Errorf("the upstream at %s, outside the rules, saw %d requests", other.addr, other.hits.Load())
	}

	// Past the proxy, straight to the allowed address: Seatbelt denies the
	// connect with EPERM, which nc names, so curl never gets a status and
	// the upstream sees nothing.
	before := up.hits.Load()
	status, exit, stderr = r.curlStatus(t, `--noproxy '*' http://`+up.addr+`/direct`)
	t.Logf("%s: curl straight to %s: %s (exit %d) %s", name, up.addr, status, exit, stderr)
	if status != "000" || exit != 7 {
		t.Errorf("curl straight to %s past the proxy: %s, exit %d, %q; want no status and curl's exit 7 "+
			"(could not connect)", up.addr, status, exit, stderr)
	}
	host, port, _ := net.SplitHostPort(up.addr)
	nc := strings.TrimSpace(r.output(t, "sh", "-c", "/usr/bin/nc -z -v -G 3 "+host+" "+port+` 2>&1; echo "exit=$?"`))
	t.Logf("%s: nc straight to %s: %s", name, up.addr, nc)
	if !strings.Contains(nc, "Operation not permitted") || strings.HasSuffix(nc, "exit=0") {
		t.Errorf("nc straight to %s past the proxy: %q; want Seatbelt's EPERM, Operation not permitted", up.addr, nc)
	} else {
		t.Logf("%s: direct-skip-proxy DENIED by Seatbelt", name)
	}
	if n := up.hits.Load(); n != before {
		t.Errorf("the upstream saw %d requests that skipped the proxy", n-before)
	}
	t.Logf("%s: NO_PROXY is %q", name, noProxy)
	noBrigFilesFor(t, h.realHome, name)
}

// Behind the proxy, the broker's route stays on its 127.0.0.1
// loopback port, which hull keeps in NO_PROXY: it answers the session token
// with the upstream's answer, and a token the broker never minted with 401.
func TestLiveProcessRoutesStillAnswerBehindTheProxy(t *testing.T) {
	h := newLiveHost(t)
	h.useProcessHull(t, liveIdle, true)
	addrs := hostAddrs(t)
	if len(addrs) == 0 {
		t.Fatal("live prerequisite missing: the Mac has no non-loopback IPv4 address for the cidr rule")
	}
	r := h.bootProxyMember(t, "live-route", addrs[0])
	name := r.c.VMName
	proxy, noProxy := r.proxyEnv(t)
	if proxy == "" || !slices.Contains(strings.Split(noProxy, ","), "127.0.0.1") {
		t.Errorf("the exec env of %s has HTTPS_PROXY %q and NO_PROXY %q, want a proxy and 127.0.0.1 kept out "+
			"of it", name, proxy, noProxy)
	}

	url := r.routeURL(t)
	port := r.brokerPort(t)
	if want := fmt.Sprintf("http://127.0.0.1:%d/%s/r/anthropic", port, name); url != want {
		t.Errorf("ANTHROPIC_BASE_URL is %q, want %q", url, want)
	}
	answer := r.output(t, "sh", "-c", routeAnswerScript)
	status, body, _ := strings.Cut(strings.TrimSpace(answer), "\n")
	t.Logf("%s: route %s answered %s %s", name, url, status, body)
	if status != "200" || !strings.Contains(body, `"saw":"Bearer `) {
		t.Errorf("the route answered %q %q, want 200 and the upstream's answer", status, body)
	} else {
		t.Logf("%s: route-anthropic ALLOWED behind the proxy", name)
	}
	forged := strings.TrimSpace(r.output(t, "sh", "-c", `/usr/bin/curl -s -m 5 -o /dev/null -w '%{http_code}' `+
		`-H 'Authorization: Bearer not-a-minted-token' -d '{}' "$ANTHROPIC_BASE_URL/v1/messages"`))
	t.Logf("%s: route with a forged token answered %s", name, forged)
	if forged != "401" {
		t.Errorf("a token the broker never minted got %s, want 401", forged)
	} else {
		t.Logf("%s: route-forged-token DENIED", name)
	}
	noBrigFilesFor(t, h.realHome, name)
}

// An exec into a process sandbox on macOS has CLAUDE_CODE_TMPDIR set to the
// instance's tmp, the directory beside the log file hull's inspect names,
// so Claude Code keeps claude-<uid> and its cc-socks there and not under
// /tmp, which the sandbox cannot write. A value the run's environment
// carries is kept. Whether a unix socket binds under it is logged: that is
// hull's to allow, and a hull older than the one that allows it refuses.
func TestLiveProcessClaudeCodeTmpdirIsTheInstanceTmp(t *testing.T) {
	h := newLiveHost(t)
	h.useProcessHull(t, liveIdle, false)
	r := h.boot(t, liveCmdProfile(t), Options{Name: "live-cctmp", Workspace: h.mkdir(t, "ws")},
		processTestSecrets())
	name := r.c.VMName
	rec := h.inspect(t, name)
	tmp := filepath.Join(filepath.Dir(rec.LogFile), "tmp")
	if real, err := filepath.EvalSymlinks(tmp); err != nil || real != tmp {
		t.Errorf("the instance tmp %s resolves to %q (%v)", tmp, real, err)
	}
	if r.c.instanceTmp != tmp {
		t.Errorf("brig read the instance tmp as %q, hull keeps it at %s", r.c.instanceTmp, tmp)
	}
	seen := strings.TrimSpace(r.output(t, "sh", "-c", `printf '%s\n%s\n' "$CLAUDE_CODE_TMPDIR" "$TMPDIR"`))
	t.Logf("%s: the exec env has CLAUDE_CODE_TMPDIR and TMPDIR:\n%s", name, seen)
	got, tmpdir, _ := strings.Cut(seen, "\n")
	if got != tmp {
		t.Errorf("CLAUDE_CODE_TMPDIR is %q, want the instance tmp %s", got, tmp)
	}
	if strings.TrimSuffix(tmpdir, "/") != tmp {
		t.Errorf("TMPDIR is %q, and the instance tmp %s", tmpdir, tmp)
	}

	bind := strings.TrimSpace(r.output(t, "sh", "-c", `d="$CLAUDE_CODE_TMPDIR/cc-socks"; mkdir -p "$d" && `+
		`/usr/bin/perl -MSocket -e 'socket(my $s, AF_UNIX, SOCK_STREAM, 0) or die "socket: $!\n"; `+
		`bind($s, sockaddr_un($ARGV[0])) or die "bind $ARGV[0]: $!\n"; listen($s, 1) or die "listen: $!\n"; `+
		`print "listening $ARGV[0]\n"' "$d/$$.sock" 2>&1; rm -f "$d/$$.sock"`))
	t.Logf("%s: a unix socket under CLAUDE_CODE_TMPDIR: %s", name, bind)

	mine := filepath.Join(r.c.Workspace, "mine")
	set := creds.Set{Vars: append(slices.Clone(r.set.Vars), runtime.Var{Name: claudeTmpdirVar, Value: mine})}
	out, err := r.c.Runtime.Output(r.c.execSpec(set, []string{"sh", "-c", `printf '%s' "$CLAUDE_CODE_TMPDIR"`}, false))
	if err != nil {
		t.Fatal(err)
	}
	if out != mine {
		t.Errorf("with CLAUDE_CODE_TMPDIR=%s in the run's environment the exec has %q", mine, out)
	} else {
		t.Logf("%s: a CLAUDE_CODE_TMPDIR the run's environment sets is kept: %s", name, out)
	}
	noBrigFilesFor(t, h.realHome, name)
}
