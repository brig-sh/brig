package wrap

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// probeProfile is the shape of the live tests' profile: one secret, written
// as a file into a tmpfs relocated with at:, with no hostmount under it, and
// PROBE_DIR naming the at:.
const probeProfile = `secrets:
  - name: probe-token
files:
  - ref: secrets.probe-token
    path: .probe/token
    mode: "0600"
volumes:
  - kind: tmpfs
    path: .probe
    at: /brig/probe
    size: 1m
env:
  - name: PROBE_DIR
    value: /brig/probe
`

const probeValue = "probe-token-value"

// probeProcess is probeProfile loaded as a process sandbox on rt, with its
// secret resolved.
func probeProcess(t *testing.T, rt *processRuntime) *Config {
	t.Helper()
	isolateHome(t)
	c := mustLoadProcess(t, testProfile(t, probeProfile), Options{Isolation: IsolationProcess}, rt)
	c.secrets = creds.Resolution{Values: map[string]string{"probe-token": probeValue}}
	return c
}

// claudeShaped is the shipped claude-code profile as a routed run has it:
// its credential reaches the agent through the broker, so the files:
// binding of claude-credentials is gone, and its hostmounts and its tmpfs
// at /brig/claude are as shipped.
func claudeShaped(t *testing.T) profile.Profile {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("claude-code is missing")
	}
	p.Files = nil
	return p
}

// valuesOf is the value of each of vars, by name.
func valuesOf(vars []runtime.Var) map[string]string {
	out := map[string]string{}
	for _, v := range vars {
		out[v.Name] = v.Value
	}
	return out
}

// The shipped claude-code profile delivers its credential as a file under
// the tmpfs .claude, which has hostmounts under it. A process sandbox keeps
// that directory in the workspace, so the credential would land on host
// disk: the run is refused before anything boots, naming the binding and
// the ways out, on macOS and on Linux.
func TestAProcessSandboxRefusesACredentialFileItWouldWriteToTheWorkspace(t *testing.T) {
	isolateHome(t)
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("claude-code is missing")
	}
	for _, linux := range []bool{false, true} {
		rt := newProcessRuntime(t)
		if linux {
			onLinux(t, rt)
		}
		err := refusedProcess(t, p, Options{Isolation: IsolationProcess}, rt)
		if err == nil {
			t.Fatalf("Linux %v: the credential file was not refused", linux)
		}
		for _, want := range []string{"secrets.claude-credentials", ".claude/.credentials.json",
			"hostmount", "host disk", "credential broker", "microVM"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Linux %v: the refusal does not say %q: %v", linux, want, err)
			}
		}
	}
	// A tmpfs with no at: is the workspace's own directory too.
	bare := testProfile(t, strings.Replace(probeProfile, "    at: /brig/probe\n", "", 1))
	err := refusedProcess(t, bare, Options{Isolation: IsolationProcess}, newProcessRuntime(t))
	if err == nil || !strings.Contains(err.Error(), "under no tmpfs with an at:") {
		t.Errorf("a file under a tmpfs with no at: %v", err)
	}
	// As a microVM the same profile runs: the tmpfs is a tmpfs there.
	if err := refusedProcess(t, p, Options{}, newProcessRuntime(t)); err != nil {
		t.Errorf("as a microVM: %v", err)
	}
}

// A routed claude-code run keeps its state in the workspace: HOME is the
// workspace, and CLAUDE_CONFIG_DIR, which names the tmpfs's at:, names that
// tmpfs's directory in the workspace, since a hostmount sits under it. So
// the .claude.json the agent writes is the hostmount's file, at its path.
// Nothing is delivered, laid out or linked.
func TestARoutedClaudeCodeProcessSandboxKeepsItsStateInTheWorkspace(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	c := mustLoadProcess(t, claudeShaped(t), Options{Isolation: IsolationProcess}, rt)
	if err := c.fillInstanceDirs(); err != nil {
		t.Fatal(err)
	}
	env := valuesOf(c.guestEnv(creds.Set{Vars: []runtime.Var{{Name: "CLAUDE_CONFIG_DIR", Value: "/brig/claude"}}}))
	if env["HOME"] != c.Workspace {
		t.Errorf("HOME is %q, want the workspace %q", env["HOME"], c.Workspace)
	}
	if want := c.Workspace + "/.claude"; env["CLAUDE_CONFIG_DIR"] != want {
		t.Errorf("CLAUDE_CONFIG_DIR is %q, want %q", env["CLAUDE_CONFIG_DIR"], want)
	}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	if len(rt.outputs)+len(rt.feeds) != 0 {
		t.Errorf("a run with nothing to deliver ran %d execs", len(rt.outputs)+len(rt.feeds))
	}
	if entries, _ := os.ReadDir(rt.tmp); len(entries) != 0 {
		t.Errorf("the instance tmp holds %v", entries)
	}
	// On Linux the same, under the guest home the workspace is mounted at.
	lrt := newProcessRuntime(t)
	onLinux(t, lrt)
	l := mustLoadProcess(t, claudeShaped(t), Options{Isolation: IsolationProcess}, lrt)
	lenv := valuesOf(l.guestEnv(creds.Set{Vars: []runtime.Var{{Name: "CLAUDE_CONFIG_DIR", Value: "/brig/claude"}}}))
	if lenv["HOME"] != "/root" || lenv["CLAUDE_CONFIG_DIR"] != "/root/.claude" {
		t.Errorf("Linux: HOME %q, CLAUDE_CONFIG_DIR %q", lenv["HOME"], lenv["CLAUDE_CONFIG_DIR"])
	}
}

// A tmpfs with at: and no hostmount under it is a 0700 directory under the
// private directory in the instance tmp on macOS, its file lands there 0600, the variable naming the
// at: names it, and each is listed in the manifest. Nothing reaches the
// workspace.
func TestAPrivateTmpfsAndItsFileLandUnderTheInstanceTmp(t *testing.T) {
	rt := newProcessRuntime(t)
	c := probeProcess(t, rt)
	if err := c.prepareVolumeTargets(); err != nil {
		t.Fatal(err)
	}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatalf("deliverSecretFiles: %v", err)
	}
	dir := filepath.Join(privateDirOf(rt), "brig", "probe")
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the tmpfs is %v (%v)", fi, err)
	}
	token := filepath.Join(dir, "token")
	if body, err := os.ReadFile(token); err != nil || string(body) != probeValue {
		t.Fatalf("the token holds %q (%v)", body, err)
	}
	if fi, _ := os.Stat(token); fi.Mode().Perm() != 0o600 {
		t.Errorf("the token is %v", fi.Mode())
	}
	manifest, err := os.ReadFile(filepath.Join(privateDirOf(rt), deliveredManifest))
	if err != nil || string(manifest) != "brig/probe\nbrig/probe/token\n" {
		t.Errorf("the manifest is %q (%v)", manifest, err)
	}
	if got := valuesOf(c.guestEnv(creds.Set{Vars: []runtime.Var{{Name: "PROBE_DIR", Value: "/brig/probe"}}}))["PROBE_DIR"]; got != dir {
		t.Errorf("PROBE_DIR is %q, want %q", got, dir)
	}
	if c.secrets.Values != nil {
		t.Error("the resolved values outlived the delivery")
	}
	if _, err := os.Lstat(filepath.Join(c.Workspace, ".probe")); err == nil {
		t.Error("the workspace holds .probe")
	}
	// A second delivery, as on every join, lists nothing twice.
	c.secrets = creds.Resolution{Values: map[string]string{"probe-token": probeValue}}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(privateDirOf(rt), deliveredManifest)); !bytes.Equal(again, manifest) {
		t.Errorf("the manifest is %q after a second delivery", again)
	}
}

// The files are written by the sandbox's own user, through the exec as
// every other: no mount, no chown, no -u, the value on stdin.
func TestProcessFilesAreWrittenWithoutMountsChownOrRoot(t *testing.T) {
	rt := newProcessRuntime(t)
	c := probeProcess(t, rt)
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	for _, spec := range append(slices.Clone(rt.outputs), rt.feeds...) {
		if spec.User != "" {
			t.Errorf("%q ran as %q", spec.Cmd, spec.User)
		}
		for _, word := range []string{"mount", "chown"} {
			if strings.Contains(strings.Join(spec.Cmd, " "), word+" ") {
				t.Errorf("%q runs %s", spec.Cmd, word)
			}
		}
		if strings.Contains(strings.Join(spec.Cmd, " "), probeValue) {
			t.Errorf("the value is in argv: %q", spec.Cmd)
		}
	}
	if len(rt.feeds) != 1 || rt.feeds[0].Cmd[2] != processFileScript || rt.feeds[0].Cmd[5] != "0600" {
		t.Errorf("the feeds are %+v", rt.feeds)
	}
}

// A process sandbox on Linux keeps what brig delivers in the container's
// /dev/shm, a tmpfs of its own, and writes it as the instance's user: hull
// refuses a root exec into a process instance with shares. That includes
// the brig CA and the MCP configuration, and the variables name them there.
func TestALinuxProcessSandboxDeliversIntoDevShmAsTheInstanceUser(t *testing.T) {
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	rt.record = true
	c := probeProcess(t, rt)
	c.brigCA = "ca"
	if err := c.addMCPEntry(MCPEntry{Name: "m", URL: "https://brig.internal/m", TokenVar: "T"}); err != nil {
		t.Fatal(err)
	}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	var argv []string
	for _, spec := range append(slices.Clone(rt.outputs), rt.feeds...) {
		if spec.User != "" {
			t.Errorf("%q ran as %q", spec.Cmd, spec.User)
		}
		argv = append(argv, strings.Join(spec.Cmd, " "))
	}
	all := strings.Join(argv, "\n")
	for _, want := range []string{"/dev/shm/brig/probe/token", "/dev/shm/brig/ca/brig.pem",
		"/dev/shm/brig/ca/bundle.pem", "/dev/shm/brig/mcp/mcp.json", "/dev/shm/" + deliveredManifest} {
		if !strings.Contains(all, want) {
			t.Errorf("no exec names %s:\n%s", want, all)
		}
	}
	for _, path := range []string{" /brig/ca/", " /brig/mcp/", " /brig/probe"} {
		if strings.Contains(all, path) {
			t.Errorf("an exec names %s outside /dev/shm:\n%s", path, all)
		}
	}
	if got := c.MCPConfig(); got != "/dev/shm"+GuestMCPConfigPath {
		t.Errorf("the MCP configuration is at %s", got)
	}
	env := valuesOf(c.rewritePrivateEnv(injector.CAVars()))
	if env["SSL_CERT_FILE"] != "/dev/shm"+injector.GuestCABundlePath ||
		env["NODE_EXTRA_CA_CERTS"] != "/dev/shm"+injector.GuestCAPath {
		t.Errorf("the CA variables are %v", env)
	}
}

// What a value names moves with the run: under the instance tmp on macOS,
// left out there before the instance exists, under /dev/shm on Linux, and
// nowhere on a microVM. A value beside an at: is left as it is.
func TestTheEnvironmentNamesWhereAProcessSandboxKeepsEachPath(t *testing.T) {
	vars := []runtime.Var{{Name: "PROBE_DIR", Value: "/brig/probe"}, {Name: "F", Value: "/brig/probe/token"},
		{Name: "NEAR", Value: "/brig/probex"}, {Name: "CA", Value: injector.GuestCAPath}}
	rt := newProcessRuntime(t)
	c := probeProcess(t, rt)
	before := valuesOf(c.rewritePrivateEnv(vars))
	if _, ok := before["PROBE_DIR"]; ok || before["NEAR"] != "/brig/probex" {
		t.Errorf("before the instance exists: %v", before)
	}
	if err := c.fillInstanceDirs(); err != nil {
		t.Fatal(err)
	}
	after := valuesOf(c.rewritePrivateEnv(vars))
	if after["PROBE_DIR"] != privateDirOf(rt)+"/brig/probe" || after["F"] != privateDirOf(rt)+"/brig/probe/token" ||
		after["NEAR"] != "/brig/probex" {
		t.Errorf("on macOS: %v", after)
	}
	lrt := newProcessRuntime(t)
	onLinux(t, lrt)
	l := mustLoadProcess(t, testProfile(t, probeProfile), Options{Isolation: IsolationProcess}, lrt)
	if got := valuesOf(l.rewritePrivateEnv(vars)); got["PROBE_DIR"] != "/dev/shm/brig/probe" ||
		got["CA"] != "/dev/shm"+injector.GuestCAPath {
		t.Errorf("on Linux: %v", got)
	}
	vm := mustLoadProcess(t, testProfile(t, probeProfile), Options{}, newProcessRuntime(t))
	if got := vm.rewritePrivateEnv(vars); !slices.Equal(got, vars) {
		t.Errorf("a microVM: %v", got)
	}
}

// privateDirOf is the private directory of rt's instance on macOS.
func privateDirOf(rt *processRuntime) string { return filepath.Join(rt.tmp, macPrivateDir) }

// appendManifest adds body to the manifest in the private directory of rt.
func appendManifest(t *testing.T, rt *processRuntime, body string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(privateDirOf(rt), deliveredManifest), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(body); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// deliveredProbe is probeProcess on rt with its file delivered, a file of
// the user's outside the sandbox, and a file of the agent's in the instance
// tmp beside the private directory.
func deliveredProbe(t *testing.T, rt *processRuntime) (c *Config, outside, own string) {
	t.Helper()
	c = probeProcess(t, rt)
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	outside = filepath.Join(c.Workspace, "keep")
	if err := os.WriteFile(outside, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	own = filepath.Join(rt.tmp, "agent-scratch")
	if err := os.WriteFile(own, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return c, outside, own
}

// stopQuietly is brig stop of c's sandbox from a Config with no profile, as a
// Brigfile target's stop has, which must say nothing.
func stopQuietly(t *testing.T, rt *processRuntime, c *Config) {
	t.Helper()
	target := &Config{Runtime: rt, VMName: c.VMName, Err: &bytes.Buffer{}}
	if err := target.Stop(); err != nil {
		t.Fatal(err)
	}
	if s := target.Err.(*bytes.Buffer).String(); s != "" {
		t.Errorf("the stop said %q", s)
	}
}

// leftAlone fails the case unless the user's file outside, the agent's file in
// the tmp, and the tmp itself are as they were.
func leftAlone(t *testing.T, rt *processRuntime, outside, own string) {
	t.Helper()
	if b, err := os.ReadFile(outside); err != nil || string(b) != "mine" {
		t.Errorf("the file outside is %q (%v)", b, err)
	}
	if _, err := os.Stat(own); err != nil {
		t.Errorf("the agent's own file in the tmp went: %v", err)
	}
	if _, err := os.Stat(rt.tmp); err != nil {
		t.Errorf("the tmp went: %v", err)
	}
}

// brig stop removes what the manifest lists, once the agent is down, and the
// private directory with it: the agent's own files beside it in the tmp stay
// for hull's rm, and a link the agent planted is removed as a link, its
// target untouched.
func TestStopRemovesWhatTheManifestListsAndNothingElse(t *testing.T) {
	rt := newProcessRuntime(t)
	c, outside, own := deliveredProbe(t, rt)
	if err := os.Symlink(outside, filepath.Join(privateDirOf(rt), "brig", "probe", "link")); err != nil {
		t.Fatal(err)
	}
	stopQuietly(t, rt, c)
	if _, err := os.Lstat(privateDirOf(rt)); err == nil {
		t.Error("the private directory is still there")
	}
	leftAlone(t, rt, outside, own)
	if rt.stops != 1 {
		t.Errorf("%d stops", rt.stops)
	}
}

// A manifest the agent changed is not read in part: a line that climbs out,
// an absolute path, a line past maxManifestLine, a manifest past
// maxManifest, or one with no final newline makes brig stop remove the whole
// private directory instead, and nothing outside it.
func TestATamperedManifestRemovesThePrivateDirectory(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"a line that climbs out", "../agent-scratch\n"},
		{"an absolute path", "/etc/hosts\n"},
		{"a line that is not clean", "brig//probe\n"},
		{"a line past the cap", strings.Repeat("a", maxManifestLine+1) + "\n"},
		{"a manifest past the cap", strings.Repeat("brig/probe\n", maxManifest/len("brig/probe\n")+1)},
		{"no final newline", "brig/probe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newProcessRuntime(t)
			c, outside, own := deliveredProbe(t, rt)
			appendManifest(t, rt, tc.body)
			// Something the agent wrote under the private directory goes
			// with it, as it would with a tmpfs.
			if err := os.WriteFile(filepath.Join(privateDirOf(rt), "brig", "agent-note"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			stopQuietly(t, rt, c)
			if _, err := os.Lstat(privateDirOf(rt)); err == nil {
				t.Error("the private directory is still there")
			}
			leftAlone(t, rt, outside, own)
		})
	}
}

// The private directory swapped for a link, to the workspace here, is
// removed as a link: nothing is followed, and the link's target stays.
func TestAPrivateDirectorySwappedForALinkIsRemovedAsALink(t *testing.T) {
	rt := newProcessRuntime(t)
	c, outside, own := deliveredProbe(t, rt)
	if err := os.RemoveAll(privateDirOf(rt)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(c.Workspace, privateDirOf(rt)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.Workspace, deliveredManifest), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopQuietly(t, rt, c)
	if _, err := os.Lstat(privateDirOf(rt)); err == nil {
		t.Error("the link is still there")
	}
	if _, err := os.Stat(filepath.Join(c.Workspace, deliveredManifest)); err != nil {
		t.Errorf("the link's target lost the file it holds: %v", err)
	}
	leftAlone(t, rt, outside, own)
}

// On Linux the private directory is the container's /dev/shm, which the agent
// owns: brig reads nothing back from it and removes nothing on the host, even
// from a runtime that says where an instance's tmp is.
func TestALinuxProcessStopActsOnNoManifest(t *testing.T) {
	rt := newProcessRuntime(t)
	c, outside, own := deliveredProbe(t, rt)
	onLinux(t, rt)
	appendManifest(t, rt, "brig\n")
	stopQuietly(t, rt, c)
	if _, err := os.Stat(filepath.Join(privateDirOf(rt), "brig", "probe", "token")); err != nil {
		t.Errorf("brig removed a file on Linux: %v", err)
	}
	leftAlone(t, rt, outside, own)
}

// Without an instance, a microVM's or one already removed, there is nothing
// of brig's on host disk and nothing is said.
func TestRemovingDeliveredFilesOfNoInstanceIsQuiet(t *testing.T) {
	rt := newProcessRuntime(t)
	c := probeProcess(t, rt)
	rt.home = ""
	c.removeDelivered()
	if s := c.Err.(*bytes.Buffer).String(); s != "" {
		t.Errorf("removeDelivered said %q", s)
	}
}

// A process sandbox that booted and then failed a step is stopped and
// removed again, so a failed run leaves nothing running.
func TestAProcessSandboxThatFailsAfterItsBootIsTakenDown(t *testing.T) {
	rt := newProcessRuntime(t)
	c := probeProcess(t, rt)
	// An empty value fails the delivery, which comes after the boot.
	c.secrets = creds.Resolution{Values: map[string]string{"probe-token": ""}}
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Fatalf("EnsureRunning: %v", err)
	}
	if rt.boots != 1 || rt.stops != 1 || rt.removes != 2 {
		t.Errorf("%d boots, %d stops, %d removes: the failed boot was left up", rt.boots, rt.stops, rt.removes)
	}
	// The boot record and the posture this run wrote went with it, so the
	// next run of the name boots from what its own line says.
	if rec, ok := BootRecords()[c.VMName]; ok {
		t.Errorf("the failed boot left its record: %+v", rec)
	}
	if net, _ := runtime.BootedNet(c.VMName); net != "" {
		t.Errorf("the failed boot left its posture %q", net)
	}
}

// A process boot that fails at the first step after the runtime started it,
// recording what it publishes, is taken down as well: the teardown is in
// place before anything after the boot can fail.
func TestAProcessSandboxWhosePublicationsCannotBeRecordedIsTakenDown(t *testing.T) {
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	c := probeProcess(t, rt)
	c.PublishAsked = []runtime.Publication{{HostPort: 3000, GuestPort: 3000}}
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_GATEWAY_DIR"), "published.json"),
		[]byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "publication record") {
		t.Fatalf("EnsureRunning: %v", err)
	}
	if rt.boots != 1 || rt.stops != 1 || rt.removes != 2 {
		t.Errorf("%d boots, %d stops, %d removes: the sandbox was left up", rt.boots, rt.stops, rt.removes)
	}
	if rec, ok := BootRecords()[c.VMName]; ok {
		t.Errorf("the failed boot left its record: %+v", rec)
	}
}

// The teardown drops the boot record this run wrote and no other: a record
// with another boot time is another run's boot of the name, and stays, as
// does a posture this run did not record.
func TestTheTeardownForgetsOnlyTheRecordsThisRunWrote(t *testing.T) {
	rt := newProcessRuntime(t)
	c := probeProcess(t, rt)
	recordBootOf(t, c.VMName, IsolationProcess)
	if err := runtime.RecordBootedNet(c.VMName, "none"); err != nil {
		t.Fatal(err)
	}
	theirs := BootRecords()[c.VMName].BootedAt
	c.bootRecordedAt = theirs.Add(-time.Second)
	c.teardownFailedBoot()
	if got := BootRecords()[c.VMName].BootedAt; !got.Equal(theirs) {
		t.Errorf("another boot's record went: %v", got)
	}
	if net, _ := runtime.BootedNet(c.VMName); net != "none" {
		t.Errorf("a posture this run did not record went: %q", net)
	}
	c.bootRecordedAt, c.postureRecorded = theirs, true
	c.teardownFailedBoot()
	if _, ok := BootRecords()[c.VMName]; ok {
		t.Error("the record this run wrote stayed")
	}
	if net, _ := runtime.BootedNet(c.VMName); net != "" {
		t.Errorf("the posture this run recorded stayed: %q", net)
	}
}

// joinRace is a hull whose sandbox is up from its boot until its removal,
// and whose first readiness probe waits for the case to let it answer, so a
// case can hold a boot between its start and its end.
type joinRace struct {
	*processRuntime
	mu      sync.Mutex
	up      bool
	events  []string
	gated   bool
	started chan struct{}
	release chan struct{}
}

func (r *joinRace) note(e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *joinRace) Running(string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.up, nil
}

func (r *joinRace) Run(spec runtime.RunSpec) error {
	r.mu.Lock()
	r.up = true
	r.mu.Unlock()
	r.note("run")
	return r.processRuntime.Run(spec)
}

func (r *joinRace) Stop(name string) error {
	r.mu.Lock()
	r.up = false
	r.mu.Unlock()
	r.note("stop")
	return r.processRuntime.Stop(name)
}

func (r *joinRace) Remove(name string) error {
	r.mu.Lock()
	r.up = false
	r.mu.Unlock()
	r.note("remove")
	return r.processRuntime.Remove(name)
}

func (r *joinRace) Probe(spec runtime.ExecSpec) bool {
	r.mu.Lock()
	first := !r.gated
	r.gated = true
	r.mu.Unlock()
	if first {
		close(r.started)
		<-r.release
	}
	return true
}

// A run that finds a process sandbox up while another run's boot of it is
// still between its start and its end waits for that boot, and does not join
// a sandbox the other run then takes down: here the first boot fails its
// delivery, is removed, and the second run boots a sandbox of its own, which
// stays up.
func TestARunDoesNotJoinAProcessBootThatIsTakenDown(t *testing.T) {
	isolateHome(t)
	ws := t.TempDir()
	rt := &joinRace{processRuntime: newProcessRuntime(t), started: make(chan struct{}),
		release: make(chan struct{})}
	rt.workspace = ws
	p := testProfile(t, probeProfile)
	first := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Workspace: ws}, rt)
	first.secrets = creds.Resolution{Values: map[string]string{"probe-token": ""}}
	firstErr := make(chan error, 1)
	go func() { firstErr <- first.EnsureRunning(creds.Set{}) }()
	<-rt.started

	second := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Workspace: ws}, rt)
	second.secrets = creds.Resolution{Values: map[string]string{"probe-token": probeValue}}
	secondErr := make(chan error, 1)
	go func() { secondErr <- second.EnsureRunning(creds.Set{}) }()
	select {
	case err := <-secondErr:
		t.Fatalf("the second run went ahead while the first boot was unfinished: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(rt.release)
	if err := <-firstErr; err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Fatalf("the first run: %v", err)
	}
	if err := <-secondErr; err != nil {
		t.Fatalf("the second run: %v", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !rt.up || rt.events[len(rt.events)-1] != "run" {
		t.Errorf("the second run's sandbox is not the one left up: %v", rt.events)
	}
	if rt.boots != 2 {
		t.Errorf("%d boots, want the first and the second run's own: %v", rt.boots, rt.events)
	}
}

// brig exec of an absolute path on a process sandbox on macOS runs the
// host's file, as brig sh does: hull would read it under the image's root,
// so it goes through sh, found by name. A relative command, a microVM and an
// instance of process.execHost are handed over as they are.
func TestAnAbsoluteCommandIsTheHostsOnAMacOSProcessSandbox(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, rt)
	if got := c.execSpec(creds.Set{}, []string{"/bin/echo", "x"}, false).Cmd; !slices.Equal(got,
		[]string{"sh", "-c", `exec "$@"`, "sh", "/bin/echo", "x"}) {
		t.Errorf("an absolute command runs as %q", got)
	}
	if got := c.execSpec(creds.Set{}, []string{"echo", "x"}, false).Cmd; !slices.Equal(got, []string{"echo", "x"}) {
		t.Errorf("a relative command runs as %q", got)
	}
	vm := mustLoadProcess(t, testProfile(t, ""), Options{}, rt)
	if got := vm.execSpec(creds.Set{}, []string{"/bin/echo"}, false).Cmd; !slices.Equal(got, []string{"/bin/echo"}) {
		t.Errorf("a microVM runs %q", got)
	}
	host := mustLoadProcess(t, testProfile(t, "isolation: process\nprocess:\n  execHost: /bin/cat\n"),
		Options{Isolation: IsolationProcess}, rt)
	if got := host.execSpec(creds.Set{}, []string{"/bin/echo"}, false).Cmd; !slices.Equal(got, []string{"/bin/echo"}) {
		t.Errorf("an execHost instance runs %q", got)
	}
}

// brig sh <ref> <binary> runs the agent brig run runs: process.execHost on a
// process sandbox on macOS. Another command, and a -c script, are left.
func TestShRunsTheExecHostAgentForTheProfilesBinary(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	c := mustLoadProcess(t, testProfile(t, "isolation: process\nprocess:\n  execHost: /bin/cat\n"),
		Options{Isolation: IsolationProcess}, rt)
	if got := c.agentCommand([]string{"x", "--version"}); !slices.Equal(got, []string{"/bin/cat", "--version"}) {
		t.Errorf("brig sh x runs %q", got)
	}
	for _, cmd := range [][]string{{"ls"}, {"-c", "x"}, {}} {
		if got := c.agentCommand(cmd); !slices.Equal(got, cmd) {
			t.Errorf("%q became %q", cmd, got)
		}
	}
	vm := mustLoadProcess(t, testProfile(t, ""), Options{}, rt)
	if got := vm.agentCommand([]string{"x"}); !slices.Equal(got, []string{"x"}) {
		t.Errorf("a microVM runs %q", got)
	}
}

// Under sudo on Linux brig gives what it creates in the workspace of a
// process sandbox to the user hull runs the instance as. Not anywhere else,
// and not as anyone but root.
func TestTheWorkspaceOwnerIsTheSudoUserOfALinuxProcessRun(t *testing.T) {
	isolateHome(t)
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1000")
	rt := newProcessRuntime(t)
	vm := mustLoadProcess(t, testProfile(t, ""), Options{}, rt)
	mac := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, rt)
	if vm.workspaceOwner() != nil || mac.workspaceOwner() != nil {
		t.Error("a microVM or a macOS process run has an owner")
	}
	onLinux(t, rt)
	l := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, rt)
	got := l.workspaceOwner()
	switch {
	case os.Geteuid() != 0 && got != nil:
		t.Errorf("not root, and the owner is %+v", got)
	case os.Geteuid() == 0 && (got == nil || *got != fileOwner{1000, 1000}):
		t.Errorf("root under sudo, and the owner is %+v", got)
	}
	t.Setenv("SUDO_UID", "0")
	if l.workspaceOwner() != nil {
		t.Error("SUDO_UID=0 is an owner")
	}
}
