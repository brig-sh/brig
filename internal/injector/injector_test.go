package injector

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
)

func expand(t *testing.T, r v1alpha1.Route) v1alpha1.Route {
	t.Helper()
	e, err := policy.ExpandRoute(r)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func presetRoute(t *testing.T, name string, preset v1alpha1.Preset, secret string) v1alpha1.Route {
	return expand(t, v1alpha1.Route{Name: name, Preset: preset,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: secret}}})
}

func vars(vs []runtime.Var) map[string]runtime.Var {
	out := map[string]runtime.Var{}
	for _, v := range vs {
		out[v.Name] = v
	}
	return out
}

// A microVM reaches brig.internal over TLS, and is pointed at the brig CA.
func TestGuestEnvOnBrigInternal(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	if ep.URL("brig-a", "anthropic") != "https://brig.internal/brig-a/r/anthropic" {
		t.Fatalf("endpoint %+v", ep)
	}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "anthropic", v1alpha1.PresetAnthropicAPIKey, "k")},
		map[string]string{"anthropic": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if env["ANTHROPIC_API_KEY"].Value != "tok" || !env["ANTHROPIC_API_KEY"].Secret {
		t.Errorf("ANTHROPIC_API_KEY = %+v", env["ANTHROPIC_API_KEY"])
	}
	// Node adds the CA to its roots. The others take one file in place of
	// theirs, so they read the bundle that keeps the image's roots.
	want := map[string]string{"NODE_EXTRA_CA_CERTS": GuestCAPath, "SSL_CERT_FILE": GuestCABundlePath,
		"REQUESTS_CA_BUNDLE": GuestCABundlePath, "GIT_SSL_CAINFO": GuestCABundlePath}
	for _, name := range caEnv {
		if env[name].Value != want[name] || env[name].Secret {
			t.Errorf("%s = %+v, want %s", name, env[name], want[name])
		}
	}
	if len(want) != len(caEnv) {
		t.Errorf("caEnv is %v", caEnv)
	}
	if env["ANTHROPIC_BASE_URL"].Value != "https://brig.internal/brig-a/r/anthropic" {
		t.Errorf("ANTHROPIC_BASE_URL = %q", env["ANTHROPIC_BASE_URL"].Value)
	}
}

// On brig.internal, git is pointed at the route through GIT_CONFIG_COUNT:
// both of the preset's prefixes are rewritten to the route URL, and its
// credential prompt is answered by a helper that reads the token from the
// environment, never from the config. Only the token variables are Secret,
// and no other variable carries a token.
func TestGuestEnvPointsGitAtBrigInternal(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	routes := []v1alpha1.Route{
		presetRoute(t, "github", v1alpha1.PresetGitHubToken, "gh-token"),
		presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "claude-credentials"),
	}
	got, err := ep.GuestEnv("brig-a", routes, map[string]string{"anthropic": "tok-a", "github": "tok-g"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	want := map[string]string{
		"ANTHROPIC_BASE_URL":      "https://brig.internal/brig-a/r/anthropic",
		"CLAUDE_CODE_OAUTH_TOKEN": "tok-a",
		"BRIG_ROUTE_GITHUB_TOKEN": "tok-g",
		"GIT_CONFIG_COUNT":        "4",
		"GIT_CONFIG_KEY_0":        "url.https://brig.internal/brig-a/r/github/.insteadOf",
		"GIT_CONFIG_VALUE_0":      "https://github.com/",
		"GIT_CONFIG_KEY_1":        "url.https://brig.internal/brig-a/r/github/.insteadOf",
		"GIT_CONFIG_VALUE_1":      "git@github.com:",
		"GIT_CONFIG_KEY_2":        "credential.https://brig.internal/brig-a/r/github/.helper",
		"GIT_CONFIG_VALUE_2":      "",
		"GIT_CONFIG_KEY_3":        "credential.https://brig.internal/brig-a/r/github/.helper",
	}
	for name, value := range want {
		if v, ok := env[name]; !ok || v.Value != value {
			t.Errorf("%s = %q (present %v), want %q", name, v.Value, ok, value)
		}
	}
	helper := env["GIT_CONFIG_VALUE_3"].Value
	if !strings.Contains(helper, "$BRIG_ROUTE_GITHUB_TOKEN") || strings.Contains(helper, "tok-g") ||
		!strings.Contains(helper, "username=x-access-token") {
		t.Errorf("the credential helper is %q", helper)
	}
	for _, v := range got {
		secret := v.Value == "tok-a" || v.Value == "tok-g"
		if secret != v.Secret {
			t.Errorf("%s: Secret = %v", v.Name, v.Secret)
		}
		if !v.Secret && (strings.Contains(v.Value, "tok-a") || strings.Contains(v.Value, "tok-g")) {
			t.Errorf("%s carries a token outside a Secret variable", v.Name)
		}
	}
	if _, err := ep.GuestEnv("brig-a", routes, map[string]string{"anthropic": "tok-a"}, nil, nil); err == nil {
		t.Error("a route without a token was handed to the guest")
	}
}

// The broker directory holds keys, so a link or one anyone else can enter is
// refused.
func TestCheckDirRefusesALinkOrAnOpenDirectory(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.Mkdir(good, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(good); err != nil {
		t.Errorf("a 0700 directory of your own: %v", err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(open); err == nil {
		t.Error("a group-readable directory was accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(link); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a link: %v", err)
	}
}

// A pid file names a live broker only while that pid is still the process
// that wrote it: a reused pid with another start time is not the broker.
func TestAPidFileOfAnotherProcessIsNotLive(t *testing.T) {
	dir := t.TempDir()
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	write := func(line string) {
		if err := os.WriteFile(filepath.Join(dir, PIDName), []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(PIDLine(os.Getpid(), start))
	if pid, ok := livePID(dir); !ok || pid != os.Getpid() {
		t.Errorf("this process's own pid file is not live: %d %v", pid, ok)
	}
	write(PIDLine(os.Getpid(), "Thu Jan  1 00:00:00 1970"))
	if _, ok := livePID(dir); ok {
		t.Error("a pid file with another start time is live")
	}
	if err := Forget(dir, "brig-a"); err != nil {
		t.Errorf("forgetting with no broker running: %v", err)
	}
}

// brig starts brig-broker in a session of its own, reuses it while its pid
// file is live, and the broker stops when the last sandbox is forgotten.
// This builds the real binary and runs it; it reads no secret.
func TestRegisterStartsTheBrokerAndForgetStopsIt(t *testing.T) {
	if testing.Short() {
		t.Skip("builds brig-broker")
	}
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	sandbox := Sandbox{ID: "brig-a", Profile: "claude-code",
		Routes: []Route{{Policy: "p", Route: presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "claude-credentials")}}}
	b, err := Register(dir, sandbox)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = b.Client.Stop(false) })
	pid, ok := livePID(dir)
	if !ok || pid != b.Status.PID || b.Status.Port == 0 {
		t.Fatalf("pid file %d %v, status %+v", pid, ok, b.Status)
	}
	// Its own session: a hangup of brig's terminal does not reach it.
	out, err := exec.Command("ps", "-o", "pgid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatal(err)
	}
	if pgid, _ := strconv.Atoi(strings.TrimSpace(string(out))); pgid != pid {
		t.Errorf("the broker's process group is %d, want its own %d", pgid, pid)
	}
	for _, name := range []string{HostKeyName, CAKeyName, AuditName, SocketName, PortName} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	// The host key never goes on the command line.
	key, err := os.ReadFile(filepath.Join(dir, HostKeyName))
	if err != nil {
		t.Fatal(err)
	}
	args, err := exec.Command("ps", "-ww", "-o", "args=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{string(key), hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key),
		base64.RawURLEncoding.EncodeToString(key)} {
		if strings.Contains(string(args), form) {
			t.Errorf("the broker's command line holds the host key: %q", args)
		}
	}
	if strings.TrimSpace(string(args)) != os.Getenv(BinEnv)+" --dir "+dir {
		t.Errorf("the broker's command line is %q", args)
	}
	// A second registration reuses it.
	again, err := Register(dir, Sandbox{ID: "brig-b", Profile: "claude-code", Routes: sandbox.Routes})
	if err != nil || again.Status.PID != pid {
		t.Fatalf("the second run started another broker: %+v %v", again, err)
	}
	if _, err := again.Client.Mint(MintRequest{Sandbox: "brig-a", Route: "anthropic"}); err != nil {
		t.Fatal(err)
	}
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := livePID(dir); !ok {
		t.Fatal("the broker stopped with a sandbox still registered")
	}
	if err := Forget(dir, "brig-b"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := livePID(dir); !ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := livePID(dir); ok {
		t.Fatal("the broker did not stop when the last sandbox was forgotten")
	}
	if _, err := (Client{Socket: filepath.Join(dir, SocketName)}).Status(); !errors.Is(err, ErrNotRunning) {
		t.Errorf("status after the stop = %v", err)
	}
	// The port is kept for the next start.
	if blob, err := os.ReadFile(filepath.Join(dir, PortName)); err != nil ||
		strings.TrimSpace(string(blob)) != strconv.Itoa(b.Status.Port) {
		t.Errorf("port file %q %v, want %d", blob, err, b.Status.Port)
	}
}

// brokerBinary is brig-broker built from this tree, once per test binary.
var brokerBinary = struct {
	once sync.Once
	path string
	err  error
}{}

// TestMain removes the brig-broker the tests built. Tests share it, so no
// one test's cleanup can.
func TestMain(m *testing.M) {
	code := m.Run()
	if brokerBinary.path != "" {
		_ = os.RemoveAll(filepath.Dir(brokerBinary.path))
	}
	os.Exit(code)
}

// setBroker points BinEnv at a brig-broker built from this tree, and
// BRIG_STATE_DIR at a fresh directory short enough for a unix socket.
func setBroker(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds brig-broker")
	}
	brokerBinary.once.Do(func() {
		dir, err := os.MkdirTemp("", "bib")
		if err != nil {
			brokerBinary.err = err
			return
		}
		brokerBinary.path = filepath.Join(dir, "brig-broker")
		out, err := exec.Command("go", "build", "-o", brokerBinary.path, "github.com/brig-sh/brig/cmd/brig-broker").CombinedOutput()
		if err != nil {
			brokerBinary.err = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if brokerBinary.err != nil {
		t.Fatal(brokerBinary.err)
	}
	tmp, err := os.MkdirTemp("", "bi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	t.Setenv(BinEnv, brokerBinary.path)
	t.Setenv("BRIG_STATE_DIR", filepath.Join(tmp, "state"))
	return tmp
}

func claudeSandbox(t *testing.T, id string) Sandbox {
	return Sandbox{ID: id, Profile: "claude-code",
		Routes: []Route{{Policy: "p", Route: presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "claude-credentials")}}}
}

// stopBroker stops the broker serving dir, if any.
func stopBroker(dir string) {
	_, _ = (Client{Socket: filepath.Join(dir, SocketName)}).Stop(false)
	waitExit(dir)
}

// Runs started at once on a fresh host start one broker, and all of them
// register with it on the one port it bound and recorded.
func TestConcurrentRegistrationsStartOneBroker(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	const n = 12
	var wg sync.WaitGroup
	ports := make([]int, n)
	pids := make([]int, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := Register(dir, claudeSandbox(t, fmt.Sprintf("brig-%d", i)))
			if err != nil {
				errs[i] = err
				return
			}
			ports[i], pids[i] = b.Status.Port, b.Status.PID
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("registration %d failed: %v", i, err)
		}
	}
	for i := range ports {
		if ports[i] != ports[0] || pids[i] != pids[0] || ports[0] == 0 {
			t.Fatalf("the runs found different brokers: ports %v pids %v", ports, pids)
		}
	}
	if port, err := recordedPort(dir); err != nil || port != ports[0] {
		t.Errorf("the port file holds %d (%v), and the broker bound %d", port, err, ports[0])
	}
	st, err := (Client{Socket: filepath.Join(dir, SocketName)}).Status()
	if err != nil || len(st.Sandboxes) != n {
		t.Errorf("the broker serves %v (%v), want all %d sandboxes", st.Sandboxes, err, n)
	}
	t.Logf("%d concurrent registrations: one broker, pid %d, port %d", n, pids[0], ports[0])
}

// The recorded port is the one the broker binds at every start. When another process
// holds it, brig refuses the run, starts nothing, and says why.
func TestRegisterRefusesWhenThePortIsHeld(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	squatter, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = squatter.Close() }()
	port := squatter.Addr().(*net.TCPAddr).Port
	if err := prepareDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PortName), []byte(fmt.Sprintf("%d\n", port)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Register(dir, claudeSandbox(t, "brig-a"))
	var held *PortHeldError
	if !errors.As(err, &held) || held.Port != port || !strings.Contains(err.Error(), PortHeldMessage) {
		t.Fatalf("Register = %v, want the port-held refusal for %d", err, port)
	}
	t.Logf("refusal: %v", err)
	if _, ok := livePID(dir); ok {
		t.Error("a broker runs after the refusal")
	}
	if p, _ := recordedPort(dir); p != port {
		t.Errorf("the port file moved to %d", p)
	}
}

// brig refuses a host directory that is a link, before it writes anything
// through it.
func TestRegisterRefusesALinkedHostDirectory(t *testing.T) {
	tmp := setBroker(t)
	target := filepath.Join(tmp, "elsewhere")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(tmp, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(state, "host")); err != nil {
		t.Fatal(err)
	}
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Register(dir, claudeSandbox(t, "brig-a")); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("Register through a linked host directory = %v", err)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("brig wrote through the link: %v", entries)
	}
}

// A username from the policy is quoted in the credential helper, so the
// shell prints it and runs nothing.
func TestTheGitHelperQuotesTheUsername(t *testing.T) {
	r := presetRoute(t, "github", v1alpha1.PresetGitHubToken, "gh-token")
	r.Inject.BasicAuth.Username = "x';touch planted;'"
	got, err := (HostEndpoint{Transport: TransportBrigInternal}).GuestEnv("brig-a", []v1alpha1.Route{r},
		map[string]string{"github": "tok-g"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	helper := strings.TrimPrefix(vars(got)["GIT_CONFIG_VALUE_3"].Value, "!")
	dir := t.TempDir()
	cmd := exec.Command("/bin/sh", "-c", helper+` "$@"`, "sh", "get")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "BRIG_ROUTE_GITHUB_TOKEN=tok-g"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "username=x';touch planted;'\npassword=tok-g\n" {
		t.Errorf("the helper printed %q", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "planted")); err == nil {
		t.Error("the username ran a command")
	}
}

// The git helper reads the token from BRIG_ROUTE_<NAME>_TOKEN, with - read
// as _. A dot in the name ends the variable for the shell, so the helper of
// gh.x read $BRIG_ROUTE_GH and git sent the wrong password, and a_b shared
// the variable of a-b. The policy grammar refuses such a name, and GuestEnv
// refuses one that got past it.
func TestGuestEnvRefusesARouteNameThatIsNotOneVariable(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	for _, name := range []string{"gh.x", "a_b", "Gh", "gh x"} {
		r := presetRoute(t, "github", v1alpha1.PresetGitHubToken, "gh-token")
		r.Name = name
		if _, err := ep.GuestEnv("brig-a", []v1alpha1.Route{r}, map[string]string{name: "tok"}, nil, nil); err == nil {
			t.Errorf("GuestEnv accepted the route name %q", name)
		}
	}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "gh-x", v1alpha1.PresetGitHubToken, "gh-token")},
		map[string]string{"gh-x": "tok-g"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if v := env[TokenVar("gh-x")]; v.Name != "BRIG_ROUTE_GH_X_TOKEN" || v.Value != "tok-g" {
		t.Fatalf("the token variable of gh-x is %+v", v)
	}
	helper := strings.TrimPrefix(env["GIT_CONFIG_VALUE_3"].Value, "!")
	cmd := exec.Command("/bin/sh", "-c", helper+` "$@"`, "sh", "get")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "BRIG_ROUTE_GH=wrong", "BRIG_ROUTE_GH_X_TOKEN=tok-g"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(out), "password=tok-g\n") {
		t.Errorf("the helper of gh-x printed %q", out)
	}
}

// git entries the guest already gets are kept, and the routes' entries are
// numbered after them. A count that is not one is refused.
func TestGitEntriesAddToTheGuestsOwn(t *testing.T) {
	routes := []v1alpha1.Route{presetRoute(t, "github", v1alpha1.PresetGitHubToken, "gh-token")}
	own := []runtime.Var{{Name: "GIT_CONFIG_COUNT", Value: "2"}, {Name: "GIT_CONFIG_KEY_0", Value: "core.editor"}}
	got, err := (HostEndpoint{Transport: TransportBrigInternal}).GuestEnv("brig-a", routes, map[string]string{"github": "t"}, nil, own)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if env["GIT_CONFIG_COUNT"].Value != "6" || env["GIT_CONFIG_KEY_2"].Value == "" || env["GIT_CONFIG_KEY_5"].Value == "" {
		t.Errorf("count %q, keys 2 %q and 5 %q", env["GIT_CONFIG_COUNT"].Value, env["GIT_CONFIG_KEY_2"].Value,
			env["GIT_CONFIG_KEY_5"].Value)
	}
	if _, ok := env["GIT_CONFIG_KEY_0"]; ok {
		t.Error("a route entry took the guest's own key 0")
	}
	bad := []runtime.Var{{Name: "GIT_CONFIG_COUNT", Value: "two"}}
	if _, err := (HostEndpoint{Transport: TransportBrigInternal}).GuestEnv("brig-a", routes, map[string]string{"github": "t"}, nil, bad); err == nil {
		t.Error("a GIT_CONFIG_COUNT that is not a count was accepted")
	}
}

// registered is what the broker serving dir reports it serves, or nil when
// none answers.
func registered(t *testing.T, dir string) []string {
	t.Helper()
	st, err := (Client{Socket: filepath.Join(dir, SocketName)}).Status()
	if errors.Is(err, ErrNotRunning) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return st.Sandboxes
}

// brig stop and brig rm revoke a sandbox's tokens whatever locale they run
// under. The broker records its start time under the locale brig started it
// with, and a later brig can run under another one.
func TestForgetRevokesUnderAnotherLocale(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_TIME", "")
	for _, id := range []string{"brig-a", "brig-b"} {
		if _, err := Register(dir, claudeSandbox(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("LC_ALL", "el_GR.UTF-8")
	t.Setenv("LC_TIME", "el_GR.UTF-8")
	if _, ok := Running(dir); !ok {
		t.Error("under another locale, brig does not see the running broker")
	}
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if got := registered(t, dir); strings.Join(got, " ") != "brig-b" {
		t.Errorf("after forgetting brig-a under another locale the broker serves %v, want [brig-b]", got)
	}
}

// A sandbox name can be longer than 64 bytes. A routed run under such a
// name registers, mints and is forgotten like any other.
func TestALongSandboxNameRegisters(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	id := "brig-routed-payment-service-refactor-for-the-q4-billing-migration-x"
	if len(id) != 67 {
		t.Fatalf("the name is %d bytes", len(id))
	}
	b, err := Register(dir, claudeSandbox(t, id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Client.Mint(MintRequest{Sandbox: id, Route: "anthropic"}); err != nil {
		t.Fatal(err)
	}
	if err := Forget(dir, id); err != nil {
		t.Fatal(err)
	}
	waitExit(dir)
	if _, ok := livePID(dir); ok {
		t.Error("the broker did not stop when its one sandbox was forgotten")
	}
}

// A registration the broker refuses leaves no broker behind that this run
// started: nothing would ever forget a sandbox that was never registered.
func TestAFailedRegistrationStopsTheBrokerItStarted(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	if _, err := Register(dir, claudeSandbox(t, "brig a")); err == nil {
		t.Fatal("a sandbox id with a space was registered")
	}
	waitExit(dir)
	if pid, ok := livePID(dir); ok {
		t.Errorf("the broker this run started, pid %d, still runs with nothing registered", pid)
	}
	// A broker another run is using keeps running.
	if _, err := Register(dir, claudeSandbox(t, "brig-b")); err != nil {
		t.Fatal(err)
	}
	if _, err := Register(dir, claudeSandbox(t, "brig a")); err == nil {
		t.Fatal("a sandbox id with a space was registered")
	}
	if got := registered(t, dir); strings.Join(got, " ") != "brig-b" {
		t.Errorf("after a refused registration beside brig-b the broker serves %v", got)
	}
}

// ForgetAll removes every registration the broker holds, including one no
// runtime lists, and the broker stops.
func TestForgetAllRevokesEveryRegistration(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	if got, err := ForgetAll(dir); err != nil || len(got) != 0 {
		t.Fatalf("ForgetAll with no broker = %v, %v", got, err)
	}
	for _, id := range []string{"brig-a", "brig-unlisted"} {
		if _, err := Register(dir, claudeSandbox(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ForgetAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "brig-a brig-unlisted" {
		t.Errorf("ForgetAll removed %v, want both sandboxes", got)
	}
	waitExit(dir)
	if _, ok := livePID(dir); ok {
		t.Error("the broker still runs after ForgetAll")
	}
}

// Forget asks the broker's socket even when the pid file names no live
// broker: a pid check that is wrong must not leave every token working.
func TestForgetAsksTheSocketWhateverThePidFileSays(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	for _, id := range []string{"brig-a", "brig-b"} {
		if _, err := Register(dir, claudeSandbox(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, PIDName), []byte(PIDLine(os.Getpid(), "0.0")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := livePID(dir); ok {
		t.Fatal("the rewritten pid file is live")
	}
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if got := registered(t, dir); strings.Join(got, " ") != "brig-b" {
		t.Errorf("with a pid file naming no broker, Forget left the broker serving %v", got)
	}
}

// Forget does not take the start lock, so another brig's Forget can stop an
// idle broker after Register found it and before it registered. The
// registration then finds no broker listening, and Register starts one, as
// it does for a broker that answered 503.
func TestRegisterOutlivesABrokerStoppedUnderIt(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	first, err := Register(dir, claudeSandbox(t, "brig-a"))
	if err != nil {
		t.Fatal(err)
	}
	stops := 0
	beforeAdd = func() {
		if stops > 0 {
			return
		}
		stops++
		// Another brig forgets the last sandbox, and the idle broker exits.
		if err := Forget(dir, "brig-a"); err != nil {
			t.Error(err)
		}
		waitExit(dir)
	}
	t.Cleanup(func() { beforeAdd = func() {} })
	b, err := Register(dir, claudeSandbox(t, "brig-b"))
	if err != nil {
		t.Fatalf("Register after the broker was stopped under it: %v", err)
	}
	if stops != 1 {
		t.Fatalf("the broker was stopped %d times, want once", stops)
	}
	if b.Status.PID == first.Status.PID {
		t.Errorf("Register returned the broker that stopped, pid %d", b.Status.PID)
	}
	if got := registered(t, dir); strings.Join(got, " ") != "brig-b" {
		t.Errorf("the broker serves %v, want brig-b", got)
	}
}

// A route in another mode hands the guest its session token in its preset's
// variable, and nothing that points at a route URL: no URL, no git
// configuration and no brig CA. An endpoint route beside it on brig.internal
// still gets the CA.
func TestGuestEnvOfARouteInAnotherModeIsTheTokenAlone(t *testing.T) {
	other := presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "claude-credentials")
	other.Mode = "relay"
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{other}, map[string]string{"anthropic": "tok-a"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "CLAUDE_CODE_OAUTH_TOKEN" || got[0].Value != "tok-a" || !got[0].Secret {
		t.Fatalf("GuestEnv = %+v, want the token alone", got)
	}
	gh := presetRoute(t, "github", v1alpha1.PresetGitHubToken, "gh-token")
	other.Guest.Git = &v1alpha1.GitGuest{InsteadOf: []string{"https://example.com/"}}
	got, err = ep.GuestEnv("brig-a", []v1alpha1.Route{other, gh},
		map[string]string{"anthropic": "tok-a", "github": "tok-g"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, v := range got {
		env[v.Name] = v.Value
	}
	if _, ok := env["ANTHROPIC_BASE_URL"]; ok {
		t.Error("the route in another mode got its route URL")
	}
	for name, v := range env {
		if strings.Contains(v, "/r/anthropic") || strings.Contains(v, "example.com") {
			t.Errorf("the route in another mode got %s=%s", name, v)
		}
	}
	if env["NODE_EXTRA_CA_CERTS"] != GuestCAPath || env["SSL_CERT_FILE"] != GuestCABundlePath || env["BRIG_ROUTE_GITHUB_TOKEN"] != "tok-g" {
		t.Errorf("the endpoint route beside it lost its CA or token: %v", env)
	}
}

// A refusal the user fixes by fixing a credential on the host is marked, so
// brig can exit with the credentials status. Any other refusal is not.
func TestRefusedErrorKind(t *testing.T) {
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("credential") {
			w.Header().Set(RefusalHeader, RefusalCredential)
		}
		http.Error(w, "route aws: no", http.StatusFailedDependency)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := Client{Socket: sock}
	for path, want := range map[string]string{"/sandboxes?credential": "credential", "/sandboxes": ""} {
		err := c.call(http.MethodPost, path, Sandbox{ID: "brig-a"}, nil)
		var ref *RefusedError
		if !errors.As(err, &ref) {
			t.Fatalf("%s: %v, want a refusal", path, err)
		}
		if ref.Kind != want || ref.Status != http.StatusFailedDependency || ref.Message != "route aws: no" {
			t.Errorf("%s: %+v, want kind %q", path, ref, want)
		}
	}
}

// The aws route is handed the container-credentials pointer on the
// link-local address in plain HTTP, its token, and the region the broker read
// from the profile under both names the SDKs read. The SDKs' container
// provider ignores AWS_CA_BUNDLE, so the guest is not handed one.
func TestGuestEnvAWSRoute(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "aws", v1alpha1.PresetAWS, "aws")},
		map[string]string{"aws": "t"}, map[string]string{"aws": "eu-west-1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if env["AWS_CONTAINER_CREDENTIALS_FULL_URI"].Value != "http://169.254.170.2/brig-a/r/aws" {
		t.Errorf("uri = %q", env["AWS_CONTAINER_CREDENTIALS_FULL_URI"].Value)
	}
	if tok := env["AWS_CONTAINER_AUTHORIZATION_TOKEN"]; tok.Value != "t" || !tok.Secret {
		t.Errorf("token = %+v, want t marked Secret", tok)
	}
	for _, name := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		if env[name].Value != "eu-west-1" {
			t.Errorf("%s = %q, want eu-west-1", name, env[name].Value)
		}
	}
	if v, ok := env["AWS_CA_BUNDLE"]; ok {
		t.Errorf("AWS_CA_BUNDLE = %q, want it unset", v.Value)
	}
}

// The link-local URL is for a route that vends alone. An endpoint route beside
// it keeps its URL on brig.internal and the CA variables, and the aws route
// is not handed a URL on brig.internal.
func TestGuestEnvAnEndpointRouteBesideAWSKeepsBrigInternal(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{
		presetRoute(t, "aws", v1alpha1.PresetAWS, "aws"),
		presetRoute(t, "anthropic", v1alpha1.PresetAnthropicAPIKey, "k"),
	}, map[string]string{"aws": "t", "anthropic": "u"}, map[string]string{"aws": "eu-west-1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if v := env["ANTHROPIC_BASE_URL"].Value; v != "https://brig.internal/brig-a/r/anthropic" {
		t.Errorf("ANTHROPIC_BASE_URL = %q", v)
	}
	if env["SSL_CERT_FILE"].Value != GuestCABundlePath || env["NODE_EXTRA_CA_CERTS"].Value != GuestCAPath {
		t.Errorf("the endpoint route lost the CA variables: %+v", got)
	}
	for name, v := range env {
		if strings.Contains(v.Value, "169.254.170.2") && name != "AWS_CONTAINER_CREDENTIALS_FULL_URI" {
			t.Errorf("%s = %q names the link-local address", name, v.Value)
		}
		if strings.Contains(v.Value, "/r/aws") && strings.HasPrefix(v.Value, "https://") {
			t.Errorf("%s = %q reaches the aws route on brig.internal", name, v.Value)
		}
	}
	if _, ok := env["AWS_CA_BUNDLE"]; ok {
		t.Errorf("AWS_CA_BUNDLE is set: %+v", got)
	}
}

// No run gets AWS_CA_BUNDLE: the AWS SDKs' container provider ignores it, and
// the aws route is reached in plain HTTP. This guards against it coming back
// for a run without an aws route; TestGuestEnvAWSRoute covers one with it.
func TestGuestEnvNoCABundleWithoutAWS(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "anthropic", v1alpha1.PresetClaudeCode, "k")},
		map[string]string{"anthropic": "t"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := vars(got)["AWS_CA_BUNDLE"]; ok {
		t.Errorf("AWS_CA_BUNDLE is set for a run with no aws route: %+v", got)
	}
}

// A broker that named no region leaves the guest with a pointer and no
// region, which the SDKs refuse late and obscurely, so the run stops here.
func TestGuestEnvAWSNeedsRegion(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	for name, regions := range map[string]map[string]string{"nil": nil, "empty": {"aws": ""}} {
		_, err := ep.GuestEnv("brig-a", []v1alpha1.Route{presetRoute(t, "aws", v1alpha1.PresetAWS, "aws")},
			map[string]string{"aws": "t"}, regions, nil)
		if err == nil || !strings.Contains(err.Error(), "named no AWS region") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// Add runs the broker's aws calls, up to two per vending route and each
// bounded at 30s, so it waits longer than a call answered from memory.
func TestAddUsesLongerTimeout(t *testing.T) {
	oldCall, oldAdd := callTimeout, addTimeout
	callTimeout, addTimeout = 50*time.Millisecond, 2*time.Second
	t.Cleanup(func() { callTimeout, addTimeout = oldCall, oldAdd })
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := Client{Socket: sock}
	if _, err := c.Add(Sandbox{ID: "brig-a"}); err != nil {
		t.Errorf("Add with a slow broker: %v", err)
	}
	if _, err := c.Status(); err == nil {
		t.Error("Status waited past callTimeout")
	}
}

// Each route that vends adds its own two aws calls to the broker's answer.
// One fixed bound would cut off a run with two aws routes and a slow SSO
// refresh as "the broker did not answer", where the broker would have
// answered with keys or with the login to fix.
func TestAddTimeoutScalesWithVendingRoutes(t *testing.T) {
	oldCall, oldAdd, oldVend := callTimeout, addTimeout, vendTimeout
	callTimeout, addTimeout, vendTimeout = 50*time.Millisecond, 100*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { callTimeout, addTimeout, vendTimeout = oldCall, oldAdd, oldVend })
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// Longer than one vending route is given, shorter than two.
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(700 * time.Millisecond)
		_, _ = w.Write([]byte(`{}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := Client{Socket: sock}
	aws := func(name string) Route {
		return Route{Policy: "aws", Route: v1alpha1.Route{Name: name, Preset: v1alpha1.PresetAWS}}
	}
	plain := Route{Policy: "github", Route: v1alpha1.Route{Name: "github", Preset: v1alpha1.PresetGitHubToken}}
	if _, err := c.Add(Sandbox{ID: "brig-a", Routes: []Route{aws("aws"), plain, aws("aws2")}}); err != nil {
		t.Errorf("Add with two vending routes: %v", err)
	}
	if _, err := c.Add(Sandbox{ID: "brig-b", Routes: []Route{aws("aws"), plain}}); err == nil {
		t.Error("Add with one vending route waited for two")
	}
}

// A gcp route with a gcloud pointer is minted before the broker answers: one
// gcloud run and one tokeninfo call. The injector cannot tell a pointer from a
// raw token, so every route with services is given that time, or a slow mint
// comes back as "the broker did not answer" instead of the login to fix.
func TestAddTimeoutScalesWithGCPRoutes(t *testing.T) {
	oldCall, oldAdd, oldMint := callTimeout, addTimeout, mintTimeout
	callTimeout, addTimeout, mintTimeout = 50*time.Millisecond, 100*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { callTimeout, addTimeout, mintTimeout = oldCall, oldAdd, oldMint })
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// Longer than the bound with no gcp route, shorter than with one.
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := Client{Socket: sock}
	gcp := Route{Policy: "gcp", Route: gcpRoute(t, "storage")}
	plain := Route{Policy: "github", Route: v1alpha1.Route{Name: "github", Preset: v1alpha1.PresetGitHubToken}}
	if _, err := c.Add(Sandbox{ID: "brig-a", Routes: []Route{plain, gcp}}); err != nil {
		t.Errorf("Add with a gcp route: %v", err)
	}
	if _, err := c.Add(Sandbox{ID: "brig-b", Routes: []Route{plain}}); err == nil {
		t.Error("Add with no gcp route waited for a mint")
	}
}

func gcpRoute(t *testing.T, services ...string) v1alpha1.Route {
	r := v1alpha1.Route{Name: "gcp", Preset: v1alpha1.PresetGCP,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "gcp-secret"}}}
	for _, s := range services {
		r.Services = append(r.Services, v1alpha1.Service{Name: s})
	}
	return expand(t, r)
}

// gcloud reads one endpoint override per service, so each service the route
// names is pointed at its own path under the route URL. The trailing slash is
// required: gcloud joins request paths onto it.
func TestGuestEnvGCPRoute(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("sb", []v1alpha1.Route{gcpRoute(t, "storage", "cloudresourcemanager")},
		map[string]string{"gcp": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	want := map[string]string{
		"BRIG_GCP_URL":   "https://brig.internal/sb/r/gcp",
		"BRIG_GCP_TOKEN": "tok",
		"CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE":              "https://brig.internal/sb/r/gcp/storage/storage/v1/",
		"CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDRESOURCEMANAGER": "https://brig.internal/sb/r/gcp/cloudresourcemanager/",
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE":                   GuestCABundlePath,
		"CLOUDSDK_AUTH_ACCESS_TOKEN_FILE":                      GuestGCPTokenPath,
	}
	for k, v := range want {
		if env[k].Value != v {
			t.Errorf("%s = %q, want %q", k, env[k].Value, v)
		}
	}
	if _, ok := env["CLOUDSDK_API_ENDPOINT_OVERRIDES_COMPUTE"]; ok {
		t.Error("compute is not a service of the route but has an override")
	}
}

// The overrides come from the route's services, not from its guest block. A
// route with services and no guest block, which the preset does not make
// today, still points gcloud at the broker; without the overrides gcloud
// would call the public endpoints and fail with a DNS error that names no
// route.
func TestGuestEnvGCPRouteWithoutAGuestBlock(t *testing.T) {
	r := gcpRoute(t, "storage")
	r.Guest = nil
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("sb", []v1alpha1.Route{r}, map[string]string{"gcp": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://brig.internal/sb/r/gcp/storage/storage/v1/"
	if v := vars(got)["CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE"].Value; v != want {
		t.Errorf("CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE = %q, want %q", v, want)
	}
}

func TestGuestEnvGCPRouteAllServices(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("sb", []v1alpha1.Route{gcpRoute(t, "storage", "cloudresourcemanager", "compute", "logging", "iam")},
		map[string]string{"gcp": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	for k, v := range map[string]string{
		"COMPUTE": "https://brig.internal/sb/r/gcp/compute/compute/v1/",
		"LOGGING": "https://brig.internal/sb/r/gcp/logging/",
		"IAM":     "https://brig.internal/sb/r/gcp/iam/",
	} {
		if env["CLOUDSDK_API_ENDPOINT_OVERRIDES_"+k].Value != v {
			t.Errorf("%s = %q, want %q", k, env["CLOUDSDK_API_ENDPOINT_OVERRIDES_"+k].Value, v)
		}
	}
}

// Promise 2: the generated variables are URLs. Only the token variable
// carries the session token, and no value carries the credential behind it.
// GuestEnv sees the name of the route's secret and never its value, so this
// shows only that the name stays out of the guest. The broker test
// TestServicesRouteGuestNeverSeesTheGoogleToken is the one that proves the
// value never reaches the guest.
func TestGuestEnvGCPRouteHoldsNoSecret(t *testing.T) {
	const secret = "s3cret-gcp-credential"
	ep := HostEndpoint{Transport: TransportBrigInternal}
	r := gcpRoute(t, "storage", "iam")
	r.Credential = &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: secret}}
	got, err := ep.GuestEnv("sb", []v1alpha1.Route{r}, map[string]string{"gcp": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got {
		if strings.Contains(v.Value, secret) {
			t.Errorf("%s holds the credential", v.Name)
		}
		if v.Value == "tok" && v.Name != "BRIG_GCP_TOKEN" {
			t.Errorf("%s carries the session token", v.Name)
		}
	}
}

// gcloud reads its access token from a file alone, so the guest is pointed
// at the one wrap writes the route's session token to. The variable is that
// path, never the token, and the path does not depend on the transport, as
// the CA variable does.
func TestGuestEnvGCPRouteNamesTheTokenFile(t *testing.T) {
	for _, tr := range []Transport{TransportBrigInternal, TransportDivert} {
		got, err := HostEndpoint{Transport: tr}.GuestEnv("sb", []v1alpha1.Route{gcpRoute(t, "storage")},
			map[string]string{"gcp": "tok"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := vars(got)["CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"]
		if !ok || v.Value != GuestGCPTokenPath || v.Secret {
			t.Errorf("%s: CLOUDSDK_AUTH_ACCESS_TOKEN_FILE = %+v, want %s, not secret", tr, v, GuestGCPTokenPath)
		}
		if v.Value == "tok" {
			t.Errorf("%s: CLOUDSDK_AUTH_ACCESS_TOKEN_FILE carries the session token", tr)
		}
	}
}

// GCloudRoute names the route with services, which GuestEnv points gcloud
// at and whose token wrap writes to the file, and no other.
func TestGCloudRouteIsTheRouteWithServices(t *testing.T) {
	other := presetRoute(t, "anthropic", v1alpha1.PresetAnthropicAPIKey, "k")
	if name, ok := GCloudRoute([]v1alpha1.Route{other, gcpRoute(t, "storage")}); !ok || name != "gcp" {
		t.Errorf("GCloudRoute = %q, %v, want gcp", name, ok)
	}
	if name, ok := GCloudRoute([]v1alpha1.Route{other}); ok {
		t.Errorf("GCloudRoute = %q with no route with services", name)
	}
}

// A route with no services gets no override and no gcloud CA variable.
func TestGuestEnvRouteWithoutServicesHasNoOverrides(t *testing.T) {
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("sb", []v1alpha1.Route{presetRoute(t, "anthropic", v1alpha1.PresetAnthropicAPIKey, "k")},
		map[string]string{"anthropic": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got {
		if strings.HasPrefix(v.Name, "CLOUDSDK_") {
			t.Errorf("unexpected %s", v.Name)
		}
	}
}

// The gcloud CA variable names the brig CA, which the guest is handed for
// brig.internal alone. On another transport the overrides are still written
// and the CA variable, like the other CA variables, is not. wrap picks the
// divert only for a run with no endpoint route, so this pins the guard on
// GuestEnv's own input rather than a path a run takes today.
func TestGuestEnvGCPRouteNoCAOffBrigInternal(t *testing.T) {
	ep := HostEndpoint{Transport: TransportDivert}
	got, err := ep.GuestEnv("sb", []v1alpha1.Route{gcpRoute(t, "storage")},
		map[string]string{"gcp": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := vars(got)
	if _, ok := env["CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE"]; !ok {
		t.Error("the storage override is missing")
	}
	for _, name := range append([]string{"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"}, caEnv...) {
		if v, ok := env[name]; ok {
			t.Errorf("%s = %q off brig.internal", name, v.Value)
		}
	}
}

// gh's GH_HOST takes a host name, not a URL.
func TestGuestEnvFillsRouteHost(t *testing.T) {
	r := expand(t, v1alpha1.Route{Name: "github-api", Mode: v1alpha1.ModeHost,
		Upstream:   "https://api.github.com",
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "gh"}},
		Inject: &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
			Set: []v1alpha1.Header{{Name: "Authorization", Value: "Bearer {value}"}}}},
		Guest: &v1alpha1.Guest{Env: map[string]string{"GH_HOST": "{route.host}"}}})
	ep := HostEndpoint{Transport: TransportBrigInternal}
	got, err := ep.GuestEnv("brig-a", []v1alpha1.Route{r}, map[string]string{"github-api": "tok"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := vars(got)["GH_HOST"]; v.Value != "github-api.brig.internal" || v.Secret {
		t.Errorf("GH_HOST = %+v", v)
	}
}

// A running broker holds the revocations it loaded, whatever revoked.json
// says now, so Revocations and Reinstate ask the broker. A file removed by
// hand must not make them report that nothing is revoked.
func TestRevocationsAndReinstateAskARunningBroker(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	if _, err := Register(dir, claudeSandbox(t, "brig-keep")); err != nil {
		t.Fatal(err)
	}
	if _, err := Revoke(dir, "brig-a", RevokeRequest{Reason: "first"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, RevokedName)); err != nil {
		t.Fatal(err)
	}
	list, err := Revocations(dir)
	if err != nil || len(list) != 1 || list[0].ID != "brig-a" {
		t.Fatalf("Revocations with the file removed = %+v, %v, want brig-a from the running broker", list, err)
	}
	got, err := Reinstate(dir, "brig-a")
	if err != nil || !got.Reinstated {
		t.Fatalf("Reinstate with the file removed = %+v, %v, want it reinstated", got, err)
	}
	if list, err := Revocations(dir); err != nil || len(list) != 0 {
		t.Errorf("Revocations after the reinstatement = %+v, %v, want none", list, err)
	}
}

// A revocation scoped to a boot is lifted by ReinstateBoot, which starts a
// broker to read the file when none runs, as Reinstate does. A lasting one
// stays. With no broker and no revocation file there is nothing to lift, and
// no broker is started: a run sends the lift after every brig stop.
func TestReinstateBootLiftsOnlyABootRevocation(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	if got, err := ReinstateBoot(dir, "brig-a", time.Now()); err != nil || got.Reinstated {
		t.Fatalf("ReinstateBoot with nothing revoked = %+v, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, PIDName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReinstateBoot with nothing revoked started a broker: %v", err)
	}
	if _, err := Revoke(dir, "brig-a", RevokeRequest{Scope: ScopeBoot}); err != nil {
		t.Fatal(err)
	}
	if _, err := Revoke(dir, "brig-b", RevokeRequest{}); err != nil {
		t.Fatal(err)
	}
	waitExit(dir)
	if got, err := ReinstateBoot(dir, "brig-b", time.Now()); err != nil || got.Reinstated {
		t.Errorf("ReinstateBoot of a lasting revocation = %+v, %v, want nothing lifted", got, err)
	}
	if got, err := ReinstateBoot(dir, "brig-a", time.Now()); err != nil || !got.Reinstated {
		t.Errorf("ReinstateBoot of a boot revocation = %+v, %v, want it lifted", got, err)
	}
	list, err := Revocations(dir)
	if err != nil || len(list) != 1 || list[0].ID != "brig-b" {
		t.Errorf("Revocations = %+v, %v, want brig-b alone", list, err)
	}
}

// A call right after one that stopped the idle broker finds a broker that
// answers, never one on its way out. A host agent sends a revoke and reads
// the revocation back at once, and a run lifts a revocation and then asks
// the broker again. Each call here starts a broker and stops it, with no
// wait between them.
func TestACallRightAfterAnIdleStopIsNotReset(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	for i := 0; i < 50; i++ {
		if _, err := Revoke(dir, "brig-a", RevokeRequest{Scope: ScopeBoot}); err != nil {
			t.Fatalf("round %d: Revoke: %v", i, err)
		}
		if list, err := Revocations(dir); err != nil || len(list) != 1 {
			t.Fatalf("round %d: Revocations after the revoke = %+v, %v, want brig-a", i, list, err)
		}
		if got, err := ReinstateBoot(dir, "brig-a", time.Now()); err != nil || !got.Reinstated {
			t.Fatalf("round %d: ReinstateBoot = %+v, %v, want it lifted", i, got, err)
		}
		if list, err := Revocations(dir); err != nil || len(list) != 0 {
			t.Fatalf("round %d: Revocations after the lift = %+v, %v, want none", i, list, err)
		}
	}
}

// A stopping broker removes its pid file and then releases its lock. A broker
// started between the two loses the lock and exits, and the one it lost to
// never answers again, so brig starts another rather than wait for it. The
// test is the stopping broker: it holds the lock with no pid file, and
// releases it only once the broker brig started has said that it lost.
func TestAStartThatLosesToAStoppingBrokerStartsAgain(t *testing.T) {
	setBroker(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareDir(dir); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, LockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	type result struct {
		b   *Broker
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := Register(dir, claudeSandbox(t, "brig-a"))
		done <- result{b, err}
	}()
	var got result
	for lost := false; !lost; {
		select {
		case got = <-done:
			t.Fatalf("Register returned with the lock still held: %+v, %v", got.b, got.err)
		case <-time.After(10 * time.Millisecond):
			lost = strings.Contains(logSince(filepath.Join(dir, LogName), 0), "another broker is serving")
		}
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if got = <-done; got.err != nil {
		t.Fatalf("Register after the stopping broker released its lock: %v", got.err)
	}
	if pid, ok := livePID(dir); !ok || pid != got.b.Status.PID {
		t.Errorf("the pid file names %d %v, want the broker that answered, %d", pid, ok, got.b.Status.PID)
	}
}

// Each broker start runs is judged by its own words. One that fails after an
// earlier one lost the lock is reported as it failed, not taken for another
// that lost.
func TestABrokerThatFailsAfterALostStartIsReported(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(t.TempDir(), "brig-broker")
	script := "#!/bin/sh\nif [ -e \"$2/lost\" ]; then echo 'no key'; exit 1; fi\n" +
		": > \"$2/lost\"\necho 'another broker is serving'\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := start(stub, dir); err == nil || !strings.Contains(err.Error(), "exited: no key") {
		t.Errorf("start = %v, want the second broker's own error", err)
	}
}

// A broker that agreed to stop when idle still answers for a moment before it
// exits. A call that stopped it returns only once it is gone, so the next
// call starts or finds a live broker rather than one on its way out. The
// broker here exits 200ms after it agrees.
func TestACallThatStopsTheIdleBrokerWaitsForItToExit(t *testing.T) {
	var dir string
	var exited atomic.Bool
	dir, _ = controlServer(t, func(method, path string) (int, string) {
		switch path {
		case "/status":
			return 200, `{"pid":1}`
		case "/stop":
			time.AfterFunc(200*time.Millisecond, func() {
				_ = os.Remove(filepath.Join(dir, PIDName))
				exited.Store(true)
			})
			return 200, `{"stopping":true}`
		}
		return 404, "404 page not found\n"
	})
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PIDName), []byte(PIDLine(os.Getpid(), start)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Revocations(dir); err != nil {
		t.Fatal(err)
	}
	if !exited.Load() {
		t.Error("Revocations returned while the broker it stopped was still running")
	}
}

// A broker older than the boot scope does not serve the lift's path and
// answers the mux's own 404. It cannot hold a revocation scoped to a boot,
// since it refuses the scope, so there is nothing to lift, and a lasting
// revocation it holds is untouched.
func TestReinstateBootTakesAnOlderBrokersNotFoundAsNothing(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		switch path {
		case "/status":
			return 200, `{"pid":1}`
		case "/stop":
			return 200, `{"stopping":false}`
		}
		return 404, "404 page not found\n"
	})
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PIDName), []byte(PIDLine(os.Getpid(), start)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReinstateBoot(dir, "brig-a", time.Now())
	if err != nil || got.Reinstated {
		t.Fatalf("ReinstateBoot on an older broker = %+v, %v, want nothing lifted", got, err)
	}
	if got := strings.Join(calls(), "|"); !strings.Contains(got, "DELETE /revocations/brig-a/boot") ||
		strings.Contains(got, "DELETE /revocations/brig-a|") || strings.HasSuffix(got, "DELETE /revocations/brig-a") {
		t.Errorf("calls = %q, want the boot path alone", got)
	}
}

// controlServer answers the control calls of a fake broker on a socket in a
// short directory, and records "METHOD path" per request in order. answer
// gives the status and body per request.
func controlServer(t *testing.T, answer func(method, path string) (int, string)) (dir string, calls func() []string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path)
		mu.Unlock()
		status, body := answer(r.Method, r.URL.Path)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return dir, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestForgetRevokesServices(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		switch path {
		case "/sandboxes/brig-a":
			return 200, `{"removed":true,"remaining":1}`
		case "/services/sandboxes/brig-a":
			return 200, `{"removed":true,"remaining":2}`
		}
		return 200, `{"stopping":true}`
	})
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	want := "DELETE /sandboxes/brig-a|DELETE /services/sandboxes/brig-a"
	if got := strings.Join(calls(), "|"); got != want {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

// With only a service registered the routes answer counts nothing, and the
// services answer decides that the broker is idle.
func TestForgetStopsAnIdleBrokerHoldingOnlyAService(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		switch path {
		case "/sandboxes/brig-a":
			return 200, `{"removed":false,"remaining":0}`
		case "/services/sandboxes/brig-a":
			return 200, `{"removed":true,"remaining":0}`
		}
		return 200, `{"stopping":true}`
	})
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(), "|"); !strings.HasSuffix(got, "POST /stop") {
		t.Errorf("calls = %q, want the broker stopped", got)
	}
}

// A service that is left keeps the broker, though no route is.
func TestForgetKeepsABrokerThatStillServesAService(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		if path == "/sandboxes/brig-a" {
			return 200, `{"removed":true,"remaining":0}`
		}
		return 200, `{"removed":true,"remaining":1}`
	})
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	for _, c := range calls() {
		if c == "POST /stop" {
			t.Error("the broker was stopped with a service still registered")
		}
	}
}

func TestForgetOnABrokerWithoutServices(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		switch path {
		case "/sandboxes/brig-a":
			return 200, `{"removed":true,"remaining":0}`
		case "/services/sandboxes/brig-a":
			return 404, "not found"
		}
		return 200, `{"stopping":true}`
	})
	if err := Forget(dir, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(), "|"); !strings.HasSuffix(got, "POST /stop") {
		t.Errorf("calls = %q, want the idle broker stopped", got)
	}
}

// A refused routes removal does not leave the services in place, and both
// refusals are returned.
func TestForgetRevokesServicesWhenTheRoutesRefuse(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		if path == "/sandboxes/brig-a" {
			return 500, "routes broke"
		}
		return 500, "services broke"
	})
	err := Forget(dir, "brig-a")
	if err == nil || !strings.Contains(err.Error(), "routes broke") || !strings.Contains(err.Error(), "services broke") {
		t.Fatalf("Forget = %v, want both refusals", err)
	}
	if got := strings.Join(calls(), "|"); got != "DELETE /sandboxes/brig-a|DELETE /services/sandboxes/brig-a" {
		t.Errorf("calls = %q", got)
	}
}

// ForgetRoutes removes the routes alone. The broker counts routes and
// services in remaining, so a service still registered keeps it running,
// and a broker with nothing left is stopped.
func TestForgetRoutesLeavesServices(t *testing.T) {
	for _, c := range []struct {
		remaining int
		want      string
	}{
		{1, "DELETE /sandboxes/brig-a"},
		{0, "DELETE /sandboxes/brig-a|POST /stop"},
	} {
		dir, calls := controlServer(t, func(method, path string) (int, string) {
			if method == http.MethodDelete {
				return 200, fmt.Sprintf(`{"removed":true,"remaining":%d}`, c.remaining)
			}
			return 200, `{"stopping":true}`
		})
		if err := ForgetRoutes(dir, "brig-a"); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(calls(), "|"); got != c.want {
			t.Errorf("%d remaining: calls = %q, want %q", c.remaining, got, c.want)
		}
	}
}

// The broker's own 404s, a sandbox not registered for the kind and a kind it
// does not serve, leave nothing to revoke.
func TestForgetServiceTakesNotFoundAsNothing(t *testing.T) {
	for _, body := range []string{NotRegisteredMessage("echo", "brig-a") + "\n", NoServiceMessage("echo") + "\n"} {
		dir, calls := controlServer(t, func(method, path string) (int, string) {
			return 404, body
		})
		if err := ForgetService(dir, "echo", "brig-a"); err != nil {
			t.Fatalf("404 %q = %v, want nothing to revoke", body, err)
		}
		if got := strings.Join(calls(), "|"); got != "DELETE /services/echo/sandboxes/brig-a" {
			t.Errorf("calls = %q", got)
		}
	}
}

// A broker older than guest services does not have the path, and answers the
// mux's own 404. It lists no service registration, so there is nothing to
// revoke.
func TestForgetServiceTakesAnOlderBrokersNotFoundAsNothing(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		if path == "/status" {
			return 200, `{"sandboxes":["brig-a"]}`
		}
		return 404, "404 page not found\n"
	})
	if err := ForgetService(dir, "echo", "brig-a"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(), "|"); got != "DELETE /services/echo/sandboxes/brig-a|GET /status" {
		t.Errorf("calls = %q", got)
	}
}

// A 404 the broker did not explain is not taken as nothing to revoke: a
// broker that lists the sandbox for the kind, or that answers 404 in other
// words, still serves the token, and so does one that answers 500.
func TestForgetServiceFailsClosed(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		listed string
	}{
		{"unrouted path, sandbox listed", 404, "404 page not found\n", `{"services":{"echo":["brig-a"]}}`},
		{"404 in other words", 404, "not found\n", `{}`},
		{"server error", 500, "boom\n", `{}`},
	} {
		dir, _ := controlServer(t, func(method, path string) (int, string) {
			if path == "/status" {
				return 200, c.listed
			}
			return c.status, c.body
		})
		if err := ForgetService(dir, "echo", "brig-a"); err == nil {
			t.Errorf("%s: ForgetService = nil, want an error", c.name)
		}
	}
}

// A kind that is not one path segment, or an id the broker would refuse, is
// refused before any call, so the request cannot reach another path.
func TestForgetServiceRefusesABadTarget(t *testing.T) {
	for _, c := range []struct{ kind, id string }{
		{"", "brig-a"}, {"a/b", "brig-a"}, {"echo", ""}, {"echo", ".."}, {"echo", "a/b"}, {"echo", "a?b"},
	} {
		dir, calls := controlServer(t, func(method, path string) (int, string) {
			return 200, `{"removed":true,"remaining":1}`
		})
		if err := ForgetService(dir, c.kind, c.id); err == nil {
			t.Errorf("ForgetService(%q, %q) = nil, want a refusal", c.kind, c.id)
		}
		if got := calls(); len(got) != 0 {
			t.Errorf("ForgetService(%q, %q) called %q", c.kind, c.id, got)
		}
	}
}

func TestForgetServiceStopsAnIdleBroker(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		if method == http.MethodDelete {
			return 200, `{"removed":true,"remaining":0}`
		}
		return 200, `{"stopping":true}`
	})
	if err := ForgetService(dir, "echo", "brig-a"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(), "|"); got != "DELETE /services/echo/sandboxes/brig-a|POST /stop" {
		t.Errorf("calls = %q", got)
	}
}

// A sandbox with only a service registered is in the status under Services
// alone. ForgetAll revokes it too, and the broker stops with it gone.
func TestForgetAllRevokesAServiceOnlySandbox(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		switch {
		case path == "/status":
			return 200, `{"sandboxes":["brig-a"],"services":{"echo":["brig-a","brig-b"]}}`
		case method == http.MethodDelete:
			return 200, `{"removed":true,"remaining":0}`
		}
		return 200, `{"stopping":true}`
	})
	got, err := ForgetAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "brig-a brig-b" {
		t.Errorf("ForgetAll removed %v, want brig-a and brig-b", got)
	}
	want := "GET /status|DELETE /sandboxes/brig-a|DELETE /services/sandboxes/brig-a|" +
		"DELETE /sandboxes/brig-b|DELETE /services/sandboxes/brig-b|POST /stop"
	if c := strings.Join(calls(), "|"); c != want {
		t.Errorf("calls = %q, want %q", c, want)
	}
}

// A guest service may keep its state under BRIG_STATE_DIR, which the broker
// must find where brig does. Nothing else of brig's environment is passed.
func TestBrokerEnvCarriesTheStateDir(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", "/tmp/brig-state")
	t.Setenv("BRIG_POLICY_DIR", "/tmp/brig-policies")
	env := brokerEnv()
	if !slices.Contains(env, "BRIG_STATE_DIR=/tmp/brig-state") {
		t.Errorf("brokerEnv = %q, want BRIG_STATE_DIR", env)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "BRIG_POLICY_DIR=") {
			t.Errorf("brokerEnv passes %s", kv)
		}
	}
}

// The broker opens the secret store, so it must be told which one. Without
// the settings it opens the system keyring on a host that chose another
// store, which is the fallback the setting promises never happens.
func TestBrokerEnvCarriesTheSecretStoreSettings(t *testing.T) {
	set := map[string]string{"BRIG_SECRET_STORE": "gcp-secret-manager",
		"BRIG_SECRET_STORE_GCP_PROJECT": "my-project", "BRIG_SECRET_STORE_PREFIX": "brigprod"}
	for k, v := range set {
		t.Setenv(k, v)
	}
	env := brokerEnv()
	for k, v := range set {
		if !slices.Contains(env, k+"="+v) {
			t.Errorf("brokerEnv = %q, want %s=%s", env, k, v)
		}
	}
}

// The broker passes the proxy and trust-store variables on to the MCP
// credential helper, which reaches the network as brig does. They reach the
// broker under the helper's prefix alone: under their own names Go would
// read them for the broker's own transports and roots.
func TestBrokerEnvCarriesProxyAndTrustStore(t *testing.T) {
	set := map[string]string{"HTTPS_PROXY": "http://proxy:3128", "HTTP_PROXY": "http://proxy:3128",
		"NO_PROXY": "corp", "https_proxy": "http://proxy:3128", "http_proxy": "http://proxy:3128",
		"no_proxy": "corp", "SSL_CERT_FILE": "/etc/ca.pem", "SSL_CERT_DIR": "/etc/certs"}
	for k, v := range set {
		t.Setenv(k, v)
	}
	env := brokerEnv()
	for k, v := range set {
		if !slices.Contains(env, HelperEnvPrefix+k+"="+v) {
			t.Errorf("brokerEnv = %q, want %s%s", env, HelperEnvPrefix, k)
		}
	}
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := set[name]; ok {
			t.Errorf("brokerEnv passes %s to the broker under its own name", kv)
		}
	}
}

// The MCP calls go to their own endpoints, apart from the routes', so a
// route endpoint never takes an MCP registration.
func TestClientMCPPaths(t *testing.T) {
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		switch method + " " + path {
		case "POST /mcp/sandboxes":
			return 200, `{"divertSocket":"/x/sock","ca":"PEM"}`
		case "POST /mcp/tokens":
			return 200, `{"token":"fake-mcp-token"}`
		}
		return 404, "no such endpoint"
	})
	c := Client{Socket: filepath.Join(dir, SocketName)}
	srv := v1alpha1.MCPServer{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "nofire-token"}},
		Tools:      &v1alpha1.MCPTools{Allow: []string{"*"}}}
	added, err := c.AddMCP(MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []MCPServer{{Policy: "nofire", Server: srv}}, BrigInternal: "192.168.64.1"})
	if err != nil {
		t.Fatal(err)
	}
	if added.DivertSocket != "/x/sock" || added.CA != "PEM" {
		t.Errorf("add mcp = %+v", added)
	}
	tok, err := c.MintMCP(MCPMintRequest{Sandbox: "brig-a", Session: "s1", TTLSeconds: 60})
	if err != nil || tok != "fake-mcp-token" {
		t.Fatalf("mint mcp = %q, %v", tok, err)
	}
	if got, want := strings.Join(calls(), "|"), "POST /mcp/sandboxes|POST /mcp/tokens"; got != want {
		t.Fatalf("calls = %q, want %q", got, want)
	}
}

// An empty MCP token is an error, not a token.
func TestMintMCPRefusesAnEmptyToken(t *testing.T) {
	dir, _ := controlServer(t, func(string, string) (int, string) { return 200, `{"token":""}` })
	if _, err := (Client{Socket: filepath.Join(dir, SocketName)}).MintMCP(MCPMintRequest{Sandbox: "brig-a"}); err == nil {
		t.Error("an empty mcp token was taken")
	}
}

// RegisterMCP starts the broker as Register does, and the broker hands back
// the divert socket and the CA a sandbox reaches brig.internal by. The
// registry's removal of kind mcp revokes it, and stops the idle broker.
func TestRegisterMCPStartsTheBroker(t *testing.T) {
	setBroker(t)
	// The divert socket is a unix socket under the state directory, and the
	// temporary directory of macOS is too long for its path.
	short, err := os.MkdirTemp("/tmp", "bm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	t.Setenv("BRIG_STATE_DIR", short)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopBroker(dir) })
	srv := v1alpha1.MCPServer{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
		Credential: &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "nofire-token"}},
		Tools:      &v1alpha1.MCPTools{Allow: []string{"*"}}}
	b, resp, err := RegisterMCP(dir, MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []MCPServer{{Policy: "nofire", Server: srv}}, BrigInternal: "198.18.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.DivertSocket == "" || resp.CA == "" {
		t.Errorf("RegisterMCP answer = %+v, want a divert socket and the CA", resp)
	}
	if _, err := b.Client.MintMCP(MCPMintRequest{Sandbox: "brig-a"}); err != nil {
		t.Fatal(err)
	}
	st, err := b.Client.Status()
	if err != nil || !slices.Equal(st.Services["mcp"], []string{"brig-a"}) {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if err := ForgetService(dir, "mcp", "brig-a"); err != nil {
		t.Fatal(err)
	}
	// Nothing else was registered, so the broker is stopping or gone, and
	// mints nothing either way. A broker closing its control socket can
	// answer with a bare EOF, which is gone as well; only a refusal from a
	// broker that kept running, or a token, is a failure.
	tok, err := b.Client.MintMCP(MCPMintRequest{Sandbox: "brig-a"})
	var ref *RefusedError
	if err == nil || tok != "" || (errors.As(err, &ref) && !stopping(err)) {
		t.Errorf("an mcp token after ForgetService = %q, %v, want the broker stopped", tok, err)
	}
}

// A broker an older brig started has no MCP endpoint, and its mux answers a
// bare 404. The refusal says that the broker predates MCP servers and how to
// replace it, rather than "404 page not found".
func TestAddMCPOnABrokerWithoutMCP(t *testing.T) {
	dir, _ := controlServer(t, func(method, path string) (int, string) {
		return http.StatusNotFound, "404 page not found\n"
	})
	c, _ := controlClient(dir)
	_, err := c.AddMCP(MCPSandbox{ID: "brig-a", Profile: "claude-code", BrigInternal: "192.168.64.1"})
	if err == nil || !strings.Contains(err.Error(), "does not serve MCP servers") ||
		!strings.Contains(err.Error(), "brig stop") {
		t.Errorf("AddMCP on a broker without MCP = %v, want a refusal that names the old broker and the fix", err)
	}
	// Another 404, such as a refused sandbox, keeps the broker's words.
	dir, _ = controlServer(t, func(method, path string) (int, string) {
		return http.StatusNotFound, "sandbox brig-a has no mcp server registered\n"
	})
	c, _ = controlClient(dir)
	_, err = c.AddMCP(MCPSandbox{ID: "brig-a", Profile: "claude-code", BrigInternal: "192.168.64.1"})
	if err == nil || strings.Contains(err.Error(), "does not serve MCP servers") {
		t.Errorf("another 404 = %v, want the broker's own words", err)
	}
}

// liveFakeBroker is a fake broker on a socket of its own whose pid file names
// this process, so ensure takes it as running. Its status answers status.
func liveFakeBroker(t *testing.T, status string) (dir string, calls func() []string) {
	t.Helper()
	return liveFakeBrokerAnswering(t, status, 500, "unexpected")
}

// liveFakeBrokerAnswering is liveFakeBroker whose every other request gets
// code and body.
func liveFakeBrokerAnswering(t *testing.T, status string, code int, body string) (dir string, calls func() []string) {
	t.Helper()
	dir, calls = controlServer(t, func(method, path string) (int, string) {
		if method == http.MethodGet && path == "/status" {
			return 200, status
		}
		return code, body
	})
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PIDName), []byte(PIDLine(os.Getpid(), start)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, calls
}

// setStore sets the three secret store settings of this process, "" for
// unset.
func setStore(t *testing.T, store, project, prefix string) {
	t.Setenv("BRIG_SECRET_STORE", store)
	t.Setenv("BRIG_SECRET_STORE_GCP_PROJECT", project)
	t.Setenv("BRIG_SECRET_STORE_PREFIX", prefix)
}

// The broker opens its secret store once, at start. A run whose settings
// name another store is refused the running broker at registration, with an error that names
// the setting and both values, rather than having its credentials served
// from, and renewed into, the other store. The broker is not stopped.
func TestARunIsRefusedABrokerOnAnotherSecretStore(t *testing.T) {
	status := fmt.Sprintf(`{"pid":%d,"port":1,"sandboxes":["brig-a"],"secretStore":{"BRIG_SECRET_STORE":"gcp-secret-manager",`+
		`"BRIG_SECRET_STORE_GCP_PROJECT":"my-project","BRIG_SECRET_STORE_PREFIX":"web1"}}`, os.Getpid())
	for name, tc := range map[string]struct {
		store, project, prefix string
		want                   []string
	}{
		"keyring":     {"", "", "", []string{"BRIG_SECRET_STORE=gcp-secret-manager", "BRIG_SECRET_STORE unset"}},
		"keyring set": {"keyring", "", "", []string{"BRIG_SECRET_STORE=gcp-secret-manager", "BRIG_SECRET_STORE=keyring"}},
		"project":     {"gcp-secret-manager", "other-project", "web1", []string{"BRIG_SECRET_STORE_GCP_PROJECT=my-project", "BRIG_SECRET_STORE_GCP_PROJECT=other-project"}},
		"prefix":      {"gcp-secret-manager", "my-project", "web2", []string{"BRIG_SECRET_STORE_PREFIX=web1", "BRIG_SECRET_STORE_PREFIX=web2"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, calls := liveFakeBroker(t, status)
			setStore(t, tc.store, tc.project, tc.prefix)
			b, _, err := register(dir, func(Client) (AddResponse, error) {
				t.Error("the sandbox was registered with a broker on another store")
				return AddResponse{}, nil
			})
			if err == nil {
				t.Fatalf("register handed over a broker on another store: %+v", b)
			}
			for _, want := range append(tc.want, "Stop the running sandboxes") {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error %q does not say %q", err, want)
				}
			}
			if got := strings.Join(calls(), "|"); got != "GET /status" {
				t.Errorf("calls = %q, want the status alone: the running broker is not stopped", got)
			}
		})
	}
}

// A run whose settings match the running broker's is handed it. keyring and
// unset are one store, and a broker from an older brig, which records no
// settings, counts as started with all of them unset.
func TestARunReusesABrokerOnTheSameSecretStore(t *testing.T) {
	gcp := fmt.Sprintf(`{"pid":%d,"port":1,"secretStore":{"BRIG_SECRET_STORE":"gcp-secret-manager",`+
		`"BRIG_SECRET_STORE_GCP_PROJECT":"my-project","BRIG_SECRET_STORE_PREFIX":"web1"}}`, os.Getpid())
	keyring := fmt.Sprintf(`{"pid":%d,"port":1,"secretStore":{"BRIG_SECRET_STORE":"keyring"}}`, os.Getpid())
	older := fmt.Sprintf(`{"pid":%d,"port":1}`, os.Getpid())
	keyringWith := fmt.Sprintf(`{"pid":%d,"port":1,"secretStore":{"BRIG_SECRET_STORE_GCP_PROJECT":"other-project",`+
		`"BRIG_SECRET_STORE_PREFIX":"web2"}}`, os.Getpid())
	for name, tc := range map[string]struct {
		status                 string
		store, project, prefix string
	}{
		"same remote store":        {gcp, "gcp-secret-manager", "my-project", "web1"},
		"keyring and unset":        {keyring, "", "", ""},
		"older broker and unset":   {older, "", "", ""},
		"older broker and keyring": {older, "keyring", "", ""},
		// The keyring ignores the project and the prefix, so with the keyring
		// on both sides they do not make another store.
		"keyring with a project and a prefix": {keyringWith, "", "my-project", "web1"},
		"keyring and a stray prefix":          {keyring, "keyring", "", "web2"},
		"older broker and a stray project":    {older, "", "other-project", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := liveFakeBroker(t, tc.status)
			setStore(t, tc.store, tc.project, tc.prefix)
			b, _, err := register(dir, func(Client) (AddResponse, error) { return AddResponse{}, nil })
			if err != nil || b.Status.PID != os.Getpid() {
				t.Fatalf("register = %+v, %v; want the running broker", b, err)
			}
		})
	}
	// A broker from an older brig and a run that chose a remote store differ.
	dir, _ := liveFakeBroker(t, older)
	setStore(t, "gcp-secret-manager", "my-project", "web1")
	_, _, err := register(dir, func(Client) (AddResponse, error) { return AddResponse{}, nil })
	if err == nil || !strings.Contains(err.Error(), "BRIG_SECRET_STORE unset") {
		t.Fatalf("an older broker for a run on a remote store: %v, want a refusal", err)
	}
}

// ensure reports that it started a broker when it ran one, but start returns
// the status of whatever broker answers on the socket, which can be another
// broker that was already serving: the one it ran exits saying so. The store
// check runs for a started broker too, so such a broker on another store is
// refused, and nothing is registered with it or stopped.
func TestARunIsRefusedAnotherStoresBrokerThatAnsweredItsStart(t *testing.T) {
	status := fmt.Sprintf(`{"pid":%d,"port":1,"sandboxes":["brig-a"],"secretStore":{"BRIG_SECRET_STORE":"gcp-secret-manager",`+
		`"BRIG_SECRET_STORE_GCP_PROJECT":"my-project","BRIG_SECRET_STORE_PREFIX":"web1"}}`, os.Getpid())
	// No pid file: ensure finds no broker running and starts one.
	dir, calls := controlServer(t, func(method, path string) (int, string) {
		if method == http.MethodGet && path == "/status" {
			return 200, status
		}
		return 500, "unexpected"
	})
	stub := filepath.Join(t.TempDir(), "brig-broker")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho 'another broker is serving'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(BinEnv, stub)
	setStore(t, "", "", "")
	b, _, err := register(dir, func(Client) (AddResponse, error) {
		t.Error("the sandbox was registered with a broker on another store")
		return AddResponse{}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "BRIG_SECRET_STORE=gcp-secret-manager") {
		t.Fatalf("register = %+v, %v; want the store refusal", b, err)
	}
	for _, c := range calls() {
		if c != "GET /status" {
			t.Errorf("calls = %q, want status reads alone: the other broker is not stopped", calls())
		}
	}
}

// liveHandlerBroker is liveFakeBroker served by h.
func liveHandlerBroker(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PIDName), []byte(PIDLine(os.Getpid(), start)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The status brig compares and the registration are two requests, and
// another broker can take the socket between them. So a registration, of
// routes and of MCP servers alike, carries all three settings, an unset one
// empty, and a broker that refuses it as another store's gets the message a
// status that differs gets, with nothing of the refusal's wrapping.
func TestARegistrationCarriesTheSecretStoreSettings(t *testing.T) {
	refusal := SecretStoreMismatch(4242, map[string]string{"BRIG_SECRET_STORE": "gcp-secret-manager"}, nil).Error()
	for name, reg := range map[string]func(dir string) error{
		"routes": func(dir string) error {
			_, err := Register(dir, Sandbox{ID: "brig-a", Profile: "claude-code"})
			return err
		},
		"mcp": func(dir string) error {
			_, _, err := RegisterMCP(dir, MCPSandbox{ID: "brig-a", Profile: "claude-code", BrigInternal: "192.168.64.1"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var sent []string
			refuse := true
			dir := liveHandlerBroker(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					// The status read before the add: the same store.
					_, _ = fmt.Fprintf(w, `{"pid":%d,"port":1}`, os.Getpid())
					return
				}
				mu.Lock()
				sent = append(sent, r.Header.Values(SecretStoreHeader)...)
				no := refuse
				mu.Unlock()
				if no {
					w.Header().Set(RefusalHeader, RefusalStore)
					http.Error(w, refusal, http.StatusConflict)
					return
				}
				_, _ = w.Write([]byte("{}"))
			})
			setStore(t, "", "", "web2")
			if err := reg(dir); err == nil || err.Error() != refusal {
				t.Fatalf("register = %v, want the store refusal as it is: %q", err, refusal)
			}
			mu.Lock()
			refuse = false
			mu.Unlock()
			if err := reg(dir); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(sent) != 2 {
				t.Fatalf("the registrations sent %q, want the settings on each", sent)
			}
			for _, v := range sent {
				q, err := url.ParseQuery(v)
				if err != nil || len(q) != 3 || q.Get("BRIG_SECRET_STORE") != "" || q.Get("BRIG_SECRET_STORE_PREFIX") != "web2" ||
					!q.Has("BRIG_SECRET_STORE") || !q.Has("BRIG_SECRET_STORE_GCP_PROJECT") {
					t.Errorf("the registration sent %q, want all three settings, the unset ones empty", v)
				}
			}
		})
	}
}

// A revocation reaches the running broker whatever store it was started on.
// It reads no secret: it writes the revocation in the broker's directory. A
// shell without the run's settings, or a host agent started earlier with
// others, must still be able to cut a sandbox off, so the store check is the
// registration's alone. Refusing here would fail the kill switch while the
// sandbox kept its credentials.
func TestARevocationReachesABrokerOnAnotherSecretStore(t *testing.T) {
	status := fmt.Sprintf(`{"pid":%d,"port":1,"sandboxes":["brig-a"],"secretStore":{"BRIG_SECRET_STORE":"gcp-secret-manager",`+
		`"BRIG_SECRET_STORE_GCP_PROJECT":"my-project","BRIG_SECRET_STORE_PREFIX":"web1"}}`, os.Getpid())
	// The pid file names this process, so the fake is the running broker:
	// without it ensure would start a real one, with this call's own
	// settings, and the check under test would never be reached.
	dir, calls := liveFakeBrokerAnswering(t, status, 200, "{}")
	setStore(t, "", "", "")
	if _, err := Revoke(dir, "brig-a", RevokeRequest{}); err != nil {
		t.Fatalf("Revoke from a shell on another store: %v", err)
	}
	got := calls()
	if len(got) == 0 || got[0] != "GET /status" || !slices.Contains(got, "POST /sandboxes/brig-a/revoke") {
		t.Fatalf("calls = %q, want the running broker asked for its status and then sent the revocation", got)
	}
}
