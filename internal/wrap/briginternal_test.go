package wrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// testCA is a CA in the shape the broker makes: constrained to brig.internal
// alone. Made once, since key generation is slow under -race.
var testCA struct {
	once     sync.Once
	cert     string
	key      string
	loose    string
	keyBlock *pem.Block
}

func makeTestCAs() {
	testCA.once.Do(func() {
		mk := func(permitted []string) (string, *pem.Block) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				panic(err)
			}
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "test brig CA"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
				PermittedDNSDomainsCritical: len(permitted) > 0, PermittedDNSDomains: permitted}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if err != nil {
				panic(err)
			}
			kder, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				panic(err)
			}
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
				&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}
		}
		testCA.cert, testCA.keyBlock = mk([]string{injector.BrigInternal})
		testCA.key = string(pem.EncodeToMemory(testCA.keyBlock))
		testCA.loose, _ = mk(nil)
	})
}

// testBrigCA is the CA certificate the fake broker hands a brig.internal
// sandbox.
func testBrigCA() string {
	makeTestCAs()
	return testCA.cert
}

// hullRecorder is hull on hvi as far as a boot goes: its probe answers
// probe, its link-local probe answers linkLocal and counts linkLocalProbes,
// and it records the spec it was handed and boots nothing.
type hullRecorder struct {
	runtime.Runtime
	probe           error
	linkLocal       error
	linkLocalProbes int
	spec            *runtime.RunSpec
}

func (r *hullRecorder) Kind() string                          { return "hull" }
func (r *hullRecorder) Bin() string                           { return "hull" }
func (r *hullRecorder) Running(string) (bool, error)          { return false, nil }
func (r *hullRecorder) Remove(string) error                   { return nil }
func (r *hullRecorder) Stop(string) error                     { return nil }
func (r *hullRecorder) SandboxNetwork(string) (string, error) { return "", nil }
func (r *hullRecorder) ProbeBrigInternal() error              { return r.probe }
func (r *hullRecorder) ProbeLinkLocal() error {
	r.linkLocalProbes++
	return r.linkLocal
}
func (r *hullRecorder) BrigInternalAddr(string) (netip.Addr, error) {
	return netip.MustParseAddr("198.18.1.1"), nil
}
func (r *hullRecorder) Isolation(runtime.RunSpec) runtime.Isolation {
	return runtime.Isolation{Boundary: runtime.BoundaryVM, Detail: "hull, hvi backend"}
}
func (r *hullRecorder) Run(spec runtime.RunSpec) error {
	r.spec = &spec
	return errors.New("stub runtime: not booting")
}

// nerdctlRecorder is nerdctl on urunc as far as a boot goes, in the way
// hullRecorder is hull on hvi.
type nerdctlRecorder struct {
	hullRecorder
}

func (r *nerdctlRecorder) Kind() string { return "nerdctl" }
func (r *nerdctlRecorder) Bin() string  { return "nerdctl" }
func (r *nerdctlRecorder) Isolation(runtime.RunSpec) runtime.Isolation {
	return runtime.Isolation{Boundary: runtime.BoundaryVM, Detail: "nerdctl over containerd, io.containerd.urunc.v2"}
}

// shortStateDir points BRIG_STATE_DIR at a short directory. The divert socket
// is under it, and a unix socket path fits in 103 bytes.
func shortStateDir(t *testing.T) {
	t.Helper()
	short, err := os.MkdirTemp("", "bs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	t.Setenv("BRIG_STATE_DIR", short)
}

// claudeEndpoint binds claude-code to the Claude route in mode endpoint.
const claudeEndpoint = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential: {secretRef: {name: claude-credentials}}
`

// A route in mode endpoint on hull on hvi and on nerdctl reaches its guest at
// brig.internal. The broker is told the address the runtime answers the name
// with, and its socket is the one the runtime diverts that address to. The
// guest gets the route URL at brig.internal, its session token marked
// Secret, and the CA variables, and the CA the broker handed over is held
// for delivery.
func TestAnEndpointRunOnHviReachesBrigInternal(t *testing.T) {
	for _, c := range []struct {
		name string
		rt   runtime.Runtime
		hv   string
	}{
		{"hull on hvi", &hullRecorder{}, "hvi"},
		{"nerdctl", &nerdctlRecorder{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", c.hv)
			t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
			shortStateDir(t)
			cfg := routedConfig(t, claudeEndpoint, c.rt)
			shortStateDir(t)
			cfg.Verify = verify.Off
			broker := &fakeBroker{}
			cfg.broker = broker
			set, err := cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.EnsureRunning(set); err == nil || !strings.Contains(err.Error(), "not booting") {
				t.Fatalf("the run did not reach the runtime: %v", err)
			}
			var spec *runtime.RunSpec
			switch rt := c.rt.(type) {
			case *hullRecorder:
				spec = rt.spec
			case *nerdctlRecorder:
				spec = rt.spec
			}
			if spec == nil {
				t.Fatal("the runtime was never asked to run")
			}
			if len(broker.registered) != 1 {
				t.Fatalf("registered %+v", broker.registered)
			}
			reg := broker.registered[0]
			if reg.BrigInternal != "198.18.1.1" {
				t.Errorf("registered %+v, want brig.internal at the runtime's address", reg)
			}
			dir, _ := injector.Dir()
			sock, _ := injector.DivertSocket(dir, cfg.VMName)
			d := spec.Egress.Divert
			if !d.BrigInternal || d.Socket != sock || len(d.Routes) != 0 {
				t.Errorf("Divert = %+v, want brig.internal alone to %s", d, sock)
			}
			if spec.Net != "isolated" {
				t.Errorf("Net %q", spec.Net)
			}
			if cfg.brigCA != testBrigCA() {
				t.Error("the CA the broker handed over is not held for delivery")
			}
			env := envOf(cfg.execSpec(set, []string{"claude"}, false).Env)
			want := map[string]string{
				"ANTHROPIC_BASE_URL":  "https://brig.internal/" + cfg.VMName + "/r/anthropic",
				"NODE_EXTRA_CA_CERTS": injector.GuestCAPath,
				"SSL_CERT_FILE":       injector.GuestCABundlePath,
			}
			for name, v := range want {
				if env[name].Value != v {
					t.Errorf("%s = %q, want %q", name, env[name].Value, v)
				}
			}
			if v := env["CLAUDE_CODE_OAUTH_TOKEN"]; v.Value != "session-token-"+cfg.VMName+"-anthropic" || !v.Secret {
				t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %+v, want the session token, marked Secret", v)
			}
			if got := cfg.brokerLine(); !strings.HasPrefix(got, "transport brig.internal, routes anthropic") ||
				!strings.Contains(got, "modes endpoint") {
				t.Errorf("BROKER row: %q", got)
			}
		})
	}
}

// A broker that hands over anything but one certificate of a CA constrained
// to brig.internal is refused before the guest gets it: a key beside the
// certificate, a CA that would vouch for any name, or no CA at all.
func TestTheBrigCAIsCheckedBeforeTheGuestGetsIt(t *testing.T) {
	makeTestCAs()
	if got, err := checkBrigCA(testCA.cert); err != nil || got != testCA.cert {
		t.Fatalf("the broker's CA: %v", err)
	}
	for name, ca := range map[string]string{
		"with its key":   testCA.cert + testCA.key,
		"key first":      testCA.key + testCA.cert,
		"the key alone":  testCA.key,
		"unconstrained":  testCA.loose,
		"two":            testCA.cert + testCA.cert,
		"none":           "",
		"trailing bytes": testCA.cert + "x",
	} {
		if _, err := checkBrigCA(ca); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, ca := range []string{testCA.cert + testCA.key, testCA.loose} {
		t.Setenv("BRIG_HYPERVISOR", "hvi")
		rec := &hullRecorder{}
		cfg := routedConfig(t, claudeEndpoint, rec)
		shortStateDir(t)
		cfg.Verify = verify.Off
		cfg.broker = &fakeBroker{ca: ca}
		err := cfg.EnsureRunning(creds.Set{})
		if err == nil || !strings.Contains(err.Error(), "brig CA that brig will not put in the guest") {
			t.Errorf("EnsureRunning = %v", err)
		}
		if rec.spec != nil {
			t.Error("a run whose broker handed over a bad CA booted")
		}
	}
}

// caGuest records what CA delivery runs in the guest, and keeps the files it
// writes.
type caGuest struct {
	runtime.Runtime
	files map[string]string
	argv  []string
	feeds []runtime.ExecSpec
	// dropFeeds reports every Feed done and writes nothing.
	dropFeeds bool
	// owners holds the owner and mode of each file gcpTokenCreateScript
	// made, as "owner|mode", and follows it through a rename.
	owners map[string]string
}

func (g *caGuest) Kind() string { return "hull" }
func (g *caGuest) MaxFeed() int { return 256 }

func (g *caGuest) Output(spec runtime.ExecSpec) (string, error) {
	g.argv = append(g.argv, strings.Join(spec.Cmd, "\x00"))
	if spec.User != guestRootUser {
		return "", fmt.Errorf("ran %q as %q", spec.Cmd, spec.User)
	}
	switch {
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == caCreateScript:
		g.files[spec.Cmd[5]] = ""
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == guestFileCreateScript:
		g.files[spec.Cmd[5]] = ""
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == gcpTokenCreateScript:
		g.files[spec.Cmd[5]] = ""
		if g.owners == nil {
			g.owners = map[string]string{}
		}
		g.owners[spec.Cmd[5]] = spec.Cmd[6] + "|600"
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == guestFileReplaceScript:
		body, ok := g.files[spec.Cmd[4]]
		if !ok {
			return "", fmt.Errorf("renamed %s, which does not exist", spec.Cmd[4])
		}
		g.files[spec.Cmd[5]] = body
		delete(g.files, spec.Cmd[4])
		if o, ok := g.owners[spec.Cmd[4]]; ok {
			g.owners[spec.Cmd[5]] = o
			delete(g.owners, spec.Cmd[4])
		}
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == guestFileDropScript:
		delete(g.files, spec.Cmd[4])
		delete(g.owners, spec.Cmd[4])
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == caBundleScript:
		g.files[spec.Cmd[4]] = "ROOTS\n" + g.files[spec.Cmd[5]]
	case spec.Cmd[0] == "sh" && spec.Cmd[2] == caSizeScript:
		if fmt.Sprint(len(g.files[spec.Cmd[4]])) != spec.Cmd[5] {
			return "", errors.New("exit status 1")
		}
	default:
		return "", fmt.Errorf("unexpected %q", spec.Cmd)
	}
	return "", nil
}

func (g *caGuest) Feed(spec runtime.ExecSpec) error {
	body, err := io.ReadAll(spec.Stdin)
	if err != nil {
		return err
	}
	target := spec.Cmd[len(spec.Cmd)-1]
	if _, ok := g.files[target]; !ok {
		return fmt.Errorf("fed %s before it was created", target)
	}
	if g.dropFeeds {
		return nil
	}
	g.files[target] += string(body)
	g.feeds = append(g.feeds, spec)
	return nil
}

// The guest gets the CA certificate at /brig/ca/brig.pem, through stdin and
// in pieces the runtime can carry, and a bundle of its own roots and the CA.
// The CA never goes on a command line, and nothing else is written.
func TestTheBrigCAIsDeliveredWithoutItsKey(t *testing.T) {
	makeTestCAs()
	g := &caGuest{files: map[string]string{}}
	c := &Config{Runtime: g, VMName: "brig-a", brigCA: testCA.cert}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	if g.files[injector.GuestCAPath] != testCA.cert {
		t.Errorf("%s holds %q", injector.GuestCAPath, g.files[injector.GuestCAPath])
	}
	if g.files[injector.GuestCABundlePath] != "ROOTS\n"+testCA.cert {
		t.Errorf("%s holds %q", injector.GuestCABundlePath, g.files[injector.GuestCABundlePath])
	}
	if len(g.files) != 2 {
		t.Errorf("delivery wrote %v", g.files)
	}
	for _, body := range g.files {
		if strings.Contains(body, "PRIVATE KEY") {
			t.Error("a key reached the guest")
		}
	}
	if len(g.feeds) < 2 {
		t.Errorf("the CA went over in %d feeds, want pieces of at most 256 bytes", len(g.feeds))
	}
	for _, a := range g.argv {
		if strings.Contains(a, "BEGIN CERTIFICATE") {
			t.Errorf("the CA was on a command line: %q", a)
		}
	}
	// A run that reaches no route at brig.internal writes nothing.
	g2 := &caGuest{files: map[string]string{}}
	if err := (&Config{Runtime: g2, VMName: "brig-a"}).deliverSecretFiles(); err != nil || len(g2.argv)+len(g2.feeds) != 0 {
		t.Errorf("a run with no CA ran %q, %v", g2.argv, err)
	}
}

// The bundle script, run by a real shell: the first root file that exists,
// then the CA. A guest image with none gets the CA alone.
func TestTheCABundleKeepsTheImagesRoots(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	ca := filepath.Join(dir, "brig.pem")
	roots := filepath.Join(dir, "roots.crt")
	out := filepath.Join(dir, "bundle.pem")
	for p, body := range map[string]string{ca: "CA\n", roots: "ROOTS"} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(sources ...string) string {
		t.Helper()
		args := append([]string{"-c", caBundleScript, "sh", out, ca}, sources...)
		if b, err := exec.Command(sh, args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(out + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the script left %s.new", out)
		}
		return string(got)
	}
	if got := run(filepath.Join(dir, "absent"), roots, ca); got != "ROOTS\nCA\n" {
		t.Errorf("bundle = %q", got)
	}
	if got := run(filepath.Join(dir, "absent")); got != "CA\n" {
		t.Errorf("bundle with no roots = %q", got)
	}
}

// A delivery that lands short is refused, by the exit status of the size
// check in the guest.
func TestAShortCADeliveryIsRefused(t *testing.T) {
	makeTestCAs()
	g := &caGuest{files: map[string]string{}, dropFeeds: true}
	c := &Config{Runtime: g, VMName: "brig-a", brigCA: testCA.cert}
	if err := c.deliverSecretFiles(); err == nil || !strings.Contains(err.Error(), "does not hold the") {
		t.Fatalf("deliverSecretFiles = %v", err)
	}
	if _, ok := g.files[injector.GuestCABundlePath]; ok {
		t.Error("a bundle was written from a short CA")
	}
}

// awsBesideClaude binds claude-code to a route that vends and an endpoint
// route beside it.
const awsBesideClaude = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential: {secretRef: {name: claude-credentials}}
    - name: aws
      preset: aws
      credential: {secretRef: {name: aws-credentials}}
`

// recorded is the spec a recording runtime was handed, and its recorder.
func recorded(rt runtime.Runtime) *hullRecorder {
	switch r := rt.(type) {
	case *hullRecorder:
		return r
	case *nerdctlRecorder:
		return &r.hullRecorder
	}
	return nil
}

// A run with a route that vends diverts the link-local address to the
// broker's socket beside brig.internal, on hull on hvi and on nerdctl. The
// aws route's pointer is plain HTTP to that address, and the endpoint route
// beside it keeps brig.internal.
func TestAVendingRunDivertsTheLinkLocalAddress(t *testing.T) {
	for _, c := range []struct {
		name string
		rt   runtime.Runtime
		hv   string
	}{
		{"hull on hvi", &hullRecorder{}, "hvi"},
		{"nerdctl", &nerdctlRecorder{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", c.hv)
			t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
			shortStateDir(t)
			cfg := routedConfig(t, awsBesideClaude, c.rt)
			shortStateDir(t)
			cfg.Verify = verify.Off
			cfg.broker = &fakeBroker{regions: map[string]string{"aws": "eu-west-1"}}
			set, err := cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.EnsureRunning(set); err == nil || !strings.Contains(err.Error(), "not booting") {
				t.Fatalf("the run did not reach the runtime: %v", err)
			}
			rec := recorded(c.rt)
			if rec.spec == nil {
				t.Fatal("the runtime was never asked to run")
			}
			dir, _ := injector.Dir()
			sock, _ := injector.DivertSocket(dir, cfg.VMName)
			d := rec.spec.Egress.Divert
			want := []runtime.DivertRoute{runtime.LinkLocalDivert}
			if !d.BrigInternal || d.Socket != sock || !slices.Equal(d.Routes, want) {
				t.Errorf("Divert = %+v, want brig.internal and %v to %s", d, want, sock)
			}
			if got := net.JoinHostPort(runtime.LinkLocalDivert.Host, strconv.Itoa(runtime.LinkLocalDivert.Port)); got != injector.LinkLocalAddr {
				t.Errorf("the runtime diverts %s, and the broker serves %s", got, injector.LinkLocalAddr)
			}
			env := envOf(cfg.execSpec(set, []string{"claude"}, false).Env)
			if v := env["AWS_CONTAINER_CREDENTIALS_FULL_URI"].Value; v != "http://169.254.170.2/"+cfg.VMName+"/r/aws" {
				t.Errorf("AWS_CONTAINER_CREDENTIALS_FULL_URI = %q", v)
			}
			if v := env["ANTHROPIC_BASE_URL"].Value; v != "https://brig.internal/"+cfg.VMName+"/r/anthropic" {
				t.Errorf("ANTHROPIC_BASE_URL = %q", v)
			}
			if v, ok := env["AWS_CA_BUNDLE"]; ok {
				t.Errorf("AWS_CA_BUNDLE = %q, want it unset", v.Value)
			}
		})
	}
}

// A run with no route that vends has no link-local divert, and does not ask
// the runtime whether it can divert one.
func TestARunWithoutAVendingRouteHasNoLinkLocalDivert(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	rec := &hullRecorder{linkLocal: errors.New("this hull cannot divert link-local")}
	cfg := routedConfig(t, claudeEndpoint, rec)
	shortStateDir(t)
	cfg.Verify = verify.Off
	cfg.broker = &fakeBroker{}
	if err := cfg.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "not booting") {
		t.Fatalf("the run did not reach the runtime: %v", err)
	}
	if rec.linkLocalProbes != 0 {
		t.Errorf("a run with no route that vends probed for a link-local divert %d times", rec.linkLocalProbes)
	}
	for _, r := range rec.spec.Egress.Divert.Routes {
		if a, err := netip.ParseAddr(r.Host); err == nil && a.IsLinkLocalUnicast() {
			t.Errorf("a run with no route that vends diverts %s:%d", r.Host, r.Port)
		}
	}
}

// A hull whose gateway cannot divert the link-local address refuses a run
// with a route that vends before anything boots, as a capability (exit 7).
// The broker is never asked to vend for it.
func TestAVendingRunIsRefusedOnAHullThatCannotDivertLinkLocal(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	refusal := &runtime.CapabilityError{Property: runtime.RouteModeProperty("endpoint"),
		Path: runtime.RunPath{Runtime: "hull", Backend: "hvi"}, State: runtime.CannotEnforce,
		Why: "this route needs a hull whose gateway can divert 169.254.170.2", Remedy: "Upgrade hull, or detach the policy"}
	rec := &hullRecorder{linkLocal: refusal}
	cfg := routedConfig(t, awsEndpoint, rec)
	shortStateDir(t)
	cfg.Verify = verify.Off
	broker := &fakeBroker{regions: map[string]string{"aws": "eu-west-1"}}
	cfg.broker = broker
	err := cfg.EnsureRunning(creds.Set{})
	var ce *runtime.CapabilityError
	if !errors.As(err, &ce) || ce != refusal {
		t.Fatalf("EnsureRunning = %v, want the runtime's refusal", err)
	}
	if !strings.Contains(err.Error(), "route aws") || !strings.Contains(err.Error(), "Upgrade hull") {
		t.Errorf("the refusal does not name the route and the remedy: %v", err)
	}
	if rec.spec != nil {
		t.Error("a run the runtime cannot serve booted")
	}
	if len(broker.registered) != 0 {
		t.Errorf("the broker was asked to vend for a refused run: %+v", broker.registered)
	}
}

// Under a deny default, the egress a vending run hands the runtime allows
// nothing in 169.254.0.0/16. The divert of the link-local address names it,
// and needs no DNS answer to learn it, so it needs no allow either; an allow
// of it would admit every port of the address wherever the runtime's own
// link-local refusal did not stand in the way.
func TestAVendingRunAllowsNoLinkLocalAddress(t *testing.T) {
	for _, c := range []struct {
		name string
		rt   runtime.Runtime
		hv   string
	}{
		{"hull on hvi", &hullRecorder{}, "hvi"},
		{"nerdctl", &nerdctlRecorder{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BRIG_HYPERVISOR", c.hv)
			t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
			shortStateDir(t)
			cfg := routedConfig(t, awsBesideClaude+"  egress:\n    default: deny\n", c.rt)
			shortStateDir(t)
			cfg.Verify = verify.Off
			cfg.broker = &fakeBroker{regions: map[string]string{"aws": "eu-west-1"}}
			set, err := cfg.BuildEnv()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.EnsureRunning(set); err == nil || !strings.Contains(err.Error(), "not booting") {
				t.Fatalf("the run did not reach the runtime: %v", err)
			}
			e := recorded(c.rt).spec.Egress
			if e.Default != "deny" || !slices.Contains(e.Divert.Routes, runtime.LinkLocalDivert) {
				t.Fatalf("Egress = %+v, want a deny default that diverts the link-local address", e)
			}
			linkLocal := netip.MustParsePrefix("169.254.0.0/16")
			for _, r := range e.Allow {
				if r.CIDR == "" {
					continue
				}
				if p, err := netip.ParsePrefix(r.CIDR); err != nil || p.Overlaps(linkLocal) {
					t.Errorf("the egress allows %+v, which covers link-local", r)
				}
			}
		})
	}
}

// An offline run with a route that vends is refused for having no network,
// which is the refusal the user acts on first, and does not ask the hull
// whether it can divert the link-local address.
func TestAnOfflineVendingRunIsRefusedForItsNetworkFirst(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	rec := &hullRecorder{linkLocal: errors.New("this hull cannot divert link-local")}
	cfg := routedConfig(t, awsEndpoint, rec)
	shortStateDir(t)
	cfg.Network = NetOffline
	err := cfg.routeRefusal()
	if err == nil || !strings.Contains(err.Error(), "BRIG_NETWORK=") || strings.Contains(err.Error(), "Upgrade hull") {
		t.Fatalf("routeRefusal = %v, want the offline refusal", err)
	}
	if rec.linkLocalProbes != 0 {
		t.Errorf("an offline run probed for a link-local divert %d times", rec.linkLocalProbes)
	}
}

// An AWS SDK reads AWS_ACCESS_KEY_ID or AWS_PROFILE before the container
// credential provider, so a vending run that also hands the guest one would
// run as that identity while printing the route's. It is refused before the
// hull is asked anything. A run without a route that vends may forward them.
func TestAVendingRunThatForwardsAWSVariablesIsRefused(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	t.Setenv("BRIG_FORWARD_ENV", "AWS_ACCESS_KEY_ID")
	rec := &hullRecorder{}
	cfg := routedConfig(t, awsEndpoint, rec)
	shortStateDir(t)
	cfg.Env = append(cfg.Env, profile.EnvBinding{Name: "AWS_PROFILE", Value: "admin"})
	err := cfg.routeRefusal()
	if err == nil {
		t.Fatal("a vending run that forwards AWS_ACCESS_KEY_ID and AWS_PROFILE was not refused")
	}
	for _, want := range []string{"AWS_ACCESS_KEY_ID", "AWS_PROFILE", "BRIG_FORWARD_ENV"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %s: %v", want, err)
		}
	}
	if rec.linkLocalProbes != 0 {
		t.Errorf("a refused run probed the hull %d times", rec.linkLocalProbes)
	}

	// The list docs/security.md states, written out here so a name dropped
	// from awsShadowVars fails.
	for _, name := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
		"AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	} {
		one := routedConfig(t, awsEndpoint, &hullRecorder{})
		one.Env = append(one.Env, profile.EnvBinding{Name: name, Value: "x"})
		if err := one.awsShadowRefusal(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: awsShadowRefusal = %v, want a refusal naming it", name, err)
		}
	}

	plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
	plain.Env = append(plain.Env, profile.EnvBinding{Name: "AWS_PROFILE", Value: "admin"})
	if err := plain.awsShadowRefusal(); err != nil {
		t.Errorf("a run with no route that vends was refused for AWS_PROFILE: %v", err)
	}
}

// The BROKER row of a run with a route that vends names the link-local
// address the guest fetches keys at, beside brig.internal where the run has an
// endpoint route too. A run with no such route keeps its row.
func TestTheBrokerRowNamesTheLinkLocalAddressOfAVendingRun(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	for _, c := range []struct {
		name, policy, want string
	}{
		{"aws alone", awsEndpoint, "transport brig.internal and " + injector.LinkLocalAddr + ", routes aws"},
		{"aws beside an endpoint route", awsBesideClaude, "transport brig.internal and " + injector.LinkLocalAddr + ", routes "},
		{"an endpoint route alone", claudeEndpoint, "transport brig.internal, routes anthropic"},
	} {
		t.Run(c.name, func(t *testing.T) {
			shortStateDir(t)
			cfg := routedConfig(t, c.policy, &hullRecorder{})
			cfg.broker = &fakeBroker{regions: map[string]string{"aws": "eu-west-1"}}
			got := cfg.brokerLine()
			if !strings.HasPrefix(got, c.want) {
				t.Errorf("BROKER row = %q, want it to start with %q", got, c.want)
			}
			if c.name == "an endpoint route alone" && strings.Contains(got, "169.254") {
				t.Errorf("BROKER row of a run with no route that vends names a link-local address: %q", got)
			}
		})
	}
}

// A run the link-local probe refused is not blamed on brig.internal, which
// the run may not use at all.
func TestTheBrokerRowDoesNotBlameBrigInternalForALinkLocalRefusal(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	refusal := &runtime.CapabilityError{Property: runtime.RouteModeProperty("endpoint"),
		Path: runtime.RunPath{Runtime: "hull", Backend: "hvi"}, State: runtime.CannotEnforce,
		Why: "this route needs a hull whose gateway can divert 169.254.170.2", Remedy: "Upgrade hull, or detach the policy"}
	cfg := routedConfig(t, awsEndpoint, &hullRecorder{linkLocal: refusal})
	cfg.broker = &fakeBroker{regions: map[string]string{"aws": "eu-west-1"}}
	got := cfg.brokerLine()
	if !strings.Contains(got, "refused: ") {
		t.Fatalf("BROKER row of a refused run = %q", got)
	}
	if strings.Contains(got, "cannot route brig.internal") {
		t.Errorf("BROKER row blames brig.internal for the link-local probe: %q", got)
	}
}

// serviceSession loads the ubuntu profile on hvi with every directory brig
// writes in a fresh temporary one, on rt, with o.
func serviceSession(t *testing.T, network string, o Options, rt runtime.Runtime) *Config {
	t.Helper()
	isolateState(t)
	// The divert socket of brig.internal is under the state directory, and
	// a unix socket path fits in 103 bytes.
	shortStateDir(t)
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	p, ok := profile.Lookup("ubuntu")
	if !ok {
		t.Fatal("the ubuntu profile is not loaded")
	}
	p.Network = network
	if o.Workspace == "" {
		o.Workspace = t.TempDir()
	}
	c, err := Load(p, o, rt)
	if err != nil {
		t.Fatal(err)
	}
	c.Verify, c.Out, c.Err, c.Progress = verify.Off, io.Discard, io.Discard, io.Discard
	c.broker = &fakeBroker{}
	return c
}

// A guest reaches a service on the broker's own address, which an isolated
// sandbox is allowed and nothing else, so a run with one is moved onto the
// isolated posture as a run with a route is. The posture asked for is kept,
// so a later run without the service is not a posture change. An offline run
// stays offline, and brigInternalRefusal refuses it.
func TestARunWithAServiceIsIsolated(t *testing.T) {
	c := serviceSession(t, "shared", Options{services: []string{"echo"}}, &hullRecorder{})
	if c.Network != NetIsolated {
		t.Errorf("a run with a service resolved %s, want isolated", c.Network)
	}
	if c.askedNetwork != NetShared {
		t.Errorf("asked posture became %s", c.askedNetwork)
	}
	if !slices.Equal(c.services, []string{"echo"}) || !c.brigInternal() {
		t.Errorf("services %v, brigInternal %v", c.services, c.brigInternal())
	}
	if c = serviceSession(t, "shared", Options{}, &hullRecorder{}); c.Network != NetShared || c.brigInternal() {
		t.Errorf("a run without a service resolved %s, brigInternal %v", c.Network, c.brigInternal())
	}
	c = serviceSession(t, "shared", Options{Network: "offline", services: []string{"echo"}}, &hullRecorder{})
	if c.Network != NetOffline {
		t.Errorf("a service moved an offline run to %s", c.Network)
	}
}

// An offline run cannot reach brig.internal, so a service is refused for it
// in the words of the feature, which names no policy the run may not have.
// The same run on an isolated network on hvi is served.
func TestBrigInternalRefusalOffline(t *testing.T) {
	c := serviceSession(t, "offline", Options{services: []string{"echo"}}, &hullRecorder{})
	err := c.brigInternalRefusal("echo")
	want := "echo is served to the guest at brig.internal, which an offline run cannot reach; run with --network isolated"
	if err == nil || err.Error() != want {
		t.Fatalf("brigInternalRefusal = %v, want %q", err, want)
	}
	c = serviceSession(t, "isolated", Options{services: []string{"echo"}}, &hullRecorder{})
	if err := c.brigInternalRefusal("echo"); err != nil {
		t.Errorf("a service on hull on hvi was refused: %v", err)
	}
}

// hull on Linux routes brig.internal only on hvi, the one monitor urunc joins
// to a gateway. On another, a service is refused before the boot, in its own
// words. Left to hull, the boot refuses it as a policy nothing enforces, with
// exit 7, for a run that has no policy.
func TestBrigInternalRefusedOnLinuxHullOffHvi(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("brig marks a hull as the Linux one only on a Linux host")
	}
	for _, hv := range []string{"firecracker", "cloud-hypervisor"} {
		t.Run(hv, func(t *testing.T) {
			t.Setenv("BRIG_RUNTIME", "hull")
			bin := filepath.Join(t.TempDir(), "hull")
			script := "#!/bin/sh\n[ \"$1\" = --version ] && { echo 'hull dev (go1.26.8, linux/amd64)'; exit 0; }\n" +
				"echo \"instance not found: $2\" >&2\nexit 1\n"
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_RUNTIME_BIN", bin)
			rt, err := runtime.Detect()
			if err != nil {
				t.Fatal(err)
			}
			if !runtime.IsLinuxHull(rt) {
				t.Fatal("the stub was not taken for hull on Linux")
			}
			c := serviceSession(t, "isolated", Options{services: []string{"echo"}}, rt)
			t.Setenv("BRIG_HYPERVISOR", hv)
			err = c.brigInternalRefusal("echo")
			if err == nil {
				t.Fatalf("a service on hull on Linux with %s was not refused", hv)
			}
			for _, want := range []string{"echo is served to the guest at brig.internal", "only on hvi"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
			if strings.Contains(err.Error(), "policy") {
				t.Errorf("the refusal talks about a policy this run does not have: %v", err)
			}
		})
	}
}

// The broker refuses routes registered with no brig.internal address beside
// a service that holds the divert socket at one. So a run with a service
// registers its routes at the brig.internal address even when none of them
// is in mode endpoint.
func TestAServiceRegistersItsRoutesAtBrigInternal(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	f := &fakeMode{setup: &fakeSetup{}}
	registerRelay(t, f)
	rec := &hullRecorder{}
	cfg := routedConfig(t, strings.Replace(relayPolicy, "claude-relay", "brokered", 1), rec)
	shortStateDir(t)
	cfg.Verify = verify.Off
	cfg.services = []string{"echo"}
	broker := &fakeBroker{}
	cfg.broker = broker
	if err := cfg.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "not booting") {
		t.Fatalf("the run did not reach the runtime: %v", err)
	}
	if len(broker.registered) != 1 || broker.registered[0].BrigInternal != "198.18.1.1" {
		t.Fatalf("registered %+v, want the routes at the runtime's brig.internal address", broker.registered)
	}
	if d := rec.spec.Egress.Divert; !d.BrigInternal {
		t.Errorf("Divert = %+v, want brig.internal", d)
	}
}

// A run with a service and routes in no mode at brig.internal declares no
// endpoint route, so routeRefusal does not refuse it as one when brig.internal
// cannot be reached. That refusal is brigInternalRefusal's, in the service's
// words.
func TestAServiceBesideNoEndpointRouteIsNotRefusedAsAnEndpointRoute(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	registerRelay(t, &fakeMode{setup: &fakeSetup{}})
	rec := &hullRecorder{probe: errors.New("the gateway does not answer")}
	cfg := routedConfig(t, strings.Replace(relayPolicy, "claude-relay", "brokered", 1), rec)
	cfg.services = []string{"echo"}
	if err := cfg.routeRefusal(); err != nil && strings.Contains(err.Error(), "declares a route in mode endpoint") {
		t.Errorf("routeRefusal = %v, want no endpoint route named", err)
	}
	if err := cfg.brigInternalRefusal("echo"); err == nil || !strings.Contains(err.Error(), "the gateway does not answer") {
		t.Errorf("brigInternalRefusal = %v, want the probe's failure", err)
	}
}

// The rename step refuses a directory at the target, or a link to one: mv
// would move the new file into it and exit 0, leaving the target as it was.
// A file, or a link to a file, at the target is replaced.
func TestGuestFileReplaceScriptRefusesADirectoryAtTheTarget(t *testing.T) {
	file := func(t *testing.T, p string) {
		if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(t *testing.T, p string) {
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name   string
		make   func(t *testing.T, target, other string)
		refuse bool
	}{
		{"a file", func(t *testing.T, target, _ string) { file(t, target) }, false},
		{"a link to a file", func(t *testing.T, target, other string) {
			file(t, other)
			if err := os.Symlink(other, target); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a directory", func(t *testing.T, target, _ string) { mkdir(t, target) }, true},
		{"a link to a directory", func(t *testing.T, target, other string) {
			mkdir(t, other)
			if err := os.Symlink(other, target); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "mcp.json.new")
			if err := os.WriteFile(src, []byte("new"), 0o644); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "mcp.json")
			c.make(t, target, filepath.Join(dir, "other"))
			out, err := exec.Command("sh", "-c", guestFileReplaceScript, "sh", src, target).CombinedOutput()
			if c.refuse {
				if err == nil || !strings.Contains(string(out), "is a directory") {
					t.Fatalf("script = %v %q, want a refusal naming the directory", err, out)
				}
				if _, err := os.Stat(src); err != nil {
					t.Errorf("the new file was moved: %v", err)
				}
				if ents, _ := os.ReadDir(target); len(ents) != 0 {
					t.Errorf("the directory at the target holds %v", ents)
				}
				return
			}
			if err != nil {
				t.Fatalf("script = %v %q", err, out)
			}
			if fi, err := os.Lstat(target); err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("target is %v %v, want a regular file", fi, err)
			}
			if b, _ := os.ReadFile(target); string(b) != "new" {
				t.Errorf("target holds %q, want the new file", b)
			}
		})
	}
}

// Budgets answers the envelope's BUDGETS row: none, as every runtime does today.
func (r *hullRecorder) Budgets(runtime.RunSpec) []runtime.Budget { return nil }

// Budgets answers the envelope's BUDGETS row: none, as every runtime does today.
func (r *nerdctlRecorder) Budgets(runtime.RunSpec) []runtime.Budget { return nil }
