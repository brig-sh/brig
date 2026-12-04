package wrap

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/policy"
)

// nofireNoCredential binds the nofire preset with no credential: a build
// with an MCPCredential hook may supply it, and one without refuses it.
const nofireNoCredential = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: nofire}
spec:
  mcp:
    - name: nofire
      preset: nofire
      tools: {allow: [search]}
`

// nofireBesideOthers is the nofire preset beside two servers that are not a
// preset. One of them names the preset's own URL by hand, which the source
// must not reach either.
const nofireBesideOthers = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: nofire}
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential: {secretRef: {name: nofire-token}}
      tools: {allow: [search]}
    - name: other
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: ["*"]}
    - name: handwritten
      transport: http
      url: https://mcp.nofire.ai/mcp
      credential: {secretRef: {name: handwritten-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: [search]}
`

// otherOnly declares one MCP server that is not the nofire preset, in a
// policy named nofire, which mcpSession binds.
const otherOnly = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: nofire}
spec:
  mcp:
    - name: other
      transport: http
      url: https://mcp.example.com/mcp
      credential: {secretRef: {name: other-mcp}}
      inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}
      tools: {allow: ["*"]}
`

// communityRefusal is what a build with no MCPCredential says of
// nofireNoCredential.
const communityRefusal = "mcp server nofire names no credential, and none was supplied for it; " +
	"name credential.secretRef"

// testSource is a source the build supplies, asked with arg.
func testSource(arg string) MCPCredentialSource {
	return MCPCredentialSource{Label: "the build's credential (" + arg + ")",
		URL: "https://mcp.my.example.com/mcp", Args: []string{arg}}
}

// sourceHook supplies src for the server named nofire, or nothing when src
// is nil, and records each run it is asked about.
func sourceHook(src *MCPCredentialSource, runs *[]MCPCredentialRun) MCPCredential {
	return func(_ context.Context, run MCPCredentialRun) (MCPCredentials, error) {
		*runs = append(*runs, run)
		if src == nil {
			return MCPCredentials{}, nil
		}
		return MCPCredentials{Sources: map[string]MCPCredentialSource{"nofire": *src}}, nil
	}
}

// A build with no MCPCredential hook, Brig Community or brigd, refuses a
// preset server with no credential before the boot, in words that name the
// secret it needs. It registers nothing.
func TestCommunityRefusesNoFireWithoutCredential(t *testing.T) {
	p, home := mcpSession(t, nofireNoCredential)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home}, rt)
	broker := &fakeBroker{}
	c.broker = broker
	err := c.EnsureRunning(creds.Set{})
	if err == nil || err.Error() != communityRefusal {
		t.Fatalf("EnsureRunning = %v, want %q", err, communityRefusal)
	}
	if rt.boots != 0 || len(broker.mcpRegistered) != 0 {
		t.Errorf("a refused run booted %d times and registered %+v", rt.boots, broker.mcpRegistered)
	}
	if d := loadMCP(t, p, Options{Workspace: home}, nil).Plan(); d.Refused == nil || d.Refused.Reason != communityRefusal {
		t.Errorf("the plan refuses with %+v, want %q", d.Refused, communityRefusal)
	}
}

// With a secretRef and no hook, the nofire server registers as it always
// has: the broker reads the secret, and no source goes with it.
func TestCommunityNoFireWithSecretRefUnchanged(t *testing.T) {
	p, home := mcpSession(t, nofireMCP)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home}, rt)
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(broker.mcpRegistered) != 1 || len(broker.mcpRegistered[0].Servers) != 1 {
		t.Fatalf("registered %+v, want one nofire server", broker.mcpRegistered)
	}
	if got := broker.mcpRegistered[0].Servers[0].Source; got != nil {
		t.Errorf("the nofire server carries the source %+v in a build with no hook", got)
	}
	if !slices.Equal(c.routeSkipped, []string{"nofire-token"}) {
		t.Errorf("kept on the host %v, want nofire-token", c.routeSkipped)
	}
}

// The hook is asked only about a run that binds a preset, and once for it,
// with the facts the build needs to choose: the preset servers alone, each
// with the secret it names.
func TestMCPCredentialHookCalledOnlyForPresets(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	p, home := mcpSession(t, otherOnly)
	loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, nil)
	if len(runs) != 0 {
		t.Fatalf("the hook was asked %d times about a run with no preset server", len(runs))
	}

	p, home = mcpSession(t, nofireBesideOthers)
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, nil)
	if len(runs) != 1 {
		t.Fatalf("the hook was asked %d times about a run with a preset server, want once", len(runs))
	}
	want := []MCPCredentialServer{{Name: "nofire", Preset: "nofire", SecretRef: "nofire-token"}}
	if r := runs[0]; r.Profile != "claude-code" || r.Sandbox != c.VMName || r.Preview ||
		!slices.Equal(r.Servers, want) {
		t.Errorf("asked about %+v, want claude-code on %s with the servers %+v", r, c.VMName, want)
	}

	runs = nil
	p, home = mcpSession(t, nofireNoCredential)
	loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, nil)
	if len(runs) != 1 || !slices.Equal(runs[0].Servers, []MCPCredentialServer{{Name: "nofire", Preset: "nofire"}}) {
		t.Errorf("asked about %+v, want one run with a server that names no secret", runs)
	}
}

// A source the hook supplies for a server that is not a preset, or with a
// URL an MCP endpoint may not have, stops the run in Load: the plan never
// shows a source the broker would refuse, and the token never reaches a URL
// the policy wrote.
func TestMCPCredentialSourceChecked(t *testing.T) {
	for name, tc := range map[string]struct {
		server string
		change func(*MCPCredentialSource)
		want   string
	}{
		"not a preset": {"other", func(*MCPCredentialSource) {}, "not a preset server"},
		"hand-written": {"handwritten", func(*MCPCredentialSource) {}, "not a preset server"},
		"http url":     {"nofire", func(s *MCPCredentialSource) { s.URL = "http://mcp.example.com/mcp" }, "https"},
		"no label":     {"nofire", func(s *MCPCredentialSource) { s.Label = "" }, "no label"},
	} {
		t.Run(name, func(t *testing.T) {
			p, home := mcpSession(t, nofireBesideOthers)
			src := testSource("https://my.example.com")
			tc.change(&src)
			_, err := Load(p, Options{Workspace: home, MCPCredential: func(context.Context, MCPCredentialRun) (MCPCredentials, error) {
				return MCPCredentials{Sources: map[string]MCPCredentialSource{tc.server: src}}, nil
			}}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load = %v, want a refusal that says %q", err, tc.want)
			}
		})
	}
}

// The source goes to the preset server alone: not to another server, and not
// to one that names the preset's URL by hand. The secret the source replaces
// stays withheld but is not needed: the run starts from a store without it.
func TestMCPSourceSetOnRegistration(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	p, home := mcpSession(t, nofireBesideOthers)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, rt)
	broker := &fakeBroker{}
	c.broker = broker
	c.OpenStore = func() (creds.SecretReader, error) {
		return fakeSecretStore{"other-mcp": "o", "handwritten-mcp": "h"}, nil
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(broker.mcpRegistered) != 1 || len(broker.mcpRegistered[0].Servers) != 3 {
		t.Fatalf("registered %+v, want three servers", broker.mcpRegistered)
	}
	for _, s := range broker.mcpRegistered[0].Servers {
		switch s.Server.Name {
		case "nofire":
			if s.Source == nil || s.Source.URL != src.URL || !slices.Equal(s.Source.Args, src.Args) {
				t.Errorf("the nofire server carries %+v, want %+v", s.Source, src)
			}
		default:
			if s.Source != nil {
				t.Errorf("the server %s carries the source %+v", s.Server.Name, s.Source)
			}
		}
	}
	if !slices.Equal(c.routeSkipped, []string{"handwritten-mcp", "nofire-token", "other-mcp"}) {
		t.Errorf("kept on the host %v, want all three secrets withheld", c.routeSkipped)
	}
	if got := c.storeSecrets(); !slices.Equal(got, []string{"handwritten-mcp", "other-mcp"}) {
		t.Errorf("the store must hold %v, want the secret the source replaces left out", got)
	}
}

// A hook that has no source to offer leaves the server on its secretRef.
func TestMCPSourceNoneUsesSecretRef(t *testing.T) {
	var runs []MCPCredentialRun
	p, home := mcpSession(t, nofireMCP)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(nil, &runs)}, rt)
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(broker.mcpRegistered) != 1 || broker.mcpRegistered[0].Servers[0].Source != nil {
		t.Errorf("registered %+v, want the nofire server with no source", broker.mcpRegistered)
	}
	if !slices.Equal(c.routeSkipped, []string{"nofire-token"}) {
		t.Errorf("kept on the host %v, want nofire-token", c.routeSkipped)
	}
}

// A hook that supplies nothing for a server with no secretRef leaves it with
// nothing to send, so the run is refused as with no hook.
func TestMCPSourceNoneWithoutSecretRefRefuses(t *testing.T) {
	var runs []MCPCredentialRun
	p, home := mcpSession(t, nofireNoCredential)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(nil, &runs)}, rt)
	if err := c.EnsureRunning(creds.Set{}); err == nil || err.Error() != communityRefusal {
		t.Fatalf("EnsureRunning = %v, want %q", err, communityRefusal)
	}
	if rt.boots != 0 {
		t.Error("a refused run booted")
	}
}

// A hook that fails stops the run in Load, and says the error was the
// hook's.
func TestMCPCredentialHookErrorStopsTheRun(t *testing.T) {
	p, home := mcpSession(t, nofireNoCredential)
	cause := errors.New("the keychain is locked")
	_, err := Load(p, Options{Workspace: home, MCPCredential: func(context.Context, MCPCredentialRun) (MCPCredentials, error) {
		return MCPCredentials{}, cause
	}}, nil)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "could not be supplied") {
		t.Errorf("Load = %v, want the hook's error, saying the credential could not be supplied", err)
	}
}

// The plan names the source in place of a secret, and the URL the broker
// sends to, which is the source's and not the preset's.
func TestPlanMCPShowsCredentialSource(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	p, home := mcpSession(t, nofireNoCredential)
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, nil)
	d := c.Plan()
	if d.Refused != nil {
		t.Errorf("the plan refuses a run the source serves: %s", d.Refused.Reason)
	}
	if len(d.MCP) != 1 {
		t.Fatalf("the plan's MCP servers are %+v", d.MCP)
	}
	m := d.MCP[0]
	if m.Source != src.Label || m.URL != src.URL || !slices.Equal(m.SourceArgs, src.Args) || len(m.Secrets) != 0 {
		t.Errorf("the plan's nofire server is %+v", m)
	}
	blob, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"source":"the build's credential (https://my.example.com)"`) {
		t.Errorf("the plan JSON has no source: %s", blob)
	}
	if text := mcpText(m); !strings.Contains(text, src.Label) {
		t.Errorf("the plan line does not name the source: %s", text)
	}
}

// A label or a URL can carry runes a terminal does not show as themselves.
// The plan line and the approval's changes write each as an escape, so
// neither can be made to read as something else; the plan JSON keeps them.
func TestPlanMCPSourceTextIsPrintable(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	src.Label = "the build's credential \u009b31m(https://my.example.com)\u202e"
	src.URL = "https://mcp.my.example.com/a\u2028b/\u202ec"
	p, home := mcpSession(t, nofireNoCredential)
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, nil)
	d := c.Plan()
	if len(d.MCP) != 1 || d.MCP[0].Source != src.Label || d.MCP[0].URL != src.URL {
		t.Fatalf("the plan's MCP servers are %+v, want the raw label and URL", d.MCP)
	}
	d.MCP[0].Tools = []string{"ok", "t\u202eool\u009b"}
	text := mcpText(d.MCP[0])
	if !strings.Contains(text, `t\u202eool\u009b`) {
		t.Errorf("the plan line %q does not escape the tool name", text)
	}
	for _, r := range []rune{0x9b, 0x2028, 0x202e} {
		if strings.ContainsRune(text, r) {
			t.Errorf("the plan line holds %U: %q", r, text)
		}
	}
	for _, want := range []string{`\u009b`, `\u2028`, `\u202e`} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan line %q does not show %s", text, want)
		}
	}
	was, now := d.MCP[0], d.MCP[0]
	was.Source, was.URL = "", "https://mcp.nofire.ai/mcp"
	changes := strings.Join(ApprovalChanges(ApprovalSubject{MCP: []PlanMCP{was}}, ApprovalSubject{MCP: []PlanMCP{now}}), "\n")
	if strings.ContainsFunc(changes, func(r rune) bool { return r == 0x9b || r == 0x2028 || r == 0x202e }) {
		t.Errorf("the approval's changes hold a rune a terminal does not show: %q", changes)
	}
	if !strings.Contains(changes, `\u202e`) {
		t.Errorf("the approval's changes %q do not show the escape", changes)
	}
}

// Another source sends the calls elsewhere, or makes the token from something
// else, so a target approved for one asks again for the other, and says why.
// The label, the URL and the arguments each count.
func TestApprovalDigestChangesWithCredentialSource(t *testing.T) {
	digestHost(t)
	subject := func(src MCPCredentialSource) ApprovalSubject {
		var runs []MCPCredentialRun
		id := ProjectIdentity("/src/a", "dev", "", "")
		tg := repoTarget()
		tg.Root, tg.Brigfile = "/src/a", "/src/a/Brigfile"
		doc := mustPolicy(t, nofireNoCredential)
		set := &PolicySet{Docs: []policy.Policy{doc}, Origins: []string{"brigfile nofire (file:.brig/nofire.yaml)"}}
		c, err := Load(repoClaude(t), Options{Identity: &id, Target: tg, Policies: set,
			MCPCredential: sourceHook(&src, &runs)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return subjectOf(t, c)
	}
	src := testSource("https://my.example.com")
	was := subject(src)
	if again := subject(src); ApprovalDigest(again) != ApprovalDigest(was) {
		t.Fatal("the same configuration has two digests")
	}
	approvalChangeNamed(t, was, subject(testSource("https://other.example.com")), "mcp nofire takes its credential from")
	url := src
	url.URL = "https://mcp.other.example.com/mcp"
	approvalChangeNamed(t, was, subject(url), "mcp nofire sends to https://mcp.other.example.com/mcp")
	args := src
	args.Args = []string{"https://other.example.com"}
	approvalChangeNamed(t, was, subject(args), "mcp nofire changed what its credential source is asked")
}

// A secret a source replaces is still withheld: a profile that forwards it by
// name gets nothing into the guest, though the broker never reads it either,
// and the run does not need it in the store. brig reads it nowhere.
func TestSourceReplacedSecretStillWithheld(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	p, home := withheldSession(t)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, rt)
	var read []string
	store := readRecorder{fakeSecretStore{"nofire-token": nofireSecret, "other-token": "other-value"}, &read}
	c.OpenStore = func() (creds.SecretReader, error) { return store, nil }
	set, err := c.BuildEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureRunning(set); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(read, "nofire-token") {
		t.Errorf("brig read the secret the source replaces: %v", read)
	}
	if !slices.Contains(c.routeSkipped, "nofire-token") {
		t.Errorf("kept on the host %v, want nofire-token withheld", c.routeSkipped)
	}
	for _, n := range credentialNames(set) {
		if strings.HasPrefix(n, "NOFIRE_TOKEN") {
			t.Errorf("the forwarded set names %s, bound to the secret the source replaces", n)
		}
	}
	spec := c.execSpec(set, []string{"claude", "--mcp-config=" + c.MCPConfig()}, false)
	env := envOf(spec.Env)
	if _, ok := env["NOFIRE_TOKEN"]; ok {
		t.Error("the guest got NOFIRE_TOKEN, bound to the secret the source replaces")
	}
	if env["OTHER_TOKEN"].Value != "other-value" {
		t.Errorf("OTHER_TOKEN = %+v, want the unrelated secret delivered", env["OTHER_TOKEN"])
	}
	for _, v := range spec.Env {
		if strings.Contains(v.Value, nofireSecret) {
			t.Errorf("the secret the source replaces is in the guest variable %s", v.Name)
		}
	}
	for path, got := range rt.guestFiles {
		if strings.Contains(got, nofireSecret) {
			t.Errorf("the secret the source replaces was written to %s", path)
		}
	}
}

// prepareHook supplies src for the server named nofire, with a Prepare that
// counts its calls and returns err.
func prepareHook(src MCPCredentialSource, calls *int, err error) MCPCredential {
	return func(context.Context, MCPCredentialRun) (MCPCredentials, error) {
		return MCPCredentials{Sources: map[string]MCPCredentialSource{"nofire": src},
			Prepare: func(context.Context) error {
				*calls++
				return err
			}}, nil
	}
}

// Prepare may ask the person, so Load never calls it, and a target nobody
// approved never reaches it: EnsureRunning refuses the run first.
func TestMCPCredentialPrepareWaitsForTheApproval(t *testing.T) {
	digestHost(t)
	calls := 0
	id := ProjectIdentity("/src/a", "dev", "", "")
	tg := repoTarget()
	tg.Root, tg.Brigfile = "/src/a", "/src/a/Brigfile"
	set := &PolicySet{Docs: []policy.Policy{mustPolicy(t, nofireNoCredential)},
		Origins: []string{"brigfile nofire (file:.brig/nofire.yaml)"}}
	c, err := Load(repoClaude(t), Options{Identity: &id, Target: tg, Policies: set,
		MCPCredential: prepareHook(testSource("https://my.example.com"), &calls, nil)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("Load called Prepare %d times", calls)
	}
	var approval *ApprovalRequiredError
	if err := c.EnsureRunning(creds.Set{}); !errors.As(err, &approval) {
		t.Fatalf("EnsureRunning = %v, want an ApprovalRequiredError", err)
	}
	if calls != 0 {
		t.Errorf("an unapproved target run called Prepare %d times", calls)
	}
}

// A run calls Prepare once, before the boot, and its error stops the run
// with nothing booted or registered.
func TestMCPCredentialPrepareRunsBeforeTheBoot(t *testing.T) {
	for name, cause := range map[string]error{"ok": nil, "error": errors.New("cancelled")} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			p, home := mcpSession(t, nofireNoCredential)
			rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
			c := loadMCP(t, p, Options{Workspace: home,
				MCPCredential: prepareHook(testSource("https://my.example.com"), &calls, cause)}, rt)
			if calls != 0 {
				t.Fatalf("Load called Prepare %d times", calls)
			}
			broker := &fakeBroker{}
			c.broker = broker
			err := c.EnsureRunning(creds.Set{})
			if calls != 1 {
				t.Errorf("the run called Prepare %d times, want once", calls)
			}
			if cause == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, cause) {
				t.Errorf("EnsureRunning = %v, want Prepare's error", err)
			}
			if rt.boots != 0 || len(broker.mcpRegistered) != 0 {
				t.Errorf("a run Prepare stopped booted %d times and registered %+v", rt.boots, broker.mcpRegistered)
			}
		})
	}
}
