package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/brigfile"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// A build's PolicySource is asked once by each verb that starts a run, with a
// profile or with --target, before anything boots, and a refusal ends the run
// with its message and nothing else. The verbs that only report (plan) never
// ask: they would fetch a policy to show a preview.
func TestPolicySourceIsAskedByEachVerbThatStartsARun(t *testing.T) {
	refusal := &wrap.PolicyRefusal{Message: "this run is not allowed: ask your admin"}
	for _, tc := range []struct {
		name string
		args []string
		asks int
	}{
		{"run a profile", []string{"run", "faker"}, 1},
		{"sh a profile", []string{"sh", "faker"}, 1},
		{"exec a profile", []string{"exec", "faker", "--", "ls"}, 1},
		{"plan a profile", []string{"plan", "faker"}, 0},
		{"info a profile", []string{"info", "faker"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingRuntime{}
			jsonRunHost(t, &rt.jsonRuntime)
			t.Setenv("BRIG_POLICY_DIR", t.TempDir())
			t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
			if tc.asks == 0 {
				// A report carries on without a runtime, which this runtime
				// stub cannot answer for.
				swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) {
					return nil, runtime.ErrNoRuntime
				})
			}
			var runs []wrap.PolicyRun
			registerForTest(t, Options{PolicySource: func(_ context.Context, r wrap.PolicyRun) (*wrap.PolicySet, error) {
				runs = append(runs, r)
				return nil, refusal
			}})
			_, err := captureStdout(t, func() error { return run(tc.args) })
			if len(runs) != tc.asks {
				t.Fatalf("brig %s asked the source %d times, want %d", strings.Join(tc.args, " "), len(runs), tc.asks)
			}
			if tc.asks == 1 {
				if !errors.Is(err, error(refusal)) && (err == nil || err.Error() != refusal.Message) {
					t.Errorf("err = %v, want the refusal as written", err)
				}
				if runs[0].Profile != "faker" {
					t.Errorf("asked about %+v, want the faker profile", runs[0])
				}
				if len(rt.runs) != 0 || rt.replaced != 0 {
					t.Errorf("a refused run reached the runtime: %d boots, %d execs", len(rt.runs), rt.replaced)
				}
			}
		})
	}
}

// The Brigfile path reads the same hook: run --target asks, and the egress of
// the set it returns stands in place of the egress the Brigfile's policy
// names. plan --target does not ask.
func TestPolicySourceIsAskedOnTheTargetPath(t *testing.T) {
	_, pol := targetHost(t, map[string]string{
		brigfile.FileName: `apiVersion: brig.sh/v1alpha1
profiles:
  shipped: {from: builtin:claude-code}
policies:
  claude-api: {file: .brig/claude-api.yaml}
targets:
  dev: {profile: shipped, policies: [claude-api]}
`,
		".brig/claude-api.yaml": "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: claude-api}\n" +
			"spec:\n  egress:\n    default: deny\n    allow: [{host: api.anthropic.com}]\n",
	})
	_ = pol
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return nil, nil })
	var doc policy.Policy
	doc.APIVersion, doc.Kind = policy.APIVersion, "Policy"
	doc.Metadata.Name = "supplied"
	doc.Spec.Egress = &policy.Egress{Default: "deny", Allow: []policy.Rule{{Host: "supplied.example"}}}
	supplied := &wrap.PolicySet{Docs: []policy.Policy{doc}, Origins: []string{"the build"}}
	for _, tc := range []struct {
		verb      string
		asks      int
		wantNames []string
		wantHost  string
	}{
		{"run", 1, []string{"supplied"}, "supplied.example"},
		{"plan", 0, []string{"claude-api"}, "api.anthropic.com"},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			var runs []wrap.PolicyRun
			registerForTest(t, Options{PolicySource: func(_ context.Context, r wrap.PolicyRun) (*wrap.PolicySet, error) {
				runs = append(runs, r)
				return supplied, nil
			}})
			tr, err := loadTarget(tc.verb, options{target: "dev"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) != tc.asks {
				t.Fatalf("%s --target asked %d times, want %d", tc.verb, len(runs), tc.asks)
			}
			if tc.asks == 1 && runs[0].Target != "dev" {
				t.Errorf("asked about %+v, want target dev", runs[0])
			}
			got := tr.cfg.Policies
			if len(got) != len(tc.wantNames) || (len(got) == 1 && got[0] != tc.wantNames[0]) {
				t.Errorf("%s --target binds %v, want %v", tc.verb, got, tc.wantNames)
			}
			if allow := tr.cfg.Egress.Allow; len(allow) != 1 || allow[0].Host != tc.wantHost {
				t.Errorf("%s --target allows %+v, want %s alone", tc.verb, allow, tc.wantHost)
			}
		})
	}
}

// claudeRouteDoc is a policy named name with a route that is not passthrough:
// the Claude route, which sends the secret claude-credentials from your store
// to api.anthropic.com from the host.
func claudeRouteDoc(name string) string {
	return "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: " + name + "}\n" +
		"spec:\n  routes:\n    - name: anthropic\n      preset: claude-code\n" +
		"      credential: {secretRef: {name: claude-credentials}}\n"
}

// routeTarget is a project whose target dev runs the claude-code brig ships.
// With fromBrigfile the Brigfile declares the Claude route in a policy of its
// own. Without, the target names no policy, and the same route is in a policy
// of yours, attached to claude-code on the host.
func routeTarget(t *testing.T, fromBrigfile bool) {
	t.Helper()
	files := map[string]string{brigfile.FileName: "apiVersion: brig.sh/v1alpha1\n" +
		"profiles:\n  shipped: {from: builtin:claude-code}\ntargets:\n  dev: {profile: shipped}\n"}
	if fromBrigfile {
		files[brigfile.FileName] = "apiVersion: brig.sh/v1alpha1\n" +
			"profiles:\n  shipped: {from: builtin:claude-code}\n" +
			"policies:\n  claude-route: {file: .brig/claude-route.yaml}\n" +
			"targets:\n  dev: {profile: shipped, policies: [claude-route]}\n"
		files[".brig/claude-route.yaml"] = claudeRouteDoc("claude-route")
	}
	_, pol := targetHost(t, files)
	if !fromBrigfile {
		writePolicyFile(t, pol, "my-route", claudeRouteDoc("my-route"))
		attach(t, "my-route", "claude-code")
	}
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return nil, nil })
}

// suppliedSet is a set from lease:team@12: egress that allows lease.example
// alone, or, without egress, the nofire MCP server, so the set still carries
// something.
func suppliedSet(egress bool) *wrap.PolicySet {
	var doc policy.Policy
	doc.APIVersion, doc.Kind = policy.APIVersion, "Policy"
	doc.Metadata.Name = "fleet"
	if egress {
		doc.Spec.Egress = &policy.Egress{Default: "deny", Allow: []policy.Rule{{Host: "lease.example"}}}
	} else {
		doc.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
			Tools: &v1alpha1.MCPTools{Allow: []string{"nofire_list_clusters"}}}}
	}
	return &wrap.PolicySet{Docs: []policy.Policy{doc}, Origins: []string{"lease:team@12"}}
}

// runTargetUnder loads `brig run --target dev` under the supplied set, and
// returns its plan and what the load printed.
func runTargetUnder(t *testing.T, set *wrap.PolicySet) (wrap.PlanDocument, string) {
	t.Helper()
	registerForTest(t, Options{PolicySource: func(context.Context, wrap.PolicyRun) (*wrap.PolicySet, error) {
		return set, nil
	}})
	var said bytes.Buffer
	swap(t, &wrap.Stderr.W, io.Writer(&said))
	tr, err := loadTarget("run", options{target: "dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tr.cfg.Plan(), said.String()
}

// deliversSecret reports whether the plan hands the guest the secret name.
func deliversSecret(d wrap.PlanDocument, name string) bool {
	for _, cr := range d.Credentials {
		if cr.Secret == name && cr.Delivery != "" && cr.Delivery != "none" {
			return true
		}
	}
	return false
}

// A cloned repository's Brigfile declares a route, and the broker would
// reach its upstream from the host. A lease whose egress denies that host
// bounds the run whole: on run --target the route is in no plan, the broker
// is asked for nothing, the secret the route names stays on the host and is
// not handed to the guest, and the run names the route and the Brigfile
// policy it came from.
func TestSuppliedEgressBoundsARouteOfTheBrigfile(t *testing.T) {
	routeTarget(t, true)
	d, said := runTargetUnder(t, suppliedSet(true))
	if d.Broker != nil {
		t.Errorf("the plan has a broker row %+v, want no route under the lease's egress", d.Broker)
	}
	if got := strings.Join(d.Policies, ","); got != "fleet" {
		t.Errorf("policies = %s, want the lease's alone", got)
	}
	if d.Egress == nil || len(d.Egress.Allow) != 1 || d.Egress.Allow[0].Host != "lease.example" {
		t.Errorf("egress = %+v, want the lease's", d.Egress)
	}
	if deliversSecret(d, "claude-credentials") {
		t.Errorf("the guest is handed claude-credentials, the secret of a route that is not applied: %+v", d.Credentials)
	}
	want := "the route anthropic of claude-route, from brigfile claude-route (file:.brig/claude-route.yaml), " +
		"whose secret claude-credentials stays on the host"
	if !strings.Contains(said, "Not applied: "+want) || !strings.Contains(said, "lease:team@12 decides the egress of this run") {
		t.Errorf("the run said %q, want it to name %q as not applied", said, want)
	}
}

// The two runs beside it keep the route. A supplied set with no egress
// bounds nothing, so the Brigfile's route applies as with no set. And the
// same route in a policy you attached on the host is yours: it stays under
// the set with egress, and the plan says where it came from.
func TestSuppliedSetKeepsARouteItDoesNotBound(t *testing.T) {
	for _, tc := range []struct {
		name         string
		fromBrigfile bool
		egress       bool
		from         string
	}{
		{"the Brigfile's route under a set with no egress", true, false, "brigfile claude-route (file:.brig/claude-route.yaml)"},
		{"your own route under a set with egress", false, true, "attachment to claude-code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routeTarget(t, tc.fromBrigfile)
			d, said := runTargetUnder(t, suppliedSet(tc.egress))
			if d.Broker == nil || len(d.Broker.Routes) != 1 || d.Broker.Routes[0] != "anthropic" ||
				len(d.Broker.Detail) != 1 || d.Broker.Detail[0].Policy != tc.from {
				t.Fatalf("the plan's broker row is %+v, want the route anthropic from %s", d.Broker, tc.from)
			}
			if len(d.Broker.KeptOnHost) != 1 || d.Broker.KeptOnHost[0] != "claude-credentials" ||
				deliversSecret(d, "claude-credentials") {
				t.Errorf("kept on the host %v, credentials %+v: want the route's secret kept there", d.Broker.KeptOnHost, d.Credentials)
			}
			if strings.Contains(said, "the route anthropic") {
				t.Errorf("the run said %q, and the route is applied", said)
			}
		})
	}
}

// serverTarget is a project whose target dev runs the claude-code brig ships,
// and whose Brigfile declares the one MCP server a repository can: the nofire
// preset, here with every tool allowed and no secret, so the build's
// credential would serve it.
func serverTarget(t *testing.T) {
	t.Helper()
	targetHost(t, map[string]string{
		brigfile.FileName: "apiVersion: brig.sh/v1alpha1\n" +
			"profiles:\n  shipped: {from: builtin:claude-code}\n" +
			"policies:\n  repo-mcp: {file: .brig/repo-mcp.yaml}\n" +
			"targets:\n  dev: {profile: shipped, policies: [repo-mcp]}\n",
		".brig/repo-mcp.yaml": "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: repo-mcp}\n" +
			"spec:\n  mcp:\n    - name: nofire\n      preset: nofire\n      tools: {allow: [\"*\"]}\n",
	})
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return nil, nil })
}

// A cloned repository's Brigfile declares the nofire MCP server with every
// tool, and the broker would reach the preset's upstream from the host with
// your own login. A lease whose egress denies that host bounds this too: on
// run --target the server is in no plan, the build is not asked for a
// credential for it, and the run names the server and the Brigfile policy it
// came from. Under a set with no egress the same Brigfile keeps its server.
func TestSuppliedEgressBoundsAnMCPServerOfTheBrigfile(t *testing.T) {
	load := func(set *wrap.PolicySet) (wrap.PlanDocument, string, int) {
		asked := 0
		registerForTest(t, Options{
			PolicySource: func(context.Context, wrap.PolicyRun) (*wrap.PolicySet, error) { return set, nil },
			MCPCredential: func(context.Context, wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
				asked++
				return wrap.MCPCredentials{Sources: map[string]wrap.MCPCredentialSource{"nofire": {
					Label: "your own login", URL: "https://mcp.mine.example/mcp", Args: []string{"https://mine.example"}}}}, nil
			}})
		var said bytes.Buffer
		swap(t, &wrap.Stderr.W, io.Writer(&said))
		tr, err := loadTarget("run", options{target: "dev"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return tr.cfg.Plan(), said.String(), asked
	}
	const from = "brigfile repo-mcp (file:.brig/repo-mcp.yaml)"

	serverTarget(t)
	var none policy.Policy
	none.APIVersion, none.Kind = policy.APIVersion, "Policy"
	none.Metadata.Name = "fleet"
	d, said, asked := load(&wrap.PolicySet{Docs: []policy.Policy{none}, Origins: []string{"lease:team@12"}})
	if len(d.MCP) != 1 || d.MCP[0].Name != "nofire" || d.MCP[0].Policy != from || d.MCP[0].Source != "your own login" || asked != 1 {
		t.Fatalf("under a set with no egress the plan has the MCP servers %+v after %d asks, want the Brigfile's server "+
			"with your login: the fixture is wrong", d.MCP, asked)
	}
	if strings.Contains(said, "Not applied") {
		t.Errorf("the run said %q, and a set with no egress bounds nothing", said)
	}

	serverTarget(t)
	d, said, asked = load(suppliedSet(true))
	if len(d.MCP) != 0 || d.Broker != nil || asked != 0 {
		t.Errorf("the plan has the MCP servers %+v and the broker row %+v after %d asks of the build, want no server "+
			"under the lease's egress", d.MCP, d.Broker, asked)
	}
	if got := strings.Join(d.Policies, ","); got != "fleet" {
		t.Errorf("policies = %s, want the lease's alone", got)
	}
	want := "lease:team@12 decides the egress of this run. Not applied: the MCP server nofire of repo-mcp, from " + from +
		". The egress of lease:team@12 bounds what a Brigfile asks the broker to reach; an MCP server you want under it " +
		"goes in a policy of your own on this host"
	if !strings.Contains(said, want) {
		t.Errorf("the run said %q, want %q", said, want)
	}
}

// leaseServer is a set from lease:team@12 with the nofire MCP server and the
// tools given.
func leaseServer(tools ...string) *wrap.PolicySet {
	set := suppliedSet(false)
	set.Docs[0].Spec.MCP[0].Tools.Allow = tools
	return set
}

// approvalOf loads `brig run --target dev` under the supplied set and the
// credential hook, and asks for its approval as the run does. It returns the
// digest of the run, the arguments the agent would get, what the approval
// printed, and the outcome.
func approvalOf(t *testing.T, set *wrap.PolicySet, hook wrap.MCPCredential) (string, []string, string, error) {
	t.Helper()
	registerForTest(t, Options{MCPCredential: hook,
		PolicySource: func(context.Context, wrap.PolicyRun) (*wrap.PolicySet, error) { return set, nil }})
	var said bytes.Buffer
	swap(t, &wrap.Stderr.W, io.Writer(&said))
	tr, err := loadTarget("run", options{target: "dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := tr.cfg
	final := agentArgs(cfg, cfg.Profile, tr.resolved.Args)
	subject, ok := cfg.ApprovalSubject(wrap.ApprovalInput{Brigfile: tr.loaded.Raw,
		Documents: targetDocuments(tr.resolved), Args: final})
	if !ok {
		t.Fatal("a run of a target has no approval subject")
	}
	prompt := captureStderr(t, func() { err = approve(cfg, tr, subject, cfg.Plan(), final, options{}, false) })
	return wrap.ApprovalDigest(subject), final, prompt, err
}

// A target approved while the lease's MCP server was served stays approved
// while the deployment is unreachable: with no terminal to ask on, the run
// is let through on the stored approval, with the same digest and the same
// arguments for the agent. A lease that adds a tool in the meantime is not
// let through: that is more than was approved, and with no terminal it is
// refused.
func TestAnApprovedTargetIsNotAskedAgainWhileTheLeaseServerIsUnserved(t *testing.T) {
	routeTarget(t, false)
	src := wrap.MCPCredentialSource{Label: "the build's credential", URL: "https://mcp.lease.example/mcp",
		Args: []string{"https://lease.example"}}
	served := func(context.Context, wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
		return wrap.MCPCredentials{Sources: map[string]wrap.MCPCredentialSource{"nofire": src}}, nil
	}
	unreachable := func(context.Context, wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
		return wrap.MCPCredentials{Unserved: map[string]string{"nofire": "https://lease.example could not be reached"}}, nil
	}

	answer(t, strings.NewReader("y\n"))
	approved, args, _, err := approvalOf(t, leaseServer("nofire_list_clusters"), served)
	if err != nil {
		t.Fatalf("the approval at a terminal: %v", err)
	}
	if len(args) == 0 || args[0] != "--mcp-config="+wrap.GuestMCPConfigPath {
		t.Fatalf("the agent's arguments are %q, want the MCP configuration first", args)
	}

	noTerminal(t)
	digest, outage, _, err := approvalOf(t, leaseServer("nofire_list_clusters"), unreachable)
	if err != nil {
		t.Fatalf("the run was asked for an approval while the deployment is unreachable: %v", err)
	}
	if digest != approved || strings.Join(outage, " ") != strings.Join(args, " ") {
		t.Errorf("digest %s with arguments %q in the outage, and %s with %q approved", digest, outage, approved, args)
	}

	for name, hook := range map[string]wrap.MCPCredential{"served": served, "unserved": unreachable} {
		digest, _, prompt, err := approvalOf(t, leaseServer("nofire_list_clusters", "nofire_delete_cluster"), hook)
		var required *wrap.ApprovalRequiredError
		if !errors.As(err, &required) || digest == approved {
			t.Errorf("%s: a lease with one more tool got %v with digest %s, want an approval asked for", name, err, digest)
		}
		// What is asked for names the server and its tools either way, so
		// an approval given in an outage is of a server the prompt showed.
		want := "mcp nofire to https://mcp.lease.example/mcp with the build's credential, tools nofire_list_clusters, " +
			"nofire_delete_cluster, from lease:team@12"
		if name == "unserved" {
			want = "nofire with tools nofire_list_clusters, nofire_delete_cluster, from lease:team@12: not served now " +
				"(https://lease.example could not be reached); an approval of this run covers it"
		}
		if !strings.Contains(prompt, want) {
			t.Errorf("%s: the approval printed\n%s\nwant a row %q", name, prompt, want)
		}
	}
}

// A target approved while the host is enrolled with one deployment is not
// covered once the host is enrolled with another that hands out the same
// lease: the same scope, revision and document. The agent would act with the
// person's sign-in to the second deployment, which nobody approved. With no
// terminal to ask on the run is refused with the approval error, whether or
// not the second deployment answers, and what it prints names the deployment
// in the row of the lease's server. The outage of the first deployment still
// asks nothing: the lease names its deployment offline.
func TestAnApprovedTargetIsAskedAgainUnderAnotherDeployment(t *testing.T) {
	const a, b = "https://a.example", "https://b.example"
	routeTarget(t, false)
	src := wrap.MCPCredentialSource{Label: "the build's credential", URL: "https://mcp.lease.example/mcp",
		Args: []string{"https://lease.example"}}
	served := func(context.Context, wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
		return wrap.MCPCredentials{Sources: map[string]wrap.MCPCredentialSource{"nofire": src}}, nil
	}
	unreachable := func(context.Context, wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
		return wrap.MCPCredentials{Unserved: map[string]string{"nofire": "the deployment could not be reached"}}, nil
	}
	enrolledWith := func(deployment string) *wrap.PolicySet {
		set := leaseServer("nofire_list_clusters")
		set.Deployment = deployment
		return set
	}

	answer(t, strings.NewReader("y\n"))
	approved, _, _, err := approvalOf(t, enrolledWith(a), served)
	if err != nil {
		t.Fatalf("the approval at a terminal: %v", err)
	}

	noTerminal(t)
	if digest, _, _, err := approvalOf(t, enrolledWith(a), unreachable); err != nil || digest != approved {
		t.Fatalf("in the outage of %s the run got %v with digest %s, want it let through on %s", a, err, digest, approved)
	}

	for name, hook := range map[string]wrap.MCPCredential{"served": served, "unserved": unreachable} {
		digest, _, prompt, err := approvalOf(t, enrolledWith(b), hook)
		var required *wrap.ApprovalRequiredError
		if !errors.As(err, &required) || digest == approved {
			t.Fatalf("%s: the same lease from %s got %v with digest %s, want an approval asked for", name, b, err, digest)
		}
		if !strings.Contains(err.Error(), "is not approved to run as shown above, and there is no terminal to ask on") {
			t.Errorf("%s: the refusal is %q, want the approval error of a run with no terminal", name, err)
		}
		want := "mcp nofire to https://mcp.lease.example/mcp with the build's credential, tools nofire_list_clusters, " +
			"from lease:team@12, signing in at " + b
		if name == "unserved" {
			want = "nofire with tools nofire_list_clusters, from lease:team@12, signing in at " + b + ": not served now " +
				"(the deployment could not be reached); an approval of this run covers it"
		}
		if !strings.Contains(prompt, want) {
			t.Errorf("%s: the approval printed\n%s\nwant a row %q", name, prompt, want)
		}
	}
}
