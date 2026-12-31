package wrap

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
)

// MCP servers: the remote MCP servers the policies bound to a run declare
// under spec.mcp. The broker stands in front of each, at
// https://brig.internal/<sandbox>/mcp/<name>: it holds the credential,
// enforces the tool allowlist and audits each call. The guest holds an MCP
// token that reaches the broker and nothing else.
//
// They are a guest service of kind mcp, so the run takes the posture and the
// divert of every service at brig.internal. Claude Code is pointed at them
// by the guest's MCP configuration, so only a run that mcpWired accepts
// takes them.

// mcpKind is the guest service kind of the MCP servers, under which the
// broker registers and revokes them.
const mcpKind = "mcp"

// mcpTokenVar holds the MCP token in the guest's environment. The MCP
// configuration names it, and Claude Code expands it when it reads the file,
// so the token is never written into the guest.
const mcpTokenVar = "BRIG_MCP_TOKEN"

// MCPCredentialServer is a preset server of a run, as an MCPCredential is
// told of it.
type MCPCredentialServer struct {
	Name   string
	Preset v1alpha1.MCPPreset
	// SecretRef is the secret the server names, or "" when it names none.
	SecretRef string
	// Supplied says the server is of the set the build's PolicySource
	// supplied, not of a policy of the person's. Such a server names no
	// secret, so a build that serves it must say whose credential it gets.
	Supplied bool
	// Granted says the server's credential is granted at run time, on the
	// broker's control socket (credential.grant). A build supplies nothing
	// for it: brig drops a source returned for such a server.
	Granted bool
}

// MCPCredentialRun describes the run an MCPCredential is asked about. It
// carries names and facts only, nothing a build could use to change the run.
type MCPCredentialRun struct {
	// Profile is the name of the profile the run boots, and Sandbox the
	// sandbox it boots or joins.
	Profile, Sandbox string
	// NoTerminal says the run has no terminal to ask the person on.
	NoTerminal bool
	// Verbosity is how much the run says about itself, so a build prints at
	// the level the person asked for.
	Verbosity Verbosity
	// Preview says the run is only reported, by brig plan or brig info.
	// Nothing after Load runs for it, so Prepare is never called.
	Preview bool
	// Servers are the run's preset servers, the only ones a source may
	// serve.
	Servers []MCPCredentialServer
}

// MCPCredentialSource is where the broker gets one preset server's token in
// place of a secret. See injector.MCPSource.
type MCPCredentialSource struct {
	// Label names the source to a person, in the plan and the approval, in
	// place of a secret's name.
	Label string
	// URL is where the token goes, in place of the preset's url.
	URL string
	// Args are the helper's arguments before URL.
	Args []string
}

// MCPCredentials is a build's answer about one run.
type MCPCredentials struct {
	// Sources are by server name. A server with no source keeps its
	// credential.secretRef, and one with neither is refused.
	Sources map[string]MCPCredentialSource
	// Prepare, if set, runs after the run is admitted and before it boots.
	// It may ask the person and wait on them, which Load must not: Load
	// also serves a target run before its approval. An error stops the run.
	Prepare func(ctx context.Context) error
	// Unserved says why the build has no source for a supplied server, by
	// server name, in words for the person. Load leaves such a server out of
	// the run and prints the reason. It is read for no other server.
	Unserved map[string]string
}

// MCPCredential lets a build supply the credential of a run's preset MCP
// servers. Load calls it once, and only for a run with a preset server. It
// must not ask the person or wait on them: that is Prepare's. An error stops
// the run before it boots.
type MCPCredential func(ctx context.Context, run MCPCredentialRun) (MCPCredentials, error)

// noCredentialRefusal is the refusal of a preset server that has no
// credential and no source to stand for one.
const noCredentialRefusal = "mcp server %s names no credential, and none was supplied for it; " +
	"name credential.secretRef"

// mcpSourceFor is the source of entry e among sources, or nil. Only a preset
// server has one: a server that names the preset's URL by hand is not the
// preset, so the supplied token never reaches it.
//
// A server whose credential is granted at run time never has one, whatever
// the build returned. Its policy says that the credential comes from whoever
// holds the broker's control socket, and a sign-in on this host must not
// stand in for it: the server would then be called as the person at the
// keyboard, with no grant placed. Every reader of a source comes through
// here, the plan and the registration alike.
func mcpSourceFor(e policy.MCPEntry, sources map[string]MCPCredentialSource) *MCPCredentialSource {
	if e.Server.Preset == "" || e.Server.Credential.Granted() {
		return nil
	}
	src, ok := sources[e.Server.Name]
	if !ok {
		return nil
	}
	return &src
}

// askMCPCredential asks hook for the sources of the preset servers among
// mcp, and checks its answer. supplied names the servers of a supplied set.
// It returns nothing when there is no hook or no such server.
func askMCPCredential(hook MCPCredential, mcp []policy.MCPEntry, supplied []string, run MCPCredentialRun) (MCPCredentials, error) {
	if hook == nil {
		return MCPCredentials{}, nil
	}
	for _, e := range mcp {
		if e.Server.Preset == "" {
			continue
		}
		sv := MCPCredentialServer{Name: e.Server.Name, Preset: e.Server.Preset,
			Supplied: slices.Contains(supplied, e.Server.Name)}
		if c := e.Server.Credential; c != nil {
			sv.SecretRef = c.SecretRef.Name
			sv.Granted = c.Granted()
		}
		run.Servers = append(run.Servers, sv)
	}
	if len(run.Servers) == 0 {
		return MCPCredentials{}, nil
	}
	got, err := hook(context.Background(), run)
	if err != nil {
		return MCPCredentials{}, fmt.Errorf("the credential of the MCP servers could not be supplied: %w", err)
	}
	// The broker checks the URL again. Checked here too, so the plan never
	// shows a source the broker would refuse.
	for name, src := range got.Sources {
		if !slices.ContainsFunc(run.Servers, func(sv MCPCredentialServer) bool { return sv.Name == name }) {
			return MCPCredentials{}, fmt.Errorf("the build supplied a credential for mcp server %s, "+
				"which is not a preset server of the run", printable(name))
		}
		if src.Label == "" {
			return MCPCredentials{}, fmt.Errorf("the build supplied a credential for mcp server %s with no label", name)
		}
		if err := v1alpha1.CheckMCPURL(src.URL); err != nil {
			return MCPCredentials{}, fmt.Errorf("the build supplied a credential for mcp server %s: %s", name,
				printable(err.Error()))
		}
	}
	return got, nil
}

// sourceReplacedSecrets are the secrets that only servers with a source
// name. They stay withheld from the guest, and the broker never reads them,
// so the run does not need them in the store. A secret a route or another
// server also names is still read, and is not one of them.
func sourceReplacedSecrets(routes map[string]string, servers []policy.MCPEntry,
	sources map[string]MCPCredentialSource) []string {
	replaced, read := map[string]bool{}, map[string]bool{}
	for name := range routes {
		read[name] = true
	}
	for _, e := range servers {
		c := e.Server.Credential
		if c == nil || c.SecretRef.Name == "" {
			continue
		}
		if mcpSourceFor(e, sources) != nil {
			replaced[c.SecretRef.Name] = true
		} else {
			read[c.SecretRef.Name] = true
		}
	}
	var out []string
	for name := range replaced {
		if !read[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// prepareMCPCredential runs the build's Prepare, if it gave one. EnsureRunning
// calls it after the admission, so a target run that was not approved never
// reaches a step that can ask the person anything.
func (c *Config) prepareMCPCredential() error {
	if c.mcpPrepare == nil {
		return nil
	}
	if err := c.mcpPrepare(context.Background()); err != nil {
		return fmt.Errorf("the credential of the MCP servers of %s could not be prepared: %w", c.VMName, err)
	}
	return nil
}

// printable is s with each rune a terminal would not show as itself, such as
// a C1 control, a bidi override or a line separator, written as a \u escape.
// A URL or a label can carry such runes, and printed raw they could make the
// plan or the approval read as something else.
func printable(s string) string {
	if !strings.ContainsFunc(s, notPrintable) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if notPrintable(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func notPrintable(r rune) bool { return !unicode.IsPrint(r) }

// brokerProcess serves MCP servers as it serves routes, from the broker
// directory under ~/.brig/host.
func (b *brokerProcess) RegisterMCP(s injector.MCPSandbox) (injector.AddResponse, error) {
	dir, err := injector.Dir()
	if err != nil {
		return injector.AddResponse{}, err
	}
	running, added, err := injector.RegisterMCP(dir, s)
	if err != nil {
		return injector.AddResponse{}, err
	}
	b.client = &running.Client
	return added, nil
}

func (b *brokerProcess) MintMCP(r injector.MCPMintRequest) (string, error) {
	if b.client == nil {
		return "", injector.ErrNotRunning
	}
	return b.client.MintMCP(r)
}

// brokeredMCPSecrets are the secrets the credentials of MCP servers name, by
// secret, with the server that names each. Each stays on the host as a
// route's does: the broker sends it upstream, and a copy in the guest would
// reach the server around the tool allowlist.
//
// A server with a credential source is listed too. The broker never reads
// its secret, but a copy in the guest would still reach the server.
func brokeredMCPSecrets(servers []policy.MCPEntry) map[string]string {
	out := map[string]string{}
	for _, e := range servers {
		if c := e.Server.Credential; c != nil && c.SecretRef.Name != "" {
			out[c.SecretRef.Name] = e.Server.Name
		}
	}
	return out
}

// addMCPServers adds each MCP server of this run to the guest's MCP
// configuration, at its path under brig.internal, with the token in
// mcpTokenVar. Two entries under one name are a refusal of the run, kept in
// mcpErr, rather than one server left out.
func (c *Config) addMCPServers() {
	if c.mcpErr != nil {
		return
	}
	for _, e := range c.mcp {
		if err := c.addMCPEntry(c.mcpEntry(e.Server.Name)); err != nil {
			c.mcpErr = err
			return
		}
	}
}

// mcpEntry is the entry of the MCP server name of this sandbox in the
// guest's MCP configuration.
func (c *Config) mcpEntry(name string) MCPEntry {
	return MCPEntry{Name: name, URL: injector.HostEndpoint{}.Base() + "/" + c.VMName + "/" + mcpKind + "/" + name,
		TokenVar: mcpTokenVar}
}

// mcpWired reports whether brig points this run's agent at its MCP servers,
// by the rule agentArgs in internal/cli adds --mcp-config under: the
// claude-code profile, or a target whose Brigfile runs the claude-code brig
// ships. A repository can call its own profile claude-code, so a target's
// name says nothing.
func (c *Config) mcpWired() bool { return mcpWiredTo(c.target, c.Profile.Name) }

// mcpWiredTo is mcpWired for a run of the profile named name, of target or
// of no target, before its Config exists.
func mcpWiredTo(target *Target, name string) bool {
	if target != nil {
		return target.ProfileSource == "builtin:claude-code"
	}
	return name == "claude-code"
}

// mcpAgent names the agent of this run in an MCP message: the profile, and
// for a target where the Brigfile took it from.
func (c *Config) mcpAgent() string { return mcpAgentOf(c.target, c.Profile.Name) }

// mcpAgentOf is mcpAgent before the Config exists.
func mcpAgentOf(target *Target, name string) string {
	if target != nil {
		return "the profile " + name + " (" + target.ProfileSource + ")"
	}
	return "the profile " + name
}

// suppliedMCPNote opens a line about the MCP servers names of the supplied
// set label: "the MCP server x of <label> is", or "are" for several.
func suppliedMCPNote(names []string, label string) string {
	shown := make([]string, len(names))
	for i, n := range names {
		shown[i] = printable(n)
	}
	if len(names) == 1 {
		return "the MCP server " + shown[0] + " of " + label + " is"
	}
	return "the MCP servers " + strings.Join(shown, ", ") + " of " + label + " are"
}

// mcpList names each policy with its MCP servers, the way a refusal does:
// "policy a (mcp x)" or "policies a (mcp x), b (mcp y)". plural says which,
// so the refusal's verb agrees.
func (c *Config) mcpList() (list string, plural bool) {
	byPolicy := map[string][]string{}
	var order []string
	for _, e := range c.mcpDeclared() {
		if _, ok := byPolicy[e.Policy]; !ok {
			order = append(order, e.Policy)
		}
		byPolicy[e.Policy] = append(byPolicy[e.Policy], e.Server.Name)
	}
	var out []string
	for _, p := range order {
		out = append(out, fmt.Sprintf("%s (mcp %s)", p, strings.Join(byPolicy[p], ", ")))
	}
	if len(out) > 1 {
		return "policies " + strings.Join(out, ", "), true
	}
	return "policy " + strings.Join(out, ", "), false
}

// mcpRefusal is why this run cannot have the MCP servers its policies
// declare, or nil. Read-only, because Plan calls it through sessionRefusal.
//
// Only claude-code is pointed at the servers. Any other agent would get a
// token, an isolated network and no server, so the run is refused rather
// than booted without what its policy names. The guest reaches the servers
// at brig.internal, so the run needs a run path that routes that name to the
// broker, as every guest service does.
func (c *Config) mcpRefusal() error {
	if c.mcpErr != nil {
		return fmt.Errorf("the policies bound to %s cannot apply together: %w", c.subject(), c.mcpErr)
	}
	// A server that is declared and unserved is refused where a served one
	// is, so a run is not started in an outage on a run path that refuses it
	// once the deployment answers.
	if len(c.mcp) == 0 && len(c.mcpUnserved) == 0 {
		return nil
	}
	// A preset sends {value} in a header. With no secret and no source
	// there is nothing to fill it with. An unserved server is not in mcp:
	// it has neither by its nature, and is left out, not refused.
	for _, e := range c.mcp {
		if e.Server.Preset != "" && e.Server.Credential == nil && mcpSourceFor(e, c.mcpSources) == nil {
			return fmt.Errorf(noCredentialRefusal, e.Server.Name)
		}
	}
	list, plural := c.mcpList()
	declares, wayOut := "declares", "detach the policy"
	if plural {
		declares, wayOut = "declare", "detach the policies"
	}
	if !c.mcpWired() {
		return fmt.Errorf("%s %s MCP servers, which brig serves only to claude-code, so %s "+
			"would get none; run claude-code, or %s", list, declares, c.mcpAgent(), wayOut)
	}
	return c.brigInternalRefusal("each MCP server of " + list)
}

// forgetMCPOnly revokes the MCP token of this sandbox and keeps its routes
// registered, so the session tokens of an agent another exec started stay
// valid. A failure is said and does not fail the exec.
func (c *Config) forgetMCPOnly() {
	if err := c.routeBroker().ForgetService(mcpKind, c.VMName); err != nil {
		c.warnf("the credential broker could not revoke the MCP token of %s: %v", c.VMName, err)
	}
}

// serveMCP registers this sandbox's MCP servers with the broker, mints an
// MCP token for this exec, and records what the guest is handed. Called on
// every exec, after serveRoutes, which registers no route for a run with
// none: a broker that started again since the last exec has lost the
// registration, and the same registration again keeps the token of an agent
// already running valid.
//
// Another set of servers than the one registered is refused by the broker,
// since a token already minted would reach them. The registration before is
// removed, which revokes that token, and this one takes its place.
//
// The routes and the MCP servers of a sandbox share its divert socket and
// the broker's CA, so the answer is checked against what the gateway was
// handed and what serveRoutes took.
func (c *Config) serveMCP() error {
	c.mcpVars = nil
	if len(c.mcp) == 0 {
		return nil
	}
	reg, err := c.mcpSandbox(c.mcp)
	if err != nil {
		return err
	}
	b := c.routeBroker()
	added, err := b.RegisterMCP(reg)
	var ref *injector.RefusedError
	if errors.As(err, &ref) && ref.Status == http.StatusConflict {
		if err := b.ForgetService(mcpKind, c.VMName); err != nil {
			return fmt.Errorf("could not remove the MCP servers %s was registered with before: %w", c.VMName, err)
		}
		added, err = b.RegisterMCP(reg)
	}
	return c.takeMCP(b, added, err)
}

// serveLiveMCP is serveMCP for a sandbox that is up, which may hold a
// registration an earlier call made.
//
// A server of a supplied set that is unserved now may be one the sandbox was
// started with: the deployment answered then and does not now. Registering
// the servers without it would be another set than the one registered, so
// the broker's refusal and the removal that answers it would revoke the
// token of the agent already running, for an outage. So the set as declared
// is sent first, with no credential source for the unserved server. The
// broker takes that for the registration it holds, keeps the source it has,
// and leaves the tokens valid (see sameMCP and updateMCP in
// cmd/brig-broker). The sandbox then still has the server, and its MCP
// configuration names it.
//
// The broker refuses that registration in three cases, and each goes on as
// serveMCP does. With none to keep, a server with no credential and no
// source cannot be registered, and the servers that are served are
// registered alone. With another one, the set changed since: the set
// declares another tool list, or the person changed their servers. The
// registration is then replaced, which is how a narrower list from the
// organization reaches a sandbox with no restart, in an outage too.
//
// The third is a registration of the same servers whose source is not the
// set's own. The broker compares servers and not sources, and the source it
// holds can be the person's own for an identical server, at the deployment
// brig login uses, or the set's from a deployment the host was enrolled with
// before. Kept, it would answer for the set's server with a credential of
// another deployment until a run reached the set's own. So each server of
// the set is registered as the set's, with the deployment the set names
// (see mcpSandbox), and the broker keeps a source only when it was
// registered as the same (keepMCP in cmd/brig-broker). Otherwise it refuses,
// the registration is removed here as one of other servers is, and the
// server is not served until its deployment answers. The call says so: the
// agent already running loses a server it had.
func (c *Config) serveLiveMCP() error {
	if len(c.mcpUnserved) == 0 {
		return c.serveMCP()
	}
	c.mcpVars = nil
	reg, err := c.mcpSandbox(c.mcpDeclared())
	if err != nil {
		return err
	}
	b := c.routeBroker()
	added, err := b.RegisterMCP(reg)
	var ref *injector.RefusedError
	if errors.As(err, &ref) && ref.Kind != injector.RefusalRevoked {
		if ref.Kind == injector.RefusalMCPSource {
			c.warnf("%s in this sandbox: the credential broker holds a credential for it that is not the one %s, "+
				"so the registration it holds is removed", unservedNames(c.mcpUnserved, "does not stay", "do not stay"),
				c.suppliedSignIn())
		}
		// Nothing to keep. A registration of other servers must not outlive
		// this call when no server is left to replace it with.
		if len(c.mcp) == 0 {
			c.forgetMCPOnly()
		}
		return c.serveMCP()
	}
	if err := c.takeMCP(b, added, err); err != nil {
		return err
	}
	for _, e := range c.mcpUnserved {
		name := e.Server.Name
		if !slices.ContainsFunc(c.mcpEntries, func(o MCPEntry) bool { return o.Name == name }) {
			c.mcpEntries = append(c.mcpEntries, c.mcpEntry(name))
		}
	}
	// Load said the server is not applied, which is true of this call's
	// credential and not of the sandbox. Said, so the two lines do not leave
	// the person thinking the running agent lost it.
	c.warnf("%s in this sandbox as it was started with: the credential broker keeps the registration it holds",
		unservedNames(c.mcpUnserved, "stays", "stay"))
	return nil
}

// unservedNames opens a line about servers, the unserved servers of a
// supplied set: "the MCP server x <one>", or "the MCP servers x, y <many>".
func unservedNames(servers []policy.MCPEntry, one, many string) string {
	names := make([]string, len(servers))
	for i, e := range servers {
		names[i] = printable(e.Server.Name)
	}
	if len(names) == 1 {
		return "the MCP server " + names[0] + " " + one
	}
	return "the MCP servers " + strings.Join(names, ", ") + " " + many
}

// suppliedSignIn says whose credential the servers of the supplied set are
// served with, to end "a credential that is not the one ...": the sign-in to
// the deployment the set names, or the set's own when it names none.
func (c *Config) suppliedSignIn() string {
	if c.mcpDeployment == "" {
		return "its policy source supplies"
	}
	return "that signs in at " + printable(c.mcpDeployment)
}

// mcpDeclared are the MCP servers this run declares, served and unserved, in
// the order its policies declare them: the order they were registered in
// when all were served.
func (c *Config) mcpDeclared() []policy.MCPEntry {
	if len(c.mcpUnserved) == 0 {
		return c.mcp
	}
	at := map[string]int{}
	for _, doc := range c.policyDocs {
		for _, s := range doc.Spec.MCP {
			at[s.Name] = len(at)
		}
	}
	all := slices.Concat(c.mcp, c.mcpUnserved)
	slices.SortStableFunc(all, func(a, b policy.MCPEntry) int { return at[a.Server.Name] - at[b.Server.Name] })
	return all
}

// mcpSandbox is the registration of servers for this sandbox, each with the
// credential source the build gave it, if any, and each server of the
// supplied set marked as the set's.
func (c *Config) mcpSandbox(servers []policy.MCPEntry) (injector.MCPSandbox, error) {
	router, ok := c.Runtime.(runtime.BrigInternalRouter)
	if !ok {
		return injector.MCPSandbox{}, fmt.Errorf("the runtime %s cannot say where its guest reaches %s", c.Runtime.Kind(),
			injector.BrigInternal)
	}
	addr, err := router.BrigInternalAddr(c.VMName)
	if err != nil {
		return injector.MCPSandbox{}, fmt.Errorf("could not find where the guest of %s reaches %s: %w", c.VMName,
			injector.BrigInternal, err)
	}
	reg := injector.MCPSandbox{ID: c.VMName, Profile: c.brokerProfile(), BrigInternal: addr.String()}
	for _, e := range servers {
		sv := injector.MCPServer{Policy: e.Policy, Server: e.Server}
		if src := mcpSourceFor(e, c.mcpSources); src != nil {
			sv.Source = &injector.MCPSource{URL: src.URL, Args: slices.Clone(src.Args)}
		}
		// A server of the supplied set is registered as the set's, served or
		// not. With its source that marks the source as the set's own. With
		// none, in an outage, it tells the broker which source it may keep:
		// one that was registered as the same set's, and never the person's
		// own for an identical server or one of another deployment.
		if slices.Contains(c.mcpSupplied, e.Server.Name) {
			sv.Supplied = &injector.MCPSupplied{Deployment: c.mcpDeployment}
		}
		reg.Servers = append(reg.Servers, sv)
	}
	return reg, nil
}

// olderBrokerSupplied is how a broker older than MCPServer.Supplied refuses a
// registration that carries it: it decodes the control body strictly, and
// these are the words of encoding/json for a field it does not know.
const olderBrokerSupplied = `unknown field "supplied"`

// takeMCP takes the broker's answer to a registration of this sandbox's MCP
// servers: it checks the answer, mints the MCP token of this exec and
// records what the guest is handed.
func (c *Config) takeMCP(b routeServer, added injector.AddResponse, err error) error {
	var ref *injector.RefusedError
	// A revoked sandbox is not run without its MCP servers, as without its
	// routes. The broker's words say who revoked it and how to reinstate it.
	if errors.As(err, &ref) && ref.Kind == injector.RefusalRevoked {
		return fmt.Errorf("the credential broker refuses the MCP servers of %s: %s", c.VMName, ref.Message)
	}
	// A broker that an earlier brig started reads the mark of a supplied
	// server as an unknown field and answers 400. Nothing restarts it, since
	// a live broker is reused, so the error says how: the broker exits when
	// its last sandbox stops.
	if errors.As(err, &ref) && ref.Status == http.StatusBadRequest && strings.Contains(ref.Message, olderBrokerSupplied) {
		return fmt.Errorf("could not register the MCP servers of %s: the credential broker that is running was "+
			"started by an earlier brig and does not know the MCP server of a lease; stop the broker with "+
			"`brig stop` on every sandbox and run again", c.VMName)
	}
	if err != nil {
		return fmt.Errorf("could not register the MCP servers of %s with the credential broker: %w", c.VMName, err)
	}
	// The gateway is handed the socket before the broker answers, as for a
	// route. A broker that listens elsewhere would leave the guest's
	// connections reset.
	if want := c.diverts(); !want.Requested() || added.DivertSocket != want.Socket {
		return fmt.Errorf("the credential broker listens for the diverted connections of %s on %q, "+
			"and brig expected %q; stop the broker with `brig stop` on every sandbox and run again",
			c.VMName, added.DivertSocket, want.Socket)
	}
	ca, err := checkBrigCA(added.CA)
	if err != nil {
		return fmt.Errorf("the credential broker handed over a brig CA that brig will not put in the "+
			"guest: %w", err)
	}
	// One broker makes one CA. Another CA here means two brokers answered
	// the registrations of one sandbox, and the guest would trust one and
	// be served by the other.
	if c.brigCA != "" && c.brigCA != ca {
		return fmt.Errorf("the credential broker handed the MCP servers of %s a different brig CA from "+
			"its routes; stop the broker with `brig stop` on every sandbox and run again", c.VMName)
	}
	c.brigCA = ca
	token, err := b.MintMCP(injector.MCPMintRequest{
		Sandbox:    c.VMName,
		Session:    c.RawName,
		TTLSeconds: int64(injector.TokenTTL / time.Second),
	})
	if err != nil {
		return fmt.Errorf("could not mint an MCP token for %s: %w", c.VMName, err)
	}
	// Secret, so the token never goes on a command line.
	c.mcpVars = []runtime.Var{{Name: mcpTokenVar, Value: token, Secret: true}}
	// A run with an endpoint route has the CA variables from its routes.
	if len(c.endpointRoutes()) == 0 {
		c.mcpVars = append(c.mcpVars, injector.CAVars()...)
	}
	return nil
}

// mcpNames are the names of this run's MCP servers, for the boot's line.
func (c *Config) mcpNames() string {
	names := make([]string, len(c.mcp))
	for i, e := range c.mcp {
		names[i] = e.Server.Name
	}
	return strings.Join(names, ", ")
}
