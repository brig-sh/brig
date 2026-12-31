package wrap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// Plan is `brig plan`: the permissions of a run of this Config, read without
// opening a secret.
//
// It is built from the Config Load resolved, the same one `brig info` and a
// run read, so the three cannot disagree about the home, the network or the
// image. What it does not share with them is BuildEnv. BuildEnv reads every
// needed secret out of the store, fails on a missing one, and writes the git
// helper into the guest home. The plan lists the store instead, which reads
// names and no values, and it writes nothing. So a missing secret is a row
// marked unresolved and the command still answers.
//
// It asks the checks EnsureRunning makes before it prepares anything, and
// says when one refuses. Without them a plan would show an enforced policy,
// or a network of the sandbox's own, for a run `brig run` refuses.
func (c *Config) Plan() PlanDocument {
	listing, listed := c.listSecrets()
	stored := func(name string) (bool, bool) {
		if !listed {
			return false, false
		}
		_, ok := listing[name]
		return ok, true
	}
	d := PlanDocument{
		Session: c.RawName,
		Profile: c.Profile.Name,
		Sandbox: c.VMName,
		Runtime: PlanRuntime{
			InfoRuntime: c.infoRuntime(),
			Backend:     c.planBackend(),
		},
		Isolation: c.isolationLine(),
		Home:      PlanMount{Guest: c.Profile.GuestHome, Mode: homeInSandbox},
		Persist:   c.planPersist(),
		Skills:    c.planSkills(),
		Image:     InfoImage{Ref: c.Image, Pull: c.Pull},
		Verify:    c.infoVerify(),
		// The Info payload's own line, so the two agree on what the running
		// sandbox has, what its next boot gets, and why a backend refuses it.
		Network:  c.networkLine(),
		Posture:  string(c.Network),
		Ports:    []string{},
		Policies: []string{},
		NoPolicy: len(c.Policies) == 0,
		Limits:   PlanLimits{Mem: c.Mem, CPUs: c.CPUs},
	}
	if c.netRecovery == networkUnknown && !c.netExplicit {
		// The run refuses this sandbox (see sessionRefusal). The posture its
		// next boot would get is not one brig can read off it.
		d.Posture = "unknown"
	}
	// The order EnsureRunning asks in, so the reason is the one the run
	// prints, less one check. EnsureRunning asks claimSlug between these
	// two, and claimSlug writes the claim index, which a plan must not. So a
	// session name another session owns is not in the plan, and when it
	// collides and backendRefusal refuses too, the run names the collision
	// and the plan the backend. A runtime that is not there has nothing to
	// answer for the backend, and the RUNTIME row already says it is missing.
	refusal := c.agentRefusal()
	if refusal == nil && c.Runtime != nil {
		refusal = c.backendRefusal(c.hypervisor())
	}
	routeStore := c.checkRouteStore()
	c.warnExpiringCertificates(routeStore)
	if refusal == nil {
		refusal = c.routeStoreRefusal(routeStore)
	}
	if refusal != nil {
		d.Refused = &PlanRefusal{Reason: refusal.Error()}
	}
	switch {
	case c.ProjectOnGuest:
		// No host directory, so no host path. The agent writes /work as it
		// would a mounted project.
		d.Project = &PlanMount{Guest: c.GuestProject, Mode: "read-write"}
	case c.Project != "":
		d.Project = &PlanMount{Host: c.ProjectReal, Guest: c.GuestProject, Mode: "read-write"}
	}
	if c.projectRefused != nil {
		d.ProjectRefused = c.projectRefused.Error()
	}
	for _, p := range c.Publish {
		d.Ports = append(d.Ports, p.String())
	}
	sort.Strings(d.Ports)
	d.Policies = append(d.Policies, c.Policies...)
	sort.Strings(d.Policies)
	if c.Egress.Default != "" {
		d.Egress = &PlanEgress{
			Default: string(c.Egress.Default),
			Allow:   sortedRules(c.Egress.Allow),
			Deny:    sortedRules(c.Egress.Deny),
		}
	}
	d.Broker = c.planBroker(routeStore)
	d.MCP = c.planMCP()
	d.Plugins = c.planPlugins()
	d.Target = c.planTarget()
	d.Credentials = []PlanCredential{}
	for _, p := range creds.Preview(c.Profile, c.Env, stored, os.LookupEnv, creds.Options{
		AllowRefs:   c.AllowRefs,
		AllowDenied: c.AllowDenied,
	}) {
		d.Credentials = append(d.Credentials, PlanCredential(p))
	}
	d.ArgvExposed = c.planArgvExposed(d.Credentials)
	d.Digest = planDigest(d)
	return d
}

// homeInSandbox is the mode of the plan's home: a directory on the sandbox's
// own disk, with no host directory behind it.
const homeInSandbox = "sandbox"

// homeLine is the HOME row of the envelope and the plan.
func homeLine(guest string) string {
	return guest + " (in the sandbox, goes when it stops)"
}

// planPersist is the share of the persist directory, or nil for a profile
// that keeps nothing, which gets none.
func (c *Config) planPersist() *PlanMount {
	if !c.sharesPersist() {
		return nil
	}
	return &PlanMount{Host: c.Workspace, Guest: persistGuest, Mode: "read-write"}
}

// planSkills is every host directory --skills or BRIG_SKILLS copies into the
// guest home, sorted, never nil. It is host data the guest receives, so it
// belongs in the plan and its digest beside the mounts.
func (c *Config) planSkills() []PlanMount {
	out := []PlanMount{}
	for _, s := range c.HostConfig {
		out = append(out, PlanMount{
			Host:  s.Host,
			Guest: path(c.Profile.GuestHome, s.Rel),
			Mode:  "copy",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// planArgvExposed is the Info payload's argvExposed for the run this plan
// describes: the variables whose values BRIG_ENV_ARGV puts on the runtime's
// command line, by name, sorted.
//
// The run reads them off the set BuildEnv builds, and that set holds values.
// The plan builds the same list of names from what it has: the literals Bind
// forwards, the env credentials Preview resolved, and the plumbing BuildEnv
// and SetupGit add. runtime.ArgvExposed then applies the setting, and leaves
// out a value from the store as it does on the run.
// TestPlanArgvExposedAgreesWithBuildEnv holds the two lists together.
func (c *Config) planArgvExposed(planned []PlanCredential) []string {
	var vars []runtime.Var
	for _, b := range c.Env {
		// Bind forwards a literal with a value, unless the denylist drops it.
		if len(b.RefList()) == 0 && b.Value != "" && (c.AllowDenied || !c.Profile.Denied(b.Name)) {
			vars = append(vars, runtime.Var{Name: b.Name})
		}
	}
	for _, cr := range planned {
		if cr.Delivery == creds.DeliveryEnv && cr.State == creds.StateResolved {
			vars = append(vars, runtime.Var{Name: cr.Name, Secret: cr.Source == creds.SourceSecret})
		}
	}
	plumbing := []string{"GIT_TERMINAL_PROMPT"}
	if c.GitIdentity && c.GitName != "" {
		plumbing = append(plumbing, "GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME")
	}
	if c.GitIdentity && c.GitEmail != "" {
		plumbing = append(plumbing, "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL")
	}
	if c.GitConfig {
		plumbing = append(plumbing, "BRIG_GIT_USER", "URUNC_GIT_USER")
	}
	for _, name := range plumbing {
		vars = append(vars, runtime.Var{Name: name})
	}
	names := runtime.ArgvExposed(vars)
	sort.Strings(names)
	return names
}

// PlanDocument is the Plan payload. Every list in it is sorted and none is
// null, so two plans of the same run encode to the same bytes and the digest
// over them is stable.
type PlanDocument struct {
	Session string `json:"session,omitempty"`
	Profile string `json:"profile"`
	Sandbox string `json:"sandbox"`
	// Target is the Brigfile target this run was resolved from, and absent on
	// a run of a profile. See PlanTarget.
	Target *PlanTarget `json:"target,omitempty"`
	// Refused is why `brig run` refuses this run, from the checks it makes
	// before it prepares anything that a plan can ask without writing (see
	// Plan), and absent when none of them refuses. The plan still describes
	// the run, and the command still exits 0.
	Refused   *PlanRefusal `json:"refused,omitempty"`
	Runtime   PlanRuntime  `json:"runtime"`
	Isolation string       `json:"isolation"`
	// Home is the guest home. Its host is empty and its mode is "sandbox":
	// the home is a directory on the sandbox's own disk.
	Home PlanMount `json:"home"`
	// Persist is the host directory of the paths the profile keeps across
	// boots, and where the guest mounts it. Absent for a profile that keeps
	// nothing, which gets no such share.
	Persist *PlanMount `json:"persist,omitempty"`
	Project *PlanMount `json:"project,omitempty"`
	// ProjectRefused is why the project this session remembers is not
	// mounted, as in the Info payload. Refused carries the same reason,
	// because the run stops on it.
	ProjectRefused string `json:"projectRefused,omitempty"`
	// Skills are the host directories --skills copies into the guest home.
	Skills []PlanMount `json:"skills"`
	Image  InfoImage   `json:"image"`
	Verify InfoVerify  `json:"verify"`
	// Network is the sentence the Info payload carries, and Posture the word
	// for the next boot, or unknown when the run refuses a sandbox whose
	// network brig cannot read.
	Network string   `json:"network"`
	Posture string   `json:"posture"`
	Ports   []string `json:"ports"`
	// Policies names every policy bound to this run. NoPolicy says none is,
	// so a reader does not have to infer it from an empty list.
	Policies []string    `json:"policies"`
	NoPolicy bool        `json:"noPolicy"`
	Egress   *PlanEgress `json:"egress,omitempty"`
	Broker   *PlanBroker `json:"broker,omitempty"`
	// MCP is each MCP server the run attaches, and absent when it has none,
	// so the plan of a run without one is unchanged.
	MCP []PlanMCP `json:"mcp,omitempty"`
	// Plugins is each agent plugin brig installs in the guest, and absent
	// when the run has none.
	Plugins     []profile.Plugin `json:"plugins,omitempty"`
	Credentials []PlanCredential `json:"credentials"`
	// ArgvExposed names what the Info payload's field of the same name
	// names: the values BRIG_ENV_ARGV would put on the runtime's command
	// line. Sorted, where info keeps the order the run adds them in, because
	// the order of a profile's bindings is not a permission. Omitted when the
	// setting is off, which is the default.
	ArgvExposed []string   `json:"argvExposed,omitempty"`
	Limits      PlanLimits `json:"limits"`
	// Digest is sha256 over the compact encoding of this document with
	// Digest empty. See planDigest.
	Digest string `json:"digest"`
}

// PlanRefusal is a refusal `brig run` makes before it starts anything. It is
// an object rather than a string so that a field can be added beside Reason
// later, such as which class of refusal it is, without renaming this one.
type PlanRefusal struct {
	// Reason is the refusal as `brig run` prints it.
	Reason string `json:"reason"`
}

// PlanRuntime is the runtime and the backend under it. Backend is the backend
// the run boots on, as the runtime names it, else the hypervisor the profile
// or BRIG_HYPERVISOR names. It is empty when the run names none and the
// runtime picks.
type PlanRuntime struct {
	InfoRuntime
	Backend string `json:"backend,omitempty"`
}

// PlanMount is one host directory the guest reaches, where it lands and how.
type PlanMount struct {
	Host  string `json:"host"`
	Guest string `json:"guest"`
	Mode  string `json:"mode"`
}

// PlanEgress is the merged rule set of every bound policy.
type PlanEgress struct {
	Default string        `json:"default"`
	Allow   []policy.Rule `json:"allow"`
	Deny    []policy.Rule `json:"deny"`
}

// PlanBroker is the credential broker of a run with routes, as the broker
// of the Info payload reports it, less what only a running broker knows: its
// pid, its port and the state of its refreshes.
type PlanBroker struct {
	Transport   string            `json:"transport"`
	Routes      []string          `json:"routes"`
	KeptOnHost  []string          `json:"keptOnHost,omitempty"`
	Missing     []string          `json:"missing,omitempty"`
	StoreError  string            `json:"storeError,omitempty"`
	Refused     string            `json:"refused,omitempty"`
	Modes       []string          `json:"modes"`
	Unavailable map[string]string `json:"unavailable,omitempty"`
	// Granted names each route and each MCP server whose credential is
	// granted at run time, as "route <name>" or "mcp <name>", sorted. The
	// broker reads no secret of yours for them, so none is in KeptOnHost,
	// and it refuses their requests while it holds no grant. Omitted when
	// empty, so a run without one keeps its bytes and its digest.
	Granted []string `json:"granted,omitempty"`
	// Detail is each route in full, on the plan of a Brigfile target only. A
	// policy the repository wrote can pair any https upstream with any secret
	// name in your store, so the plan of a target names both for every route.
	// The plan of a profile leaves it out, so its bytes and its digest stay
	// what they were.
	Detail []PlanRoute `json:"detail,omitempty"`
}

// PlanRoute is one route of the broker: where it sends what, with which of
// your secrets, and from which policy.
type PlanRoute struct {
	Name string `json:"name"`
	// Policy is where the policy that declares the route came from.
	Policy string `json:"policy"`
	Preset string `json:"preset,omitempty"`
	Mode   string `json:"mode"`
	// Upstream is the origin the broker forwards to. A gcp route has none,
	// and forwards each of Services to that Google API instead.
	Upstream string   `json:"upstream,omitempty"`
	Services []string `json:"services,omitempty"`
	// Secrets are the names of the secrets in your store the broker reads for
	// the route: its credential, and the certificates of inject.tls.
	Secrets []string `json:"secrets"`
	// Granted is set on a route whose credential is granted at run time, on
	// the broker's control socket. The broker reads no secret for it, and
	// refuses each request while it holds no grant.
	Granted bool `json:"granted,omitempty"`
	// Vends is set on a route that answers the guest with cloud keys of its
	// own instead of forwarding a request: the aws preset.
	Vends bool `json:"vends"`
	// GitInsteadOf are the URL prefixes git in the guest rewrites to the
	// route, and GuestEnv the names of the variables the route sets there.
	// Together they say which of the guest's requests go through the route,
	// which its name alone does not.
	GitInsteadOf []string `json:"gitInsteadOf,omitempty"`
	GuestEnv     []string `json:"guestEnv,omitempty"`
}

// PlanMCP is one MCP server of the run: where the broker sends its calls,
// with which of your secrets, which tools it lets through, and from which
// policy.
type PlanMCP struct {
	Name string `json:"name"`
	// Policy is where the policy that declares the server came from, as
	// PlanRoute.Policy.
	Policy string `json:"policy"`
	Preset string `json:"preset,omitempty"`
	URL    string `json:"url"`
	// Secrets are the names of the secrets in your store the broker reads
	// for the server: its credential.
	Secrets []string `json:"secrets"`
	// Granted is set on a server whose credential is granted at run time,
	// as PlanRoute.Granted.
	Granted bool `json:"granted,omitempty"`
	// Tools is tools.allow as the policy wrote it, "*" included.
	Tools []string `json:"tools,omitempty"`
	// Source names the credential the build supplies in place of a secret,
	// or is empty. URL is then the source's. SourceArgs are what the
	// broker passes the helper for it, so the approval covers them too.
	Source     string   `json:"source,omitempty"`
	SourceArgs []string `json:"sourceArgs,omitempty"`
	// Deployment is where a server of a supplied set signs in, as the set
	// names it (see PolicySet.Deployment). Empty for a server of yours or of
	// a Brigfile, and omitted then, so a run with no supplied set keeps its
	// approval digest.
	Deployment string `json:"deployment,omitempty"`
}

// PlanTarget is the Brigfile target a plan is of: which file, which profile
// from where, where the image, the size and the network came from, and
// where each policy came from.
type PlanTarget struct {
	Name     string            `json:"name"`
	Brigfile string            `json:"brigfile"`
	Root     string            `json:"root"`
	Profile  PlanTargetProfile `json:"profile"`
	// Origins says where each value came from: flag, env BRIG_<KEY>, target
	// <name>, or profile <alias> (<source>).
	Origins Origins `json:"origins"`
	// ImagePinned says the image is named by digest, so the bytes that boot
	// cannot change under the same name.
	ImagePinned bool               `json:"imagePinned"`
	Policies    []PlanPolicyOrigin `json:"policies"`
	Notes       []string           `json:"notes,omitempty"`
	// Args are the arguments the agent gets: the target's own, or on a run
	// the ones after --. They are part of what a run of the target is
	// approved for, so the plan shows them.
	Args []string `json:"args"`
}

// PlanTargetProfile is the profile alias of a target and where it was
// declared.
type PlanTargetProfile struct {
	Alias  string `json:"alias"`
	Source string `json:"source"`
}

// PlanPolicyOrigin is one policy of a target and where it came from.
type PlanPolicyOrigin struct {
	Name string `json:"name"`
	From string `json:"from"`
}

// planTarget is the PlanTarget of this run, or nil when it names no target.
func (c *Config) planTarget() *PlanTarget {
	if c.target == nil {
		return nil
	}
	t := &PlanTarget{
		Name:        c.target.Name,
		Brigfile:    c.target.Brigfile,
		Root:        c.target.Root,
		Profile:     PlanTargetProfile{Alias: c.target.ProfileAlias, Source: c.target.ProfileSource},
		Origins:     c.origins,
		ImagePinned: strings.Contains(c.Image, "@sha256:"),
		Policies:    []PlanPolicyOrigin{},
		Notes:       append([]string(nil), c.target.Notes...),
		Args:        append([]string{}, c.target.Args...),
	}
	for i, name := range c.Policies {
		from := ""
		if i < len(c.policyOrigins) {
			from = c.policyOrigins[i]
		}
		t.Policies = append(t.Policies, PlanPolicyOrigin{Name: name, From: from})
	}
	sort.Slice(t.Policies, func(i, j int) bool {
		if t.Policies[i].Name != t.Policies[j].Name {
			return t.Policies[i].Name < t.Policies[j].Name
		}
		return t.Policies[i].From < t.Policies[j].From
	})
	sort.Strings(t.Notes)
	return t
}

// planRoutes is every route of this run in full, sorted by name.
func (c *Config) planRoutes() []PlanRoute {
	return planRoutesOf(c.routes, func(name string) string { return c.routeOrigin[name] })
}

// conflictRoutes is every route of every policy of this run, each policy's
// routes expanded alone, for a run whose policies cannot apply together. The
// refusal names the conflict, and without these rows a reader could not see
// what each policy asked for.
func (c *Config) conflictRoutes() []PlanRoute {
	out := []PlanRoute{}
	for i, doc := range c.policyDocs {
		from := doc.Metadata.Name
		// A policy read from the policy directory has no origin, beside a
		// supplied one that has.
		if i < len(c.policyOrigins) && c.policyOrigins[i] != "" {
			from = c.policyOrigins[i]
		}
		routes, err := policy.Routes([]policy.Policy{doc})
		if err != nil {
			// One policy that does not apply even alone is shown as written.
			routes = doc.Spec.Routes
		}
		out = append(out, planRoutesOf(routes, func(string) string { return from })...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// planRoutesOf is routes in full, sorted by name, each with the policy
// origin names.
func planRoutesOf(routes []v1alpha1.Route, origin func(name string) string) []PlanRoute {
	out := []PlanRoute{}
	for _, r := range routes {
		mode := string(r.Mode)
		if mode == "" {
			mode = string(v1alpha1.ModeEndpoint)
		}
		pr := PlanRoute{
			Name:     r.Name,
			Policy:   origin(r.Name),
			Preset:   string(r.Preset),
			Mode:     mode,
			Upstream: r.Upstream,
			Secrets:  routeSecretNames(r),
			Granted:  r.Credential.Granted(),
			Vends:    r.Vends(),
		}
		if pr.Secrets == nil {
			pr.Secrets = []string{}
		}
		for _, svc := range r.Services {
			pr.Services = append(pr.Services, svc.Name)
		}
		if r.Guest != nil {
			if r.Guest.Git != nil {
				pr.GitInsteadOf = slices.Clone(r.Guest.Git.InsteadOf)
			}
			for name := range r.Guest.Env {
				pr.GuestEnv = append(pr.GuestEnv, name)
			}
			sort.Strings(pr.GuestEnv)
		}
		sort.Strings(pr.Secrets)
		sort.Strings(pr.Services)
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// planMCP is every MCP server this run serves, sorted by name, each with
// where its policy came from, or nil for a run with none.
func (c *Config) planMCP() []PlanMCP {
	origin := c.mcpOrigins()
	var out []PlanMCP
	for _, e := range c.mcp {
		m := c.declaredMCP(e, origin)
		if src := mcpSourceFor(e, c.mcpSources); src != nil {
			m.Source, m.URL, m.SourceArgs = src.Label, src.URL, slices.Clone(src.Args)
		} else if cr := e.Server.Credential; cr != nil && cr.SecretRef.Name != "" {
			m.Secrets = append(m.Secrets, cr.SecretRef.Name)
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// mcpOrigins says where the policy of each MCP server of this run came from,
// by server name.
func (c *Config) mcpOrigins() map[string]string {
	// By index, as routeOrigin: two documents from two places can carry one
	// name. Server names are unique across the run, or c.mcp is empty, and
	// policyDocs are the documents c.mcp was expanded from.
	origin := map[string]string{}
	for i, doc := range c.policyDocs {
		from := doc.Metadata.Name
		if i < len(c.policyOrigins) && c.policyOrigins[i] != "" {
			from = c.policyOrigins[i]
		}
		for _, s := range doc.Spec.MCP {
			origin[s.Name] = from
		}
	}
	return origin
}

// declaredMCP is the server of e as its policy declares it: its name, where
// the policy came from, its preset, its own URL and its tools, and nothing
// of the secret or the source it is served with. That its credential is
// granted at run time is the policy's word, so it is here. For a server of a
// supplied set it is also where the set says the server signs in.
func (c *Config) declaredMCP(e policy.MCPEntry, origin map[string]string) PlanMCP {
	m := PlanMCP{Name: e.Server.Name, Policy: origin[e.Server.Name], Preset: string(e.Server.Preset),
		URL: e.Server.URL, Secrets: []string{}, Granted: e.Server.Credential.Granted()}
	if e.Server.Tools != nil {
		m.Tools = slices.Clone(e.Server.Tools.Allow)
	}
	if slices.Contains(c.mcpSupplied, e.Server.Name) {
		m.Deployment = c.mcpDeployment
	}
	return m
}

// approvalMCP is every MCP server of this run as an approval covers it,
// sorted by name, or nil for a run with none.
//
// A server of the person's or of a Brigfile is covered as planMCP shows it,
// with the secret or the credential source it is served with. A server of a
// supplied set is covered as the set declares it, whether or not it is
// served now, and without its credential source. The source is what the
// build's credential hook answered for this run: when a deployment is
// unreachable there is none, and the address it would name is not known. An
// approval that covered it would be asked for again in every outage, for a
// run that gets less than was approved. What the set declares is covered,
// by the server here and by the set's document among the policies, so a set
// that adds a tool or a server is still a new approval.
//
// Leaving the source out left out the one place that named the deployment
// the person's sign-in is spent at. Another deployment can publish the same
// scope, revision and document, and a target approved under the first would
// be admitted under the second without a question. So the server is covered
// with the deployment the set names (PolicySet.Deployment), which the source
// of the set knows offline: the digest is the same through an outage, and
// another one once the host is enrolled with another deployment.
func (c *Config) approvalMCP() []PlanMCP {
	origin := c.mcpOrigins()
	out := c.planMCP()
	for i, m := range out {
		if !slices.Contains(c.mcpSupplied, m.Name) {
			continue
		}
		for _, e := range c.mcp {
			if e.Server.Name == m.Name {
				out[i] = c.declaredMCP(e, origin)
			}
		}
	}
	for _, e := range c.mcpUnserved {
		out = append(out, c.declaredMCP(e, origin))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// planBroker is the PlanBroker of this run, or nil for a run with neither a
// route nor an MCP server. st is what the store said, which the plan lists
// once.
//
// A run with MCP servers and no route has one too: the broker keeps the
// servers' secrets on the host, and the row that says so is the BROKER row.
func (c *Config) planBroker(st routeStore) *PlanBroker {
	if len(c.routes) == 0 && c.routesErr == nil && len(c.mcp) == 0 {
		return nil
	}
	b := &PlanBroker{Transport: string(c.routeTransport()), Routes: []string{}, KeptOnHost: c.routeSkipped,
		Modes: c.servedModes(), Unavailable: c.unavailableModes()}
	for _, r := range c.routes {
		b.Routes = append(b.Routes, r.Name)
	}
	for _, r := range c.routes {
		if r.Credential.Granted() {
			b.Granted = append(b.Granted, "route "+r.Name)
		}
	}
	for _, e := range c.mcp {
		if e.Server.Credential.Granted() {
			b.Granted = append(b.Granted, "mcp "+e.Server.Name)
		}
	}
	sort.Strings(b.Routes)
	sort.Strings(b.Modes)
	sort.Strings(b.Granted)
	b.Missing, b.StoreError, b.Refused = c.routeStoreFacts(st)
	if err := c.routeRefusal(); err != nil {
		b.Refused = err.Error()
	}
	if c.target != nil {
		b.Detail = c.planRoutes()
		if c.routesErr != nil {
			b.Detail = c.conflictRoutes()
		}
	}
	return b
}

// planBrokerLine is the BROKER row of the plan: the row of `brig info`, with
// REFUSED in place of the broker's state.
func (c *Config) planBrokerLine(b *PlanBroker) string {
	if c.routesErr != nil {
		return "refused: " + c.routesErr.Error()
	}
	routes := "routes " + strings.Join(b.Routes, ", ")
	if len(b.Routes) == 0 {
		routes = "no routes"
	}
	parts := []string{fmt.Sprintf("transport %s, %s", b.Transport, routes)}
	if c.routeRefusal() != nil {
		parts = append(parts, "refused: see REFUSED")
	}
	st := routeStore{missing: b.Missing}
	if b.StoreError != "" {
		st.err = errors.New(b.StoreError)
	}
	parts = append(parts, c.routeStoreLine(st)...)
	// A granted credential is in no store, so the store's line says nothing
	// of it. Without this the row would read as if the route sent nothing.
	if len(b.Granted) > 0 {
		parts = append(parts, "credential granted at run time, with no secret of yours: "+strings.Join(b.Granted, ", "))
	}
	// The modes are the routes'. An MCP server is reached at brig.internal
	// whatever they are, and REFUSED says when it cannot be.
	if len(b.Routes) > 0 {
		parts = append(parts, c.modesLine())
	}
	return strings.Join(parts, "; ")
}

// PlanLimits is what the guest is given: memory in MB and vCPUs.
type PlanLimits struct {
	Mem  int `json:"mem"`
	CPUs int `json:"cpus"`
}

// PlanCredential is one credential by name, delivery and source. It is
// creds.Planned with JSON names. Plan converts one to the other, so a field
// added to one and not the other fails to build.
type PlanCredential struct {
	Name     string `json:"name"`
	Delivery string `json:"delivery"`
	Source   string `json:"source,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Required bool   `json:"required"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
}

// sortedRules copies rules in host, then CIDR order, never nil.
func sortedRules(rules []policy.Rule) []policy.Rule {
	out := append([]policy.Rule{}, rules...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].CIDR < out[j].CIDR
	})
	return out
}

// planDigest is the digest a plan carries. The encoding is encoding/json's
// compact one for the struct: its field order is fixed, the lists are sorted
// by Plan, and <, > and & are escaped as \u003c, \u003e and \u0026. That is
// the data object `brig plan --json` prints, with digest set to "" and the
// indentation taken out. docs/cli.md says so, for a reader who re-hashes it.
func planDigest(d PlanDocument) string {
	d.Digest = ""
	blob, err := json.Marshal(d)
	if err != nil {
		// Every field is a string, a number, a bool or a list of them.
		panic(err)
	}
	sum := sha256.Sum256(blob)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PrintPlan writes the plan as aligned rows to Out, the form a person reads.
func (c *Config) PrintPlan(d PlanDocument) {
	rows := c.planRows(d)
	rows = append(rows, envelopeRow{"DIGEST", d.Digest})
	writeRows(c.Out, rows)
}

// PrintApproval writes to w what a run of a target asks you to approve: the
// rows of its plan, and the digest of the approval in place of the plan's
// own, so the one digest on screen is the one --approve takes.
func (c *Config) PrintApproval(w io.Writer, d PlanDocument, digest string) {
	rows := c.planRows(d)
	rows = append(rows, envelopeRow{"APPROVAL", digest})
	writeRows(w, rows)
}

// planRows are the rows of the plan, less its digest.
func (c *Config) planRows(d PlanDocument) []envelopeRow {
	var rows []envelopeRow
	// First, because it changes how every row under it reads: they describe a
	// run that does not happen until the reason is dealt with. A reason runs
	// to several lines when it carries advice, and each takes a row of its
	// own so the column stays aligned.
	if d.Refused != nil {
		for i, line := range strings.Split("brig run refuses this: "+d.Refused.Reason, "\n") {
			rows = append(rows, envelopeRow{labelOnce(i, "REFUSED"), line})
		}
	}
	if d.Session != "" {
		rows = append(rows, envelopeRow{"SESSION", d.Session})
	}
	if d.Target != nil {
		rows = append(rows, envelopeRow{"TARGET", d.Target.Name + ", from " + d.Target.Brigfile})
	}
	runtimeLine := "unavailable (no runtime on PATH)"
	if d.Runtime.Available {
		runtimeLine = d.Runtime.Kind + " (" + d.Runtime.Bin + ")"
		if d.Runtime.Backend != "" {
			runtimeLine += ", backend " + d.Runtime.Backend
		}
	}
	profileRow := d.Profile
	if d.Target != nil {
		// The name is the profile document's, and a repository can call its
		// profile claude-code. The alias and the source say which one it is.
		profileRow += " (alias " + d.Target.Profile.Alias + ", " + d.Target.Profile.Source + ")"
	}
	rows = append(rows,
		envelopeRow{"PROFILE", profileRow},
		envelopeRow{"SANDBOX", d.Sandbox},
		envelopeRow{"RUNTIME", runtimeLine},
		envelopeRow{"ISOLATION", d.Isolation},
		envelopeRow{"HOME", homeLine(d.Home.Guest)},
	)
	if d.Persist != nil {
		rows = append(rows, envelopeRow{"KEPT", fmt.Sprintf("%s (%s, mounted at %s)",
			d.Persist.Host, d.Persist.Mode, d.Persist.Guest)})
	}
	switch {
	case d.Project != nil && d.Project.Host == "":
		rows = append(rows, envelopeRow{"PROJECT", guestProjectLine(d.Project.Guest)})
	case d.Project != nil:
		rows = append(rows, envelopeRow{"PROJECT",
			fmt.Sprintf("%s (%s, mounted at %s)", d.Project.Host, d.Project.Mode, d.Project.Guest)})
	}
	// The run stops on a refused project rather than going on without it, so
	// the row names the directory and leaves the reason to REFUSED.
	if d.ProjectRefused != "" {
		rows = append(rows, envelopeRow{"PROJECT", strings.TrimSpace(c.refusedProject + " (refused, see REFUSED)")})
	}
	for i, s := range d.Skills {
		rows = append(rows, envelopeRow{labelOnce(i, "SKILLS"), fmt.Sprintf("%s (copied to %s)", s.Host, s.Guest)})
	}
	imageRow := fmt.Sprintf("%s (pull %s)", d.Image.Ref, d.Image.Pull)
	networkRow := d.Network
	if t := d.Target; t != nil {
		pinned := "not pinned by digest"
		if t.ImagePinned {
			pinned = "pinned by digest"
		}
		imageRow = fmt.Sprintf("%s (pull %s; from %s; %s)", d.Image.Ref, d.Image.Pull, t.Origins.Image, pinned)
		networkRow += "; from " + t.Origins.Network
		if t.Origins.NetworkAsked != "" {
			networkRow += fmt.Sprintf("; %s was asked for, and the policies make it %s", t.Origins.NetworkAsked, d.Posture)
		}
	}
	rows = append(rows,
		envelopeRow{"IMAGE", imageRow},
		envelopeRow{"VERIFY", c.verifyLine()},
		envelopeRow{"NETWORK", networkRow},
	)
	for i, p := range d.Ports {
		rows = append(rows, envelopeRow{labelOnce(i, "PORTS"), p})
	}
	switch {
	case d.NoPolicy:
		rows = append(rows, envelopeRow{"POLICY", "(none)"})
	case d.Target != nil:
		for i, p := range d.Target.Policies {
			rows = append(rows, envelopeRow{labelOnce(i, "POLICY"), p.Name + ", from " + p.From})
		}
	default:
		rows = append(rows, envelopeRow{"POLICY", strings.Join(d.Policies, ", ")})
	}
	if d.Egress != nil {
		rows = append(rows, envelopeRow{"EGRESS", "default " + d.Egress.Default})
		for _, r := range d.Egress.Allow {
			rows = append(rows, envelopeRow{"", "allow " + ruleText(r)})
		}
		for _, r := range d.Egress.Deny {
			rows = append(rows, envelopeRow{"", "deny " + ruleText(r)})
		}
	}
	if d.Broker != nil {
		rows = append(rows, envelopeRow{"BROKER", c.planBrokerLine(d.Broker)})
		for _, r := range d.Broker.Detail {
			rows = append(rows, envelopeRow{"", routeText(r)})
		}
		for _, m := range d.MCP {
			rows = append(rows, envelopeRow{"", mcpText(m)})
		}
	}
	// A server that is declared and unserved is in no row above, and the
	// approval of this run covers it. Shown, so a run approved in an outage
	// is not approved for a server its prompt did not name.
	origin := c.mcpOrigins()
	for i, e := range c.mcpUnserved {
		m := c.declaredMCP(e, origin)
		rows = append(rows, envelopeRow{labelOnce(i, "MCP"), fmt.Sprintf("%s with %s, from %s%s: not served now (%s); "+
			"an approval of this run covers it", printable(m.Name), toolsText(m.Tools), printable(m.Policy),
			signsInAt(m), printable(c.mcpWhy[m.Name]))})
	}
	rows = append(rows, c.pluginRows(d.Plugins)...)
	if len(d.Credentials) == 0 {
		rows = append(rows, envelopeRow{"CREDENTIALS", "(none)"})
	}
	// A withheld credential's reason is a notice with advice on lines of its
	// own, and each line takes a row so the column stays aligned, as the
	// REFUSED rows do.
	n := 0
	for _, cr := range d.Credentials {
		for _, line := range strings.Split(credentialText(cr), "\n") {
			rows = append(rows, envelopeRow{labelOnce(n, "CREDENTIALS"), line})
			n++
		}
	}
	if len(d.ArgvExposed) > 0 {
		rows = append(rows, envelopeRow{"ARGV", "BRIG_ENV_ARGV=1, so these values go on the runtime's " +
			"command line, where `ps` can read them: " + strings.Join(d.ArgvExposed, " ")})
	}
	limitsRow := fmt.Sprintf("%d MB, %d vCPUs", d.Limits.Mem, d.Limits.CPUs)
	if t := d.Target; t != nil {
		limitsRow = fmt.Sprintf("%d MB from %s, %d vCPUs from %s", d.Limits.Mem, t.Origins.Mem,
			d.Limits.CPUs, t.Origins.CPUs)
	}
	rows = append(rows, envelopeRow{"LIMITS", limitsRow})
	if d.Target != nil {
		rows = append(rows, envelopeRow{"ARGS", argsWords(d.Target.Args)})
	}
	if d.Target != nil {
		n := 0
		for _, note := range d.Target.Notes {
			for _, line := range strings.Split(note, "\n") {
				rows = append(rows, envelopeRow{labelOnce(n, "NOTE"), line})
				n++
			}
		}
	}
	return rows
}

// labelOnce is the label on the first row of a group and blank on the rest,
// the way the PORTS rows of the envelope read.
func labelOnce(i int, label string) string {
	if i == 0 {
		return label
	}
	return ""
}

// grantedText is what a BROKER row says in place of a secret's name for a
// credential that is granted at run time. No secret of yours is read for it,
// and the row must not read as "no secret", which is a route that sends none.
const grantedText = "a credential granted at run time, and no secret of yours"

// routeText is one route of the BROKER rows: where it sends what, with which
// secrets, and from which policy.
func routeText(r PlanRoute) string {
	dest := "to " + r.Upstream
	if r.Upstream == "" && len(r.Services) > 0 {
		dest = "to the Google APIs " + strings.Join(r.Services, ", ")
	}
	secrets := "no secret"
	switch {
	case r.Granted:
		secrets = grantedText
	case len(r.Secrets) > 0:
		secrets = "your secret " + strings.Join(r.Secrets, ", ")
	}
	line := fmt.Sprintf("route %s %s with %s", r.Name, dest, secrets)
	if r.Vends {
		line = fmt.Sprintf("route %s hands the guest AWS keys made from your secret %s", r.Name,
			strings.Join(r.Secrets, ", "))
	}
	line += ", from " + r.Policy
	// What follows is added only where it applies, so a route with none of
	// it reads as it always did.
	if r.Preset != "" {
		line += "; preset " + r.Preset
		// A preset can be pointed at another upstream. The row says so,
		// because the preset's name still says the usual one. A route shown
		// as written, before its preset filled it in, has no upstream yet.
		if base, err := policy.PresetRoute(v1alpha1.Preset(r.Preset)); err == nil &&
			r.Upstream != "" && base.Upstream != "" && base.Upstream != r.Upstream {
			line += ", in place of its own upstream " + base.Upstream
		}
	}
	if len(r.GitInsteadOf) > 0 {
		line += "; git in the guest uses it for " + strings.Join(r.GitInsteadOf, ", ")
	}
	if len(r.GuestEnv) > 0 {
		line += "; it sets " + strings.Join(r.GuestEnv, ", ") + " in the guest"
	}
	return line
}

// mcpText is one MCP server of the BROKER rows, in the words of routeText.
// The URL and the source's label pass through printable: the policy or the
// build chose them, and the approval prompt shows this line.
func mcpText(m PlanMCP) string {
	secrets := "no secret"
	switch {
	case m.Granted:
		secrets = grantedText
	case m.Source != "":
		secrets = printable(m.Source)
	case len(m.Secrets) > 0:
		secrets = "your secret " + strings.Join(m.Secrets, ", ")
	}
	return fmt.Sprintf("mcp %s to %s with %s, %s, from %s%s", m.Name, printable(m.URL), secrets, toolsText(m.Tools),
		m.Policy, signsInAt(m))
}

// signsInAt ends the row of a server of a supplied set with the deployment
// the set says it signs in at, and is "" for any other server. The approval
// covers that deployment, so the prompt shows it in the set's own words and
// not only in the label a credential source chose, which an unserved server
// has none of.
func signsInAt(m PlanMCP) string {
	if m.Deployment == "" {
		return ""
	}
	return ", signing in at " + printable(m.Deployment)
}

// toolsText is a tools.allow list for a reader. "*" is every tool, and is
// said so, since a reader could take it for a tool named *. A tool name
// passes through printable, as the policy chose it.
func toolsText(tools []string) string {
	if slices.Contains(tools, v1alpha1.MCPAllTools) {
		return "all tools (*)"
	}
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = printable(t)
	}
	return "tools " + strings.Join(names, ", ")
}

func ruleText(r policy.Rule) string {
	if r.Host != "" {
		return r.Host
	}
	return r.CIDR
}

// credentialText is one CREDENTIALS row: the name, how it arrives, and where
// from or why not. Names only.
func credentialText(cr PlanCredential) string {
	var detail string
	switch {
	case cr.State == creds.StateResolved && cr.Delivery == creds.DeliveryNone:
		// A required secret the chain passed over. The store has it, so the
		// run starts, but its value reaches no guest variable or file, and
		// "from the secret" would read as if it did.
		detail = "the secret " + cr.Secret + " is in the store, and no binding delivers it"
	case cr.State == creds.StateResolved:
		detail = "from the environment"
		if cr.Source == creds.SourceSecret {
			detail = "from the secret " + cr.Secret
		}
	default:
		detail = cr.State + ": " + cr.Reason
	}
	if cr.Required && (cr.State != creds.StateResolved || cr.Delivery == creds.DeliveryNone) {
		// On the first line, beside the name, rather than after the last
		// line of a reason's advice.
		first, rest, more := strings.Cut(detail, "\n")
		detail = first + " (required)"
		if more {
			detail += "\n" + rest
		}
	}
	return fmt.Sprintf("%s (%s) %s", cr.Name, cr.Delivery, detail)
}

// planBackend is the backend the run boots on, as the runtime names it when it
// can: a plan that names a backend other than the one that boots is worse than
// none.
func (c *Config) planBackend() string {
	backend := c.hypervisor()
	if namer, ok := c.Runtime.(runtime.BackendNamer); ok {
		backend = namer.Backend(c.backendSpec(backend))
	}
	return backend
}
