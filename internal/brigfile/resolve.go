package brigfile

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/compose"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
)

// SourceKind is the form an alias was declared in.
type SourceKind string

// The three forms. Only a profile is ever SourceBuiltin.
const (
	SourceBuiltin SourceKind = "builtin"
	SourceFile    SourceKind = "file"
	SourceInline  SourceKind = "inline"
)

// Source is where a resolved document came from, apart from the alias that
// names it: two aliases can name one file, and one alias can move to another
// file between two versions of a repository.
type Source struct {
	Kind SourceKind
	// Ref is the profile's name for SourceBuiltin and the path relative to
	// the project root for SourceFile. It is empty for SourceInline.
	Ref string
}

// String is the source as a person reads it: builtin:claude-code,
// file:.brig/x.yaml or inline.
func (s Source) String() string {
	if s.Kind == SourceInline {
		return string(s.Kind)
	}
	return string(s.Kind) + ":" + s.Ref
}

// Repository reports whether the repository wrote the document, as opposed
// to brig shipping it.
func (s Source) Repository() bool { return s.Kind != SourceBuiltin }

// ResolvedProfile is one profile alias, resolved.
type ResolvedProfile struct {
	Alias  string
	Source Source
	// Profile is the parsed profile. For a repository profile, Profile.Policy
	// is empty and Policies holds what it listed: those names are aliases in
	// this Brigfile, and a run that resolved Profile.Policy against the
	// reader's installed policies would attach a different policy that
	// happens to share a name. A built-in profile keeps its policy: list for
	// the run to resolve as it does today.
	Profile profile.Profile
	// Policies are the policy aliases a repository profile listed under
	// policy:, in its order.
	Policies []string
	// Doc is the document the profile was parsed from: the file's bytes, the
	// embedded spec, or the inline mapping as the decoder handed it over, in
	// JSON. An inline document's YAML is in Loaded.Raw.
	Doc []byte
}

// ResolvedPolicy is one policy alias, resolved.
type ResolvedPolicy struct {
	Alias  string
	Source Source
	Policy policy.Policy
	// Doc is the document the policy was parsed from, as for ResolvedProfile.
	Doc []byte
}

// ResolvedTarget is one target with its aliases resolved.
type ResolvedTarget struct {
	Name    string
	Profile ResolvedProfile
	// Policies are the target's own policies, then those a repository
	// profile lists, each alias once, in that order.
	Policies []ResolvedPolicy
	// Overrides is what the target changes. Nothing has applied it: the
	// profile above is as declared, and applying it is the run's business.
	Overrides Overrides
	// Args are the target's default guest arguments.
	Args []string
	// ProjectDir is the target's projectDir as written: empty, ".", a path
	// below the Brigfile's directory, or none.
	ProjectDir string
	// Stack is the services the target runs beside the agent, or nil.
	Stack *ResolvedStack
}

// ResolvedStack is the stack of a target, with its compose file read and the
// services it selects checked.
type ResolvedStack struct {
	// File is the compose file's path relative to the project root, and Doc
	// its bytes.
	File string
	Doc  []byte
	// The services in start order, and what the file asks for that brig does
	// not do. A mount's source is relative to the project root, and nothing
	// has opened it.
	compose.Stack
	// Policies open egress for the services. Each holds egress rules alone.
	Policies []ResolvedPolicy
}

// MountsNoProject reports whether the target mounts no host directory as its
// project.
func (t ResolvedTarget) MountsNoProject() bool { return t.ProjectDir == ProjectDirNone }

// resolve parses every profile and policy the Brigfile names, and checks what
// needs a parsed document to check.
func (l *Loaded) resolve(root *os.Root) error {
	for _, alias := range sortedKeys(l.Project.Policies) {
		a := l.Project.Policies[alias]
		src, doc := Source{Kind: SourceInline}, []byte(a.Inline)
		if a.File != "" {
			src = Source{Kind: SourceFile, Ref: a.File}
			blob, err := l.read(root, a.File)
			if err != nil {
				return fmt.Errorf("policies.%s.file: %w", alias, err)
			}
			doc = blob
		}
		if err := noControl(doc); err != nil {
			return fmt.Errorf("policies.%s: %s: %w", alias, src, err)
		}
		pol, err := policy.Parse(doc)
		if err != nil {
			return fmt.Errorf("policies.%s: %s: %w", alias, src, err)
		}
		if err := refuseRepositoryRoutes(pol.Spec.Routes); err != nil {
			return fmt.Errorf("policies.%s: %s: %w", alias, src, err)
		}
		if err := refuseMCPWithoutPreset(pol); err != nil {
			return fmt.Errorf("policies.%s: %s: %w", alias, src, err)
		}
		l.Policies[alias] = ResolvedPolicy{Alias: alias, Source: src, Policy: pol, Doc: doc}
	}
	for _, alias := range sortedKeys(l.Project.Profiles) {
		a := l.Project.Profiles[alias]
		var rp ResolvedProfile
		var err error
		switch {
		case a.From != "":
			rp, err = builtin(alias, strings.TrimPrefix(a.From, builtinScheme))
		case a.File != "":
			blob, rerr := l.read(root, a.File)
			if rerr != nil {
				return fmt.Errorf("profiles.%s.file: %w", alias, rerr)
			}
			rp, err = repository(alias, Source{Kind: SourceFile, Ref: a.File}, blob)
		default:
			rp, err = repository(alias, Source{Kind: SourceInline}, a.Inline)
		}
		if err != nil {
			return err
		}
		for _, name := range rp.Policies {
			if _, ok := l.Project.Policies[name]; !ok {
				return fmt.Errorf("profiles.%s: %s: policy: %q is not an alias under policies", alias, rp.Source, name)
			}
		}
		l.Profiles[alias] = rp
	}
	for _, name := range sortedKeys(l.Project.Targets) {
		t := l.Project.Targets[name]
		p := l.Profiles[t.Profile]
		// A repository profile's own policy: list counts too. Both lists end
		// up in the target's policies, so both are held to the one check.
		if len(t.Policies) == 0 && len(p.Policies) == 0 {
			continue
		}
		// The rule `brig policy attach` holds a profile to. A policy on a
		// shell or gui profile is never enforced, so a target that gives one
		// policies is refused rather than run unprotected.
		if err := policy.CheckCoverage(p.Profile); err != nil {
			return fmt.Errorf("targets.%s: %w, so the target cannot list policies", name, err)
		}
	}
	return l.checkStacks(root)
}

// checkStacks reads the compose file of every target that has a stack, and
// checks what the target selects from it.
func (l *Loaded) checkStacks(root *os.Root) error {
	for _, name := range sortedKeys(l.Project.Targets) {
		s := l.Project.Targets[name].Stack
		if s == nil {
			continue
		}
		if l.composed[s.File] == nil {
			doc, err := l.read(root, s.File)
			if err != nil {
				return fmt.Errorf("targets.%s.stack.file: %w", name, err)
			}
			if l.composed[s.File], err = compose.Parse(doc); err != nil {
				return fmt.Errorf("targets.%s.stack.file: %s: %w", name, s.File, err)
			}
		}
		if _, err := l.stack(name, s); err != nil {
			return err
		}
	}
	return nil
}

// stack resolves the stack of target name from the bytes Load read.
func (l *Loaded) stack(name string, s *Stack) (*ResolvedStack, error) {
	where := "targets." + name + ".stack"
	selected, err := l.composed[s.File].Select(compose.Options{Services: s.Services, Env: s.Env, Dir: path.Dir(s.File)})
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", where, s.File, err)
	}
	out := &ResolvedStack{File: s.File, Doc: bytes.Clone(l.Files[s.File]), Stack: selected}
	for _, alias := range s.Policies {
		rp, err := l.freshPolicy(alias)
		if err != nil {
			return nil, err
		}
		if err := refuseStackPolicy(rp.Policy); err != nil {
			return nil, fmt.Errorf("%s.policies: %s: %w", where, alias, err)
		}
		out.Policies = append(out.Policies, rp)
	}
	return out, nil
}

// refuseStackPolicy refuses a policy that does more than open egress. A route
// or an MCP server hands the guest the use of one of the reader's
// credentials, and a service is an image the repository chose that needs
// none of them.
func refuseStackPolicy(p policy.Policy) error {
	if len(p.Spec.Routes) > 0 {
		return fmt.Errorf("policy %s declares routes, and a service of a stack gets no credential; "+
			"list a policy that holds egress rules alone", p.Metadata.Name)
	}
	if len(p.Spec.MCP) > 0 {
		return fmt.Errorf("policy %s declares MCP servers, and a service of a stack gets no credential; "+
			"list a policy that holds egress rules alone", p.Metadata.Name)
	}
	return nil
}

// builtin resolves builtin:<name> against the profiles brig ships, never
// against the reader's own profile directory: the same Brigfile has to mean
// the same profile on every machine.
func builtin(alias, name string) (ResolvedProfile, error) {
	p, blob, ok := profile.BuiltIn(name)
	if !ok {
		if canonical, isAlias := profile.Alias(name); isAlias {
			return ResolvedProfile{}, fmt.Errorf("profiles.%s.from: brig ships no profile %q; write builtin:%s",
				alias, name, canonical)
		}
		return ResolvedProfile{}, fmt.Errorf("profiles.%s.from: brig ships no profile %q", alias, name)
	}
	return ResolvedProfile{Alias: alias, Source: Source{Kind: SourceBuiltin, Ref: name}, Profile: p, Doc: blob}, nil
}

// repository resolves a profile the repository wrote, from a file or inline.
func repository(alias string, src Source, doc []byte) (ResolvedProfile, error) {
	where := "profiles." + alias + "." + string(src.Kind)
	if src.Kind == SourceFile {
		where = fmt.Sprintf("profiles.%s.file: %s", alias, src.Ref)
	}
	p, err := parseRepositoryProfile(doc)
	if err != nil {
		return ResolvedProfile{}, fmt.Errorf("%s: %w", where, err)
	}
	own := p.Policy
	p.Policy = nil
	return ResolvedProfile{Alias: alias, Source: src, Profile: p, Policies: own, Doc: doc}, nil
}

// refuseRepositoryRoutes holds the routes of a repository policy to three
// rules that a policy the reader wrote is not held to.
//
// A route may not be passthrough. The broker forwards the credential the
// guest sends on it, and a repository would name where that credential goes.
// Its request rules also hold only under egress that refuses the upstream,
// which is the reader's to set, not the repository's.
//
// A route may take over git in the guest only for its own upstream's host.
// The rewrites decide which of the guest's git requests go through the
// route, with the route's secret, and a repository has no business taking
// the requests meant for another host. The reader can: a mirror in front of
// a public host is theirs to set up.
//
// A preset stays what brig ships. A repository policy may name the secret,
// and may move the upstream of a preset whose git rewrites move with it,
// which is how it reaches a GitHub Enterprise host. It may not move the
// upstream of a preset the guest finds through a variable, because a
// variable names no host to hold it to. It may not change how the preset
// sends the secret, or a request rule the preset ships.
//
// The routes are the policy's as written. Each is compared after its preset
// fills it in, so writing out what the preset already says is not refused.
func refuseRepositoryRoutes(routes []v1alpha1.Route) error {
	for _, r := range routes {
		// Ahead of the preset rules, which would read the missing inject as
		// a change to how the secret is sent.
		if r.Passthrough {
			return fmt.Errorf("route %s: passthrough: a repository policy may not declare a passthrough route, "+
				"since the broker would forward the guest's own credential to an upstream the repository names; "+
				"declare it in a policy of your own", r.Name)
		}
		got, err := policy.ExpandRoute(r)
		if err != nil {
			return err
		}
		if got.Guest != nil && got.Guest.Git != nil {
			for _, prefix := range got.Guest.Git.InsteadOf {
				if err := gitPrefixNames(prefix, got.Upstream); err != nil {
					return fmt.Errorf("route %s: guest.git.insteadOf: %w", r.Name, err)
				}
			}
		}
		if r.Preset == "" {
			continue
		}
		base, err := policy.PresetRoute(r.Preset)
		if err != nil {
			return fmt.Errorf("route %s: %w", r.Name, err)
		}
		if got.Upstream != base.Upstream && (base.Guest == nil || base.Guest.Git == nil) {
			return fmt.Errorf("route %s: upstream: preset %s sends to %s, and a repository policy may not "+
				"send it to %s; write the route in full, with no preset, to name another upstream",
				r.Name, r.Preset, presetUpstream(base), got.Upstream)
		}
		if !reflect.DeepEqual(got.Inject, base.Inject) {
			return fmt.Errorf("route %s: inject: preset %s says how the secret is sent, and a repository "+
				"policy may not change it; write the route in full, with no preset, to send it another way",
				r.Name, r.Preset)
		}
		if base.Request != nil && !reflect.DeepEqual(got.Request, base.Request) {
			return fmt.Errorf("route %s: request: preset %s says which requests it takes, and a repository "+
				"policy may not change that", r.Name, r.Preset)
		}
	}
	return nil
}

// gitPrefixNames refuses a git prefix that is not a URL on the host of
// upstream. It reads the two forms git takes: a URL with a scheme, and
// user@host:path. An https prefix is held to the upstream's port as well. The
// other forms are held to the host name, since SSH and plain http have
// ports of their own.
//
// A URL prefix has to end its host with a slash. https://git.example.com
// alone is also the start of https://git.example.com.elsewhere.net/, and git
// would rewrite that too.
func gitPrefixNames(prefix, upstream string) error {
	up, err := url.Parse(upstream)
	if err != nil || up.Hostname() == "" {
		return fmt.Errorf("%q takes over git for a host, and the route has no upstream to hold it to", prefix)
	}
	refused := fmt.Errorf("%q is not git on %s, the route's upstream; a repository policy may take over "+
		"git only for the host its route sends to", prefix, up.Host)
	if scheme, rest, ok := strings.Cut(prefix, "://"); ok {
		// git matches a prefix as written, but a scheme has no case, and
		// HTTPS:// must not be how a prefix avoids the port rule.
		scheme = strings.ToLower(scheme)
		u, err := url.Parse(prefix)
		if err != nil || !strings.Contains(rest, "/") {
			return refused
		}
		// A password has no place in a prefix, and a user name only in the
		// SSH form, where git@ is how the URL is written.
		if _, has := u.User.Password(); has || (u.User != nil && scheme != "ssh") {
			return refused
		}
		if !strings.EqualFold(u.Hostname(), up.Hostname()) {
			return refused
		}
		if scheme == "https" && portOf(u) != portOf(up) {
			return refused
		}
		return nil
	}
	// user@host:path, the form git reads as SSH.
	host, _, ok := strings.Cut(prefix, ":")
	if !ok {
		return refused
	}
	if _, after, has := strings.Cut(host, "@"); has {
		host = after
	}
	if host == "" || strings.ContainsAny(host, "/@") || !strings.EqualFold(host, up.Hostname()) {
		return refused
	}
	return nil
}

// portOf is the port of an https URL, with the default written out.
func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return "443"
}

// presetUpstream names where a preset sends for an error. A preset that
// forwards to no single origin, such as one that hands out cloud keys, has
// no upstream to name.
func presetUpstream(base v1alpha1.Route) string {
	if base.Upstream == "" {
		return "no upstream of its own"
	}
	return base.Upstream
}

// parseRepositoryProfile parses a profile a repository wrote, and refuses
// what a repository may not set.
//
// profile.Parse matches a key to a field without regard to case and reads
// only the first document, which is right for a file the reader keeps in
// their own profile directory. A repository profile is held to the rule a
// Brigfile is: one document, exact keys. The host fields are checked on the
// decoded struct before profile.Parse validates it, so a refusal says which
// field it was and not whatever Validate trips on first.
func parseRepositoryProfile(doc []byte) (profile.Profile, error) {
	if err := noControl(doc); err != nil {
		return profile.Profile{}, err
	}
	var probe profile.Profile
	if err := v1alpha1.UnmarshalStrict(doc, &probe); err != nil {
		return profile.Profile{}, err
	}
	if err := refuseHostFields(probe); err != nil {
		return profile.Profile{}, err
	}
	p, err := profile.Parse(doc)
	if err != nil {
		return profile.Profile{}, err
	}
	// Checked again on what profile.Parse decoded, which is what a caller
	// gets, in case its decode and the strict one ever disagree.
	if err := refuseHostFields(p); err != nil {
		return profile.Profile{}, err
	}
	return p, nil
}

// refuseHostFields refuses each profile field that lets a repository name a
// host path, a host executable or a host lookup. Everything a repository
// profile may set describes the guest. These describe the reader's machine,
// and a repository that set them would choose what brig runs, copies or
// reads there.
//
// A repository profile may name a credential and bind it: secrets: [{name:
// x}] and a ref: secrets.x. Naming is something a later step can show the
// reader before a run. Where the value comes from on the host is the
// reader's to say, with their own profile or `brig secret create`.
func refuseHostFields(p profile.Profile) error {
	if p.RuntimeBin != "" {
		return fmt.Errorf("runtimeBin names a program on your host for brig to run; " +
			"a repository profile may not set it")
	}
	if p.HostConfigDir != "" {
		return fmt.Errorf("hostConfigDir names a directory on your host that brig copies into " +
			"the guest; a repository profile may not set it")
	}
	if len(p.ProjectPaths) > 0 {
		return fmt.Errorf("projectPaths names directories on your host that brig copies into " +
			"the guest; a repository profile may not set it")
	}
	// The network a sandbox gets is isolated where the backend can give one.
	// A repository may ask for more isolation, never for less: shared puts
	// the guest on a network with other sandboxes and the host's own
	// services, and that is the reader's to choose, with --network.
	if p.Network == "shared" {
		return fmt.Errorf("network: shared puts the sandbox on a network it shares with others; " +
			"a repository profile may ask for isolated or offline, and shared is yours to choose with --network")
	}
	// Which hypervisor exists is a fact about the reader's machine, and vz
	// and qemu fall back to a shared network where hvi gives an isolated one.
	if p.Hypervisor != "" {
		return fmt.Errorf("hypervisor names the hypervisor on your host, and decides which network " +
			"the sandbox can get; a repository profile may not set it")
	}
	// Not a host field, but refused for what it would do on the host: see
	// imageRef. profile.Parse only asks that an image is set.
	if !imageRef(p.Image) {
		return fmt.Errorf("image: %q is not an image reference", p.Image)
	}
	for i, s := range p.Secrets {
		for _, f := range []struct {
			field string
			set   bool
		}{
			{"sources", len(s.Sources) > 0},
			{"from", s.From != ""}, {"service", s.Service != ""}, {"path", s.Path != ""},
			{"var", s.Var != ""}, {"hint", s.Hint != ""},
			{"field", s.Field != ""}, {"expiryField", s.ExpiryField != ""},
		} {
			if f.set {
				return fmt.Errorf("secrets[%d].%s: says how brig secret import reads the secret %q on "+
					"your host; a repository profile may name a secret, not where it comes from",
					i, f.field, s.Name)
			}
		}
	}
	for i, b := range p.Env {
		for _, ref := range b.RefList() {
			r, err := profile.ParseRef(ref)
			if err == nil && r.Namespace == profile.NamespaceEnv {
				return fmt.Errorf("env[%d]: %s reads brig's own environment on your host into %s in "+
					"the guest; a repository profile may bind a secret it names, with secrets.<name>",
					i, ref, b.Name)
			}
		}
	}
	for i, v := range p.Volumes {
		if v.Kind == profile.VolumeHostMount {
			return fmt.Errorf("volumes[%d]: the hostmount %s shares a directory on your host with "+
				"the guest and keeps it across runs; a repository profile may declare tmpfs volumes only",
				i, v.Path)
		}
	}
	return nil
}

// Target resolves one target by name. The result shares nothing with l or
// with an earlier result: each document is parsed again from the bytes Load
// read, so a caller that changes it changes only its own copy.
func (l *Loaded) Target(name string) (ResolvedTarget, error) {
	t, ok := l.Project.Targets[name]
	if !ok {
		return ResolvedTarget{}, fmt.Errorf("the Brigfile has no target %q", name)
	}
	p, err := l.fresh(l.Profiles[t.Profile])
	if err != nil {
		return ResolvedTarget{}, err
	}
	// The bytes too: Doc would otherwise still be the array Load read, and a
	// caller that wrote into it would change what the next Target parses.
	p.Doc = bytes.Clone(p.Doc)
	out := ResolvedTarget{
		Name:       name,
		Profile:    p,
		Overrides:  t.Overrides.clone(),
		Args:       slices.Clone(t.Args),
		ProjectDir: t.ProjectDir,
	}
	seen := map[string]bool{}
	for _, alias := range append(slices.Clone(t.Policies), p.Policies...) {
		if seen[alias] {
			continue
		}
		seen[alias] = true
		rp, err := l.freshPolicy(alias)
		if err != nil {
			return ResolvedTarget{}, err
		}
		out.Policies = append(out.Policies, rp)
	}
	if t.Stack != nil {
		if out.Stack, err = l.stack(name, t.Stack); err != nil {
			return ResolvedTarget{}, err
		}
	}
	return out, nil
}

// freshPolicy parses a resolved policy again from its document.
func (l *Loaded) freshPolicy(alias string) (ResolvedPolicy, error) {
	rp := l.Policies[alias]
	pol, err := policy.Parse(rp.Doc)
	if err != nil {
		return ResolvedPolicy{}, fmt.Errorf("policies.%s: %w", alias, err)
	}
	rp.Policy = pol
	rp.Doc = bytes.Clone(rp.Doc)
	return rp, nil
}

// fresh parses a resolved profile again from its document.
func (l *Loaded) fresh(rp ResolvedProfile) (ResolvedProfile, error) {
	if rp.Source.Kind == SourceBuiltin {
		return builtin(rp.Alias, rp.Source.Ref)
	}
	return repository(rp.Alias, rp.Source, rp.Doc)
}

func (o *Overrides) clone() Overrides {
	if o == nil {
		return Overrides{}
	}
	var out Overrides
	if o.CPUs != nil {
		v := *o.CPUs
		out.CPUs = &v
	}
	if o.Mem != nil {
		v := *o.Mem
		out.Mem = &v
	}
	if o.Image != nil {
		v := *o.Image
		out.Image = &v
	}
	out.Plugins = slices.Clone(o.Plugins)
	return out
}
