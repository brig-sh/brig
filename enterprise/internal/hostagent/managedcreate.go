// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// failurePolicyNotLoaded is the failure of a create the host would not boot
// because the policy it names is not one its lease carries for it, or is
// one a managed sandbox may not run under.
const failurePolicyNotLoaded = "policy_not_loaded"

// The other failures of a version 1 create. It leaves no sandbox that it can show
// to be its own on either.
const (
	// failureCredentialsNotExcluded is of a create for which brig cannot keep
	// every credential of this host out of the sandbox.
	failureCredentialsNotExcluded = "credentials_not_excluded"
	// failureStopAtNotArmed is of a create whose stop time passed before its
	// sandbox was up, or that this host could not make sure to keep.
	failureStopAtNotArmed = "stop_at_not_armed"
	// failureIntrospectionAttached is of a create whose sandbox would boot with
	// the introspection sensor.
	failureIntrospectionAttached = "introspection_attached"
)

// errStopAtPassed ends the start of a version 1 create that is still going on
// at its stop time.
var errStopAtPassed = errors.New("the stop_at of the create passed")

// linkLocalDeny is the rule every managed sandbox's egress carries, added by
// the agent after whatever the policy says: the gateway the sandbox gets
// refuses the link-local range whatever the policy allows.
const linkLocalDeny = "169.254.0.0/16"

// linkLocal is the range of linkLocalDeny, and the same range as an IPv6
// address holds it, which an allow rule could name instead. A rule that
// overlaps either is refused before boot.
var linkLocal = []netip.Prefix{
	netip.MustParsePrefix(linkLocalDeny),
	netip.MustParsePrefix("::ffff:169.254.0.0/112"),
}

// createRequest is what the agent asks the loader for: the sandbox of a
// create, under the one policy the agent built from its lease.
type createRequest struct {
	// Ctx ends the start when a kill, a credential revoke or a refusal of the
	// host ends the create.
	Ctx     context.Context
	Profile string
	Name    string
	// Home is the guest home the sandbox mounts, one of the agent's own: see
	// sandboxHomes. The load takes no other.
	Home     string
	CPUs     int64
	MemMB    int64
	Policies *wrap.PolicySet
	// NoHostCredentials asks for a sandbox that no credential of this host
	// enters: see wrap.Options.NoHostCredentials.
	NoHostCredentials bool
	// Shares are the directories of the agent the guest is shown read-only.
	// load sets them: see showManagedSettings.
	Shares []brigruntime.Share
	// Booted is told of the boot as soon as the runtime made it, before the
	// guest answers.
	Booted func(wrap.BootedRun)
}

// loadedSandbox is a sandbox the loader resolved and has not started. The
// agent checks what it resolved before it calls start.
type loadedSandbox struct {
	// Sandbox is the runtime name the load resolved.
	Sandbox string
	// Network is the posture the load resolved, as the runtime names it.
	Network string
	// Egress is the rule set the sandbox would boot under.
	Egress policy.Egress
	// NoHostCredentials is whether the load keeps every credential of this
	// host out of the sandbox.
	NoHostCredentials bool
	// StateInMemory and ManagedSettings are what the record keeps under the
	// same names.
	StateInMemory, ManagedSettings bool
	// Introspects is whether the profile turns the introspection sensor on.
	Introspects bool
	// start builds the sandbox's env and starts it with its agent, and does
	// not attach to it.
	start func() error
}

// filtered reports whether the sandbox's gateway filters its egress.
func (l *loadedSandbox) filtered() bool {
	return brigruntime.Egress{Default: string(l.Egress.Default)}.Filtered()
}

// load resolves a managed sandbox the way brigd resolves one: the profile by
// name, then wrap.Load with no terminal, no project and the caller's policy
// set in place of any policy directory. It uses the runtime the agent found
// when it started, which the agent held to the runtimes a managed host
// supports, rather than detect one again from the profile: a profile that
// names a runtime binary of its own is refused, and so is an alias of a
// profile.
func (o sandboxOps) load(req createRequest) (*loadedSandbox, error) {
	// Whatever auth its starts will ask for, which the create does not know.
	if req.NoHostCredentials && req.Profile == nativeProfile && req.Home != "" {
		share, err := showManagedSettings(req.Home)
		if err != nil {
			return nil, fmt.Errorf("the managed settings of the program could not be written: %w", err)
		}
		req.Shares = []brigruntime.Share{share}
	}
	cfg, err := o.loadConfig(req)
	if err != nil {
		return nil, err
	}
	return &loadedSandbox{
		Sandbox: cfg.VMName,
		Network: cfg.Network.RuntimeNet(),
		Egress:  cfg.Egress,

		NoHostCredentials: cfg.NoHostCredentials,
		StateInMemory:     cfg.NoHostCredentials && signInDir(cfg.Profile) != "" && len(cfg.Profile.HostMounts()) == 0,
		ManagedSettings:   len(req.Shares) > 0,
		Introspects:       profileIntrospects(cfg.Profile),
		start: func() error {
			// What brig run --detach does: the env, then the sandbox up with
			// its agent, and nothing attached.
			if err := wrap.KnownPaused(cfg.Runtime, cfg.VMName); err != nil {
				return err
			}
			set, err := cfg.BuildEnv()
			if err != nil {
				return err
			}
			return cfg.EnsureAgent(set)
		},
	}, nil
}

// loadConfig is the load itself. A terminal_start makes it too, for a sandbox
// that is up: see terminalSpec.
func (o sandboxOps) loadConfig(req createRequest) (*wrap.Config, error) {
	if o.rt == nil {
		return nil, errors.New(noRuntime(o.rtErr).Detail)
	}
	full, ok := o.rt.(brigruntime.Runtime)
	if !ok {
		return nil, errors.New("the runtime found on this host cannot be driven to start a sandbox")
	}
	t, ok := profile.Lookup(req.Profile)
	if !ok {
		return nil, fmt.Errorf("this host has no profile named %q", req.Profile)
	}
	if t.Name != req.Profile {
		// The sandbox is named after the profile, not after the alias, so it
		// would not be the one the command names. Said here, the reason is the
		// alias and not a name that does not match.
		return nil, fmt.Errorf("%q is an alias of the profile %s, and a create names the profile itself: use %s", req.Profile, t.Name, t.Name)
	}
	if t.RuntimeBin != "" {
		return nil, fmt.Errorf("the profile %s names a runtime binary of its own, and a managed host starts sandboxes only with the runtime the agent was started with", req.Profile)
	}
	if req.Home == "" {
		return nil, errors.New("the create names no guest home of the agent's own")
	}
	cfg, err := wrap.Load(t, wrap.Options{
		Name: req.Name,
		// Named, so that no home comes from the session index, from a home an
		// older release left or from BRIG_WORKSPACE. Load puts the session's
		// name after it, as it does after the profile's in the sandbox name.
		Workspace: filepath.Join(filepath.Dir(req.Home), wrap.NamePrefix+t.Name),
		NoProject: true,
		Mem:       int(req.MemMB),
		CPUs:      int(req.CPUs),
		Policies:  req.Policies,
		Ctx:       req.Ctx,

		NoHostCredentials: req.NoHostCredentials,
		ReadOnlyShares:    req.Shares,
		Booted: func(b wrap.BootedRun) {
			o.logf("the runtime started sandbox %s", b.Sandbox)
			if req.Booted != nil {
				req.Booted(b)
			}
		},
	}, full)
	if err != nil {
		return nil, err
	}
	if cfg.Workspace != req.Home {
		return nil, fmt.Errorf("the sandbox would mount the guest home %s, not %s, which the agent keeps for it", cfg.Workspace, req.Home)
	}
	w := logWriter(o.logf)
	cfg.Out, cfg.Err, cfg.Progress = w, w, w
	// Nobody is there to answer a question: the run takes the path it has
	// for that, as brigd's does.
	cfg.NoTerminal = true
	if o.openStore != nil {
		cfg.OpenStore = o.openStore
	}
	return cfg, nil
}

// sandboxRecord is what the agent keeps of a sandbox it created, at
// <state>/host/managed-<connector>/sandboxes/<sandbox>.json. It holds the
// signed lease that carried the policy, as it was signed, so a later use of
// the policy verifies this copy again rather than trust a file.
type sandboxRecord struct {
	V              int    `json:"v"`
	Command        string `json:"command"`
	Sandbox        string `json:"sandbox"`
	SandboxRef     string `json:"sandbox_ref"`
	Policy         string `json:"policy"`
	PolicyRevision int64  `json:"policy_revision"`
	PolicyDigest   string `json:"policy_digest"`
	LeaseStatement []byte `json:"lease_statement"`
	LeaseSignature []byte `json:"lease_signature"`
	LeaseKeyID     string `json:"lease_key_id"`
	// BootedAt is when the create booted the sandbox, as brig's boot record
	// holds it, written as soon as the runtime made the boot. The rest of the
	// record is from before the start and does not say whose boot is under the
	// name, so only a record with this time lets a create remove a sandbox.
	BootedAt time.Time `json:"booted_at,omitzero"`
	// Started is set once the start has returned, with the guest answering,
	// its secrets delivered and its plugin installs over. The runtime lists
	// the sandbox as running before any of that, so only a record with this
	// mark lets a create be confirmed.
	Started bool `json:"started,omitempty"`
	// BootID and StopAt are of a version 1 create alone, and are on disk
	// before its boot. BootID names the one boot the create makes. StopAt is
	// when this host stops the sandbox by itself, as the signed statement says:
	// see stopper, which reads it from here.
	BootID string    `json:"boot_id,omitempty"`
	StopAt time.Time `json:"stop_at,omitzero"`
	// StateInMemory is set when the create kept the state directory of the
	// program in guest memory and bound no path of it to the host, and
	// ManagedSettings when it showed the guest the managed settings. A native
	// sign-in needs both, and a record of an older agent holds neither.
	StateInMemory   bool `json:"state_in_memory,omitempty"`
	ManagedSettings bool `json:"managed_settings,omitempty"`
	// Terminal is the interactive session of that boot, once a terminal_start
	// was accepted.
	Terminal *terminalRecord `json:"terminal,omitempty"`
	// Workspace is the workspace_prepare of that boot, once one was accepted.
	Workspace *workspaceRecord `json:"workspace,omitempty"`
}

// interactive reports whether a version 1 create made the record.
func (r sandboxRecord) interactive() bool { return r.BootID != "" }

// newBootID makes the boot id of a version 1 create: 32 lower-case hex
// characters.
func newBootID() string {
	b := make([]byte, 16)
	// It never returns an error: the program ends when the system has no
	// random bytes.
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// maxSandboxRecord bounds a record read. A lease is a few kilobytes even with
// every policy it may carry.
const maxSandboxRecord = 4 << 20

// sandboxRecords are the records of the sandboxes a managed host created,
// read and written under the rules of every host file: through an os.Root,
// 0600 in a 0700 directory, and a link planted at a record's path refused.
type sandboxRecords struct {
	dir string
}

func newSandboxRecords(stateDir, connector string) sandboxRecords {
	return sandboxRecords{dir: filepath.Join(stateDir, hostlease.HostDirName, "managed-"+connector, "sandboxes")}
}

// read returns the record of sandbox. ok is false when there is none. A
// record that cannot be read is an error: taken as absent, it would let a
// stop or a remove act on a sandbox created as another one.
func (s sandboxRecords) read(sandbox string) (r sandboxRecord, ok bool, err error) {
	b, err := hoststmt.ReadFile(s.dir, sandbox+".json", maxSandboxRecord)
	// A write that puts its file in place between the look at the path and the
	// open reads as another file swapped in. The stopper and the terminal
	// connections read without the lock of the sandbox, so they look again.
	for tries := 0; errors.Is(err, hoststmt.ErrNotRegular) && tries < 3; tries++ {
		b, err = hoststmt.ReadFile(s.dir, sandbox+".json", maxSandboxRecord)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return sandboxRecord{}, false, nil
	}
	if err != nil {
		return sandboxRecord{}, false, err
	}
	if err := json.Unmarshal(b, &r); err != nil || r.V != 1 || r.Sandbox != sandbox {
		return sandboxRecord{}, false, errors.New("the sandbox record does not parse")
	}
	return r, true, nil
}

// names are the sandboxes that have a record.
func (s sandboxRecords) names() ([]string, error) {
	files, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, f := range files {
		if name, ok := strings.CutSuffix(f.Name(), ".json"); ok {
			out = append(out, name)
		}
	}
	return out, err
}

// write writes the record of r.Sandbox atomically.
func (s sandboxRecords) write(r sandboxRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return hoststmt.WriteFile(s.dir, r.Sandbox+".json", b)
}

// remove deletes the record of sandbox. One that is not there is fine. A
// link planted at its path is removed, not followed.
func (s sandboxRecords) remove(sandbox string) error {
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(sandbox + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// sandboxHomes are the guest homes of the sandboxes a managed host created,
// one directory each, beside the records. wrap.Load is given one by name, so a
// managed sandbox never mounts a home that brig remembers for a session of a
// person. brig takes a home it was given for the user's and never deletes it,
// so the agent does: with the sandbox, and before a create uses the name again.
type sandboxHomes struct {
	dir string
}

func newSandboxHomes(stateDir, connector string) sandboxHomes {
	dir := filepath.Join(stateDir, hostlease.HostDirName, "managed-"+connector, "homes")
	// As wrap.Load makes it, which the load is held to. Without a current
	// directory the two differ, and the load is refused.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return sandboxHomes{dir: dir}
}

func (h sandboxHomes) path(sandbox string) string { return filepath.Join(h.dir, sandbox) }

// fresh makes the home of sandbox, empty and 0700. What an earlier sandbox of
// the name left there is deleted first. The caller has seen that no sandbox of
// the name is on this host.
func (h sandboxHomes) fresh(sandbox string) error {
	if _, err := h.remove(sandbox); err != nil {
		return err
	}
	if err := hoststmt.EnsureDir(h.dir); err != nil {
		return err
	}
	root, err := os.OpenRoot(h.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Mkdir(sandbox, 0o700)
}

// remove deletes the home of sandbox, and reports whether there was one. A
// link the guest left in it is removed, not followed.
func (h sandboxHomes) remove(sandbox string) (bool, error) {
	return wrap.RemoveHomeIn(h.dir, sandbox)
}

// emptyList reports whether raw is a JSON list with nothing in it.
func emptyList(raw json.RawMessage) bool {
	var list []json.RawMessage
	return json.Unmarshal(raw, &list) == nil && list != nil && len(list) == 0
}

// managedPolicySet checks that a lease's policy entry is one a managed
// sandbox may run under, and builds the one document it boots with. The
// entry's spec may hold egress and an empty list of routes, which asks for
// nothing, its egress must filter, and no allow rule may reach the link-local
// range. The document handed to wrap.Load
// carries linkLocalDeny after the entry's own deny rules. The entry shares
// memory with the lease, whose signed bytes are kept as they are, so what is
// changed is a copy.
func managedPolicySet(e hostlease.ManagedPolicy) (*wrap.PolicySet, error) {
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(e.Spec, &spec); err != nil {
		return nil, errors.New("the policy's spec does not parse")
	}
	for k, v := range spec {
		if k != "egress" && !(k == "routes" && emptyList(v)) {
			return nil, fmt.Errorf("the policy's spec holds %q, and a managed sandbox runs under egress rules alone", k)
		}
	}
	doc := e.Document
	eg := doc.Spec.Egress
	if eg == nil || (eg.Default != v1alpha1.EgressAllow && eg.Default != v1alpha1.EgressDeny) {
		return nil, errors.New("the policy's egress names no default, and a managed sandbox's egress must be filtered")
	}
	if len(doc.Spec.Routes) != 0 || len(doc.Spec.MCP) != 0 ||
		slices.ContainsFunc(e.Unenforced, func(name string) bool { return name != "routes" }) {
		return nil, errors.New("the policy holds more than egress rules, and a managed sandbox runs under egress rules alone")
	}
	for _, r := range eg.Allow {
		reaches, err := reachesLinkLocal(r)
		if err != nil {
			return nil, fmt.Errorf("the policy allows %s, which the agent cannot read as a range to check against %s, so the sandbox was not booted under it", r.CIDR, linkLocalDeny)
		}
		if reaches {
			what := r.CIDR
			if what == "" {
				what = r.Host
			}
			return nil, fmt.Errorf("the policy allows %s, which reaches %s, and a managed sandbox may not reach that range", what, linkLocalDeny)
		}
	}
	out := *eg
	// Each CIDR goes to the runtime as the check above read it: a
	// runtime may parse it strictly, and refuse a zero-led prefix length the
	// policy accepts.
	out.Allow = normalizedCIDRs(eg.Allow)
	out.Deny = append(normalizedCIDRs(eg.Deny), v1alpha1.Rule{CIDR: linkLocalDeny})
	doc.Spec.Egress = &out
	origin := "lease:" + e.Scope + "@" + fmt.Sprint(e.Revision)
	return &wrap.PolicySet{Docs: []policy.Policy{doc}, Origins: []string{origin}}, nil
}

// reachesLinkLocal reports whether an allow rule names a range, or an
// address written as a host, that overlaps the link-local range. A CIDR that
// does not parse is an error, and the caller refuses it: it is not a rule to
// boot under. An allow-all CIDR overlaps the range, so it is refused too.
func reachesLinkLocal(r v1alpha1.Rule) (bool, error) {
	var p netip.Prefix
	switch {
	case r.CIDR != "":
		var err error
		if p, err = ruleCIDR(r.CIDR); err != nil {
			return false, err
		}
	case r.Host != "":
		a, err := netip.ParseAddr(r.Host)
		if err != nil {
			return false, nil
		}
		p = netip.PrefixFrom(a, a.BitLen())
	default:
		return false, nil
	}
	for _, l := range linkLocal {
		if p.Overlaps(l) {
			return true, nil
		}
	}
	return false, nil
}

// normalizedCIDRs is a copy of rules whose CIDRs are written as ruleCIDR
// reads them. A CIDR it cannot read is left as it is.
func normalizedCIDRs(rules []v1alpha1.Rule) []v1alpha1.Rule {
	out := slices.Clone(rules)
	for i, r := range out {
		if r.CIDR == "" {
			continue
		}
		if p, err := ruleCIDR(r.CIDR); err == nil {
			out[i].CIDR = p.String()
		}
	}
	return out
}

// ruleCIDR parses a rule's CIDR as the policy's own validation reads it: a
// prefix length written with leading zeros, such as 10.0.0.0/08, is that
// length, which netip.ParsePrefix alone refuses.
func ruleCIDR(s string) (netip.Prefix, error) {
	if addr, bits, ok := strings.Cut(s, "/"); ok {
		if t := strings.TrimLeft(bits, "0"); t != bits {
			if t == "" {
				t = "0"
			}
			s = addr + "/" + t
		}
	}
	return netip.ParsePrefix(s)
}

// hasLinkLocalDeny reports whether egress refuses the link-local range.
func hasLinkLocalDeny(e policy.Egress) bool {
	return slices.ContainsFunc(e.Deny, func(r v1alpha1.Rule) bool { return r.CIDR == linkLocalDeny })
}

// errNoLeaseAnswer is a create's lease request that had no answer: it timed
// out or was held back after one that failed, or the deployment was out of
// reach or answered an error that is not about this host.
var errNoLeaseAnswer = errors.New("a new lease could not be had")

// leasedPolicy finds the entry a create names in the lease held, and when
// that lease does not carry it, or does not open the gate, in one new lease.
// It never takes another policy, or another revision of this one, in its
// place. An error that matches errNoLeaseAnswer is a request the deployment
// did not answer with a lease, which says nothing of the policy.
func (m *managedCommander) leasedPolicy(ctx context.Context, p hoststmt.ManagedPolicy) (hostlease.ManagedLease, hostlease.ManagedPolicy, error) {
	named := fmt.Sprintf("%s revision %d with digest %s", p.Ref, p.Revision, p.Digest)
	if l, ok := m.lease(); ok && !l.Expired(m.now()) && grantsAll(l) {
		e, err := l.SandboxPolicy(p.Ref, p.Revision, p.Digest)
		switch {
		case err == nil:
			return l, e, nil
		case errors.Is(err, hostlease.ErrPolicyUnreadable):
			return hostlease.ManagedLease{}, hostlease.ManagedPolicy{}, fmt.Errorf("the lease carries %s, and this brig cannot load it", named)
		}
	}
	l, err := m.newLease(ctx)
	switch {
	case errors.Is(err, errLeaseGrantsLess):
		return hostlease.ManagedLease{}, hostlease.ManagedPolicy{}, fmt.Errorf("the lease held does not allow a create under %s, nor does a new one: %w", named, err)
	case errors.Is(err, hostlease.ErrNotLeasable), errors.Is(err, hostlease.ErrLeaseInvalid):
		// The deployment did answer, and asking again would not change it
		// soon: left unanswered, the create would be delivered again until its
		// not_after and then fail with a reason that names neither.
		return hostlease.ManagedLease{}, hostlease.ManagedPolicy{}, fmt.Errorf("the lease held does not allow a create under %s, and the request for a new one was refused: %s", named, cleanReason(err))
	case err != nil:
		return hostlease.ManagedLease{}, hostlease.ManagedPolicy{}, fmt.Errorf("the lease held does not allow a create under %s, and %w: %s", named, errNoLeaseAnswer, cleanReason(err))
	}
	e, err := l.SandboxPolicy(p.Ref, p.Revision, p.Digest)
	switch {
	case errors.Is(err, hostlease.ErrPolicyUnreadable):
		return hostlease.ManagedLease{}, hostlease.ManagedPolicy{}, fmt.Errorf("the lease carries %s, and this brig cannot load it", named)
	case err != nil:
		return hostlease.ManagedLease{}, hostlease.ManagedPolicy{}, fmt.Errorf("neither the lease held nor a new one carries %s", named)
	}
	return l, e, nil
}

// sandboxState reads the runtime's list for sandbox: whether it is there,
// and its state as a read-back names it. A runtime can list one name twice,
// so every row with the name is read: a paused or pausing row wins, then a
// running one, then the first of any other state. A stopped row listed first
// must not hide a live sandbox.
func (m *managedCommander) sandboxState(sandbox string) (present bool, state string, err error) {
	list, err := m.list()
	if err != nil {
		return false, stateUnknown, err
	}
	best := -1
	for _, in := range list {
		if in.Name != sandbox {
			continue
		}
		s := runtimeState(in.State)
		if rank := stateRank(s); rank > best {
			best, state = rank, s
		}
	}
	if best < 0 {
		return false, stateAbsent, nil
	}
	return true, state, nil
}

// stateRank orders the states of rows that share a name: paused or pausing
// first, then running, then anything else.
func stateRank(state string) int {
	switch strings.ToLower(state) {
	case statePaused, "pausing":
		return 2
	case stateRunning:
		return 1
	}
	return 0
}

// stillLeased is why a create must not boot under p any more, or "" when the
// lease held now is unexpired, grants what the gate needs and carries p with
// its digest. The lease is read once, so all of that is of one lease. closed
// is whether the gate is what closed: that says nothing of the policy, and
// handleManaged leaves a command that meets it earlier unanswered too.
func (m *managedCommander) stillLeased(p hoststmt.ManagedPolicy) (why string, closed bool) {
	l, ok := m.lease()
	if !ok || l.Expired(m.now()) || !grantsAll(l) {
		return "the managed lease held now has expired or does not grant report, contain and manage", true
	}
	if _, err := l.SandboxPolicy(p.Ref, p.Revision, p.Digest); err != nil {
		return fmt.Sprintf("the managed lease held now does not carry %s revision %d with digest %s", p.Ref, p.Revision, p.Digest), false
	}
	return "", false
}

// taken is why a create must not start sandbox, or "" when the runtime has
// nothing under the name. A runtime that can say whether one sandbox exists is
// asked that too: hull's list can leave stopped sandboxes out, and a start
// would bring one of the name up with this create's secrets and policy. A
// sandbox already under it is never taken over or replaced, whether this agent
// created it or not: one it did not create is someone else's, and one it did
// runs under the policy of its own create, which a later create does not
// change.
func (m *managedCommander) taken(sandbox string) string {
	present, err := m.onHost(sandbox)
	if err != nil {
		return "whether a sandbox of the name is on this host could not be read, so nothing was started: " + cleanReason(err)
	}
	if present {
		if _, ok, _ := m.records.read(sandbox); !ok {
			return fmt.Sprintf("a sandbox named %s that this agent did not create is already on this host; it is not taken over or replaced, and nothing was started", sandbox)
		}
		return fmt.Sprintf("a sandbox named %s is already on this host; it is not replaced, and nothing was started", sandbox)
	}
	return ""
}

// remembered is why a create must not start sandbox for a session that brig's
// index records under the name, or "" when there is none or it is this agent's.
// A session outlives its sandbox: brig rm drops it, and the runtime's own tool
// does not. It names the directory a person gave with --workspace, or the guest
// home of their run, and a create that resumed it would hand that to the
// Control Room's sandbox. See othersSession for whose a session is, and
// forgetGone.
//
// The index holds one entry for a ref, and the start writes the create's there.
// So a session of ref under another sandbox name, as a run with BRIG_NAME
// leaves, refuses the create too: brig would forget that run's home. That name
// is a person's own, and the reason goes to the Control Room, so only the
// agent's log on this host says it.
func (m *managedCommander) remembered(sandbox, ref string) string {
	if rec, ok := wrap.RecordedSandbox(ref); ok && rec.Sandbox != sandbox {
		m.logf("a session of %s is remembered under the sandbox name %s, so no sandbox %s is created", ref, rec.Sandbox, sandbox)
		return "a session of the create's sandbox_ref is remembered on this host under another sandbox name and is not the Control Room's; " +
			"it is not replaced, and nothing was started"
	}
	if !m.othersSession(sandbox) {
		return ""
	}
	return fmt.Sprintf("a session of the name %s is remembered on this host and is not the Control Room's; "+
		"its guest home is not taken over, and nothing was started", sandbox)
}

// othersSession reports whether brig remembers a session for sandbox that is a
// person's. One on a home that is not the one the agent keeps for the name is.
//
// So is one on the agent's home while brig's boot records hold a boot of the
// name that the agent's record does not. A session outlives a sandbox removed
// with the runtime's own tool, and a person's run of the name with no
// workspace then resumes it, on that home. Taken for the agent's, it would let
// a create or a remove delete the person's files. With no boot there the
// session is the agent's: brig rm --all can prune the boot and leave the
// session, and every create of the name would then be refused.
func (m *managedCommander) othersSession(sandbox string) bool {
	homes := wrap.HomesOfSandbox(sandbox)
	if len(homes) == 0 {
		return false
	}
	own := m.homes.path(sandbox)
	if slices.ContainsFunc(homes, func(h string) bool { return h != own }) {
		return true
	}
	if m.boot(sandbox).BootedAt.IsZero() {
		return false
	}
	rec, ok, err := m.records.read(sandbox)
	return err != nil || !ok || !m.bootedBy(rec)
}

// forgetGone drops the session and the guest home of a sandbox this agent
// created that is no longer on this host, and the mark that brig left in its
// boot records when the boot of a create failed, which brig ls keeps. While brig
// remembers a session of someone else's for the name, it leaves all of that as
// it is. The caller has seen that the sandbox is gone.
func (m *managedCommander) forgetGone(sandbox string) error {
	return m.forget(sandbox, false)
}

// forgetUnseen is forgetGone for a sandbox whose boot may still be going on, as
// the agent that began it died. The runtime does not list it yet, so the mark
// that it holds no credential of this host stays. brig rm and the next boot of
// the name drop it.
func (m *managedCommander) forgetUnseen(sandbox string) error {
	return m.forget(sandbox, true)
}

func (m *managedCommander) forget(sandbox string, keepMark bool) error {
	if m.othersSession(sandbox) {
		return nil
	}
	if _, err := wrap.ForgetSandbox(sandbox); err != nil {
		return err
	}
	if !keepMark {
		wrap.ForgetUnbooted(sandbox)
	}
	_, err := m.homes.remove(sandbox)
	return err
}

// onHost reports whether a sandbox of the name is on this host, stopped ones
// included: the runtime lists it, or, for one its list can leave out as
// hull's plain ps does a stopped one, says that it exists.
func (m *managedCommander) onHost(sandbox string) (bool, error) {
	present, _, err := m.sandboxState(sandbox)
	if err != nil {
		return false, err
	}
	if !present && m.exists != nil {
		return m.exists(sandbox)
	}
	return present, nil
}

// introspectEnv has the runtime of an introspection package attach its sensor to
// each sandbox that it boots, and the agent gives the runtime its environment.
const introspectEnv = "HULL_INTROSPECT"

// introspectsRuns reports whether a sandbox would boot with the sensor. What the
// sensor sees goes to a file of this host, model calls and requests included,
// and it has no setting that keeps them out.
func introspectsRuns() bool { return introspectOn(os.Getenv(introspectEnv)) }

// introspectOn is how the runtime reads the variable.
func introspectOn(v string) bool { return v != "" && v != "0" }

// profileIntrospects reports whether p writes the variable out as on. brig can
// hand such a variable to the runtime in the runtime's own environment. One
// that p writes out as off does not undo the agent's, as brig can also pass it
// on the command line, which reaches the guest alone.
func profileIntrospects(p profile.Profile) bool {
	return slices.ContainsFunc(p.Env, func(b profile.EnvBinding) bool { return b.Name == introspectEnv && introspectOn(b.Value) })
}

// create boots the sandbox a create names, under the policy its lease
// carries for it, and answers confirmed only once the runtime lists it
// running. Everything is checked before the boot; a check that fails boots
// nothing. A kill or a credential revoke for its sandbox, or a refusal of the
// host, ends it at any point before the start is over, and it fails: see
// endCreate and endCreates. The caller has noted it as in progress.
//
// A version 1 create takes the same path and holds to more: its policy denies
// by default, no credential of this host enters the sandbox, and its boot id
// and its stop time are on disk, with the stopper keeping that time, before the
// boot. It boots once. From the moment its record is on disk, a failure is its
// answer for good, and the record stays until that answer is journaled, so that
// no agent can find the create unanswered with nothing to say that it ran.
func (m *managedCommander) create(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord) managedResult {
	fail := func(format string, a ...any) managedResult {
		return managedResult{Detail: fmt.Sprintf(format, a...), Result: record}
	}
	// failStart answers a start that failed, after its cleanup. A cleanup
	// that could not remove what the create booted is marked: see
	// managedResult.leftBehind.
	failStart := func(rec sandboxRecord, why string) managedResult {
		detail, left := m.cleanUpFailedStart(rec, why)
		r := fail("%s", detail)
		r.leftBehind = left
		if rec.interactive() {
			// While a sandbox is there, or may be, the record stays, as the
			// stopper goes by it.
			present, err := m.onHost(rec.Sandbox)
			r.dropRecord = !left && err == nil && !present
			r.leftBehind = true
		}
		return r
	}
	// refused is a create that boots nothing, for the reason failure names.
	refused := func(failure, detail string) managedResult {
		r := record
		r.Failure = failure
		return managedResult{Detail: detail + "; nothing was started", Result: r}
	}
	notLoaded := func(detail string) managedResult { return refused(failurePolicyNotLoaded, detail) }
	unanswered := func(detail string) managedResult {
		return managedResult{Detail: detail + "; nothing was started", Result: record, unanswered: true}
	}
	a := cmd.Create
	if a.Policy == nil {
		return notLoaded("the create names no policy, and a managed host starts no sandbox without one")
	}
	v1 := a.V1
	// Judged once more by arm, just before the boot.
	if v1 != nil && !m.now().Before(v1.StopAt) {
		return refused(failureStopAtNotArmed, "the stop_at of the create, "+v1.StopAt.UTC().Format(time.RFC3339)+", has passed")
	}
	if v1 != nil && introspectsRuns() {
		return refused(failureIntrospectionAttached, introspectEnv+" is on in the environment of the agent, so the runtime would write what the sandbox sends and receives to this host. Take it out of the environment of the host service and restart the service")
	}
	running := m.createOf(cmd.Sandbox)
	// The lease request ends with the agent or with the create.
	fetch, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(running.ctx, cancel)()
	lease, entry, err := m.leasedPolicy(fetch, *a.Policy)
	if err := running.ended(); err != nil {
		return fail("%s; nothing was started", err)
	}
	if errors.Is(err, errNoLeaseAnswer) {
		return unanswered(err.Error())
	}
	if err != nil {
		return notLoaded(err.Error())
	}
	set, err := managedPolicySet(entry)
	if err != nil {
		return notLoaded(err.Error())
	}
	if v1 != nil && set.Docs[0].Spec.Egress.Default != v1alpha1.EgressDeny {
		return notLoaded("the policy's egress allows by default, and a version 1 create runs under one that denies")
	}
	// The runtime lists only the sandboxes of its own place, so the index is
	// asked for one of this name in another before the list is.
	if why := m.elsewhere(cmd.Sandbox); why != "" {
		return fail("%s", why)
	}
	if why := m.taken(cmd.Sandbox); why != "" {
		return fail("%s", why)
	}
	if why := m.remembered(cmd.Sandbox, cmd.SandboxRef); why != "" {
		return fail("%s", why)
	}
	if err := m.forgetGone(cmd.Sandbox); err != nil {
		return fail("what an earlier sandbox of the name left could not be deleted, so nothing was started: %s", cleanReason(err))
	}
	rec := sandboxRecord{
		V: 1, Command: cmd.Command, Sandbox: cmd.Sandbox, SandboxRef: cmd.SandboxRef,
		Policy: a.Policy.Ref, PolicyRevision: a.Policy.Revision, PolicyDigest: a.Policy.Digest,
		LeaseStatement: lease.Statement, LeaseSignature: lease.Signature, LeaseKeyID: lease.KeyID,
	}
	startCtx := running.ctx
	if v1 != nil {
		rec.BootID, rec.StopAt = newBootID(), v1.StopAt
		// So that a slow start does not go on past the stop time. The stopper
		// is what keeps that time, whatever this does.
		var done context.CancelFunc
		startCtx, done = context.WithTimeoutCause(running.ctx, v1.StopAt.Sub(m.now()), errStopAtPassed)
		defer done()
	}
	// The run journal binds the sandbox to this deployment, by the boot that
	// brig's boot record holds for it too. Without its line, or without a boot
	// record that matches it, the agent would leave the sandbox out of its
	// reports and refuse a kill or a credential revoke for it as unknown, so a
	// sandbox that lacks either is a failed start. The hook runs inside start,
	// before it returns.
	var journalErr error
	loaded, err := m.load(createRequest{Ctx: startCtx, Profile: a.Profile, Name: a.Name, Home: m.homes.path(cmd.Sandbox), CPUs: a.CPUs, MemMB: a.MemMB, Policies: set,
		NoHostCredentials: v1 != nil,
		Booted: func(b wrap.BootedRun) {
			// First, so that an agent that dies after this finds that the
			// sandbox is this create's to remove. A write that fails is only
			// logged: rec keeps the time for this agent, and the create is
			// not confirmed until rec is written again below.
			rec.BootedAt = b.Boot.BootedAt
			if err := m.records.write(rec); err != nil {
				m.logf("could not record the boot of sandbox %s: %s", cmd.Sandbox, cleanReason(err))
			}
			journalErr = m.recordBoot(lease, entry, b)
		}})
	if errors.Is(err, wrap.ErrHostCredentials) {
		return refused(failureCredentialsNotExcluded, cleanReason(err))
	}
	if err != nil {
		return fail("the sandbox could not be prepared, so nothing was started: %s", cleanReason(err))
	}
	switch {
	case v1 != nil && !loaded.NoHostCredentials:
		return refused(failureCredentialsNotExcluded, "the sandbox would start with the credentials of this host that its profile names")
	case v1 != nil && loaded.Introspects:
		return refused(failureIntrospectionAttached, "the profile sets "+introspectEnv+", so the runtime would write what the sandbox sends and receives to this host")
	case v1 != nil && loaded.Egress.Default != v1alpha1.EgressDeny:
		return notLoaded("the sandbox would start with its egress allowed by default")
	case loaded.Sandbox != cmd.Sandbox:
		// The two must agree, or the record, the lock and the read-back
		// would be of one sandbox while another booted.
		return fail("the sandbox would start as %s, not %s as the command names it; nothing was started", loaded.Sandbox, cmd.Sandbox)
	case !loaded.filtered():
		return fail("the sandbox would start with its egress unfiltered; nothing was started")
	case loaded.Network != wrap.NetIsolated.RuntimeNet():
		return fail("the sandbox would start on the %s network, not a network of its own; nothing was started", loaded.Network)
	case !hasLinkLocalDeny(loaded.Egress):
		return fail("the sandbox would start without its egress refusing %s; nothing was started", linkLocalDeny)
	}
	rec.StateInMemory, rec.ManagedSettings = loaded.StateInMemory, loaded.ManagedSettings
	// The agent is stopping, on a signal or on a refusal that ends it, and only
	// waits for this command. A sandbox booted now would run with no agent to
	// take a kill for it. handleManaged leaves the command unanswered.
	if ctx.Err() != nil {
		return fail("the agent is stopping; nothing was started")
	}
	if err := running.ended(); err != nil {
		return fail("%s; nothing was started", err)
	}
	// The lease was read before the load, and the main loop may have taken one
	// since that grants less, or no longer carries the policy. A create that
	// waited its turn or loaded slowly must not boot after the deployment took
	// its permission or its policy away.
	switch why, closed := m.stillLeased(*a.Policy); {
	case closed:
		return unanswered(why)
	case why != "":
		return notLoaded(why)
	}
	// not_after was judged when the create took its turn. A lease request and
	// a load since then can outlast it, and nothing may boot past it.
	if cmd.Expired(m.now()) {
		return fail("expired")
	}
	// The load takes seconds, and a run can take the name meanwhile. The start
	// would then reuse that sandbox, and give it this create's secrets, or
	// replace it, or on a name the index now records in another place boot a
	// second guest on its home. Read last, to leave as little time as can be
	// before the start, and before the record, which would claim that sandbox.
	if why := m.elsewhere(cmd.Sandbox); why != "" {
		return fail("%s", why)
	}
	if why := m.taken(cmd.Sandbox); why != "" {
		return fail("%s", why)
	}
	if why := m.remembered(cmd.Sandbox, cmd.SandboxRef); why != "" {
		return fail("%s", why)
	}
	if err := m.homes.fresh(cmd.Sandbox); err != nil {
		return fail("the guest home could not be made, so nothing was started: %s", cleanReason(err))
	}
	dropHome := func() {
		if _, err := m.homes.remove(cmd.Sandbox); err != nil {
			m.logf("could not delete the guest home of %s: %s", cmd.Sandbox, cleanReason(err))
		}
	}
	if err := m.records.write(rec); err != nil {
		dropHome()
		if v1 != nil {
			return refused(failureStopAtNotArmed, "the sandbox record, which holds the stop time, could not be written: "+cleanReason(err))
		}
		return fail("the sandbox record could not be written, so nothing was started: %s", cleanReason(err))
	}
	if v1 != nil {
		if err := m.armStop(rec); err != nil {
			dropHome()
			if err := m.records.remove(cmd.Sandbox); err != nil {
				m.logf("could not delete the record of sandbox %s: %s", cmd.Sandbox, cleanReason(err))
			}
			return refused(failureStopAtNotArmed, "the stop time could not be armed: "+cleanReason(err))
		}
	}
	err = loaded.start()
	// By the context and not by err alone: the runtime can fail first, with a
	// reason of its own, when the time ends what it does.
	late := err != nil && errors.Is(context.Cause(startCtx), errStopAtPassed)
	if ended := running.ended(); ended != nil {
		// A start that finished just as the kill came is ended all the same.
		err, late = ended, false
	}
	if err != nil {
		r := failStart(rec, "the sandbox did not start: "+cleanReason(err))
		switch {
		case errors.Is(err, wrap.ErrHostCredentials):
			r.Result.Failure = failureCredentialsNotExcluded
		case late:
			r.Result.Failure = failureStopAtNotArmed
		}
		return r
	}
	if journalErr != nil {
		return failStart(rec, "the sandbox started, and the run journal could not bind it to this deployment, so it could not be killed: "+cleanReason(journalErr))
	}
	switch present, state, err := m.sandboxState(cmd.Sandbox); {
	case err != nil:
		return failStart(rec, "the sandbox was started, and the sandbox list could not be read back: "+cleanReason(err))
	case !present || state != stateRunning:
		return failStart(rec, "the sandbox was started, and reads back as "+state)
	case rec.BootedAt.IsZero():
		return failStart(rec, "the sandbox runs, and the runtime did not report its boot, so the run journal does not bind it to this deployment")
	}
	// brig only warns when it cannot write the boot record, and still tells
	// the hook of the boot, so the record is read back from the file.
	if !m.bootedBy(rec) {
		return failStart(rec, "the sandbox started, and could not be bound to this deployment, so it could not be killed: brig's boot records do not hold its boot")
	}
	// Marked last: a create is confirmed only with the mark on disk, here and
	// in reconcileCreate alike, and an agent that dies before the mark runs
	// the create again.
	rec.Started = true
	if err := m.records.write(rec); err != nil {
		return failStart(rec, "the sandbox started, and its record could not be marked so: "+cleanReason(err))
	}
	// A kill that came after the start returned ends the create too: for a
	// create run again after a crash, it may predate this boot, and the kill
	// itself would then be refused against it as one of an earlier sandbox.
	if ended := running.ended(); ended != nil {
		return failStart(rec, "the sandbox started, and then: "+cleanReason(ended))
	}
	r := record
	r.Policy, r.PolicyRevision, r.PolicyDigest = a.Policy.Ref, a.Policy.Revision, a.Policy.Digest
	r.BootID = rec.BootID
	return managedResult{Confirmed: true, Detail: "the sandbox is running under " + a.Policy.Ref + " revision " + fmt.Sprint(a.Policy.Revision), Result: r}
}

// armStop has the stopper keep the stop time of rec, whose record is on disk.
func (m *managedCommander) armStop(rec sandboxRecord) error {
	if m.arm == nil {
		return errors.New("this agent does not stop a sandbox by itself")
	}
	return m.arm(rec)
}

// notBooted is the detail of a create that left alone what it found under
// its name.
const notBooted = "a sandbox of the name that this create did not boot, by brig's boot records, was left as it is"

// notShown is the detail of a create run after a crash that left alone what it
// found under its name, and kept its record.
const notShown = "a sandbox of the name was left as it is, since brig's boot records hold no boot for it; " +
	"a stop or a remove still reaches it"

// bootedBy reports whether the sandbox under rec's name is the one rec's
// create booted: brig's boot record for the name holds the boot time in rec.
// Another run of the name can boot between the create's look at the list and
// its own start, and a remove would take that run's sandbox and its guest
// home, which cannot be undone.
func (m *managedCommander) bootedBy(rec sandboxRecord) bool {
	return !rec.BootedAt.IsZero() && m.boot(rec.Sandbox).BootedAt.Equal(rec.BootedAt)
}

// mayRemove reports whether a create may remove the sandbox under rec's
// name: rec holds a boot time, which only the boot hook of this create
// writes, and brig's boot record for the name holds that time or none. brig
// only warns when it cannot write its boot records, and reads a file it
// cannot parse as empty, so no boot time there does not show that another
// run booted the name; another boot time does. Removal is judged this way,
// while a create is confirmed only by bootedBy, as a kill needs the boot
// record to match.
func (m *managedCommander) mayRemove(rec sandboxRecord) bool {
	if rec.BootedAt.IsZero() {
		return false
	}
	at := m.boot(rec.Sandbox).BootedAt
	return at.IsZero() || at.Equal(rec.BootedAt)
}

// runsUnrecorded is the boot of a sandbox that this agent created and that
// runs, when brig's boot records hold none for the name, as when brig could
// not write it and the cleanup of the create could not remove the sandbox. The
// host commander asks it for a kill or a credential revoke, which would
// otherwise be refused as of an unknown sandbox while that sandbox runs. The
// evidence is that of mayRemove, and a sandbox that does not run is not
// reported: the record outlives a brig rm, which drops the boot record too. Nor
// is one while brig remembers a person's session for the name, as a stop or a
// remove of it is refused then: see refMismatch.
func (m *managedCommander) runsUnrecorded(sandbox string) (time.Time, bool) {
	rec, ok, err := m.records.read(sandbox)
	if err != nil || !ok || rec.BootedAt.IsZero() || !m.boot(sandbox).BootedAt.IsZero() {
		return time.Time{}, false
	}
	if m.othersSession(sandbox) {
		return time.Time{}, false
	}
	if present, state, err := m.sandboxState(sandbox); err != nil || !present || stoppedState(state) {
		return time.Time{}, false
	}
	return rec.BootedAt, true
}

// cleanUpFailedStart removes what a start that failed left under rec's name,
// when mayRemove shows that this create booted it, and rec's record. It
// returns why, with what was cleaned up. Left in place, the record would
// refuse a later create of the name as already on this host until a remove
// from the Control Room, while a crash at the same point is cleaned by
// reconcileCreate. When the remove does not confirm, the record is kept: what
// the runtime still lists is this create's, and a later stop or remove from the
// Control Room still reaches it, whether brig's boot records hold its boot or
// hold none: see refMismatch. So does a kill or a credential revoke while the
// run journal binds that boot to this deployment: see runsUnrecorded. One whose
// line could not be written either is reached by a stop or remove alone. A
// sandbox this create cannot be shown to have booted is left as it is with its
// home, and only the record goes, since it would claim that sandbox for this
// create.
//
// The record of a version 1 create is not deleted here: see failStart in
// create.
func (m *managedCommander) cleanUpFailedStart(rec sandboxRecord, why string) (detail string, leftBehind bool) {
	did := "what it left was removed"
	if m.mayRemove(rec) {
		rb := m.remove(rec.Sandbox, nil)
		if !rb.Confirmed {
			return fmt.Sprintf("%s; what it left could not be removed, and the runtime lists it as %s: %s", why, rb.State, rb.Detail), true
		}
		if rb.Detail != "" {
			// A remove that confirms says here what it left, such as a guest
			// home it could not delete; "removed" alone would hide that.
			did = rb.Detail
		}
	} else {
		switch present, _, err := m.sandboxState(rec.Sandbox); {
		case err != nil:
			did = "whether a sandbox is under the name could not be read, and none was removed"
		case present:
			did = notBooted
		default:
			did = "it left no sandbox"
			if err := m.forgetGone(rec.Sandbox); err != nil {
				did += ", and its guest home could not be deleted: " + cleanReason(err)
			}
		}
	}
	if rec.interactive() {
		// Kept until the answer is journaled: see managedResult.dropRecord.
		return why + "; " + did, false
	}
	if err := m.records.remove(rec.Sandbox); err != nil {
		return fmt.Sprintf("%s; %s, and its record could not be deleted: %s", why, did, cleanReason(err)), false
	}
	return why + "; " + did + ", and its record deleted", false
}

// reconcileCreate answers a create that was accepted and never finished: the
// agent stopped while it acted on it, or the request for its lease had no
// answer. A record of this command that is marked started, in the boot that
// brig's boot records hold, is the create done while the sandbox is on this
// host, whatever state the runtime reads it back in: one that stopped since did
// so with work in its guest home, which a remove would delete. One removed with
// the runtime's own tool leaves both records, and is not confirmed, since there
// is no sandbox for the answer to be about. One running with no mark is
// a start the agent died in the middle of: its guest may never have got its
// secrets, so it is a failed start, whatever the runtime says.
// Short of a create done, what is under the name is removed, but only when
// the record names this command and bootedBy shows that its create booted it,
// since anything else is not this create's to remove; then the create runs
// again while it is valid. A sandbox it did not boot is left as it is, and
// the create is answered failed. So is one that brig's boot records hold no
// boot for, while the record holds one: it may be this create's, so the record
// is kept, and a later stop or remove reaches the sandbox. See mayRemove. While
// brig remembers a person's session for the name, that sandbox may well be the
// person's, so the record goes, and no later command reaches it.
//
// The create does not run again once a kill or a credential revoke of the
// sandbox was run since the boot its record holds or, with no boot there,
// since accepted, when the create was journaled as accepted. With no create in
// progress such a command ends none, and booting again would undo it. One that
// was refused since accepted, for want of a sandbox, counts too: see
// containedSince. Nor does it run again once a remove of the sandbox was
// confirmed since accepted: the sandbox would come back after the Control Room
// was told that it is gone.
//
// A version 1 create with a record does not run again at all: see
// endInteractive.
func (m *managedCommander) reconcileCreate(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, accepted time.Time) managedResult {
	rec, ours, err := m.records.read(cmd.Sandbox)
	if err != nil {
		return managedResult{Detail: "the sandbox record could not be read, so the create was not run again: " + cleanReason(err), Result: record}
	}
	ours = ours && rec.Command == cmd.Command
	_, state, err := m.sandboxState(cmd.Sandbox)
	if err != nil {
		return managedResult{Detail: "the sandbox list could not be read, so the create was not run again: " + cleanReason(err), Result: record}
	}
	// A stopped sandbox the list leaves out is still there: dropping its
	// record would leave it out of reach of a stop or remove.
	present, err := m.onHost(cmd.Sandbox)
	if err != nil {
		return managedResult{Detail: "whether the sandbox is on this host could not be read, so the create was not run again: " + cleanReason(err), Result: record}
	}
	// After a crash the record's boot time shows only that this create booted
	// a sandbox of the name once, not that the one there now is it: unlike the
	// live path, a removal here needs brig's boot record to hold that time.
	booted := ours && m.bootedBy(rec)
	removable := booted
	if booted && rec.Started && present {
		r := record
		r.Policy, r.PolicyRevision, r.PolicyDigest = rec.Policy, rec.PolicyRevision, rec.PolicyDigest
		r.BootID = rec.BootID
		return managedResult{Confirmed: true, Detail: fmt.Sprintf("the sandbox was started under %s revision %d, and now reads back as %s", rec.Policy, rec.PolicyRevision, state), Result: r}
	}
	if ours && rec.interactive() {
		return m.endInteractive(rec, record, present, removable)
	}
	// left is what a remove that confirmed still left, such as a guest home
	// it could not delete, or "".
	left := ""
	if ours {
		if present && removable {
			rb := m.remove(cmd.Sandbox, nil)
			if !rb.Confirmed {
				// Journaled as done even if the agent stops now: see
				// managedResult.leftBehind.
				return managedResult{Detail: "the agent stopped while it created the sandbox, and what it left could not be removed: " + rb.Detail, Result: record, leftBehind: true}
			}
			left = rb.Detail
		}
		if !present {
			if err := m.forgetGone(cmd.Sandbox); err != nil {
				m.logf("could not delete what sandbox %s left: %s", cmd.Sandbox, cleanReason(err))
			}
		}
		leftAlone := notBooted
		if present && !removable && m.mayRemove(rec) {
			if !m.othersSession(cmd.Sandbox) {
				return managedResult{Detail: "the agent stopped while it created the sandbox; " + notShown, Result: record}
			}
			// Kept, the record would let a command reach the sandbox once the
			// session is forgotten, though nothing shows that it is this
			// create's.
			leftAlone = "a sandbox of the name was left as it is, " +
				"and a session of the name is remembered on this host that is not the Control Room's"
		}
		if err := m.records.remove(cmd.Sandbox); err != nil {
			m.logf("could not delete the record of sandbox %s: %s", cmd.Sandbox, cleanReason(err))
		}
		if present && !removable {
			return managedResult{Detail: "the agent stopped while it created the sandbox; " + leftAlone, Result: record}
		}
	}
	if cmd.Expired(m.now()) {
		detail := "the create was not finished before its not_after, so nothing more was done"
		if booted && rec.Started {
			detail = "the sandbox was started and is no longer on this host, and the create is past its not_after, so nothing more was done"
		}
		if left != "" {
			detail += "; " + left
		}
		return managedResult{Detail: detail, Result: record}
	}
	since := accepted
	if ours && !rec.BootedAt.IsZero() {
		since = rec.BootedAt
	}
	contained, err := containedSince(m.host.stateDir, m.host.deployment, cmd.Sandbox, since, accepted)
	if err != nil || contained {
		detail := "a kill or a credential revoke of the sandbox came after the create began, so it was not booted again"
		if err != nil {
			detail = "the host command journal could not be read for a kill of the sandbox, so it was not booted again: " + cleanReason(err)
		}
		if left != "" {
			detail += "; " + left
		}
		return managedResult{Detail: detail, Result: record, contained: contained}
	}
	removed, err := m.journal.removedSince(cmd.Sandbox, accepted)
	if err != nil || removed {
		detail := "a remove of the sandbox was confirmed after the create was accepted, so it was not booted again"
		if err != nil {
			detail = "the command journal could not be read for a remove of the sandbox, so it was not booted again: " + cleanReason(err)
		}
		if left != "" {
			detail += "; " + left
		}
		return managedResult{Detail: detail, Result: record, contained: removed}
	}
	return m.create(ctx, cmd, record)
}

// endInteractive answers a version 1 create that an agent died in the middle
// of, with its record on disk. The record was written just before the start, so
// the sandbox may have booted, under the boot id in it, and a second boot is
// never made: the create has failed. What it left is removed when removable
// shows that this create booted it. The record goes only with a sandbox that
// is gone for certain. Until then the stopper still keeps its stop time, also
// for one the record holds no boot of: the start of the agent that died can
// still be bringing that one up.
func (m *managedCommander) endInteractive(rec sandboxRecord, record managedRecord, present, removable bool) managedResult {
	res := managedResult{Result: record, leftBehind: true,
		Detail: "the agent stopped while it created the sandbox, and a version 1 create boots only once"}
	switch {
	case present && removable:
		rb := m.remove(rec.Sandbox, nil)
		if !rb.Confirmed {
			res.Detail += "; what it left could not be removed: " + rb.Detail
			return res
		}
		res.Detail += "; what it left was removed"
		if rb.Detail != "" {
			res.Detail += ": " + rb.Detail
		}
		res.dropRecord = true
	case present:
		res.Detail += "; " + notBooted
	default:
		if err := m.forgetUnseen(rec.Sandbox); err != nil {
			m.logf("could not delete what sandbox %s left: %s", rec.Sandbox, cleanReason(err))
		}
		res.Detail += "; no sandbox of the name is on this host"
		res.dropRecord = !rec.BootedAt.IsZero()
	}
	return res
}

// refMismatch is why a stop, a remove or an exec must not act on its sandbox,
// or "" when it may. The agent records every sandbox it creates, so one with
// no record is someone else's, such as a person's own run on this host. One
// whose record names another sandbox_ref is another sandbox under the same
// runtime name. The record outlives a brig rm, so the sandbox under the name
// must also be the boot the record holds: a person can have run the name
// since, under the same ref, and a remove would delete their sandbox and its
// guest home. No boot time in brig's records does not show whose sandbox it
// is, so an exec is refused then too, while a stop or a remove goes on where
// mayRemove would let the create's own cleanup remove, unless brig remembers a
// person's session for the name: see othersSession.
//
// gone is whether a stop or a remove may act only because nothing is under
// the name. The caller asks stillGone again just before it acts.
func (m *managedCommander) refMismatch(cmd hoststmt.ManagedCommand) (why string, gone bool) {
	rec, ok, err := m.records.read(cmd.Sandbox)
	switch {
	case err != nil:
		return "the sandbox record could not be read, so nothing was done: " + cleanReason(err), false
	case !ok:
		return fmt.Sprintf("this host did not create the sandbox %s for the deployment; nothing was done", cmd.Sandbox), false
	case rec.SandboxRef != cmd.SandboxRef:
		return fmt.Sprintf("the sandbox %s was created as %s, not %s; nothing was done", cmd.Sandbox, rec.SandboxRef, cmd.SandboxRef), false
	case !m.bootedBy(rec):
		// A sandbox that is gone has no boot to compare: a remove that went
		// through before the agent died, or one the runtime's own tool made,
		// took brig's boot record with it. Nothing is under the name to act
		// on, so a stop or remove goes on, reads back absent, and a confirmed
		// remove deletes the record. Never an exec: it reads the sandbox
		// again before it runs, and one started under the name in between
		// would be someone else's.
		if cmd.Kind == hoststmt.ManagedStop || cmd.Kind == hoststmt.ManagedRemove {
			present, err := m.onHost(cmd.Sandbox)
			gone := err == nil && !present
			// The cleanup of a failed start may have tried to remove this
			// sandbox on the same evidence as mayRemove and failed. Refused
			// here, it would be out of the Control Room's reach, with its
			// name taken.
			if gone || m.mayRemove(rec) {
				// No boot shows whose the name is, but a session brig
				// remembers for it may be a person's, whose sandbox runs, or
				// was removed with the runtime's own tool. A remove would
				// make brig forget it.
				if m.othersSession(cmd.Sandbox) {
					return fmt.Sprintf("a session of the name %s is remembered on this host and is not the Control Room's; nothing was done", cmd.Sandbox), false
				}
				return "", gone
			}
		}
		return fmt.Sprintf("the sandbox under the name %s is not the boot this agent created, by brig's boot records; nothing was done", cmd.Sandbox), false
	}
	return "", false
}

// stillGone is why a stop or a remove let through because its sandbox was gone
// must not act after all, or "" when nothing is under the name still. A person
// can run the name after refMismatch looked, and a remove would take that
// sandbox and its guest home. Asked last, it leaves as little time as can be
// for that, but not none: a run on this host takes no lock the agent holds.
func (m *managedCommander) stillGone(sandbox string) string {
	switch present, err := m.onHost(sandbox); {
	case err != nil:
		return "whether the sandbox is still gone could not be read, so nothing was done: " + cleanReason(err)
	case present:
		return fmt.Sprintf("another sandbox appeared under the name %s; nothing was done", sandbox)
	}
	return ""
}
