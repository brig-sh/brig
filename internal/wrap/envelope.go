package wrap

import (
	"fmt"
	"io"
	"strings"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// envelopeRow is one line of the execution envelope: a label and the value
// that sits under it. The value carries its own parenthetical detail, so the
// renderer only has to line the labels up.
type envelopeRow struct {
	label string
	value string
}

// envelope is the boundary a run is about to trust, in the order a reader
// meets it: whose session, which profile, the sandbox and the runtime under
// it, the directory that becomes the guest's home, the image, and the
// credentials handed in.
//
// It is read from the same Config the full report reads, and the credential
// row from the same creds.Set and resolved secrets the run itself forwards, so
// the block and `brig info` cannot come to disagree about what a sandbox
// received. That single source is the whole reason to route both through here
// rather than to gather the facts a second time.
//
// The rows are a slice rather than a fixed set of fields because more of them
// are coming: the isolation mechanism, the verify mode and the network posture
// each add a row, and a slice takes one without a caller learning a new field
// or the renderer changing. A new row appends here and nothing downstream
// moves.
func (c *Config) envelope(set creds.Set) []envelopeRow {
	var rows []envelopeRow
	// Only when named. An unnamed run has no session of its own to report, and
	// the profile and the sandbox rows below already carry everything a bare
	// run has to say.
	if c.RawName != "" {
		rows = append(rows, envelopeRow{"SESSION", c.RawName})
	}
	// The runtime is the one thing in the envelope that needs a runtime. brig
	// info and brig env answer without one, marking the line unavailable the
	// way the full report does, rather than failing the whole envelope: the
	// person reading it is often the one whose runtime is what broke.
	kind := "runtime unavailable"
	if c.Runtime != nil {
		kind = c.Runtime.Kind()
	}
	rows = append(rows,
		envelopeRow{"PROFILE", c.Profile.Name},
		envelopeRow{"SANDBOX", fmt.Sprintf("%s (%s)", c.VMName, kind)},
		// Directly under the sandbox, because it is the same subject: the row
		// above says which runtime holds the sandbox, this one says what that
		// actually gets you. The sentence brig's own documentation makes -- the
		// sandbox is a microVM on both operating systems -- is true of a default
		// install and not of every run, and this is the row that tells the two
		// apart for the person in front of it.
		envelopeRow{"ISOLATION", c.isolationLine()},
		// Under the isolation, because it is the rest of the same answer: that
		// row says what stands between the guest and the host, this one says
		// what the guest may use up on the host side of it.
		envelopeRow{"BUDGETS", c.budgetsLine()},
		// The home is in the sandbox, and the row says so: the question it
		// answers is whether what the agent writes there is on the host.
		envelopeRow{"HOME", homeLine(c.Profile.GuestHome)},
	)
	// The one part of the home that is on the host, for a profile that keeps
	// some of it: the directory, and the paths bound from it.
	if c.sharesPersist() {
		rows = append(rows, envelopeRow{"KEPT", fmt.Sprintf("%s (read-write): %s",
			c.Workspace, strings.Join(c.keptPaths(), ", "))})
	}
	// Directly under them, because it is the same subject: the host
	// directories this run is about to hand a sandbox read-write. Only
	// when there is one -- a run that named no project has no second mount to
	// report, and a row saying so on every ordinary run is a row people learn
	// to skip. The guest path is named beside the host path because it is the
	// answer to the question the row raises, which is where the agent will be.
	switch {
	case c.ProjectOnGuest:
		// No host directory to name, so the row says where /work is and
		// when it goes.
		rows = append(rows, envelopeRow{"PROJECT", guestProjectLine(c.GuestProject)})
	case c.Project != "":
		// The resolved path, because the question this row answers is which
		// host directory the sandbox gets. On macOS that costs the reader a
		// difference in spelling: a project under /tmp prints as
		// /private/tmp.
		rows = append(rows, envelopeRow{"PROJECT",
			fmt.Sprintf("%s (read-write, mounted at %s)", c.ProjectReal, c.GuestProject)})
	}
	rows = append(rows,
		// The pull policy, the same detail the full report prints beside the
		// image. Whether the signature verified is a separate fact, and the row
		// below carries the half of it that is knowable here.
		envelopeRow{"IMAGE", fmt.Sprintf("%s (pull %s)", c.Image, c.Pull)},
		// Directly under the image, because it is the same subject: that row
		// names what boots and this one names whether anything checks it first.
		envelopeRow{"VERIFY", c.verifyLine()},
		envelopeRow{"CREDENTIALS", c.credentialLine(set)},
		// The posture, said out loud. It decides what the agent can reach, and
		// until it appeared here the only way to know was to remember which
		// setting the run was started with.
		envelopeRow{"NETWORK", c.networkLine()},
	)
	// Directly under the network, because a published port is a hole in it.
	// One row per port, and only when there is one: a row reading "none" on
	// every run would train the eye to skip the line that matters on the runs
	// where there is one.
	//
	// Every port, not only the ones this command line asked for. A publication
	// outlives the run that made it, and a reader has to be able to see the
	// whole boundary from the block in front of them.
	for i, line := range publicationLines(c.Publish) {
		label := ""
		if i == 0 {
			label = "PORTS"
		}
		rows = append(rows, envelopeRow{label, line})
	}
	// Only when one applies, for the reason above.
	if line := c.policyLine(); line != "" {
		rows = append(rows, envelopeRow{"POLICY", line})
	}
	// Under the policy that declares the routes it serves, and only when
	// there is one.
	if line := c.brokerLine(); line != "" {
		rows = append(rows, envelopeRow{"BROKER", line})
	}
	return rows
}

// policyLine is the POLICY row: which policies this run answers to.
//
// It names them rather than summarising the rules. The document is where the
// rules are, and a summary in the envelope would be a second place they are
// written down, free to fall out of step with the first.
func (c *Config) policyLine() string {
	if len(c.Policies) == 0 {
		return ""
	}
	// A policy with routes and no egress block sets no default, and an empty
	// parenthetical would read as a rule set with a blank in it.
	if c.Egress.Default == "" {
		return strings.Join(c.Policies, ", ")
	}
	return strings.Join(c.Policies, ", ") + " (egress default: " + string(c.Egress.Default) + ")"
}

// isolationLine is the ISOLATION row: what the sandbox this run would boot
// actually stands on.
//
// The runtime answers it, because the runtime is what knows -- the hypervisor
// under hull on macOS, the containerd shim under hull on Linux. brig only
// supplies the backend this run resolved to, so the row names the one that
// would boot rather than the one a profile happens to carry.
//
// No runtime is the one case brig answers itself, and it answers "cannot tell".
// The alternative is to print what a working install would have given, which is
// the documentation's claim rather than this host's, and this row is worth
// having only if it never makes that claim on evidence it does not have.
func (c *Config) isolationLine() string {
	if c.Runtime == nil {
		return string(runtime.BoundaryUnknown) +
			" (no runtime, so brig cannot tell what a sandbox here would stand on)"
	}
	return c.Runtime.Isolation(c.backendSpec(c.hypervisor())).Line()
}

// budgets is which resource budgets the sandbox this run would boot has
// enforced, asked of the runtime for the backend this run resolved to, the
// one isolationLine names. Never nil, so `brig info --json` carries an empty
// list rather than null, and a script reads "none" the same way every time.
//
// No runtime is no budget. That is the answer brig can stand behind: the
// alternative is to name what a working install would enforce, which is the
// claim this row exists not to make on evidence it does not have.
func (c *Config) budgets() []runtime.Budget {
	if c.Runtime == nil {
		return []runtime.Budget{}
	}
	bs := c.Runtime.Budgets(c.backendSpec(c.hypervisor()))
	if bs == nil {
		return []runtime.Budget{}
	}
	return bs
}

// budgetsLine is the BUDGETS row: budgets, in words when there are none.
func (c *Config) budgetsLine() string {
	if c.Runtime == nil {
		return "none (no runtime, so brig cannot tell)"
	}
	return runtime.BudgetsLine(c.budgets(), c.Runtime.Kind())
}

// verifyLine is the VERIFY row: whether the guest image and the kernel it boots
// are checked before they run, and whose policy says so.
//
// The mode rather than the outcome, and that is forced rather than chosen. The
// envelope is printed before the sandbox boots, which is the whole point of it,
// and verification happens inside EnsureRunning afterwards -- so at the moment
// this row is written there is no outcome to report. sayVerified prints the
// other half when the checks have run.
//
// The pair is what makes a quiet run readable. The per-check success lines are
// behind --verbose, on the rule that a check which passed is not an action;
// without this row a default run saying nothing about verification
// would be indistinguishable from one where nothing was checked, which is the
// one reading that must never be available by accident. The row says what the
// policy is, the line afterwards says it held, and everything that did not hold
// still prints unasked.
//
// The full report reads this too, so the block and `brig info` cannot come to
// describe the same policy differently. See reportVerify.
func (c *Config) verifyLine() string {
	switch {
	case c.Verify == verify.Off:
		return "off (BRIG_VERIFY=off), so nothing is checked before it boots"
	case c.VerifyPolicy.Replaced():
		return fmt.Sprintf("%s, against a replaced trust policy "+
			"(BRIG_VERIFY_REGISTRY, BRIG_VERIFY_IDENTITY or BRIG_VERIFY_ISSUER is set, "+
			"so this is not brig's own check)", c.Verify)
	default:
		return fmt.Sprintf("%s, against brig's own trust policy", c.Verify)
	}
}

// credentialLine is the CREDENTIALS row: every credential this run hands the
// guest, by name, and never a value.
//
// A credential reaches the guest one of two ways, and the row names both so the
// login surface is visible in one place:
//   - as an environment variable, which creds.Set already tracks by name; and
//   - as a file written into a tmpfs, which the profile's files: bindings
//     declare and the resolved store fills.
//
// The file half is read from the same structures deliverSecretFiles writes
// from -- the files: bindings and the resolved secret values -- so the row
// names exactly what will be delivered rather than a separate guess at it. Only
// the presence of a value is read, never the value itself.
func (c *Config) credentialLine(set creds.Set) string {
	var names []string
	for _, n := range credentialNames(set) {
		names = append(names, bareName(n))
	}
	for _, b := range c.Profile.Files {
		// A ref this cannot read names no credential, so the row leaves it out
		// rather than printing something the reader cannot act on. Skipping is
		// safe in both directions: Validate refuses a malformed ref at load, for
		// a file profile and a built-in alike, so one does not reach here; and
		// if one ever did, writeSecretFiles fails the run on the same ref. The
		// block under-reports and the run then stops, which is the right way
		// round -- the opposite, naming a file as delivered when the binding
		// naming it is unreadable, is the claim that would be false.
		r, err := profile.ParseRef(b.Ref)
		if err != nil {
			continue
		}
		if _, ok := c.secrets.Values[r.Name]; ok {
			names = append(names, r.Name)
		}
	}
	// A route hands the guest a session token, never the credential, and
	// the row says which route each one is for.
	for _, rc := range c.routeCredentials() {
		names = append(names, rc.Name+"(route: "+rc.Route+")")
	}
	// The MCP servers hand the guest one token, named with the servers it
	// opens, as a route's token is named with its route.
	if name, servers, ok := c.mcpCredential(); ok {
		names = append(names, name+"(mcp: "+strings.Join(servers, ", ")+")")
	}
	if len(names) == 0 {
		return "(none)"
	}
	return strings.Join(names, ", ")
}

// bareName drops the source annotation the full report carries -- "TOK(secret)"
// becomes "TOK" -- because the block names credentials plainly and the detailed
// report is where the source belongs.
func bareName(s string) string {
	if i := strings.LastIndex(s, "("); i > 0 && strings.HasSuffix(s, ")") {
		return strings.TrimRight(s[:i], " ")
	}
	return s
}

// renderEnvelope writes the block to w, labels left-aligned to a common width
// so the values form a column. The width is measured rather than fixed so a
// longer label a future row introduces widens the column instead of breaking
// the alignment.
func (c *Config) renderEnvelope(w io.Writer, set creds.Set) {
	writeRows(w, c.envelope(set))
}

// writeRows is the aligned renderer, shared with the plan so the two read the
// same way.
func writeRows(w io.Writer, rows []envelopeRow) {
	width := 0
	for _, r := range rows {
		if len(r.label) > width {
			width = len(r.label)
		}
	}
	for _, r := range rows {
		fmt.Fprintf(w, "%-*s  %s\n", width, r.label, r.value)
	}
}

// PrintPreRunEnvelope writes the envelope before a run or create boots the
// sandbox, to stderr. Stderr rather than stdout so it never lands in the
// agent's own output or in the sandbox name a scripted create captures; the
// block is a notice, not the command's result. --quiet suppresses it entirely.
func (c *Config) PrintPreRunEnvelope(set creds.Set) {
	// Recorded so the checks below do not say a second time what the VERIFY row
	// has just said. See verifyImage.
	c.envelopeShown = true
	c.renderEnvelope(c.Err, set)
}

// Info is `brig info`: the envelope, then everything `brig env` has always
// printed, both to stdout because here the report is the point. `brig env` is
// kept as a deprecated spelling that calls this and prints one line naming the
// new one.
func (c *Config) Info(set creds.Set) {
	// The report has no PROJECT row for a refused project, so say why.
	if c.projectRefused != nil {
		c.warnf("%v", c.projectRefused)
	}
	c.renderEnvelope(c.Out, set)
	c.Status(set)
}
