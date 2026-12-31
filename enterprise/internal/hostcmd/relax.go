// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/recordings"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/wrap"
)

// The seams of brig policy relax the tests replace.
var (
	// leaseToken reads the sign-in the way a run reads it for its lease.
	leaseToken = func(d nofireauth.Deployment) hostlease.TokenResult {
		tok, unaccepted, timedOut, expired, err := recordings.LeaseToken(d)
		return hostlease.TokenResult{Token: tok, Unaccepted: unaccepted, TimedOut: timedOut, Expired: expired, Err: err}
	}
	// relaxDeps is what the relaxation requests need from the host.
	relaxDeps = func() hostlease.Deps { return hostlease.Deps{Version: buildinfo.Read().Version} }
	// targetRoutes reads the routes --routes asks for.
	targetRoutes = cli.TargetRoutes
	// relaxPoll is how often brig policy relax asks for the decision.
	relaxPoll = 5 * time.Second
	// interrupted is the context that ends when the person presses Ctrl-C.
	interrupted = func() (context.Context, context.CancelFunc) {
		return signal.NotifyContext(context.Background(), os.Interrupt)
	}
)

// The bounds the deployment holds a request to; checked here first, so a
// mistyped flag is a usage error and not a round trip.
const (
	relaxMinTTL     = time.Minute
	relaxMaxTTL     = hostlease.RelaxMaxTTL
	relaxDefaultTTL = time.Hour
	relaxMaxReason  = 500
)

// PolicyCommands is brig policy as Brig Enterprise has it: brig policy relax
// here, and every other subcommand handed to the core brig policy. The verb
// is hidden so that brig help keeps the core's own line for it. Its usage is
// the core's with relax added, since brig policy --help and brig help policy
// answer from it before the command runs. Its completion is the core's with
// relax added, since completion asks a registered verb instead of the core.
func PolicyCommands() []cli.Command {
	return []cli.Command{{
		Verb:     "policy",
		Usage:    cli.PolicyUsage() + policyRelaxHint,
		Hidden:   true,
		Complete: completePolicy,
		Run:      policyCmd,
	}}
}

// policyRelaxHint is what brig policy's help says Brig Enterprise adds.
const policyRelaxHint = "\nBrig Enterprise adds:\n  brig policy relax ...    ask the deployment to relax this host's policy; brig policy relax --help\n"

// completePolicy is the core's completion of brig policy, with relax among
// the subcommands, and relax's own words after it.
func completePolicy(rest []string, cur string) []string {
	var words []string
	for _, w := range rest {
		if !strings.HasPrefix(w, "-") {
			words = append(words, w)
		}
	}
	switch {
	case len(words) == 0 && !strings.HasPrefix(cur, "-"):
		out := append(cli.CompletePolicy(rest, cur), "relax")
		slices.Sort(out)
		return out
	case len(words) > 0 && words[0] == "relax":
		// relaxCmd takes status or end only as the word right after relax,
		// and neither takes a flag.
		if i := slices.Index(rest, "relax"); i+1 < len(rest) && (rest[i+1] == "status" || rest[i+1] == "end") {
			return nil
		}
		if strings.HasPrefix(cur, "-") {
			return []string{"--allow-cidr", "--allow-host", "--allow-tool", "--lift", "--reason", "--routes", "--target", "--ttl"}
		}
		if lastWord(rest) == "--lift" {
			return []string{"all"}
		}
		if len(words) == 1 && !strings.HasPrefix(lastWord(rest), "-") {
			return []string{"end", "status"}
		}
		return nil
	}
	return cli.CompletePolicy(rest, cur)
}

// lastWord is the last of rest, or "".
func lastWord(rest []string) string {
	if len(rest) == 0 {
		return ""
	}
	return rest[len(rest)-1]
}

// ttlRange is the --ttl bounds as the usage and the refusal spell them,
// "from 1m to 8h". The usage is a constant, so a test holds it to this.
func ttlRange() string {
	return "from " + shortDuration(relaxMinTTL) + " to " + shortDuration(relaxMaxTTL)
}

// shortDuration is d as a person types it for --ttl: 8h, not 8h0m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

const relaxUsage = `brig policy relax -- ask the deployment to relax this host's policy for a while

usage:
  brig policy relax [--lift all | --allow-host HOST ... | --allow-cidr CIDR ...]
                    [--routes [--target T]] [--allow-tool NAME ...]
                    [--ttl 1h] --reason TEXT [URL]
  brig policy relax status [ID] [URL]
  brig policy relax end [ID] [URL]

brig policy relax files a request with the deployment this host is enrolled
with: --lift all lifts the egress rules of its policy, and each --allow-host
or --allow-cidr allows one more destination. Give --lift all or these two, not
both. --routes asks for the routes that the target's policies in the Brigfile
here declare, which the lease's egress leaves out of a run: --target names the
target, else it is the defaultTarget. Each --allow-tool adds one tool to the
lease's nofire MCP server. At least one of these flags is required. --ttl is
how long the relaxation lasts once approved, from 1m to 8h, 1h when omitted.
--reason is required, at most 500 bytes.

It prints the relaxation id and the policy invocation id, then waits for the
decision, asking every 5 seconds, and prints it. Ctrl-C stops the waiting and
leaves the request filed. Once approved, the reporting agent puts the
relaxation in force on the running sandboxes and new runs get it, until it
ends; when it ends the sandboxes go back to the base policy. Routes and tools
reach only a sandbox that starts after the approval: brig stop it and run it
again. A route edited since the request does not apply. The end needs a
fresh lease on this host: with an expired sign-in or the deployment out of
reach, an early end does not reach the host, and the relaxation stays until
the kept lease expires or until its not_after, whichever comes first.

brig policy relax status shows a relaxation; with no ID, the one this host
filed last, else the one in the kept lease. brig policy relax end ends one
early, chosen the same way.

The deployment is URL, else BRIG_NOFIRE_URL, else https://my.nofire.ai.
`

func policyCmd(out io.Writer, args []string) error {
	if len(args) > 0 && args[0] == "relax" {
		return relaxCmd(out, args[1:])
	}
	err := cli.Policy(args)
	// brig policy --help and -h are answered from the usage before this runs;
	// brig policy help reaches here.
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(out, policyRelaxHint)
	}
	return err
}

func relaxCmd(out io.Writer, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			_, err := io.WriteString(out, relaxUsage)
			return err
		case "status":
			return relaxStatusCmd(out, args[1:])
		case "end":
			return relaxEndCmd(out, args[1:])
		}
	}
	return relaxFileCmd(out, args)
}

// relaxArgs are the flags and words of brig policy relax.
type relaxArgs struct {
	lift       string
	hosts      []string
	cidrs      []string
	ttl        time.Duration
	reason     string
	routes     bool
	target     string
	tools      []string
	deployment string
	help       bool
}

// parseRelax reads the arguments of brig policy relax. The flags may come
// before or after the deployment URL, as with brig login.
func parseRelax(args []string) (relaxArgs, error) {
	a := relaxArgs{ttl: relaxDefaultTTL}
	fs := flag.NewFlagSet("relax", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.lift, "lift", "", "")
	fs.Func("allow-host", "", func(v string) error { a.hosts = append(a.hosts, v); return nil })
	fs.Func("allow-cidr", "", func(v string) error { a.cidrs = append(a.cidrs, v); return nil })
	fs.DurationVar(&a.ttl, "ttl", relaxDefaultTTL, "")
	fs.StringVar(&a.reason, "reason", "", "")
	fs.BoolVar(&a.routes, "routes", false, "")
	targetGiven := false
	fs.Func("target", "", func(v string) error { a.target, targetGiven = v, true; return nil })
	fs.Func("allow-tool", "", func(v string) error {
		if !slices.Contains(a.tools, v) {
			a.tools = append(a.tools, v)
		}
		return nil
	})
	rest, help, err := parseWords(fs, args)
	if err != nil || help {
		a.help = help
		return a, err
	}
	if len(rest) > 1 {
		return a, cli.Usagef("brig policy relax takes at most one deployment URL")
	}
	if len(rest) == 1 {
		a.deployment = rest[0]
	}
	allows := len(a.hosts) + len(a.cidrs)
	switch {
	case a.lift != "" && a.lift != "all":
		return a, cli.Usagef("brig policy relax: --lift takes only all")
	case a.lift != "" && allows > 0:
		return a, cli.Usagef("brig policy relax: give --lift all or --allow-host and --allow-cidr, not both")
	case targetGiven && !a.routes:
		return a, cli.Usagef("brig policy relax: --target goes with --routes")
	case targetGiven && a.target == "":
		return a, cli.Usagef("brig policy relax: --target needs a target name")
	case a.lift == "" && allows == 0 && !a.routes && len(a.tools) == 0:
		return a, cli.Usagef("brig policy relax: give --lift all, or at least one --allow-host, --allow-cidr, --routes or --allow-tool")
	case len(a.tools) > hostlease.RelaxMaxTools:
		return a, cli.Usagef("brig policy relax: %d tools, more than the %d one request may ask for", len(a.tools), hostlease.RelaxMaxTools)
	}
	for _, name := range a.tools {
		if !hostlease.ValidToolName(name) {
			return a, cli.Usagef("brig policy relax: %q is not a tool name: 1 to 128 of A-Z, a-z, 0-9, _, . and -, and no *", clean(name))
		}
	}
	for _, h := range a.hosts {
		if h == "" || strings.IndexFunc(h, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return a, cli.Usagef("brig policy relax: %q is not a host", clean(h))
		}
	}
	for _, c := range a.cidrs {
		if _, err := netip.ParsePrefix(c); err != nil {
			return a, cli.Usagef("brig policy relax: %q is not a CIDR", clean(c))
		}
	}
	if a.ttl < relaxMinTTL || a.ttl > relaxMaxTTL || a.ttl%time.Second != 0 {
		return a, cli.Usagef("brig policy relax: --ttl is %s in whole seconds, not %s", ttlRange(), a.ttl)
	}
	switch {
	case strings.TrimSpace(a.reason) == "":
		return a, cli.Usagef("brig policy relax: --reason is required")
	case len(a.reason) > relaxMaxReason:
		return a, cli.Usagef("brig policy relax: --reason is %d bytes, more than %d", len(a.reason), relaxMaxReason)
	case strings.IndexFunc(a.reason, unicode.IsControl) >= 0:
		return a, cli.Usagef("brig policy relax: --reason may not hold a control character")
	}
	return a, nil
}

// parseWords parses fs over args and returns the words between the flags.
func parseWords(fs *flag.FlagSet, args []string) (rest []string, help bool, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, true, nil
			}
			return nil, false, cli.Usagef("brig policy relax: %s", clean(err.Error()))
		}
		if fs.NArg() == 0 {
			return rest, false, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// request is the body brig policy relax sends for a, with rows for --routes
// and version as the build that sends it.
func (a relaxArgs) request(rows []wrap.RouteRow, version string) hostlease.RelaxRequest {
	req := hostlease.RelaxRequest{Lift: a.lift, TTLSeconds: int(a.ttl / time.Second), Reason: a.reason}
	for _, h := range a.hosts {
		req.EgressAllow = append(req.EgressAllow, hostlease.RelaxRule{Host: h})
	}
	for _, c := range a.cidrs {
		req.EgressAllow = append(req.EgressAllow, hostlease.RelaxRule{CIDR: c})
	}
	for _, r := range rows {
		req.Routes = append(req.Routes, hostlease.RelaxRoute{Row: r, Digest: r.Digest()})
	}
	req.AllowTools = a.tools
	if len(req.Routes)+len(req.AllowTools) > 0 {
		req.BrigVersion = version
	}
	return req
}

// rows are the routes a asks for, or nil without --routes. A Brigfile with
// none to ask for, or with one no relaxation can hold, is refused here,
// before anything is sent.
func (a relaxArgs) rows() ([]wrap.RouteRow, error) {
	if !a.routes {
		return nil, nil
	}
	rows, err := targetRoutes(a.target)
	switch {
	case err != nil:
		return nil, err
	case len(rows) == 0:
		return nil, errors.New("the policies of this target's Brigfile declare no route, so --routes has nothing to ask for")
	case len(rows) > hostlease.RelaxMaxRoutes:
		return nil, fmt.Errorf("the target has %d routes, more than the %d one request may ask for", len(rows), hostlease.RelaxMaxRoutes)
	}
	return rows, nil
}

// boundsRoutes reports whether the policy of the kept lease leaves the routes
// of a Brigfile out of a run. With no kept lease that verifies nothing is
// known, and the request is left to the deployment.
func (h relaxHost) boundsRoutes() bool {
	if h.leases == nil {
		return true
	}
	l, err := h.leases.Verified(h.rec, now())
	if err != nil {
		return true
	}
	return l.Policy != nil && !l.Policy.Empty && l.Policy.Document.Spec.Egress != nil
}

// printAsked prints the routes and tools of a request or a relaxation.
func printAsked(out io.Writer, routes []hostlease.RelaxRoute, tools []string) {
	for _, r := range routes {
		fmt.Fprintf(out, "%-12s %s to %s (%s)\n", "Route:", clean(r.Row.Name), clean(r.Row.Upstream), clean(r.Digest))
	}
	for _, name := range tools {
		fmt.Fprintf(out, "%-12s %s\n", "Tool:", clean(name))
	}
}

// relaxHost is what every brig policy relax subcommand needs: the record, a
// sign-in token, and the state directory the pending id is kept in.
type relaxHost struct {
	d        nofireauth.Deployment
	rec      hostlease.HostRecord
	token    string
	stateDir string
	leases   *hostlease.LeaseStore
}

func openRelaxHost(arg string) (relaxHost, error) {
	d, rec, found, err := load(arg)
	if err != nil {
		return relaxHost{}, err
	}
	if !found {
		return relaxHost{}, fmt.Errorf("this host is not enrolled with %s. brig login enrolls it", d)
	}
	if err := laptopOnly(d, rec, "policy relax"); err != nil {
		return relaxHost{}, err
	}
	tok := leaseToken(d)
	if tok.Err != nil {
		// brig login reads and writes the same store, so it is not the fix.
		return relaxHost{}, fmt.Errorf("the sign-in to %s could not be read from brig's secret store: %s",
			d, nofireauth.CleanLine(tok.Err.Error()))
	}
	if tok.Token == "" {
		return relaxHost{}, fmt.Errorf("the sign-in to %s cannot be used. Run `brig login %s`", d, d)
	}
	h := relaxHost{d: d, rec: rec, token: tok.Token}
	if ls, err := openLeases(); err == nil {
		h.leases, h.stateDir = ls, filepath.Dir(ls.Dir())
	}
	return h, nil
}

func relaxFileCmd(out io.Writer, args []string) error {
	a, err := parseRelax(args)
	if err != nil {
		return err
	}
	if a.help {
		_, err := io.WriteString(out, relaxUsage)
		return err
	}
	rows, err := a.rows()
	if err != nil {
		return err
	}
	h, err := openRelaxHost(a.deployment)
	if err != nil {
		return err
	}
	if a.routes && !h.boundsRoutes() {
		return errors.New("the policy of this host's lease sets no egress, so it leaves no route of a Brigfile out and --routes has nothing to ask for")
	}
	ctx, stop := interrupted()
	defer stop()
	deps := relaxDeps()
	req := a.request(rows, deps.Version)
	printAsked(out, req.Routes, req.AllowTools)
	filed, err := hostlease.FileRelaxation(ctx, deps, h.rec, h.token, req)
	if err != nil {
		return relaxFailed(h.d, err)
	}
	if filed.Relaxation == nil {
		fmt.Fprintf(out, "Invocation:  %s\n", clean(filed.Invocation.ID))
		return fmt.Errorf("the policy of %s denied the request (invocation %s)", h.d, clean(filed.Invocation.State))
	}
	r := *filed.Relaxation
	inv := r.InvocationID
	if inv == "" {
		inv = filed.Invocation.ID
	}
	fmt.Fprintf(out, "Relaxation:  %s\nInvocation:  %s\n", clean(r.ID), clean(inv))
	// The marker is kept for any state that is not terminal, not only
	// pending: a request a policy approves at filing comes back active, and
	// without the marker the agent would keep its half-life cadence, so the
	// running sandboxes could wait up to half a lease life for it.
	if !hostlease.RelaxTerminal(r.State) && h.stateDir != "" {
		if err := hostlease.WritePendingRelaxation(h.stateDir, h.d.String(), r.ID, now()); err != nil {
			fmt.Fprintf(out, "brig: could not keep the pending request, so the agent learns of an approval at its next renewal: %s\n", clean(err.Error()))
		}
	}
	if r.State == hostlease.RelaxPending {
		fmt.Fprintln(out, "Waiting for a decision. Ctrl-C stops waiting and leaves the request filed.")
		var waited bool
		if r, waited, err = waitDecision(ctx, h, r); err != nil {
			return relaxFailed(h.d, err)
		}
		if !waited {
			fmt.Fprintf(out, "Stopped waiting. The request stays filed: brig policy relax status %s\n", clean(r.ID))
			return nil
		}
	}
	h.settle(r)
	printDecision(out, r)
	if r.State == hostlease.RelaxRejected {
		return errors.New("the request was rejected")
	}
	return nil
}

// waitDecision asks for r every relaxPoll until it is no longer pending, and
// returns it. It reports false when ctx ended first. A read that failed for a
// reason that may pass, a network error or a 5xx, is asked again at the next
// poll. Any other failure is returned: a refused sign-in or a request the
// deployment does not know will not change by asking again, and polling on
// would look like a request still pending until Ctrl-C.
func waitDecision(ctx context.Context, h relaxHost, r hostlease.RelaxationRecord) (hostlease.RelaxationRecord, bool, error) {
	t := time.NewTicker(relaxPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return r, false, nil
		case <-t.C:
		}
		got, err := hostlease.GetRelaxation(ctx, relaxDeps(), h.rec, h.token, r.ID)
		if errors.Is(err, hostlease.ErrUnreachable) {
			continue
		}
		if err != nil {
			return r, false, err
		}
		if r = got; r.State != hostlease.RelaxPending {
			return r, true, nil
		}
	}
}

// settle forgets the pending id once r is in a terminal state. An active
// relaxation keeps it: the agent renews every minute while it is kept, and
// forgets it itself once a lease that carries the relaxation arrives.
// Forgetting it here would leave the running sandboxes on the base policy
// until the agent's next half-life renewal.
func (h relaxHost) settle(r hostlease.RelaxationRecord) {
	if h.stateDir != "" && hostlease.RelaxTerminal(r.State) {
		_ = hostlease.RemovePendingRelaxation(h.stateDir, h.d.String(), r.ID)
	}
}

func printDecision(out io.Writer, r hostlease.RelaxationRecord) {
	row := func(label, v string) {
		if v != "" {
			fmt.Fprintf(out, "%-12s %s\n", label+":", clean(v))
		}
	}
	row("State", r.State)
	row("Decided as", r.DecidedAs)
	row("Decided at", r.DecidedAt)
	row("Not after", r.NotAfter)
	row("Ended at", r.EndedAt)
	row("End reason", r.EndReason)
}

// relaxID reads the optional id and deployment URL of status and end, in
// either order: a word that is a UUID is the id.
func relaxID(verb string, args []string) (id, deployment string, help bool, err error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rest, help, err := parseWords(fs, args)
	if err != nil || help {
		return "", "", help, err
	}
	for _, w := range rest {
		switch {
		case isID(w) && id == "":
			id = w
		case !isID(w) && deployment == "":
			deployment = w
		default:
			return "", "", false, cli.Usagef("brig policy relax %s takes at most one id and one deployment URL", verb)
		}
	}
	return id, deployment, false, nil
}

// isID reports whether w has the form of a relaxation id, a UUID.
func isID(w string) bool {
	if len(w) != 36 {
		return false
	}
	for i, c := range w {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// pick is the relaxation a subcommand with no id is about: the one this host
// filed and is waiting on, else the one in the kept lease.
func (h relaxHost) pick(verb string) (string, error) {
	if h.stateDir != "" {
		if id, ok := hostlease.PendingRelaxation(h.stateDir, h.d.String()); ok {
			return id, nil
		}
	}
	if h.leases != nil {
		if l, err := h.leases.Verified(h.rec, now()); err == nil && l.Relaxation != nil {
			return l.Relaxation.ID, nil
		}
	}
	return "", fmt.Errorf("no relaxation is pending or held for %s; give its id: brig policy relax %s ID", h.d, verb)
}

func relaxStatusCmd(out io.Writer, args []string) error {
	id, dep, help, err := relaxID("status", args)
	if err != nil || help {
		if help {
			_, err = io.WriteString(out, relaxUsage)
		}
		return err
	}
	h, err := openRelaxHost(dep)
	if err != nil {
		return err
	}
	if id == "" {
		if id, err = h.pick("status"); err != nil {
			return err
		}
	}
	r, err := hostlease.GetRelaxation(context.Background(), relaxDeps(), h.rec, h.token, id)
	if err != nil {
		return relaxFailed(h.d, err)
	}
	h.settle(r)
	fmt.Fprintf(out, "%-12s %s\n", "Relaxation:", clean(r.ID))
	if r.InvocationID != "" {
		fmt.Fprintf(out, "%-12s %s\n", "Invocation:", clean(r.InvocationID))
	}
	if r.Lift != "" {
		fmt.Fprintf(out, "%-12s %s\n", "Lift:", clean(r.Lift))
	}
	for _, a := range r.EgressAllow {
		fmt.Fprintf(out, "%-12s %s\n", "Allow:", clean(a.Host+a.CIDR))
	}
	printAsked(out, r.Routes, r.AllowTools)
	if r.Reason != "" {
		fmt.Fprintf(out, "%-12s %s\n", "Reason:", clean(r.Reason))
	}
	printDecision(out, r)
	return nil
}

func relaxEndCmd(out io.Writer, args []string) error {
	id, dep, help, err := relaxID("end", args)
	if err != nil || help {
		if help {
			_, err = io.WriteString(out, relaxUsage)
		}
		return err
	}
	h, err := openRelaxHost(dep)
	if err != nil {
		return err
	}
	if id == "" {
		if id, err = h.pick("end"); err != nil {
			return err
		}
	}
	r, err := hostlease.EndRelaxation(context.Background(), relaxDeps(), h.rec, h.token, id)
	if err != nil {
		return relaxFailed(h.d, err)
	}
	h.settle(r)
	fmt.Fprintf(out, "%-12s %s\n", "Relaxation:", clean(r.ID))
	printDecision(out, r)
	return nil
}

// relaxFailed is the message of a relaxation request that failed. The
// server's text is cleaned; no error holds the token.
func relaxFailed(d nofireauth.Deployment, err error) error {
	if errors.Is(err, hostlease.ErrSignInInvalid) {
		return fmt.Errorf("%s no longer accepts your sign-in. Run `brig login %s` again", d, d)
	}
	return errors.New(clean(err.Error()))
}
