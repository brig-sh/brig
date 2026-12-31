package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/wrap"
)

// brokerRevoke sends a revoke to the broker, brokerRevocations lists the
// revocations it holds, and knownSandboxes lists the sandbox names Brig has a
// record of. They are variables so a test can run the command without a
// broker or a state directory.
var (
	brokerRevoke = func(id string, r injector.RevokeRequest) (injector.RevokeResponse, error) {
		dir, err := injector.Dir()
		if err != nil {
			return injector.RevokeResponse{}, err
		}
		return injector.Revoke(dir, id, r)
	}
	brokerRevocations = func() ([]injector.Revocation, error) {
		dir, err := injector.Dir()
		if err != nil {
			return nil, err
		}
		return injector.Revocations(dir)
	}
	knownSandboxes = wrap.SessionSandboxes
	refOfSandbox   = wrap.RefOfSandbox
	lookupProject  = wrap.LookupProject
)

// brokerGrant places a grant with the broker, and brokerUngrant revokes
// one. They are variables for the same reason as brokerRevoke.
var (
	brokerGrant = func(a grantArgs, g injector.GrantRequest) (injector.GrantResponse, error) {
		dir, err := injector.Dir()
		if err != nil {
			return injector.GrantResponse{}, err
		}
		if a.mcp != "" {
			return injector.GrantMCP(dir, a.id, a.mcp, g)
		}
		return injector.GrantRoute(dir, a.id, a.route, g)
	}
	brokerUngrant = func(id, grantID string) (injector.UngrantResponse, error) {
		dir, err := injector.Dir()
		if err != nil {
			return injector.UngrantResponse{}, err
		}
		return injector.Ungrant(dir, id, grantID)
	}
)

// stopAdvice is the command that stops a revoked sandbox, as a phrase to
// follow "until you". A sandbox of a profile run has a ref. A sandbox of a
// Brigfile target has none, and `brig ls` leaves it out of the REF table, so
// it is stopped by its target and session. The project index gives both, and
// the project root for -f so the command works from any directory.
func stopAdvice(sandbox string) string {
	if ref := refOfSandbox(sandbox); ref != "" {
		return "run `brig stop " + ref + "`"
	}
	if ps, ok := lookupProject(sandbox); ok {
		return "run `" + projectRef{target: ps.Target, session: ps.Session,
			file: filepath.Join(ps.Root, "Brigfile")}.command("stop") + "`"
	}
	if !wrap.IsProjectSandbox(sandbox) {
		return "stop it with `brig stop <ref>`, the REF that brig ls shows for it in its first " +
			"table. A sandbox that is already removed has nothing to stop"
	}
	return "stop it with `brig stop --target <target> [--session <session>]`, " +
		"naming the TARGET and SESSION that brig ls shows for it in its second table"
}

// brokerUsage is what `brig broker --help` prints.
const brokerUsage = `brig broker -- revoke a sandbox's broker access, or grant it a credential

usage:
  brig broker revoke <sandbox> [--reason TEXT] [--force]
                                                 drop the sandbox's route
                                                 tokens and refuse every
                                                 registration of it
  brig broker reinstate <sandbox>                lift a revocation
  brig broker revoked                            list the revoked sandboxes
  brig broker grant <sandbox> (--route NAME | --mcp SERVER) --id GRANT-ID
                    --expires-in DURATION        place the credential on
                                                 standard input with the
                                                 broker, for one route or
                                                 one MCP server
  brig broker ungrant <sandbox> <grant-id>       revoke one grant

<sandbox> is the SANDBOX column of brig ls, such as brig-claude-code. revoke
refuses a name that is not a sandbox Brig has a record of, so a mistyped name
revokes nothing and says so. --force records the revocation of such a name
anyway, for a sandbox that is already removed or that another Brig state
directory holds.

A revocation holds until it is reinstated: brig stop, brig rm and a restart
of the broker keep it. While it holds, brig run and brig sh refuse the
sandbox when it has a route, so an agent in it gets no new token. A sandbox
that has no route is not affected.

grant is for a route or an MCP server whose policy sets credential.grant:
required. The broker keeps the credential in its memory alone, sends it in
place of a secret of the store, and drops it at ungrant, after --expires-in
(at most 24h), when the sandbox is removed or revoked, and when the broker
stops. The credential is read from standard input and from nowhere else: no
flag and no environment variable carries it, since both are readable by
other processes of the host.

  printf %s "$TOKEN" | brig broker grant brig-claude-code --route inventory \
      --id deploy-1 --expires-in 1h

docs/broker.md describes the revocation, the grant, and the control calls
another tool can send instead.
`

// brokerCmd revokes or reinstates a sandbox's broker access.
func brokerCmd(out io.Writer, args []string) error {
	if len(args) == 0 {
		return usagef("broker takes a subcommand: revoke, reinstate, revoked, grant or ungrant")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "--help", "-h", "help":
		_, err := io.WriteString(out, brokerUsage)
		return err
	case "revoke":
		a, err := brokerOperand(sub, rest, true)
		if err != nil {
			return err
		}
		// A name that matches no sandbox would be recorded and reported as
		// done while the sandbox the operator meant keeps running and
		// registering, so a mistyped name fails open without a word. The
		// session index is the same record `brig stop` and `brig rm` read.
		if !a.force && !slices.Contains(knownSandboxes(), a.id) {
			return fmt.Errorf("no sandbox named %s: nothing was revoked. Name the sandbox as the SANDBOX "+
				"column of brig ls does, such as brig-claude-code. To revoke a name that has no "+
				"sandbox now, such as a removed one, add --force", a.id)
		}
		got, err := brokerRevoke(a.id, injector.RevokeRequest{Reason: a.reason})
		if err != nil {
			return err
		}
		at := got.Revocation.At.Format(time.RFC3339)
		stop := stopAdvice(a.id)
		if got.Already {
			first := at
			if got.Revocation.Reason != "" {
				first += " (" + got.Revocation.Reason + ")"
			}
			_, err = fmt.Fprintf(out, "%s: broker access was already revoked at %s; this revoke changed nothing "+
				"and its reason was not recorded. Its route tokens stay refused. A running sandbox keeps running "+
				"until you %s\n", a.id, first, stop)
			return err
		}
		if got.Removed {
			_, err = fmt.Fprintf(out, "%s: broker access revoked at %s; its route tokens are refused now. "+
				"The sandbox keeps running until you %s\n", a.id, at, stop)
		} else {
			_, err = fmt.Fprintf(out, "%s: broker access revoked at %s; it had no route registered, so "+
				"no token was dropped. A running sandbox keeps running until you %s\n", a.id, at, stop)
		}
		return err
	case "reinstate":
		a, err := brokerOperand(sub, rest, false)
		if err != nil {
			return err
		}
		id := a.id
		dir, err := injector.Dir()
		if err != nil {
			return err
		}
		got, err := injector.Reinstate(dir, id)
		if err != nil {
			return err
		}
		if !got.Reinstated {
			_, err = fmt.Fprintf(out, "%s: broker access was not revoked\n", id)
			return err
		}
		_, err = fmt.Fprintf(out, "%s: broker access reinstated; its next run registers its routes\n", id)
		return err
	case "grant":
		return grantCmd(out, rest)
	case "ungrant":
		return ungrantCmd(out, rest)
	case "revoked":
		if len(rest) > 0 {
			return usagef("brig broker revoked takes no argument")
		}
		list, err := brokerRevocations()
		if err != nil {
			return err
		}
		for _, r := range list {
			// What ends it: a revocation for one boot ends with a fresh boot
			// of the sandbox, the first run after brig stop or brig rm, which
			// a lasting one outlives.
			until := "until reinstated"
			if r.Scope == injector.ScopeBoot {
				until = "until a fresh boot"
			}
			line := []string{r.ID, r.At.Format(time.RFC3339), until}
			if r.By != "" {
				line = append(line, "by "+r.By)
			}
			if r.Reason != "" {
				line = append(line, r.Reason)
			}
			if _, err := fmt.Fprintln(out, strings.Join(line, "  ")); err != nil {
				return err
			}
		}
		return nil
	}
	return usagef("unknown broker subcommand %q (revoke, reinstate, revoked, grant or ungrant)", sub)
}

// grantArgs is what a grant was given on its command line. The credential
// is not among them: it is read from standard input.
type grantArgs struct {
	id        string
	route     string
	mcp       string
	grantID   string
	expiresIn time.Duration
}

// valueOnStdin is what a grant says when its command line tries to carry
// the credential. An argument is readable by every process of the host, in
// ps and in /proc, and stays in the shell's history.
const valueOnStdin = "brig broker grant reads the credential from standard input and from nowhere else"

// grantOperand reads the command line of a grant. It refuses every flag it
// does not know and every second operand, so a credential written there is
// never taken for something else and sent.
func grantOperand(args []string) (grantArgs, error) {
	var a grantArgs
	var expires string
	flags := map[string]*string{"--route": &a.route, "--mcp": &a.mcp, "--id": &a.grantID, "--expires-in": &expires}
	set := map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, inline := strings.Cut(arg, "=")
		dst, known := flags[name]
		switch {
		case known:
			if !inline {
				if i+1 == len(args) {
					return grantArgs{}, usagef("%s takes a value", name)
				}
				i++
				value = args[i]
			}
			if set[name] {
				return grantArgs{}, usagef("brig broker grant takes %s once", name)
			}
			set[name] = true
			*dst = value
		case strings.HasPrefix(arg, "-") && arg != "-":
			// Not even its name is repeated: whatever was written here may
			// be the credential.
			return grantArgs{}, usagef("brig broker grant takes --route, --mcp, --id and --expires-in, and no "+
				"other flag. %s: pipe it in", valueOnStdin)
		case a.id != "":
			return grantArgs{}, usagef("brig broker grant takes one sandbox and no other argument. %s: "+
				"pipe it in", valueOnStdin)
		default:
			a.id = arg
		}
	}
	if a.id == "" {
		return grantArgs{}, usagef("brig broker grant takes a sandbox, as brig ls names it")
	}
	if strings.ContainsAny(a.id, "@/ ") {
		return grantArgs{}, errors.New("name the sandbox as the SANDBOX column of brig ls does, such as " +
			"brig-claude-code, not the ref")
	}
	switch {
	case a.route == "" && a.mcp == "":
		return grantArgs{}, usagef("brig broker grant takes --route NAME or --mcp SERVER: what the credential is for")
	case a.route != "" && a.mcp != "":
		return grantArgs{}, usagef("brig broker grant takes --route or --mcp, not both: a grant is for one target")
	case a.grantID == "":
		return grantArgs{}, usagef("brig broker grant takes --id GRANT-ID, the name brig broker ungrant revokes it by")
	case expires == "":
		return grantArgs{}, usagef("brig broker grant takes --expires-in DURATION, such as 1h, at most %s",
			injector.GrantMaxTTL)
	}
	// No refusal below repeats what a flag was given: a credential put in
	// the wrong flag must not come back in an error, which lands in a log.
	for flag, name := range map[string]string{"--route": a.route, "--mcp": a.mcp} {
		if name != "" && v1alpha1.CheckRouteName(name) != nil {
			return grantArgs{}, usagef("%s takes the name of a route or an mcp server as the policy writes it: "+
				"lowercase letters, digits and dashes, starting with a letter", flag)
		}
	}
	if err := injector.ValidGrantID(a.grantID); err != nil {
		return grantArgs{}, usagef("--id: %v", err)
	}
	d, err := time.ParseDuration(expires)
	if err != nil {
		return grantArgs{}, usagef("--expires-in takes a duration such as 30m or 1h")
	}
	if d <= 0 || d > injector.GrantMaxTTL {
		return grantArgs{}, usagef("--expires-in takes a duration of more than 0 and at most %s", injector.GrantMaxTTL)
	}
	a.expiresIn = d
	return a, nil
}

// readGrantValue reads the credential of a grant from standard input, and
// strips one trailing line ending, as brig secret create does: echo adds
// one, and the broker refuses a value with a line break.
func readGrantValue() ([]byte, error) {
	// A prompt here would look like a hang, and typing the credential would
	// leave it in the terminal's scrollback.
	if wrap.IsTerminal(os.Stdin) {
		return nil, errors.New("no credential on standard input. Pipe it in:\n" +
			"  printf %s \"$TOKEN\" | brig broker grant <sandbox> --route <name> --id <grant-id> --expires-in 1h")
	}
	// Three bytes past the bound: two for the line ending that is stripped,
	// and one that shows a value over the bound.
	value, err := io.ReadAll(io.LimitReader(os.Stdin, injector.GrantMaxValue+3))
	if err != nil {
		return nil, fmt.Errorf("cannot read the credential from standard input: %w", err)
	}
	if v, ok := bytes.CutSuffix(value, []byte("\n")); ok {
		value = bytes.TrimSuffix(v, []byte("\r"))
	}
	switch {
	case len(value) == 0:
		return nil, errors.New("no credential on standard input: it is empty. " + valueOnStdin)
	case len(value) > injector.GrantMaxValue:
		return nil, fmt.Errorf("the credential on standard input is more than %d bytes, the most a grant holds",
			injector.GrantMaxValue)
	// The value goes to the broker as a JSON string, and JSON holds only
	// valid UTF-8: the encoder would put U+FFFD in place of every other
	// byte, and the upstream would then get a credential nobody piped in.
	case !utf8.Valid(value):
		return nil, errors.New("the credential on standard input is not valid UTF-8, and a grant cannot " +
			"carry it unchanged. Nothing was granted")
	}
	return value, nil
}

// grantCmd places the credential on standard input with the broker, for one
// route or one MCP server of a sandbox. It prints the grant and never the
// credential.
func grantCmd(out io.Writer, args []string) error {
	a, err := grantOperand(args)
	if err != nil {
		return err
	}
	value, err := readGrantValue()
	if err != nil {
		return err
	}
	defer clear(value)
	target := "route " + a.route
	if a.mcp != "" {
		target = "mcp server " + a.mcp
	}
	got, err := brokerGrant(a, injector.GrantRequest{GrantID: a.grantID, Value: string(value),
		ExpiresAt: time.Now().Add(a.expiresIn)})
	if errors.Is(err, injector.ErrNotRunning) {
		return fmt.Errorf("the credential broker is not running, so sandbox %s is not registered with it and "+
			"nothing was granted. Run the sandbox first: the broker starts with the first one that has a "+
			"route or an MCP server", a.id)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s: grant %s is %s for %s until %s. The broker holds it in memory alone; "+
		"revoke it with `brig broker ungrant %s %s`\n", a.id, got.GrantID, got.State, target,
		got.ExpiresAt.Local().Format(time.RFC3339), a.id, got.GrantID)
	return err
}

// ungrantCmd revokes one grant of a sandbox.
func ungrantCmd(out io.Writer, args []string) error {
	var operands []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return usagef("brig broker ungrant does not take %s", arg)
		}
		operands = append(operands, arg)
	}
	if len(operands) != 2 {
		return usagef("brig broker ungrant takes a sandbox, as brig ls names it, and a grant id")
	}
	id, grantID := operands[0], operands[1]
	if strings.ContainsAny(id, "@/ ") {
		return errors.New("name the sandbox as the SANDBOX column of brig ls does, such as " +
			"brig-claude-code, not the ref")
	}
	if err := injector.ValidGrantID(grantID); err != nil {
		return usagef("%v", err)
	}
	got, err := brokerUngrant(id, grantID)
	if errors.Is(err, injector.ErrNotRunning) {
		// A broker that is not running holds no grant, so there is none to
		// revoke, and saying so is true.
		_, err = fmt.Fprintf(out, "%s: the credential broker is not running, so it holds no grant\n", id)
		return err
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s: grant %s is %s. The requests that used it have ended, and the upstream "+
		"connections opened for it are closed\n", id, grantID, got.State)
	return err
}

// brokerArgs is what a revoke or reinstate was given.
type brokerArgs struct {
	id     string
	reason string
	force  bool
}

// brokerOperand reads the sandbox of a revoke or reinstate, and the reason
// and --force a revoke may carry.
func brokerOperand(sub string, args []string, revoke bool) (brokerArgs, error) {
	var a brokerArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case revoke && arg == "--reason":
			if i+1 == len(args) {
				return brokerArgs{}, usagef("--reason takes a value")
			}
			i++
			a.reason = args[i]
		case revoke && strings.HasPrefix(arg, "--reason="):
			a.reason = strings.TrimPrefix(arg, "--reason=")
		case revoke && arg == "--force":
			a.force = true
		case strings.HasPrefix(arg, "-"):
			return brokerArgs{}, usagef("brig broker %s does not take %s", sub, arg)
		case a.id != "":
			return brokerArgs{}, usagef("brig broker %s takes one sandbox", sub)
		default:
			a.id = arg
		}
	}
	if a.id == "" {
		return brokerArgs{}, usagef("brig broker %s takes a sandbox, as brig ls names it", sub)
	}
	if strings.ContainsAny(a.id, "@/ ") {
		return brokerArgs{}, errors.New("name the sandbox as the SANDBOX column of brig ls does, such as " +
			"brig-claude-code, not the ref")
	}
	return a, nil
}
