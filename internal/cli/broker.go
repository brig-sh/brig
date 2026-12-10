package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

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
const brokerUsage = `brig broker -- revoke a sandbox's broker access, or reinstate it

usage:
  brig broker revoke <sandbox> [--reason TEXT] [--force]
                                                 drop the sandbox's route
                                                 tokens and refuse every
                                                 registration of it
  brig broker reinstate <sandbox>                lift a revocation
  brig broker revoked                            list the revoked sandboxes

<sandbox> is the SANDBOX column of brig ls, such as brig-claude-code. revoke
refuses a name that is not a sandbox Brig has a record of, so a mistyped name
revokes nothing and says so. --force records the revocation of such a name
anyway, for a sandbox that is already removed or that another Brig state
directory holds.

A revocation holds until it is reinstated: brig stop, brig rm and a restart
of the broker keep it. While it holds, brig run and brig sh refuse the
sandbox when it has a route, so an agent in it gets no new token. A sandbox
that has no route is not affected.

docs/broker.md describes the revocation and the control call another tool
can send instead.
`

// brokerCmd revokes or reinstates a sandbox's broker access.
func brokerCmd(out io.Writer, args []string) error {
	if len(args) == 0 {
		return usagef("broker takes a subcommand: revoke, reinstate or revoked")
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
	return usagef("unknown broker subcommand %q (revoke, reinstate or revoked)", sub)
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
