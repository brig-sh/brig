// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package hostcmd is brig host, the commands Brig Enterprise adds to show what
// this host holds for a NOFire AI deployment: brig host status, which never
// prints the host key, brig host env, which prints it only to a pipe or a
// file, brig host enroll, which enrolls a managed host with a one-time
// token, brig host serve, which runs a managed host's agent, and brig host
// leave, which deletes a managed host's record.
package hostcmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/wrap"
)

// EnvName is the variable a reporting agent reads the host key from.
const EnvName = "CONTROL_ROOM_BRIG_AGENT_KEY"

// The seams the tests replace.
var (
	// openStore opens the keychain service that holds host records.
	openStore = hostlease.OpenStore
	// stdoutIsTerminal reports whether brig's own stdout is a terminal.
	stdoutIsTerminal = func() bool { return wrap.IsTerminal(os.Stdout) }
	// getenv reads BRIG_NOFIRE_URL and, for brig host enroll, the trust-store
	// variables.
	getenv = os.Getenv
	// openLeases opens the store of leases in brig's state directory.
	openLeases = hostlease.DefaultLeaseStore
	// now is the clock.
	now = time.Now
)

// Commands is brig host, for cli.Options. Telemetry counts it like any
// command a person types.
func Commands() []cli.Command {
	return []cli.Command{{
		Verb: "host",
		Synopsis: `  brig host status [URL] [--json]                show what this host holds for
                                                 a NOFire AI deployment
  brig host env [URL]                            write the host key to a pipe
                                                 or a file, for a reporting agent
  brig host verify [URL] [--checkpoint FILE] [--json]
                                                 check the kept batch receipts
                                                 against the pinned key
  brig host introspection status|enable|disable [URL]
                                                 install the introspection
                                                 bundle the deployment grants
  brig host enroll URL --token-file PATH [--trust-env]
      [--require-tpm | --software-key]           enroll a server as a managed
                                                 host with a one-time token
  brig host serve URL                            run a managed host's agent in
                                                 the foreground, for systemd
  brig host leave [URL] [--unreadable]           delete a managed host's record
                                                 from this host
`,
		Usage:    hostUsage,
		Complete: completeHost,
		Run:      hostCmd,
	}}
}

const hostUsage = `brig host -- the host record of a NOFire AI deployment

usage:
  brig host status [URL] [--json]
  brig host env [URL]
  brig host verify [URL] [--checkpoint FILE] [--json]
  brig host introspection status [URL] [--json]
  brig host introspection enable [URL]
  brig host introspection disable [URL]
  brig host enroll URL --token-file PATH [--trust-env]
                   [--require-tpm | --software-key]
  brig host serve URL
  brig host leave [URL] [--unreadable]

brig login enrolls this host with a deployment and keeps a host record in your
keychain. The deployment is URL, else BRIG_NOFIRE_URL, else
https://my.nofire.ai.

brig host status prints what the record holds: the deployment, the host name,
the connector id, the teams as of the last brig login, whether the host key
can only report, when the host enrolled, the signing key id with its algorithm
and the reporting key id with its custody, whether the reporting agent runs,
when it last reported and why it stopped, your answer to containment at login, the last containment command
(its op, sandbox, issuer, time and outcome), then the stored lease: its state (current, expired or none), expiry,
policy scope and policy revision, or none for a policy that binds nothing,
such as one of routes only. For a managed host it says where the host's
own key is, and for a key in the TPM whether the TPM still holds it: it opens
the TPM for that record only, and waits at most 10 seconds on it, so a TPM
that does not answer leaves the rest printed. It shows a lease only after it
verifies it with the pinned key, and asks no server. It never prints the host key, the
public key or the reporting key.
With --json it prints one JSON object with the same fields. With no record it
says that this host is not enrolled, and exits 0.

brig host env prints one line, CONTROL_ROOM_BRIG_AGENT_KEY=<host key>, for a
reporting agent to read. It prints the line only when its output goes to a pipe
or a file, such as:

  brig host env > "$TMPDIR/agent.env"

On a terminal it prints no key, says so, and exits 1. With no record it exits 1.

brig host verify reads the kept journal of batch receipts and reports, without
asking the deployment: how many batches have a receipt that verifies with the
pinned key, how many have none, how many have one that fails and why, whether
the line chain is intact, and the batch sequence range. With --checkpoint FILE,
a {"statement","signature"} checkpoint the deployment published, it verifies the
checkpoint with the pinned key, checks its account against the receipts', and
says which receipts the checkpoint covers. It exits 0 when everything present
verifies, 1 when anything fails verification or the chain is broken, and 2 on a
usage error. With --json it prints one apiVersion, kind and data object.

brig host introspection enable makes this host an introspection host when
the deployment grants it and you accepted introspection at brig login. It
fetches the deployment's signed description of the bundle, verifies it with the
pinned key, downloads the bundle and its installer, checks their digests and
the publisher's cosign signature, backs up the tree it replaces, installs the
bundle and points the warden's reporting at the deployment. brig host
introspection disable turns that reporting off and leaves the bundle installed.
brig host introspection status shows your answer, whether the lease grants it,
and what is installed, and asks no server.

brig host enroll enrolls a server, which has no person signed in, as a managed
host of the deployment URL. An administrator mints a one-time token in the
Control Room. Put it in a file you own and only you can read (no group or other
bits, not a symlink) and pass --token-file PATH, or pipe it to --token-file -.
No argument takes the token itself: an argument that holds crenr_, the token's
prefix, anywhere is refused unprinted, so the file's name must not hold it
either. A managed host's enrollment accepts containment: once enrolled, the
Control Room may stop sandboxes on this host, remove them, which deletes each
sandbox and the guest home Brig made for it, and revoke their credentials. It
may also create a sandbox on it, which boots under the deployment's sandbox
policy, with the credentials its profile names, from the secret store of the
user the agent runs as and from the environment of its service. The Control Room
picks the profile, so it chooses which of those credentials reach a sandbox it
creates. It may also run a command in a sandbox it created, with the
environment values the command carries. The command prints the host, the
connector, the team, the environment, the pinned signing key id, and where the
host's own key is and its custody, never the token or a key.
On Linux it makes the ECDSA half of the host's own key in the TPM, through
/dev/tpmrm0, so a copy of the record, a backup or a disk image cannot sign as
the host on another machine; the ML-DSA half stays in the record. On the
running host, root can still ask the TPM to sign, and so can any user who can
open /dev/tpmrm0 and has a copy of the record. With no TPM it can use (no
device, no read and write access to /dev/tpmrm0, which usually takes the tss
group, no ECC P-384, or an owner hierarchy with a password or disabled) it
makes the key in software and says so and why. --require-tpm refuses instead.
A TPM that is there but fails refuses the enrollment; --software-key makes the
key in software and never opens the TPM. Every refusal of the TPM comes before
the request, so the token is not spent. On macOS the key is in software.
With SSL_CERT_FILE or SSL_CERT_DIR set it refuses, as there is nobody to confirm
the trust store, unless --trust-env accepts it and keeps it in the record. The
record is kept only in brig's secret store. By default that is the operating
system's keyring: the login keychain on macOS, or on Linux a Secret Service
keyring (gnome-keyring or KWallet) on the D-Bus session bus, which a headless
server often lacks. BRIG_SECRET_STORE can choose another store. Without one it
refuses, says what is missing, and sends nothing.
It does not replace a record brig login made, and brig login does not replace
one it made. brig host leave deletes it. brig host serve runs its agent; no
run uses its record, and brig host status shows it marked managed.

brig host serve runs the agent of a host brig host enroll enrolled, in the
foreground, for systemd to run. It asks the deployment for a managed lease with
the host key, renews it at half its lifetime, sends a heartbeat every 30
seconds and reports the host's sandboxes; it never exits for being idle. Its
snapshot lists no sandboxes yet: they show up once runs on the host use the
managed record. While it holds no unexpired lease it runs nothing new and asks
again, on a back-off of 30 seconds that doubles up to 10 minutes. It takes the
lock brig host report takes, so a second agent for the deployment exits 1. On
SIGTERM or SIGINT it exits 0 and leaves the sandboxes running. It exits 78 when
a restart cannot help: the deployment revoked the host (it then marks the
record revoked), refused it, or no longer leases it as a managed host, or the
record is missing, damaged or brig login's, which brig host report serves, a
stop marker stands, the runtime is not hull, or the
command line has no URL, more than one, a URL that is not valid, an unknown
flag or an argument that holds crenr_. It exits 1 on any other failure, for
systemd to restart it.

brig host leave deletes a managed host's record, after it stops the reporting
agent and deletes the stored leases. It sends nothing to the deployment, which
accepts the host key until an administrator revokes the host in the Control
Room; the command prints the host name and the connector id to revoke, never a
key. Running sandboxes are left running. It asks nothing, and waits at most
30 seconds for each keyring call. If the record cannot be deleted it exits 1,
and running it again finishes the job. With no record it says that the host is
not enrolled, removes leftover leases and stop marker, and exits 0, or 1 when
the leases cannot be deleted. It refuses
a record brig login made, which brig logout removes, and the revocation marker
brig login leaves. It refuses a record it cannot read, which may be either
kind, and names its keychain account. --unreadable deletes such a record and
nothing else: if it was a laptop's, that throws away the policy its runs
obeyed and the signing key it pinned. Given for a record that can be read,
--unreadable is refused. A store that does not answer, such as a remote store
that is down, is not a record it cannot read: leave changes nothing then, with
or without --unreadable.

brig help lists every command, every flag and every setting.
`

// keyWait bounds how long status waits on the TPM to say whether it still
// holds the host's key, so a TPM that does not answer holds back nothing
// else status prints.
var keyWait = 10 * time.Second

// tpmKeyState opens the record's key in the TPM, within keyWait. gone says
// the TPM no longer makes it; unchecked says why status could not tell.
func tpmKeyState(rec hostlease.HostRecord) (gone bool, unchecked string) {
	tpm := hostTPM
	done := make(chan error, 1)
	go func() {
		_, err := rec.Signer(tpm)
		done <- err
	}()
	timer := time.NewTimer(keyWait)
	defer timer.Stop()
	select {
	case err := <-done:
		switch {
		case err == nil:
			return false, ""
		case errors.Is(err, hostlease.ErrKeyGone):
			return true, ""
		default:
			return false, clean(err.Error())
		}
	case <-timer.C:
		return false, fmt.Sprintf("the TPM did not answer within %s", keyWait)
	}
}

func completeHost(rest []string, cur string) []string {
	switch {
	case len(rest) == 0 && !strings.HasPrefix(cur, "-"):
		return []string{"status", "env", "verify", "introspection", "enroll", "serve", "leave"}
	case len(rest) == 1 && rest[0] == "introspection" && !strings.HasPrefix(cur, "-"):
		return []string{"status", "enable", "disable"}
	case len(rest) == 1 && rest[0] == "status" && strings.HasPrefix(cur, "-"):
		return []string{"--json"}
	case len(rest) == 1 && rest[0] == "verify" && strings.HasPrefix(cur, "-"):
		return []string{"--checkpoint", "--json"}
	case len(rest) >= 1 && rest[0] == "enroll" && strings.HasPrefix(cur, "-"):
		return []string{"--token-file", "--trust-env", "--require-tpm", "--software-key"}
	case len(rest) >= 1 && rest[0] == "leave" && strings.HasPrefix(cur, "-"):
		return []string{"--unreadable"}
	}
	return nil
}

func hostCmd(out io.Writer, args []string) error {
	// Before anything can quote an argument: brig host --token-file=TOKEN
	// enroll is an unknown command, and that error names it.
	if tokenOnCommandLine(args) {
		if args[0] == "serve" {
			// As serveCmd does for a command line it cannot use: the unit
			// holds that line, so a restart would only be refused again.
			return noRestart(errTokenOnCommandLine())
		}
		return errTokenOnCommandLine()
	}
	if len(args) == 0 {
		return errors.New("usage: brig host status|env|verify|introspection|leave [URL], brig host enroll URL --token-file PATH, or brig host serve URL; brig host --help says more")
	}
	switch args[0] {
	case "-h", "--help", "help":
		_, err := io.WriteString(out, hostUsage)
		return err
	case "status":
		return statusCmd(out, args[1:])
	case "env":
		return envCmd(out, args[1:])
	case "verify":
		return verifyCmd(out, args[1:])
	case "introspection":
		return introspectionCmd(out, args[1:])
	case "enroll":
		return enrollCmd(out, args[1:])
	case "serve":
		return serveCmd(out, args[1:])
	case "leave":
		return leaveCmd(out, args[1:])
	case "report":
		// Hidden: a run starts the reporting agent, a person has no reason to.
		// It is not in the usage or the completion, and it never fails.
		return hostagent.Run(out, args[1:])
	case hostagent.ExecSupervisorCommand:
		// Hidden too: the agent of a managed host starts one for each exec.
		return hostagent.SuperviseExec(args[1:])
	case hostagent.TerminalSupervisorCommand:
		// Hidden for the same reason.
		return hostagent.SuperviseTerminal(args[1:])
	}
	return fmt.Errorf("brig host has no %q command; it has status, env, verify, introspection, enroll, serve and leave", clean(args[0]))
}

// clean makes a word safe to put in a message: control characters go.
func clean(s string) string { return nofireauth.CleanLine(s) }

// parse reads the one optional deployment argument and the flags flags
// declares on the set, which may come before or after the URL, as with brig
// login. Every subcommand reads its arguments here, so a bad flag or a second
// URL is the same usage error, exit 2, whichever subcommand it went to, except
// serve, which exits 78: systemd runs it, and a restart would read the same
// command line again.
func parse(name string, args []string, flags func(*flag.FlagSet)) (arg string, help bool, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if flags != nil {
		flags(fs)
	}
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return "", true, nil
			}
			return "", false, cli.Usagef("brig host %s: %s", name, clean(err.Error()))
		}
		if fs.NArg() == 0 {
			break
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(rest) > 1 {
		return "", false, cli.Usagef("brig host %s takes at most one deployment URL", name)
	}
	if len(rest) == 1 {
		arg = rest[0]
	}
	return arg, false, nil
}

// load resolves the deployment and reads its record. found is false when this
// host holds none.
func load(arg string) (d nofireauth.Deployment, rec hostlease.HostRecord, found bool, err error) {
	d, _, err = nofireauth.ResolveDeployment(arg, getenv(nofireauth.EnvURL))
	if err != nil {
		return d, rec, false, errors.New(clean(err.Error()))
	}
	store, err := openStore()
	if err != nil {
		return d, rec, false, fmt.Errorf("brig host needs a keychain to read the host record: %s", clean(err.Error()))
	}
	rec, err = store.Load(d.String())
	switch {
	case errors.Is(err, hostlease.ErrNotFound):
		return d, rec, false, nil
	case err != nil:
		return d, rec, false, fmt.Errorf("cannot read the host record for %s: %s", d, clean(err.Error()))
	}
	return d, rec, true, nil
}

// laptopOnly refuses a managed host's record for a verb that serves a
// laptop's. Only status and serve read a managed host's record.
func laptopOnly(d nofireauth.Deployment, rec hostlease.HostRecord, verb string) error {
	if !rec.Managed {
		return nil
	}
	return fmt.Errorf("the host record for %s is a managed host's, so brig %s does not use it. brig host status %s shows it", d, verb, d)
}

// LeaseFields are the parts of status that come from a lease.
type LeaseFields struct {
	State          string `json:"state"`
	Expiry         string `json:"expiry"`
	PolicyScope    string `json:"policy_scope"`
	PolicyRevision string `json:"policy_revision"`
}

const none = "none"

// leaseFields is the stored lease of the record's deployment, verified with the
// key the record pinned. A lease that is missing or does not verify reads as
// none: status never shows what a run would not trust. It reads no network.
func leaseFields(rec hostlease.HostRecord) LeaseFields {
	var ls *hostlease.LeaseStore
	if s, err := openLeases(); err == nil {
		ls = s
	}
	st := hostlease.StatusOf(rec, ls, now())
	f := LeaseFields{State: st.State, Expiry: none, PolicyScope: none, PolicyRevision: none}
	if !st.ExpiresAt.IsZero() {
		f.Expiry = st.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if st.Scope != "" {
		f.PolicyScope, f.PolicyRevision = clean(st.Scope), strconv.FormatInt(st.Revision, 10)
	}
	return f
}

// statusDTO is the shape of brig host status --json, under data. It has no
// field for the host key or the public key.
type statusDTO struct {
	Enrolled    bool   `json:"enrolled"`
	Deployment  string `json:"deployment"`
	Host        string `json:"host,omitempty"`
	ConnectorID string `json:"connector_id,omitempty"`
	Team        string `json:"team,omitempty"`
	// Teams is every team of the host as of the last brig login. Team stays
	// for a reader written before the list.
	Teams        []string `json:"teams,omitempty"`
	ReportOnly   *bool    `json:"report_only,omitempty"`
	EnrolledAt   string   `json:"enrolled_at,omitempty"`
	SigningKeyID string   `json:"signing_key_id,omitempty"`
	// SigningAlgorithm is the algorithm of the pinned key. A record written
	// before Brig pinned it shows ed25519, so the person sees why its leases
	// are refused.
	SigningAlgorithm string `json:"signing_algorithm,omitempty"`
	// ReportingKeyID and ReportingCustody are the host's own signing key, the one
	// it signs its report batches with. They are empty for a record from a build
	// before the key was added, which reports nothing until the next brig login.
	// The private half is never shown.
	ReportingKeyID   string `json:"reporting_key_id,omitempty"`
	ReportingCustody string `json:"reporting_custody,omitempty"`
	RevokedAt        string `json:"revoked_at,omitempty"`
	// AgentRunning, AgentLastReport and AgentStopped describe the reporting
	// agent: whether one runs now, when it last wrote its report state, and why
	// it stopped if a refusal stands.
	AgentRunning    *bool  `json:"agent_running,omitempty"`
	AgentLastReport string `json:"agent_last_report,omitempty"`
	AgentStopped    string `json:"agent_stopped,omitempty"`
	// Contain is the answer given at login to containment: accepted, declined,
	// or empty when the deployment granted none to ask about.
	Contain string `json:"contain,omitempty"`
	// Managed and Environment are set for a host brig host enroll enrolled.
	// Such a record has no report_only.
	Managed     bool   `json:"managed,omitempty"`
	Environment string `json:"environment,omitempty"`
	// KeyLocation is where a managed host's own key is: tpm or software.
	// KeyGone says the TPM no longer holds it, and KeyUnchecked why status
	// could not tell.
	KeyLocation  string `json:"key_location,omitempty"`
	KeyGone      bool   `json:"key_gone,omitempty"`
	KeyUnchecked string `json:"key_unchecked,omitempty"`
	// LastCommand is the last containment command the agent took or refused.
	// LastCommandUnread is why status could not tell: the command journal could
	// not be read. The agent decides no kill or credential revoke then.
	LastCommand       *CommandFields `json:"last_command,omitempty"`
	LastCommandUnread string         `json:"last_command_unread,omitempty"`
	Lease             *LeaseFields   `json:"lease,omitempty"`
}

// CommandFields is one line of the command journal as status shows it. Of a
// refused command, Op, Sandbox and IssuedBy are what its statement claimed,
// which no valid signature may back.
type CommandFields struct {
	Op       string `json:"op"`
	Sandbox  string `json:"sandbox"`
	IssuedBy string `json:"issued_by"`
	Time     string `json:"time"`
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason,omitempty"`
}

// lastCommand reads the last line of the command journal for deployment since
// the host enrolled, its text cleaned: a refused command's fields are whatever
// its sender wrote. The journal names a deployment by its URL, and after a
// logout and login the URL may serve another deployment, whose status must not
// show the commands of the one before. unread is why the journal could not be
// read, cleaned too, or empty. There is no last command then, rather than one
// that a line past the failure may have followed.
func lastCommand(deployment string, enrolledAt time.Time) (last *CommandFields, unread string) {
	ls, err := openLeases()
	if err != nil {
		return nil, ""
	}
	e, ok, err := hostagent.LastCommand(filepath.Dir(ls.Dir()), deployment, enrolledAt)
	if err != nil {
		return nil, clean(err.Error())
	}
	if !ok {
		return nil, ""
	}
	return &CommandFields{
		Op: clean(e.Op), Sandbox: clean(e.Sandbox), IssuedBy: clean(e.IssuedBy),
		Time: e.Time.UTC().Format(time.RFC3339), Outcome: clean(e.Outcome), Reason: clean(e.Reason),
	}, ""
}

// agentFields reads the reporting agent's state for a deployment: whether an
// agent holds the lock, when it last wrote its report state, and the reason a
// stop marker stands. It reads the files under the host directory and no
// network.
func agentFields(deployment string) (running bool, lastReport, stopped string) {
	ls, err := openLeases()
	if err != nil {
		return false, "", ""
	}
	stateDir := filepath.Dir(ls.Dir())
	running = hostlease.LockHeld(stateDir, deployment)
	if fi, err := os.Stat(hostlease.ReportFilesFor(stateDir, deployment).State); err == nil {
		lastReport = fi.ModTime().UTC().Format(time.RFC3339)
	}
	if reason, ok := hostlease.ReadStopMarker(stateDir, deployment); ok {
		stopped = reason
	}
	return running, lastReport, stopped
}

type statusDocument struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Data       statusDTO `json:"data"`
}

func statusCmd(out io.Writer, args []string) error {
	var asJSON bool
	arg, help, err := parse("status", args, func(fs *flag.FlagSet) { fs.BoolVar(&asJSON, "json", false, "") })
	if err != nil {
		return err
	}
	if help {
		_, err := io.WriteString(out, hostUsage)
		return err
	}
	d, rec, found, err := load(arg)
	if err != nil {
		return err
	}
	dto := statusDTO{Deployment: d.String()}
	var lf LeaseFields
	if found {
		lf = leaseFields(rec)
		ro := rec.ReportOnly
		revokedAt, enrolledAt, algorithm := "", "", ""
		if rec.SigningKeyID != "" || len(rec.SigningPublicKey) != 0 {
			algorithm = rec.Algorithm()
		}
		if !rec.EnrolledAt.IsZero() {
			enrolledAt = rec.EnrolledAt.UTC().Format(time.RFC3339)
		}
		if rec.Revoked {
			revokedAt = rec.RevokedAt.UTC().Format(time.RFC3339)
		}
		running, lastReport, stopped := agentFields(d.String())
		last, unread := lastCommand(d.String(), rec.EnrolledAt)
		ar := running
		dto = statusDTO{
			Enrolled: true, Deployment: d.String(), Host: rec.Host, ConnectorID: rec.ConnectorID,
			Team: rec.Team, Teams: rec.TeamList(), ReportOnly: &ro, EnrolledAt: enrolledAt,
			SigningKeyID: rec.SigningKeyID, SigningAlgorithm: algorithm,
			ReportingKeyID: rec.ReportingKeyID, ReportingCustody: rec.ReportingCustody,
			RevokedAt: revokedAt, AgentRunning: &ar, AgentLastReport: lastReport, AgentStopped: clean(stopped),
			Contain: rec.Contain, LastCommand: last, LastCommandUnread: unread,
			Lease: &lf,
		}
		if rec.Managed {
			dto.Managed, dto.Environment, dto.ReportOnly = true, clean(rec.Environment), nil
			switch {
			case rec.KeyInTPM():
				dto.KeyLocation = "tpm"
				dto.KeyGone, dto.KeyUnchecked = tpmKeyState(rec)
			case rec.ReportingKey != "":
				dto.KeyLocation = "software"
			}
		}
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(statusDocument{APIVersion: policy.APIVersion, Kind: "HostStatus", Data: dto})
	}
	if !found {
		fmt.Fprintf(out, "This host is not enrolled with %s. brig login enrolls it.\n", d)
		return nil
	}
	// A host is in every team of its owner, so status shows them all, as the
	// last brig login saw them. A managed host has no owner and one team.
	label, teams := "Teams", "none"
	if rec.Managed {
		label = "Team"
	}
	if list := rec.TeamList(); len(list) != 0 {
		cleaned := make([]string, len(list))
		for i, t := range list {
			cleaned[i] = clean(t)
		}
		teams = strings.Join(cleaned, ", ")
	}
	row := func(label, v string) { fmt.Fprintf(out, "%-17s %s\n", label+":", v) }
	row("Deployment", d.String())
	row("Host", clean(rec.Host))
	row("Connector", clean(rec.ConnectorID))
	row(label, teams)
	switch {
	case rec.Managed:
		row("Kind", "managed, enrolled with a one-time token; brig host serve serves it")
		row("Environment", orNone(clean(rec.Environment)))
	case rec.ReportOnly && rec.Contain == hostlease.ContainAccepted:
		// The agent takes a containment command only after the person
		// accepted it at login, so the key takes more than reports only then.
		row("Host key", "report-only; takes a signed kill or credential revoke")
	case rec.ReportOnly:
		row("Host key", "can report and nothing else")
	default:
		row("Host key", "not limited to reporting")
	}
	if dto.EnrolledAt != "" {
		row("Enrolled", dto.EnrolledAt)
	}
	signing := clean(rec.SigningKeyID)
	if dto.SigningAlgorithm != "" {
		signing += " (" + clean(dto.SigningAlgorithm) + ")"
	}
	row("Signing key", signing)
	if rec.ReportingKeyID == "" {
		// A record from a build before the reporting key, or one whose key was
		// not minted: the person sees why nothing reports, and that a login fixes it.
		row("Reporting key", "none; run brig login to mint one")
	} else {
		reporting := clean(rec.ReportingKeyID)
		if rec.ReportingCustody != "" {
			reporting += " (" + clean(rec.ReportingCustody) + ")"
		}
		row("Reporting key", reporting)
	}
	switch {
	case dto.KeyGone:
		row("Key location", "TPM, but "+hostlease.ErrKeyGone.Error())
	case dto.KeyUnchecked != "":
		row("Key location", keyLocation(rec)+"; not checked: "+dto.KeyUnchecked)
	case dto.KeyLocation != "":
		row("Key location", keyLocation(rec))
	}
	if rec.Revoked {
		row("Revoked", dto.RevokedAt)
	}
	if dto.AgentRunning != nil && *dto.AgentRunning {
		row("Agent", "running")
	} else {
		row("Agent", "not running")
	}
	if dto.AgentLastReport != "" {
		row("Last reported", dto.AgentLastReport)
	} else {
		row("Last reported", "never")
	}
	if dto.AgentStopped != "" {
		row("Agent stopped", dto.AgentStopped)
	}
	if dto.Contain != "" {
		row("Containment", clean(dto.Contain))
	}
	if c := dto.LastCommand; c != nil {
		outcome := c.Outcome
		if c.Reason != "" {
			outcome += " (" + c.Reason + ")"
		}
		row("Last command", fmt.Sprintf("%s %s by %s at %s: %s", c.Op, c.Sandbox, c.IssuedBy, c.Time, outcome))
	}
	if dto.LastCommandUnread != "" {
		row("Last command", "not known: the host command journal could not be read: "+dto.LastCommandUnread)
	}
	row("Lease state", lf.State)
	row("Lease expiry", lf.Expiry)
	row("Policy scope", lf.PolicyScope)
	row("Policy revision", lf.PolicyRevision)
	return nil
}

func envCmd(out io.Writer, args []string) error {
	arg, help, err := parse("env", args, nil)
	if err != nil {
		return err
	}
	if help {
		_, err := io.WriteString(out, hostUsage)
		return err
	}
	// The terminal check comes before the keychain is read, so a terminal
	// never has the key in this process.
	if stdoutIsTerminal() {
		return errors.New("brig host env writes the host key only to a pipe or a file, and this output is a terminal, so it printed no key. Write it to a file, for example: brig host env > \"$TMPDIR/agent.env\"")
	}
	d, rec, found, err := load(arg)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("this host is not enrolled with %s, so it has no host key. brig login enrolls it", d)
	}
	if err := laptopOnly(d, rec, "host env"); err != nil {
		return err
	}
	if !plainKey(rec.HostKey) {
		return fmt.Errorf("the host record for %s holds no usable host key. Run brig logout %s, then brig login %s", d, d, d)
	}
	_, err = fmt.Fprintf(out, "%s=%s\n", EnvName, rec.HostKey)
	return err
}

// plainKey reports whether k is one non-empty token with no space or control
// character, so the line brig host env prints is one line a reader parses as
// KEY=value.
func plainKey(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
