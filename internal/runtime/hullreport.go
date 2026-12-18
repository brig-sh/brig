package runtime

import (
	"context"
	"encoding/json"
	"os/exec"
	"sync"
	"time"
)

// gatewayReport is what a hull says its network gateway can do, as `hull
// version --json` prints it under capabilities.gateway. hull only ever adds
// keys there, so a key this build of hull does not print reads as false.
type gatewayReport struct {
	EgressDefault   bool `json:"egressDefault"`
	Divert          bool `json:"divert"`
	DivertLinkLocal bool `json:"divertLinkLocal"`
}

// runReport is what a hull says its run takes, as `hull version --json`
// prints it under capabilities.run. A key this hull does not print reads as
// false.
type runReport struct {
	Hostname bool `json:"hostname"`
	// Isolation is run.isolation: `hull run` takes --isolation, and so can
	// run a sandbox as a host process (hull docs/cli.md). A hull that does
	// not print it cannot, and a process run is refused naming its version.
	Isolation bool `json:"isolation"`
	// ProcessShares is run.processShares: hull on Linux takes --shared-dir
	// for a process sandbox, which it runs as a uid that is not root, the
	// invoking user's unless --user says another. A hull that does not print
	// it refuses the share, and brig, which mounts the workspace into every
	// process sandbox on Linux, refuses the run naming the key.
	ProcessShares bool `json:"processShares"`
	// ProcessInit is run.processInit: hull runs a process sandbox under an
	// init of its own, which reaps and forwards signals (hull's
	// docs/process-isolation.md, The init).
	ProcessInit bool `json:"processInit"`
	// ProcessIdle is run.processIdle: hull's run takes --idle, the init's
	// mode that runs no command and ignores the image's ENTRYPOINT and CMD.
	ProcessIdle bool `json:"processIdle"`
	// ProcessIdleExecHost is run.processIdleExecHost: --idle takes
	// --exec-host, so hull binds the host binary and pins its sha256 at the
	// boot, checks it at every exec, and runs nothing. hull prints it true
	// exactly when it prints processIdle.
	ProcessIdleExecHost bool `json:"processIdleExecHost"`
	// ProcessUserns is run.processUserns: hull on Linux runs a process
	// sandbox in a user namespace when the host maps one.
	ProcessUserns bool `json:"processUserns"`
	// ProcessProxy is run.processProxy: hull on macOS joins a process
	// sandbox to a gateway with --gateway-sock, as a proxy member whose only
	// way out is the gateway's HTTP proxy.
	ProcessProxy bool `json:"processProxy"`
}

// hullReport is capabilities as a hull printed it. A section is nil when the
// hull printed none, which is every hull older than that section.
type hullReport struct {
	Gateway *gatewayReport `json:"gateway"`
	Run     *runReport     `json:"run"`
}

// hullReports holds what each hull binary answered: a *hullReport, empty for
// a hull that answered with no capabilities. An answer brig could not read is
// not kept, so the next question asks again.
var hullReports sync.Map

// gatewayReportOf returns the report of the hull at bin, and false when that
// hull has none.
//
// The report is a read-only question. Without it brig learns the same things
// from the gateway's help text, and for a link-local divert by starting the
// gateway with a flag it will refuse. A plan asks these before anything is
// approved, so the question that starts nothing is asked first.
//
// An answer brig could not read is asked for again by the next question, so
// a run that asks all three of a hull whose command fails runs it three
// times before the probes.
//
// False sends the caller to those probes, which is how every hull older than
// the report is still answered for. That covers a hull whose `version --json`
// fails, prints something that is not the document, or prints the document
// without capabilities.gateway: hull printed that document, with no
// capabilities, before it had a report. Only a gateway object that is there
// is believed, and then a key it lacks is a thing the gateway cannot do.
//
// It waits as long as a probe does, for the same reason: the first run of a
// new binary on macOS can wait on the system's security scan.
func gatewayReportOf(bin string) (*gatewayReport, bool) {
	return gatewayReportWithin(bin, gatewayProbeTimeout)
}

// gatewayReportWithin is gatewayReportOf with the wait the caller can
// afford. An answer that did not come in time is no report, and is not kept.
func gatewayReportWithin(bin string, wait time.Duration) (*gatewayReport, bool) {
	r, ok := hullReportWithin(bin, wait)
	if !ok || r.Gateway == nil {
		return nil, false
	}
	return r.Gateway, true
}

// runReportTimeout bounds the wait for the run report. Every run on hull asks
// it, most of them asking no gateway question, so it is the short wait of a
// version question and not a probe's. An answer that is late is not kept: the
// run boots without a host name and the next run asks again.
var runReportTimeout = versionTimeout

// runReportOf returns what the hull at bin says its run takes, and false when
// that hull has no such report. Every hull older than capabilities.run has
// none, and a caller passes it none of the flags the report would name.
func runReportOf(bin string) (*runReport, bool) {
	r, ok := hullReportWithin(bin, runReportTimeout)
	if !ok || r.Run == nil {
		return nil, false
	}
	return r.Run, true
}

// hullReportWithin asks the hull at bin for its capabilities once, and keeps
// the answer. False is a hull brig could not read an answer from in time.
func hullReportWithin(bin string, wait time.Duration) (*hullReport, bool) {
	if v, ok := hullReports.Load(bin); ok {
		return v.(*hullReport), true
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "version", "--json")
	// Plumbing: hull sends no event of its own for a question brig asks. A
	// hull older than the report counts `version` like any other command
	// unless it is told not to.
	cmd.Env = mergeEnv(telemetryEnv(false))
	// See agentCallWaitDelay: without it a child the runtime left behind
	// holds the pipe open past the kill.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	var doc struct {
		Version      string      `json:"version"`
		Capabilities *hullReport `json:"capabilities"`
	}
	// version is in every document hull has printed, so output without it
	// is not hull's answer, and is not kept as one.
	if err := json.Unmarshal(out, &doc); err != nil || doc.Version == "" {
		return nil, false
	}
	r := doc.Capabilities
	if r == nil {
		r = &hullReport{}
	}
	hullReports.Store(bin, r)
	return r, true
}

// How brig learns what a runtime's gateway can do, as GatewayAnswers
// returns it.
const (
	// GatewayByReport is a hull that says so in `version --json`.
	GatewayByReport = "report"
	// GatewayByProbe is a hull with no report, whose gateway brig probes.
	GatewayByProbe = "probe"
)

// GatewayAnswers says how brig learns what rt's gateway can do, for `brig
// doctor` to show. It is empty for a runtime brig starts no gateway for:
// anything but hull, and hull on Linux.
func GatewayAnswers(rt Runtime) string {
	h, ok := rt.(*hull)
	if !ok || h.linux {
		return ""
	}
	// With the bound Version gives the same binary, not a probe's: doctor is
	// what you run when something is already wrong, and a hull that has
	// wedged must not hold its row for half a minute.
	if _, ok := gatewayReportWithin(h.bin, versionTimeout); ok {
		return GatewayByReport
	}
	return GatewayByProbe
}
