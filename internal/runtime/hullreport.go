package runtime

import (
	"context"
	"encoding/json"
	"errors"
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
	// Cut is a gateway that takes --cut and serves /cut.
	Cut bool `json:"cut"`
}

// runReport is what a hull says its run takes, as `hull version --json`
// prints it under capabilities.run. A key this hull does not print reads as
// false.
type runReport struct {
	Hostname bool `json:"hostname"`
}

// execReport is what a hull says its exec does, as `hull version --json` prints
// it under capabilities.exec. A key this hull does not print reads as false.
type execReport struct {
	// TTYSignals is whether `hull exec -t` passes a SIGHUP and a SIGTERM to the
	// command, and then exits with the command's status.
	TTYSignals bool `json:"ttySignals"`
}

// budgetReport is which resource budgets a hull says a sandbox it boots
// has enforced, as `hull version --json` would print it under
// capabilities.budgets. No hull prints the section yet. A key this hull does
// not print reads as false, so a hull that adds the section one budget at a
// time is never read as enforcing one it did not name.
type budgetReport struct {
	Tasks       bool `json:"tasks"`
	Disk        bool `json:"disk"`
	StdoutBytes bool `json:"stdoutBytes"`
	WallTime    bool `json:"wallTime"`
}

// pauseReport is which instances a hull says `hull pause` and `hull resume`
// work on, as `hull version --json` prints it under capabilities.pause. A key
// this hull does not print reads as false.
type pauseReport struct {
	HVI bool `json:"hvi"`
}

// hullReport is capabilities as a hull printed it. A section is nil when the
// hull printed none, which is every hull older than that section.
type hullReport struct {
	Gateway *gatewayReport `json:"gateway"`
	Run     *runReport     `json:"run"`
	Budgets *budgetReport  `json:"budgets"`
	Exec    *execReport    `json:"exec"`
	Pause   *pauseReport   `json:"pause"`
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

// budgetReportOf returns which budgets the hull at bin says it enforces, and
// false when that hull has no such report. False is every hull today, and
// every hull whose `version --json` fails, does not answer in time or prints
// something that is not the document: none of those confirm a budget.
//
// It waits the short wait of the run report, not a probe's: `brig info` asks
// it on every call and `brig --verbose run` before each boot, and a late
// answer costs only the row, which then says no budget.
func budgetReportOf(bin string) (*budgetReport, bool) {
	r, ok := hullReportWithin(bin, runReportTimeout)
	if !ok || r.Budgets == nil {
		return nil, false
	}
	return r.Budgets, true
}

// ExecTTYSignals reports whether the hull at bin says that `hull exec -t` passes
// a SIGHUP and a SIGTERM to the command and exits with its status. A hull older
// than that key does not say so. An error is a report that could not be read,
// which says nothing of the hull.
//
// Like Version, it takes the path and asks each time. Its caller is the host
// agent, which outlives an upgrade of hull in place, where a kept answer would
// be that of the hull before.
func ExecTTYSignals(bin string) (bool, error) {
	r, ok := askHullReport(bin, runReportTimeout)
	if !ok {
		return false, errors.New("the capability report of hull could not be read")
	}
	return r.Exec != nil && r.Exec.TTYSignals, nil
}

// SupportsPause reports whether rt says it can pause and resume an hvi
// sandbox: a hull whose report holds capabilities.pause.hvi. Anything else is
// false, including a hull with no report and one that could not be asked, so
// that no caller counts on a pause that nothing confirmed.
func SupportsPause(rt Runtime) bool {
	h, ok := rt.(*hull)
	return ok && h.supportsPause()
}

// SupportsNetworkCut reports whether rt says its network gateway can cut a
// sandbox's network: a hull whose report holds capabilities.gateway.cut. It
// fails closed as SupportsPause does. The help text probes that answer other
// gateway questions for an older hull are not asked.
func SupportsNetworkCut(rt Runtime) bool {
	h, ok := rt.(*hull)
	return ok && h.supportsNetworkCut()
}

// supportsPause and supportsNetworkCut wait as long as the run report does.
// An answer that is late is not kept, so the next question asks again.
func (h *hull) supportsPause() bool {
	r, ok := hullReportWith(h.bin, runReportTimeout, reportsPause)
	return ok && reportsPause(r)
}

func (h *hull) supportsNetworkCut() bool {
	r, ok := hullReportWith(h.bin, runReportTimeout, reportsCut)
	return ok && reportsCut(r)
}

func reportsPause(r *hullReport) bool { return r.Pause != nil && r.Pause.HVI }

func reportsCut(r *hullReport) bool { return r.Gateway != nil && r.Gateway.Cut }

// hullReportWith is hullReportWithin for a caller that outlives an upgrade of
// hull in place, as the host agent does. A kept answer that lacks what has looks
// for may be that of the hull before, so hull is asked again. One that holds it
// is used: a hull that no longer does what it says fails the command it is
// given.
func hullReportWith(bin string, wait time.Duration, has func(*hullReport) bool) (*hullReport, bool) {
	if v, ok := hullReports.Load(bin); ok && has(v.(*hullReport)) {
		return v.(*hullReport), true
	}
	r, ok := askHullReport(bin, wait)
	if ok {
		hullReports.Store(bin, r)
	}
	return r, ok
}

// hullReportWithin asks the hull at bin for its capabilities once, and keeps
// the answer. False is a hull brig could not read an answer from in time.
func hullReportWithin(bin string, wait time.Duration) (*hullReport, bool) {
	if v, ok := hullReports.Load(bin); ok {
		return v.(*hullReport), true
	}
	r, ok := askHullReport(bin, wait)
	if ok {
		hullReports.Store(bin, r)
	}
	return r, ok
}

// askHullReport is hullReportWithin with nothing kept.
func askHullReport(bin string, wait time.Duration) (*hullReport, bool) {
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
