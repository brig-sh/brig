package runtime

import (
	"slices"
	"strings"
	"testing"
)

// The hull the runtime bundle ships today prints a gateway and a run section
// and no budgets section, so it enforces no budget, and the row says so.
func TestAHullWithNoBudgetReportEnforcesNone(t *testing.T) {
	bin, _ := reportHull(t, `{"version": "v0.3.2", "capabilities": {
		"gateway": {"api": true, "egressDefault": true, "divert": true, "divertLinkLocal": true},
		"run": {"hostname": true}}}`, 0, helpWithout)
	if got := (&hull{bin: bin}).Budgets(RunSpec{}); got != nil {
		t.Fatalf("a hull with no budgets section reported %q", got)
	}
}

// A hull that says it enforces every budget gets every one, in the order
// Budgets lists them, and a key it leaves out is one it does not enforce.
func TestAHullReportingEveryBudgetEnforcesAll(t *testing.T) {
	bin, _ := reportHull(t, `{"version": "v9.0.0", "capabilities": {"budgets":
		{"tasks": true, "disk": true, "stdoutBytes": true, "wallTime": true, "later": true}}}`, 0, helpWithout)
	if got := (&hull{bin: bin}).Budgets(RunSpec{}); !slices.Equal(got, Budgets) {
		t.Errorf("a hull reporting every budget gave %q, want %q", got, Budgets)
	}

	bin, _ = reportHull(t, `{"version": "v9.0.0", "capabilities": {"budgets":
		{"tasks": false, "wallTime": true}}}`, 0, helpWithout)
	if got := (&hull{bin: bin}).Budgets(RunSpec{}); !slices.Equal(got, []Budget{BudgetWallTime}) {
		t.Errorf("a hull reporting only wall time gave %q", got)
	}
}

// A report brig could not read confirms nothing, so it reports no budget,
// even when the output that came with the failure names every one. Reading
// support from a failed probe is the mistake this guards against.
func TestAFailedVersionProbeReportsNoBudget(t *testing.T) {
	every := `{"version": "v9.0.0", "capabilities": {"budgets":
		{"tasks": true, "disk": true, "stdoutBytes": true, "wallTime": true}}}`
	for name, c := range map[string]struct {
		out  string
		exit int
	}{
		"exits non-zero with the document": {every, 1},
		"prints something else":            {"hull: unknown command version", 0},
		"prints the document with no version": {`{"capabilities": {"budgets":
			{"tasks": true, "disk": true, "stdoutBytes": true, "wallTime": true}}}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			bin, _ := reportHull(t, c.out, c.exit, helpWithout)
			if got := (&hull{bin: bin}).Budgets(RunSpec{}); got != nil {
				t.Errorf("a failed report gave %q, want no budget", got)
			}
		})
	}

	// A hull binary that is not there at all.
	if got := (&hull{bin: "/nonexistent/hull"}).Budgets(RunSpec{}); got != nil {
		t.Errorf("a missing hull gave %q, want no budget", got)
	}
}

// Neither runtime brig drives enforces a budget today, and BudgetsLine says
// none was confirmed by naming each one.
func TestRuntimesReportNoBudget(t *testing.T) {
	bin, _ := reportHull(t, `{"version": "v0.3.2", "capabilities": {"run": {"hostname": true}}}`, 0, helpWithout)
	for _, rt := range []Runtime{
		&hull{bin: bin},
		&hull{bin: bin, linux: true},
		&nerdctl{bin: "/usr/local/bin/nerdctl"},
	} {
		got := rt.Budgets(RunSpec{GenericBoot: true})
		if got != nil {
			t.Errorf("%s reported %q, want no budget", rt.Kind(), got)
		}
		want := "none reported by " + rt.Kind() + " (no task, disk, stdout or wall-time budget confirmed)"
		if line := BudgetsLine(got, rt.Kind()); line != want {
			t.Errorf("%s row = %q, want %q", rt.Kind(), line, want)
		}
	}
	if line := BudgetsLine(Budgets, "hull"); line != "tasks, disk, stdout bytes, wall time" {
		t.Errorf("the row of every budget = %q", line)
	}
}

// A row that lists some budgets names the rest as not confirmed, so a hull
// that bounds only the wall time is not read as bounding the disk too. The
// row names them in Budgets order, whatever order the runtime gave.
func TestABudgetsRowNamesWhatIsNotConfirmed(t *testing.T) {
	for _, c := range []struct {
		bs   []Budget
		want string
	}{
		{[]Budget{BudgetWallTime}, "wall time (not confirmed: tasks, disk, stdout bytes)"},
		{[]Budget{BudgetWallTime, BudgetTasks}, "tasks, wall time (not confirmed: disk, stdout bytes)"},
		{[]Budget{BudgetTasks, BudgetDisk, BudgetStdout}, "tasks, disk, stdout bytes (not confirmed: wall time)"},
	} {
		if got := BudgetsLine(c.bs, "hull"); got != c.want {
			t.Errorf("BudgetsLine(%q) = %q, want %q", c.bs, got, c.want)
		}
	}
}

// A hull whose report failed gets the row of no confirmed budget, never one
// that says the hull lacks them: the answer brig has is that nothing was
// confirmed, and the hull may enforce what it could not report.
func TestAFailedProbeRowClaimsNothingOfTheHull(t *testing.T) {
	bin, _ := reportHull(t, `{"version": "v9.0.0", "capabilities": {"budgets": {"tasks": true}}}`, 1, helpWithout)
	h := &hull{bin: bin}
	line := BudgetsLine(h.Budgets(RunSpec{}), h.Kind())
	if want := "none reported by hull (no task, disk, stdout or wall-time budget confirmed)"; line != want {
		t.Errorf("a failed report's row = %q, want %q", line, want)
	}
	if strings.Contains(line, "enforces no") {
		t.Errorf("a failed report's row says what the hull lacks: %q", line)
	}
}
