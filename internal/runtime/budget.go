package runtime

import "strings"

// Budget is a bound on what a sandbox may use, beyond the memory and CPU
// count every run already sets. A runtime enforces one or it does not; brig
// sets none of these values yet, so the question asked of a runtime is only
// whether it could.
type Budget string

const (
	// BudgetTasks bounds how many processes and threads the guest may run, so
	// a fork bomb stops at the bound rather than at the guest's memory.
	BudgetTasks Budget = "tasks"
	// BudgetDisk bounds how much the guest may write to its own disk.
	BudgetDisk Budget = "disk"
	// BudgetStdout bounds how many bytes the agent may write to its output.
	BudgetStdout Budget = "stdout bytes"
	// BudgetWallTime bounds how long the sandbox may run.
	BudgetWallTime Budget = "wall time"
)

// Budgets is every budget brig knows to ask about, in the order a report
// names them, so two runtimes that enforce the same budgets print the same
// line.
var Budgets = []Budget{BudgetTasks, BudgetDisk, BudgetStdout, BudgetWallTime}

// BudgetsLine is the budgets as the envelope prints them: the ones bs names,
// or a sentence saying kind enforces none of them.
//
// None is said in words, naming each budget, rather than left as an empty row
// or a bare "none". The memory and CPU bounds a run does have make it easy to
// read a quiet row as "the usual limits apply", and the person reading it is
// deciding whether a runaway agent can fill their disk.
func BudgetsLine(bs []Budget, kind string) string {
	if len(bs) == 0 {
		return "none (" + kind + " enforces no task, disk, stdout or wall-time budget)"
	}
	names := make([]string, len(bs))
	for i, b := range bs {
		names[i] = string(b)
	}
	return strings.Join(names, ", ")
}
