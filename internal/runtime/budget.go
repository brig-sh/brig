package runtime

import (
	"slices"
	"strings"
)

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
// then the ones it does not, or a sentence saying kind reported none.
//
// None is said in words, naming each budget, rather than left as an empty row
// or a bare "none". The memory and CPU bounds a run does have make it easy to
// read a quiet row as "the usual limits apply", and the person reading it is
// deciding whether a runaway agent can fill their disk.
//
// The row says what was confirmed, not what the runtime lacks. A probe that
// failed or answered too late gives no budget, and so does a runtime that
// answered none, and a definite "enforces no budget" would be false of the
// first the day a runtime enforces one.
//
// A partial list names the rest, so a row that reads "wall time" is not taken
// to cover the disk as well.
func BudgetsLine(bs []Budget, kind string) string {
	if len(bs) == 0 {
		return "none reported by " + kind + " (no task, disk, stdout or wall-time budget confirmed)"
	}
	var on, off []string
	for _, b := range Budgets {
		if slices.Contains(bs, b) {
			on = append(on, string(b))
		} else {
			off = append(off, string(b))
		}
	}
	line := strings.Join(on, ", ")
	if len(off) > 0 {
		line += " (not confirmed: " + strings.Join(off, ", ") + ")"
	}
	return line
}
