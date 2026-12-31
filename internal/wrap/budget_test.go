package wrap

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// everyBudgetRuntime is fakeRuntime with a runtime that enforces every
// budget brig knows to ask about.
type everyBudgetRuntime struct{ fakeRuntime }

func (everyBudgetRuntime) Budgets(runtime.RunSpec) []runtime.Budget { return runtime.Budgets }

// infoOutput is `brig info` as text, and its --json document as raw bytes,
// so a test can tell an empty list from null.
func infoOutput(t *testing.T, c *Config) (string, string) {
	t.Helper()
	out := &bytes.Buffer{}
	c.Out = out
	c.Info(creds.Set{})
	blob, err := json.Marshal(c.InfoData(creds.Set{}))
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), string(blob)
}

// budgetsRow is the value of the BUDGETS row in a report.
func budgetsRow(t *testing.T, report string) string {
	t.Helper()
	for _, line := range strings.Split(report, "\n") {
		if rest, ok := strings.CutPrefix(line, "BUDGETS"); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatalf("no BUDGETS row in:\n%s", report)
	return ""
}

// A runtime that enforces no budget gets a row that says so in words, and
// --json an empty list rather than null or no field: a script reading
// budgets must not have to tell "none" from "not reported".
func TestInfoNamesNoBudgetInWords(t *testing.T) {
	c := bindingConfig(t, "")
	c.Runtime = fakeRuntime{}

	text, blob := infoOutput(t, c)

	if got, want := budgetsRow(t, text), "none reported by hull (no task, disk, stdout or wall-time budget confirmed)"; got != want {
		t.Errorf("BUDGETS row = %q, want %q", got, want)
	}
	if !strings.Contains(blob, `"budgets":[]`) {
		t.Errorf("info --json does not carry an empty budgets list:\n%s", blob)
	}
}

// A runtime that enforces every budget has every one named, in the row and
// in the field, and the two name the same list.
func TestInfoListsEveryBudgetAFakeEnforces(t *testing.T) {
	c := bindingConfig(t, "")
	c.Runtime = everyBudgetRuntime{}

	text, _ := infoOutput(t, c)

	if got, want := budgetsRow(t, text), "tasks, disk, stdout bytes, wall time"; got != want {
		t.Errorf("BUDGETS row = %q, want %q", got, want)
	}
	if got := c.InfoData(creds.Set{}).Budgets; !slices.Equal(got, runtime.Budgets) {
		t.Errorf("info --json budgets = %q, want %q", got, runtime.Budgets)
	}
}

// With no runtime on PATH brig cannot ask, so it reports no budget rather
// than the budgets a working install would have.
func TestInfoWithoutRuntimeReportsNoBudget(t *testing.T) {
	c := bindingConfig(t, "")
	c.Runtime = nil

	text, blob := infoOutput(t, c)

	if got, want := budgetsRow(t, text), "none (no runtime, so brig cannot tell)"; got != want {
		t.Errorf("BUDGETS row = %q, want %q", got, want)
	}
	if !strings.Contains(blob, `"budgets":[]`) {
		t.Errorf("info --json without a runtime does not carry an empty budgets list:\n%s", blob)
	}
}
