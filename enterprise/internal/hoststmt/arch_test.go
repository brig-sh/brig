// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"os/exec"
	"strings"
	"testing"
)

// hoststmt is the one place that says what a host signs and how a signed batch
// is framed, and it checks the deployment's command statements. It depends on
// the standard library and on internal/compsig for the signature, and on
// nothing else: a dependency on an HTTP client, a keychain, or any wider
// package would pull transport or storage concerns into the statement grammar,
// where a reviewer could no longer read the grammar on its own. This fails the
// moment a new import crosses that line.
func TestImportsOnlyStdlibAndCompsig(t *testing.T) {
	const self = "github.com/brig-sh/brig/enterprise/internal/hoststmt"
	const compsig = "github.com/brig-sh/brig/enterprise/internal/compsig"
	out, err := exec.Command("go", "list", "-f", "{{range .Imports}}{{.}}\n{{end}}", self).Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, imp := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if imp == "" || imp == compsig || isStdlib(imp) {
			continue
		}
		t.Errorf("hoststmt imports %s, which is neither the standard library nor internal/compsig", imp)
	}
}

// isStdlib reports whether an import path is a standard-library package. A
// standard-library path's first element carries no dot, since it is not a
// domain name.
func isStdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}
