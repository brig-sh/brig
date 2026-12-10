// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package recordings

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	loginPath     = "github.com/brig-sh/brig/enterprise/internal/login"
	secretPrefix  = "github.com/brig-sh/brig/internal/secret"
	enterpriseMod = "github.com/brig-sh/brig/enterprise"
)

// The recorder needs the person's login token, and the store that holds it
// was built so that no code that starts a run could read it. That changed on
// purpose, for two callers. These tests keep the change as narrow as it was
// meant to be: one accessor, two packages that call it, and a recorder that
// can only be handed the token as a value.
//
// The second caller is enterprise/internal/mcplogin, the helper that the
// broker runs to get a NOFire AI MCP token. The broker is a core binary and
// must not link the login store, so the Enterprise brig reads the login for
// it, exchanges it for a token that is good for MCP only, and prints only
// that. The login token itself never leaves that process.

const (
	recordingsDir = "internal/recordings"
	mcploginDir   = "internal/mcplogin"
)

// Only the non-test files of this package and of enterprise/internal/mcplogin
// call login.AccessToken. A third caller, in any other verb or in the
// recorder, would be a third place a token could be read and sent from.
func TestOnlyTheRecordingsGlueCallsAccessToken(t *testing.T) {
	onlyRecordingsGlueCalls(t, "AccessToken", "the accessToken seam")
}

// Only the non-test files of this package call login.SignIn, once, and
// enterprise/internal/mcplogin at most once. SignIn is the one other way to
// write the login store, so a third caller would be a third place that could
// replace a person's token.
func TestOnlyTheRecordingsGlueCallsSignIn(t *testing.T) {
	onlyRecordingsGlueCalls(t, "SignIn", "the signIn seam")
}

// The check above names a third package that calls login.AccessToken. It is
// run here on a planted tree, so a walk that stopped seeing callers would not
// pass the real tree by finding none.
func TestOnlyRecordingsAndMCPLoginCallAccessToken(t *testing.T) {
	root := t.TempDir()
	plant := func(dir, file string) {
		t.Helper()
		src := "package p\n\nimport \"" + loginPath + "\"\n\nvar f = login.AccessToken\n"
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, file), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plant(recordingsDir, "glue.go")
	plant(mcploginDir, "helper.go")
	calls, err := loginCallers(root, "AccessToken")
	if err != nil {
		t.Fatal(err)
	}
	if p := strayCallers(calls, "AccessToken"); len(p) != 0 {
		t.Errorf("the two allowed callers are refused: %q", p)
	}

	plant("internal/other", "other.go")
	calls, err = loginCallers(root, "AccessToken")
	if err != nil {
		t.Fatal(err)
	}
	if p := strayCallers(calls, "AccessToken"); len(p) != 1 || !strings.Contains(p[0], "internal/other") {
		t.Errorf("a third caller gives %q, want one problem naming internal/other", p)
	}

	plant(mcploginDir, "second.go")
	calls, err = loginCallers(root, "AccessToken")
	if err != nil {
		t.Fatal(err)
	}
	if p := strayCallers(calls, "AccessToken"); len(p) != 2 {
		t.Errorf("a second call in mcplogin gives %q, want it named too", p)
	}
}

// onlyRecordingsGlueCalls walks the non-test files of enterprise/ and fails
// unless the only references to the exported name of the login package are one
// in enterprise/internal/recordings and at most one in
// enterprise/internal/mcplogin.
func onlyRecordingsGlueCalls(t *testing.T, name, seam string) {
	t.Helper()
	calls, err := loginCallers(filepath.Join("..", ".."), name) // enterprise/
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strayCallers(calls, name) {
		t.Error(p)
	}
	if n := calls[recordingsDir]; n != 1 {
		t.Errorf("enterprise/internal/recordings refers to login.%s %d times, want exactly once (%s)", name, n, seam)
	}
}

// strayCallers returns a problem for each directory in calls that may not
// refer to login.name: any but the recordings glue and mcplogin, and either of
// those when it refers to it more than once. Each holds the one seam that the
// rest of its package goes through.
func strayCallers(calls map[string]int, name string) []string {
	var problems []string
	for dir, n := range calls {
		switch {
		case n == 0:
		case dir == recordingsDir || dir == mcploginDir:
			if n > 1 {
				problems = append(problems, fmt.Sprintf("enterprise/%s refers to login.%s %d times, want at most once", dir, name, n))
			}
		default:
			problems = append(problems, fmt.Sprintf("enterprise/%s calls login.%s; only the non-test files of enterprise/%s and enterprise/%s may", dir, name, recordingsDir, mcploginDir))
		}
	}
	slices.Sort(problems)
	return problems
}

// loginCallers walks the non-test files under root, an enterprise/ tree, and
// counts the references to the exported name of the login package in each
// directory, keyed by its slash path relative to root. The login package
// itself is skipped: the name is defined there, and its own code is the verbs'
// and not a caller of the exported function.
func loginCallers(root, name string) (map[string]int, error) {
	calls := map[string]int{}
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if n := e.Name(); path != root && (strings.HasPrefix(n, ".") || n == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		dir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		dir = filepath.ToSlash(dir)
		if dir == "internal/login" {
			return nil
		}
		n, err := loginReferences(path, name)
		if err != nil {
			return err
		}
		calls[dir] += n
		return nil
	})
	return calls, err
}

// loginReferences counts the references in file to name of the login package,
// under whatever name the file imports it, and reports a dot import of it as a
// reference, since that hides the name.
func loginReferences(file, name string) (int, error) {
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
	if err != nil {
		return 0, err
	}
	local := ""
	n := 0
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if p != loginPath {
			continue
		}
		switch {
		case imp.Name == nil:
			local = "login"
		case imp.Name.Name == ".":
			n++
		case imp.Name.Name != "_":
			local = imp.Name.Name
		}
	}
	if local == "" {
		return n, nil
	}
	ast.Inspect(f, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == local {
				n++
			}
		}
		return true
	})
	return n, nil
}

// The recorder and the terminal relay cannot open the store, directly or
// through anything they import, in their code or in their tests: the token
// reaches the recorder as a value in a client, and it has no other way to it.
func TestTheRecorderCannotOpenTheLoginStore(t *testing.T) {
	for _, pkg := range []string{
		enterpriseMod + "/internal/recording/...",
		enterpriseMod + "/internal/ptyrelay/...",
	} {
		for _, goos := range []string{"darwin", "linux"} {
			cmd := exec.Command("go", "list", "-deps", "-test", pkg)
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list -deps -test %s (GOOS=%s): %v", pkg, goos, err)
			}
			pkgs := strings.Fields(string(out))
			if len(pkgs) < 20 {
				t.Fatalf("go list -deps -test %s named only %d packages", pkg, len(pkgs))
			}
			for _, p := range pkgs {
				// The test binary of a package lists as "path [path.test]".
				if p == loginPath || strings.HasPrefix(p, secretPrefix) {
					t.Errorf("GOOS=%s: %s depends on %s, so it could open the login store", goos, pkg, p)
				}
			}
		}
	}
}
