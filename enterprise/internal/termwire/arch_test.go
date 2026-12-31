// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// termwire is the grammar of a terminal's frames and the keys behind them. A
// package that could open a socket, read a file or an environment variable, or
// write a log could also send a key or a keystroke there. So the imports are a
// list and not a rule: a new one fails here until somebody has read why.
func TestImportsNoIO(t *testing.T) {
	allowed := []string{
		"bytes", "crypto/aes", "crypto/cipher", "crypto/ecdh", "crypto/hkdf", "crypto/mlkem", "crypto/rand",
		"crypto/sha256", "crypto/sha512", "encoding/binary", "encoding/hex", "errors", "fmt", "io", "math",
		"strings", "sync/atomic", "time",
		"github.com/brig-sh/brig/enterprise/internal/hoststmt",
	}
	out, err := exec.Command("go", "list", "-f", "{{range .Imports}}{{.}}\n{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	imports := strings.Fields(string(out))
	if len(imports) == 0 {
		t.Fatal("go list named no import")
	}
	for _, imp := range imports {
		if !slices.Contains(allowed, imp) {
			t.Errorf("termwire imports %s", imp)
		}
	}
}

// A goroutine would outlive the call that a key was handed to, and fmt would
// let the package print.
func TestStartsNothingAndPrintsNothing(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.GoStmt:
				t.Errorf("%s starts a goroutine", fset.Position(n.Pos()))
			case *ast.SelectorExpr:
				// fmt.State is the interface a Format method takes.
				if x, ok := n.X.(*ast.Ident); ok && x.Name == "fmt" && n.Sel.Name != "State" {
					t.Errorf("%s uses fmt.%s", fset.Position(n.Pos()), n.Sel.Name)
				}
			}
			return true
		})
	}
	if files == 0 {
		t.Fatal("no source file was read")
	}
}

// termwiretest is the browser's side. A host that could reach it could take
// both sides of an exchange. Every release target is listed, so a file built
// for one of them alone cannot link it while CI runs on another.
func TestBinaryLinksNoClient(t *testing.T) {
	for _, target := range []string{"darwin/arm64", "darwin/amd64", "linux/arm64", "linux/amd64"} {
		goos, goarch, _ := strings.Cut(target, "/")
		cmd := exec.Command("go", "list", "-deps", "github.com/brig-sh/brig/enterprise/cmd/...")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps (%s): %v", target, err)
		}
		pkgs := strings.Fields(string(out))
		if len(pkgs) < 50 {
			t.Fatalf("go list -deps (%s) named only %d packages", target, len(pkgs))
		}
		for _, p := range pkgs {
			if strings.HasSuffix(p, "/termwiretest") {
				t.Errorf("a command (%s) links %s", target, p)
			}
		}
	}
}
