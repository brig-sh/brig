package remote_test

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	pkgPath      = "github.com/brig-sh/brig/internal/secret/remote"
	keyringPath  = "github.com/brig-sh/brig/internal/secret/internal/keyring"
	testDriverPk = pkgPath + "/remotetest"
)

// The adapter is host-side storage. It links the standard library and the
// keyring's types, and nothing else: no other package of this module, so
// linking it cannot give a run a path to anything new, and no module, so a
// provider's SDK arrives with a driver, in the change that says why, and not
// here.
func TestTheAdapterImportsOnlyTheStandardLibraryAndTheKeyring(t *testing.T) {
	out, err := goList("-f", `{{join .Imports "\n"}}`, pkgPath)
	if err != nil {
		t.Fatalf("go list %s: %v", pkgPath, err)
	}
	for _, imp := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		first, _, _ := strings.Cut(imp, "/")
		if imp == keyringPath || !strings.Contains(first, ".") {
			continue
		}
		t.Errorf("%s imports %s; it may import only the standard library and %s", pkgPath, imp, keyringPath)
	}
}

// The in-memory driver forgets every value when the process exits. A binary
// that stored into it would report success and lose the secret, so no
// binary links it.
func TestNoBinaryLinksTheInMemoryDriver(t *testing.T) {
	for _, pkg := range []string{
		"github.com/brig-sh/brig/cmd/brig",
		"github.com/brig-sh/brig/cmd/brigd",
		"github.com/brig-sh/brig/cmd/brig-broker",
	} {
		out, err := goList("-deps", pkg)
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		if slices.Contains(strings.Split(string(out), "\n"), testDriverPk) {
			t.Errorf("%s links %s, a store that keeps nothing", pkg, testDriverPk)
		}
	}
}

// The dependency test above sees this module alone, and Brig Enterprise is
// another. The file is the unit instead: outside the package itself, only
// test files anywhere in the tree may import the in-memory driver.
func TestOnlyTestsImportTheInMemoryDriver(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	own := filepath.Join("internal", "secret", "remote", "remotetest")
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if n := e.Name(); path != root && (strings.HasPrefix(n, ".") || n == "testdata" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if filepath.Dir(rel) == own {
			return nil
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(blob), `"`+testDriverPk+`"`) {
			t.Errorf("%s imports %s; only tests may", rel, testDriverPk)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// goList runs go list with args for each GOOS brig ships for, and returns the
// outputs joined: a file built for one OS can add an import the other lacks.
func goList(args ...string) ([]byte, error) {
	var all []byte
	for _, goos := range []string{"darwin", "linux"} {
		cmd := exec.Command("go", append([]string{"list"}, args...)...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("GOOS=%s: %w", goos, err)
		}
		all = append(all, out...)
	}
	return all, nil
}
