package gcpsm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	pkgPath     = "github.com/brig-sh/brig/internal/secret/remote/gcpsm"
	remotePath  = "github.com/brig-sh/brig/internal/secret/remote"
	keyringPath = "github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// The driver links the standard library, the adapter and the keyring it
// registers with, and nothing else: no cloud SDK, so go.mod gains no module
// for it, and no other package of brig, so linking the driver gives a binary
// nothing new to reach but Secret Manager and the metadata server.
func TestTheDriverImportsOnlyTheStandardLibraryAndTheSecretStore(t *testing.T) {
	out, err := goList("-f", `{{join .Imports "\n"}}`, pkgPath)
	if err != nil {
		t.Fatalf("go list %s: %v", pkgPath, err)
	}
	imports := strings.Split(strings.TrimSpace(string(out)), "\n")
	if !slices.Contains(imports, "net/http") {
		t.Fatalf("go list found no net/http among %v, so it read the wrong package", imports)
	}
	for _, imp := range imports {
		first, _, _ := strings.Cut(imp, "/")
		if imp == remotePath || imp == keyringPath || !strings.Contains(first, ".") {
			continue
		}
		t.Errorf("%s imports %s; it may import only the standard library, %s and %s", pkgPath, imp, remotePath, keyringPath)
	}
}

// The fake Secret Manager the tests run against answers anything, with any
// token. It lives in _test.go files, so no binary can link it: a binary that
// did would hand secrets to a server in its own process.
func TestTheFakeServerIsTestCodeOnly(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(blob), "net/http/httptest") {
			t.Errorf("%s imports net/http/httptest; the fake server belongs in a _test.go file", name)
		}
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

// Every binary that opens a secret store links the driver, so its
// registration has run by the time BRIG_SECRET_STORE is read. A binary that
// did not would refuse the setting with "built without that store" rather
// than fall back, which is safe and still wrong. Brig Enterprise's brig is
// internal/cli with its own commands, so it links what cmd/brig does; a test
// in enterprise/cmd/brig pins that.
func TestEveryBinaryThatOpensAStoreLinksTheDriver(t *testing.T) {
	for _, bin := range []string{
		"github.com/brig-sh/brig/cmd/brig",
		"github.com/brig-sh/brig/cmd/brigd",
		"github.com/brig-sh/brig/cmd/brig-broker",
	} {
		out, err := goList("-deps", bin)
		if err != nil {
			t.Fatalf("go list -deps %s: %v", bin, err)
		}
		if !slices.Contains(strings.Split(string(out), "\n"), pkgPath) {
			t.Errorf("%s does not link %s: BRIG_SECRET_STORE=%s would be refused there", bin, pkgPath, Kind)
		}
	}
}
