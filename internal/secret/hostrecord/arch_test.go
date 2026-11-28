package hostrecord_test

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret/hostrecord"
)

const pkgPath = "github.com/brig-sh/brig/internal/secret/hostrecord"

// The host record holds a key that proves this host's enrollment. If a
// run-path package could open its keychain service, a change there could hand
// the key to a guest.
func TestRunPathCannotOpenTheHostRecordStore(t *testing.T) {
	for _, pkg := range []string{
		"github.com/brig-sh/brig/internal/wrap",
		"github.com/brig-sh/brig/internal/creds",
		"github.com/brig-sh/brig/internal/injector",
		"github.com/brig-sh/brig/cmd/brigd",
		"github.com/brig-sh/brig/cmd/brig-broker",
		"github.com/brig-sh/brig/cmd/brig",
	} {
		out, err := goList("-deps", pkg)
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		if slices.Contains(strings.Split(string(out), "\n"), pkgPath) {
			t.Errorf("%s depends on %s: a run can now reach the host record", pkg, pkgPath)
		}
	}
}

// No code outside this package may spell the keychain service, since a
// keyring opened with the name would reach the record without the import.
func TestOnlyTheHostRecordStoreNamesItsService(t *testing.T) {
	walk(t, func(rel string, blob []byte) {
		if filepath.Dir(rel) == filepath.Join("internal", "secret", "hostrecord") {
			return
		}
		if strings.Contains(string(blob), hostrecord.Service) {
			t.Errorf("%s names %s; only internal/secret/hostrecord may", rel, hostrecord.Service)
		}
	})
}

// Only one package of Brig Enterprise, enterprise/internal/hostlease, imports
// the store, so no other verb can open it.
func TestOnlyTheHostStoreReachesTheHostRecordStore(t *testing.T) {
	allowed := filepath.Join("enterprise", "internal", "hostlease")
	walk(t, func(rel string, blob []byte) {
		if filepath.Dir(rel) == allowed || filepath.Dir(rel) == filepath.Join("internal", "secret", "hostrecord") {
			return
		}
		if strings.Contains(string(blob), `"`+pkgPath+`"`) {
			t.Errorf("%s reaches the host record store; only %s may", rel, allowed)
		}
	})
}

func walk(t *testing.T, fn func(rel string, blob []byte)) {
	t.Helper()
	root := filepath.Join("..", "..", "..")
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
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fn(rel, blob)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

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
