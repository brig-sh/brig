package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// BRIG_SECRET_STORE=file:<dir> gives a store with the keyring's contract:
// Create refuses a taken name, Update and Delete refuse a missing one, values
// round-trip, and every file is 0600 in a 0700 directory.
func TestFileStoreContract(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(StoreEnv, "file:"+dir)
	s, err := Open(Config{Service: "sh.brig.secret"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Kind() != "file" {
		t.Fatalf("kind %q", s.Kind())
	}
	if _, err := s.Read("claude-credentials"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read missing: %v", err)
	}
	if err := s.Update("claude-credentials", []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if err := s.Create("claude-credentials", []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create("claude-credentials", []byte("y")); !errors.Is(err, ErrExists) {
		t.Fatalf("create taken: %v", err)
	}
	if err := s.Update("claude-credentials", []byte(`{"a":2}`)); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Read("claude-credentials"); err != nil || string(b) != `{"a":2}` {
		t.Fatalf("read: %q %v", b, err)
	}
	p := filepath.Join(dir, "sh.brig.secret", "claude-credentials")
	if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", info.Mode(), err)
	}
	if info, err := os.Stat(filepath.Dir(p)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode: %v %v", info.Mode(), err)
	}
	list, err := s.List()
	if err != nil || len(list) != 1 || list[0].Name != "claude-credentials" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := s.Delete("claude-credentials"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("claude-credentials"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
	for _, bad := range []string{"", "..", "a/b", "../x"} {
		if err := s.Create(bad, []byte("x")); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
}

// Anything but file:<absolute dir> is refused, and a store directory other
// users can reach is refused rather than written into.
func TestFileStoreRefusals(t *testing.T) {
	for _, v := range []string{"file:", "file:relative", "keychain", "file"} {
		t.Setenv(StoreEnv, v)
		if _, err := Open(Config{Service: "s"}); err == nil {
			t.Errorf("%s=%q accepted", StoreEnv, v)
		}
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "s"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "s"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(StoreEnv, "file:"+dir)
	if _, err := Open(Config{Service: "s"}); err == nil {
		t.Error("a 0755 store directory was accepted")
	}
}
