package keyring

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// StoreEnv names a store other than the host's keyring. Its only value today
// is file:<dir>, a directory of plain files, one per secret.
//
// It exists for the hosts that have no keyring to speak to: the guest of a
// nested sandbox (brig inside brig) has no D-Bus session and no Secret
// Service, and the brig running there still has to hand the agent its login.
// That guest is itself the sandbox, and the outer brig already wrote the same
// credential into it as a 0600 file for the agent, so a 0600 file next to it
// keeps nothing weaker than what is already there. On a workstation the
// keyring stays the store: the variable is never set for you.
const StoreEnv = "BRIG_SECRET_STORE"

// fileStore keeps each secret as <dir>/<service>/<name>, mode 0600, in a
// directory brig creates 0700. Writes go through a temporary file and a rename,
// so a reader never sees half a value.
type fileStore struct {
	dir string
}

// openFromEnv returns the store StoreEnv names, or nil when it names none.
func openFromEnv(c Config) (Store, error) {
	v := os.Getenv(StoreEnv)
	if v == "" {
		return nil, nil
	}
	dir, ok := strings.CutPrefix(v, "file:")
	if !ok || dir == "" || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%s=%q: the only store it names is file:<absolute directory>", StoreEnv, v)
	}
	return openFileStore(filepath.Join(dir, c.Service))
}

func openFileStore(dir string) (*fileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("file secret store %s: %w", dir, err)
	}
	// MkdirAll keeps the mode of a directory that already exists, so a store
	// someone made world-readable is refused rather than written into.
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("file secret store %s: %w", dir, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("file secret store %s is mode %o: other users can reach it; make it 0700", dir, info.Mode().Perm())
	}
	return &fileStore{dir: dir}, nil
}

func (s *fileStore) Kind() string { return "file" }

// path refuses a name that would leave the directory.
func (s *fileStore) path(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return "", fmt.Errorf("secret name %q cannot be a file name", name)
	}
	return filepath.Join(s.dir, name), nil
}

func (s *fileStore) Create(name string, value []byte) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(p); err == nil {
		return ErrExists
	}
	return s.write(p, value)
}

func (s *fileStore) Read(name string) ([]byte, error) {
	p, err := s.path(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *fileStore) Update(name string, value []byte) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	return s.write(p, value)
}

func (s *fileStore) Delete(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return nil
}

func (s *fileStore) List() ([]Secret, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Secret
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		sec := Secret{Name: e.Name()}
		if info, err := e.Info(); err == nil {
			sec.Modified = info.ModTime()
		}
		out = append(out, sec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *fileStore) write(p string, value []byte) error {
	tmp, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(value); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, p)
}
