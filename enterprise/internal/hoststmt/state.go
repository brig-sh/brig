// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// maxStateFile bounds a state file read. The head and the nonce set are small;
// a file larger than this is corrupt, not a state this package wrote.
const maxStateFile = 1 << 20

// ErrPlantedSymlink is returned when a state file's path is a symlink. The
// state directory is the user's, so a symlink can be planted where this package
// writes. Following it would read or write a file outside the directory, so the
// path is refused and the file it points at is left untouched.
var ErrPlantedSymlink = errors.New("a symlink is planted at a state file path")

// ErrNotRegular is returned when a state file's path is not a regular file,
// such as a FIFO planted there: opening a FIFO waits for a writer, so a read
// of one would hold the agent for good.
var ErrNotRegular = errors.New("a state file path is not a regular file")

// The files of this package, and of the host agent and its journals, are read
// and written only through these helpers, so the rules are one place: an
// os.Root on the directory, no symlink followed or written through, nothing
// but a regular file opened, and a file 0600 in a 0700 directory.

// OpenRead opens name under dir for reading through an os.Root. It returns
// os.ErrNotExist when the file is absent, ErrPlantedSymlink when the path is a
// symlink, and ErrNotRegular when it is anything else but a regular file.
func OpenRead(dir, name string) (*os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Lstat before the open: a symlink is refused by name, whether it leads
	// inside the directory (where os.Root would follow it) or out of it (where
	// os.Root refuses it with an error of its own). O_NOFOLLOW on the open then
	// closes the window between this check and the open, O_NONBLOCK keeps a
	// FIFO swapped in meanwhile from holding the open, and the file opened must
	// be the one looked at.
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrPlantedSymlink
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if isSymlinkRefusal(err) {
			return nil, ErrPlantedSymlink
		}
		return nil, err
	}
	if got, err := f.Stat(); err != nil || !got.Mode().IsRegular() || !os.SameFile(fi, got) {
		f.Close()
		return nil, ErrNotRegular
	}
	return f, nil
}

// ReadFile reads name under dir through OpenRead, and refuses a file of more
// than limit bytes.
func ReadFile(dir, name string, limit int64) ([]byte, error) {
	f, err := OpenRead(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("the state file is larger than the bound")
	}
	return b, nil
}

// WriteFile writes blob to name under dir atomically: a temporary file in the
// same directory, flushed to disk, then renamed over the target. The file is
// 0600 and the directory 0700, both reached through an os.Root so no symlink is
// followed out of the directory. A symlink planted at the target is refused.
func WriteFile(dir, name string, blob []byte) error {
	if err := EnsureDir(dir); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// Refuse a symlink planted at the target. Rename does not follow it, but a
	// refusal is clearer than a silent replace, and it keeps the promise that
	// this package never writes through a link.
	if fi, err := root.Lstat(name); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return ErrPlantedSymlink
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := name + ".tmp-" + hex.EncodeToString(suffix)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := func(orig error) error {
		f.Close()
		root.Remove(tmp)
		return orig
	}
	if _, err := f.Write(blob); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		root.Remove(tmp)
		return err
	}
	return nil
}

// AppendFile appends data to name under dir in one write, creating the file
// 0600 when it is absent. dir must exist. A symlink at the path is refused
// with ErrPlantedSymlink and anything but a regular file with ErrNotRegular,
// so nothing is written through a link or into a FIFO.
func AppendFile(dir, name string, data []byte) error {
	f, err := OpenAppend(dir, name)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// OpenAppend opens dir/name for appending, creating it 0600, by the rules every
// file of the host agent follows: through an os.Root of dir, following no
// symlink, and only as a regular file. A link planted at the name is
// ErrPlantedSymlink and anything else that is not a regular file ErrNotRegular,
// so nothing the agent writes, its own log included, lands in a file the name
// was made to point at.
func OpenAppend(dir, name string) (*os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	switch fi, err := root.Lstat(name); {
	case err == nil && fi.Mode()&fs.ModeSymlink != 0:
		return nil, ErrPlantedSymlink
	case err == nil && !fi.Mode().IsRegular():
		return nil, ErrNotRegular
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	f, err := root.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if isSymlinkRefusal(err) {
			return nil, ErrPlantedSymlink
		}
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, ErrNotRegular
	}
	return f, nil
}

// EnsureDir creates dir 0700 and tightens one that already exists, which
// MkdirAll leaves as it was.
func EnsureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// isSymlinkRefusal reports whether err is the kernel refusing to open a symlink
// because O_NOFOLLOW was set.
func isSymlinkRefusal(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
