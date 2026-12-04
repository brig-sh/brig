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

// readState reads name under dir through an os.Root, following no symlink. It
// returns os.ErrNotExist when the file is absent and ErrPlantedSymlink when the
// path is a symlink.
func readState(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Lstat before the open: a symlink is refused by name, whether it leads
	// inside the directory (where os.Root would follow it) or out of it (where
	// os.Root refuses it with an error of its own). O_NOFOLLOW on the open then
	// closes the window between this check and the open.
	if fi, err := root.Lstat(name); err != nil {
		return nil, err
	} else if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrPlantedSymlink
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if isSymlinkRefusal(err) {
			return nil, ErrPlantedSymlink
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStateFile {
		return nil, errors.New("the state file is larger than the bound")
	}
	return b, nil
}

// writeState writes blob to name under dir atomically: a temporary file in the
// same directory, flushed to disk, then renamed over the target. The file is
// 0600 and the directory 0700, both reached through an os.Root so no symlink is
// followed out of the directory. A symlink planted at the target is refused.
func writeState(dir, name string, blob []byte) error {
	if err := ensureDir(dir); err != nil {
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

// ensureDir creates dir 0700 and tightens one that already exists, which
// MkdirAll leaves as it was.
func ensureDir(dir string) error {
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
