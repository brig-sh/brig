// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
)

// ErrLinkInPlace is a link, or anything but a directory or a regular file,
// where a file Enable writes or a directory on its way should be.
var ErrLinkInPlace = errors.New("a link or a special file stands where Brig writes")

// ensureDirs makes each directory of rel under root, one element at a time,
// with mode 0700 for any it creates. It refuses an element that is a link or
// not a directory: os.Root keeps a link from leaving root, but a link inside
// root would still redirect the write.
func ensureDirs(root *os.Root, rel string) error {
	cur := ""
	for _, el := range strings.Split(path.Clean(rel), "/") {
		if el == "" || el == "." {
			continue
		}
		cur = path.Join(cur, el)
		fi, err := root.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			continue
		case err != nil:
			return err
		}
		if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrLinkInPlace, cur)
		}
	}
	return nil
}

// writeFile replaces rel under root with data, mode perm, through a temporary
// file and a rename. It refuses when a link or a non-regular file stands at
// rel, or in place of a directory on its way.
func writeFile(root *os.Root, rel string, data []byte, perm fs.FileMode) error {
	rel = path.Clean(rel)
	if err := ensureDirs(root, path.Dir(rel)); err != nil {
		return err
	}
	if fi, err := root.Lstat(rel); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrLinkInPlace, rel)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := path.Join(path.Dir(rel), "."+path.Base(rel)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	// The umask may have narrowed the mode, never widened it; perm is set
	// again so a 0600 file stays 0600 whatever the umask.
	if err := root.Chmod(tmp, perm); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, rel); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

// removeFile removes rel under root when it is a regular file, and does
// nothing when it is not there. A link in its place is refused, not followed.
func removeFile(root *os.Root, rel string) error {
	fi, err := root.Lstat(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%w: %s", ErrLinkInPlace, rel)
	}
	return root.Remove(rel)
}
