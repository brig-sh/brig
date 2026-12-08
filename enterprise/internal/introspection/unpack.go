// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrUnsafePackage is a package tarball with an entry Brig does not unpack: a
// link, a device or other special file, a path that is absolute, not clean or
// climbs out with .., an entry outside the package's one top directory, or
// more than the bounds below.
var ErrUnsafePackage = errors.New("the package holds an entry Brig does not unpack")

// The bounds of an unpacked package. Today's macOS package is about 400 MB
// unpacked in some 60 files; the bounds stop a small tarball that inflates to
// fill the disk.
const (
	maxUnpackedSize    = 8 << 30
	maxUnpackedEntries = 1 << 16
)

// unpackPackage unpacks the gzipped tarball at tarball into dir, which must be
// empty, and returns the package's top directory, relative to dir.
//
// It writes only directories and regular files, each through an os.Root on
// dir, each file created anew (O_EXCL), so two entries of one name, or names
// that differ only in case on a case-insensitive disk, are refused rather
// than one replacing the other. A symbolic or hard link is refused, not made:
// the package carries none, and a link made here would let a later entry be
// written through it. A file is 0755 when its owner may execute it in the
// tarball and 0644 otherwise, so no entry is setuid, setgid or writable by
// others.
//
// The tarball was checked against the descriptor's digest before this runs,
// so these refusals guard against a publisher's mistake, or a signed package
// built from a tree that held a link, not against a tarball nobody vouched
// for.
func unpackPackage(tarball, dir string) (string, error) {
	f, err := os.Open(tarball)
	if err != nil {
		return "", err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("%w: not a gzipped tarball: %v", ErrUnsafePackage, err)
	}
	defer zr.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	tr := tar.NewReader(zr)
	top := ""
	var total int64
	for n := 0; ; n++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsafePackage, err)
		}
		if n >= maxUnpackedEntries {
			return "", fmt.Errorf("%w: more than %d entries", ErrUnsafePackage, maxUnpackedEntries)
		}
		name, err := packageEntryName(hdr.Name)
		if err != nil {
			return "", err
		}
		first, _, _ := strings.Cut(name, "/")
		if top == "" {
			top = first
		} else if first != top {
			return "", fmt.Errorf("%w: %s is outside the package's top directory %s", ErrUnsafePackage, name, top)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return "", fmt.Errorf("%w: %s: %v", ErrUnsafePackage, name, err)
			}
		case tar.TypeReg:
			if hdr.Size < 0 || total+hdr.Size > maxUnpackedSize {
				return "", fmt.Errorf("%w: it unpacks to more than %d bytes", ErrUnsafePackage, int64(maxUnpackedSize))
			}
			total += hdr.Size
			if err := unpackFile(root, name, hdr, tr); err != nil {
				return "", err
			}
		default:
			return "", fmt.Errorf("%w: %s is a %s, not a file or a directory", ErrUnsafePackage, name, entryKind(hdr.Typeflag))
		}
	}
	if top == "" {
		return "", fmt.Errorf("%w: it is empty", ErrUnsafePackage)
	}
	return top, nil
}

// packageEntryName is the clean relative path of a tar entry, without the
// trailing slash of a directory or a leading ./, or ErrUnsafePackage.
func packageEntryName(raw string) (string, error) {
	name := strings.TrimSuffix(strings.TrimPrefix(raw, "./"), "/")
	switch {
	case name == "" || name == ".":
		return "", fmt.Errorf("%w: an entry with no name", ErrUnsafePackage)
	case path.IsAbs(name) || strings.ContainsAny(name, "\\\x00"):
		return "", fmt.Errorf("%w: %q is not a relative path", ErrUnsafePackage, raw)
	case path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "/../"):
		return "", fmt.Errorf("%w: %q is not a clean path inside the package", ErrUnsafePackage, raw)
	}
	// The checks above already imply it, and the os.Root the files are
	// written through cannot leave dir either. IsLocal is the check the
	// standard library and code scanning both name for an archive path.
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("%w: %q is not a clean path inside the package", ErrUnsafePackage, raw)
	}
	return name, nil
}

// unpackFile writes one regular file of the tarball under root, creating its
// directories first.
func unpackFile(root *os.Root, name string, hdr *tar.Header, r io.Reader) error {
	if d := path.Dir(name); d != "." {
		if err := root.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrUnsafePackage, name, err)
		}
	}
	mode := os.FileMode(0o644)
	if hdr.Mode&0o100 != 0 {
		mode = 0o755
	}
	out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafePackage, name, err)
	}
	n, err := io.Copy(out, io.LimitReader(r, hdr.Size))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != hdr.Size {
		return fmt.Errorf("%w: %s is cut short", ErrUnsafePackage, name)
	}
	// The umask may have narrowed the mode; an executable must stay one.
	return root.Chmod(name, mode)
}

func entryKind(t byte) string {
	switch t {
	case tar.TypeSymlink:
		return "symbolic link"
	case tar.TypeLink:
		return "hard link"
	case tar.TypeChar, tar.TypeBlock:
		return "device"
	case tar.TypeFifo:
		return "fifo"
	}
	return fmt.Sprintf("tar entry of type %q", t)
}
