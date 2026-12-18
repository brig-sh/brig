//go:build linux

package wrap

import (
	"errors"
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// betweenOpenAndChown runs after brig opened an entry to give it to the
// owner and read what it opened, and before the chown, with the entry's path
// in the workspace. It does nothing outside tests: a swap of the name here
// must change nothing, because the chown is of the descriptor brig read, not
// of the name.
var betweenOpenAndChown = func(rel string) {}

// The ownership code below gives the sudo user root's entries in the
// workspace of a Linux process sandbox (see Config.workspaceOwner). It runs
// as root in a tree the agent writes, so it never acts on a name: each entry
// is opened with O_NOFOLLOW relative to a directory descriptor brig already
// holds, a directory with O_DIRECTORY to descend, anything else with O_PATH,
// which opens a link as itself and a fifo without blocking. What the
// descriptor holds is read with fstat, and the chown is of the descriptor
// with fchownat(AT_EMPTY_PATH). An agent that swaps the name for a hard link
// or a symlink to a file of root's between the look and the chown changes
// which name brig opened, not what it chowns.
//
// Only an entry that is root's is given away: a directory, or a regular
// file or a link with one name. A file with a second name could be a file of
// root's from elsewhere on the disk the agent linked in, and a device, fifo
// or socket is nothing brig writes; both stay root's.

// errNotGiven marks an entry of root's that brig does not give the owner:
// one with a second name, or one that is not a directory, a regular file or
// a link.
var errNotGiven = errors.New("not given to the owner")

// rootDirFd opens the workspace itself as a directory descriptor.
func (r *workspaceRoot) rootDirFd() (*os.File, error) {
	f, err := r.root.OpenFile(".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// ownFd gives what fd holds to the owner when it is root's and may be given,
// and returns what it read of it. errNotGiven when it is root's and may not.
func (r *workspaceRoot) ownFd(fd int, rel string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return st, err
	}
	if st.Uid != 0 {
		return st, nil
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
	case unix.S_IFREG, unix.S_IFLNK:
		if st.Nlink != 1 {
			return st, errNotGiven
		}
	default:
		return st, errNotGiven
	}
	betweenOpenAndChown(rel)
	if err := unix.Fchownat(fd, "", r.owner.uid, r.owner.gid, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, err
	}
	st.Uid, st.Gid = uint32(r.owner.uid), uint32(r.owner.gid)
	return st, nil
}

// ownPath gives rel, and each component on the way to it, to the owner when
// it is root's, through descriptors: each component is opened relative to the
// one before it with O_NOFOLLOW, so a link on the way is refused and one at
// the end is given as itself. An entry with a second name, or not a
// directory, file or link, is left root's. "." is the workspace itself.
func (r *workspaceRoot) ownPath(rel string) error {
	if r.owner == nil {
		return nil
	}
	rootf, err := r.rootDirFd()
	if err != nil {
		return r.refuse("read", ".", err)
	}
	defer func() { _ = rootf.Close() }()
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." {
		if _, err := r.ownFd(int(rootf.Fd()), "."); err != nil && !errors.Is(err, errNotGiven) {
			return r.refuse("change the owner of", ".", err)
		}
		return nil
	}
	parts := strings.Split(clean, "/")
	dir := int(rootf.Fd())
	for i, name := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i == len(parts)-1 {
			flags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
		}
		fd, err := unix.Openat(dir, name, flags, 0)
		if dir != int(rootf.Fd()) {
			_ = unix.Close(dir)
		}
		if err != nil {
			return r.refuse("read", prefix, err)
		}
		dir = fd
		if _, err := r.ownFd(fd, prefix); err != nil && !errors.Is(err, errNotGiven) {
			_ = unix.Close(fd)
			return r.refuse("change the owner of", prefix, err)
		}
	}
	_ = unix.Close(dir)
	return nil
}

// ownTree gives the owner every entry of root's in the workspace that may be
// given, through descriptors as ownPath does: the entries an earlier microVM
// run of the sandbox left root's, which the agent, running as the sudo user,
// could not write in its own HOME. It returns the path of each entry of
// root's it left as it is (see errNotGiven). It descends only into
// directories that are root's or the owner's: one of a third user is not
// the agent's, and nothing under it is either.
func (r *workspaceRoot) ownTree() ([]string, error) {
	if r.owner == nil {
		return nil, nil
	}
	rootf, err := r.rootDirFd()
	if err != nil {
		return nil, r.refuse("read", ".", err)
	}
	defer func() { _ = rootf.Close() }()
	var left []string
	st, err := r.ownFd(int(rootf.Fd()), ".")
	if err != nil {
		return nil, r.refuse("change the owner of", ".", err)
	}
	if !r.ownsBelow(st) {
		return nil, nil
	}
	if err := r.ownBelow(int(rootf.Fd()), ".", &left); err != nil {
		return nil, err
	}
	return left, nil
}

// ownsBelow reports whether ownTree descends into a directory read as st.
func (r *workspaceRoot) ownsBelow(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && (st.Uid == 0 || st.Uid == uint32(r.owner.uid))
}

// ownBelow is ownTree for the entries of the directory dir, at rel in the
// workspace.
func (r *workspaceRoot) ownBelow(dir int, rel string, left *[]string) error {
	names, err := readDirNames(dir)
	if err != nil {
		return r.refuse("read", rel, err)
	}
	for _, name := range names {
		entry := pathpkg.Join(rel, name)
		var st unix.Stat_t
		if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return r.refuse("read", entry, err)
		}
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		// What is neither root's nor a directory to descend into needs no
		// open. A look that is out of date by the open below is read again
		// from the descriptor, which is what decides.
		if st.Uid != 0 && (!isDir || st.Uid != uint32(r.owner.uid)) {
			continue
		}
		flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if isDir {
			flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		}
		fd, err := unix.Openat(dir, name, flags, 0)
		if err != nil {
			// Gone, or swapped for a link or a file since the look: the
			// agent moved it, and it is not walked into.
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				continue
			}
			return r.refuse("read", entry, err)
		}
		st, err = r.ownFd(fd, entry)
		switch {
		case errors.Is(err, errNotGiven):
			*left = append(*left, entry)
		case err != nil:
			_ = unix.Close(fd)
			return r.refuse("change the owner of", entry, err)
		case isDir && r.ownsBelow(st):
			if err := r.ownBelow(fd, entry, left); err != nil {
				_ = unix.Close(fd)
				return err
			}
		}
		_ = unix.Close(fd)
	}
	return nil
}

// readDirNames lists the directory dir holds, through a copy of the
// descriptor, so closing the list does not close dir.
func readDirNames(dir int) ([]string, error) {
	fd, err := unix.Dup(dir)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("fd %d", fd))
	defer func() { _ = f.Close() }()
	if _, err := unix.Seek(fd, 0, 0); err != nil {
		return nil, err
	}
	return f.Readdirnames(-1)
}
