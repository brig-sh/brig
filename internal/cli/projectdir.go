package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// targetProject is the directory a target mounts as its project: root, the
// directory that holds the Brigfile, or dir below it. Parse has already
// refused a dir that is absolute or climbs out, so what is left to check is
// the filesystem: every component is read through an os.Root opened on root,
// without following it, and a link anywhere on the way is refused. The project
// is mounted read-write, and a link would hand the guest a directory other
// than the one the Brigfile names.
//
// The run checks the path again when it mounts it, so a directory swapped for
// a link after this check is still refused.
func targetProject(root, target, dir string) (string, error) {
	if dir == "" || dir == "." {
		return root, nil
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("target %s: projectDir %s: "+format, append([]any{target, dir}, a...)...)
	}
	rel := ""
	for _, part := range strings.Split(dir, "/") {
		rel = filepath.Join(rel, part)
		abs := filepath.Join(root, rel)
		fi, err := r.Lstat(rel)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", refuse("%s does not exist", abs)
		case err != nil:
			return "", refuse("%w", err)
		case fi.Mode()&fs.ModeSymlink != 0:
			to, _ := r.Readlink(rel)
			return "", refuse("%s is a symlink to %q, and brig mounts no directory reached through a "+
				"link. Name the real directory, below the one that holds the Brigfile", abs, to)
		case !fi.IsDir():
			return "", refuse("%s is not a directory", abs)
		}
	}
	return filepath.Join(root, dir), nil
}

// projectDirKey is how the session index records a projectDir: "" for the
// Brigfile's own directory, however the Brigfile spelled it, so that an entry
// an older build wrote and a target with projectDir: . read alike.
func projectDirKey(dir string) string {
	if dir == "." {
		return ""
	}
	return dir
}
