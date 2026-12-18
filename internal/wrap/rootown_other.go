//go:build !linux

package wrap

import "errors"

// errNoOwner refuses to give a workspace to another user where brig has no
// descriptor-based chown. Only a process sandbox on Linux run under sudo has
// an owner (Config.workspaceOwner), so nothing reaches it.
var errNoOwner = errors.New("brig gives a workspace to another user on Linux only")

// ownPath is the Linux one's (rootown_linux.go) where there is no owner, and
// a refusal otherwise.
func (r *workspaceRoot) ownPath(string) error {
	if r.owner == nil {
		return nil
	}
	return errNoOwner
}

// ownTree is the Linux one's (rootown_linux.go) where there is no owner, and
// a refusal otherwise.
func (r *workspaceRoot) ownTree() ([]string, error) {
	if r.owner == nil {
		return nil, nil
	}
	return nil, errNoOwner
}
