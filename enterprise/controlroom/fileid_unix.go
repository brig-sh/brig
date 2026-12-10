//go:build unix

package controlroom

import (
	"os"
	"syscall"
)

// idOf returns the device and inode of a file, which survive its rename.
func idOf(fi os.FileInfo) fileID {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}
	}
	return fileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}
}
