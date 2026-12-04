//go:build !unix

package controlroom

import "os"

// idOf knows no inode here, so a rotation reads as a file grown or cut.
func idOf(os.FileInfo) fileID { return fileID{} }
