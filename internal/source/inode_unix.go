//go:build unix

package source

import (
	"os"
	"syscall"
)

// inode identifies the file at path, which fi describes.
func inode(_ string, fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
