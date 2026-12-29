package source

import (
	"os"
	"syscall"
)

// inode identifies the file at path by its NTFS file index, which a
// FileInfo does not hold.
func inode(path string, _ os.FileInfo) uint64 {
	f, err := os.Open(path) //nolint:gosec // G304: the --audit-log flag or a rotated file listed from its directory
	if err != nil {
		return 0
	}
	defer f.Close()
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 0
	}
	return uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
}
