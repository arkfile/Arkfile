//go:build linux || freebsd || openbsd || netbsd || darwin

package sysbackup

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func queryFilesystemSpaceNative(dirPath string) (FilesystemSpace, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dirPath, &st); err != nil {
		return FilesystemSpace{}, fmt.Errorf("statfs %s: %w", dirPath, err)
	}
	bsize := uint64(st.Bsize)
	return FilesystemSpace{
		TotalBytes:     uint64(st.Blocks) * bsize,
		AvailableBytes: uint64(st.Bavail) * bsize,
	}, nil
}
