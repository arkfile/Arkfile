//go:build !linux && !freebsd && !openbsd && !netbsd && !darwin

package sysbackup

func queryFilesystemSpaceNative(_ string) (FilesystemSpace, error) {
	// Fallback on non-UNIX platforms where offline tools may compile.
	return FilesystemSpace{
		TotalBytes:     100 * 1024 * 1024 * 1024,
		AvailableBytes: 50 * 1024 * 1024 * 1024,
	}, nil
}
