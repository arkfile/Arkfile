//go:build linux

package sysbackup

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// HardenProcessMemory disables core dumps for the current process via PR_SET_DUMPABLE=0.
// Best-effort: does not fail in unprivileged environments.
func HardenProcessMemory() {
	_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
}

// AllocLockedBuffer allocates an anonymous page-aligned buffer outside the Go heap,
// locks it into RAM with mlock, marks it MADV_DONTDUMP, and returns a cleanup callback
// that zeroes, unlocks, and unmaps the region. Falls back cleanly to a zeroed heap slice
// if mmap or mlock is disallowed by OS resource limits.
func AllocLockedBuffer(size int) ([]byte, func()) {
	if size <= 0 {
		return nil, func() {}
	}
	pageSize := os.Getpagesize()
	if pageSize <= 0 {
		pageSize = 4096
	}
	allocLen := ((size + pageSize - 1) / pageSize) * pageSize

	pages, err := unix.Mmap(-1, 0, allocLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		heapBuf := make([]byte, size)
		return heapBuf, func() { ZeroBytes(heapBuf) }
	}

	mlocked := unix.Mlock(pages) == nil
	_ = unix.Madvise(pages, unix.MADV_DONTDUMP)

	sub := pages[:size:size]
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		ZeroBytes(pages)
		if mlocked {
			_ = unix.Munlock(pages)
		}
		_ = unix.Munmap(pages)
	}
	return sub, release
}
