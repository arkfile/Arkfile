//go:build !linux

package sysbackup

// HardenProcessMemory is a no-op on platforms without Linux prctl(PR_SET_DUMPABLE).
func HardenProcessMemory() {}

// AllocLockedBuffer allocates a buffer and returns a cleanup callback that zeroes it.
func AllocLockedBuffer(size int) ([]byte, func()) {
	if size <= 0 {
		return nil, func() {}
	}
	buf := make([]byte, size)
	return buf, func() { ZeroBytes(buf) }
}
