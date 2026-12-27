//go:build !windows

package cli

import (
	"os"
	"syscall"
)

// fileOwnerUID returns the owning Unix UID of path (lstat: a
// symlink reports its own owner, never the target's).
func fileOwnerUID(path string) (int, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// effectiveUID is the invoking process's effective UID.
func effectiveUID() (int, bool) { return os.Geteuid(), true }

// permEnforced reports whether POSIX mode bits are meaningful
// here (doctor's 0700/0600 checks).
func permEnforced() bool { return true }
