//go:build unix

package driver

import (
	"fmt"
	"io/fs"
	"os"
)

// Unix session permissions (PLAN N12): directories 0700, files 0600,
// verified after chmod so a filesystem that silently ignores modes
// fails closed instead of storing cookies world-readable, and
// verified again before Load reads a pre-existing tree
// (review-t41 M1).

func defaultSessionBaseDir() (string, error) {
	return "", fmt.Errorf("driver: session base dir must be configured explicitly on Unix")
}

func restrictPath(path string, isDir bool) error {
	want := os.FileMode(0o600)
	if isDir {
		want = 0o700
	}
	if err := os.Chmod(path, want); err != nil {
		return fmt.Errorf("driver: chmod session path: %w", err)
	}
	return verifyPathRestricted(path, isDir)
}

// verifyPathRestricted fails closed unless path is a real (non-
// symlink) directory/file with exactly the owner-only mode
// restrictPath would set: 0700 for directories, 0600 for files, no
// setuid/setgid/sticky bits.
func verifyPathRestricted(path string, isDir bool) error {
	want := os.FileMode(0o600)
	kind := "regular file"
	if isDir {
		want = 0o700
		kind = "directory"
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 || info.IsDir() != isDir ||
		(!isDir && !info.Mode().IsRegular()) {
		return fmt.Errorf("driver: session path %s is not a %s", path, kind)
	}
	if got := info.Mode().Perm(); got != want ||
		info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return fmt.Errorf("driver: session path %s has mode %o, want %o", path, got, want)
	}
	return nil
}

// syncDir fsyncs a directory so a rename inside it is durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("driver: fsync session directory: %w", err)
	}
	return nil
}
