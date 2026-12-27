//go:build unix

package tsnettransport

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// secureStateDir ensures dir exists as a private credential
// directory (N13): created 0700 if absent, tightened to 0700 if it
// exists with group/other access, and verified by re-stat. A
// symlink or non-directory refuses: the node private key must never
// live at a path another principal can redirect or read. Tightening
// rather than refusing a loose-but-owned directory is deliberate —
// the fix is unambiguous and failing startup would only invite a
// manual chmod to something worse — but the result is always
// verified, never assumed.
func secureStateDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("%w: create %q: %v", ErrStateDir, dir, err)
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return fmt.Errorf("%w: inspect %q: %v", ErrStateDir, dir, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is a symlink", ErrStateDir, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrStateDir, dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("%w: tighten %q to 0700: %v", ErrStateDir, dir, err)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("%w: re-inspect %q: %v", ErrStateDir, dir, err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %q still has group/other access (%v)", ErrStateDir, dir, info.Mode().Perm())
		}
	}
	return nil
}
