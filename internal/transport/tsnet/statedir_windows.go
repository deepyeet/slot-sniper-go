//go:build windows

package tsnettransport

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// secureStateDir ensures dir exists as a private credential
// directory (N13) using a Windows DACL, not POSIX permission bits
// (which are meaningless on NTFS, N12): the directory is created if
// absent, then its DACL is replaced with a protected (non-
// inheriting) DACL granting full control to the current user only,
// inheritable by children so the state file tsnet creates inside
// is covered. A symlink (reparse point) or non-directory refuses.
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

	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("%w: current user: %v", ErrStateDir, err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(tokenUser.User.Sid),
		},
	}}, nil)
	if err != nil {
		return fmt.Errorf("%w: build owner-only DACL: %v", ErrStateDir, err)
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil,
	); err != nil {
		return fmt.Errorf("%w: apply owner-only DACL to %q: %v", ErrStateDir, dir, err)
	}
	return nil
}
