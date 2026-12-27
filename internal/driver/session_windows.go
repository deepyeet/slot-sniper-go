//go:build windows

package driver

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Windows session permissions (PLAN N12): POSIX modes are meaningless
// on NTFS, so every session directory/file gets a protected DACL
// granting full access to the current user's SID only, applied with
// SetNamedSecurityInfoW. Any failure is fatal (fail closed): a
// session store that cannot restrict its files must not store
// cookies.
//
// SPEC/DEPENDENCY GAP (reported): PLAN specifies
// golang.org/x/sys/windows for this, but go.mod currently has no
// dependencies and this task's scope is internal/driver only, so the
// same Win32 calls are made through the standard library's syscall
// lazy-DLL mechanism instead of adding x/sys. Swapping to x/sys when
// the dependency lands is a mechanical replacement of this file.
// Runtime behavior can only be observed on Windows (PLAN R5);
// cross-compilation is verified, execution is not.

func defaultSessionBaseDir() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return "", fmt.Errorf("driver: LOCALAPPDATA is not set; configure the session base dir explicitly")
	}
	return filepath.Join(local, "slot-sniper", "sessions"), nil
}

// syncDir is a no-op on Windows: directory fsync has no direct
// equivalent, and the file itself was already synced before rename.
func syncDir(string) error { return nil }

var (
	advapi32                  = syscall.NewLazyDLL("advapi32.dll")
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcessToken      = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation   = advapi32.NewProc("GetTokenInformation")
	procInitializeAcl         = advapi32.NewProc("InitializeAcl")
	procAddAccessAllowedAce   = advapi32.NewProc("AddAccessAllowedAceEx")
	procSetNamedSecurity      = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetNamedSecurity      = advapi32.NewProc("GetNamedSecurityInfoW")
	procGetSecurityDescriptor = advapi32.NewProc("GetSecurityDescriptorControl")
	procEqualSid              = advapi32.NewProc("EqualSid")
	procGetLengthSid          = advapi32.NewProc("GetLengthSid")
	procIsValidSid            = advapi32.NewProc("IsValidSid")
	procGetCurrentProcess     = kernel32.NewProc("GetCurrentProcess")
	procCloseHandle           = kernel32.NewProc("CloseHandle")
	procLocalFree             = kernel32.NewProc("LocalFree")
)

const (
	tokenQuery                = 0x0008
	tokenUserClass            = 1
	aclRevision               = 2
	objectInheritAce          = 0x01
	containerInheritAce       = 0x02
	fileAllAccess             = 0x001F01FF
	seFileObject              = 1
	daclSecurityInformation   = 0x00000004
	protectedDaclSecurityInfo = 0x80000000
	seDaclPresent             = 0x0004
	seDaclProtected           = 0x1000
	accessAllowedAceType      = 0x00
)

// currentUserSID returns a copy of the process token's user SID.
func currentUserSID() ([]byte, error) {
	process, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	r, _, errno := procOpenProcessToken.Call(
		process,
		uintptr(tokenQuery),
		uintptr(unsafe.Pointer(&token)),
	)
	if r == 0 {
		return nil, fmt.Errorf("driver: OpenProcessToken: %w", errno)
	}
	defer procCloseHandle.Call(uintptr(token))

	// TOKEN_USER { PSID User.Sid; DWORD User.Attributes; } — the SID
	// pointer is the first field.
	buf := make([]byte, 512)
	var returned uint32
	r, _, errno = procGetTokenInformation.Call(
		uintptr(token),
		uintptr(tokenUserClass),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if r == 0 {
		return nil, fmt.Errorf("driver: GetTokenInformation: %w", errno)
	}
	sidPtr := *(*unsafe.Pointer)(unsafe.Pointer(&buf[0]))
	if sidPtr == nil {
		return nil, fmt.Errorf("driver: token user SID is nil")
	}
	if valid, _, _ := procIsValidSid.Call(uintptr(sidPtr)); valid == 0 {
		return nil, fmt.Errorf("driver: token user SID is invalid")
	}
	length, _, _ := procGetLengthSid.Call(uintptr(sidPtr))
	if length == 0 || length > 256 {
		return nil, fmt.Errorf("driver: token user SID has implausible length %d", length)
	}
	sid := make([]byte, length)
	copy(sid, unsafe.Slice((*byte)(sidPtr), length))
	return sid, nil
}

// restrictPath replaces path's DACL with a protected DACL granting
// FILE_ALL_ACCESS to the current user only (inheritable for
// directories, so profile children start restricted too).
func restrictPath(path string, isDir bool) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	// ACL layout: ACL header (8 bytes) + ACCESS_ALLOWED_ACE header
	// (8 bytes: type/flags/size + mask) + SID, DWORD-aligned.
	aclSize := 8 + 8 + len(sid)
	aclSize = (aclSize + 3) &^ 3
	acl := make([]byte, aclSize)
	if r, _, errno := procInitializeAcl.Call(
		uintptr(unsafe.Pointer(&acl[0])),
		uintptr(aclSize),
		uintptr(aclRevision),
	); r == 0 {
		return fmt.Errorf("driver: InitializeAcl: %w", errno)
	}
	var inherit uintptr
	if isDir {
		inherit = objectInheritAce | containerInheritAce
	}
	if r, _, errno := procAddAccessAllowedAce.Call(
		uintptr(unsafe.Pointer(&acl[0])),
		uintptr(aclRevision),
		inherit,
		uintptr(fileAllAccess),
		uintptr(unsafe.Pointer(&sid[0])),
	); r == 0 {
		return fmt.Errorf("driver: AddAccessAllowedAceEx: %w", errno)
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("driver: session path encoding: %w", err)
	}
	// SetNamedSecurityInfoW returns a Win32 error code directly
	// (ERROR_SUCCESS == 0), not a BOOL.
	code, _, _ := procSetNamedSecurity.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation|protectedDaclSecurityInfo),
		0, // owner unchanged
		0, // group unchanged
		uintptr(unsafe.Pointer(&acl[0])),
		0, // no SACL
	)
	if code != 0 {
		return fmt.Errorf("driver: SetNamedSecurityInfoW(%s): %w", path, syscall.Errno(code))
	}
	// Read the DACL back and verify it, mirroring the Unix
	// chmod-then-stat check: SetNamedSecurityInfoW success alone is
	// not proof the resulting DACL is owner-only (review-t41 M1).
	return verifyPathRestricted(path, isDir)
}

// verifyPathRestricted fails closed unless path carries a protected
// DACL with exactly one ACE: ACCESS_ALLOWED, FILE_ALL_ACCESS, the
// current user's SID, inheritable iff path is a directory. Load runs
// it on the whole chain plus the snapshot file before reading, so a
// pre-planted or loosened tree is never trusted (review-t41 M1).
// Owner is deliberately not checked (an elevated process creates
// objects owned by Administrators, and admins/SYSTEM retain implicit
// paths regardless — PLAN R5 residual); the chain check is what
// stops another user planting into the tree.
func verifyPathRestricted(path string, isDir bool) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("driver: session path encoding: %w", err)
	}
	var dacl, descriptor unsafe.Pointer
	// GetNamedSecurityInfoW returns a Win32 error code directly.
	code, _, _ := procGetNamedSecurity.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation),
		0, // owner not requested
		0, // group not requested
		uintptr(unsafe.Pointer(&dacl)),
		0, // no SACL
		uintptr(unsafe.Pointer(&descriptor)),
	)
	if code != 0 {
		return fmt.Errorf("driver: GetNamedSecurityInfoW(%s): %w", path, syscall.Errno(code))
	}
	if descriptor == nil {
		return fmt.Errorf("driver: session path %s has no security descriptor", path)
	}
	defer procLocalFree.Call(uintptr(descriptor))
	if dacl == nil {
		// A nil DACL grants everyone full access.
		return fmt.Errorf("driver: session path %s has a nil DACL", path)
	}
	var control uint16
	var revision uint32
	if r, _, errno := procGetSecurityDescriptor.Call(
		uintptr(descriptor),
		uintptr(unsafe.Pointer(&control)),
		uintptr(unsafe.Pointer(&revision)),
	); r == 0 {
		return fmt.Errorf("driver: GetSecurityDescriptorControl(%s): %w", path, errno)
	}
	if control&seDaclPresent == 0 || control&seDaclProtected == 0 {
		return fmt.Errorf("driver: session path %s DACL is not present and protected", path)
	}
	// ACL header: revision(1) sbz1(1) size(2) aceCount(2) sbz2(2).
	// Single ACCESS_ALLOWED_ACE: type(1) flags(1) size(2) mask(4)
	// then the SID.
	header := unsafe.Slice((*byte)(dacl), 8)
	aclSize := int(binary.LittleEndian.Uint16(header[2:4]))
	aceCount := binary.LittleEndian.Uint16(header[4:6])
	if aceCount != 1 || aclSize < 8+8+len(sid) {
		return fmt.Errorf("driver: session path %s DACL has %d ACEs, want exactly 1 owner ACE", path, aceCount)
	}
	acl := unsafe.Slice((*byte)(dacl), aclSize)
	aceType, aceFlags := acl[8], acl[9]
	aceSize := int(binary.LittleEndian.Uint16(acl[10:12]))
	mask := binary.LittleEndian.Uint32(acl[12:16])
	var wantFlags byte
	if isDir {
		wantFlags = objectInheritAce | containerInheritAce
	}
	if aceType != accessAllowedAceType || aceFlags != wantFlags ||
		mask != fileAllAccess || aceSize < 8+len(sid) || 8+aceSize > aclSize {
		return fmt.Errorf("driver: session path %s DACL ACE is not the owner-only grant", path)
	}
	if r, _, _ := procEqualSid.Call(
		uintptr(unsafe.Pointer(&acl[16])),
		uintptr(unsafe.Pointer(&sid[0])),
	); r == 0 {
		return fmt.Errorf("driver: session path %s DACL grants a different user", path)
	}
	return nil
}
