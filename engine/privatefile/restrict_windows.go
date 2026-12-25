//go:build windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package privatefile

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

func buildPrivateDACL(inherit string) (*windows.SID, *windows.ACL, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("read current user SID: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, fmt.Errorf("create SYSTEM SID: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, fmt.Errorf("create Administrators SID: %w", err)
	}
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;%s)(A;%s;FA;;;%s)(A;%s;FA;;;%s)",
		inherit, user.User.Sid.String(), inherit, system.String(), inherit, admins.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil, fmt.Errorf("build private DACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, fmt.Errorf("read private DACL: %w", err)
	}
	return user.User.Sid, dacl, nil
}

func applyPrivateACL(path, inherit string) error {
	owner, dacl, err := buildPrivateDACL(inherit)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|
			windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply private ACL: %w", err)
	}
	return nil
}

func reopenHandleForACL(handle windows.Handle, desiredAccess uint32) (windows.Handle, error) {
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	r1, _, err := procReOpenFile.Call(
		uintptr(handle),
		uintptr(desiredAccess),
		uintptr(shareAll),
		0,
	)
	reopened := windows.Handle(r1)
	if reopened == windows.InvalidHandle || reopened == 0 {
		if err == nil || err == windows.ERROR_SUCCESS {
			return windows.InvalidHandle, windows.ERROR_ACCESS_DENIED
		}
		return windows.InvalidHandle, err
	}
	return reopened, nil
}

func handleOwnedBy(handle windows.Handle, expected *windows.SID) bool {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	currentOwner, _, err := sd.Owner()
	return err == nil && currentOwner != nil && windows.EqualSid(currentOwner, expected)
}

func applyPrivateHandleACL(file *os.File) error {
	owner, dacl, err := buildPrivateDACL("")
	if err != nil {
		return err
	}
	orig := windows.Handle(file.Fd())
	secInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	desiredAccess := uint32(windows.READ_CONTROL | windows.WRITE_DAC)
	var setOwner *windows.SID
	if !handleOwnedBy(orig, owner) {
		secInfo |= windows.OWNER_SECURITY_INFORMATION
		desiredAccess |= windows.WRITE_OWNER
		setOwner = owner
	}
	aclHandle, err := reopenHandleForACL(orig, desiredAccess)
	if err != nil {
		return fmt.Errorf("reopen private file handle for ACL: %w", err)
	}
	defer windows.CloseHandle(aclHandle)
	if err := windows.SetSecurityInfo(aclHandle, windows.SE_FILE_OBJECT, secInfo,
		setOwner, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply private handle ACL: %w", err)
	}
	return nil
}

func restrictFile(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	if err := applyPrivateHandleACL(file); err != nil {
		return err
	}
	return checkFile(file)
}

func restrictDirectory(path string) error {
	if path == "" {
		return os.ErrInvalid
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return os.ErrInvalid
	}
	if err := applyPrivateACL(path, "OICI"); err != nil {
		return err
	}
	return checkDirectory(path)
}
