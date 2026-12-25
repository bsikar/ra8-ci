//go:build windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package privatefile

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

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

func applyPrivateHandleACL(file *os.File) error {
	owner, dacl, err := buildPrivateDACL("")
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|
			windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err != nil {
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
