//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"fmt"
	"os"
	"syscall"
)

func custodianNeutralHelperAvailable(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("inspect neutral signing helper %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return false, fmt.Errorf("neutral signing helper %s must be a non-symlink regular file without group/other write access", path)
	}
	raw, ok := info.Sys().(*syscall.Stat_t)
	if !ok || raw == nil || raw.Uid != 0 {
		return false, fmt.Errorf("neutral signing helper %s must be owned by root", path)
	}
	return true, nil
}
