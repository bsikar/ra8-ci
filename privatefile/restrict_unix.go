//go:build !windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package privatefile

import "os"

func restrictFile(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	return file.Chmod(0o600)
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
	return os.Chmod(path, 0o700)
}
