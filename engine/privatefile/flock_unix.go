// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

//go:build unix

package privatefile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// LockFile acquires an exclusive advisory OS file lock on "<path>.lock" for
// cross-process atomic read-modify-write of local state files. Callers must
// invoke the returned unlock function when finished. If path is empty, a no-op
// unlock function is returned.
func LockFile(path string) (func(), error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return func() {}, nil
	}
	dir := filepath.Dir(trimmed)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory %s: %w", dir, err)
	}
	lockPath := trimmed + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
