// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package testfirmwaretree locates the ra8-firmware checkout that host tests
// run the gates over. The gates live in ra8ci now, so the repository a test
// sits in is no longer the tree they scan.
package testfirmwaretree

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// EnvVar names the ra8-firmware checkout the live-tree tests scan.
const EnvVar = "RA8CI_FIRMWARE_ROOT"

// Root returns the absolute path of the checkout named by RA8CI_FIRMWARE_ROOT.
// Unset skips the test, since there is no tree to scan. Set to something that
// is not a git checkout fails it: a typo must not read as a skip.
func Root(t testing.TB) string {
	t.Helper()
	root := strings.TrimSpace(os.Getenv(EnvVar))
	if root == "" {
		t.Skipf("%s is unset; point it at an ra8-firmware checkout to run this test over the live tree", EnvVar)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatalf("%s=%q: %v", EnvVar, root, err)
	}
	if _, err := os.Stat(filepath.Join(abs, ".git")); err != nil {
		t.Fatalf("%s=%q is not a git checkout: %v", EnvVar, root, err)
	}
	return abs
}
